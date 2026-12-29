"""`aegis compile` must not write a weaker policy without saying so: an edit that is refused
takes the accepted version of its rule with it, and a deleted rule leaves nothing behind."""

import copy
import json
import shutil

import pytest
import yaml

from aegis_core.cli import main
from aegis_core.signing import load_key, sign_file

RULE = "no-delete-nodes"
TARGETS = {"kubernetes": ["--cluster", "prod-us-east"], "aws": ["--account", "123456789012"]}


class Policy:
    def __init__(self, tmp_path, target):
        self.key = load_key("file:data/example-signing.key")
        self.dir, self.out = tmp_path / "policy", tmp_path / "out"
        shutil.copytree("data", self.dir, ignore=shutil.ignore_patterns("corpus"))
        shutil.copy(self.dir / "agents.example.yaml", self.dir / "agents.yaml")
        sign_file(self.dir / "agents.yaml", self.key)
        self.path = self.dir / "constraints.example.yaml"
        self.argv = ["compile", target, "--config-dir", str(self.dir), *TARGETS[target]]

    def edit(self, change):
        """``change`` the list of rules and sign the file again, as a pipeline that signs
        whatever it publishes does."""
        doc = yaml.safe_load(self.path.read_text())
        change(doc["constraints"])
        self.path.write_text(yaml.safe_dump(doc, sort_keys=False))
        sign_file(self.path, self.key)

    def compile(self, *more):
        return main([*self.argv, "--out", str(self.out), *more])

    def files(self):
        return {p.name: p.read_text() for p in self.out.rglob("*") if p.is_file()}

    def rules(self):
        return {r["id"] for r in json.loads((self.out / "coverage.json").read_text())["rules"]}


@pytest.fixture(params=sorted(TARGETS))
def policy(request, tmp_path, monkeypatch):
    p = Policy(tmp_path, request.param)
    monkeypatch.setenv("AEGIS_SIGNING_KEY", p.key.hex())
    return p


def _find(rules, rule_id=RULE):
    return next(r for r in rules if r["id"] == rule_id)


def _refused_edit(rules):
    _find(rules)["resource_pattern"] = "node/nothing"


def _delete(rules):
    rules.remove(_find(rules))


def _stray(rules):
    rules.append({**copy.deepcopy(_find(rules)), "id": "stray", "resource_pattern": "pod/*"})


def _refused_edit_under_another_id(rules):
    _find(rules).update(id="renamed", resource_pattern="node/nothing")


def _broken_edit(rules):
    del _find(rules)["id"]


@pytest.mark.parametrize("change, named", [
    (_refused_edit, RULE), (_refused_edit_under_another_id, "renamed"), (_broken_edit, "<no id>")])
def test_a_refused_edit_does_not_replace_the_output(policy, capsys, change, named):
    assert policy.compile() == 0
    before = policy.files()
    policy.edit(change)
    capsys.readouterr()
    assert policy.compile() == 65
    err = capsys.readouterr().err
    assert "Nothing was written" in err and f"{named} (" in err and RULE in err
    assert policy.files() == before


def test_a_rule_whose_author_lost_the_authority_is_refused(policy, capsys):
    assert policy.compile() == 0
    before = policy.files()
    path = policy.dir / "authority.example.yaml"
    doc = yaml.safe_load(path.read_text())
    doc["principals"][_find(yaml.safe_load(policy.path.read_text())["constraints"])[
        "principal"]].remove("deletion")
    path.write_text(yaml.safe_dump(doc))
    sign_file(path, policy.key)
    assert policy.compile() == 65
    assert f"{RULE} (unauthorized)" in capsys.readouterr().err
    assert policy.files() == before


def test_a_refused_rule_with_no_previous_output_is_refused_too(policy, capsys):
    policy.edit(_refused_edit)
    assert policy.compile() == 65
    err = capsys.readouterr().err
    assert f"{RULE} (" in err and "no previous output" in err
    assert not policy.out.exists()


def test_output_that_cannot_be_read_is_no_previous_output(policy, capsys):
    assert policy.compile() == 0
    (policy.out / "coverage.json").write_text("{}")
    policy.edit(_stray)
    assert policy.compile() == 65


def test_the_operator_can_accept_the_loss_by_name(policy, capsys):
    assert policy.compile() == 0
    policy.edit(_refused_edit)
    assert policy.compile("--allow-excluded", "another") == 65
    assert policy.compile("--allow-excluded", RULE) == 0
    assert f"excluded: rule {RULE} (" in capsys.readouterr().out
    assert RULE not in policy.rules()
    assert policy.compile() == 0  # accepted: the previous output has it as excluded


def test_a_refused_addition_changes_nothing_and_is_named(policy, capsys):
    """A rule nobody accepted before is left out, as always: it weakens nothing."""
    assert policy.compile() == 0
    before = policy.rules()
    policy.edit(_stray)
    capsys.readouterr()
    assert policy.compile() == 0
    assert "excluded: rule stray (" in capsys.readouterr().out
    assert policy.rules() == before
    # with a rule missing too, nothing shows that the refused one is not what became of it
    policy.edit(_delete)
    assert policy.compile() == 65
    assert policy.compile("--allow-excluded", "stray") == 0
    # but a refused edit is still refused
    policy.edit(lambda rules: _find(rules, "no-scale-prod-peak").update(effect="ESCALATE"))
    assert policy.compile() == 65


def test_the_id_of_an_earlier_refused_rule_does_not_hide_an_edit(policy):
    assert policy.compile() == 0
    policy.edit(_stray)
    assert policy.compile() == 0

    def swap(rules):
        rules.remove(_find(rules, "stray"))
        _find(rules).update(id="stray", resource_pattern="node/nothing")
    policy.edit(swap)
    assert policy.compile() == 65


def test_a_refused_edit_that_takes_the_id_of_another_rule_is_refused(policy, capsys):
    assert policy.compile() == 0
    other = "no-scale-prod-peak"
    # a refused copy of a rule that still votes weakens nothing by itself
    saved = policy.path.read_text()
    policy.edit(lambda rules: rules.append({**_find(rules, other), "resource_pattern": "job/*"}))
    assert policy.compile() == 0
    assert "another entry with this id is" in capsys.readouterr().out
    policy.path.write_text(saved)
    policy.edit(lambda rules: _find(rules).update(id=other, resource_pattern="node/nothing"))
    assert policy.compile() == 65
    assert RULE in capsys.readouterr().err and RULE in policy.rules()


def test_a_rejected_copy_leaves_the_rule_in_place(policy, capsys):
    assert policy.compile() == 0
    policy.edit(lambda rules: rules.append(copy.deepcopy(_find(rules))))
    assert policy.compile() == 0
    assert RULE in policy.rules()


def test_a_deleted_rule_is_reported(policy, capsys):
    assert policy.compile() == 0
    assert "no previous output" in capsys.readouterr().out
    assert policy.compile() == 0
    assert "removed:" not in capsys.readouterr().out
    policy.edit(_delete)
    assert main([*policy.argv, "--check", str(policy.out)]) == 1
    assert f"removed: rule {RULE} is in the previous output" in capsys.readouterr().out
    assert policy.compile() == 0
    assert f"removed: rule {RULE} is in the previous output" in capsys.readouterr().out
    assert RULE not in policy.rules()


def test_check_names_a_refused_edit(policy, capsys):
    assert policy.compile() == 0
    policy.edit(_refused_edit)
    capsys.readouterr()
    assert main([*policy.argv, "--check", str(policy.out)]) == 1
    assert f"excluded: rule {RULE} (" in capsys.readouterr().out


def test_an_authorized_edit_compiles_as_before(policy, capsys):
    """The example policy with one rule withdrawn and put back unchanged."""
    assert policy.compile() == 0
    saved = policy.path.read_text()
    policy.edit(_delete)
    assert policy.compile() == 0
    policy.path.write_text(saved)
    sign_file(policy.path, policy.key)
    assert policy.compile() == 0
    assert RULE in policy.rules()
