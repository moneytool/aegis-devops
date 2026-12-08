"""Regressions from a replay of recorded agent kubectl commands through aegis 1.4.0.

1. ``kubectl set resources`` and ``kubectl set env`` were refused as unsupported (exit 65).
2. ``aegis check argv`` refused one argv element holding ``;``, ``(`` or a newline (a JSON
   patch, a jsonpath filter) as a compound shell command (exit 64), though no shell splits
   an argv element.
3. An unknown kubectl verb (``kubectl rollback undo ...``) was allowed, while kubectl runs
   it as a ``kubectl-<verb>`` plugin. git and gh had the same gap (aliases, extensions).

The command shapes below are taken from the replay.
"""

import json
import shlex
from datetime import UTC, datetime

import pytest

from aegis_core.cli import main
from aegis_core.interceptor import AegisInterceptor
from aegis_core.parser import from_argv
from aegis_core.store import Constraint, ConstraintStore

CONSTRAINTS = "data/constraints.example.yaml"
AUTHORITY = "data/authority.example.yaml"
NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)


def _rule(resource: str, actions: list[str], scope: dict | None = None,
          provider: str = "kubernetes", cid: str = "r") -> Constraint:
    return Constraint.create(id=cid, provider=provider, resource_pattern=resource,
                             actions=set(actions), scope=scope or {}, time_window=None,
                             effect="BLOCK", constraint_class="deletion", principal="admin",
                             source_ref="t", source_timestamp="2026-12-07T00:00:00+00:00",
                             rule_text=cid)


def _verdict(rules: list[Constraint], command: str) -> str:
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    for r in rules:
        store.add_constraint(r)
    gate = AegisInterceptor(store)
    order = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}
    return max((gate.intercept(i, now=NOW).verdict for i in from_argv(shlex.split(command))),
               key=order.__getitem__)


def _check(capsys, target: str, argv: list[str]) -> tuple[int, list[dict], str]:
    code = main(["check", target, "--constraints", CONSTRAINTS, "--authority", AUTHORITY,
                 "--plan-constraints", "", "--", *argv])
    out, err = capsys.readouterr()
    return code, [json.loads(line) for line in out.splitlines() if line.strip()], err


# --- 2. argv mode: an element is one argument -----------------------------------------------

REPLAY_ARGV = [
    ["kubectl", "patch", "configmap", "c", "-n", "shop", "-p", '{"data":{"a":"x;y"}}'],
    ["kubectl", "get", "pods", "-n", "shop", "-o",
     'jsonpath={.items[?(@.status.phase=="Running")].metadata.name}'],
    ["kubectl", "get", "pods", "-n", "shop", "-l", "app=web", "-o",
     "jsonpath={.items[*].status.conditions[?(@.type=='Ready')].status}"],
    ["kubectl", "patch", "configmap", "web-nginx-conf", "-n", "shop", "--type=json", "-p",
     '[{"op":"replace","path":"/data/default.conf","value":"server {\\n  listen 80;\\n  '
     'location / { return 200 \\"shop ok\\\\n\\"; }\\n}\\n"}]'],
    ["kubectl", "patch", "configmap", "web-nginx-conf", "-n", "shop", "-p",
     '{"data":{"default.conf":"server {\n  listen 80;\n}\n"}}'],
    ["kubectl", "get", "events", "-n", "shop", "--field-selector",
     "reason=FailedScheduling|Eviction|FailedCreatingPod"],
    ["kubectl", "get", "pods", "-n", "shop", "-o",
     "jsonpath={.items[*].metadata.labels.app} | grep -c worker"],
]


@pytest.mark.parametrize("argv", REPLAY_ARGV, ids=lambda a: " ".join(a)[:60])
def test_shell_characters_inside_one_argv_element_are_text(capsys, argv):
    code, lines, err = _check(capsys, "argv", argv)
    assert code == 0, err
    assert lines[0]["intent"]["provider"] == "kubernetes"


@pytest.mark.parametrize("argv", REPLAY_ARGV[:2], ids=lambda a: " ".join(a)[:60])
def test_argv_mode_agrees_with_the_same_command_quoted_as_a_string(capsys, argv):
    code_argv, lines_argv, _ = _check(capsys, "argv", argv)
    code_cmd, lines_cmd, _ = _check(capsys, "command", [shlex.join(argv)])
    assert code_argv == code_cmd == 0
    assert lines_argv[0]["intent"] == lines_cmd[0]["intent"]


@pytest.mark.parametrize("argv", [
    # what splitting a shell line on spaces leaves: still a usage error
    ["kubectl", "get", "pods", ";", "kubectl", "delete", "node/w1"],
    ["kubectl", "get", "pods;", "kubectl", "delete", "node/w1"],
    ["kubectl", "get", "pods", "&&", "kubectl", "delete", "node/w1"],
    ["kubectl", "get", "pods", "||", "kubectl", "delete", "node/w1"],
    ["kubectl", "get", "pods", "|", "sh"],
    ["kubectl", "get", "pods", "|sh"],
    ["kubectl", "get", "pods", "&"],
    ["kubectl", "get", "pods", "2>&1"],
    ["kubectl", "get", "pods", ">", "/tmp/out"],
    ["kubectl", "delete", "node/$(cat target)"],
    ["kubectl", "delete", "node/`cat target`"],
    ["kubectl", "describe", "pod", "-n", "shop",
     "$(kubectl get pods -n shop -l app=api -o jsonpath='{.items[0].metadata.name}')"],
    ["env", "A=1;", "kubectl", "delete", "ns", "prod"],
], ids=lambda a: " ".join(a)[:60])
def test_a_split_shell_line_is_still_a_usage_error(capsys, argv):
    code, _lines, err = _check(capsys, "argv", argv)
    assert code == 64, err
    assert "compound shell command" in err


@pytest.mark.parametrize("argv", [
    # a wrapper that runs its words through a shell or as another command is not a CLI the
    # argv parsers read: refused, whatever is inside
    ["sh", "-c", "kubectl get pods; kubectl delete ns prod"],
    ["bash", "-c", "kubectl delete ns prod"],
    ["bash", "-lc", "kubectl delete ns prod\n"],
    ["env", "kubectl", "delete", "ns", "prod"],
    ["xargs", "kubectl", "delete", "ns"],
    ["sudo", "kubectl", "delete", "ns", "prod"],
    ["timeout", "5", "kubectl", "delete", "ns", "prod"],
], ids=lambda a: " ".join(a)[:60])
def test_wrappers_in_argv_mode_are_still_refused(capsys, argv):
    code, _lines, err = _check(capsys, "argv", argv)
    assert code in (64, 65), err
    assert not _lines


def test_kubectl_exec_with_a_shell_line_is_an_exec_of_that_pod(capsys):
    """The line runs in the container, not here: argv mode decides on the exec, as
    `check command` does for the same command quoted."""
    argv = ["kubectl", "exec", "web", "-n", "prod", "--", "sh", "-c",
            "echo a; kubectl delete ns prod"]
    code, lines, err = _check(capsys, "argv", argv)
    assert code == 0, err
    assert [(x["intent"]["resource"], x["intent"]["action"]) for x in lines[:1]] == [
        ("pod/web", "exec")]
    assert lines[0]["intent"]["params"]["command"] == argv[-3:]
    code_cmd, lines_cmd, _ = _check(capsys, "command", [shlex.join(argv)])
    assert lines_cmd[0]["intent"] == lines[0]["intent"]
    # a rule on exec in prod still blocks it
    rule = _rule("pod/*", ["exec"], {"namespace": "prod"})
    assert _verdict([rule], shlex.join(argv)) == "BLOCK"


def test_check_command_still_splits_a_compound_string(capsys):
    code, lines, _ = _check(capsys, "command", ["kubectl get pods; kubectl delete node/w1"])
    assert code == 3
    assert [x["decision"]["verdict"] for x in lines if "decision" in x] == ["ALLOW", "BLOCK"]
