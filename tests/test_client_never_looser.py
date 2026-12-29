"""The client's verdict on a kubectl command is never looser than it was in commit 5cd6881.

This holds by construction: the interceptor decides an intent as it did then and only adds the
verdicts on other readings of it (aegis_core.readings). The tests here check the construction, and
the result over a generated corpus with every command of the parser's tables.

``fixtures/client_verdicts_5cd6881.txt.gz`` has the verdicts of that commit, one line for each rule
and verb. To write it again, run this file with the ``src`` of that commit first on the path:
``PYTHONPATH=<checkout>/src python tests/test_client_never_looser.py``."""

import datetime as dt
import functools
import gzip
import hashlib
from pathlib import Path

import pytest

from aegis_core import interceptor as interceptor_module
from aegis_core import parser
from aegis_core.interceptor import AegisInterceptor, Decision
from aegis_core.parser import from_kubectl_multi
from aegis_core.store import Constraint, ConstraintStore

FIXTURE = Path(__file__).parent / "fixtures" / "client_verdicts_5cd6881.txt.gz"
NOW = dt.datetime(2026, 12, 28, 12, tzinfo=dt.UTC)

HEADS = [
    "*", "deployment", "deploy", "deployments.apps", "deployments.v1.apps", "deployments.app",
    "pod", "pods.v1.", "node", "nodes.v1.", "clusterrole", "clusterroles.rbac", "namespace",
    "pvc", "service", "all", "manifest", "widget", "widgets",
    "node.example.com", "nodes.v1.example.com", "clusternode.example.com", "namespace.example.com",
    "all.example.com", "manifest.example.com", "widget.example.com", "widget.other.io",
    "service.serving.knative.dev", "application.argoproj.io",
    "n*", "d*", "node*.example.com", "*.example.com", "*.v1.example.com", "*.apps", "*.v1.apps",
    "deploy*.apps", "deployments.*", "*.v1.", "*.other.io",
    "deployments.v100.apps", "*.v13.apps", "*.v1beta13.apps", "*.v*.apps", "*.*.apps",
    "*.v2alpha1.example.com", "*.v13.", "*.v13", "Deploy*", "*.networking"]
WORDS = [
    "deployment", "deploy", "Deployments", "deployments.apps", "deploy.v1.apps", "deployments.app",
    "deploy.v1.app", "deployment.example.com", "pod", "pods.v1.", "po.example.com",
    "node", "nodes.v1.", "node.example.com", "nodes.example.com", "no.example.com",
    "Node.v1.example.com", "nodes.exam", "nd", "clusterrole", "clusterroles.rbac",
    "clusterroles.rbac.authorization.k8s.io", "namespace", "ns", "namespace.example.com",
    "pvc", "svc", "services.serving.knative.dev", "all", "all.example.com", "manifest",
    "manifest.example.com", "widget", "widgets", "wdg", "widget.example.com",
    "widgets.other.io", "applications.argo", "applications.argoproj.io",
    "deployments.v13.apps", "deploy.v100.apps", "deployments.v1beta13.apps", "pods.v13.",
    "nodes.v2alpha1.example.com", "ing.networking", "deployments.v1alpha.apps"]
FEW = ["deployment", "deployments.app", "deploy.v1.apps", "node", "nodes.example.com", "nodes.exam",
       "namespace.example.com", "all.example.com", "widget.example.com", "wdg", "pod",
       "deployments.v13.apps"]
FORMS = ["{w} a", "node/a {w}/a", "{w} --all", "{w} -l x=y", "configmap,{w} --all"]
SPACES = ["", " -n prod", " -n dev", " --all-namespaces"]
VERBS = {"delete": "", "patch": " -p {{}}", "edit": "", "scale": " --replicas=1",
         "annotate": " k=v", "label": " k=v", "get": "", "replace": None, "apply": None}
OTHERS = [
    "delete ns prod", "delete ns --all", "delete ns.example.com prod -n dev",
    "delete namespace.example.com prod", "delete all.example.com prod", "delete -f x.yaml",
    "delete -n dev -f a", "delete -k dir", "delete --raw /apis/apps/v1/deployments",
    "delete --raw /apis/apps/v1/namespaces/prod/deployments/a",
    "delete --raw /apis/example.com/v1/nodes/a", "delete --raw /apis/example.com/v1/nodes",
    "delete --raw /apis/example.com/v1/namespaces/prod/alls/a",
    "delete --raw /apis/example.com/v1/namespaces/prod/namespaces/a",
    "apply --prune -l a=b -f x.yaml", "apply --prune -l a=b -f x "
    "--prune-allowlist=example.com/v1/Node --prune-allowlist=apps/v1/Deployment"]


# replace and apply name no object: a file or a path does.
FILES = {
    "replace": ["-f x.yaml", "-f a", "-k dir", "--force -f x.yaml", "-f x.yaml -f a", "-f -",
                "--raw /apis/apps/v1/namespaces/prod/deployments/a -f x.yaml",
                "--raw /apis/apps/v13/namespaces/prod/deployments/a -f x.yaml",
                "--raw /apis/apps/v1/namespaces/dev/deployments/a -f x.yaml",
                "--raw /apis/example.com/v2alpha1/nodes/a -f x.yaml",
                "--raw /apis/example.com/v1/namespaces/prod/nodes/a -f x.yaml",
                "--raw /apis/example.com/v1/namespaces/prod/alls/a -f x.yaml",
                "--raw /api/v1/nodes/a -f x.yaml",
                "--raw /api/v1/namespaces/prod/pods/a -f x.yaml"],
    "apply": ["-f x.yaml", "-f a", "-k dir", "--server-side -f x.yaml", "-f x.yaml -f a", "-f -",
              "--force -f x.yaml", "-f x.yaml -l a=b", "--prune -l a=b -f x.yaml",
              *(f"{sub} {word}{sep}a" for sub in ("edit-last-applied", "view-last-applied")
                for word in FEW for sep in (" ", "/")), "set-last-applied -f x.yaml"]}


# Every other command and subcommand of the parser's tables, in the forms its words can take, those
# kubectl refuses included. A command added to the parser changes the digest of the fixture.
PATHS = sorted({verb for verb in parser._KUBECTL_COMMANDS} | {
    " ".join((*path, sub)) for path, subs in parser._KUBECTL_SUBCOMMANDS.items() for sub in subs})
FORMS_ALL = [
    "{w}", "{w} a", "{w}/a", "{w} a b", "node/a {w}/a", "{w} b/a", "{w} --all", "{w} a --all",
    "{w} -l x=y", "{w} a -l x=y", "{w}/a -l x=y", "configmap,{w} --all", "configmap,{w} a",
    "-f x.yaml {w} a", "{w} a --dry-run=client", "{w} a --as bob"]
FEW_HEADS = ["*", "deployment", "pod", "node", "namespace", "all", "widget", "node.example.com",
             "*.example.com", "*.apps"]
NEEDS = {  # what a command needs to be read at all
    "patch": " -p {}", "scale": " --replicas=1", "annotate": " k=v", "label": " k=v",
    "taint": " k=v:NoSchedule", "expose": " --port=80", "autoscale": " --max=3",
    "set image": " c=i", "set env": " K=V", "set resources": " --limits=cpu=1",
    "exec": " -- ls", "port-forward": " 80", "run": " --image=i", "debug": " --image=i",
    "wait": " --for=delete"}


@functools.cache
def _commands(verb):
    if verb.startswith("path "):
        path = verb.removeprefix("path ")
        return tuple(f"{path} {form.format(w=word)}{space}{NEEDS.get(path, '')}"
                     for word in ("deployments.app", "nodes.example.com", "all.example.com",
                                  "node", "widget.example.com")
                     for form in FORMS_ALL for space in ("", " -n prod", " -n dev"))
    if verb in FILES:
        return tuple(f"{verb} {rest}{space}" for rest in FILES[verb] for space in SPACES)
    words = WORDS if verb == "delete" else FEW
    commands = [f"{verb} {form.format(w=word)}{VERBS[verb].format()}{space}"
                for word in words for form in FORMS for space in SPACES]
    return tuple(commands + (OTHERS if verb == "delete" else []))


def _rules(verb):
    """``(label, rule)``. For a path of the tables: on the actions its commands are read as."""
    few = verb.startswith("path ")
    actions = [verb] if not few else sorted(
        {i.action for c in _commands(verb) for i in _parse(c) or ()})
    for action in actions:
        for head in FEW_HEADS if few else HEADS:
            for name in ("*", "a"):
                for scope in ({"namespace": "prod"},) if few else ({}, {"namespace": "prod"}):
                    label = f"{action} {head}/{name} {scope.get('namespace', '-')}"
                    yield f"{verb.replace(' ', '_')} {label}" if few else label, Constraint.create(
                        id="r", provider="kubernetes", resource_pattern=f"{head}/{name}",
                        actions={action}, effect="BLOCK", constraint_class="deletion",
                        principal="admin", source_ref="t", rule_text="r", scope=scope,
                        source_timestamp="2026-09-28T00:00:00+00:00")


@functools.cache
def _parse(command):
    try:
        return from_kubectl_multi(["kubectl", *command.split()])
    except ValueError:
        return None


CORPUS = [*VERBS, *(f"path {path}" for path in PATHS)]


def _gate(rule):
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    return AegisInterceptor(store)


def _letter(intents, decide):
    """Block, Escalate, Allow, or Refused by the parser."""
    said = {decide(i, NOW).verdict for i in intents or ()}
    return ("R" if intents is None else "B" if "BLOCK" in said
            else "E" if "ESCALATE" in said else "A")


def verdicts(verb):
    parsed = [_parse(command) for command in _commands(verb)]
    for label, rule in _rules(verb):
        decide = _gate(rule).intercept
        yield label, "".join(_letter(intents, decide) for intents in parsed)


def _digest():
    return hashlib.sha256("\n".join(c for v in CORPUS for c in _commands(v)).encode()).hexdigest()


@functools.lru_cache(maxsize=1)
def _before():
    head, *lines = gzip.decompress(FIXTURE.read_bytes()).decode().splitlines()
    assert head == _digest(), "the corpus changed: write the fixture again from its commit"
    return dict(line.rsplit(" ", 1) for line in lines)


@pytest.mark.parametrize("verb", CORPUS)
def test_nothing_blocked_asked_or_refused_before_is_allowed_now(verb):
    rank = "AEBR".index
    looser = [(rule, command, was, is_) for rule, letters in verdicts(verb)
              for command, was, is_ in zip(_commands(verb), _before()[rule], letters, strict=True)
              if rank(is_) < rank(was)]
    assert looser == []


@pytest.mark.parametrize("verb", CORPUS)
def test_without_the_other_readings_every_verdict_is_the_old_one(verb, monkeypatch):
    """The first of the two evaluations is that of the old commit, refusals included."""
    monkeypatch.setattr(interceptor_module, "readings", lambda intent, rules: [])
    now = dict(verdicts(verb))
    assert now == {rule: _before()[rule] for rule in now}


def test_every_line_of_the_fixture_is_compared():
    assert set(_before()) == {label for verb in CORPUS for label, _rule in _rules(verb)}


@pytest.mark.parametrize("verb", ["delete", "patch", "path run", "path debug"])
def test_the_final_verdict_is_the_stricter_of_the_two(verb):
    order = ["ALLOW", "ESCALATE", "BLOCK"]
    seen = set()
    for _label, rule in _rules(verb):
        gate = _gate(rule)
        for intents in map(_parse, _commands(verb)[::7]):
            for intent in intents or ():
                main, added = gate._decide(intent, NOW), gate._decide_readings(intent, NOW)
                both = (main.verdict, added.verdict if added else "ALLOW")
                assert gate.intercept(intent, NOW).verdict == max(both, key=order.index)
                seen.add(both)
    if verb == "delete":
        assert {("ALLOW", "BLOCK"), ("ALLOW", "ESCALATE"), ("BLOCK", "ESCALATE")} <= seen


REPRODUCTIONS = [  # rule kind and name, action, command: those the reviews found let through
    ("node*.example.com/*", "delete", "delete node.example.com a"),
    ("node*.example.com/*", "delete", "delete nodes.example.com a -n prod"),
    ("node*.example.com/*", "delete", "delete no.example.com a --all-namespaces"),
    ("*.example.com/*", "patch", "patch nodes.example.com a -p {}"),
    ("*.example.com/*", "edit", "edit NODES.example.com a -n prod"),
    ("*.example.com/*", "delete", "delete node/a nodes.example.com/a"),
    ("clusternode.example.com/a", "delete", "delete nodes.example.com a -n prod"),
    ("*.apps/a", "delete", "delete deployments --all -n prod"),
    ("*.apps/*", "delete", "delete deployments.app -l app=x -n prod"),
    ("*.v1.apps/*", "delete", "delete deployments.v1.apps a -n prod"),
    ("*.v13.apps/*", "delete", "delete deployments.v1.apps a -n prod"),
    ("*.v1beta13.apps/*", "delete", "delete deploy a -n prod"),
]


@pytest.mark.parametrize("pattern, action, command", REPRODUCTIONS)
def test_the_other_readings_alone_stop_what_the_reviews_found(
        pattern, action, command, monkeypatch):
    rule = _rule_on(pattern, action)
    assert _letter(_parse(command), _gate(rule).intercept) in "BE"
    # also when the first evaluation says ALLOW to everything it is asked
    decide = AegisInterceptor._decide
    monkeypatch.setattr(AegisInterceptor, "_decide", lambda self, intent, now=None: (
        decide(self, intent, now) if _is_reading(intent) else Decision("ALLOW")))
    assert _letter(_parse(command), _gate(rule).intercept) in "BE"


def _is_reading(intent):
    return "." in intent.resource.partition("/")[0]


def _rule_on(pattern, action):
    return Constraint.create(
        id="r", provider="kubernetes", resource_pattern=pattern, actions={action}, effect="BLOCK",
        constraint_class="deletion", principal="admin", source_ref="t", rule_text="r",
        scope={"namespace": "prod"}, source_timestamp="2026-09-28T00:00:00+00:00")


@pytest.mark.parametrize("pattern, action, command, verdict", [
    ("deployment/a", "delete", "delete deployments.app --all -n prod", "E"),
    ("deployment/a", "delete", "delete deploy.app -l app=x -n prod", "E"),
    ("node/*", "run", "run nodes.example.com --image=nginx", "E"),
    ("node/*", "debug", "debug nodes.example.com --image=nginx", "E"),
    ("*/*", "delete", "delete deployments.app a -l x=y -n dev", "R"),
    ("*/*", "delete", "delete nodes.example.com a -l x=y -n dev", "R"),
    ("*/*", "delete", "delete nodes.example.com a", "E"),
    ("*/*", "delete", "delete all.example.com a -n prod", "R"),
])
def test_what_the_reviews_found_looser_is_as_it_was(pattern, action, command, verdict):
    assert _letter(_parse(command), _gate(_rule_on(pattern, action)).intercept) == verdict


def test_when_both_evaluations_ask_the_decision_gives_both_reasons():
    rule = _rule_on("widget/a", "replace")
    (intent,) = _parse("replace --raw /apis/example.com/v1/nodes/a -f x.yaml")
    decision = _gate(rule).intercept(intent, NOW)
    assert decision.verdict == "ESCALATE"
    assert {note.partition(":")[0] for note in decision.notes} >= {
        "manifest-not-inspected", "target-unresolved"}


def test_only_the_intent_itself_is_recorded_and_only_when_allowed():
    from aegis_core.ledger import DecisionLedger

    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(_rule_on("*.apps/*", "delete"))
    gate = AegisInterceptor(store, ledger=DecisionLedger())
    for command, recorded in (("delete deploy a -n prod", 0), ("delete deploy a -n dev", 1),
                              ("delete nodes.example.com a -n dev", 2)):
        gate.intercept(_parse(command)[0], NOW)
        assert len(gate.ledger.records) == recorded, command
    assert [r.intent.resource for r in gate.ledger.records] == ["deployment/a", "node/a"]


if __name__ == "__main__":
    lines = [_digest(), *(f"{r} {v}" for verb in CORPUS for r, v in verdicts(verb))]
    FIXTURE.write_bytes(gzip.compress("\n".join(lines).encode(), 9, mtime=0))
    print(len(PATHS), "commands and subcommands", sum(len(x.split(" ")[-1]) for x in lines[1:]))
