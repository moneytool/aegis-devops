"""The client's verdict on a kubectl command never becomes looser than it was in commit 5cd6881:
what was blocked or asked there is not allowed now, over a generated corpus of rules and commands.

``fixtures/client_verdicts_5cd6881.txt`` has the verdicts of that commit, one line for each rule
and verb. To write it for another commit, run this file with the ``src`` of that commit first on
the path: ``PYTHONPATH=<checkout>/src python tests/test_client_never_looser.py``."""

import datetime as dt
from pathlib import Path

import pytest

from aegis_core.interceptor import AegisInterceptor
from aegis_core.parser import from_kubectl_multi
from aegis_core.store import Constraint, ConstraintStore

FIXTURE = Path(__file__).parent / "fixtures" / "client_verdicts_5cd6881.txt"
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


def _commands(verb):
    if verb in FILES:
        return [f"{verb} {rest}{space}" for rest in FILES[verb] for space in SPACES]
    words = WORDS if verb == "delete" else FEW
    commands = [f"{verb} {form.format(w=word)}{VERBS[verb].format()}{space}"
                for word in words for form in FORMS for space in SPACES]
    return commands + (OTHERS if verb == "delete" else [])


def _rules(verb):
    for head in HEADS:
        for name in ("*", "a"):
            for scope in ({}, {"namespace": "prod"}):
                yield f"{verb} {head}/{name} {scope.get('namespace', '-')}", Constraint.create(
                    id="r", provider="kubernetes", resource_pattern=f"{head}/{name}",
                    actions={verb}, effect="BLOCK", constraint_class="deletion",
                    principal="admin", source_ref="t", rule_text="r", scope=scope,
                    source_timestamp="2026-09-28T00:00:00+00:00")


def _parse(command):
    try:
        return from_kubectl_multi(["kubectl", *command.split()])
    except ValueError:
        return None


def verdicts(verb):
    """``(rule, a letter for each command)``: Block, Escalate, Allow, or Refused by the parser."""
    parsed = [_parse(command) for command in _commands(verb)]
    for label, rule in _rules(verb):
        store = ConstraintStore(authority_map={"admin": {"deletion"}})
        store.add_constraint(rule)
        gate = AegisInterceptor(store)
        out = []
        for intents in parsed:
            said = {gate.intercept(i, now=NOW).verdict for i in intents or ()}
            out.append("R" if intents is None else "B" if "BLOCK" in said
                       else "E" if "ESCALATE" in said else "A")
        yield label, "".join(out)


@pytest.mark.parametrize("verb", VERBS)
def test_nothing_blocked_or_asked_before_is_allowed_now(verb):
    before = dict(line.rsplit(" ", 1) for line in FIXTURE.read_text().splitlines()
                  if line.startswith(f"{verb} "))
    now = dict(verdicts(verb))
    assert before.keys() == now.keys()
    commands = _commands(verb)
    assert {len(v) for v in before.values()} == {len(commands)}
    looser = [(rule, command, was, is_) for rule, letters in now.items()
              for command, was, is_ in zip(commands, before[rule], letters, strict=True)
              if is_ == "A" and was != "A"]
    assert looser == []


if __name__ == "__main__":
    FIXTURE.write_text("".join(f"{rule} {letters}\n" for verb in VERBS
                               for rule, letters in verdicts(verb)))
