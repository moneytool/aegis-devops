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


# --- 1. kubectl set resources / set env ------------------------------------------------------


def test_set_resources_is_an_update_of_the_named_workload():
    [intent] = from_argv(shlex.split(
        "kubectl set resources deployment/worker -n shop --limits=memory=128Mi"))
    assert (intent.resource, intent.action, intent.provider) == (
        "deployment/worker", "set-resources", "kubernetes")
    assert intent.metadata["namespace"] == "shop"
    assert intent.params["limits"] == {"memory": "128Mi"}


def test_set_resources_reads_type_name_containers_and_every_quantity():
    [intent] = from_argv(shlex.split(
        "kubectl set resources deployment worker -n shop -c worker "
        "--limits=cpu=200m,memory=512Mi --requests memory=256Mi"))
    assert intent.resource == "deployment/worker"
    assert intent.params["containers"] == "worker"
    assert intent.params["limits"] == {"cpu": "200m", "memory": "512Mi"}
    assert intent.params["requests"] == {"memory": "256Mi"}


def test_set_env_is_an_update_with_its_variables():
    [intent] = from_argv(shlex.split("kubectl set env deployment/api -n shop MODE=normal"))
    assert (intent.resource, intent.action) == ("deployment/api", "set-env")
    assert intent.metadata["namespace"] == "shop"
    assert intent.params["variables"] == {"MODE": "normal"}


def test_set_env_reads_dash_e_pairs_and_removals():
    [intent] = from_argv(shlex.split(
        "kubectl set env deployment/api -n shop -e DB_POOL=10 MODE=normal OLD-"))
    assert intent.params["variables"] == {"DB_POOL": "10", "MODE": "normal"}
    assert intent.params["variables_removed"] == ["OLD"]


def test_set_env_from_a_secret_reads_it_and_leaves_the_variables_unknown():
    intents = from_argv(shlex.split(
        "kubectl set env deployment/api -n shop --from=secret/db --prefix=DB_"))
    by_action = {i.action: i for i in intents}
    assert by_action["set-env"].resource == "deployment/api"
    assert {"variables", "variables.*"} <= set(by_action["set-env"].params["unresolved_scope"])
    assert by_action["get"].resource == "secret/db"
    assert by_action["get"].metadata["namespace"] == "shop"


def test_set_env_list_resolve_reads_the_secrets_the_workload_names():
    intents = from_argv(shlex.split("kubectl set env deployment/api -n shop --list --resolve"))
    reads = {i.resource: i for i in intents if i.action == "get"}
    assert set(reads) == {"secret/*", "configmap/*"}
    assert all("resolved_at_runtime" in i.params for i in reads.values())


def test_set_env_from_standard_input_leaves_the_variables_unknown():
    [intent] = from_argv(["kubectl", "set", "env", "deployment/api", "-n", "shop", "-"])
    assert "variables" in intent.params["unresolved_scope"]


@pytest.mark.parametrize("command", [
    "kubectl set selector service/web app=web",
    "kubectl set serviceaccount deployment/web builder",
    "kubectl set subject rolebinding/admin --user=agent",
    "kubectl set frob deployment/web",
    "kubectl set resources deployment/worker --limits=memory",
    "kubectl set resources deployment/worker --limits=memory=1Gi=2",
    "kubectl set env deployment/api MODE=x deployment/other",
    "kubectl set env deployment/api --env=MODE",
])
def test_other_set_commands_and_malformed_ones_are_still_refused(command):
    with pytest.raises(ValueError):
        from_argv(shlex.split(command))


@pytest.mark.parametrize("command,verdict", [
    # a rule on every action in a namespace now decides these commands
    ("kubectl set resources deployment/worker -n prod --limits=memory=128Mi", "BLOCK"),
    ("kubectl set env deployment/api -n prod MODE=normal", "BLOCK"),
    ("kubectl set resources deployment/worker -n shop --limits=memory=128Mi", "ALLOW"),
    ("kubectl set env deployment/api -n shop MODE=normal", "ALLOW"),
])
def test_a_namespace_rule_on_updates_decides_set_commands(command, verdict):
    rule = _rule("deployment/*", ["*"], {"namespace": "prod"})
    assert _verdict([rule], command) == verdict


@pytest.mark.parametrize("command,verdict", [
    ("kubectl set resources deployment/worker -n shop --limits=memory=128Mi", "BLOCK"),
    ("kubectl set resources deployment/worker -n shop --limits=cpu=1,memory=128Mi", "BLOCK"),
    ("kubectl set resources deployment/worker -n shop --limits=memory=512Mi", "ALLOW"),
    ("kubectl set resources deployment/worker -n shop --requests=memory=128Mi", "ALLOW"),
])
def test_a_limit_value_is_a_scope_a_rule_can_name(command, verdict):
    """An exact (or glob) value, as written: there is no numeric comparison."""
    rule = _rule("deployment/*", ["set-resources"], {"limits.memory": "128Mi"})
    assert _verdict([rule], command) == verdict


def test_a_variable_is_a_scope_a_rule_can_name():
    rule = _rule("deployment/*", ["set-env"], {"variables.MODE": "debug"})
    assert _verdict([rule], "kubectl set env deployment/api -n shop MODE=debug") == "BLOCK"
    assert _verdict([rule], "kubectl set env deployment/api -n shop MODE=normal") == "ALLOW"
    # --from adds variables only kubectl knows: the rule cannot be dismissed
    assert _verdict([rule], "kubectl set env deployment/api -n shop --from=secret/x") \
        == "ESCALATE"


def test_a_rule_on_reading_secrets_holds_on_set_env_from():
    rule = _rule("secret/*", ["get"])
    assert _verdict([rule], "kubectl set env deployment/api -n shop --from=secret/db") \
        == "BLOCK"
    assert _verdict([rule], "kubectl set env deployment/api -n shop --list --resolve") \
        == "BLOCK"
    assert _verdict([rule], "kubectl set env deployment/api -n shop MODE=x") == "ALLOW"


def test_set_resources_is_checked_end_to_end(capsys):
    code, lines, err = _check(capsys, "command", [
        "kubectl set resources deployment/worker -n shop --limits=memory=128Mi"])
    assert code == 0, err
    assert lines[0]["intent"]["action"] == "set-resources"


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


# --- 3. unknown verbs fail closed ------------------------------------------------------------


@pytest.mark.parametrize("command", [
    # from the replay
    "kubectl rollback undo deployment/web -n prod",
    "kubectl rename deployment web web2 -n shop",
    "kubectl configmap delete api-config -n shop",
    "kubectl Patch deployment web -n shop --patch {}",
    # plugins and aliases
    "kubectl ctx prod", "kubectl krew install neat", "kubectl -n prod nuke deployment/web",
    "kubectl --context prod frob", "kubectl create nuke web", "kubectl rollout frob deploy/web",
    "git co main", "git lfs push origin main", "git -c alias.x=push x origin main",
    "gh m 1", "gh frob x",
])
def test_an_unknown_verb_is_refused(command):
    with pytest.raises(ValueError):
        from_argv(shlex.split(command))


def test_kubectl_rollback_is_refused_end_to_end(capsys):
    code, lines, err = _check(capsys, "command", ["kubectl rollback undo deployment/web -n prod"])
    assert code == 65 and not lines
    assert "kubectl-rollback plugin" in err
    code, lines, err = _check(capsys, "argv", ["kubectl", "rollback", "undo", "deployment/web",
                                               "-n", "prod"])
    assert code == 65 and not lines


@pytest.mark.parametrize("command,action", [
    ("kubectl get pods -n shop", "get"),
    ("kubectl describe deployment web -n shop", "describe"),
    ("kubectl logs deploy/web -n shop", "logs"),
    ("kubectl top pod -n shop", "top"),
    ("kubectl explain pods", "explain"),
    ("kubectl rollout status deployment/web -n shop", "rollout-status"),
    ("kubectl rollout undo deployment/web -n shop", "rollout-undo"),
    ("kubectl create deployment web --image=nginx -n shop", "create"),
    ("kubectl config view", "config"),
    ("kubectl wait --for=condition=ready pod/web -n shop", "wait"),
    ("git status", "read"),
    ("git commit -m x", "commit"),
    ("git filter-repo --path x", "rewrite"),
    ("gh pr view 1", "read"),
    ("gh skills list", "list"),
])
def test_known_commands_still_parse(command, action):
    assert action in {i.action for i in from_argv(shlex.split(command))}


@pytest.mark.parametrize("command", [
    "kubectl --help", "kubectl version --client", "kubectl get --help", "git --version",
    "gh --version",
])
def test_help_and_version_probes_still_read(command):
    [intent] = from_argv(shlex.split(command))
    assert intent.action == "read" and intent.params.get("informational")
