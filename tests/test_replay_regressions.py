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
    assert "variables.*" in by_action["set-env"].params["unresolved_scope"]
    assert by_action["get"].resource == "secret/db"
    assert by_action["get"].metadata["namespace"] == "shop"


def test_set_env_list_resolve_reads_the_secrets_the_workload_names():
    intents = from_argv(shlex.split("kubectl set env deployment/api -n shop --list --resolve"))
    reads = {i.resource: i for i in intents if i.action == "get"}
    # --list reads the workload too (a get, not a change)
    assert set(reads) == {"deployment/api", "secret/*", "configmap/*"}
    assert all("resolved_at_runtime" in reads[r].params for r in ("secret/*", "configmap/*"))


def test_set_env_from_standard_input_leaves_the_variables_unknown():
    [intent] = from_argv(["kubectl", "set", "env", "deployment/api", "-n", "shop", "-"])
    assert "variables.*" in intent.params["unresolved_scope"]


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


@pytest.mark.parametrize("empty", [["--from="], ["--from", ""]])
def test_an_empty_from_is_an_omitted_from(empty):
    # kubectl's default for --from is the empty string: it imports nothing and reads nothing
    plain = ["kubectl", "set", "env", "deployment/app", "MODE=x"]
    with_flag = [*plain[:4], *empty, "MODE=x"]
    shape = [(i.resource, i.action, i.params) for i in from_argv(plain)]
    assert [(i.resource, i.action, i.params) for i in from_argv(with_flag)] == shape
    assert [i.action for i in from_argv(with_flag)] == ["set-env"]
    rule = _rule("deployment/*", ["set-env"], {"variables.MODE": "debug"})
    assert _verdict([rule], "kubectl set env deployment/app --from= MODE=x") == "ALLOW"
    assert _verdict([rule], "kubectl set env deployment/app --from= MODE=debug") == "BLOCK"
    assert _verdict([_rule("*", ["get"])], "kubectl set env deployment/app --from= MODE=x") \
        == "ALLOW"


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
    ["kubectl", "get", "pods", "&&", "kubectl", "delete", "node/w1"],
    ["kubectl", "get", "pods", "||", "kubectl", "delete", "node/w1"],
    ["kubectl", "get", "pods", "|", "sh"],
    ["kubectl", "get", "pods", "&"],
    ["kubectl", "get", "pods", "2>&1"],
    ["kubectl", "get", "pods", ">", "/tmp/out"],
    ["kubectl", "delete", "node/$(cat target)"],
    ["kubectl", "delete", "node/`cat target`"],
    ["kubectl", "describe", "pod", "-n", "shop",
     "$(kubectl get pods -n shop -l app=api -o jsonpath='{.items[0].metadata.name}')"],
    ["kubectl", "get", "pods", "<(kubectl", "delete", "node/w1)"],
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
    # an earlier return (manifest, --raw) must not skip the check
    "kubectl create nuke -f safe.yaml", "kubectl create nuke -k dir",
    "kubectl create nuke --raw /api/v1/namespaces/n/pods/x -f e.json",
    "kubectl create nuke/web -f safe.yaml", "kubectl create pod/web",
    "kubectl nuke -f safe.yaml", "kubectl rollout frob -f safe.yaml",
    "kubectl nuke --raw /api/v1/namespaces/n/pods/x", "kubectl create nuke --help",
    "kubectl nuke --help",
])
def test_an_unknown_kubectl_verb_is_refused(command):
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
    ("kubectl create -f safe.yaml", "create"),
    ("kubectl create --raw /api/v1/namespaces/n/pods -f pod.json", "create"),
    ("git svn info", "svn"),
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


def test_kubectl_create_plugin_with_a_manifest_is_refused_in_every_mode(capsys):
    """`kubectl create nuke -f safe.yaml` runs a kubectl-create-nuke plugin when one is on
    PATH: the manifest says nothing about what it does."""
    code, lines, err = _check(capsys, "command", ["kubectl create nuke -f safe.yaml"])
    assert code == 65 and not lines, err
    code, lines, err = _check(capsys, "argv", ["kubectl", "create", "nuke", "-f", "safe.yaml"])
    assert code == 65 and not lines, err
    code, lines, err = _check(capsys, "kubectl", ["kubectl", "create", "nuke", "-f",
                                                  "safe.yaml"])
    assert code == 65 and not lines, err


# --- review round 1 ---------------------------------------------------------------------------

SECRET_READ = _rule("secret/*", ["get"], cid="no-secret-reads")


@pytest.mark.parametrize("command", [
    "kubectl set env deploy/api -n prod --list --resolve --dry-run=client",
    "kubectl set env deploy/api -n prod --from=secret/db --dry-run=client",
    "kubectl set env deploy/api -n prod --from=secret/db --dry-run=server",
    "kubectl set env deploy/api -n prod --from=secret/db --dry-run",
])
def test_a_rehearsal_still_reads_the_secret(command):
    """kubectl fetches the --from object and resolves --list references whatever --dry-run
    decides about the patch: the read is real."""
    assert _verdict([SECRET_READ], command) == "BLOCK"
    reads = [i for i in from_argv(shlex.split(command)) if i.action == "get"]
    assert reads and not any(i.params.get("dry_run") for i in reads)


def test_a_rehearsed_set_env_itself_stays_a_rehearsal():
    rule = _rule("deployment/*", ["set-env"])
    assert _verdict([rule], "kubectl set env deploy/api -n prod A=b --dry-run=client") == "ALLOW"
    assert _verdict([rule], "kubectl set env deploy/api -n prod A=b") == "BLOCK"


@pytest.mark.parametrize("command", [
    "flux export source git app --with-credentials -n flux-system",
    "flux export source git --all --with-credentials -n flux-system",
])
def test_flux_export_with_credentials_reads_secrets(command):
    """flux export reads the objects from the cluster, and --with-credentials the secrets
    they name: neither is a rehearsal a read rule cannot see."""
    assert _verdict([SECRET_READ], command) == "BLOCK"
    assert not any(i.params.get("dry_run") for i in from_argv(shlex.split(command)))


def test_a_read_rule_holds_on_flux_export():
    rule = _rule("*", ["read"], provider="flux")
    assert _verdict([rule], "flux export source git app -n flux-system") == "BLOCK"
    assert _verdict([SECRET_READ], "flux export source git app -n flux-system") == "ALLOW"


@pytest.mark.parametrize("command,mode", [
    # kubectl keeps the first assignment of a name (updateEnv/findEnv), -e before the words
    ("kubectl set env deploy/api -n prod -e MODE=debug -e MODE=normal", "debug"),
    ("kubectl set env deploy/api -n prod MODE=debug MODE=normal", "debug"),
    ("kubectl set env deploy/api -n prod -e MODE=debug MODE=normal", "debug"),
    ("kubectl set env deploy/api -n prod -e MODE=normal MODE=debug", "normal"),
    ("kubectl set env deploy/api -n prod MODE=normal -e MODE=debug", "debug"),
])
def test_the_first_assignment_of_a_variable_counts(command, mode):
    [intent] = from_argv(shlex.split(command))
    assert intent.params["variables"]["MODE"] == mode
    rule = _rule("deployment/*", ["set-env"], {"variables.MODE": "debug"})
    assert _verdict([rule], command) == ("BLOCK" if mode == "debug" else "ALLOW")


@pytest.mark.parametrize("command", [
    # with standard input or --from, any variable may come from a source nobody read: a
    # rule on variables.* escalates, whatever the command line sets beside it
    "kubectl set env deploy/api -n prod MODE=debug -",
    "kubectl set env deploy/api -n prod MODE=normal -",
    "kubectl set env deploy/api -n prod - MODE=debug",
    "kubectl set env deploy/api -n prod -e - MODE=debug",
    "kubectl set env deploy/api -n prod --from=configmap/c MODE=debug",
    "kubectl set env deploy/api -n prod --from=configmap/c MODE=normal",
    "kubectl set env deploy/api -n prod --from=configmap/c OTHER=x",
])
def test_a_variables_rule_escalates_beside_an_unknown_source(command):
    rule = _rule("deployment/*", ["set-env"], {"variables.MODE": "debug"})
    assert _verdict([rule], command) == "ESCALATE"


@pytest.mark.parametrize("command", [
    "kubectl set env deploy/api -n prod MODE=debug -",
    "kubectl set env deploy/api -n prod --from=configmap/c MODE=debug",
])
def test_a_rule_that_does_not_look_at_variables_still_decides(command):
    assert _verdict([_rule("deployment/*", ["set-env"], {"namespace": "prod"})], command) \
        == "BLOCK"
    assert _verdict([_rule("deployment/*", ["set-env"], {"namespace": "dev"})], command) \
        == "ALLOW"


def test_the_prefix_is_on_every_assignment_and_not_on_removals():
    [intent] = from_argv(shlex.split(
        "kubectl set env deploy/api -n prod --prefix=APP_ MODE=debug -e LEVEL=1 OLD-"))
    assert intent.params["variables"] == {"APP_LEVEL": "1", "APP_MODE": "debug"}
    assert intent.params["variables_removed"] == ["OLD"]
    rule = _rule("deployment/*", ["set-env"], {"variables.APP_MODE": "debug"})
    assert _verdict([rule], "kubectl set env deploy/api -n prod --prefix=APP_ MODE=debug") \
        == "BLOCK"
    plain = _rule("deployment/*", ["set-env"], {"variables.MODE": "debug"})
    assert _verdict([plain], "kubectl set env deploy/api -n prod --prefix=APP_ MODE=debug") \
        == "ALLOW"


def test_a_prefixed_name_that_is_also_removed_is_not_set():
    [intent] = from_argv(shlex.split(
        "kubectl set env deploy/api -n prod --prefix=APP_ MODE=debug APP_MODE-"))
    assert intent.params["variables"] == {}
    assert intent.params["variables_removed"] == ["APP_MODE"]


@pytest.mark.parametrize("command", [
    "kubectl set env deploy/api -n prod MODE=debug MODE-",  # kubectl refuses both
    "kubectl set env deploy/api -n prod 1MODE=debug",  # not an environment variable name
    "kubectl set env deploy/api -n prod 'MO DE=debug'",
])
def test_set_env_words_kubectl_refuses_are_refused(command):
    with pytest.raises(ValueError):
        from_argv(shlex.split(command))


@pytest.mark.parametrize("alias,canonical", [
    ("gh cs list", "gh codespace list"),
    ("gh at verify x --owner o", "gh attestation verify x --owner o"),
    ("gh ext list", "gh extension list"),
    ("gh extensions list", "gh extension list"),
    ("gh rs list", "gh ruleset list"),
    ("gh skill list", "gh skills list"),
    ("gh agent list", "gh agent-task list"),
    ("gh agents list", "gh agent-task list"),
    ("gh agent-tasks list", "gh agent-task list"),
    ("gh a11y", "gh accessibility"),
])
def test_gh_command_aliases_are_their_command(alias, canonical):
    def shape(command):
        return [(i.resource, i.action, i.params.get("unknown_target"))
                for i in from_argv(shlex.split(command))]
    assert shape(alias) == shape(canonical)
    assert not any(target for _r, _a, target in shape(alias))


@pytest.mark.parametrize("command", [
    "git svn info", "git svn dcommit", "git sh-setup", "git subtree push --prefix d o main",
])
def test_git_commands_shipped_with_git_parse_as_git_commands(command):
    assert not any(i.params.get("unknown_target") for i in from_argv(shlex.split(command)))


@pytest.mark.parametrize("token", [
    "2<<", "2<<<", "2<>", "2>&-", "2<&-", "<<-", "2<<-", ">|", "2>|", "&>", "&>>", "<&",
    ">&", "<&-", ">&-", "{fd}>", "{fd}>&-", "10>&2", ";;", ";&", ";;&", "|&",
    "<(kubectl", ">(tee",
])
def test_every_redirection_or_control_operator_alone_is_a_usage_error(capsys, token):
    code, _lines, err = _check(capsys, "argv", ["kubectl", "get", "pods", token, "x"])
    assert code == 64, err


@pytest.mark.parametrize("command", [
    "git lfs pull", "git secrets --scan", "git co main", "git -c alias.x=push x origin main",
    "git x --dry-run", "gh frob x", "gh m 1", "gh extension exec nuke", "gh ext exec nuke",
    "gh extensions exec nuke --dry-run",
])
def test_an_unknown_git_or_gh_word_escalates(command):
    """Valid syntax, unknown behaviour (an alias, a git-<word> program, a gh extension):
    a human decides. Never an ordinary intent that a policy without a rule allows, and no
    rehearsal flag the extension may not even have makes it one."""
    intents = from_argv(shlex.split(command))
    assert intents and all(i.params.get("unknown_target") is True for i in intents)
    assert not any(i.params.get("dry_run") for i in intents)
    assert _verdict([], command) == "ESCALATE"


def test_a_rule_still_blocks_an_unknown_git_word():
    assert _verdict([_rule("history/*", ["*"], provider="git")], "git lfs push origin main") \
        == "BLOCK"
    assert _verdict([_rule("extension/*", ["*"], provider="github")], "gh frob x") == "BLOCK"


def test_unknown_git_and_gh_words_escalate_end_to_end(capsys):
    code, lines, _err = _check(capsys, "command", ["git lfs pull"])
    assert code == 2 and lines[0]["decision"]["verdict"] == "ESCALATE"
    code, lines, _err = _check(capsys, "argv", ["gh", "extension", "exec", "nuke"])
    assert code == 2 and lines[0]["decision"]["verdict"] == "ESCALATE"


# --- review round 2 ---------------------------------------------------------------------------


@pytest.mark.parametrize("command,verdict", [
    # whatever the command line sets, standard input or the config map may set SAFE_MODE
    # or a spelling the rule also matches (SAFE-MODE)
    ("kubectl set env deploy/api -n prod SAFE-MODE=normal -", "ESCALATE"),
    ("kubectl set env deploy/api -n prod --from=configmap/c SAFE-MODE=normal", "ESCALATE"),
    ("kubectl set env deploy/api -n prod --from=configmap/c safe_mode=debug", "ESCALATE"),
    ("kubectl set env deploy/api -n prod --from=configmap/c SAFE_MODE=debug", "ESCALATE"),
    ("kubectl set env deploy/api -n prod SAFE_MODE=normal -", "ESCALATE"),
    # without an unknown source the recorded values decide
    ("kubectl set env deploy/api -n prod SAFE_MODE=normal", "ALLOW"),
    ("kubectl set env deploy/api -n prod SAFE_MODE=debug", "BLOCK"),
])
def test_no_recorded_variable_is_known_beside_an_unknown_source(command, verdict):
    rule = _rule("deployment/*", ["set-env"], {"variables.SAFE_MODE": "debug"})
    assert _verdict([rule], command) == verdict


@pytest.mark.parametrize("command,key,verdict", [
    # helm --set beside a values file: the file may set the key, or a spelling or path the
    # rule also matches, so every set.* rule escalates
    ("helm upgrade r ./c -n prod -f v.yaml --set safe-mode=x", "set.safe_mode", "ESCALATE"),
    ("helm upgrade r ./c -n prod -f v.yaml --set safe_mode=x", "set.safe_mode", "ESCALATE"),
    ("helm upgrade r ./c -n prod -f v.yaml --set safe_mode=debug", "set.safe_mode",
     "ESCALATE"),
    ("helm upgrade r ./c -n prod -f v.yaml --set safe_mode=normal", "set.safe_mode",
     "ESCALATE"),
    ("helm upgrade r ./c -n prod -f v.yaml --set 'a\\.b=normal'", "set.a.b", "ESCALATE"),
    ("helm upgrade r ./c -n prod -f v.yaml --set safe=false", "set.safe", "ESCALATE"),
    ("helm upgrade r ./c -n prod --reuse-values --set safe_mode=x", "set.safe_mode",
     "ESCALATE"),
    # with no values file nor reused values, --set is all there is
    ("helm upgrade r ./c -n prod --reset-values --set safe_mode=debug", "set.safe_mode",
     "BLOCK"),
    ("helm install r ./c -n prod --set safe_mode=normal", "set.safe_mode", "ALLOW"),
])
def test_helm_set_rules_escalate_beside_a_values_file(command, key, verdict):
    expected = True if key == "set.safe" else "debug"
    rule = _rule("release/*", ["update", "create"], {key: expected}, provider="helm")
    assert _verdict([rule], command) == verdict


@pytest.mark.parametrize("argv", [
    # literal values with shell punctuation at an edge: the program gets them as they are
    ["kubectl", "get", "pods", "-n", "shop", "-o", "jsonpath={.metadata.name}|"],
    ["kubectl", "set", "env", "deploy/api", "-n", "shop", "MODE=debug&"],
    ["kubectl", "annotate", "pod", "web", "-n", "shop", "note=a;"],
    ["kubectl", "get", "pods", "-n", "shop", "-l", "app=web", "-o", "name", "--", "x;"],
    ["kubectl", "get", "pods", "-n", "shop", "-o",
     "jsonpath={.items[?(@.spec.replicas>(1))].metadata.name}"],
], ids=lambda a: " ".join(a)[:60])
def test_shell_punctuation_at_the_edge_of_an_argv_element_is_text(capsys, argv):
    code, lines, err = _check(capsys, "argv", argv)
    assert code != 64, err


def test_a_split_line_glued_to_a_word_is_one_kubectl_command(capsys):
    """argv mode assumes the caller runs the argv without a shell: `pods;` is a word, and
    the words after it are more arguments of the same kubectl get, not a second command."""
    for argv in (["kubectl", "get", "pods;", "kubectl", "delete", "node/w1"],
                 ["kubectl", "get", "pods", "X", "kubectl", "delete", "node/w1"]):
        intents = from_argv(argv)
        assert {i.action for i in intents} == {"get"}
        assert not any(i.action == "delete" for i in intents)
        code, lines, err = _check(capsys, "argv", argv)
        assert code == 0, err


@pytest.mark.parametrize("token", [
    "\n", "\n\n", " \n ", "\r\n", ";\n", " ; ", "\t&&\t", ";", "&", "&&", "|", "||", "|&",
    ";;", ";&", ";;&", "(", ")",
])
def test_every_standalone_control_operator_is_a_usage_error(capsys, token):
    code, _lines, err = _check(capsys, "argv", ["kubectl", "get", "pods", token, "kubectl",
                                                "delete", "node/w1"])
    assert code == 64, err


@pytest.mark.parametrize("token", ["!", "{", "}", "[[", "]]", "if", "then", "done"])
def test_reserved_words_alone_are_words(capsys, token):
    """Reserved words count only where a command starts: after a control operator (itself
    refused) or as argv[0] (not a CLI Aegis reads). Elsewhere bash passes them as words."""
    code, _lines, err = _check(capsys, "argv", ["kubectl", "get", "pods", "-n", "shop", token])
    assert code != 64, err


def test_resolve_without_list_reads_nothing():
    """kubectl resolves references only when it lists (set_env.go: o.Resolve inside o.List)."""
    command = "kubectl set env deploy/api -n prod MODE=normal --resolve --dry-run=client"
    assert not [i for i in from_argv(shlex.split(command)) if i.action == "get"]
    assert _verdict([SECRET_READ], command) == "ALLOW"
    listed = "kubectl set env deploy/api -n prod --list --resolve"
    assert _verdict([SECRET_READ], listed) == "BLOCK"


def test_from_with_local_reads_no_secret():
    """With --local kubectl builds --from from the files only (no ResourceTypeOrNameArgs)."""
    command = "kubectl set env deploy/api -n prod --local --from=secret/db -o yaml"
    reads = [i for i in from_argv(shlex.split(command)) if i.action == "get"]
    assert not reads


@pytest.mark.parametrize("command", [
    "git --exec-path=/tmp/x push origin main", "git --exec-path=/tmp/x status",
    "git --exec-path=/tmp/x push -n origin main", "git --exec-path=/tmp/x submodule update",
])
def test_git_with_an_exec_path_escalates(command):
    """git --exec-path=<dir> runs its programs (git-remote-https for a push, a non-builtin
    command, helpers) from <dir>: anything may run, so a human decides."""
    intents = from_argv(shlex.split(command))
    assert all(i.params.get("unknown_target") is True for i in intents)
    assert not any(i.params.get("dry_run") for i in intents)
    assert _verdict([], command) == "ESCALATE"


@pytest.mark.parametrize("command", [
    "GIT_EXEC_PATH=/tmp/x git push origin main", "GIT_EXEC_PATH=/tmp/x git push -n origin main",
    "env GIT_EXEC_PATH=/tmp/x git status",
])
def test_git_with_an_exec_path_from_the_environment_escalates(capsys, command):
    code, lines, err = _check(capsys, "command", [command])
    assert code == 2, err
    assert {x["decision"]["verdict"] for x in lines if "decision" in x} == {"ESCALATE"}


# --- review round 3 ---------------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "kubectl set env deploy/api -n prod --list",
    "kubectl set env deploy/api -n prod --list --resolve",
    # set_env.go: with --list the patches are computed to print, then RunEnv returns before
    # sending any: the assignments change nothing
    "kubectl set env deploy/api -n prod --list MODE=debug",
    "kubectl set env deploy/api -n prod --list --from=secret/db",
])
def test_set_env_list_is_a_read_of_the_workload(command):
    intents = from_argv(shlex.split(command))
    assert not [i for i in intents if i.action == "set-env"]
    assert ("deployment/api", "get") in {(i.resource, i.action) for i in intents}
    assert _verdict([_rule("deployment/*", ["set-env"])], command) == "ALLOW"
    assert _verdict([_rule("deployment/*", ["get"])], command) == "BLOCK"


def test_set_env_list_resolve_still_reads_secrets():
    command = "kubectl set env deploy/api -n prod --list --resolve"
    assert _verdict([SECRET_READ], command) == "BLOCK"
    assert _verdict([SECRET_READ], "kubectl set env deploy/api -n prod --list") == "ALLOW"


def test_set_env_list_false_is_a_change():
    command = "kubectl set env deploy/api -n prod --list=false MODE=debug"
    assert _verdict([_rule("deployment/*", ["set-env"])], command) == "BLOCK"
