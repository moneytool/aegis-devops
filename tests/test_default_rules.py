"""The example policy's default rules for infrastructure-breaking commands,
and the terraform/tofu destroy parser they rely on."""

import json

import pytest

from aegis_core.cli import main
from aegis_core.parser import from_argv, from_terraform_argv
from aegis_core.shell import intents_from_command
from aegis_core.signing import load_key

EXAMPLE_KEY = load_key("file:data/example-signing.key")


@pytest.fixture(autouse=True)
def _signing_key_in_env(monkeypatch):
    monkeypatch.setenv("AEGIS_SIGNING_KEY", EXAMPLE_KEY.hex())


def _verdicts(command, capsys):
    code = main(["check", "command", "--config-dir", "data", "--plan-constraints", "",
                 "--", command])
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]
    return code, [(ln["decision"]["verdict"], ln["decision"]["citations"]) for ln in lines]


@pytest.mark.parametrize(
    ("command", "rule", "verdict"),
    [
        ("terraform destroy -auto-approve", "block-terraform-destroy", "BLOCK"),
        ("tofu destroy", "block-terraform-destroy", "BLOCK"),
        ("terraform -chdir=infra apply -destroy", "block-terraform-destroy", "BLOCK"),
        ("pulumi destroy --yes", "block-pulumi-destroy", "BLOCK"),
        ("pulumi stack rm dev", "block-pulumi-destroy", "BLOCK"),
        ("kubectl delete namespace scratch --context kind-local", "block-namespace-delete",
         "BLOCK"),
        ("aws s3 rb s3://logs --force", "block-s3-bucket-delete", "BLOCK"),
        ("aws rds delete-db-instance --db-instance-identifier db1", "block-rds-delete",
         "BLOCK"),
        ("gcloud projects delete p1", "block-gcp-project-delete", "BLOCK"),
        ("az group delete -n rg1", "block-azure-resource-group-delete", "BLOCK"),
        ("argocd app delete app1", "escalate-argocd-app-delete", "ESCALATE"),
    ],
)
def test_default_rule_stops_destructive_command(command, rule, verdict, capsys):
    _code, verdicts = _verdicts(command, capsys)
    assert (verdict, [rule]) == verdicts[0]


@pytest.mark.parametrize(
    "command",
    [
        "terraform plan",
        "terraform apply",
        "tofu init",
        "pulumi preview",
        "kubectl get namespaces",
        "aws s3 ls s3://logs",
        "gcloud projects list",
        "az group list",
        "argocd app list",
    ],
)
def test_default_rules_leave_everyday_commands_alone(command, capsys):
    code, verdicts = _verdicts(command, capsys)
    assert code == 0
    assert all(v == "ALLOW" for v, _ in verdicts)


def test_terraform_argv_destroy_intent():
    [intent] = from_terraform_argv(["terraform", "destroy", "-auto-approve"])
    assert (intent.provider, intent.action, intent.resource) == (
        "terraform", "delete", "workspace/current")
    assert intent.params["auto_approve"] is True
    assert intent.metadata["tool"] == "terraform"


def test_tofu_apply_destroy_with_chdir():
    [intent] = from_terraform_argv(["tofu", "-chdir=envs/prod", "apply", "-destroy"])
    assert intent.resource == "workspace/envs/prod"
    assert intent.metadata["tool"] == "opentofu"


@pytest.mark.parametrize("argv", [["terraform", "plan"], ["terraform", "apply"],
                                  ["terraform"], ["tofu", "-version"]])
def test_terraform_argv_non_destroy_is_none(argv):
    assert from_terraform_argv(argv) is None


def test_from_argv_still_refuses_non_destroy_terraform():
    with pytest.raises(ValueError, match="plan"):
        from_argv(["terraform", "apply"])
    assert from_argv(["terraform", "destroy"])[0].action == "delete"


def test_shell_unwraps_launchers_around_terraform_destroy():
    intent, tool = intents_from_command("sudo env TF_LOG=1 terraform destroy")
    assert (intent.provider, intent.action) == ("terraform", "delete")
    assert (tool.provider, tool.resource, tool.action) == ("shell", "binary/terraform", "exec")


# --- apply with a saved plan (#90) ---------------------------------------------------


SAVED_PLAN = [
    "terraform apply plan.out",
    "terraform apply -auto-approve plan.out",
    "tofu apply plan.out",
    "tf apply plan.out",
    "terraform -chdir=infra apply plan.out",
    "tofu -chdir=infra apply -auto-approve plan.out",
    "terraform apply -no-color -input=false plan.out",
    "terraform apply -var x=y -var-file f.tfvars -target a.b plan.out",
    "terraform apply --state f plan.out",
    "terraform apply -lock-timeout 5s -parallelism 3 plan.out",
    "tofu apply -exclude a.b -json-into out.json plan.out",
    "terraform apply -- plan.out",
    "terraform apply -- -plan.out",
    "terraform apply ./*.tfplan",
    # terraform takes -no-color out first, so -var takes x=y; OpenTofu's -var may take -no-color
    "terraform apply -var -no-color x=y plan.out",
    "terraform apply -var -no-color x=y",
    # a flag in no table: the next word is its value or the plan
    "terraform apply -new-flag plan.out",
    "terraform apply -new-flag",
    # words the command line itself adds
    "TF_CLI_ARGS_apply=plan.out terraform apply",
    "TF_CLI_ARGS='-input=false plan.out' tofu apply",
    "export TF_CLI_ARGS_apply=plan.out; terraform apply",
    "TF_CLI_ARGS_apply='-var x' terraform apply y plan.out",
    "TF_CLI_ARGS='apply plan.out' terraform -chdir=infra",
    "TF_CLI_ARGS_apply='-var x=y;z' terraform apply",
    "sudo env TF_LOG=1 terraform apply plan.out",
    "bash -c 'terraform apply plan.out'",
    "terraform apply plan.out | tee apply.log",
    "terraform plan -out=plan.out && terraform apply plan.out",
]

STILL_ALLOWED = [
    "terraform apply",
    "terraform apply -auto-approve",
    "terraform apply -var x=y",
    "terraform apply -var x=y -var-file prod.tfvars -target a.b -state f",
    "terraform apply -var=x=y -new-flag=1",
    "terraform apply -no-color -compact-warnings -json -auto-approve",
    "terraform apply -help plan.out",
    "terraform apply -version",
    "terraform plan",
    "terraform plan -out=plan.out",
    "terraform plan -destroy -out plan.out",
    "terraform show plan.out",
    "tofu -chdir=infra apply -var x=y",
    "TF_CLI_ARGS_plan='-out plan.out' terraform apply",
    "TF_CLI_ARGS_apply='-var x=y' terraform apply",
    "TF_CLI_ARGS=-no-color terraform plan",
]


def _hook_decision(command, project):
    from aegis_core import hook

    return hook.decide(command, project / ".aegis").decision


@pytest.fixture
def starter(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["init", str(tmp_path / ".aegis")]) == 0
    capsys.readouterr()
    return tmp_path


def _check(command, capsys):
    code = main(["check", "command", "--", command])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("command", SAVED_PLAN)
def test_a_saved_plan_apply_asks(command, starter, capsys):
    code, out = _check(command, capsys)
    assert code == 2, out
    assert "block-terraform-destroy" in out  # the rule the plan may be about is named
    assert _hook_decision(command, starter) == "ask"


@pytest.mark.parametrize("command", STILL_ALLOWED)
def test_other_terraform_commands_keep_their_verdict(command, starter, capsys):
    code, out = _check(command, capsys)
    assert code == 0, out
    assert _hook_decision(command, starter) == "allow"


@pytest.mark.parametrize("command", [
    "terraform apply -destroy",
    "terraform apply -destroy plan.out",
    "tofu -chdir=infra apply -destroy=true -auto-approve",
    "terraform apply -var -- -destroy",
    "TF_CLI_ARGS_apply=-destroy terraform apply",
    "export TF_CLI_ARGS=-destroy; tofu apply -auto-approve",
    "TF_CLI_ARGS=destroy terraform",
])
def test_apply_destroy_still_blocks(command, starter, capsys):
    code, out = _check(command, capsys)
    assert code == 3, out
    assert _hook_decision(command, starter) == "deny"


def test_saved_plan_intent():
    [intent] = from_terraform_argv(["terraform", "-chdir=infra/", "apply", "plan.out"])
    assert (intent.provider, intent.action, intent.resource) == (
        "terraform", "apply", "workspace/infra")
    assert intent.params["plan_file"] == "plan.out"
    assert intent.params["unknown_target"] is True
    [unsure] = from_terraform_argv(["terraform", "apply", "-new-flag", "plan.out"])
    assert "plan_file" not in unsure.params and unsure.params["unknown_target"] is True
    assert [i.provider for i in from_argv(["tofu", "apply", "p"])] == ["terraform", "shell"]


@pytest.mark.parametrize("tool", ["terraform", "tofu"])
@pytest.mark.parametrize("words,action,auto_approve", [
    ("-backup -destroy plan.out", "apply", False),  # a file named -destroy
    ("-state -auto-approve plan.out", "apply", False),
    ("-backup -destroy -auto-approve plan.out", "apply", True),
    ("-destroy=false plan.out", "apply", False),
    ("-destroy plan.out", "delete", False),
    ("-new-flag x -destroy", "delete", False),
    # the tools differ on whether -var takes -no-color or -destroy
    ("-var -no-color -destroy plan.out", "delete", False),
])
def test_a_saved_plan_asks_with_no_rule_at_all(tool, words, action, auto_approve):
    from datetime import UTC, datetime

    from aegis_core.interceptor import AegisInterceptor
    from aegis_core.store import ConstraintStore

    intent, shell = intents_from_command(f"{tool} apply {words}")
    assert (intent.action, intent.params["auto_approve"]) == (action, auto_approve)
    interceptor = AegisInterceptor(ConstraintStore())
    now = datetime(2026, 12, 15, tzinfo=UTC)
    assert interceptor.intercept(intent, now).verdict == "ESCALATE"
    assert interceptor.intercept(shell, now).verdict == "ALLOW"


@pytest.mark.parametrize("tool", ["terraform", "tofu"])
def test_a_flag_taken_as_a_value_is_not_on(tool):
    assert from_terraform_argv([tool, "apply", "-backup", "-destroy"]) is None
    [destroy] = from_terraform_argv([tool, "destroy", "-state", "-auto-approve"])
    assert (destroy.action, destroy.params["auto_approve"]) == ("delete", False)


@pytest.fixture
def no_terraform(starter):
    """The starter policy with one rule instead: no terraform or tofu at all."""
    import yaml

    from aegis_core.provenance import compute_provenance_hash
    from aegis_core.signing import sign_file, sign_tree

    config = starter / ".aegis"
    rules = []
    principals = config / "sources" / "PRINCIPALS.yaml"
    for tool in ("terraform", "tofu"):
        rule = dict(provider="shell", resource_pattern=f"binary/{tool}", actions=["exec"],
                    scope={}, time_window=None, effect="BLOCK", constraint_class="deletion",
                    principal="admin", source_ref=f"git-no-{tool}",
                    source_timestamp="2026-03-18T10:00:00+00:00", rule_text=f"No {tool}.")
        rules.append({"id": f"no-{tool}", **rule,
                      "provenance_hash": compute_provenance_hash(**rule)})
        (config / "sources" / f"git-no-{tool}.json").write_text(json.dumps(rule))
        principals.write_text(principals.read_text().replace(
            "principals:\n", f"principals:\n  git-no-{tool}: admin\n", 1))
    (config / "constraints.yaml").write_text(yaml.safe_dump({"constraints": rules}))
    for old in (config / "sources").glob("*.sig"):
        old.unlink()
    sign_tree(config / "sources", EXAMPLE_KEY)
    sign_file(config / "constraints.yaml", EXAMPLE_KEY)
    return starter


@pytest.mark.parametrize("command", [
    "terraform apply plan.out", "tofu -chdir=infra apply plan.out", "terraform apply",
    "terraform plan", "terraform destroy", "tofu apply -destroy",
    "TF_CLI_ARGS_apply=plan.out terraform apply",
])
def test_a_rule_on_the_whole_tool_blocks_every_command(command, no_terraform, capsys):
    code, out = _check(command, capsys)
    assert code == 3, out
    assert _hook_decision(command, no_terraform) == "deny"


def test_check_argv_judges_a_saved_plan_apply(no_terraform, capsys):
    assert main(["check", "argv", "--", "terraform", "apply", "plan.out"]) == 3


def test_plan_json_intents_are_not_caught_by_the_workspace_rule(capsys):
    # the workspace/* rule is for argv destroys only; a plan deleting one
    # resource is judged by the plan rules, not by block-terraform-destroy
    from aegis_core.parser import from_terraform_plan

    plan = {"resource_changes": [{"address": "aws_s3_bucket.b", "type": "aws_s3_bucket",
                                  "name": "b", "change": {"actions": ["delete"]}}]}
    [intent] = from_terraform_plan(plan)
    assert not intent.resource.startswith("workspace/")


def test_forged_sources_differ_from_sources_in_one_file_only():
    """data/sources-forged/ is data/sources/ with jira-1001.json edited, for
    the --sources demo. Any other difference (a source missing after new
    rules were added) quarantines more rules and breaks the demo."""
    from pathlib import Path

    real, forged = Path("data/sources"), Path("data/sources-forged")
    names = {p.name for p in real.iterdir()} | {p.name for p in forged.iterdir()}
    differing = sorted(
        n for n in names - {"AEGIS-MANIFEST.sig"}
        if not (real / n).exists() or not (forged / n).exists()
        or (real / n).read_bytes() != (forged / n).read_bytes()
    )
    assert differing == ["jira-1001.json"]


@pytest.mark.parametrize("command, target", [
    ("kubectl --as admin get pods", "user/admin"),
    ("kubectl get pods --as-group=system:masters", "group/system:masters"),
    ("kubectl delete pod/x --as-uid=0", "uid/0"),
])
def test_kubectl_impersonation_is_blocked(command, target, capsys):
    code, verdicts = _verdicts(command, capsys)
    assert ("BLOCK", ["block-kubectl-impersonation"]) in verdicts
    assert code == 3
    assert ("impersonate", target) in [
        (i.action, i.resource) for i in intents_from_command(command)]


def test_kubectl_without_impersonation_is_unaffected(capsys):
    code, verdicts = _verdicts("kubectl get pods", capsys)
    assert code == 0
    assert all(v == "ALLOW" for v, _ in verdicts)


@pytest.mark.parametrize("command", [
    "kubectl --as admin rollout restart deploy/web",
    "kubectl --as=admin rollout restart deploy/web",
    "kubectl --as=admin set image deploy/web app=x:2",
    "kubectl rollout --as admin restart deploy/web",
    "kubectl rollout --as=admin restart deploy/web",
    "kubectl set --as=admin image deploy/web app=x:2",
])
def test_impersonation_before_a_subcommand_verb_is_blocked(command, capsys):
    code, verdicts = _verdicts(command, capsys)
    assert ("BLOCK", ["block-kubectl-impersonation"]) in verdicts
    assert code == 3
