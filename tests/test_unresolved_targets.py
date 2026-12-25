"""Commands whose target only the tool knows when it runs, which the client used to allow:
a deletion of namespaces it does not name, and an aws target read from a file."""

import json

import pytest
from test_kubectl_namespace_and_manifests import _decide_resolved
from test_parser_flag_reading import _rule, _verdict

from aegis_core.parser import (
    _AWS_SINGLE_ID_FLAGS,
    _AWS_TARGET_FLAGS,
    _aws_command_table,
    _singularize,
    from_argv,
)
from aegis_core.store import _pattern_may_match_between

IN_PROD = _rule("kubernetes", "*/*", ["delete"], {"namespace": "prod"})
WHERE = " --region r --profile p"


# --- the reported commands ------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "kubectl delete ns --all",
    "kubectl delete ns -l a=b",
    "kubectl --context c --cluster c --user u delete ns -l a=b",
])
def test_reported_namespace_deletions_ask(command):
    assert _verdict([IN_PROD], command) == "ESCALATE"


@pytest.mark.parametrize("resource,action,command", [
    ("s3/object/b/k", "delete", "aws s3api delete-object --cli-input-json file://x"),
    ("s3/bucket/b", "delete", "aws s3api delete-bucket --bucket file://b"),
    ("autoscaling/auto-scaling-group/g", "scale", "aws autoscaling set-desired-capacity "
     "--auto-scaling-group-name file://n --desired-capacity 0"),
])
def test_reported_aws_file_targets_ask(resource, action, command):
    assert _verdict([_rule("aws", resource, [action])], command + WHERE) == "ESCALATE"


# --- kubectl --------------------------------------------------------------------------------


@pytest.mark.parametrize("command,verdict", [
    # a namespace the command does not name
    ("delete namespaces --all", "ESCALATE"),
    ("delete NS --all", "ESCALATE"),
    ("delete namespaces.v1. --all", "ESCALATE"),
    ("delete ns --all -A", "ESCALATE"),
    ("delete ns --field-selector metadata.name=prod", "ESCALATE"),
    ("delete ns,pods -l a=b -n staging", "ESCALATE"),
    ("delete --raw /api/v1/namespaces", "ESCALATE"),
    ("apply --prune --all --prune-allowlist=core/v1/Namespace -f f.yaml", "ESCALATE"),
    # -n does not choose the namespace a Namespace deletion reaches
    ("-n staging delete ns --all", "ESCALATE"),
    ("-n staging delete -f f.yaml", "ESCALATE"),
    ("-n staging delete -f -", "ESCALATE"),
    ("-n staging delete -k d", "ESCALATE"),
    ("delete -f f.yaml", "ESCALATE"),
    # decided as before
    ("-n prod delete ns --all", "BLOCK"),
    ("-n prod delete -f f.yaml", "BLOCK"),
    ("delete ns prod", "BLOCK"),
    ("delete namespaces prod", "BLOCK"),
    ("delete namespace/prod", "BLOCK"),
    ("delete ns a prod", "BLOCK"),
    ("delete --raw /api/v1/namespaces/prod", "BLOCK"),
    # not about the namespace, or not a deletion
    ("delete ns a b", "ALLOW"),
    ("delete ns staging", "ALLOW"),
    ("delete ns --all --dry-run=client", "ALLOW"),
    ("get ns", "ALLOW"),
    ("label ns --all a=b", "ALLOW"),
    ("delete nodes --all", "ALLOW"),
    ("delete pv -l a=b", "ALLOW"),
    ("-n staging delete pods --all", "ALLOW"),
    ("-n staging delete all --all", "ALLOW"),
    ("-n staging apply -f f.yaml", "ALLOW"),
    ("-n staging replace -f f.yaml", "ALLOW"),
])
def test_a_namespace_scoped_rule_and_namespace_deletions(command, verdict):
    assert _verdict([IN_PROD], f"kubectl {command}") == verdict


@pytest.mark.parametrize("rule", [
    _rule("kubernetes", "pod/*", ["delete"], {"namespace": "prod"}),
    _rule("kubernetes", "deployment/web", ["delete"], {"namespace": "prod"}),
    _rule("kubernetes", "*/*", ["scale"], {"namespace": "prod"}),
    _rule("kubernetes", "node/*", ["delete"]),
])
def test_a_rule_a_named_namespace_deletion_does_not_meet_stays_quiet(rule):
    for command in ("delete ns prod", "delete ns --all", "-n staging delete ns -l a=b"):
        assert _verdict([rule], f"kubectl {command}") == "ALLOW"


@pytest.mark.parametrize("command", [
    "delete ns --all",
    "delete --raw /api/v1/namespaces",
    "apply --prune --all --prune-allowlist=apps/v1/Deployment -f f.yaml",
])
def test_the_context_namespace_does_not_settle_which_are_deleted(tmp_path, command):
    """--resolve-current-context fills a missing -n, which is not what these leave open."""
    config = tmp_path / "config"
    config.write_text(json.dumps({"current-context": "dev", "contexts": [
        {"name": "dev", "context": {"cluster": "c", "namespace": "dev", "user": "u"}}]}))
    out = _decide_resolved([IN_PROD], f"kubectl {command}".split(),
                           {"KUBECONFIG": str(config)}, tmp_path)
    assert "namespace-unresolved: r" in {n for decision, _ in out for n in decision.notes}


# --- aws ------------------------------------------------------------------------------------


@pytest.mark.parametrize("resource,action,command,verdict", [
    # s3api: the bucket, the key or both in a file
    ("s3/object/b/k", "delete", "s3api delete-object --cli-input-yaml fileb://x", "ESCALATE"),
    ("s3/object/b/*", "delete", "s3api delete-object --cli-input-json file://x", "ESCALATE"),
    ("s3/object/*", "delete", "s3api delete-object --cli-input-json file://x", "BLOCK"),
    ("s3/object/b/k", "delete", "s3api delete-objects --cli-input-json file://x", "ESCALATE"),
    ("s3/object/b/k", "delete", "s3api delete-object --bucket b --key file://k", "ESCALATE"),
    ("s3/object/b/k", "delete", "s3api delete-object --bucket file://b --key k", "ESCALATE"),
    ("s3/object/b/k", "delete", "s3api delete-object --key k --cli-input-json file://x",
     "ESCALATE"),
    ("s3/object/b/k", "abort", "s3api abort-multipart-upload --bucket b --upload-id u "
     "--cli-input-json file://x", "ESCALATE"),
    ("s3/bucket/b", "abort", "s3api abort-multipart-upload --bucket b --upload-id u "
     "--cli-input-json file://x", "BLOCK"),
    ("s3/bucket/b", "delete", "s3api delete-bucket --buck fileb://b", "ESCALATE"),
    ("s3/bucket/*", "delete", "s3api delete-bucket --bucket file://b", "BLOCK"),
    # what is known still counts
    ("s3/object/b/k", "delete", "s3api delete-object --bucket c --key file://k", "ALLOW"),
    ("s3/object/b/k", "delete", "s3api delete-object --bucket c --cli-input-json file://x",
     "ALLOW"),
    ("s3/object/b/k", "delete", "s3api delete-object --bucket file://b --key z", "ALLOW"),
    ("s3/object/b/dir/k", "delete", "s3api delete-object --bucket file://b --key k", "ALLOW"),
    ("s3/bucket/b", "put", "s3api put-bucket-policy --bucket c --policy file://p", "ALLOW"),
    ("s3/bucket/b", "put", "s3api put-bucket-policy --bucket b --policy file://p", "BLOCK"),
    # s3control
    ("s3/access-point/a", "delete", "s3control delete-access-point --account-id 1 "
     "--name file://a", "ESCALATE"),
    ("s3/access-point/a", "create", "s3control create-access-point --bucket b "
     "--cli-input-json file://a", "ESCALATE"),
    ("s3/access-point/a", "create", "s3control create-access-point --bucket b --name c "
     "--cli-input-json file://a", "ALLOW"),
    # the target's own flag may be in the input beside a parent's
    ("eks/nodegroup/n", "delete", "eks delete-nodegroup --cluster-name c "
     "--cli-input-json file://x", "ESCALATE"),
    ("eks/nodegroup/n", "delete", "eks delete-nodegroup --cluster-name c --nodegroup-name m "
     "--cli-input-json file://x", "ALLOW"),
    ("ecs/service/s", "update", "ecs update-service --cluster c --cli-input-json file://x",
     "ESCALATE"),
    ("autoscaling/instance/i-1", "detach", "autoscaling detach-instances "
     "--auto-scaling-group-name g --cli-input-json file://x", "ESCALATE"),
    ("iam/user-to-group/admins", "update", "iam add-user-to-group --user-name u "
     "--cli-input-json file://x", "ESCALATE"),
    # a name on the command line overrides the input
    ("autoscaling/auto-scaling-group/g", "scale", "autoscaling set-desired-capacity "
     "--auto-scaling-group-name h --cli-input-json file://x", "ALLOW"),
    ("autoscaling/auto-scaling-group/g", "create", "autoscaling create-auto-scaling-group "
     "--auto-scaling-group-name h --cli-input-json file://x", "ALLOW"),
    ("ec2/instance/i-1", "delete", "ec2 terminate-instances --instance-ids i-2 "
     "--cli-input-json file://x", "ALLOW"),
    # aws-cli 2 reads only file:// and fileb://: a URL is the value itself
    ("sqs/queue/https://sqs.r.amazonaws.com/1/q", "delete",
     "sqs delete-queue --queue-url https://sqs.r.amazonaws.com/1/q", "BLOCK"),
    ("sqs/queue/https://sqs.r.amazonaws.com/1/q", "delete",
     "sqs delete-queue --queue-url https://sqs.r.amazonaws.com/1/other", "ALLOW"),
    ("rds/db-instance/d", "delete", "rds delete-db-instance --db-instance-identifier "
     "http://d", "ALLOW"),
    # an input under an abbreviated name is never read by aws
    ("s3/bucket/b", "delete", "s3api delete-bucket --bucket c --cli-input-js file://x",
     "ALLOW"),
])
def test_aws_targets_in_a_file(resource, action, command, verdict):
    assert _verdict([_rule("aws", resource, [action])], f"aws {command}{WHERE}") == verdict


NODEGROUP = "eks delete-nodegroup --cluster-name"


@pytest.mark.parametrize("resource,action,scope,command,verdict", [
    # a parent the command line gives is known, whatever the input file says
    ("eks/nodegroup/n", "delete", {"cluster-name": "prod"},
     f"{NODEGROUP} staging --cli-input-json file://x", "ALLOW"),
    ("eks/nodegroup/n", "delete", {"cluster-name": "prod"},
     f"{NODEGROUP} prod --cli-input-json file://x", "ESCALATE"),
    ("eks/nodegroup/n", "delete", {"cluster-name": "prod"},
     f"{NODEGROUP} prod --nodegroup-name n --cli-input-json file://x", "BLOCK"),
    ("eks/nodegroup/n", "delete", {"cluster-name": "prod"},
     f"{NODEGROUP} staging --nodegroup-name n --cli-input-json file://x", "ALLOW"),
    ("eks/nodegroup/n", "delete", {"cluster-name": "prod"},
     f"{NODEGROUP} file://c --nodegroup-name n", "ESCALATE"),
    ("eks/nodegroup/n", "delete", {"cluster-name": "prod"},
     "eks delete-nodegroup --nodegroup-name n --cli-input-json file://x", "ESCALATE"),
    ("autoscaling/instance/i-1", "detach", {"auto-scaling-group-name": "prod"},
     "autoscaling detach-instances --auto-scaling-group-name staging "
     "--cli-input-json file://x", "ALLOW"),
    ("autoscaling/instance/i-1", "detach", {"auto-scaling-group-name": "prod"},
     "autoscaling detach-instances --auto-scaling-group-name prod "
     "--cli-input-json file://x", "ESCALATE"),
    ("autoscaling/instance/i-1", "detach", {"auto-scaling-group-name": "prod"},
     "autoscaling detach-instances --auto-scaling-group-name prod --instance-ids i-1 "
     "--cli-input-json file://x", "BLOCK"),
    ("s3/object/*", "delete", {"bucket": "prod"},
     "s3api delete-object --bucket staging --cli-input-json file://x", "ALLOW"),
    ("s3/object/*", "delete", {"bucket": "prod"},
     "s3api delete-object --bucket prod --cli-input-json file://x", "BLOCK"),
])
def test_a_rule_scoped_on_a_flag_beside_an_input_file(resource, action, scope, command, verdict):
    assert _verdict([_rule("aws", resource, [action], scope)], f"aws {command}{WHERE}") == verdict


@pytest.mark.parametrize("scheme", ["file", "fileb"])
@pytest.mark.parametrize("option", ["--cli-input-json", "--cli-input-yaml"])
def test_a_value_inside_inline_input_is_the_value_itself(option, scheme):
    """aws reads no file for a member of an input given inline (cliinput.py, aws 2.37)."""
    name = f"{scheme}://k"
    argv = ["aws", "s3api", "delete-object", option, json.dumps({"Bucket": "b", "Key": name})]
    where = WHERE.split()
    [intent] = from_argv(argv)
    assert intent.resource == f"s3/object/b/{name}" and type(intent.params["key"]) is str
    assert _verdict([_rule("aws", "s3/object/b/k", ["delete"])], argv + where) == "ALLOW"
    assert _verdict([_rule("aws", intent.resource, ["delete"])], argv + where) == "BLOCK"
    scoped = _rule("aws", "s3/object/*", ["delete"], {"key": "k"})
    assert _verdict([scoped], argv + where) == "ALLOW"
    # a flag on the command line overrides the member, and its value is read from the file
    over = [*argv, "--key", name]
    assert _verdict([_rule("aws", "s3/object/b/k", ["delete"])], over + where) == "ESCALATE"
    assert _verdict([_rule("aws", "s3/object/b/k", ["delete"])],
                    [*argv, "--key", "k", *where]) == "BLOCK"
    ids = ["aws", "ec2", "terminate-instances", option, json.dumps({"InstanceIds": [name]})]
    assert from_argv(ids)[0].resource == f"ec2/instance/{name}"
    # a member that is a list of strings is as literal
    untag = ["aws", "logs", "untag-resource", option, json.dumps(
        {"tagKeys": [name], "resourceArn": "arn:aws:logs:r:1:log-group:g"}), *where]
    for key, verdict in (("protected", "ALLOW"), (name, "BLOCK")):
        rule = _rule("aws", "logs/resource/*", ["untag"], {"tag-keys": key})
        assert _verdict([rule], untag) == verdict


@pytest.mark.parametrize("resource,scope,command", [
    ("s3/bucket/*", {"bucket": "b"}, "s3api delete-bucket --bucket file://b"),
    ("s3/object/*", {"key": "k"}, "s3api delete-object --bucket b --key file://k"),
    ("iam/role/*", {"role-name": "r"}, "iam delete-role --role-name file://r"),
    ("rds/db-instance/*", {"db_instance_identifier": "d"},
     "rds delete-db-instance --db-instance-identifier fileb://d"),
])
def test_a_rule_scoped_on_the_flag_a_file_gives_asks(resource, scope, command):
    assert _verdict([_rule("aws", resource, ["delete"], scope)], f"aws {command}{WHERE}") == (
        "ESCALATE")


def _naming_flags():
    """``(service, operation, flag)`` for the flag that names each operation's target, over
    aws-cli's whole option table."""
    import zipfile

    from aegis_core.parser import _AWS_OPTIONS_ARCHIVE

    with zipfile.ZipFile(_AWS_OPTIONS_ARCHIVE) as archive:
        services = sorted(n[:-5] for n in archive.namelist() if n.endswith(".json"))
    for service in services:
        if service == "s3":
            continue
        for operation, node in _aws_command_table(service).get("s", {}).items():
            options = node.get("o", {})
            if "s" in node or "cli-input-json" not in options:
                continue
            kind = _singularize(operation.partition("-")[2]) or service
            own = _AWS_TARGET_FLAGS.get((service, kind))
            flags = {own} if own in options else (
                {*_AWS_SINGLE_ID_FLAGS, "instance-ids"} & set(options))
            yield from ((service, operation, flag) for flag in sorted(flags)
                        if options[flag] in ("1", "+"))


def test_every_operation_leaves_a_target_in_a_file_open():
    """Whatever the service: a target in a file, by its own flag or in the input, is marked,
    and no ``file://`` text is taken for a name."""
    seen = 0
    for service, operation, flag in _naming_flags():
        for given in (["--" + flag, "file://f"], ["--" + flag, "fileb://f"],
                      ["--cli-input-json", "file://f"], ["--cli-input-yaml", "file://f"]):
            intents = from_argv(["aws", service, operation, *given])
            assert any("resolved_at_runtime" in i.params for i in intents), (operation, given)
            assert not any(given[1] in i.resource for i in intents), (operation, given)
            seen += 1
    assert seen > 1000


@pytest.mark.parametrize("pattern,key,may", [
    ("s3/object/b/k", "k", True), ("s3/object/*/k", "k", True), ("s3/object/b*", "k", True),
    ("s3/object/b/*", "a/k", True), ("s3/object/[ab]?/k", "k", True), ("*", "k", True),
    ("s3/object/b/z", "k", False), ("s3/object/b/dir/k", "k", False),
    ("s3/object/b", "k", False), ("s3/object//k", "k", False), ("s3/bucket/b", "k", False),
    ("s3/object/b/k?", "k", False), ("s3/object/b/[!k]", "k", False),
    # an access point's ARN has slashes of its own
    ("s3/object/arn:aws:s3:r:1:accesspoint/ap/k", "k", True),
    ("s3/object/arn:aws:s3:r:1:accesspoint/ap/z", "k", False),
])
def test_a_known_key_in_an_unknown_bucket(pattern, key, may):
    assert _pattern_may_match_between(pattern, "s3/object/", f"/{key}") is may
