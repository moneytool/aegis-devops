"""The client_unresolved record of `aegis compile`: the request forms on which the client
asks while the compiled policy still decides."""

import hashlib
import json

import pytest
from test_compile_aws import _compile as _compile_aws
from test_compile_aws import _rule as _aws_rule
from test_compile_aws import _rule_cov
from test_compile_kubernetes import _compile, _cov, _rule

from aegis_core.compile import unresolved
from aegis_core.compile.kubernetes import KUBECTL_REQUESTS, REGISTRY
from aegis_core.interceptor import AegisInterceptor
from aegis_core.parser import from_argv
from aegis_core.store import ConstraintStore

GIVEN = "--context c --cluster c --user u"


def _ask(rule, command):
    """(verdicts, the kinds of note) of the real client on one command under one rule."""
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    gate = AegisInterceptor(store)
    intents = from_argv(command.split())
    for intent in intents:
        intent.metadata.setdefault("env", "prod")
    decisions = [gate.intercept(i) for i in intents]
    return ({d.verdict for d in decisions},
            {n.split(":")[0] for d in decisions for n in d.notes})


def _forms(record, note):
    return next((e["forms"] for e in record if e["note"] == note), [])


@pytest.mark.parametrize("pattern,action,scope,command,note,form", [
    ("service/*", "apply", {}, "kubectl -n p apply -f svc.yaml", "manifest-not-inspected",
     "kubectl apply -f FILE"),
    ("deployment/*", "create", {}, "kubectl -n p create -f d.yaml", "manifest-not-inspected",
     "kubectl create -f FILE"),
    ("deployment/web", "replace", {}, "kubectl -n p replace -k d", "manifest-not-inspected",
     "kubectl replace -k DIR"),
    ("node/n1", "delete", {}, "kubectl delete -f node.yaml", "manifest-not-inspected",
     "kubectl delete -f FILE"),
    ("configmap/coredns", "delete", {}, "kubectl -n p delete configmap -l app=x",
     "target-unresolved", "kubectl delete configmap -l SELECTOR"),
    ("deployment/web", "delete", {}, "kubectl -n p delete all --all", "target-unresolved",
     "kubectl delete all --all"),
    ("deployment/web", "delete", {}, "kubectl -n p apply --prune -l a=b -f f.yaml",
     "target-unresolved", "kubectl apply --prune -l SELECTOR -f FILE"),
    ("deployment/web", "delete", {},
     "kubectl delete --raw /apis/apps/v1/namespaces/p/deployments", "target-unresolved",
     "kubectl delete --raw COLLECTION"),
    ("customresourcedefinition/x", "delete", {}, "kubectl delete api-extensions --all",
     "target-unresolved", "kubectl delete api-extensions --all"),
    ("deployment/web", "set-image", {}, "kubectl -n p set image deploy -l a=b c=i",
     "target-unresolved", "kubectl set image deployment -l SELECTOR CONTAINER=IMAGE"),
    ("deployment/web", "rollout-restart", {}, "kubectl -n p rollout restart deploy",
     "target-unresolved", "kubectl rollout restart deployment"),
    ("deployment/web", "edit", {}, "kubectl -n p edit deploy", "target-unresolved",
     "kubectl edit deployment"),
    ("node/n1", "drain", {}, "kubectl drain -l a=b", "target-unresolved",
     "kubectl drain -l SELECTOR"),
    ("pod/web-0", "exec", {}, "kubectl -n p exec deploy/web -- ls", "target-unresolved",
     "kubectl exec TYPE/NAME -- COMMAND"),
    ("pod/web", "run", {}, "kubectl -n p run x --image=i --overrides={}", "target-unresolved",
     "kubectl run NAME --image=IMAGE --overrides=JSON"),
    ("service/web", "create", {}, "kubectl -n p expose deploy -l a=b --port=80",
     "target-unresolved", "kubectl expose TYPE -l SELECTOR --port=80"),
    ("horizontalpodautoscaler/web", "create", {},
     "kubectl -n p autoscale deployment --all --max=3", "target-unresolved",
     "kubectl autoscale TYPE --all --max=3"),
    ("configmap/web-5f", "create", {}, "kubectl -n p create configmap web --append-hash",
     "target-unresolved", "kubectl create configmap NAME --append-hash"),
    ("widget/foo", "delete", {}, "kubectl -n p delete widgets foo", "target-unresolved",
     "kubectl delete with another name of widget (its plural or a short name)"),
    ("pod/*", "run", {"namespace": "p"}, "kubectl -n p run x --image=i --overrides={}",
     "namespace-unresolved", "kubectl run NAME --image=IMAGE --overrides=JSON"),
    ("deployment/*", "delete", {"namespace": "p"},
     "kubectl -n p apply --prune -l a=b -f f.yaml", "namespace-unresolved",
     "kubectl apply --prune -l SELECTOR -f FILE"),
    ("configmap/*", "create", {"data.x": "1"}, "kubectl -n p create configmap w --from-file=f",
     "data.x-unresolved", "kubectl create configmap NAME --from-file=FILE"),
    ("secret/w", "create", {"data.x": "1"},
     "kubectl -n p create secret generic w --from-env-file=f",
     "data.x-unresolved", "kubectl create secret generic NAME --from-env-file=FILE"),
])
def test_a_listed_form_is_one_the_client_asks_about(tmp_path, pattern, action, scope, command,
                                                    note, form):
    rule = _rule("r", pattern, [action], scope=scope)
    verdicts, notes = _ask(rule, command.replace("kubectl", f"kubectl {GIVEN}"))
    assert "ESCALATE" in verdicts and "BLOCK" not in verdicts and note in notes
    assert form in _forms(_cov(_compile(tmp_path, rule), "r")["client_unresolved"], note)


@pytest.mark.parametrize("key,command,form", [
    ("namespace", f"kubectl {GIVEN} delete deploy web", "no -n or --namespace"),
    ("namespace", f"kubectl {GIVEN} delete deploy web -A", "with -A"),
    ("cluster", "kubectl -n prod --context c --user u delete deploy web", "no --cluster"),
    ("context", "kubectl -n prod --cluster c --user u delete deploy web", "no --context"),
    ("user", "kubectl -n prod --cluster c --context c delete deploy web", "no --user"),
    ("user", "kubectl -n prod --cluster c --context c --user prod --token t delete deploy web",
     "--token"),
])
def test_a_scope_key_the_command_leaves_to_the_configuration(tmp_path, key, command, form):
    rule = _rule("r", "deployment/*", ["delete"], scope={key: "prod"})
    assert _ask(rule, command) == ({"ESCALATE"}, {f"{key}-unresolved"})
    cov = _cov(_compile(tmp_path, rule, cluster="prod"), "r")
    assert any(form in f for f in _forms(cov["client_unresolved"], f"{key}-unresolved"))


def test_an_unmapped_environment_is_declared(tmp_path):
    rule = _rule("r", "deployment/*", ["delete"], scope={"env": "prod"})
    for env in ("prod", None):  # None: compiled unconditionally
        record = _cov(_compile(tmp_path, rule, env=env), "r")["client_unresolved"]
        assert "environments.yaml does not map" in _forms(record, "env-unresolved")[0]


@pytest.mark.parametrize("pattern,action", [
    ("deployment/web", "delete"), ("deployment/*", "delete"), ("*/web", "delete"),
    ("*/*", "delete"), ("dep*/web", "label"), ("deployment/web", "*"), ("pod/web", "*"),
    ("*/web", "*"), ("node/n1", "*"), ("service/web", "create"), ("secret/a-b", "create"),
    ("horizontalpodautoscaler/web", "create"), ("horizontalpodautoscaler/web", "*"),
    ("service/*", "run"), ("deployment/web", "scale"), ("widget/foo", "patch"),
    ("widget/*", "scale"), ("clusterrole/x", "apply"),
])
@pytest.mark.parametrize("scope", [{}, {"namespace": "ns"}])
def test_the_record_is_what_the_interceptor_does_on_every_form(tmp_path, pattern, action, scope):
    """Each form listed asks with that note, and each form of the table that asks for this
    rule on one of its kinds is listed."""
    rule = _rule("r", pattern, [action], scope=scope)
    cov = _cov(_compile(tmp_path, rule), "r")
    listed = {(e["note"], form) for e in cov["client_unresolved"] for form in e["forms"]}
    enforced = {e["kind"] for e in cov.get("enforced", []) if not e.get("cascade")}
    if not enforced:
        assert listed == set()
        return
    asked = set()
    for kind in unresolved._SAMPLE_KINDS if "*" in enforced else enforced:
        flags = REGISTRY[kind][3] if kind in REGISTRY else frozenset()
        if scope and kind in REGISTRY and not REGISTRY[kind][2]:
            continue  # a namespace-scoped policy never matches a cluster-scoped kind
        for own, command, only in unresolved._FORMS:
            if action not in (own, "*") or (only and kind not in only) or not \
                    unresolved._applies(own, kind, flags):
                continue
            for category in ("all", "api-extensions") if "CATEGORY" in command else ("",):
                filled = unresolved._fill(command, kind, category, "aegis-probe")
                verdicts, notes = _ask(rule, f"kubectl {GIVEN} -n ns {filled}")
                if verdicts & {"BLOCK"} or "ESCALATE" not in verdicts:
                    continue
                shown = kind if len(enforced) == 1 and "*" not in enforced else "KIND"
                form = "kubectl " + command.replace("KIND", shown).replace("CATEGORY", category)
                asked |= {(note, form) for note in notes}
    # what the table alone cannot show: conditions in words, and names it is not probed with
    in_words = {(n, f) for n, f in listed if f.startswith("a command") or "another name" in f}
    by_name = {(n, f) for n, f in listed if "--append-hash" in f or "--overrides" in f}
    assert asked <= listed
    assert listed - in_words - by_name <= asked


def test_the_form_table_covers_the_kubectl_writes_that_can_leave_a_target_open():
    """A write added to KUBECTL_REQUESTS has to be placed here too."""
    named_only = {"autoscale", "expose", "patch"}  # one named object, or another kind's
    # create, which is under "create"
    no_own_clause = {"auth", "certificate", "cp", "debug"}  # the client reads another target
    assert {a for a, _c, _k in unresolved._FORMS} == (
        set(KUBECTL_REQUESTS) - named_only - no_own_clause)


@pytest.mark.parametrize("command", ["scale -f f.yaml --replicas=1", "patch -f f.yaml -p {}",
                                     "label -f f.yaml a=b", "edit -f f.yaml",
                                     "rollout restart -f f.yaml", "set image -f f.yaml c=i"])
def test_a_command_the_client_refuses_is_not_one_it_asks_about(command):
    with pytest.raises(ValueError):
        from_argv(["kubectl", *command.split()])


def test_only_what_the_policy_decides_is_listed(tmp_path):
    r = _compile(tmp_path, _rule("read", "pod/web", ["get"]),
                 _rule("mixed", "deployment/web", ["delete", "set-env"]),
                 _rule("clock", "pod/web", ["delete"], time_window={
                     "days": ["mon"], "start": "09:00", "end": "17:00", "tz": "UTC"}),
                 _rule("other", "x/web", ["delete"], provider="terraform"),
                 _rule("whole", "deployment/*", ["scale"]))
    for rid in ("read", "clock", "other", "whole"):
        assert _cov(r, rid)["client_unresolved"] == [], rid
    assert {a for e in _cov(r, "mixed")["client_unresolved"] for a in e["actions"]} == {"delete"}


def test_the_record_is_in_the_report_for_review(tmp_path):
    r = _compile(tmp_path, _rule("r", "service/*", ["apply"]))
    record = [{"note": "manifest-not-inspected", "actions": ["apply"],
               "forms": ["kubectl apply -f FILE", "kubectl apply -k DIR"]}]
    rule = next(x for x in json.loads(r.files["coverage.json"])["rules"] if x["id"] == "r")
    assert rule["client_unresolved"] == record
    assert ("- client unresolved (`manifest-not-inspected`), action apply: the client asks, and "
            "this policy still decides, on kubectl apply -f FILE; kubectl apply -k DIR"
            ) in r.files["coverage.md"]
    # beside what was there: the status, parity record and summary keep their values
    assert set(rule) == {"id", "effect", "status", "enforced", "policy", "over_enforced",
                         "client_parity", "client_unresolved"}
    assert r.coverage["summary"] == {"over-enforced": 1}


# --- aws ------------------------------------------------------------------------------------


@pytest.mark.parametrize("pattern,action,command,words", [
    ("ec2/instance/i-1", "delete", "aws ec2 terminate-instances --cli-input-json file://x.json",
     "--cli-input-json"),
    ("rds/db-instance/prod", "delete",
     "aws rds delete-db-instance --db-instance-identifier file://name", "file://"),
    ("rds/db-instance/prod", "delete", "aws rds delete-db-instance", "no target name"),
    ("s3/object/b/k", "delete", "aws s3api delete-object --bucket b --cli-input-json file://x",
     "--bucket on the command line"),
    ("s3/object/b/k", "delete", "aws s3api delete-objects --bucket b --delete file://d",
     "or --delete"),
    ("kms/key-deletion/k1", "schedule", "aws kms schedule-key-deletion --key-id alias/a",
     "by alias"),
    ("secretsmanager/secret/s", "delete",
     "aws secretsmanager delete-secret --secret-id "
     "arn:aws:secretsmanager:us-east-1:123456789012:secret:s-AbCdEf", "by full ARN"),
])
def test_aws_target_the_client_cannot_name(tmp_path, pattern, action, command, words):
    rule = _aws_rule("r", pattern, [action])
    assert _ask(rule, command) == ({"ESCALATE"}, {"target-unresolved"})
    r = _compile_aws(tmp_path, rule)
    forms = _forms(_rule_cov(r, "r")["client_unresolved"], "target-unresolved")
    assert any(words in f for f in forms)
    assert "client unresolved (`target-unresolved`)" in r.files["coverage.md"]


def test_aws_file_name_the_client_takes_as_written_is_not_listed(tmp_path):
    rule = _aws_rule("r", "autoscaling/auto-scaling-group/g", ["scale"])
    assert _ask(rule, "aws autoscaling set-desired-capacity --auto-scaling-group-name file://n "
                      "--desired-capacity 0") == ({"ALLOW"}, set())
    record = _rule_cov(_compile_aws(tmp_path, rule), "r")["client_unresolved"]
    forms = _forms(record, "target-unresolved")
    assert forms and not any("file://" in f for f in forms)


def test_aws_secret_rule_on_an_arn_does_not_list_the_arn_spelling(tmp_path):
    arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:s-AbCdEf"
    rule = _aws_rule("r", f"secretsmanager/secret/{arn}", ["delete"])
    command = "aws secretsmanager delete-secret --secret-id "
    assert _ask(rule, command + arn)[0] == {"BLOCK"}
    assert _ask(rule, command + arn.replace(":s-", ":t-")) == ({"ALLOW"}, set())
    record = _rule_cov(_compile_aws(tmp_path, rule), "r")["client_unresolved"]
    assert not any("by full ARN" in f for f in _forms(record, "target-unresolved"))
    plain = _aws_rule("p", "secretsmanager/secret/s", ["delete"])
    assert "target-unresolved" in _ask(plain, command + arn)[1]


@pytest.mark.parametrize("key,value", [
    ("region", "us-east-1"), ("account", "123456789012"), ("profile", "prod"), ("env", "prod")])
def test_aws_scope_key_the_command_leaves_to_the_configuration(tmp_path, key, value):
    rule = _aws_rule("r", "rds/db-instance/*", ["delete"], scope={key: value})
    if key != "env":
        assert _ask(rule, "aws rds delete-db-instance --db-instance-identifier d") == (
            {"ESCALATE"}, {f"{key}-unresolved"})
    record = _rule_cov(_compile_aws(tmp_path, rule), "r")["client_unresolved"]
    assert [(e["note"], e["actions"]) for e in record] == [(f"{key}-unresolved", ["delete"])]
    assert all(e["forms"] for e in record)


def test_aws_rule_on_every_name_or_not_compiled_has_nothing_to_declare(tmp_path):
    r = _compile_aws(tmp_path, _aws_rule("all", "rds/db-instance/*", ["delete"]),
                     _aws_rule("bucket", "s3/object/b/*", ["delete"]),
                     _aws_rule("none", "nosuch/type/x", ["delete"], scope={"region": "r"}),
                     _aws_rule("other", "pod/x", ["delete"], provider="kubernetes"))
    for rid in ("all", "bucket", "none", "other"):
        assert _rule_cov(r, rid)["client_unresolved"] == []


# --- the compiled policies do not change ----------------------------------------------------


def _digest(policies):
    return hashlib.sha256(json.dumps(policies, sort_keys=True).encode()).hexdigest()


def test_the_record_changes_no_compiled_policy(tmp_path):
    """Digests taken from the compiler as it was before the record existed. A deliberate
    change to the compiled policies updates them."""
    kube = _compile(
        tmp_path, _rule("a", "deployment/web", ["delete", "set-image", "apply"]),
        _rule("b", "*/*", ["delete"], scope={"namespace": "prod", "env": "prod"}),
        _rule("c", "pod/*", ["exec", "run"], effect="ESCALATE"), _rule("d", "widget/x", ["*"]),
        _rule("e", "node/*", ["drain", "taint"]))
    aws = _compile_aws(
        tmp_path, _aws_rule("a", "rds/db-instance/prod-*", ["delete"], scope={"region": "r"}),
        _aws_rule("b", "ec2/instance/*", ["delete", "stop"]),
        _aws_rule("c", "kms/key-deletion/k", ["schedule"], effect="ESCALATE"))
    assert _digest(kube.policies) == (
        "4ab592b12217ef4accca987b89060095149dc8eb80491d098310278c7bf7e6bb")
    assert _digest(aws.policies) == (
        "e88ea7d1fda1abf2744af3eafb098335c4e7c838c9a5ad393d6e17bf973a68f8")
