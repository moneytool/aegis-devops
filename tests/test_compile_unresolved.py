"""The client_unresolved record of `aegis compile`: the request forms on which the client
asks while the compiled policy still decides."""

import hashlib
import json
import re
import shlex

import pytest
from test_compile_aws import _compile as _compile_aws
from test_compile_aws import _rule as _aws_rule
from test_compile_aws import _rule_cov
from test_compile_kubernetes import _compile, _cov, _rule

from aegis_core.compile import unresolved
from aegis_core.compile.aws import load_action_map
from aegis_core.compile.kubernetes import KUBECTL_REQUESTS, REGISTRY
from aegis_core.interceptor import AegisInterceptor
from aegis_core.parser import from_argv
from aegis_core.store import ConstraintStore

GIVEN = "--context c --cluster c --user u"


def _ask(rule, command):
    """(verdicts, the kinds of note) of the real client on one command under one rule."""
    return _ask_intents(rule, from_argv(command.split() if isinstance(command, str)
                                        else command))


def _ask_intents(rule, intents):
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    gate = AegisInterceptor(store)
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
     "target-unresolved", "kubectl expose TYPE -l SELECTOR --port=PORT"),
    ("horizontalpodautoscaler/web", "create", {},
     "kubectl -n p autoscale deployment --all --max=3", "target-unresolved",
     "kubectl autoscale TYPE --all --max=COUNT"),
    ("configmap/w?b-b*", "create", {}, "kubectl -n p create configmap web --append-hash",
     "target-unresolved", "kubectl create configmap NAME --append-hash"),
    ("deployment/web", "scale", {"replicas": 1},
     "kubectl -n p scale deployment --all --replicas=1", "target-unresolved",
     "kubectl scale deployment --all --replicas=COUNT"),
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


@pytest.mark.parametrize("pattern,action,scope,command,gone", [
    # delete has no --replicas, and a manifest nobody read gives no replica count
    ("deployment/web", "delete", {"replicas": 1}, "delete deployment --all", "kubectl"),
    ("deployment/web", "delete", {"replicas": 1}, "delete -f f.yaml", "kubectl"),
    ("deployment/web", "apply", {"replicas": 1}, "apply -f f.yaml", "kubectl"),
    ("deployment/web", "*", {"replicas": 1}, "delete deployment -l a=b", "kubectl delete"),
    ("deployment/web", "*", {"replicas": 1}, "rollout restart deployment", "kubectl rollout"),
    ("deployment/web", "label", {"annotations.a": "b"}, "label deployment --all a=b",
     "kubectl"),
    ("node/n1", "taint", {"force": True}, "taint node --all k=v:NoSchedule", "kubectl"),
    ("widget/foo", "delete", {"replicas": 1}, "delete widgets foo", "kubectl"),
    ("widget/foo", "*", {"replicas": 1}, "label widgets foo a=b", "kubectl label"),
])
def test_a_form_that_cannot_meet_the_rest_of_the_scope_is_not_listed(
        tmp_path, pattern, action, scope, command, gone):
    """The client allows these commands: nothing they can say meets the rule's other scope
    keys, so the rule is not about them."""
    rule = _rule("r", pattern, [action], scope=scope)
    assert _ask(rule, f"kubectl {GIVEN} -n p {command}") == ({"ALLOW"}, set())
    cov = _cov(_compile(tmp_path, rule), "r")
    assert cov.get("enforced"), "compiled, so the record is about something"
    assert not [f for e in cov["client_unresolved"] for f in e["forms"] if f.startswith(gone)
                and not f.startswith("kubectl scale")]


@pytest.mark.parametrize("pattern,action,scope,command,note,form", [
    # the rest of the scope is met by a flag the command has, or by the value it sets
    ("deployment/web", "delete", {"force": True}, "delete deployment --all --force",
     "target-unresolved", "kubectl delete deployment --all"),
    ("deployment/web", "delete", {"grace-period": 0}, "delete deployment -l a=b --grace-period=0",
     "target-unresolved", "kubectl delete deployment -l SELECTOR"),
    ("deployment/web", "delete", {"force": True}, "delete -f f.yaml --force",
     "manifest-not-inspected", "kubectl delete -f FILE"),
    ("deployment/web", "label", {"labels.env": "prod"}, "label deployment --all env=prod",
     "target-unresolved", "kubectl label deployment --all KEY=VALUE"),
    ("deployment/web", "set-image", {"images.app": "nginx:*"},
     "set image deployment --all app=nginx:1", "target-unresolved",
     "kubectl set image deployment --all CONTAINER=IMAGE"),
    ("deployment/web", "delete", {"selector": "app=web"}, "delete deployment -l app=web",
     "target-unresolved", "kubectl delete deployment -l SELECTOR"),
    ("deployment/web", "*", {"replicas": 1}, "scale deployment --all --replicas=1",
     "target-unresolved", "kubectl scale deployment --all --replicas=COUNT"),
    ("widget/foo", "*", {"replicas": 1}, "scale widgets foo --replicas=1",
     "target-unresolved", "kubectl scale with another name of widget (its plural or a short "
     "name)"),
    ("widget/foo", "patch", {"type": "merge"}, "patch widgets foo -p {} --type=merge",
     "target-unresolved", "kubectl patch with another name of widget (its plural or a short "
     "name)"),
])
def test_a_form_whose_completion_meets_the_rest_of_the_scope_is_listed(
        tmp_path, pattern, action, scope, command, note, form):
    rule = _rule("r", pattern, [action], scope=scope)
    verdicts, notes = _ask(rule, f"kubectl {GIVEN} -n p {command}")
    assert (verdicts - {"ALLOW"}, notes) == ({"ESCALATE"}, {note})
    cov = _cov(_compile(tmp_path, rule), "r")
    assert form in _forms(cov["client_unresolved"], note)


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


@pytest.mark.parametrize("command,form", [
    ("delete ns --all", "kubectl delete namespace --all"),
    ("-n staging delete ns --all", "kubectl delete namespace --all"),
    ("delete ns -l a=b", "kubectl delete namespace -l SELECTOR"),
    ("delete namespaces --field-selector metadata.name=x",
     "kubectl delete namespace --field-selector SELECTOR"),
    ("delete --raw /api/v1/namespaces", "kubectl delete --raw /api/v1/namespaces"),
    ("-n staging delete -f f.yaml", "kubectl delete -f FILE"),
    ("-n staging delete -k d", "kubectl delete -k DIR"),
    ("apply --prune --all --prune-allowlist=core/v1/Namespace -f f.yaml",
     "kubectl apply --prune -l SELECTOR -f FILE"),
])
@pytest.mark.parametrize("action", ["delete", "*"])
def test_a_deletion_of_unnamed_namespaces_is_listed(tmp_path, command, form, action):
    """The policy denies deleting the namespace the rule is scoped to; the client cannot tell
    whether these reach it."""
    rule = _rule("r", "*/*", [action], scope={"namespace": "prod"})
    verdicts, notes = _ask(rule, f"kubectl {GIVEN} {command}")
    assert (verdicts - {"ALLOW"}, notes) == ({"ESCALATE"}, {"namespace-unresolved"})
    cov = _cov(_compile(tmp_path, rule), "r")
    assert any(e.get("cascade") for e in cov["enforced"])
    assert form in _forms(cov["client_unresolved"], "namespace-unresolved")
    pods = _rule("p", "pod/*", [action], scope={"namespace": "prod"})  # no cascade
    assert form not in _forms(_cov(_compile(tmp_path, pods), "p")["client_unresolved"],
                              "namespace-unresolved") or "prune" in form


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
                filled = unresolved._fill(command.split(" "), kind, category, "aegis-probe")
                verdicts, notes = _ask(rule, ["kubectl", *GIVEN.split(), "-n", "ns", *filled])
                if verdicts & {"BLOCK"} or "ESCALATE" not in verdicts:
                    continue
                shown = kind if len(enforced) == 1 and "*" not in enforced else "KIND"
                form = "kubectl " + command.replace("KIND", shown).replace("CATEGORY", category)
                asked |= {(note, form) for note in notes}
    if scope and action in ("delete", "*"):
        # the deletions that may reach a namespace they do not name, with no -n
        for command in unresolved._NAMESPACE_FORMS:
            filled = unresolved._fill(command.split(" "), "namespace", "", "aegis-probe")
            intents = [i for i in from_argv(["kubectl", *GIVEN.split(), *filled])
                       if i.action == "delete"]
            verdicts, notes = _ask_intents(rule, intents)
            if "ESCALATE" in verdicts and "BLOCK" not in verdicts:
                asked |= {(note, f"kubectl {command}") for note in notes}
    # what the table alone cannot show: conditions in words, and names it is not probed with
    in_words = {(n, f) for n, f in listed if f.startswith("a command") or "another name" in f}
    by_name = {(n, f) for n, f in listed if "--append-hash" in f or "--overrides" in f}
    assert asked <= listed
    assert listed - in_words - by_name <= asked


@pytest.fixture
def records(monkeypatch):
    """The records made while compiling, by rule id: each keeps the command every form was
    tried as."""
    made = {}
    for name in ("_kubernetes_record", "_aws_record"):
        def keep(c, enforced, real=getattr(unresolved, name)):
            made[c.id] = real(c, enforced)
            return made[c.id]
        monkeypatch.setattr(unresolved, name, keep)
    return made


def _completes(form, argv):
    """Whether ``argv`` is ``form`` completed: its words in order, an upper-case word as any
    value, with nothing but more words between them."""
    rest = iter(argv)
    for word in form.split(" "):
        shape = re.compile("".join(".+" if part.isupper() and len(part) > 1 else re.escape(part)
                                   for part in re.split("([A-Z]{2,})", word)))
        if not any(shape.fullmatch(have) for have in rest):
            return False
    return True


def _in_words(form):
    return form.startswith("a command")


def _every_listed_form_asks(rule, cov, record, given=()):
    """Each form of the report was tried as a command that completes it, and on that command
    the real interceptor asks, with the note it is listed under, and blocks nothing."""
    listed = {(e["note"], form) for e in cov["client_unresolved"] for form in e["forms"]
              if not _in_words(form)}
    assert listed == set(record.tried if record else ())
    for (note, form), argv in (record.tried if record else {}).items():
        assert _completes(form, argv) or "another name" in form, (form, argv)
        verdicts, notes = _ask(rule, [*argv, *given])
        assert "ESCALATE" in verdicts and "BLOCK" not in verdicts and note in notes, (
            note, form, argv, verdicts, notes)
    return listed


K8S_SCOPES = [{}, {"namespace": "ns"}, {"replicas": 1}, {"force": True}, {"force": False},
              {"grace-period": 0, "namespace": "ns"}, {"labels.env": "prod"},
              {"labels.env": "prod", "labels.tier": "db"}, {"annotations.owner": "a*"},
              {"selector": "app=web"}, {"images.app": "nginx:*"}, {"variables.MODE": "x"},
              {"limits.cpu": "2"}, {"data.x": "1"}, {"image": "nginx*"}, {"port": "8080"},
              {"max": 5}, {"overrides": "{}"}, {"dry-run": "server"}, {"all": True},
              {"cascade": ["orphan", "foreground"]}, {"nosuchkey": "v"}]


@pytest.mark.parametrize("pattern,action", [
    ("deployment/web", "*"), ("deployment/*", "*"), ("*/web", "*"), ("pod/web-0", "*"),
    ("configmap/app-*", "*"), ("secret/a-b", "create"), ("service/web", "*"),
    ("horizontalpodautoscaler/web", "*"), ("node/n1", "*"), ("widget/foo", "*"),
    ("deployment/web", "delete"), ("deployment/web", "scale"), ("deployment/web", "label"),
    ("*/*", "delete"),
])
@pytest.mark.parametrize("scope", K8S_SCOPES, ids=lambda s: ",".join(s) or "none")
def test_every_listed_kubectl_form_is_one_the_interceptor_asks_about(tmp_path, records, pattern,
                                                                    action, scope):
    rule = _rule("r", pattern, [action], scope=scope)
    cov = _cov(_compile(tmp_path, rule), "r")
    _every_listed_form_asks(rule, cov, records.get("r"))


@pytest.mark.parametrize("action,command,kind", [
    ("delete", "delete KIND --all", "deployment"), ("delete", "delete -f FILE", "deployment"),
    ("apply", "apply -k DIR", "deployment"), ("label", "label KIND -l SELECTOR KEY=VALUE", "pod"),
    ("scale", "scale KIND --all --replicas=COUNT", "deployment"),
    ("create", "expose TYPE -l SELECTOR --port=PORT", "service"),
    ("drain", "drain -l SELECTOR", "node"), ("rollout-undo", "rollout undo KIND", "deployment"),
])
def test_a_flag_that_meets_the_scope_keeps_its_form_listed(tmp_path, action, command, kind):
    """Over every flag kubectl has on the command: when the real interceptor asks about the
    form with that flag, under a rule scoped on it, the form is listed."""
    assert (action, command) in {(a, c) for a, c, _k in unresolved._FORMS}
    filled = unresolved._fill(command.split(" "), kind, "all", "aegis-probe")
    asked = 0
    for flag in sorted(set(unresolved._kubectl_flags(command).values())):
        if f"--{flag}" in filled or any(word.startswith(f"--{flag}=") for word in filled):
            continue
        for value, word in ((True, f"--{flag}"), ("v", f"--{flag}=v"), (7, f"--{flag}=7")):
            rule = _rule("r", f"{kind}/web", [action], scope={flag: value})
            try:
                verdicts, notes = _ask(rule, ["kubectl", *GIVEN.split(), "-n", "ns", *filled, word])
            except ValueError:
                continue  # kubectl refuses the flag written so
            cov = _cov(_compile(tmp_path, rule), "r")
            if "ESCALATE" not in verdicts or "BLOCK" in verdicts or not cov.get("enforced"):
                continue
            asked += 1
            listed = {form for e in cov["client_unresolved"] if e["note"] in notes
                      for form in e["forms"]}
            assert "kubectl " + command.replace("KIND", kind) in listed, (flag, value, notes)
    assert asked > 5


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

ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:s-AbCdEf"


def _aws_record(tmp_path, rule):
    return _rule_cov(_compile_aws(tmp_path, rule), rule.id)["client_unresolved"]


@pytest.mark.parametrize("pattern,action,scope,command,note,form", [
    ("ec2/instance/i-1", "delete", {}, "aws ec2 terminate-instances --cli-input-json file://x",
     "target-unresolved", "aws ec2 terminate-instances --cli-input-json file://FILE"),
    ("rds/db-instance/prod", "delete", {},
     "aws rds delete-db-instance --db-instance-identifier file://name", "target-unresolved",
     "aws rds delete-db-instance --db-instance-identifier file://FILE"),
    ("s3/bucket/b", "delete", {}, "aws s3api delete-bucket --cli-input-json file://x",
     "target-unresolved", "aws s3api delete-bucket --cli-input-json file://FILE"),
    ("s3/bucket/b", "put", {}, "aws s3api put-bucket-encryption --cli-input-json file://x",
     "target-unresolved", "aws s3api put-bucket-encryption --cli-input-json file://FILE"),
    ("s3/object/b/k", "delete", {},
     "aws s3api delete-object --bucket b --cli-input-json file://x", "target-unresolved",
     "aws s3api delete-object --bucket BUCKET --cli-input-json file://FILE"),
    ("s3/object/b/k", "delete", {}, "aws s3api delete-objects --bucket b --delete file://d",
     "target-unresolved", "aws s3api delete-objects --bucket BUCKET"),
    ("s3/bucket/b", "delete", {"key": "logs/a"}, "aws s3 rm s3://b --recursive",
     "key-unresolved", "aws s3 rm s3://BUCKET --recursive"),
    ("kms/key-deletion/k1", "schedule", {}, "aws kms schedule-key-deletion --key-id alias/a",
     "target-unresolved", "aws kms schedule-key-deletion --key-id alias/NAME"),
    ("secretsmanager/secret/s", "delete", {},
     f"aws secretsmanager delete-secret --secret-id {ARN}", "target-unresolved",
     "aws secretsmanager delete-secret --secret-id ARN"),
    ("secretsmanager/secret-value/s", "put", {},
     f"aws secretsmanager put-secret-value --secret-id {ARN} --secret-string v",
     "target-unresolved", "aws secretsmanager put-secret-value --secret-id ARN"),
    ("rds/db-instance/d", "delete", {"skip-final-snapshot": True},
     "aws rds delete-db-instance --db-instance-identifier d --cli-input-json file://x",
     "skip-final-snapshot-unresolved",
     "aws rds delete-db-instance --db-instance-identifier NAME --cli-input-json file://FILE"),
    ("rds/db-instance/d", "delete", {"final_db_snapshot_identifier": "last"},
     "aws rds delete-db-instance --db-instance-identifier d "
     "--final-db-snapshot-identifier file://x", "final_db_snapshot_identifier-unresolved",
     "aws rds delete-db-instance --db-instance-identifier NAME "
     "--final-db-snapshot-identifier file://FILE"),
    # the target's own flag read from a file, or left to the input
    ("s3/bucket/prod", "delete", {}, "aws s3api delete-bucket --bucket file://b",
     "target-unresolved", "aws s3api delete-bucket --bucket file://FILE"),
    ("s3/object/b/k", "delete", {}, "aws s3api delete-object --cli-input-json file://x",
     "target-unresolved", "aws s3api delete-object --cli-input-json file://FILE"),
    ("s3/object/b/*", "delete", {}, "aws s3api delete-object --cli-input-yaml file://x",
     "target-unresolved", "aws s3api delete-object --cli-input-json file://FILE"),
    ("s3/object/b/k", "delete", {}, "aws s3api delete-object --bucket file://b --key k",
     "target-unresolved", "aws s3api delete-object --bucket file://FILE"),
    ("s3/object/b/k", "delete", {}, "aws s3api delete-object --bucket b --key file://k",
     "target-unresolved", "aws s3api delete-object --bucket BUCKET --key file://FILE"),
    ("autoscaling/auto-scaling-group/g", "scale", {},
     "aws autoscaling set-desired-capacity --auto-scaling-group-name file://n "
     "--desired-capacity 0", "target-unresolved",
     "aws autoscaling set-desired-capacity --auto-scaling-group-name file://FILE"),
    # an option of a high-level s3 command read from a file
    ("s3/bucket/b", "delete", {"exclude": "*.tmp"},
     "aws s3 rm s3://b --recursive --exclude file://filters", "exclude-unresolved",
     "aws s3 rm s3://BUCKET --recursive --exclude file://FILE"),
    ("s3/bucket/b", "delete", {"exclude": "*.tmp"},
     "aws s3 rm s3://b/x --exclude file://filters", "exclude-unresolved",
     "aws s3 rm s3://BUCKET/KEY --exclude file://FILE"),
    ("s3/bucket/b", "put", {"content-type": "text/plain"},
     "aws s3 cp local s3://b/x --content-type file://type", "content-type-unresolved",
     "aws s3 cp FILE s3://BUCKET/KEY --content-type file://FILE"),
    ("s3/bucket/b", "put", {"content-type": "text/plain"},
     "aws s3 sync d s3://b --content-type file://type", "content-type-unresolved",
     "aws s3 sync DIR s3://BUCKET --content-type file://FILE"),
    # the rest of the scope is met by the operation itself, or by an option beside the file
    ("rds/db-instance/prod", "*", {"raw_action": "delete-db-instance"},
     "aws rds delete-db-instance --cli-input-json file://x", "target-unresolved",
     "aws rds delete-db-instance --cli-input-json file://FILE"),
    ("kms/key-deletion/k1", "schedule", {"pending-window-in-days": 7},
     "aws kms schedule-key-deletion --key-id alias/a --pending-window-in-days 7",
     "target-unresolved", "aws kms schedule-key-deletion --key-id alias/NAME"),
])
def test_aws_form_the_client_asks_about(tmp_path, pattern, action, scope, command, note, form):
    rule = _aws_rule("r", pattern, [action], scope=scope)
    assert _ask(rule, command) == ({"ESCALATE"}, {note})
    assert form in _forms(_aws_record(tmp_path, rule), note)


@pytest.mark.parametrize("pattern,action,scope,command,verdict,absent", [
    ("rds/db-instance/prod", "delete", {},
     """aws rds delete-db-instance --cli-input-json '{"DBInstanceIdentifier":"prod"}'""",
     "BLOCK", "aws rds delete-db-instance --cli-input-json {"),
    (f"secretsmanager/secret/{ARN}", "delete", {},
     f"aws secretsmanager delete-secret --secret-id {ARN}", "BLOCK", "--secret-id ARN"),
    ("rds/db-instance/*", "delete", {"raw_action": "delete-db-instance"},
     "aws rds delete-db-instance --db-instance-identifier d --cli-input-json file://x",
     "BLOCK", "aws"),
    ("sqs/queue/*", "delete", {}, "aws sqs delete-queue --cli-input-json file://x", "BLOCK",
     "aws"),
    # no completion of the command meets the rest of the scope: the client allows it
    ("rds/db-instance/prod", "*", {"raw_action": "delete-db-instance"},
     "aws rds stop-db-instance --cli-input-json file://x", "ALLOW", "aws rds stop-db-instance"),
    ("s3/bucket/b", "delete", {"content-type": "text/plain"},
     "aws s3 rm s3://b --recursive", "ALLOW", "aws s3 rm"),
    ("kms/key-deletion/k1", "schedule", {"pending-window-in-days": 7},
     "aws kms schedule-key-deletion --key-id alias/a --pending-window-in-days 30", "ALLOW",
     "aws kms schedule-key-deletion --key-id alias/NAME --pending"),
])
def test_aws_form_the_client_decides_is_not_listed(tmp_path, pattern, action, scope, command,
                                                   verdict, absent):
    rule = _aws_rule("r", pattern, [action], scope=scope)
    assert _ask(rule, shlex.split(command)) == ({verdict}, set())
    record = _aws_record(tmp_path, rule)
    assert not [f for e in record for f in e["forms"] if f.startswith(absent) or (
        absent.startswith("--") and absent in f)]


def test_every_mapped_aws_action_the_client_reads_has_its_input_form(tmp_path):
    """Over the whole action map: a rule on one name asks when the target is in an input
    file, and only for an operation the statement denies."""
    read_apart = {"eks/cluster update", "eks/nodegroup update"}  # other types on the client
    for rtype, tm in load_action_map().items():
        if tm.names == "wildcard-only":
            continue
        name = {"arn": "arn:aws:" + {"elbv2": "elasticloadbalancing"}.get(
            rtype.split("/")[0], rtype.split("/")[0]) + ":r:123456789012:x"}.get(tm.names, "x")
        name += "/k" if rtype == "s3/object" else ""
        for action in tm.grants:
            forms = _forms(_aws_record(tmp_path, _aws_rule("r", f"{rtype}/{name}", [action])),
                           "target-unresolved")
            assert bool([f for f in forms if f.endswith("--cli-input-json file://FILE")]) == (
                f"{rtype} {action}" not in read_apart), (rtype, action)
    tagging = _aws_record(tmp_path, _aws_rule("r", "s3/bucket/b", ["delete"]))
    assert not any("delete-bucket-tagging" in f for e in tagging for f in e["forms"])


def test_aws_s3_commands_that_may_reach_an_object_are_listed_for_a_rule_on_it(tmp_path):
    forms = {a: _forms(_aws_record(tmp_path, _aws_rule("r", "s3/object/b/k", [a])),
                       "target-unresolved") for a in ("delete", "put")}
    assert {"aws s3 rm s3://BUCKET --recursive", "aws s3 rb s3://BUCKET --force",
            "aws s3 mv s3://BUCKET DIR --recursive",
            "aws s3 sync DIR s3://BUCKET --delete"} <= set(forms["delete"])
    assert {"aws s3 cp DIR s3://BUCKET --recursive",
            "aws s3 sync DIR s3://BUCKET"} <= set(forms["put"])
    assert "aws s3 rm s3://BUCKET/KEY" not in forms["delete"]


AWS_SCOPES = [{}, {"region": "r"}, {"raw_action": "delete-db-instance"},
              {"skip-final-snapshot": True}, {"skip-final-snapshot": False},
              {"exclude": "*.tmp"}, {"content-type": "text/plain"}, {"key": "logs/a"},
              {"key": "logs/*", "exclude": "*.tmp"}, {"pending-window-in-days": 7},
              {"force": True}, {"recursive": True}, {"delete": True}, {"acl": "public-read"},
              {"desired-capacity": 0}, {"version-id": "v1"}, {"nosuchkey": "v"}]


@pytest.mark.parametrize("pattern,action", [
    ("rds/db-instance/prod", "delete"), ("rds/db-instance/prod", "*"),
    ("rds/db-instance/prod-*", "delete"), ("ec2/instance/i-1", "*"), ("s3/bucket/b", "*"),
    ("s3/bucket/b", "delete"), ("s3/bucket/b", "put"), ("s3/object/b/k", "*"),
    ("s3/object/b/logs/*", "delete"), ("kms/key-deletion/k1", "schedule"),
    ("secretsmanager/secret/s", "*"), ("secretsmanager/secret-value/s", "put"),
    ("autoscaling/auto-scaling-group/g", "*"), ("dynamodb/table/t", "*"),
    ("lambda/function/f", "*"), ("iam/role/r", "*"),
])
@pytest.mark.parametrize("scope", AWS_SCOPES, ids=lambda s: ",".join(s) or "none")
def test_every_listed_aws_form_is_one_the_interceptor_asks_about(tmp_path, records, pattern,
                                                                action, scope):
    rule = _aws_rule("r", pattern, [action], scope=scope)
    cov = _rule_cov(_compile_aws(tmp_path, rule), "r")
    _every_listed_form_asks(rule, cov, records.get("r"), ["--region", "r", "--profile", "p"])


@pytest.mark.parametrize("command,action", [
    ("rm s3://b/x", "delete"), ("rm s3://b --recursive", "delete"), ("mv s3://b/x f", "delete"),
    ("mv s3://b d --recursive", "delete"), ("sync d s3://b --delete", "delete"),
    ("cp f s3://b/x", "put"), ("cp d s3://b --recursive", "put"), ("mv f s3://b/x", "put"),
    ("mv d s3://b --recursive", "put"), ("sync d s3://b", "put"),
])
def test_every_aws_s3_option_read_from_a_file_is_listed(tmp_path, command, action):
    """Over aws-cli's own options of each high-level s3 command: when the real interceptor
    asks because the option's value is in a file, the report has that form."""
    from aegis_core.parser import _aws_s3_spec

    name = command.split()[0]
    asked = 0
    for option, words in _aws_s3_spec(name)["o"].items():
        if not words:
            continue  # a switch takes no value
        rule = _aws_rule("r", "s3/bucket/b", [action], scope={option: "v"})
        try:
            verdicts, notes = _ask(rule, f"aws s3 {command} --{option} file://f")
        except ValueError:
            continue
        if "ESCALATE" not in verdicts or f"{option}-unresolved" not in notes:
            continue
        asked += 1
        forms = _forms(_aws_record(tmp_path, rule), f"{option}-unresolved")
        assert [f for f in forms if f.startswith(f"aws s3 {name} ")
                and f.endswith(f" --{option} file://FILE")], (option, forms)
    assert asked >= 3


@pytest.mark.parametrize("key,value", [
    ("region", "us-east-1"), ("account", "123456789012"), ("profile", "prod"), ("env", "prod")])
def test_aws_scope_key_the_command_leaves_to_the_configuration(tmp_path, key, value):
    rule = _aws_rule("r", "rds/db-instance/*", ["delete"], scope={key: value})
    if key != "env":
        assert _ask(rule, "aws rds delete-db-instance --db-instance-identifier d") == (
            {"ESCALATE"}, {f"{key}-unresolved"})
    record = _aws_record(tmp_path, rule)
    assert [(e["note"], e["actions"]) for e in record] == [(f"{key}-unresolved", ["delete"])]


def test_aws_rule_on_every_name_or_not_compiled_has_nothing_to_declare(tmp_path):
    r = _compile_aws(tmp_path, _aws_rule("all", "rds/db-instance/*", ["delete"]),
                     _aws_rule("bucket", "s3/object/*", ["delete"]),
                     _aws_rule("none", "nosuch/type/x", ["delete"], scope={"region": "r"}),
                     _aws_rule("other", "pod/x", ["delete"], provider="kubernetes"))
    for rid in ("all", "bucket", "none", "other"):
        assert _rule_cov(r, rid)["client_unresolved"] == []


def test_aws_record_is_in_the_report_for_review(tmp_path):
    r = _compile_aws(tmp_path, _aws_rule("r", "rds/db-instance/prod", ["delete"]))
    assert ("- client unresolved (`target-unresolved`), action delete: the client asks, and this "
            "policy still decides, on aws rds delete-db-instance --cli-input-json file://FILE"
            ) in r.files["coverage.md"]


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
        "ae295ed53975a59765a9cb96ce255580272796102d163d14af6c8eb11744fe21")
    assert _digest(aws.policies) == (
        "e88ea7d1fda1abf2744af3eafb098335c4e7c838c9a5ad393d6e17bf973a68f8")
