"""aegis compile kubernetes: ValidatingAdmissionPolicies scoped to agent
identities (design v0.3, §6.6). Offline structure tests; the behaviour on a
real API server is checked by scripts/kube_acceptance.py on kind."""

import json
import re
import shutil

import pytest
import yaml

from aegis_core.cli import main
from aegis_core.compile.kubernetes import (
    KUBECTL_REQUESTS,
    REGISTRY,
    KubernetesTarget,
    clauses_for,
    compile_kubernetes,
    glob_to_re2,
    match_condition,
)
from aegis_core.identity import load_identity_model
from aegis_core.interceptor import AegisInterceptor
from aegis_core.parser import _KUBECTL_BUILTIN_KINDS, from_kubectl_multi
from aegis_core.signing import load_key, sign_file
from aegis_core.store import (
    Constraint,
    ConstraintStore,
    VerifiedSnapshot,
    _canonical,
    _constraint_to_dict,
)


def _rule(id, pattern, actions, effect="BLOCK", **kw):
    return Constraint.create(
        id=id, provider=kw.pop("provider", "kubernetes"), resource_pattern=pattern,
        actions=set(actions), effect=effect, constraint_class="deletion", principal="admin",
        source_ref="t", source_timestamp="2026-09-28T00:00:00+00:00", rule_text=id, **kw)


def _snap(*rules, excluded=()):
    records = tuple(_canonical(_constraint_to_dict(c)) for c in sorted(rules, key=lambda c: c.id))
    return VerifiedSnapshot._build(records=records, excluded=tuple(excluded), authority=(),
                                   inputs=(), settings=(), aegis_version="test")


def _model(tmp_path, **fields):
    doc = {"principal": "admin",
           "break_glass": [{"platform": "kubernetes", "kind": "group", "id": "aegis:break-glass"}],
           "trusted": [{"platform": "kubernetes", "kind": "group", "id": "platform-admins"},
                       {"platform": "kubernetes", "kind": "serviceaccount",
                        "id": "argocd:argocd-application-controller"}],
           **fields}
    doc = {k: v for k, v in doc.items() if v is not None}
    path = tmp_path / "agents.yaml"
    path.write_text(yaml.safe_dump(doc))
    return load_identity_model(path, authority_map={"admin": {"identity"}}, insecure=True)


def _compile(tmp_path, *rules, model=None, **target):
    return compile_kubernetes(_snap(*rules), model or _model(tmp_path),
                              KubernetesTarget(**{"cluster": "prod-us-east", "env": "prod",
                                                  **target}))


def _cov(result, rule_id):
    return next(r for r in result.coverage["rules"] if r["id"] == rule_id)


def _policy(result, rule_id):
    return next(d for d in result.policies if d["kind"] == "ValidatingAdmissionPolicy"
                and d["metadata"]["annotations"]["aegis.dev/rule"] == rule_id)


def _expr(result, rule_id):
    return _policy(result, rule_id)["spec"]["validations"][0]["expression"]


# --- identity -------------------------------------------------------------------------------


def test_deny_by_default_exempts_trusted_break_glass_and_the_control_plane(tmp_path):
    cond = match_condition(_model(tmp_path))
    assert '"system:serviceaccount:argocd:argocd-application-controller"' in cond
    assert '"platform-admins"' in cond and '"aegis:break-glass"' in cond
    assert "system:nodes" in cond and "system:serviceaccounts:kube-system" in cond
    assert "has(request.userInfo.groups)" in cond  # a caller may carry no groups
    assert "startsWith('system:')" in cond


def test_agents_only_restricts_listed_agents_minus_break_glass(tmp_path):
    model = _model(tmp_path, mode="agents-only", trusted=None, agents=[
        {"platform": "kubernetes", "kind": "serviceaccount", "id": "aegis-agents:coder"},
        {"platform": "kubernetes", "kind": "group", "id": "ai-agents"}])
    cond = match_condition(model)
    assert cond.startswith("(request.userInfo.username in ")
    assert '"system:serviceaccount:aegis-agents:coder"' in cond and '"ai-agents"' in cond
    assert '!(has(request.userInfo.groups) && request.userInfo.groups.exists(g, g in ' \
           '["aegis:break-glass"]))' in cond
    assert "system:nodes" not in cond  # nothing unlisted is an agent anyway


def test_every_policy_is_scoped_to_agents_and_fails_closed(tmp_path):
    r = _compile(tmp_path, _rule("n", "node/*", ["delete"]))
    for d in r.policies:
        if d["kind"] == "ValidatingAdmissionPolicy":
            assert d["spec"]["failurePolicy"] == "Fail"
            assert d["spec"]["matchConditions"][0]["name"] == "aegis-agent"
            names = [v["name"] for v in d["spec"]["variables"]]
            assert names[:3] == ["sub", "ns", "name"]


def test_request_fields_are_read_through_guarded_variables(tmp_path):
    """Found on kind: request.subResource is absent, not '', on a plain
    UPDATE, and the error failed closed (every agent deployment update
    denied)."""
    r = _compile(tmp_path, _rule("d", "deployment/*", ["scale", "delete"]),
                 _rule("ns", "*/*", ["delete"], scope={"namespace": "prod"}))
    for d in r.policies:
        spec = d.get("spec", {})
        text = json.dumps([spec.get("validations"), spec.get("matchConditions")])
        assert "request.subResource" not in text and "request.namespace" not in text
        assert "request.name" not in text
    variables = {v["name"]: v["expression"] for v in _policy(r, "d")["spec"]["variables"]}
    assert variables["sub"].startswith("has(request.subResource)")
    assert "oldObject.metadata.name" in variables["name"]  # per-item collection DELETE


# --- what compiles --------------------------------------------------------------------------


def test_delete_rules_read_the_name_and_cover_evictions(tmp_path):
    r = _compile(tmp_path, _rule("p", "pod/web-*", ["delete"], scope={"namespace": "prod"}))
    expr = _expr(r, "p")
    assert '(variables.name).matches("^web\\\\-.*$")' in expr
    assert 'variables.ns.matches("^prod$")' in expr
    assert 'variables.sub == "eviction"' in expr
    rules = _policy(r, "p")["spec"]["matchConstraints"]["resourceRules"]
    assert {tuple(x["resources"]) for x in rules} == {("pods",), ("pods/eviction",)}
    assert _cov(r, "p")["status"] == "partial"  # pods also go with their namespace or owner


@pytest.mark.parametrize("verb, kind, needle", [
    ("scale", "deployment", 'variables.sub == "scale"'),
    ("scale", "deployment", "object.spec.replicas != oldObject.spec.replicas"),
    ("set-image", "deployment", "object.spec.template.spec.containers.map(c, c.image)"),
    ("set-image", "cronjob", "object.spec.jobTemplate.spec.template.spec.containers"),
    ("set-image", "pod", "object.spec.containers.map(c, c.image)"),
    ("rollout-restart", "statefulset", "kubectl.kubernetes.io/restartedAt"),
    ("cordon", "node", "object.spec.unschedulable"),
    ("taint", "node", "object.spec.taints"),
    ("label", "configmap", "object.metadata.labels"),
    ("exec", "pod", 'variables.sub == "exec"'),
    ("port-forward", "pod", 'variables.sub == "portforward"'),
])
def test_diff_derived_and_connect_actions(tmp_path, verb, kind, needle):
    r = _compile(tmp_path, _rule("r", f"{kind}/*", [verb]))
    assert needle in _expr(r, "r")


@pytest.mark.parametrize("verb, kind", [
    ("get", "pod"), ("logs", "pod"), ("impersonate", "user"), ("scale", "daemonset"),
    ("exec", "deployment"), ("cordon", "pod"), ("hibernate", "pod"),
])
def test_unadmittable_actions_are_not_enforced(verb, kind):
    group, resource, ns, flags = REGISTRY.get(kind, ("*", kind + "s", True, frozenset()))
    clauses, why = clauses_for(verb, kind, flags)
    assert clauses == [] and why


def test_update_verbs_are_one_api_update(tmp_path):
    for verb in ("update", "patch", "edit", "replace"):
        clauses, _ = clauses_for(verb, "configmap", frozenset())
        assert [(c.operation, c.subresource) for c in clauses] == [("UPDATE", "*")]


def test_namespace_cascade(tmp_path):
    """`kubectl delete ns prod` is also a delete of */* in prod, on both
    layers (the parser emits the cascade intent)."""
    r = _compile(tmp_path, _rule("c", "*/*", ["delete"], scope={"namespace": "prod"}),
                 _rule("pods-only", "pod/*", ["delete"], scope={"namespace": "prod"}))
    assert '"namespaces"' in _expr(r, "c") and any(e.get("cascade") for e in
                                                  _cov(r, "c")["enforced"])
    assert '"namespaces"' not in _expr(r, "pods-only")  # the CLI cascade is */* only


def test_admission_objects_are_never_admitted(tmp_path):
    r = _compile(tmp_path, _rule("v", "validatingadmissionpolicy/*", ["delete"]))
    cov = _cov(r, "v")
    assert cov["status"] == "not-enforced" and "RBAC" in cov["not_enforced"][0]


@pytest.mark.parametrize("kind", [
    "tokenreview", "subjectaccessreview", "localsubjectaccessreview", "selfsubjectaccessreview",
    "selfsubjectrulesreview", "selfsubjectreview", "mutatingadmissionpolicy",
    "mutatingadmissionpolicybinding"])
def test_kinds_no_admission_policy_sees_are_not_reported_as_enforced(tmp_path, kind):
    r = _compile(tmp_path, _rule("v", f"{kind}/*", ["create", "apply", "delete"]))
    cov = _cov(r, "v")
    assert cov["status"] == "not-enforced" and "enforced" not in cov and "policy" not in cov
    assert cov["client_parity"]["status"] == "not-compiled"
    assert cov["not_enforced"] == [f"{kind}: the API server never shows this kind to an "
                                   "admission policy; RBAC is the control"]
    layer = " ".join(r.coverage["not_enforced_by_this_layer"]).lower()
    plural = {"mutatingadmissionpolicy": "mutatingadmissionpolicies",
              "mutatingadmissionpolicybinding": "their bindings"}.get(kind, kind)
    assert plural in layer


@pytest.mark.parametrize("verb, scope, hidden, seen", [
    ("create", {}, ["tokenreview", "mutatingadmissionpolicy"], []),
    ("apply", {}, ["tokenreview", "validatingadmissionpolicybinding"], []),
    ("*", {}, ["tokenreview", "validatingadmissionpolicy"], []),
    ("delete", {}, ["mutatingadmissionpolicy", "validatingadmissionpolicy"], ["review"]),
    ("label", {}, ["mutatingadmissionpolicy"], ["review"]),
    ("create", {"namespace": "prod"}, ["(localsubjectaccessreview)"], ["policybinding"]),
])
def test_a_rule_on_every_kind_names_the_kinds_no_policy_sees(tmp_path, verb, scope, hidden, seen):
    cov = _cov(_compile(tmp_path, _rule("all", "*/*", [verb], scope=scope)), "all")
    (line,) = cov["not_enforced"]
    assert cov["status"] == "partial" and "never shows" in line
    assert all(k in line for k in hidden) and not any(k in line for k in seen)


@pytest.mark.parametrize("verb, scope", [("delete", {"namespace": "prod"}), ("run", {})])
def test_a_rule_on_every_kind_that_covers_none_of_them_names_none(tmp_path, verb, scope):
    cov = _cov(_compile(tmp_path, _rule("all", "*/*", [verb], scope=scope)), "all")
    # custom objects in the namespace go with their CustomResourceDefinition, which has none
    assert cov["status"] == ("partial" if verb == "delete" else "exact")
    assert "not_enforced" not in cov and ("not_covered" in cov) is (verb == "delete")


@pytest.mark.parametrize("kind", ["validatingwebhookconfiguration",
                                  "mutatingwebhookconfiguration"])
def test_webhook_configurations_are_enforced(tmp_path, kind):
    """The API server shows them to admission policies (kind, 1.34.3 and 1.36.1)."""
    r = _compile(tmp_path, _rule("w", f"{kind}/*", ["delete"]))
    assert _cov(r, "w")["status"] == "exact"
    assert _policy(r, "w")["spec"]["matchConstraints"]["resourceRules"] == [
        {"apiGroups": ["admissionregistration.k8s.io"], "apiVersions": ["*"],
         "operations": ["DELETE"], "resources": [f"{kind}s"]}]
    for text in r.coverage["not_enforced_by_this_layer"]:
        assert "ebhook configurations are never" not in text
    assert kind not in str(_cov(_compile(tmp_path, _rule("a", "*/*", ["*"])), "a"))


def test_unknown_kinds_are_compiled_across_groups(tmp_path):
    r = _compile(tmp_path, _rule("cert", "certificate/*", ["delete"]))
    cov = _cov(r, "cert")
    assert cov["status"] == "partial" and "any API group" in cov["over_enforced"][0]
    rules = _policy(r, "cert")["spec"]["matchConstraints"]["resourceRules"]
    assert rules == [{"apiGroups": ["*"], "apiVersions": ["*"], "operations": ["DELETE"],
                      "resources": ["certificates"]}]


@pytest.mark.parametrize("kind", sorted(_KUBECTL_BUILTIN_KINDS))
def test_every_built_in_kind_compiles_to_its_real_resource(tmp_path, kind):
    """The parser's table is a copy of `kubectl api-resources`: the plural comes first
    (endpoints is its own)."""
    plural = "endpoints" if kind == "endpoints" else _KUBECTL_BUILTIN_KINDS[kind][0]
    group, resource, _namespaced, flags = REGISTRY[kind]
    assert resource == plural and group != "*"
    if "unadmitted" not in flags:
        r = _compile(tmp_path, _rule("r", f"{kind}/*", ["delete"]))
        rules = _policy(r, "r")["spec"]["matchConstraints"]["resourceRules"]
        assert {"apiGroups": [group], "apiVersions": ["*"], "operations": ["DELETE"],
                "resources": [plural]} in rules


@pytest.mark.parametrize("kind, resources", [
    ("widget", ["widgets"]), ("gateway", ["gateways"]), ("certificate", ["certificates"]),
    ("clusterpolicy", ["clusterpolicies"]), ("gatewayclass", ["gatewayclasses", "gatewayclass"]),
    ("mesh", ["meshes"]), ("switch", ["switches"]), ("sandbox", ["sandboxes"]),
    ("prometheus", ["prometheuses", "prometheus"]), ("widgets", ["widgetses", "widgets"]),
])
def test_a_custom_kind_is_compiled_under_its_likely_plurals(tmp_path, kind, resources):
    r = _compile(tmp_path, _rule("r", f"{kind}/*", ["delete"]))
    rules = _policy(r, "r")["spec"]["matchConstraints"]["resourceRules"]
    assert sorted(x["resources"][0] for x in rules) == sorted(resources)
    (missing,) = _cov(r, "r")["not_enforced"]
    assert "has another plural" in missing


def test_a_rule_that_compiles_to_nothing_says_so(tmp_path):
    r = _compile(tmp_path, _rule("reads", "pod/*", ["get"]), _rule("ok", "pod/*", ["delete"]),
                 _rule("other", "pod/*", ["delete"], scope={"env": "staging"}))
    for rule_id in ("reads", "other"):
        cov = _cov(r, rule_id)
        assert cov["client_unresolved"] == [] and "no server-side policy" in cov["no_server_policy"]
    assert "no_server_policy" not in _cov(r, "ok")
    report = r.files["coverage.md"]
    assert ("**No server-side policy for 1 rule**: nothing in this output enforces "
            "`reads`.") in report
    assert 'The rules under "Not applicable to this target" (1) have no policy' in report
    assert "- **no server-side policy**: this rule produced" in report


def test_the_report_says_how_a_dry_run_is_treated(tmp_path):
    r = _compile(tmp_path, _rule("ok", "pod/*", ["delete"]))
    assert "--dry-run=server" in r.coverage["dry_run"] and "dryRun=All" in r.coverage["dry_run"]
    assert "## Dry runs" in r.files["coverage.md"]
    # what the sentence says: no condition looks at dryRun, and the client allows a dry run
    assert "dryRun" not in r.files["policies.yaml"]
    store = ConstraintStore({"admin": {"deletion"}})
    store.add_constraint(_rule("ok", "pod/*", ["delete"]))
    for flag, verdict in (("", "BLOCK"), ("--dry-run=server", "ALLOW")):
        (intent,) = from_kubectl_multi(f"kubectl delete pod x -n a {flag}".split())
        assert AegisInterceptor(store).intercept(intent).verdict == verdict


def test_env_cluster_and_other_scopes(tmp_path):
    prod = _rule("p", "node/*", ["delete"], scope={"env": "prod"})
    assert _cov(_compile(tmp_path, prod), "p")["status"] == "exact"
    assert _cov(_compile(tmp_path, prod, env="staging"), "p")["status"] == "not-applicable"
    assert _cov(_compile(tmp_path, prod, env=None), "p")["status"] == "over-enforced"
    other = _rule("o", "node/*", ["delete"], scope={"context": "staging"})
    assert _cov(_compile(tmp_path, other), "o")["status"] == "not-applicable"
    wide = _rule("w", "node/*", ["delete"], scope={"all": True})
    assert _cov(_compile(tmp_path, wide), "w")["status"] == "over-enforced"


def test_time_windows_rate_limits_and_escalate(tmp_path):
    r = _compile(
        tmp_path,
        _rule("tw", "node/*", ["delete"],
              time_window={"days": ["sat"], "start": "00:00", "end": "24:00", "tz": "UTC"}),
        _rule("esc", "node/*", ["cordon"], effect="ESCALATE"),
        _rule("gcp", "project/*", ["delete"], provider="gcp"))
    assert _cov(r, "tw")["status"] == "not-enforced" and "no clock" in \
        _cov(r, "tw")["not_enforced"][0]
    assert _cov(r, "esc")["status"] == "over-enforced"
    assert _cov(r, "gcp")["status"] == "not-applicable"
    omitted = _compile(tmp_path, _rule("esc", "node/*", ["cordon"], effect="ESCALATE"),
                       escalate="omit")
    assert _cov(omitted, "esc")["status"] == "not-enforced"


def test_glob_to_re2():
    for glob, yes, no in (("prod-*", "prod-web", "dev-web"), ("web-?", "web-1", "web-10"),
                          ("db[0-9]", "db1", "dbx"), ("x[!a]", "xb", "xa"), ("a.b", "a.b", "aXb")):
        rx = glob_to_re2(glob)
        assert re.fullmatch(rx, yes) and not re.fullmatch(rx, no), (glob, rx)


def test_guardrails_policy_is_always_present(tmp_path):
    r = _compile(tmp_path)
    (g,) = [d for d in r.policies if d["metadata"]["name"] == "aegis-guardrails"
            and d["kind"] == "ValidatingAdmissionPolicy"]
    texts = [v["expression"] for v in g["spec"]["validations"]]
    assert any("'token'" in t for t in texts)
    assert any("serviceAccountName" in t for t in texts)
    resources = {r for rr in g["spec"]["matchConstraints"]["resourceRules"]
                 for r in rr["resources"]}
    assert {"serviceaccounts/token", "pods", "deployments", "cronjobs"} <= resources


def test_report_only_warns_and_enforce_denies(tmp_path):
    r = _compile(tmp_path, _rule("n", "node/*", ["delete"]))
    bindings = [d for d in r.policies if d["kind"] == "ValidatingAdmissionPolicyBinding"]
    assert all(b["spec"]["validationActions"] == ["Warn", "Audit"] for b in bindings)
    e = _compile(tmp_path, _rule("n", "node/*", ["delete"]),
                 model=_model(tmp_path, enforcement="enforce"))
    bindings = [d for d in e.policies if d["kind"] == "ValidatingAdmissionPolicyBinding"]
    assert all(b["spec"]["validationActions"] == ["Deny", "Audit"] for b in bindings)


def test_refuses_without_kubernetes_break_glass(tmp_path):
    model = _model(tmp_path, break_glass=[
        {"platform": "aws", "kind": "role", "id": "arn:aws:iam::111122223333:role/BreakGlass"}],
        trusted=None)
    with pytest.raises(ValueError, match="no break-glass identity for kubernetes"):
        _compile(tmp_path, model=model)


def test_output_is_deterministic_and_self_describing(tmp_path):
    rules = (_rule("a", "node/*", ["delete"]), _rule("b", "pod/*", ["exec"]))
    one, two = _compile(tmp_path, *rules), _compile(tmp_path, *reversed(rules))
    assert one.files == two.files
    m = one.manifest
    assert m["policies"]["aegis-a"] == "a" and m["policies"]["aegis-guardrails"] == \
        "self-protection"
    docs = list(yaml.safe_load_all(one.files["policies.yaml"]))
    assert all(d["metadata"]["labels"]["app.kubernetes.io/managed-by"] == "aegis" for d in docs)
    assert all(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", d["metadata"]["name"]) for d in docs)


def test_policy_names_are_valid_and_unique(tmp_path):
    r = _compile(tmp_path, _rule("Block_Nodes!", "node/*", ["delete"]))
    name = _cov(r, "Block_Nodes!")["policy"]
    assert re.fullmatch(r"aegis-block-nodes-[0-9a-f]{8}", name)


# --- CLI ---------------------------------------------------------------------------------------


def test_cli_compile_kubernetes(tmp_path, monkeypatch, capsys):
    key = load_key("file:data/example-signing.key")
    monkeypatch.setenv("AEGIS_SIGNING_KEY", key.hex())
    d = tmp_path / "policy"
    shutil.copytree("data", d, ignore=shutil.ignore_patterns("corpus", "sources-forged"))
    shutil.copy(d / "agents.example.yaml", d / "agents.yaml")
    sign_file(d / "agents.yaml", key)
    out = tmp_path / "out"
    argv = ["compile", "kubernetes", "--config-dir", str(d), "--cluster", "prod-us-east"]
    assert main([*argv, "--out", str(out)]) == 0
    assert "report-only" in capsys.readouterr().out
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["env"] == "prod"  # environments.yaml kubernetes.contexts
    cov = json.loads((out / "coverage.json").read_text())
    assert _cov_status(cov, "no-delete-nodes") == "exact"
    assert main([*argv, "--check", str(out)]) == 0
    (out / "policies.yaml").write_text("edited\n")
    assert main([*argv, "--check", str(out)]) == 1


def _cov_status(cov, rule_id):
    return next(r["status"] for r in cov["rules"] if r["id"] == rule_id)



def test_set_image_covers_init_containers(tmp_path):
    """Review of #20: kubectl set image also updates init containers."""
    expr = _expr(_compile(tmp_path, _rule("i", "deployment/*", ["set-image"])), "i")
    assert "has(object.spec.template.spec.initContainers)" in expr
    assert "oldObject.spec.template.spec.initContainers.map(c, c.image)" in expr


def test_rollout_undo_compares_the_whole_template(tmp_path):
    """Review of #20: an annotation-only revision rolled back must match."""
    r = _compile(tmp_path, _rule("u", "deployment/*", ["rollout-undo"]))
    assert "object.spec.template != oldObject.spec.template" in _expr(r, "u")
    # review of #20: that also denies a restart, set image or apply of a
    # changed template, which the client allows -- over-enforced, not exact
    cov = _cov(r, "u")
    assert cov["status"] == "over-enforced" and "every template change" in \
        cov["over_enforced"][0]
    cov = _cov(_compile(tmp_path, _rule("c", "cronjob/*", ["rollout-undo"])), "c")
    assert cov["status"] == "not-enforced"


@pytest.mark.parametrize("verb", ["apply", "patch", "update"])
def test_apply_and_update_verbs_are_over_enforced(tmp_path, verb):
    """End-to-end corpus run: admission sees CREATE/UPDATE, not the client
    verb, so an apply or patch rule also denies create, set image and label,
    which the client allows -- over-enforced, not exact."""
    r = _compile(tmp_path, _rule("v", "deployment/*", [verb]))
    cov = _cov(r, "v")
    assert cov["status"] == "over-enforced"
    note = next(o for o in cov["over_enforced"] if f"deployment {verb}:" in o)
    resources = {res for d in r.policies if d["kind"] == "ValidatingAdmissionPolicy"
                 and d["metadata"]["annotations"]["aegis.dev/rule"] == "v"
                 for rr in d["spec"]["matchConstraints"]["resourceRules"]
                 for res in rr["resources"]}
    if verb == "apply":
        # review of #51: kubectl scale updates deployments/scale, which an
        # apply rule (the object only) does not match -- the note must say so
        assert resources == {"deployments"}
        assert "scale subresource" in note and "does not match" in note
    else:
        assert "deployments/*" in resources and "scale" in note


@pytest.mark.parametrize("namespace", ["*", "prod"])
def test_namespace_scope_never_matches_cluster_scoped_requests(tmp_path, namespace):
    """Review of #20: the client never matches a namespace scope when the
    intent has no namespace; a cluster-scoped request has namespace ''."""
    r = _compile(tmp_path, _rule("n", "node/*", ["delete"], scope={"namespace": namespace}),
                 _rule("all", "*/*", ["delete"], scope={"namespace": namespace}))
    n = _cov(r, "n")
    assert n["status"] == "not-enforced" and "cluster-scoped" in n["not_enforced"][0]
    assert "variables.ns != ''" in _expr(r, "all")


# --- client parity: a separate field from the coverage status ---------------------------------

# One kubectl spelling of every write in KUBECTL_REQUESTS; {t} is the rule's
# kind/name, so an ALLOW below is about the verb and not about the target.
_SPELLINGS = {
    "annotate": "annotate {t} a=b",
    "apply": "apply -f web.yaml",
    "attach": "attach web",
    "auth": "auth reconcile -f web.yaml",
    "autoscale": "autoscale {t}",
    "certificate": "certificate approve web",
    "cordon": "cordon web",
    "cp": "cp web:/a b",
    "create": "create -f web.yaml",
    "debug": "debug web --image=x",
    "delete": "delete {t}",
    "drain": "drain web",
    "edit": "edit {t}",
    "exec": "exec web -- ls",
    "expose": "expose {t}",
    "label": "label {t} a=b",
    "patch": "patch {t} -p {}",
    "port-forward": "port-forward web 80",
    "replace": "replace -f web.yaml",
    "rollout-pause": "rollout pause {t}",
    "rollout-restart": "rollout restart {t}",
    "rollout-resume": "rollout resume {t}",
    "rollout-undo": "rollout undo {t}",
    "run": "run web --image=x",
    "scale": "scale {t} --replicas=1",
    "set-env": "set env {t} A=b",
    "set-image": "set image {t} web=x",
    "set-resources": "set resources {t} --limits=cpu=1",
    "taint": "taint {t} a=b:NoSchedule",
    "uncordon": "uncordon web",
}
# What `kubectl --help` lists that is not in KUBECTL_REQUESTS, so a new write
# has to be placed. Reads, and local commands, send nothing admission sees.
_READS_AND_LOCAL = {
    "api-resources", "api-versions", "cluster-info", "completion", "config", "describe",
    "explain", "get", "kuberc", "kustomize", "logs", "plugin", "rollout history",
    "rollout status", "top", "version", "wait", "auth can-i", "auth whoami",
}
# Writes the hook's parser rejects, so the client refuses them.
_CLIENT_REFUSES = ["set selector", "set serviceaccount", "set subject",
                   "diff -f x.yaml", "proxy", "events"]
_KUBECTL_COMMANDS = {
    "annotate", "apply", "attach", "auth reconcile", "autoscale", "certificate approve",
    "certificate deny", "cordon", "cp", "create", "debug", "delete", "drain", "edit", "exec",
    "expose", "label", "patch", "port-forward", "replace", "rollout pause", "rollout restart",
    "rollout resume", "rollout undo", "run", "scale", "set env", "set image", "set resources",
    "taint", "uncordon",
}
_WRITERS = ["apply", "edit", "patch", "replace"]
_UPDATES_DEPLOYMENT = ["annotate", "edit", "label", "replace", "rollout-pause", "rollout-restart",
                       "rollout-resume", "rollout-undo", "set-env", "set-image", "set-resources"]


def test_every_write_in_the_table_is_spelled_and_parses_to_its_action():
    assert set(_SPELLINGS) == set(KUBECTL_REQUESTS)
    for verb, spelled in _SPELLINGS.items():
        intents = from_kubectl_multi(["kubectl", *spelled.replace("{t}", "pod/web").split()])
        assert verb in {i.action for i in intents}


def test_every_kubectl_command_is_placed():
    """Against the lists in `kubectl --help` and its rollout, set, auth and
    certificate subcommands: a write, a read, or refused by the parser."""
    actions = {c.replace("set ", "set-").replace("rollout ", "rollout-")
               .replace("certificate approve", "certificate").replace("certificate deny",
                                                                      "certificate")
               .replace("auth reconcile", "auth") for c in _KUBECTL_COMMANDS}
    assert actions == set(KUBECTL_REQUESTS)
    assert not _KUBECTL_COMMANDS & _READS_AND_LOCAL
    for refused in _CLIENT_REFUSES:
        with pytest.raises(ValueError):
            from_kubectl_multi(["kubectl", *refused.split()])


@pytest.mark.parametrize("pattern,verb,status,widened", [
    ("deployment/*", "set-image", "exact", [*_WRITERS, "rollout-undo"]),
    ("deployment/*", "rollout-restart", "exact", [*_WRITERS, "rollout-undo"]),
    ("deployment/*", "scale", "exact", _WRITERS),
    ("deployment/*", "label", "exact", _WRITERS),
    ("deployment/*", "annotate", "exact", _WRITERS),
    ("node/*", "cordon", "exact", ["apply", "drain", "edit", "patch", "replace"]),
    ("node/*", "uncordon", "exact", _WRITERS),
    ("node/*", "taint", "exact", _WRITERS),
    ("deployment/*", "delete", "partial", ["apply", "replace"]),
    ("pod/*", "delete", "partial", ["apply", "create", "debug", "drain", "replace", "run"]),
    ("pod/*", "create", "exact", ["apply", "debug", "replace", "run"]),
    ("service/*", "create", "exact", ["apply", "replace", "run"]),
    ("service/*", "delete", "partial", ["apply", "replace", "run"]),
    ("horizontalpodautoscaler/*", "create", "exact", ["apply", "replace"]),
    ("role/*", "create", "exact", ["apply", "auth", "replace"]),
    ("pod/*", "exec", "exact", ["cp", "create"]),
    ("pod/*", "attach", "exact", ["create", "debug", "run"]),
    ("pod/*", "run", "exact", ["apply", "create", "debug", "replace"]),
    ("pod/*", "port-forward", "exact", ["create"]),
    ("deployment/*", "patch", "over-enforced",
     sorted(["apply", "scale", *_UPDATES_DEPLOYMENT])),
    ("deployment/*", "apply", "over-enforced",
     sorted(["create", "patch", *_UPDATES_DEPLOYMENT])),
    ("deployment/*", "rollout-undo", "over-enforced",
     [*_WRITERS, "rollout-restart", "set-env", "set-image", "set-resources"]),
    ("node/*", "patch", "over-enforced",
     ["annotate", "apply", "cordon", "drain", "edit", "label", "replace", "taint", "uncordon"]),
    ("pod/*", "patch", "over-enforced",
     ["annotate", "apply", "debug", "edit", "label", "replace", "set-env", "set-image",
      "set-resources"]),
    ("certificatesigningrequest/*", "patch", "over-enforced",
     ["annotate", "apply", "certificate", "edit", "label", "replace"]),
    ("role/*", "patch", "over-enforced", ["annotate", "apply", "auth", "edit", "label", "replace"]),
])
def test_client_parity_table_against_the_real_parser_and_interceptor(tmp_path, pattern, verb,
                                                                     status, widened):
    """The status stays what it was; the record adds what the client allows.
    Every verb the record names really passes the client hook on this rule
    alone, and the rule's own verb, the control, does not."""
    rule = _rule("r", pattern, [verb])
    cov = _cov(_compile(tmp_path, rule), "r")
    assert cov["status"] == status
    assert cov["client_parity"]["widened_verbs"] == widened
    assert cov["client_parity"]["status"] == ("wider-than-client" if widened else "same")
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    gate = AegisInterceptor(store)

    def verdicts(action):
        spelled = _SPELLINGS[action].replace("{t}", pattern.replace("*", "web"))
        return {gate.intercept(i).verdict for i in from_kubectl_multi(
            ["kubectl", *spelled.split()])}

    for action in widened:
        assert verdicts(action) == {"ALLOW"}, action
    assert verdicts(verb) != {"ALLOW"}


def test_the_table_exercises_every_write_in_it():
    params = next(m for m in test_client_parity_table_against_the_real_parser_and_interceptor
                  .pytestmark if m.name == "parametrize").args[1]
    named = {v for _p, verb, _s, widened in params for v in [verb, *widened]}
    # expose and autoscale are read by the client as creating their object, so a create
    # rule on it holds there: they leave the widened lists (test below)
    from aegis_core.compile.kubernetes import _CLIENT_CREATES

    assert set(KUBECTL_REQUESTS) - set(_CLIENT_CREATES) <= named


@pytest.mark.parametrize("pattern,spelled", [
    ("service/*", "expose deploy web --port=80"),
    ("horizontalpodautoscaler/*", "autoscale deploy web --max=3"),
])
def test_a_create_rule_holds_on_the_client_for_expose_and_autoscale(pattern, spelled):
    rule = _rule("r", pattern, ["create"])
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    gate = AegisInterceptor(store)
    verdicts = {gate.intercept(i).verdict for i in from_kubectl_multi(
        ["kubectl", *spelled.split()])}
    assert "BLOCK" in verdicts


def test_client_parity_of_a_field_rule_matches_the_compiled_expression(tmp_path):
    """What the record claims is what the policy is: an UPDATE of the object
    with the images changed, and nothing in it that could name a client verb."""
    r = _compile(tmp_path, _rule("r", "deployment/*", ["set-image"]))
    expr = _expr(r, "r")
    assert 'request.operation == "UPDATE"' in expr and 'variables.sub == ""' in expr
    assert "containers.map(c, c.image)" in expr
    assert "fieldManager" not in expr and "userAgent" not in expr


@pytest.mark.parametrize("pattern,verb,spelled,listed", [
    ("deployment/*", "delete", "replace --force -f deployment.yaml", "replace"),
    ("deployment/*", "delete", "apply --prune -l a=b -f deployment.yaml", "apply"),
    ("deployment/*", "delete", "apply --force -f deployment.yaml", "apply"),
    ("pod/*", "delete", "run web --rm -i --image=x", "run"),
    ("pod/*", "delete", "debug web --copy-to=c --replace --image=x", "debug"),
    ("pod/*", "delete", "drain web --disable-eviction", "drain"),
    ("pod/*", "create", "replace --force -f pod.yaml", "replace"),
    ("pod/*", "create", "debug web --copy-to=c --image=x", "debug"),
    ("pod/*", "patch", "debug web --image=x", "debug"),
    ("service/*", "create", "run web --image=x --expose --port=80", "run"),
    ("service/*", "delete", "run web --image=x --rm -i --expose --port=80", "run"),
    ("pod/*", "delete", "create --raw /api/v1/namespaces/n/pods/x/eviction -f e.json", "create"),
    ("pod/*", "exec", "create --raw /api/v1/namespaces/n/pods/x/exec -f e.json", "create"),
    ("deployment/*", "scale", "replace --raw /apis/apps/v1/namespaces/n/deployments/x/scale "
                              "-f e.json", "replace"),
])
def test_client_parity_lists_a_verb_whose_flag_changes_the_request(tmp_path, pattern, verb,
                                                                   spelled, listed):
    """kubectl sends these (checked on kind) and the client decides on the verb."""
    rule = _rule("r", pattern, [verb])
    parity = _cov(_compile(tmp_path, rule), "r")["client_parity"]
    assert parity["status"] == "wider-than-client" and listed in parity["widened_verbs"]
    if "--raw" in spelled:
        # a raw write to a subresource names nothing the parser can match: the client
        # refuses it (review round 14) rather than allowing it
        with pytest.raises(ValueError):
            from_kubectl_multi(["kubectl", *spelled.split()])
        return
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    gate = AegisInterceptor(store)
    intents = from_kubectl_multi(["kubectl", *spelled.split()])
    if "--prune" in spelled:
        # the client reads the prune as deletes of the kinds it may prune (review round 22):
        # a delete rule on them holds there too
        assert {gate.intercept(i).verdict for i in intents} != {"ALLOW"}
        return
    assert {gate.intercept(i).verdict for i in intents} == {"ALLOW"}


@pytest.mark.parametrize("pattern,verb,spelled", [
    ("pod/*", "exec", "exec deploy/web -- ls"),
    ("pod/*", "attach", "attach deploy/web"),
    ("pod/*", "port-forward", "port-forward deploy/web 80"),
    ("deployment/*", "delete", "delete all --all"),
    ("deployment/*", "label", "label all --all a=b"),
    ("service/*", "run", "run web --image=x --expose --port=80"),
    ("service/web", "run", "run web --image=x --expose --port=80"),
])
def test_the_own_verb_on_another_name_is_refused_by_the_client_too(
        tmp_path, pattern, verb, spelled):
    """The policy sees the pods or deployments behind these, and so does the
    client (#64): the record is right not to list a rule's own verb."""
    rule = _rule("r", pattern, [verb])
    assert verb not in _cov(_compile(tmp_path, rule), "r")["client_parity"]["widened_verbs"]
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    gate = AegisInterceptor(store)
    intents = from_kubectl_multi(["kubectl", *spelled.split()])
    assert "BLOCK" in {gate.intercept(i).verdict for i in intents}


def test_a_run_rule_on_services_lists_the_other_verbs_and_not_run(tmp_path):
    """Plain `kubectl run` sends no Service request, and with --expose the client
    decides on it too (#73), so the record is unchanged."""
    cov = _cov(_compile(tmp_path, _rule("r", "service/*", ["run"])), "r")
    assert cov["status"] == "exact"
    assert cov["client_parity"]["widened_verbs"] == ["apply", "create", "expose", "replace"]


def test_client_parity_for_a_rule_on_any_action_and_with_listed_verbs(tmp_path):
    every = _cov(_compile(tmp_path, _rule("r", "deployment/*", ["*"])), "r")
    assert every["client_parity"] == {"status": "same", "widened_verbs": []}
    both = _cov(_compile(tmp_path, _rule("r", "deployment/*", ["set-image", "patch"])), "r")
    assert "patch" not in both["client_parity"]["widened_verbs"]
    assert "edit" in both["client_parity"]["widened_verbs"]


def test_client_parity_where_nothing_compiled(tmp_path):
    r = _compile(tmp_path, _rule("gone", "deployment/*", ["get"]),
                 _rule("other", "x/*", ["delete"], provider="terraform"))
    for rid in ("gone", "other"):
        assert _cov(r, rid)["client_parity"] == {"status": "not-compiled", "widened_verbs": []}


def test_client_parity_is_in_the_report_for_review(tmp_path):
    r = _compile(tmp_path, _rule("wide", "deployment/*", ["set-image"]),
                 _rule("same", "deployment/*", ["*"]))
    report = r.files["coverage.md"]
    assert "### `wide`: exact" in report
    assert ("- client parity: this policy also denies apply, edit, patch, replace, rollout-undo "
            "when they send a request it covers") in report
    assert report.count("client parity") == 1
    cov = json.loads(r.files["coverage.json"])
    assert {x["id"]: x["status"] for x in cov["rules"]} == {"same": "partial", "wide": "exact"}


@pytest.mark.parametrize("verb", ["set-env", "set-resources"])
def test_set_env_and_set_resources_rules_are_client_only(tmp_path, verb):
    """The client hook parses them; the compiler has no field condition for them, so a rule
    on them reports it is not enforced at admission (a patch rule on the kind covers them)."""
    cov = _cov(_compile(tmp_path, _rule("r", "deployment/*", [verb])), "r")
    assert cov["status"] == "not-enforced"
    patch = _cov(_compile(tmp_path, _rule("p", "deployment/*", ["patch"])), "p")
    assert verb in patch["client_parity"]["widened_verbs"]


def test_refusal_of_an_escalate_rule_says_a_person_can_approve(tmp_path):
    result = _compile(tmp_path, _rule("ask", "deployment/*", ["scale"], effect="ESCALATE"),
                      _rule("no", "statefulset/*", ["scale"]))
    said = {d["metadata"]["name"]: d["spec"]["validations"][0]["messageExpression"]
            for d in yaml.safe_load_all(result.files["policies.yaml"])
            if d["kind"] == "ValidatingAdmissionPolicy"
            and d["metadata"]["name"] != "aegis-guardrails"}
    assert said["aegis-ask"].startswith(
        '"aegis: rule ask blocks this request without a person\'s approval. Ask your operator, '
        'who can approve it and run it as a trusted identity: " + request.operation')
    assert said["aegis-no"].startswith('"aegis: rule no blocks this request: "')
    assert "approv" not in said["aegis-no"]


def _said(result, rule_id):
    r = _cov(result, rule_id)
    return ({(e["kind"], e["action"]): e for e in r["enforced"]}, r.get("not_enforced", []), r)


@pytest.mark.parametrize("pattern, verbs, verb, requests, through", [
    ("deployment/*", ["patch", "set-env"], "set-env", ["UPDATE deployments"], ["patch"]),
    ("deployment/*", ["apply", "set-resources"], "set-resources", ["UPDATE deployments"],
     ["apply"]),
    ("*/*", ["edit", "scale"], "scale", ["UPDATE */scale"], ["edit"]),
    ("*/*", ["apply", "patch", "set-image"], "set-image", ["UPDATE *"], ["apply", "patch"]),
])
def test_a_verb_the_rules_other_verbs_deny_is_not_called_unenforced(
        tmp_path, pattern, verbs, verb, requests, through):
    result = _compile(tmp_path, _rule("r", pattern, verbs))
    enforced, missing, _ = _said(result, "r")
    e = enforced[(pattern.split("/")[0], verb)]
    assert e["requests"] == requests and e["through"] == through
    assert not [t for t in missing if verb in t or "scale" in t or "containers" in t]
    said = f"denied because this rule also names {', '.join(through)}"
    assert said in result.files["coverage.md"]
    alone = _compile(tmp_path, _rule("r", pattern, [v for v in verbs if v != verb]))
    assert _expr(result, "r") == _expr(alone, "r")  # only the report changes


@pytest.mark.parametrize("pattern, verbs, text", [
    # a condition: only updates that change the image are denied
    ("deployment/*", ["set-env", "set-image"], "action 'set-env' has no admission equivalent"),
    # apply has no clause on the scale subresource, which kubectl scale updates
    ("*/*", ["apply", "scale"], "* has no scale subresource"),
    ("*/*", ["delete", "set-image"], "* has no containers"),
    ("*/*", ["exec", "patch"], "exec applies to pods"),
    ("*/*", ["drain", "patch"], "drain applies to nodes"),
    # these create an object with another name than the one the rule names
    ("service/web", ["create", "expose"], "creates a Service named after the target"),
    ("pod/web", ["attach", "create", "debug", "delete", "patch"], "action 'debug' has no"),
    # the verb sends nothing to this kind
    ("configmap/*", ["patch", "set-image"], "configmap has no containers"),
])
def test_a_verb_they_do_not_deny_stays_unenforced(tmp_path, pattern, verbs, text):
    _, missing, r = _said(_compile(tmp_path, _rule("r", pattern, verbs)), "r")
    assert any(text in t for t in missing) and r["status"] == "partial"


def test_the_report_says_how_to_read_a_record(tmp_path):
    md = _compile(tmp_path, _rule("r", "deployment/*", ["patch"])).files["coverage.md"]
    assert md.index("## How to read a record") < md.index("## Rules")
    assert "the server accepts it unless RBAC" in md and "not exact strings" in md


@pytest.mark.parametrize("verbs, matched", [
    (["apply"], False), (["apply", "delete"], False), (["apply", "edit"], True),
    (["apply", "scale"], True)])
def test_apply_says_that_scale_is_not_matched_only_when_it_is_not(tmp_path, verbs, matched):
    over = _cov(_compile(tmp_path, _rule("r", "deployment/*", verbs)), "r")["over_enforced"]
    said = next(t for t in over if t.startswith("deployment apply:"))
    assert ("which this rule does not match" in said) is not matched


def test_the_report_says_that_a_scoped_rule_reaches_the_namespace_object(tmp_path):
    text = "admission sees a Namespace object as inside itself"
    for pattern, verbs, scope, said in (
            ("*/*", ["patch"], {"namespace": "prod"}, True),
            ("*/*", ["label"], {"namespace": "prod"}, True),
            ("*/*", ["delete"], {"namespace": "prod"}, False),
            ("*/*", ["patch"], {}, False),
            ("*/web", ["patch"], {"namespace": "prod"}, False),
            ("deployment/*", ["patch"], {"namespace": "prod"}, False)):
        cov = _cov(_compile(tmp_path, _rule("r", pattern, verbs, scope=scope)), "r")
        hits = [t for t in cov.get("over_enforced", []) if text in t]
        assert bool(hits) is said
        # it promises no more than the clauses: a label rule does not deny an annotation
        assert not said or f"denies for {verbs[0]} it also" in hits[0]
