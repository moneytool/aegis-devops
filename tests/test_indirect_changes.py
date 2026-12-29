"""Changes that reach a protected object without a request on it, and rules that spell a kind
another way: what the compiled policy denies, what the client decides, and what the report says."""

import datetime as dt
import json

import pytest
from test_compile_kubernetes import _compile, _cov, _expr, _policy, _rule

from aegis_core.compile.kubernetes import REGISTRY
from aegis_core.interceptor import AegisInterceptor
from aegis_core.ledger import DecisionLedger
from aegis_core.parser import _KUBECTL_BUILTIN_KINDS, from_kubectl_multi
from aegis_core.store import ConstraintStore, validate_constraint_dict

NOW = dt.datetime(2026, 12, 28, 12, tzinfo=dt.UTC)


def _verdict(rule, command):
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    interceptor = AegisInterceptor(store)
    verdicts = [interceptor.intercept(i, now=NOW).verdict
                for i in from_kubectl_multi(["kubectl", *command.split()])]
    return next((v for v in ("BLOCK", "ESCALATE") if v in verdicts), "ALLOW")


def _deletes(cov):
    return [e for e in cov["enforced"] if e["action"] in ("delete", "*")]


# --- deletion of a namespace ----------------------------------------------------------------


@pytest.mark.parametrize("pattern, actions, scope", [
    ("*/*", ["delete"], {}), ("*", ["delete"], {}), ("*/*", ["*"], {}),
    ("namespace/*", ["delete"], {}), ("n*/*", ["delete"], {}),
    ("*/*", ["delete"], {"namespace": "prod"}),
    ("*/*", ["*"], {"namespace": ["prod", "pay-*"]}),
])
def test_rules_that_deny_the_deletion_of_the_namespace(tmp_path, pattern, actions, scope):
    r = _compile(tmp_path, _rule("r", pattern, actions, scope=scope))
    cov = _cov(r, "r")
    resources = {x["resources"][0]
                 for x in _policy(r, "r")["spec"]["matchConstraints"]["resourceRules"]
                 if "DELETE" in x["operations"]}
    assert resources & {"*", "namespaces"}
    if scope:
        assert 'request.resource.resource == "namespaces"' in _expr(r, "r")
    assert not [t for t in cov.get("not_covered", []) if "DELETE namespaces" in t]
    assert not any("DELETE namespaces" in e.get("except", []) for e in cov["enforced"])


@pytest.mark.parametrize("pattern", ["secret/*", "persistentvolumeclaim/data", "deployment/web",
                                     "pod/*", "pvc/*", "*/web", "widget/*"])
@pytest.mark.parametrize("scope", [{}, {"namespace": "prod"}])
@pytest.mark.parametrize("actions", [["delete"], ["*"]])
def test_rules_on_some_kinds_or_names_say_that_deleting_the_namespace_passes(
        tmp_path, pattern, scope, actions):
    """Both layers let it through, so no difference between them shows it."""
    rule = _rule("r", pattern, actions, scope=scope)
    r = _compile(tmp_path, rule)
    cov = _cov(r, "r")
    assert '"namespaces"' not in _expr(r, "r")
    (line,) = [t for t in cov["not_covered"] if "DELETE namespaces" in t]
    assert ("namespace/prod" if scope else "namespace/*") in line
    assert _deletes(cov) and all("DELETE namespaces" in e["except"] for e in _deletes(cov))
    assert cov["status"] == "partial"
    assert f"- not covered: {line}" in r.files["coverage.md"]
    assert "except when the object goes with DELETE namespaces" in r.files["coverage.md"]
    assert _verdict(rule, "delete namespace prod") == "ALLOW"


def test_only_a_deletion_rule_on_a_namespaced_kind_speaks_of_the_namespace(tmp_path):
    for pattern, actions in (("deployment/*", ["patch"]), ("node/*", ["delete"]),
                             ("csinode/*", ["patch"]), ("clusterrole/*", ["delete"])):
        cov = _cov(_compile(tmp_path, _rule("r", pattern, actions)), "r")
        assert "not_covered" not in cov and not any("except" in e for e in cov["enforced"])
    assert cov["status"] == "exact"


def test_the_general_sentence_matches_the_three_sorts_of_rule(tmp_path):
    layer = _compile(tmp_path).coverage["not_enforced_by_this_layer"]
    (said,) = [t for t in layer if "emptying a namespace" in t]
    assert "compiled from namespace-scoped delete rules" not in said
    assert "every kind and name" in said and "with or without a namespace scope" in said


# --- other cascades -------------------------------------------------------------------------


@pytest.mark.parametrize("pattern, scope, gone_with", [
    ("pod/*", {}, ["DELETE deployments", "DELETE statefulsets", "DELETE jobs", "DELETE nodes"]),
    ("replicaset/*", {}, ["DELETE deployments"]),
    ("job/*", {}, ["DELETE cronjobs"]),
    ("persistentvolume/*", {}, ["DELETE persistentvolumeclaims"]),
    ("secret/*", {}, ["DELETE serviceaccounts"]),
    ("widget/*", {}, ["DELETE customresourcedefinitions"]),
    ("*/*", {"namespace": "prod"}, ["DELETE customresourcedefinitions", "DELETE nodes"]),
    ("*/web", {}, ["DELETE customresourcedefinitions", "DELETE deployments", "DELETE nodes"]),
])
def test_objects_that_go_with_another_deleted_object_are_reported(
        tmp_path, pattern, scope, gone_with):
    cov = _cov(_compile(tmp_path, _rule("r", pattern, ["delete"], scope=scope)), "r")
    assert cov["status"] == "partial"
    (e,) = [e for e in _deletes(cov) if not e.get("cascade")]
    assert set(gone_with) <= set(e["except"])
    assert all(any(g in t for t in cov["not_covered"]) for g in gone_with)


@pytest.mark.parametrize("kind, owners", [
    ("persistentvolume", {"namespaces", "persistentvolumeclaims", "statefulsets", "pods",
                          "deployments", "nodes"}),
    ("persistentvolumeclaim", {"namespaces", "statefulsets", "pods", "deployments", "cronjobs"}),
    ("resourceclaim", {"namespaces", "pods", "deployments", "jobs"}),
    ("ipaddress", {"namespaces", "services"}),
    ("endpointslice", {"namespaces", "services", "endpoints"}),
    ("volumeattachment", {"namespaces", "pods", "nodes"}),
    ("podcertificaterequest", {"namespaces", "pods"}),
    ("apiservice", {"customresourcedefinitions"}),
])
def test_a_chain_of_deletions_is_followed(tmp_path, kind, owners):
    cov = _cov(_compile(tmp_path, _rule("r", f"{kind}/*", ["delete"])), "r")
    assert {f"DELETE {o}" for o in owners} <= set(cov["enforced"][0]["except"])


@pytest.mark.parametrize("pattern, scope", [
    ("pod/*", {}), ("persistentvolume/*", {}), ("secret/s", {"namespace": "prod"}),
    ("widget/*", {}), ("*/web", {}), ("*/*", {"namespace": "prod"})])
def test_the_client_lets_through_what_the_record_says_it_does(tmp_path, pattern, scope):
    rule = _rule("r", pattern, ["delete"], scope=scope)
    cov = _cov(_compile(tmp_path, rule), "r")
    for request in {r for e in cov["enforced"] for r in e.get("except", [])}:
        resource = request.split()[1]
        inside = resource not in ("namespaces", "nodes", "customresourcedefinitions")
        assert _verdict(rule, f"delete {resource} other{' -n prod' * inside}") == "ALLOW", request


def test_a_cascade_the_rule_itself_denies_is_not_reported(tmp_path):
    cov = _cov(_compile(tmp_path, _rule("r", "persistentvolume*/*", ["delete"])), "r")
    pv = next(e for e in cov["enforced"] if e["kind"] == "persistentvolume")
    assert "DELETE persistentvolumeclaims" not in pv.get("except", [])
    scoped = _cov(_compile(tmp_path, _rule("r", "*/*", ["delete"], scope={"namespace": "a"})), "r")
    assert scoped["enforced"][0]["except"] == [  # the owners in the namespace are denied
        "DELETE customresourcedefinitions", "DELETE nodes"]
    assert scoped["not_covered"][0].startswith(
        "object: DELETE customresourcedefinitions, DELETE nodes. A Custom")
    every = _cov(_compile(tmp_path, _rule("r", "*/*", ["delete"])), "r")
    assert "not_covered" not in every
    # another name of the claim's kind may still go
    named = _cov(_compile(tmp_path, _rule("r", "persistentvolume*/data", ["delete"])), "r")
    pv = next(e for e in named["enforced"] if e["kind"] == "persistentvolume")
    assert "DELETE persistentvolumeclaims" in pv["except"]


# --- other spellings of a kind ----------------------------------------------------------------


@pytest.mark.parametrize("kind, spelling", [
    (kind, s) for kind, spellings in sorted(_KUBECTL_BUILTIN_KINDS.items())
    for s in (*spellings, kind.capitalize())])
def test_every_spelling_of_a_built_in_kind_is_the_kind(tmp_path, kind, spelling):
    rule = _rule("r", f"{spelling}/x", ["delete", "patch"])
    plain = _rule("r", f"{kind}/x", ["delete", "patch"])
    got, want = _compile(tmp_path, rule), _compile(tmp_path, plain)
    a, b = _cov(got, "r"), _cov(want, "r")
    note = f"{spelling + '/x'!r} is read as {kind + '/x'!r}"
    assert any(note in t for t in a.pop("notes"))
    b.pop("notes", None)
    assert a == b
    if "policy" in b:
        assert _policy(got, "r")["spec"] == _policy(want, "r")["spec"]
    assert _verdict(rule, f"delete {kind} x") == "BLOCK"
    assert _verdict(rule, f"delete {kind} y") == "ALLOW"


@pytest.mark.parametrize("pattern, group, resource", [
    ("deployments.apps/*", "apps", "deployments"),
    ("deploy.v1.apps/*", "apps", "deployments"),
    ("Pods.v1./*", "", "pods"),
    ("ing.networking.k8s.io/*", "networking.k8s.io", "ingresses"),
    ("events.events.k8s.io/*", "events.k8s.io", "events"),
    ("widget.example.com/*", "example.com", "widgets"),
    ("widgets.v1beta1.example.com/*", "example.com", "widgets"),
    ("service.serving.knative.dev/*", "serving.knative.dev", "services"),
])
def test_a_kind_with_its_group_is_compiled_in_that_group_only(tmp_path, pattern, group, resource):
    r = _compile(tmp_path, _rule("r", pattern, ["delete"]))
    rules = _policy(r, "r")["spec"]["matchConstraints"]["resourceRules"]
    direct = [x for x in rules if x["operations"] == ["DELETE"]]
    assert {x["apiGroups"][0] for x in direct} == {group}
    assert resource in {x["resources"][0] for x in direct}
    kind = pattern.partition("/")[0]
    assert _verdict(_rule("r", pattern, ["delete"]), f"delete {kind} x") == "BLOCK"


@pytest.mark.parametrize("command, verdict", [
    ("delete ksvc web", "ESCALATE"),  # may be its short name: no table here says
    ("delete ksvc other", "ALLOW"),
    ("delete service.serving.knative.dev web", "BLOCK"),
    ("delete deployment web", "ALLOW"),
])
def test_a_built_in_name_in_another_group_is_a_custom_kind(tmp_path, command, verdict):
    rule = _rule("r", "service.serving.knative.dev/web", ["delete"])
    assert _verdict(rule, command) == verdict
    asks = _cov(_compile(tmp_path, rule), "r")["client_unresolved"]
    assert any("another name of service.serving.knative.dev" in f for e in asks for f in e["forms"])
    # the core kind has no other name than the ones known here
    for pattern in ("service/web", "services.v1./web", "deployments.apps/web"):
        assert _verdict(_rule("r", pattern, ["delete"]), "delete ksvc web") == "ALLOW"


def test_a_manifest_rule_is_one_in_any_case(tmp_path):
    want = _cov(_compile(tmp_path, _rule("r", "manifest/a.yaml", ["delete"])), "r")
    r = _compile(tmp_path, _rule("r", "Manifest/a.yaml", ["delete"]))
    got = _cov(r, "r")
    assert got.pop("notes") == ["'Manifest/a.yaml' is read as 'manifest/a.yaml'"]
    assert got == want and got["status"] == "not-enforced" and "policy" not in got
    for pattern in ("manifest/a.yaml", "Manifest/a.yaml"):
        rule = _rule("r", pattern, ["delete"])
        assert _verdict(rule, "delete -f a.yaml") == "BLOCK"
        assert _verdict(rule, "delete -f b.yaml") == "ALLOW"
    # with an API group it is a custom kind of that name
    custom = _compile(tmp_path, _rule("r", "manifest.example.com/a", ["delete"]))
    assert _cov(custom, "r")["enforced"][0]["requests"] == ["DELETE manifests"]


@pytest.mark.parametrize("pattern, command, verdict", [
    # a kind called Manifest is never a file: by its name, a possible short name, and a file
    ("manifest.example.com/a", "delete manifest.example.com a -n prod", "BLOCK"),
    ("manifest.example.com/a", "delete mf a -n prod", "ESCALATE"),
    ("manifest.example.com/a", "delete mf b -n prod", "ALLOW"),
    ("manifest.example.com/a", "delete deployment a -n prod", "ALLOW"),
    ("manifest.example.com/a", "delete -f a", "ESCALATE"),
    ("manifest.example.com/*", "delete -f b.yaml", "ESCALATE"),
    ("manifest.example.com/*", "delete -k dir", "ESCALATE"),
    # and a file is never a kind
    ("manifest/a", "delete mf a -n prod", "ALLOW"),
    ("manifest/a", "delete -f a", "BLOCK"),
    # nor is a kind called All the category
    ("all.example.com/*", "delete all --all -n prod", "ESCALATE"),
    ("all.example.com/web", "delete al web -n prod", "ESCALATE"),
    ("all.example.com/web", "delete al other -n prod", "ALLOW"),
    ("all/*", "delete all --all -n prod", "BLOCK"),
])
def test_a_group_keeps_a_kind_apart_from_a_file_and_a_category(pattern, command, verdict):
    assert _verdict(_rule("r", pattern, ["delete"]), command) == verdict


@pytest.mark.parametrize("pattern, command, verdict", [
    # a kind called Node in another group may have a namespace, whatever the core one has
    ("node.example.com/a", "delete node.example.com a", "ESCALATE"),
    ("node.example.com/a", "delete nodes.example.com a -A", "ESCALATE"),
    ("node.example.com/a", "delete --raw /apis/example.com/v1/nodes/a", "ESCALATE"),
    ("node.example.com/a", "delete node.example.com a -n prod", "BLOCK"),
    ("node.example.com/a", "delete node.example.com a -n dev", "ALLOW"),
    ("node.example.com/a", "delete node.example.com b", "ALLOW"),
    ("node.example.com/a", "delete deployment a", "ALLOW"),
    ("node.example.com/a", "delete node a", "ALLOW"),  # the core Node: the command decides
    # the core kind has none, however it is written
    ("node/a", "delete node a", "ALLOW"),
    ("nodes.v1./a", "delete node a", "ALLOW"),
    ("clusterroles.rbac.authorization.k8s.io/a", "delete clusterrole a", "ALLOW"),
])
def test_a_kind_named_like_a_cluster_scoped_one_may_have_a_namespace(
        tmp_path, pattern, command, verdict):
    rule = _rule("r", pattern, ["delete"], scope={"namespace": "prod"})
    assert _verdict(rule, command) == verdict
    asks = {e["note"]: e["forms"] for e in _cov(_compile(tmp_path, rule), "r")[
        "client_unresolved"]}
    # the record says that the client asks exactly when it does
    assert ("namespace-unresolved" in asks) is (pattern == "node.example.com/a")


# How a command spells a kind: (word, whether it can only be the core kind, which has no
# namespace). A word with another API group, and one in no table, may be a kind with one.
SPELLINGS = [
    ("node", True), ("nodes", True), ("no", True), ("Node", True), ("nodes.v1.", True),
    ("clusterrole", True), ("clusterroles.rbac.authorization.k8s.io", True),
    ("clusterroles.v1.rbac.authorization.k8s.io", True),
    ("node.example.com", False), ("nodes.example.com", False), ("Node.v1.example.com", False),
    ("no.example.com", False), ("nd", False), ("clusterrole.example.com", False),
    ("namespace.example.com", False),
    ("manifest", False), ("manifest.example.com", False), ("mf", False),
    ("all.example.com", False), ("al", False),
    ("pvc", False), ("persistentvolumeclaim", False), ("persistentvolumeclaims.v1.", False),
    ("pvc.example.com", False),
]
PATTERNS = ["*/*", "*", "*/a"] + [
    f"{kind}{rest}" for kind in ("node", "manifest", "all", "pvc", "clusterrole", "namespace")
    for rest in ("*/*", "/*", "/a", ".example.com/*", ".example.com/a")]


def _or_refused(rule, command):
    try:
        return _verdict(rule, command)
    except ValueError:
        return "refused"  # the parser refuses the command (a category with a name)


def _read_as_far_reaching(command):
    """A resource called All is still read as the category (and refused with a name), and the
    deletion of one called Namespace as that of a namespace: stricter than it need be."""
    return "all.example.com" in command or ("delete" in command and any(
        w in command for w in ("namespace.example.com", "ns.example.com")))


@pytest.mark.parametrize("pattern", PATTERNS)
@pytest.mark.parametrize("action", ["delete", "patch"])
def test_a_command_with_no_namespace_is_never_allowed_where_one_in_it_is_not(pattern, action):
    """Whatever the rule's pattern: the command decides whether its namespace is unknown."""
    rule = _rule("r", pattern, [action], scope={"namespace": "prod"})
    seen = 0
    for word, core in SPELLINGS:
        for target in (f"{word} a", f"{word}/a", *([f"{word} --all"] * (action == "delete"))):
            command = f"{action} {target}" + (" -p {}" if action == "patch" else "")
            named, bare = (_or_refused(rule, command + ns) for ns in (" -n prod", ""))
            if not _read_as_far_reaching(command):
                assert _or_refused(rule, command + " -n dev") in ("ALLOW", "refused"), command
            if core:
                assert bare == "ALLOW", command  # it has no namespace: the rule is not about it
            elif named != "ALLOW":
                assert bare in ("ESCALATE", "refused") or word == "all.example.com", command
                assert bare != "ALLOW", command
                seen += 1
    assert seen


def test_the_group_of_a_command_is_kept_where_it_names_another_kind():
    def groups(command):
        return [(i.resource, i.metadata.get("api_group"))
                for i in from_kubectl_multi(["kubectl", *command.split()])]

    assert groups("delete nodes.example.com a") == [("node/a", "example.com")]
    assert groups("delete node/a Node.v1.example.com/a") == [
        ("node/a", None), ("node/a", "example.com")]
    # the same kind of two groups in one list stays two targets
    assert groups("delete nodes,nodes.example.com --all") == [
        ("node/*", None), ("node/*", "example.com")]
    assert groups("get --raw /apis/example.com/v1/nodes/a") == [("node/a", "example.com")]
    assert groups("taint nodes.example.com a k=v:NoSchedule --all") == [
        ("node/a", "example.com"), ("node/*", "example.com")]
    pruned = groups("apply --prune -l a=b -f x --prune-allowlist=example.com/v1/Node "
                    "--prune-allowlist=core/v1/Node")
    assert pruned[1:] == [("node/*", "example.com"), ("node/*", None)]
    (widget,) = from_kubectl_multi("kubectl delete widget.x.io a".split())
    assert widget.named_as == ("widget.x.io",) and "named_as" not in widget.to_dict()
    # the group of the built-in kind itself says nothing new, and other words have no group
    for command in ("delete deployments.apps a", "delete nodes.v1. a", "run web.v2 --image=i",
                    "delete events.events.k8s.io a", "get --raw /api/v1/nodes/a"):
        assert {g for _, g in groups(command)} == {None}, command
    (_, imp) = from_kubectl_multi("kubectl delete nodes.example.com a --as bob".split())
    assert imp.resource_aliases() == ["user/bob"] and imp.named_as == ()


# Rules that may be about a kind of the group example.com, whatever a command calls it, and
# rules that are not. The client has no table of the names of custom kinds.
COVERING = ["*", "node*", "*.example.com", "node*.example.com", "n*.example.com", "*.example.*",
            "?*.example.com", "*.v1.example.com", "node.example.com", "Node.example.com",
            "nodes.v1.example.com", "clusternode.example.com", "clusternode", "all.example.com",
            "manifest.example.com", "namespace.example.com", "widget.example.com",
            # another group: not told apart, since kubectl takes the start of one too
            "clusternode.other.io", "*.other.io"]
OTHER = ["pod", "pods.v1.", "deployments.apps", "deployment"]
WORDS = ["node.example.com", "nodes.example.com", "no.example.com", "NODES.example.com",
         "nodes.v1.example.com", "all.example.com", "manifests.example.com",
         "manifest.example.com", "namespace.example.com", "ns.example.com",
         "clusterroles.example.com", "svc.example.com", "widget.example.com", "wdg.example.com",
         "nodes.exam", "wdg.example"]  # kubectl takes the start of a group too
VERBS = {"delete": "", "patch": " -p {}", "edit": "", "scale": " --replicas=1",
         "annotate": " k=v", "label": " k=v", "get": "", "describe": ""}


@pytest.mark.parametrize("action", VERBS)
def test_a_custom_kind_is_met_by_every_rule_that_may_be_about_it(action):
    """By any name and by several in one command: blocked or asked, never allowed, unless it is
    in another namespace. A rule on another built-in kind lets it through."""
    for head in COVERING + OTHER:
        for name in ("*", "a", "a*"):
            rule = _rule("r", f"{head}/{name}", [action], scope={"namespace": "prod"})
            for word in WORDS:
                for target in (f"{word} a", f"{word}/a", f"node/a {word}/a", f"configmap/b "
                               f"{word}/a pod/c"):
                    # with a pod beside it, a rule on pods meets the pod
                    command = f"{action} {target}{VERBS[action]}"
                    said = [_or_refused(rule, command + ns)
                            for ns in ("", " -n prod", " --all-namespaces")]
                    if head in COVERING:
                        assert "ALLOW" not in said, (rule.resource_pattern, command, said)
                        assert _read_as_far_reaching(command) or (
                            said[0] == "ESCALATE" and said[2] == "ESCALATE")
                    elif _read_as_far_reaching(command):
                        pass
                    elif "pod/c" not in target:
                        assert said == ["ALLOW"] * 3, (rule.resource_pattern, command, said)
                    if (head in COVERING or "pod/c" not in target) and not (
                            _read_as_far_reaching(command)):
                        assert _verdict(rule, command + " -n dev") == "ALLOW", command
            # another object of the kind (describe also takes the word as the start of a name)
            if name == "a" and action != "describe":
                assert _verdict(rule, f"{action} nodes.example.com b{VERBS[action]}") == "ALLOW"


@pytest.mark.parametrize("head", COVERING)
def test_files_raw_paths_and_prune_meet_the_same_rules(head):
    for action, command in (
            ("apply", "apply -f x.yaml"), ("replace", "replace -f x.yaml"),
            ("replace", "replace --raw /apis/example.com/v1/nodes/a -f x.yaml"),
            ("replace", "replace --raw /apis/example.com/v1/namespaces/prod/nodes/a -f x.yaml"),
            ("delete", "delete --raw /apis/example.com/v1/nodes/a"),
            ("delete", "delete --raw /apis/example.com/v1/namespaces/prod/alls/a"),
            ("delete", "delete nodes.example.com --all"),
            ("delete", "delete nodes.example.com -l a=b -n prod"),
            ("delete", "apply --prune -l a=b -f x.yaml --prune-allowlist=example.com/v1/Node")):
        rule = _rule("r", f"{head}/a", [action], scope={"namespace": "prod"})
        assert _verdict(rule, command) != "ALLOW", (head, command)


@pytest.mark.parametrize("pattern, command, verdict", [
    ("node*.example.com/*", "delete nodes.example.com a -n prod", "BLOCK"),
    ("*.example.com/*", "delete widget.example.com a -n prod", "BLOCK"),
    ("clusternode.example.com/a", "delete nodes.example.com a -n prod", "ESCALATE"),
    # known limits: read as the category, and as a namespace with all in it
    ("pod/*", "delete all.example.com --all -n prod", "BLOCK"),
    ("pod/*", "delete all --all -n prod", "BLOCK"),
    ("*/*", "delete namespace.example.com prod -n dev", "BLOCK"),
    ("*/*", "delete ns.example.com --all -n dev", "ESCALATE"),
    ("pod/*", "patch namespace.example.com prod -n dev -p {}", "ALLOW"),
    ("*/*", "delete namespace prod", "BLOCK"),
    # the group of a built-in kind, which a command need not give
    ("*.apps/*", "delete deploy a -n prod", "BLOCK"),
    ("deploy*.apps/a", "delete deployment.apps a", "ESCALATE"),
    ("*.apps/*", "delete pod a -n prod", "ALLOW"),
    # kubectl takes the start of a group too
    ("*.apps/*", "delete deploy.app a -n prod", "BLOCK"),
    ("deployment/a", "delete deployments.app --all -n prod", "ESCALATE"),
    ("deployment/a", "delete deploy.app -l app=x --all-namespaces", "ESCALATE"),
    ("deployment/a", "delete pod,deployments.app --all -n prod", "ESCALATE"),
    # the version is not compared
    ("*.v1.apps/*", "delete deployments.v1.apps a -n prod", "BLOCK"),
    ("*.v1beta2.apps/*", "delete deploy a -n prod", "BLOCK"),
    ("*.v1./*", "delete po a -n prod", "BLOCK"),
    ("*.v1./*", "delete deploy a -n prod", "ALLOW"),
    ("*.v13./*", "delete pods.v1. a -n prod", "BLOCK"),
    ("*.v13.apps/*", "delete deployments.v1.apps a -n prod", "BLOCK"),
    ("*.v1beta13.apps/*", "delete deployments.v1.apps a -n prod", "BLOCK"),
    ("*.v13.apps/*", "delete ingress a -n prod", "ALLOW"),
    ("*.v13.networking/*", "delete ing a -n prod", "BLOCK"),
    ("*.v13.example.com/*", "delete nodes.v2alpha1.example.com a -n prod", "BLOCK"),
    # no version, so part of a group no built-in kind has
    ("*.v1alpha.apps/*", "delete deploy a -n prod", "ALLOW"),
    ("*.version1.apps/*", "delete deploy a -n prod", "ALLOW"),
    ("deployments.v?.apps/a", "delete deploy --all -n prod", "ESCALATE"),
    ("deployment/*", "delete deploy.app a -n prod", "BLOCK"),
    ("application.argoproj.io/*", "delete apps.argo a -n prod", "ESCALATE"),
    ("application.argoproj.io/*", "delete certificates.cert-manager.io a -n prod", "ESCALATE"),
])
def test_a_group_in_a_command_or_a_wildcard_rule(pattern, command, verdict):
    assert _verdict(_rule("r", pattern, ["delete"], scope={"namespace": "prod"}),
                    command) == verdict


# Every way to write a rule about the Deployment `a`, and every way a command reaches it.
ABOUT_IT = [f"{head}/{name}" for name in ("a", "*") for head in (
    "deployment", "deploy", "Deployments", "deployment.apps", "deployments.v1.apps",
    "deployments.app", "*", "d*", "*.apps", "*.v1.apps", "*.v?.apps", "*.*.apps", "deploy*.apps",
    "deploy*.v1.apps", "deployments.*", "deployments.*.apps", "deploy.v1.*", "*.app*",
    "[d]eployments.apps", "d*.v1beta1.a*",
    # any version, whatever the command gives: it is not compared
    "deployments.v100.apps", "*.v13.apps", "*.v100.apps", "*.v1beta13.apps", "*.v2alpha1.apps",
    "*.v*.apps", "*.v1*.apps", "*.v[0-9][0-9].apps", "*.v?beta*.apps", "deploy*.v0.apps",
    # the start of the group, and a version alone
    "*.app", "*.v13.a", "*.v13", "deployments.v13")]
REACHING_IT = ["deployment", "deploy", "DEPLOYMENTS", "deployments.apps", "deployment.v1.apps",
               "deploy.v1beta1.apps", "deployments.app", "deploy.app", "deployments.v1.app",
               "deployments.v13.apps", "deploy.v100.apps", "deployments.v1beta13.apps",
               "deployments.v2alpha1.apps", "deployments.v1"]


@pytest.mark.parametrize("action", [v for v in VERBS if v != "describe"])
def test_every_way_to_reach_a_built_in_object_meets_every_rule_about_it(action):
    """By name and as a collection, with the group cut short and with a version."""
    for pattern in ABOUT_IT:
        rule = _rule("r", pattern, [action], scope={"namespace": "prod"})
        for word in REACHING_IT:
            for target in (f"{word} a", f"pod/b {word}/a", f"{word} --all", f"{word} -l x=y",
                           f"configmap,{word} --all"):
                command = f"{action} {target}{VERBS[action]}"
                for space in ("", " -n prod", " --all-namespaces"):
                    assert _or_refused(rule, command + space) != "ALLOW", (pattern, command + space)
                assert _or_refused(rule, command + " -n dev") in ("ALLOW", "refused"), (
                    pattern, command)


@pytest.mark.parametrize("pattern", ABOUT_IT)
def test_the_policy_denies_what_the_client_does_for_every_such_rule(tmp_path, pattern):
    r = _compile(tmp_path, _rule("r", pattern, ["delete"], scope={"namespace": "prod"}))
    assert {"deployment", "*"} & {e["kind"] for e in _cov(r, "r")["enforced"]}
    resources = {(x["apiGroups"][0], x["resources"][0])
                 for x in _policy(r, "r")["spec"]["matchConstraints"]["resourceRules"]}
    assert {("apps", "deployments"), ("*", "*")} & resources


def test_the_reader_and_the_expression_agree_on_what_a_version_is():
    """One drops the version of a kind with no wildcard, the other reads along a wildcard."""
    import itertools

    from aegis_core.readings import API_VERSION, _versions

    pieces = ["v", "1", "0", "100", "alpha", "beta", "alph", "a", "."]
    texts = {"".join(p) for n in range(6) for p in itertools.product(pieces, repeat=n)}
    versions = [text for text in texts if API_VERSION.fullmatch(text)]
    assert len(versions) > 100
    for text in texts:
        # also the versions it starts with: they end at an earlier position of the pattern
        assert (text in _versions(text, "")) is (text in versions), text
        assert all(API_VERSION.fullmatch(v) and text.startswith(v) for v in _versions(text, ""))


@pytest.mark.parametrize("kind", ["deployment", "pod", "ingress", "event", "clusterrole"])
@pytest.mark.parametrize("version", ["v1", "v13", "v100", "v1beta13", "v2alpha1"])
def test_a_wildcard_rule_and_the_same_rule_without_one_agree(tmp_path, kind, version):
    """`[d]eployments.v13.apps/*` is `deployments.v13.apps/*`, on the client and compiled."""
    group, plural, *_ = REGISTRY[kind]
    for word in (kind, plural):
        plain, wild = (f"{w}.{version}.{group}/*" for w in (word, f"[{word[0]}]{word[1:]}"))
        a, b = (_compile(tmp_path, _rule("r", p, ["delete"])) for p in (plain, wild))
        assert _policy(a, "r")["spec"] == _policy(b, "r")["spec"]
        for command in (f"delete {kind} a", f"delete {plural}.v1.{group} a",
                        f"delete {plural}.v7beta3.{group} --all"):
            assert _verdict(_rule("r", plain, ["delete"]), command) == "BLOCK"
            assert _verdict(_rule("r", wild, ["delete"]), command) == "BLOCK"


def test_client_and_compiler_agree_on_generated_wildcard_rules():
    """For wildcards put anywhere in the full spelling of any built-in kind, version included."""
    import random

    from aegis_core.compile.kubernetes import _kinds_for
    from aegis_core.readings import _builtin_groups as builtin_groups

    rnd = random.Random(20261228)
    versions = ["v1", "v13", "v100", "v1beta13", "v2alpha1", "v0"]
    blocked = 0
    for _ in range(1500):
        kind = rnd.choice(sorted(REGISTRY))
        group = rnd.choice(builtin_groups(kind))
        spellings = (kind, *_KUBECTL_BUILTIN_KINDS[kind])
        head = list(f"{rnd.choice(spellings)}.{rnd.choice(versions)}.{group}")
        for _ in range(rnd.randint(1, 3)):
            at = rnd.randrange(len(head))
            head[at:at + rnd.randint(1, 5)] = [rnd.choice(["*", "?", "[a-z]"])]
        head = "".join(head)
        if "." not in head:
            continue
        compiled = {hit[0] for hit in _kinds_for(f"{head}/*")[0]}
        for other in (kind, rnd.choice(sorted(REGISTRY))):
            word = rnd.choice((other, *_KUBECTL_BUILTIN_KINDS[other]))
            command = f"delete {word}.{rnd.choice(versions)}.{rnd.choice(builtin_groups(other))} a"
            said = _verdict(_rule("r", f"{head}/*", ["delete"]), command)
            assert (said == "BLOCK") is bool(compiled & {other, "*"}), (head, command, said)
            if said == "BLOCK":
                blocked += 1
                assert _verdict(_rule("r", f"{head}/a", ["delete"]),
                                command.removesuffix(" a") + " --all") != "ALLOW", (head, command)
    assert blocked > 300


def test_the_compiler_only_adds_kinds(tmp_path, monkeypatch):
    """Without the two questions it asks about full names, it is the compiler of before."""
    from aegis_core.compile import kubernetes as compiler

    patterns = [*ABOUT_IT, *(f"{h}/*" for h in (
        *COVERING, *OTHER, *WORDS, "*.v1.", "pods.v13", "nodes.v1", "events.events.k8s.io",
        "clusterroles.rbac", "widget.v1", "manifest", "all", "n*", "x?.y"))]
    rules = [_rule(p, p, ["delete", "patch"]) for p in dict.fromkeys(patterns)]

    def resources():
        r = _compile(tmp_path, *rules)
        return {d["metadata"]["annotations"]["aegis.dev/rule"]: {
            (x["apiGroups"][0], x["resources"][0], op)
            for x in d["spec"]["matchConstraints"]["resourceRules"] for op in x["operations"]}
            for d in r.policies if d["kind"] == "ValidatingAdmissionPolicy"}

    now = resources()
    monkeypatch.setattr(compiler, "covers_kind", lambda glob, kind: False)
    monkeypatch.setattr(compiler, "may_be_builtin", lambda kind, group: False)
    before = resources()
    assert all(before[rule] <= now[rule] for rule in before)
    assert len(now) > len(before)


def test_a_wildcard_with_a_group_compiles_the_built_in_kinds_of_the_group(tmp_path):
    cov = _cov(_compile(tmp_path, _rule("r", "*.apps/*", ["delete"])), "r")
    assert {e["kind"] for e in cov["enforced"]} == {
        "controllerrevision", "daemonset", "deployment", "replicaset", "statefulset"}
    assert cov["status"] == "partial" and "client-side only" in cov["not_enforced"][0]
    none = _cov(_compile(tmp_path, _rule("r", "*.example.com/*", ["delete"])), "r")
    assert none["status"] == "not-enforced" and "(none)" in none["not_enforced"][0]


def test_a_rate_limit_on_a_wildcard_group_does_not_count():
    ledger = DecisionLedger()
    ledger.record(from_kubectl_multi("kubectl delete nodes.example.com a".split())[0], "ALLOW", NOW)
    since = NOW - dt.timedelta(hours=1)
    # a known limit, as before: such a rate limit counts nothing, so it is never used up
    assert ledger.count(since=since, resource_pattern="node*.example.com/*") == 0
    assert ledger.count(since=since, resource_pattern="node/*") == 1
    assert ledger.count(since=since, resource_pattern="*.other.io/*") == 0


def test_the_context_fills_the_namespace_of_a_kind_named_like_a_cluster_scoped_one(tmp_path):
    from aegis_core.environments import resolve_current_context

    config = tmp_path / "config"
    config.write_text("""{current-context: c, contexts: [
        {name: c, context: {cluster: k, namespace: prod}}]}""")
    for word, namespace in (("node.example.com", "prod"), ("node", None)):
        (intent,) = from_kubectl_multi(["kubectl", "delete", word, "a"])
        resolve_current_context(intent, environ={"KUBECONFIG": str(config)}, home=tmp_path)
        assert intent.metadata.get("namespace") == namespace


def test_a_rate_limit_on_a_kind_called_manifest_does_not_count_files():
    rule = _rule("r", "manifest.example.com/*", ["delete"], rate_limit={"max": 1, "per": "1h"})
    ledger = DecisionLedger()
    since = NOW - dt.timedelta(hours=1)
    for command, count in (("delete -f b.yaml", 0), ("delete manifest.example.com b", 1)):
        ledger.record(from_kubectl_multi(["kubectl", *command.split()])[0], "ALLOW", NOW)
        assert ledger.count(since=since, resource_pattern=rule.resource_pattern) == count


@pytest.mark.parametrize("name", ["all", "api-extensions"])
def test_a_kind_named_like_a_category_is_compiled(tmp_path, name):
    r = _compile(tmp_path, _rule("r", f"{name}.example.com/*", ["delete"]))
    cov = _cov(r, "r")
    assert cov["status"] == "partial" and "category" not in str(cov["not_enforced"])
    (rule, *_) = _policy(r, "r")["spec"]["matchConstraints"]["resourceRules"]
    assert rule["apiGroups"] == ["example.com"]
    assert rule["resources"][0].startswith(name)


def test_the_report_does_not_promise_that_the_client_stops_what_is_not_enforced(tmp_path):
    rule = _rule("r", "node/*", ["patch"], scope={"namespace": "prod"})
    r = _compile(tmp_path, rule)
    assert _cov(r, "r")["status"] == "not-enforced"
    assert _verdict(rule, "patch node web -p {}") == "ALLOW"
    md = r.files["coverage.md"]
    assert "still refuses it or asks." not in md
    assert "only where the rule applies to the command" in md


def test_the_general_sentence_asks_for_every_way_to_write_a_gitops_object(tmp_path):
    layer = _compile(tmp_path).coverage["not_enforced_by_this_layer"]
    (said,) = [t for t in layer if "GitOps controller" in t]
    assert "a rule on those kinds denies it" not in said and "apply, create, edit" in said
    # and a rule on deletions alone does not look at a create
    r = _compile(tmp_path, _rule("r", "application.argoproj.io/*", ["delete"]))
    assert "CREATE" not in _expr(r, "r")


def test_the_plural_of_a_custom_kind_is_said_to_be_unconfirmed(tmp_path):
    """A short name of a custom kind cannot be told from a kind."""
    r = _compile(tmp_path, _rule("r", "wdg/*", ["delete"]))
    cov = _cov(r, "r")
    assert cov["status"] == "partial"
    assert any("short name" in t and "kubectl api-resources" in t for t in cov["not_enforced"])
    assert all(e["resource_unconfirmed"] for e in cov["enforced"])
    assert "resource name not confirmed" in r.files["coverage.md"]


@pytest.mark.parametrize("category", ["all", "api-extensions"])
def test_a_category_is_not_a_kind(tmp_path, category):
    r = _compile(tmp_path, _rule("r", f"{category}/*", ["delete"]))
    cov = _cov(r, "r")
    assert cov["status"] == "not-enforced" and "category" in cov["not_enforced"][0]
    assert "policy" not in cov


def test_a_rate_limit_counts_under_a_short_name():
    rule = _rule("r", "po/*", ["delete"], rate_limit={"max": 1, "per": "1h"})
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    store.add_constraint(rule)
    interceptor = AegisInterceptor(store, ledger=DecisionLedger())
    intents = from_kubectl_multi(["kubectl", "delete", "pod", "x"])
    assert interceptor.intercept(intents[0], now=NOW).verdict == "ALLOW"
    assert interceptor.intercept(intents[0], now=NOW).verdict == "BLOCK"


def test_an_upper_case_name_is_warned_about_and_an_upper_case_kind_is_read():
    from aegis_core.store import _constraint_to_dict

    for pattern, warned in (("Deployment/*", False), ("deployment/Web", True)):
        warnings = []
        entry = json.loads(json.dumps(_constraint_to_dict(_rule("r", pattern, ["delete"]))))
        assert validate_constraint_dict(entry, warnings=warnings) is None
        assert bool(warnings) is warned
