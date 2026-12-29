"""aegis audit-identity kubernetes: agents.yaml against the identities a
cluster has (design v0.3, §4.2, §4.3). Offline, on inventory fixtures; the
collector was run against a kind cluster."""

import json
import shutil

import pytest
import yaml

from aegis_core.audit_kubernetes import ESCAPE_CHECKS, audit
from aegis_core.cli import main
from aegis_core.identity import load_identity_model
from aegis_core.signing import load_key, sign_file

ALL = {c[0]: True for c in ESCAPE_CHECKS}
NONE = {c[0]: False for c in ESCAPE_CHECKS}


def _binding(name, role, *subjects, kind="clusterrolebindings", namespace=""):
    return {"kind": kind, "namespace": namespace, "name": name, "role": role,
            "subjects": [dict(zip(("kind", "name", "namespace"), s)) for s in subjects]}


INVENTORY = {
    "serviceaccounts": [
        {"namespace": "agents", "name": "coder"},
        {"namespace": "agents", "name": "narrow"},
        {"namespace": "argocd", "name": "argocd-application-controller"},
        {"namespace": "kube-system", "name": "replicaset-controller"},
        {"namespace": "backup", "name": "velero"},
    ],
    "bindings": [
        _binding("coder-admin", "cluster-admin", ("ServiceAccount", "coder", "agents")),
        _binding("narrow-edit", "edit", ("ServiceAccount", "narrow", "agents"),
                 kind="rolebindings", namespace="staging"),
        _binding("velero", "cluster-admin", ("ServiceAccount", "velero", "backup")),
        _binding("argocd", "cluster-admin",
                 ("ServiceAccount", "argocd-application-controller", "argocd")),
        _binding("admins", "cluster-admin", ("Group", "platform-admins")),
        _binding("bg", "cluster-admin", ("Group", "aegis:break-glass")),
        _binding("masters", "cluster-admin", ("Group", "system:masters")),
        _binding("discovery", "system:discovery", ("Group", "system:authenticated")),
        _binding("sa-discovery", "x", ("Group", "system:serviceaccounts")),
        _binding("kubelet-client", "system:kubelet-api-admin",
                 ("User", "kube-apiserver-kubelet-client")),
        _binding("kcm", "system:kube-controller-manager",
                 ("User", "system:kube-controller-manager")),
    ],
    "pod_serviceaccounts": {"backup:velero": 1, "agents:coder": 2},
    "access": {
        "serviceaccount:agents:coder": ALL,
        "serviceaccount:agents:narrow": NONE,
        "serviceaccount:backup:velero": ALL,
        "group:system:masters": ALL,
        "user:kube-apiserver-kubelet-client": NONE,
    },
}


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


def _ids(rows):
    return [f"{r['kind']}/{r['id']}" for r in rows]


def test_would_restrict_lists_unlisted_identities_for_review(tmp_path):
    r = audit(INVENTORY, _model(tmp_path), "kind-test")
    assert _ids(r.would_restrict) == [
        "group/system:masters", "serviceaccount/agents:coder", "serviceaccount/agents:narrow",
        "serviceaccount/backup:velero", "user/kube-apiserver-kubelet-client"]
    velero = next(x for x in r.would_restrict if x["id"] == "backup:velero")
    assert velero["pods"] == 1 and velero["bindings"] == [
        "clusterrolebinding/velero -> cluster-admin"]
    assert _ids(r.exempt) == ["group/aegis:break-glass", "group/platform-admins",
                              "serviceaccount/argocd:argocd-application-controller"]


def test_control_plane_and_universal_groups_are_not_reviewed(tmp_path):
    r = audit(INVENTORY, _model(tmp_path))
    ids = _ids(r.would_restrict) + _ids(r.exempt)
    assert "serviceaccount/kube-system:replicaset-controller" not in ids
    assert "user/system:kube-controller-manager" not in ids
    assert not any("system:authenticated" in i or i == "group/system:serviceaccounts"
                   for i in ids)
    assert r.control_plane == 2


def test_hints_for_built_in_identities(tmp_path):
    rows = {x["id"]: x.get("hint") for x in audit(INVENTORY, _model(tmp_path)).would_restrict}
    assert "break-glass" in rows["system:masters"]
    assert "trust it" in rows["kube-apiserver-kubelet-client"]


def test_escape_permissions_of_restricted_identities_are_problems(tmp_path):
    r = audit(INVENTORY, _model(tmp_path))
    by = {}
    for f in r.findings:
        by.setdefault(f["identity"], set()).add(f["kind"])
    assert set(by) == {"serviceaccount/agents:coder", "serviceaccount/backup:velero",
                       "group/system:masters"}
    assert by["serviceaccount/agents:coder"] == {c[0] for c in ESCAPE_CHECKS}
    assert all(f["severity"] == "high" for f in r.findings)
    assert r.problems


def test_least_privilege_agent_is_clean(tmp_path):
    inv = {**INVENTORY, "access": {"serviceaccount:agents:narrow": NONE},
           "bindings": [b for b in INVENTORY["bindings"]
                        if b["name"] in ("narrow-edit", "bg", "admins")],
           "serviceaccounts": [{"namespace": "agents", "name": "narrow"},
                               {"namespace": "argocd", "name": "argocd-application-controller"}]}
    r = audit(inv, _model(tmp_path))
    assert _ids(r.would_restrict) == ["serviceaccount/agents:narrow"]
    assert r.findings == [] and not r.problems


def test_agents_only_reviews_only_the_listed_agents(tmp_path):
    model = _model(tmp_path, mode="agents-only", trusted=None, agents=[
        {"platform": "kubernetes", "kind": "serviceaccount", "id": "agents:coder"}])
    r = audit(INVENTORY, model)
    assert _ids(r.would_restrict) == ["serviceaccount/agents:coder"]
    assert {f["identity"] for f in r.findings} == {"serviceaccount/agents:coder"}


def test_missing_serviceaccounts_and_unbound_break_glass(tmp_path):
    model = _model(tmp_path, break_glass=[
        {"platform": "kubernetes", "kind": "group", "id": "oncall"}], trusted=[
        {"platform": "kubernetes", "kind": "serviceaccount", "id": "flux-system:kustomize"}])
    r = audit(INVENTORY, model)
    got = {m["identity"]: m for m in r.missing}
    assert got["serviceaccount/flux-system:kustomize"]["listed_as"] == "trusted"
    assert "no access" in got["group/oncall"]["detail"]
    assert r.problems


def test_cli_audit_from_a_saved_inventory(tmp_path, monkeypatch, capsys):
    key = load_key("file:data/example-signing.key")
    monkeypatch.setenv("AEGIS_SIGNING_KEY", key.hex())
    d = tmp_path / "policy"
    shutil.copytree("data", d, ignore=shutil.ignore_patterns("corpus", "sources-forged"))
    shutil.copy(d / "agents.example.yaml", d / "agents.yaml")
    sign_file(d / "agents.yaml", key)
    inv = tmp_path / "inventory.json"
    inv.write_text(json.dumps(INVENTORY))
    argv = ["audit-identity", "kubernetes", "--config-dir", str(d), "--inventory", str(inv)]
    assert main([*argv, "--would-restrict"]) == 1  # escape findings exit 1
    doc = json.loads(capsys.readouterr().out)
    assert "serviceaccount" in {r["kind"] for r in doc["would_restrict"]}
    assert main([*argv, "--pretty"]) == 1
    out = capsys.readouterr().out
    assert "PROBLEM serviceaccount/agents:coder can: impersonate-users" in out
    assert "control plane, always exempt: 2" in out
    assert "GitOps objects NOT CHECKED" in out and "GitOps check: Found:" in out
    inv.write_text(json.dumps({
        **INVENTORY, "gitops_kinds": ["applications.argoproj.io"],
        "gitops_roles": [{"kind": "ClusterRole", "namespace": "", "name": "edit", "rules": [
            {"apiGroups": ["argoproj.io"], "resources": ["*"], "verbs": ["create"]}]}]}))
    assert main([*argv, "--pretty"]) == 1
    out = capsys.readouterr().out
    assert ("PROBLEM serviceaccount/agents:narrow has the RBAC right to write objects that "
            "tell a GitOps controller what to apply") in out
    assert "create Argo CD Application in staging" in out and "NOT CHECKED" not in out


@pytest.mark.parametrize("check", [c[0] for c in ESCAPE_CHECKS])
def test_every_escape_check_is_reported(tmp_path, check):
    inv = {**INVENTORY, "access": {"serviceaccount:agents:narrow": {**NONE, check: True}}}
    r = audit(inv, _model(tmp_path))
    assert [(f["identity"], f["kind"]) for f in r.findings] == [
        ("serviceaccount/agents:narrow", check)]


# --- collector (review of #22) -------------------------------------------------------------

import subprocess  # noqa: E402

from aegis_core import audit_kubernetes as ak  # noqa: E402


def _proc(stdout, rc=0, stderr=""):
    return subprocess.CompletedProcess([], rc, stdout, stderr)


def test_a_failed_access_review_is_an_error_not_a_no(monkeypatch):
    monkeypatch.setattr(ak, "_run", lambda ctx, *a: _proc("", 1, 'Error from server '
                        '(Forbidden): users "x" is forbidden: cannot impersonate'))
    with pytest.raises(ak.InventoryError, match="SubjectAccessReview failed"):
        ak.can_i(None, ["impersonate", "users"])
    monkeypatch.setattr(ak, "_run", lambda ctx, *a: _proc("no\n", 1))
    assert ak.can_i(None, ["impersonate", "users"]) is False
    monkeypatch.setattr(ak, "_run", lambda ctx, *a: _proc("yes\n", 0))
    assert ak.can_i(None, ["impersonate", "users"]) is True


def test_probes_cover_updates_names_and_namespaces(tmp_path):
    model = _model(tmp_path, trusted=[
        {"platform": "kubernetes", "kind": "user", "id": "alice@example.com"},
        {"platform": "kubernetes", "kind": "serviceaccount",
         "id": "argocd:argocd-application-controller"}])
    probes = {(c, " ".join(a)) for c, a, _t in ak._probes(model, ["agents", "argocd", "prod"])}
    for verb in ("update", "patch", "delete"):
        assert ("write-admission-policies",
                f"{verb} validatingadmissionpolicies.admissionregistration.k8s.io") in probes
        assert ("write-admission-policies",
                f"{verb} validatingadmissionpolicybindings.admissionregistration.k8s.io") in probes
        assert ("write-webhooks",
                f"{verb} mutatingwebhookconfigurations.admissionregistration.k8s.io") in probes
    assert ("impersonate-groups", "impersonate groups/aegis:break-glass") in probes
    assert ("impersonate-groups", "impersonate groups/system:masters") in probes
    assert ("impersonate-users", "impersonate users/alice@example.com") in probes
    assert ("impersonate-serviceaccounts", "impersonate serviceaccounts -n prod") in probes
    assert ("impersonate-serviceaccounts",
            "impersonate serviceaccounts/argocd-application-controller -n argocd") in probes


def _collect(monkeypatch, tmp_path, grants, more=None):
    """collect_inventory against a fake cluster: one agent ServiceAccount,
    granted exactly the can-i argument strings in ``grants``."""
    objects = {
        "serviceaccounts": {"items": [
            {"metadata": {"namespace": "agents", "name": "coder"}},
            {"metadata": {"namespace": "argocd", "name": "argocd-application-controller"}}]},
        "clusterrolebindings": {"items": [
            {"metadata": {"name": "bg"}, "roleRef": {"name": "cluster-admin"},
             "subjects": [{"kind": "Group", "name": "aegis:break-glass"}]}]},
        "rolebindings": {"items": []},
        "pods": {"items": []},
        "customresourcedefinitions": "",
    }
    objects.update(more or {})
    monkeypatch.setattr(ak, "_kubectl", lambda ctx, *a: objects[a[1]] if isinstance(
        objects[a[1]], str) else json.dumps(objects[a[1]]))

    def fake_can_i(ctx, args):
        asked = " ".join(args[:args.index("--as")])
        return asked in grants and "system:serviceaccount:agents:coder" in args
    monkeypatch.setattr(ak, "can_i", fake_can_i)
    model = _model(tmp_path)
    return ak.audit(ak.collect_inventory(None, model), model)


@pytest.mark.parametrize("grant, check, target", [
    ("update validatingadmissionpolicybindings.admissionregistration.k8s.io",
     "write-admission-policies", "update validatingadmissionpolicybindings"),
    ("patch validatingadmissionpolicies.admissionregistration.k8s.io",
     "write-admission-policies", "patch validatingadmissionpolicies"),
    ("impersonate groups/aegis:break-glass", "impersonate-groups", "group aegis:break-glass"),
    ("impersonate serviceaccounts -n argocd", "impersonate-serviceaccounts",
     "any ServiceAccount in argocd"),
    ("impersonate serviceaccounts/argocd-application-controller -n argocd",
     "impersonate-serviceaccounts", "ServiceAccount argocd:argocd-application-controller"),
])
def test_update_only_named_and_cross_namespace_grants_are_found(monkeypatch, tmp_path, grant,
                                                                 check, target):
    """Review of #22: a delete-only check missed update/patch, and an unnamed,
    current-namespace impersonation check missed resourceNames and
    RoleBinding grants in other namespaces."""
    r = _collect(monkeypatch, tmp_path, {grant})
    assert [(f["identity"], f["kind"]) for f in r.findings] == [
        ("serviceaccount/agents:coder", check)]
    assert target in r.findings[0]["detail"]


def test_collector_with_no_grants_is_clean(monkeypatch, tmp_path):
    r = _collect(monkeypatch, tmp_path, set())
    assert r.findings == [] and "serviceaccount/agents:coder" in _ids(r.would_restrict)


# --- GitOps objects ---------------------------------------------------------------------------

CODER = {"kind": "ServiceAccount", "name": "coder", "namespace": "agents"}
CRDS = "".join(f"customresourcedefinition.apiextensions.k8s.io/{k}\n"
               for k in (*ak.GITOPS_KINDS, "widgets.example.com"))


def _role(name, rules, namespace=None):
    meta = {"name": name, **({"namespace": namespace} if namespace else {})}
    return {"metadata": meta, "rules": rules}


def _rbac(rules, *, role_ns=None, subject=CODER, crds=CRDS):
    """One role with ``rules`` bound to ``subject``: a Role in ``role_ns``, or a ClusterRole."""
    role = _role("r", rules, role_ns)
    ref = {"kind": "Role" if role_ns else "ClusterRole", "name": "r"}
    binding = {"metadata": role["metadata"], "roleRef": ref, "subjects": [subject]}
    none = {"items": []}
    one, bound = {"items": [role]}, {"items": [binding]}
    # another namespace has a role of the same name with nothing in it
    return {"customresourcedefinitions": crds,
            "clusterroles": none if role_ns else one,
            "roles": {"items": [role, _role("r", [], "other")]} if role_ns else none,
            "clusterrolebindings": none if role_ns else bound,
            "rolebindings": bound if role_ns else none}


def _gitops(result):
    return [f for f in result.findings if f["kind"] == ak.GITOPS_CHECK]


@pytest.mark.parametrize("crd", list(ak.GITOPS_KINDS))
@pytest.mark.parametrize("verb", ["create", "update", "patch", "delete", "*"])
def test_a_right_to_write_a_gitops_object_is_a_problem(monkeypatch, tmp_path, crd, verb):
    resource, _, group = crd.partition(".")
    r = _collect(monkeypatch, tmp_path, set(), _rbac(
        [{"apiGroups": [group], "resources": [resource], "verbs": [verb]}], role_ns="delivery"))
    (f,) = _gitops(r)
    assert f["identity"] == "serviceaccount/agents:coder" and r.problems
    assert f"{ak.GITOPS_KINDS[crd]} in delivery" in f["detail"]
    assert "with its own identity" in f["why"]
    # the audit looks neither for a rule that denies the write nor for a running controller
    assert "possible route" in f["detail"] and "if no policy denies the write" in f["detail"]
    assert "can change" not in f["detail"]
    assert "whether a controller runs" in r.gitops["limits"]


@pytest.mark.parametrize("rules, said", [
    ([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], "in every namespace"),
    ([{"apiGroups": ["argoproj.io"], "resources": ["applications"], "verbs": ["get", "patch"],
       "resourceNames": ["web"]}], "patch Argo CD Application named web in every namespace"),
])
def test_wildcard_and_named_grants_are_found(monkeypatch, tmp_path, rules, said):
    (f,) = _gitops(_collect(monkeypatch, tmp_path, set(), _rbac(rules)))
    assert said in f["detail"]


@pytest.mark.parametrize("subject", [
    {"kind": "Group", "name": "system:serviceaccounts:agents"},
    {"kind": "Group", "name": "system:authenticated"},
    {"kind": "User", "name": "system:serviceaccount:agents:coder"}])
def test_a_grant_through_a_group_or_the_user_name_is_found(monkeypatch, tmp_path, subject):
    r = _collect(monkeypatch, tmp_path, set(), _rbac(
        [{"apiGroups": ["argoproj.io"], "resources": ["applications"], "verbs": ["create"]}],
        subject=subject))
    assert "serviceaccount/agents:coder" in {f["identity"] for f in _gitops(r)}


@pytest.mark.parametrize("rules, crds", [
    ([{"apiGroups": ["argoproj.io"], "resources": ["applications"], "verbs": ["get", "list"]}],
     CRDS),
    ([{"apiGroups": ["example.com"], "resources": ["applications"], "verbs": ["*"]}], CRDS),
    ([{"apiGroups": ["argoproj.io"], "resources": ["workflows"], "verbs": ["*"]}], CRDS),
    ([{"nonResourceURLs": ["*"], "verbs": ["*"]}], CRDS),
    # a create cannot be granted by name
    ([{"apiGroups": ["argoproj.io"], "resources": ["applications"], "verbs": ["create"],
       "resourceNames": ["web"]}], CRDS),
    # no such kind in the cluster
    ([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], ""),
])
def test_other_rights_are_no_gitops_finding(monkeypatch, tmp_path, rules, crds):
    r = _collect(monkeypatch, tmp_path, set(), _rbac(rules, crds=crds))
    assert _gitops(r) == [] and r.gitops["checked"]
    assert r.gitops["kinds"] == (list(ak.GITOPS_KINDS) if crds else [])


def test_a_trusted_controller_is_no_gitops_finding(monkeypatch, tmp_path):
    subject = {"kind": "ServiceAccount", "name": "argocd-application-controller",
               "namespace": "argocd"}
    r = _collect(monkeypatch, tmp_path, set(), _rbac(
        [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], subject=subject))
    assert _gitops(r) == []


def test_an_older_inventory_is_not_reported_as_checked(tmp_path):
    r = audit(INVENTORY, _model(tmp_path))
    assert r.gitops["checked"] is False and "Not found" in r.gitops["limits"]


@pytest.mark.parametrize("crd", ["applications.argoproj.io",
                                 "kustomizations.kustomize.toolkit.fluxcd.io"])
@pytest.mark.parametrize("verb, code", [
    ("create", 1), ("update", 1), ("patch", 1), ("delete", 1), ("get", 0)])
def test_the_exit_code_when_a_gitops_right_is_the_only_problem(
        tmp_path, monkeypatch, capsys, crd, verb, code):
    key = load_key("file:data/example-signing.key")
    monkeypatch.setenv("AEGIS_SIGNING_KEY", key.hex())
    d = tmp_path / "policy"
    shutil.copytree("data", d, ignore=shutil.ignore_patterns("corpus", "sources-forged"))
    (d / "agents.yaml").write_text(yaml.safe_dump({
        "version": 1, "principal": "admin",
        "break_glass": [{"platform": "kubernetes", "kind": "group", "id": "oncall"}]}))
    sign_file(d / "agents.yaml", key)
    resource, _, group = crd.partition(".")
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({
        "serviceaccounts": [{"namespace": "agents", "name": "coder"}],
        "pod_serviceaccounts": {}, "access": {},
        "bindings": [
            _binding("oncall", "cluster-admin", ("Group", "oncall")),
            {**_binding("w", "w", ("ServiceAccount", "coder", "agents"), kind="rolebindings",
                        namespace="delivery"), "role_kind": "Role"}],
        "gitops_kinds": [crd],
        "gitops_roles": [{"kind": "Role", "namespace": "delivery", "name": "w", "rules": [
            {"apiGroups": [group], "resources": [resource], "verbs": [verb]}]}]}))
    argv = ["audit-identity", "kubernetes", "--config-dir", str(d), "--inventory", str(inventory)]
    assert main(argv) == code
    doc = json.loads(capsys.readouterr().out)
    assert doc["missing"] == []
    assert [f["kind"] for f in doc["findings"]] == [ak.GITOPS_CHECK] * code
