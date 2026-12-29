"""``aegis compile kubernetes``: the verified snapshot as
ValidatingAdmissionPolicy objects scoped to agent identities (design v0.3,
§6.6, §5.3).

The API server evaluates these in-process: no webhook to keep up and no
policy key in the cluster. Each compiled rule becomes one policy and one
binding. A policy's ``matchConditions`` restrict it to agents (generated from
``agents.yaml``); its single validation denies the requests the rule covers,
read from ``request.operation``, ``request.resource``, ``request.subResource``,
the name (``request.name``, else the object's, else the old object's -- a
collection DELETE is admitted per item with an empty ``request.name``), the
namespace, and for diff-derived actions the old and new objects.

Verified on kind (Kubernetes 1.36/1.37): identity scoping, per-item
collection deletes, CONNECT on ``pods/exec``, and that the CEL environment has
no clock -- so recurring time windows are not enforced by this target.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from aegis_core.compile import CompileError, canonical_json, pretty_json, sha256_text
from aegis_core.compile.aws import CompileResult
from aegis_core.compile.unresolved import (
    NO_SERVER_POLICY,
    coverage_lines,
    kubernetes_unresolved,
    no_policy_lines,
    reading_lines,
)
from aegis_core.identity import IdentityModel
from aegis_core.parser import (
    _KUBECTL_CATEGORIES,
    is_manifest_pattern,
    kubernetes_pattern,
    split_kubernetes_pattern,
)
from aegis_core.store import (
    ANY_ACTION,
    Constraint,
    VerifiedSnapshot,
    full_kind_matches,
    scope_value_matches,
)

API_VERSION = "admissionregistration.k8s.io/v1"

# kind (the parser's normal form) -> (API group, resource, namespaced, flags)
# flags: "scale" (has a scale subresource), "template" (a pod template at
# spec.template), "jobtemplate" (at spec.jobTemplate.spec.template), "pod",
# "unadmitted" (the API server never shows it to an admission policy; see _UNADMITTED)
REGISTRY: dict[str, tuple[str, str, bool, frozenset[str]]] = {}


def _reg(kind: str, group: str, resource: str, namespaced: bool, *flags: str) -> None:
    REGISTRY[kind] = (group, resource, namespaced, frozenset(flags))


for _k, _r in (("pod", "pods"), ("service", "services"), ("configmap", "configmaps"),
               ("secret", "secrets"), ("serviceaccount", "serviceaccounts"),
               ("persistentvolumeclaim", "persistentvolumeclaims"),
               ("endpoints", "endpoints"), ("event", "events"), ("limitrange", "limitranges"),
               ("resourcequota", "resourcequotas")):
    _reg(_k, "", _r, True, *(("pod",) if _k == "pod" else ()))
_reg("replicationcontroller", "", "replicationcontrollers", True, "scale", "template")
for _k, _r in (("node", "nodes"), ("namespace", "namespaces"),
               ("persistentvolume", "persistentvolumes")):
    _reg(_k, "", _r, False)
_reg("deployment", "apps", "deployments", True, "scale", "template")
_reg("statefulset", "apps", "statefulsets", True, "scale", "template")
_reg("replicaset", "apps", "replicasets", True, "scale", "template")
_reg("daemonset", "apps", "daemonsets", True, "template")
_reg("job", "batch", "jobs", True, "template")
_reg("cronjob", "batch", "cronjobs", True, "jobtemplate")
_reg("horizontalpodautoscaler", "autoscaling", "horizontalpodautoscalers", True)
_reg("ingress", "networking.k8s.io", "ingresses", True)
_reg("networkpolicy", "networking.k8s.io", "networkpolicies", True)
_reg("ingressclass", "networking.k8s.io", "ingressclasses", False)
_reg("poddisruptionbudget", "policy", "poddisruptionbudgets", True)
_reg("role", "rbac.authorization.k8s.io", "roles", True)
_reg("rolebinding", "rbac.authorization.k8s.io", "rolebindings", True)
_reg("clusterrole", "rbac.authorization.k8s.io", "clusterroles", False)
_reg("clusterrolebinding", "rbac.authorization.k8s.io", "clusterrolebindings", False)
_reg("storageclass", "storage.k8s.io", "storageclasses", False)
_reg("customresourcedefinition", "apiextensions.k8s.io", "customresourcedefinitions", False)
_reg("priorityclass", "scheduling.k8s.io", "priorityclasses", False)
_reg("certificatesigningrequest", "certificates.k8s.io", "certificatesigningrequests", False)
_reg("lease", "coordination.k8s.io", "leases", True)
for _k, _r in (("validatingwebhookconfiguration", "validatingwebhookconfigurations"),
               ("mutatingwebhookconfiguration", "mutatingwebhookconfigurations"),
               ("validatingadmissionpolicy", "validatingadmissionpolicies"),
               ("validatingadmissionpolicybinding", "validatingadmissionpolicybindings")):
    _reg(_k, "admissionregistration.k8s.io", _r, False)
# The remaining built-in kinds, as the API server lists them (kubectl api-resources). Kinds of
# alpha APIs that are off by default (Workload, PodGroup) are not here: other projects define
# custom kinds of the same name.
for _k, _g, _r, _n in (
        ("binding", "", "bindings", True),
        ("componentstatus", "", "componentstatuses", False),
        ("podtemplate", "", "podtemplates", True),
        ("mutatingadmissionpolicy", "admissionregistration.k8s.io",
         "mutatingadmissionpolicies", False),
        ("mutatingadmissionpolicybinding", "admissionregistration.k8s.io",
         "mutatingadmissionpolicybindings", False),
        ("apiservice", "apiregistration.k8s.io", "apiservices", False),
        ("controllerrevision", "apps", "controllerrevisions", True),
        ("selfsubjectreview", "authentication.k8s.io", "selfsubjectreviews", False),
        ("tokenreview", "authentication.k8s.io", "tokenreviews", False),
        ("localsubjectaccessreview", "authorization.k8s.io", "localsubjectaccessreviews", True),
        ("selfsubjectaccessreview", "authorization.k8s.io", "selfsubjectaccessreviews", False),
        ("selfsubjectrulesreview", "authorization.k8s.io", "selfsubjectrulesreviews", False),
        ("subjectaccessreview", "authorization.k8s.io", "subjectaccessreviews", False),
        ("clustertrustbundle", "certificates.k8s.io", "clustertrustbundles", False),
        ("podcertificaterequest", "certificates.k8s.io", "podcertificaterequests", True),
        ("endpointslice", "discovery.k8s.io", "endpointslices", True),
        ("flowschema", "flowcontrol.apiserver.k8s.io", "flowschemas", False),
        ("prioritylevelconfiguration", "flowcontrol.apiserver.k8s.io",
         "prioritylevelconfigurations", False),
        ("ipaddress", "networking.k8s.io", "ipaddresses", False),
        ("servicecidr", "networking.k8s.io", "servicecidrs", False),
        ("runtimeclass", "node.k8s.io", "runtimeclasses", False),
        ("deviceclass", "resource.k8s.io", "deviceclasses", False),
        ("devicetaintrule", "resource.k8s.io", "devicetaintrules", False),
        ("resourceclaim", "resource.k8s.io", "resourceclaims", True),
        ("resourceclaimtemplate", "resource.k8s.io", "resourceclaimtemplates", True),
        ("resourceslice", "resource.k8s.io", "resourceslices", False),
        ("csidriver", "storage.k8s.io", "csidrivers", False),
        ("csinode", "storage.k8s.io", "csinodes", False),
        ("csistoragecapacity", "storage.k8s.io", "csistoragecapacities", True),
        ("volumeattachment", "storage.k8s.io", "volumeattachments", False),
        ("volumeattributesclass", "storage.k8s.io", "volumeattributesclasses", False),
        ("leasecandidate", "coordination.k8s.io", "leasecandidates", True),
        ("storageversion", "internal.apiserver.k8s.io", "storageversions", False),
        ("storageversionmigration", "storagemigration.k8s.io", "storageversionmigrations",
         False)):
    _reg(_k, _g, _r, _n)

# The kinds the API server never shows to an admission policy, whatever the policy matches: the
# policies and bindings themselves, and the review APIs, which answer a question and store
# nothing. Checked on kind (Kubernetes 1.34.3 and 1.36.1) with a policy that denies everything;
# the same policy does deny writes to webhook configurations.
_ADMISSION_POLICY_KINDS = (
    "mutatingadmissionpolicy", "mutatingadmissionpolicybinding",
    "validatingadmissionpolicy", "validatingadmissionpolicybinding")
_REVIEW_KINDS = (
    "localsubjectaccessreview", "selfsubjectaccessreview", "selfsubjectreview",
    "selfsubjectrulesreview", "subjectaccessreview", "tokenreview")
_UNADMITTED = (*_ADMISSION_POLICY_KINDS, *_REVIEW_KINDS)
for _k in _UNADMITTED:
    _g, _r, _n, _f = REGISTRY[_k]
    REGISTRY[_k] = (_g, _r, _n, _f | {"unadmitted"})


def plural_names(kind: str) -> list[str]:
    """The resource names a kind that is not built in may have, the likeliest first. A
    CustomResourceDefinition chooses its own plural, so this is the English one, and also
    the word itself when it ends in ``s``: it may be written in the plural already."""
    if re.search(r"(s|x|z|ch|sh)$", kind):
        names = [kind + "es"]
    elif re.search(r"[^aeiou]y$", kind):
        names = [kind[:-1] + "ies"]
    else:
        names = [kind + "s"]
    return [*names, kind] if kind.endswith("s") else names


# The API groups that serve a built-in kind beside the one in REGISTRY.
_OTHER_GROUPS = {"event": "events.k8s.io"}


def builtin_groups(kind: str) -> tuple[str, ...]:
    """The API groups the API server serves the built-in ``kind`` in; ``""`` is the core one."""
    if kind not in REGISTRY:
        return ()
    return (REGISTRY[kind][0], *([_OTHER_GROUPS[kind]] if kind in _OTHER_GROUPS else []))


def builtin_group(kind: str, group: str) -> bool:
    """Whether the API server serves the built-in ``kind`` in ``group``."""
    return group in builtin_groups(kind)


# Kind -> the kinds whose deletion also removes objects of it: a controller of the control plane,
# which no policy restricts, deletes them when the other object is gone. Only what Kubernetes
# itself does, one step at a time (_owners follows them); any object can be given an
# owner (see NOT_ENFORCED_BY_THIS_LAYER).
_GOES_WITH: dict[str, tuple[str, ...]] = {
    "pod": ("deployment", "replicaset", "statefulset", "daemonset", "job", "cronjob",
            "replicationcontroller", "node"),
    "replicaset": ("deployment",),
    "job": ("cronjob",),
    "controllerrevision": ("statefulset", "daemonset"),
    "persistentvolume": ("persistentvolumeclaim",),  # reclaim policy Delete
    # a claim template with whenDeleted: Delete; a pod's ephemeral volume
    "persistentvolumeclaim": ("statefulset", "pod"),
    "resourceclaim": ("pod",),
    "endpoints": ("service",),
    "endpointslice": ("service", "endpoints"),
    "ipaddress": ("service",),  # its cluster IP
    "secret": ("serviceaccount",),  # its token Secrets
    "podcertificaterequest": ("pod",),
    "volumeattachment": ("pod",),  # detached when the last pod is gone
    "apiservice": ("customresourcedefinition",),
    "csinode": ("node",),
    "lease": ("node",),
    "resourceslice": ("node",),
}


def _owners(kind: str) -> list[str]:
    """Every kind whose deletion can end in the deletion of a ``kind``, through others too: a
    Deployment's pods take their ephemeral claims along, and a claim its volume."""
    found: list[str] = []
    todo = list(_GOES_WITH.get(kind, ()))
    while todo:
        owner = todo.pop(0)
        if owner not in found:
            found.append(owner)
            todo += _GOES_WITH.get(owner, ())
    return found


# Updates: every client spelling of "change this object" is an UPDATE at the API.
_UPDATE_VERBS = frozenset({"update", "patch", "edit", "replace"})
# Never admitted (reads) or not a write to the named object.
_NOT_ADMITTED = {
    "get": "reads are not admitted", "read": "reads are not admitted",
    "describe": "reads are not admitted", "logs": "reading logs is not admitted",
    "top": "reads are not admitted", "wait": "reads are not admitted",
    "impersonate": "impersonation is authentication, not a request admission sees; RBAC "
                   "must not grant 'impersonate' to agents (aegis audit-identity)",
    "expose": "creates a Service named after the target, not a write to it",
    "autoscale": "creates a HorizontalPodAutoscaler, not a write to the target",
}

# The control plane is never an agent in deny-by-default: restricting the
# ReplicaSet controller's pod deletes or the kubelet would break the cluster.
_CONTROL_PLANE_GROUPS = ("system:nodes", "system:serviceaccounts:kube-system")

NOT_ENFORCED_BY_THIS_LAYER = (
    "Impersonation (kubectl --as) is authentication: admission sees the impersonated "
    "identity. Agents must not hold RBAC 'impersonate'; aegis audit-identity checks it.",
    "ValidatingAdmissionPolicies, MutatingAdmissionPolicies and their bindings are never shown "
    "to admission policies, so these policies cannot protect themselves: agents must not have "
    "RBAC write access to admissionregistration.k8s.io. (Webhook configurations are shown to "
    "them, so a rule on those is enforced.)",
    "The review APIs (TokenReview, SubjectAccessReview, LocalSubjectAccessReview, "
    "SelfSubjectAccessReview, SelfSubjectRulesReview, SelfSubjectReview) are never shown to "
    "admission policies either: RBAC on 'create' is the control.",
    "The control plane (system:* users other than ServiceAccounts, system:nodes and kube-system "
    "ServiceAccounts) is always exempt in deny-by-default; cascades it performs -- the "
    "namespace controller emptying a namespace, garbage collection -- pass, so only the request "
    "that starts one can be stopped. A namespace DELETE is denied by a delete rule on every kind "
    "and name (*/*; scoped to a namespace, it denies deleting that namespace) and by a rule on "
    "the Namespace object. A delete rule on some kinds or names, with or without a namespace "
    "scope, does not deny it; its record says so under \"not covered\", with the other "
    "deletions this compiler knows Kubernetes to make when another object is deleted.",
    "Objects also go, change or appear without a request on them in ways no record lists: an "
    "agent that may update an object can give it an owner that does not exist, and garbage "
    "collection then deletes it; scaling down a workload, a NoExecute taint, a ttl or a new pod "
    "template replaces or deletes pods; an operator does the same for what it owns; "
    "and Kubernetes may delete more with another object than this compiler knows.",
    "A controller applies what an object tells it to, with its own identity. An agent that may "
    "write the objects of a GitOps controller (Argo CD Applications, Flux Kustomizations and "
    "HelmReleases, their sources) can change a protected object through it. aegis audit-identity "
    "kubernetes lists the identities whose RBAC allows that. A rule denies such a write only if it "
    "covers the kind and the way it is written (apply, create, edit, patch, replace, delete).",
    "exec into a pod that runs as another ServiceAccount: CONNECT carries no pod spec.",
    "Reads (get, logs) are never admitted.",
)

# How the two layers treat a dry run, for the report. The compiled policies do not tell one
# from the real request: denying it is what the platform does with any admission failure.
DRY_RUN = (
    "A server-side dry run (kubectl --dry-run=server, dryRun=All in the API) goes through "
    "admission like the real request, so every policy here, the guardrails included, treats it "
    "as that request and denies it where it denies the real one. The client hook allows a dry "
    "run whatever a rule says, so the two layers differ on it. kubectl --dry-run=client sends "
    "no write, and no policy sees it.")


# How to read a "not covered" line, beside the shared sentences of unresolved.READING.
NOT_COVERED = (
    "- **not covered**: another request that also removes what the rule protects. The policy "
    "denies a deletion of the object itself, by name or in a collection, and does not look at "
    "this other request. The client hook does not refuse it under this rule either (but for a rule "
    "on every kind in a namespace it does when the command gives that namespace with a needless "
    "-n). Another rule may cover it. A rule is `exact` only when no such request is known; the end "
    "of this file has what no record lists.")


def _cel(value: str) -> str:
    return json.dumps(value)  # CEL double-quoted string literal


def _cel_list(values) -> str:
    return "[" + ", ".join(_cel(v) for v in values) + "]"


def glob_to_re2(glob: str) -> str:
    """An fnmatch glob as an anchored RE2 pattern (CEL ``matches``)."""
    out, i = ["^"], 0
    while i < len(glob):
        ch = glob[i]
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        elif ch == "[":
            j = glob.find("]", i + 2 if glob[i + 1:i + 2] in ("!", "]") else i + 1)
            if j == -1:
                out.append(re.escape(ch))
            else:
                body = glob[i + 1:j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(ch))
        i += 1
    out.append("$")
    return "".join(out)


# --- target --------------------------------------------------------------------------------


@dataclass(frozen=True)
class KubernetesTarget:
    cluster: str
    env: str | None = None
    escalate: str = "deny"

    def __post_init__(self) -> None:
        if not self.cluster:
            raise CompileError("--cluster is required")
        if self.escalate not in ("deny", "omit"):
            raise CompileError("--escalate must be 'deny' or 'omit'")


# --- identity -------------------------------------------------------------------------------


def match_condition(model: IdentityModel) -> str:
    """The CEL ``matchConditions`` expression that is true for agents."""
    def users(pool):
        return sorted({u for i in pool if (u := i.kubernetes_username)})

    def groups(pool):
        return sorted(i.id for i in pool if i.kind == "group")

    def in_groups(names) -> str:
        return ("(has(request.userInfo.groups) && "
                f"request.userInfo.groups.exists(g, g in {_cel_list(names)}))")

    bg = [i for i in model.break_glass if i.platform == "kubernetes"]
    if model.mode == "deny-by-default":
        exempt = model.exempt("kubernetes")
        parts = [f"!(request.userInfo.username in {_cel_list(users(exempt))})",
                 "!(request.userInfo.username.startsWith('system:') && "
                 "!request.userInfo.username.startsWith('system:serviceaccount:'))",
                 f"!{in_groups([*groups(exempt), *_CONTROL_PLANE_GROUPS])}"]
        return " && ".join(parts)
    agents = model.agents_for("kubernetes")
    is_agent = []
    if users(agents):
        is_agent.append(f"request.userInfo.username in {_cel_list(users(agents))}")
    if groups(agents):
        is_agent.append(in_groups(groups(agents)))
    if not is_agent:
        return "false"
    parts = ["(" + " || ".join(is_agent) + ")"]
    if users(bg):
        parts.append(f"!(request.userInfo.username in {_cel_list(users(bg))})")
    if groups(bg):
        parts.append(f"!{in_groups(groups(bg))}")
    return " && ".join(parts)


# --- rule compilation -------------------------------------------------------------------------

# request.subResource, .name and .namespace are *absent*, not empty, when
# unset, and an expression error fails closed (found on kind: every agent
# UPDATE of a deployment was denied). Every policy reads them through these
# guarded variables.
_VARIABLES = [
    {"name": "sub", "expression": "has(request.subResource) ? request.subResource : ''"},
    {"name": "ns", "expression": "has(request.namespace) ? request.namespace : ''"},
    {"name": "name", "expression":
        "has(request.name) && request.name != '' ? request.name : "
        "(object != null && has(object.metadata.name) ? object.metadata.name : "
        "(oldObject != null && has(oldObject.metadata.name) ? oldObject.metadata.name : ''))"},
]
_NAME = "variables.name"


def _meta_diff(field_name: str) -> str:
    return (f"(has(object.metadata.{field_name}) ? object.metadata.{field_name} : {{}}) != "
            f"(has(oldObject.metadata.{field_name}) ? oldObject.metadata.{field_name} : {{}})")


def _template(flags: frozenset[str], obj: str) -> str | None:
    if "pod" in flags:
        return f"{obj}.spec"
    if "template" in flags:
        return f"{obj}.spec.template.spec"
    if "jobtemplate" in flags:
        return f"{obj}.spec.jobTemplate.spec.template.spec"
    return None


def _template_meta(flags: frozenset[str], obj: str) -> str | None:
    if "template" in flags:
        return f"{obj}.spec.template.metadata"
    if "jobtemplate" in flags:
        return f"{obj}.spec.jobTemplate.spec.template.metadata"
    return None


@dataclass(frozen=True)
class Clause:
    """One kind of request a rule covers: operation, subresource ('' for
    the object itself, '*' for any) and an optional CEL diff condition."""

    operation: str
    subresource: str = ""
    condition: str | None = None


def clauses_for(verb: str, kind: str, flags: frozenset[str]) -> tuple[list[Clause], str | None]:
    """The admission requests an Aegis action verb on ``kind`` becomes, or a
    reason it cannot be enforced here."""
    if verb in _NOT_ADMITTED:
        return [], _NOT_ADMITTED[verb]
    if verb == ANY_ACTION:
        return [Clause(op, "*") for op in ("CREATE", "UPDATE", "DELETE", "CONNECT")], None
    if verb == "delete":
        # an eviction (what kubectl drain sends) deletes a pod
        extra = [Clause("CREATE", "eviction")] if kind in ("pod", "*") else []
        return [Clause("DELETE"), *extra], None
    if verb in ("create", "run"):
        return [Clause("CREATE")], None
    if verb in _UPDATE_VERBS:
        return [Clause("UPDATE", "*")], None
    if verb == "apply":
        return [Clause("CREATE"), Clause("UPDATE")], None
    if verb == "scale":
        if "scale" not in flags:
            return [], f"{kind} has no scale subresource"
        return [Clause("UPDATE", "scale"),
                Clause("UPDATE", "", "has(object.spec.replicas) && (!has(oldObject.spec.replicas)"
                                     " || object.spec.replicas != oldObject.spec.replicas)")], None
    if verb == "set-image":
        tpl = _template(flags, "object")
        if tpl is None:
            return [], f"{kind} has no containers"
        old = _template(flags, "oldObject")
        # kubectl set image updates init containers too (review of #20)
        images = ("({t}.containers.map(c, c.image) + (has({t}.initContainers) ? "
                  "{t}.initContainers.map(c, c.image) : []))")
        return [Clause("UPDATE", "", f"{images.format(t=tpl)} != "
                                     f"{images.format(t=old)}")], None
    if verb == "rollout-restart":
        new, old = _template_meta(flags, "object"), _template_meta(flags, "oldObject")
        if new is None:
            return [], f"{kind} has no pod template to restart"
        key = "'kubectl.kubernetes.io/restartedAt'"
        pick = ("(has({m}.annotations) && {k} in {m}.annotations ? {m}.annotations[{k}] : '')")
        return [Clause("UPDATE", "", pick.format(m=new, k=key) + " != "
                       + pick.format(m=old, k=key))], None
    if verb == "rollout-undo":
        # the whole pod template, metadata included: a revision (a rollout
        # restart's, for one) can differ only in template annotations
        new, old = _template_meta(flags, "object"), _template_meta(flags, "oldObject")
        if new is None or "jobtemplate" in flags:
            return [], f"{kind} has no rollout history"
        new, old = new.removesuffix(".metadata"), old.removesuffix(".metadata")
        return [Clause("UPDATE", "", f"{new} != {old}")], None
    if verb in ("cordon", "uncordon", "drain"):
        if kind != "node":
            return [], f"{verb} applies to nodes"
        on = ("has(object.spec.unschedulable) && object.spec.unschedulable")
        was = ("has(oldObject.spec.unschedulable) && oldObject.spec.unschedulable")
        cond = f"({on}) && !({was})" if verb != "uncordon" else f"!({on}) && ({was})"
        return [Clause("UPDATE", "", cond)], None
    if verb == "label":
        return [Clause("UPDATE", "", _meta_diff("labels"))], None
    if verb == "annotate":
        return [Clause("UPDATE", "", _meta_diff("annotations"))], None
    if verb == "taint":
        if kind != "node":
            return [], "taints apply to nodes"
        taints = ("(has(object.spec.taints) ? object.spec.taints : []) != "
                  "(has(oldObject.spec.taints) ? oldObject.spec.taints : [])")
        return [Clause("UPDATE", "", taints)], None
    if verb in ("exec", "attach", "port-forward", "proxy"):
        if kind not in ("pod", "service", "node") or (verb != "proxy" and kind != "pod"):
            return [], f"{verb} applies to pods"
        sub = {"port-forward": "portforward"}.get(verb, verb)
        return [Clause("CONNECT", sub)], None
    return [], f"action {verb!r} has no admission equivalent in this compiler"


# --- client parity ----------------------------------------------------------------------------

# A coverage status says whether a rule's meaning reaches the cluster. It does
# not say the two layers refuse the same commands: the client hook decides on
# the kubectl verb (the parser's action name; only `set X` and `rollout X`
# are normalised), a compiled policy on the request, and nothing in a request
# names the verb that sent it. KUBECTL_REQUESTS says which requests each kubectl
# write the hook can parse may send, with any of its flags, since the hook sees
# only the verb. Checked on kind against compiled policies. Each clause then
# lists the verbs that can send what it denies. This is about the kubectl verbs
# the hook knows, not every client of the API.


@dataclass(frozen=True)
class _Request:
    """A request a verb can send: ``changes`` names what an UPDATE can change
    (``None``: anything the caller wrote), ``kinds`` where it can land, and a
    ``subresource`` of ``*`` any subresource (``--raw``)."""

    operation: str
    subresource: str = ""
    kinds: Any = None  # (kind, flags) -> bool; None: every kind
    changes: frozenset[str] | None = None


def _on(*kinds: str):
    return lambda kind, flags: kind in kinds


def _has_containers(kind: str, flags: frozenset[str]) -> bool:
    return _template(flags, "object") is not None


def _has_scale(kind: str, flags: frozenset[str]) -> bool:
    return "scale" in flags or kind not in REGISTRY  # a custom resource may have one


_ROLLOUTS = _on("deployment", "daemonset", "statefulset")  # what kubectl rolls out
_RBAC = _on("role", "rolebinding", "clusterrole", "clusterrolebinding")
_POD = _on("pod")
_POD_OR_SERVICE = _on("pod", "service")
_NODE = _on("node")


def _update(changes: str, kinds=None) -> _Request:
    return _Request("UPDATE", "", kinds, frozenset(changes.split()))


# Whole-object writes also reach the scale subresource (`--subresource=scale`).
_OBJECT_WRITE = (_Request("UPDATE"), _Request("UPDATE", "scale"))
KUBECTL_REQUESTS: dict[str, tuple[_Request, ...]] = {
    # `apply --prune` and `--force` (an immutable field) delete
    "apply": (*_OBJECT_WRITE, _Request("CREATE"), _Request("DELETE")),
    "edit": _OBJECT_WRITE,
    "patch": _OBJECT_WRITE,
    # `replace --force` deletes and creates; `--raw` PUTs to any URI, which
    # proxy accepts too
    "replace": (_Request("UPDATE", "*"), _Request("CREATE"), _Request("DELETE"),
                _Request("CONNECT", "proxy")),
    # `create --raw` POSTs to any URI: evictions, exec, attach, ...
    "create": (_Request("CREATE", "*"), _Request("CONNECT", "*")),
    "delete": (_Request("DELETE"),),
    "expose": (_Request("CREATE", kinds=_on("service")),),
    "autoscale": (_Request("CREATE", kinds=_on("horizontalpodautoscaler")),),
    # `--expose` also creates a Service, `--rm` deletes what it created, `-i` attaches
    "run": (_Request("CREATE", kinds=_POD_OR_SERVICE), _Request("DELETE", kinds=_POD_OR_SERVICE),
            _Request("CONNECT", "attach", _POD)),
    # `--copy-to` creates, `--replace` deletes, plain `debug` adds an ephemeral
    # container, `-i` attaches
    "debug": (_Request("CREATE", kinds=_POD), _Request("DELETE", kinds=_POD),
              _Request("UPDATE", "ephemeralcontainers", _POD),
              _Request("CONNECT", "attach", _POD)),
    "annotate": (_update("annotations"),),
    "label": (_update("labels"),),
    "scale": (_Request("UPDATE", "scale", _has_scale),),
    "set-image": (_update("images template", _has_containers),),
    # the containers' resources or env in the pod template (`--from` and `--resolve` only
    # read the secret or config map, which admission does not see)
    "set-resources": (_update("resources template", _has_containers),),
    "set-env": (_update("env template", _has_containers),),
    "rollout-restart": (_update("restart template", _ROLLOUTS),),
    "rollout-undo": (_update("images restart template", _ROLLOUTS),),
    "rollout-pause": (_update("paused", _on("deployment")),),
    "rollout-resume": (_update("paused", _on("deployment")),),
    "cordon": (_update("cordon", _NODE),),
    "uncordon": (_update("uncordon", _NODE),),
    # cordons, then evicts (`--disable-eviction`: deletes) the node's pods
    "drain": (_update("cordon", _NODE), _Request("CREATE", "eviction", _POD),
              _Request("DELETE", kinds=_POD)),
    "taint": (_update("taints", _NODE),),
    "exec": (_Request("CONNECT", "exec", _POD),),
    "cp": (_Request("CONNECT", "exec", _POD),),
    "attach": (_Request("CONNECT", "attach", _POD),),
    "port-forward": (_Request("CONNECT", "portforward", _POD),),
    "certificate": (_Request("UPDATE", "approval", _on("certificatesigningrequest")),),
    # reconcile (can-i and whoami create a review, which no admission policy sees)
    "auth": (_Request("CREATE", kinds=_RBAC), _Request("UPDATE", kinds=_RBAC)),
}
# What the condition of a field-derived clause looks for, by the action it was
# compiled for.
_CLAUSE_LOOKS_FOR = {
    "set-image": "images", "rollout-restart": "restart", "rollout-undo": "template",
    "scale": "replicas", "cordon": "cordon", "drain": "cordon", "uncordon": "uncordon",
    "label": "labels", "annotate": "annotations", "taint": "taints",
}


def _sends_into(request: _Request, cl: Clause, owner: str, kind: str,
                flags: frozenset[str]) -> bool:
    if request.operation != cl.operation:
        return False
    if "*" not in (cl.subresource, request.subresource) and (
            cl.subresource != request.subresource):
        return False
    if kind != "*" and request.kinds is not None and not request.kinds(kind, flags):
        return False
    if cl.condition and request.changes is not None:
        return _CLAUSE_LOOKS_FOR.get(owner) in request.changes
    return True


def _client_verbs(cl: Clause, owner: str, kind: str, flags: frozenset[str]) -> set[str]:
    """The kubectl verbs that can send a request clause ``cl`` (compiled for the
    action ``owner`` on ``kind``) denies."""
    return {verb for verb, requests in KUBECTL_REQUESTS.items()
            if any(_sends_into(r, cl, owner, kind, flags) for r in requests)}


def _denied_with(verb: str, kind: str, flags: frozenset[str],
                 clauses: list[tuple[str, Clause]]) -> tuple[list[_Request], list[str]] | None:
    """For a verb with no clause of its own: the requests it sends to ``kind`` and the rule's
    other verbs whose clauses deny every one of them, or None. Only clauses without a condition
    count: they deny the request whatever it changes. Only verbs that do nothing but update the
    object they name are considered: `expose` and `debug --copy-to` create an object with
    another name, which the rule's name may not match."""
    requests = [r for r in KUBECTL_REQUESTS.get(verb, ())
                if kind == "*" or r.kinds is None or r.kinds(kind, flags)]
    owners = [{owner for owner, cl in clauses if cl.condition is None
               and cl.operation == r.operation and cl.subresource in ("*", r.subresource)}
              for r in requests]
    if not requests or not all(owners) or any(r.operation != "UPDATE" for r in requests):
        return None
    return requests, sorted(set().union(*owners))


# kubectl verbs the client parser also reads as creating another object (parser.py
# _kubectl_created_objects): the object's kind.
_CLIENT_CREATES = {"expose": "service", "autoscale": "horizontalpodautoscaler"}


@dataclass
class _Rule:
    c: Constraint
    status: str = ""
    reason: str | None = None
    kinds: list[tuple[str, str, bool, frozenset[str], str]] = field(default_factory=list)
    namespaces: list[str] | None = None
    enforced: list[dict[str, Any]] = field(default_factory=list)
    not_enforced: list[str] = field(default_factory=list)
    not_covered: list[str] = field(default_factory=list)
    over: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    policy: str | None = None
    expression: str | None = None
    resource_rules: list[dict[str, Any]] = field(default_factory=list)
    client_verbs: set[str] = field(default_factory=set)

    def client_parity(self) -> dict[str, Any]:
        """How the commands this policy refuses compare with the rule's own
        verbs, separately from ``status``: ``same``, ``wider-than-client`` (the
        verbs the client hook lets through on this rule alone, that the policy
        denies when they make the same change) or ``not-compiled``."""
        if self.expression is None:
            return {"status": "not-compiled", "widened_verbs": []}
        widened = [] if ANY_ACTION in self.c.actions else sorted(
            verb for verb in self.client_verbs - self.c.actions
            if not self._client_also_creates(verb))
        return {"status": "wider-than-client" if widened else "same", "widened_verbs": widened}

    def client_unresolved(self) -> list[dict[str, Any]]:
        """The request forms on which the client asks because it cannot tell what they
        reach, while this policy decides (compile/unresolved.py). Empty when there are none
        or nothing compiled."""
        if self.expression is None:
            return []
        flags = {kind: f for kind, _g, _r, _ns, f in self.kinds}
        return kubernetes_unresolved(self.c, [
            (e["kind"], flags.get(e["kind"], frozenset()), e["action"]) for e in self.enforced
            if not e.get("cascade")])

    def _client_also_creates(self, verb: str) -> bool:
        """Whether the client hook already reads ``verb`` as creating an object this rule
        covers (``kubectl expose`` is also a Service create intent, ``autoscale`` an HPA
        create intent), so the rule holds there too."""
        import fnmatch

        kind = _CLIENT_CREATES.get(verb)
        return (kind is not None and "create" in self.c.actions
                and fnmatch.fnmatch(f"{kind}/x", kubernetes_pattern(self.c.resource_pattern)))

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"id": self.c.id, "effect": self.c.effect, "status": self.status}
        if self.reason:
            d["reason"] = self.reason
        if self.enforced:
            d["enforced"] = self.enforced
            d["policy"] = self.policy
        for key, value in (("not_enforced", self.not_enforced),
                           ("not_covered", self.not_covered), ("over_enforced", self.over),
                           ("notes", self.notes)):
            if value:
                d[key] = value
        d["client_parity"] = self.client_parity()
        d["client_unresolved"] = self.client_unresolved()
        if self.expression is None:
            d["no_server_policy"] = NO_SERVER_POLICY
        return d


def _kinds_for(pattern: str) -> tuple[list[tuple[str, str, bool, frozenset[str], str]],
                                      str | None, str | None, str]:
    """``(kinds, over-note, not-enforced-note, name glob)`` for a resource pattern: each kind as
    ``(kind, group, resource, namespaced, flags)``; kind ``*`` is every resource. A kind given
    with an API group that is not its built-in one is another kind, labelled ``kind.group``."""
    kind_glob, word, given, rest = split_kubernetes_pattern(pattern)
    given = given or None  # a version alone (`deployments.v1`) says nothing of the group
    name = rest[1:] or "*"
    if kind_glob == "*":
        return [("*", "*", "*", True, frozenset())], None, None, name
    if set("*?[") & set(kind_glob):
        globs = {kind_glob, pattern.partition("/")[0]}  # in lower case, and as written
        hits = [(k, g, r, ns, f) for k, (g, r, ns, f) in sorted(REGISTRY.items())
                if any(fnmatch.fnmatchcase(k, glob) or ("." in glob and full_kind_matches(glob, k))
                       for glob in globs)]
        return hits, None, (
            f"kind pattern {kind_glob!r} is compiled for the known kinds it matches "
            f"({', '.join(h[0] for h in hits) or 'none'}); others are client-side only"), name
    if kind_glob in REGISTRY:
        g, r, ns, f = REGISTRY[kind_glob]
        if given is None or builtin_group(kind_glob, given):
            return [(kind_glob, given or g, r, ns, f)], None, None, name
    if given is None:
        given, label = "*", kind_glob
        where, over = "in any API group", (
            f"{kind_glob!r} is not a built-in kind this compiler knows: it is compiled in any API "
            "group, which may also match another group's resource of that name")
    else:
        label = f"{word}.{given}"
        where, over = f"in the API group {given!r}", (
            f"{label}: the client hook also applies this rule to {kind_glob!r} with no API group "
            "or with another one")
    plurals = plural_names(word)
    # kubectl takes the start of a group, so `deployments.app` may be the built-in kind as well
    builtin = [(kind_glob, *REGISTRY[kind_glob])] if given != "*" and any(
        g.startswith(given) for g in builtin_groups(kind_glob)) else []
    return [*builtin, *((label, given, plural, True, frozenset()) for plural in plurals)], over, (
        f"{label}: compiled as resource {' and '.join(map(repr, plurals))} {where}, which nothing "
        "here checks against a cluster. If its CustomResourceDefinition has another plural, if "
        "the rule gives a short name, or if the kind is cluster-scoped and the rule names a "
        "namespace, this policy does not match it. Compare with `kubectl api-resources`"), name


def _uncovered_deletions(rule: _Rule, name: str, cascade: bool) -> None:
    """Records the deletions that remove what a delete rule protects while its policy does not look
    at them: a namespace's, and an owner's (_GOES_WITH). The client lets them through too."""
    entries = [e for e in rule.enforced
               if e["action"] in ("delete", ANY_ACTION) and not e.get("cascade")]
    known = {kind: (resource, namespaced) for kind, _g, resource, namespaced, _f in rule.kinds}
    every_name = not name.strip("*")
    denied = {e["kind"] for e in entries} if every_name else set()

    def looks_at(kind: str) -> bool:
        """Whether the policy denies every deletion of ``kind`` that can take a protected
        object along (an owner with a namespace is in the namespace of what it owns)."""
        return bool(denied & {kind, "*"}) and not (rule.namespaces and not REGISTRY[kind][2])

    def add(entry: dict[str, Any], resource: str) -> None:
        listed = entry.setdefault("except", [])
        if f"DELETE {resource}" not in listed:
            listed.append(f"DELETE {resource}")

    # a volume is in no namespace, but the claim it goes with is in one
    inside = [e for e in entries if known[e["kind"]][1]
              or any(REGISTRY[k][2] for k in _owners(e["kind"]))]
    if inside and not cascade and not looks_at("namespace"):
        kinds = ", ".join(dict.fromkeys(
            "object" if e["kind"] == "*" else e["kind"] for e in inside))
        where = " or ".join(f"namespace/{n}" for n in rule.namespaces or ["*"])
        rule.not_covered.append(
            f"{kinds}: DELETE namespaces. Deleting a namespace removes everything in it and what "
            "goes with that, and neither this policy nor the client hook refuses that under this "
            f"rule. A `delete` rule on {where} without a namespace scope does")
        for e in inside:
            add(e, "namespaces")
    for e in entries:
        kind = e["kind"]
        if kind == "*":
            # an owner with a covered name is denied, unless it is outside the namespace
            by = tuple(dict.fromkeys(("customresourcedefinition", *(
                k for owners in _GOES_WITH.values() for k in owners))))
            text = ("a CustomResourceDefinition takes every object of its kind along, and "
                    "Kubernetes deletes what goes with one of the others")
        elif kind in REGISTRY:
            by = tuple(_owners(kind))
            text = f"Kubernetes deletes a {kind} that goes with one of these"
        else:
            by = ("customresourcedefinition",)
            text = "a CustomResourceDefinition takes every object of its kind along"
        by = [k for k in by if not looks_at(k)]
        if not by:
            continue
        requests = ", ".join(f"DELETE {REGISTRY[k][1]}" for k in by)
        rule.not_covered.append(
            f"{'object' if kind == '*' else kind}: {requests}. {text[0].upper()}{text[1:]}, and "
            "neither this policy nor the client hook refuses that under this rule")
        for k in by:
            add(e, REGISTRY[k][1])


def _scope(rule: _Rule, target: KubernetesTarget) -> None:
    for key, value in sorted(rule.c.scope.items()):
        if key == "env":
            if target.env is None:
                rule.over.append(f"scope env={value!r}: cluster {target.cluster} has no "
                                 "environment in environments.yaml, so the rule is compiled "
                                 "unconditionally (the CLI escalates an unresolved "
                                 "environment)")
            elif not scope_value_matches(value, target.env):
                rule.reason = (f"scope env={value!r} does not include cluster "
                               f"{target.cluster}'s environment {target.env!r}")
                return
        elif key in ("cluster", "context"):
            if not scope_value_matches(value, target.cluster):
                rule.reason = f"scope {key}={value!r} is not cluster {target.cluster}"
                return
        elif key == "namespace":
            rule.namespaces = [str(v) for v in (value if isinstance(value, list) else [value])]
        else:
            rule.over.append(f"scope {key}={value!r} is not visible at admission; the "
                             "condition is dropped, so the deny applies more widely")


def _unadmitted_under(verbs: list[str], namespaced_only: bool) -> list[str]:
    """The kinds a rule for ``verbs`` on every kind covers and no admission policy sees. A review
    can only be created; ``run`` creates only pods and services."""
    operations = {cl.operation for verb in verbs if verb != "run"
                  for cl in clauses_for(verb, "*", frozenset())[0]
                  if cl.subresource in ("", "*") and cl.operation != "CONNECT"}
    kinds = (*(_ADMISSION_POLICY_KINDS if operations else ()),
             *(_REVIEW_KINDS if "CREATE" in operations else ()))
    return [k for k in kinds if REGISTRY[k][2] or not namespaced_only]


def _compile_rule(c: Constraint, target: KubernetesTarget) -> _Rule:
    rule = _Rule(c)
    if c.provider != "kubernetes":
        rule.status, rule.reason = "not-applicable", (
            f"provider {c.provider}: not compiled by the kubernetes target")
        return rule
    as_read = kubernetes_pattern(c.resource_pattern)
    if as_read != c.resource_pattern:
        rule.notes.append(f"{c.resource_pattern!r} is read as {as_read!r}")
    _scope(rule, target)
    if rule.reason:
        rule.status = "not-applicable"
        return rule
    if c.time_window:
        rule.not_enforced.append("admission policies have no clock (verified on kind); the "
                                 "time window stays client-side")
    if c.rate_limit:
        rule.not_enforced.append("rate limits have no admission equivalent; client-side only")
    if c.effect == "ESCALATE":
        if target.escalate == "omit":
            rule.not_enforced.append("ESCALATE left client-only (--escalate omit)")
        else:
            rule.over.append("ESCALATE compiles to a deny: admission cannot ask")
    if rule.not_enforced:
        rule.status = "not-enforced"
        return rule
    if is_manifest_pattern(c.resource_pattern, c.provider):
        rule.status = "not-enforced"
        rule.not_enforced.append("manifest files are a client-side notion; write rules on the "
                                 "kinds they contain")
        return rule

    category, _word, group, _rest = split_kubernetes_pattern(c.resource_pattern)
    if category in _KUBECTL_CATEGORIES and not group:  # all.example.com is a kind called All
        rule.status = "not-enforced"
        rule.not_enforced.append(
            f"{category!r} is a kubectl category, which no request names; write rules on its kinds "
            f"({', '.join(_KUBECTL_CATEGORIES[category])})")
        return rule

    kinds, over, missing, name = _kinds_for(c.resource_pattern)
    rule.kinds = kinds
    if over:
        rule.over.append(over)
    if missing:
        rule.not_enforced.append(missing)
    verbs = sorted(c.actions)
    disjuncts: list[str] = []
    rules_by_group: dict[tuple[str, str], set[str]] = {}
    for kind, group, resource, namespaced, flags in kinds:
        if rule.namespaces and not namespaced and kind != "*":
            # the client never matches a namespace scope without a namespace,
            # and a cluster-scoped request has none (review of #20)
            rule.not_enforced.append(f"{kind} is cluster-scoped: a namespace-scoped rule "
                                     "cannot match it at admission")
            continue
        if "unadmitted" in flags:
            rule.not_enforced.append(f"{kind}: the API server never shows this kind to an "
                                     "admission policy; RBAC is the control")
            continue
        if kind == "*" and (hidden := _unadmitted_under(verbs, bool(rule.namespaces))):
            rule.not_enforced.append(
                f"the kinds the API server never shows to an admission policy "
                f"({', '.join(hidden)}); RBAC is the control for them")
        compiled: list[tuple[str, Clause]] = []
        without: list[tuple[str, str | None]] = []
        # whether another verb of the rule covers the scale subresource, so that `apply` does
        # not say that nothing does
        scales = any(cl.operation == "UPDATE" and cl.subresource in ("*", "scale")
                     for verb in verbs for cl in clauses_for(verb, kind, flags)[0])
        for verb in verbs:
            clauses, why = clauses_for(verb, kind, flags)
            if not clauses:
                without.append((verb, why))
                continue
            compiled += [(verb, cl) for cl in clauses]
            parts, requests = [], []
            for cl in clauses:
                cg, cr = group, resource
                if cr == "*" and cl.subresource == "eviction":
                    cg, cr = "", "pods"  # evictions exist only for pods
                cond = [f"request.operation == {_cel(cl.operation)}"]
                if cr != "*":
                    cond.append(f"request.resource.resource == {_cel(cr)}")
                    if cg != "*":
                        cond.append(f"request.resource.group == {_cel(cg)}")
                if cl.subresource != "*":
                    cond.append(f"variables.sub == {_cel(cl.subresource)}")
                if cl.condition:
                    cond.append(f"({cl.condition})")
                parts.append("(" + " && ".join(cond) + ")")
                res = cr if not cl.subresource else (
                    f"{cr}/*" if cl.subresource == "*" else f"{cr}/{cl.subresource}")
                rules_by_group.setdefault((cg, res), set()).add(cl.operation)
                if cl.subresource == "*" and cr != "*":
                    rules_by_group.setdefault((cg, cr), set()).add(cl.operation)
                if cr == "*":
                    rules_by_group.setdefault((cg, "*"), set()).add(cl.operation)
                requests.append(f"{cl.operation} {res}")
                rule.client_verbs |= _client_verbs(cl, verb, kind, flags)
            disjuncts.append("(" + " || ".join(parts) + ")")
            rule.enforced.append({"kind": kind, "action": verb, "requests": requests})
            if kind != "*" and kind not in REGISTRY:
                rule.enforced[-1]["resource_unconfirmed"] = True
            if verb == "rollout-undo":
                # admission sees the resulting template UPDATE, not the kubectl
                # verb that caused it (review of #20)
                rule.over.append(f"{kind} rollout-undo: admission cannot tell an undo from any "
                                 "other pod-template change, so every template change by an "
                                 "agent is denied (rollout restart, set image, apply of a "
                                 "changed template)")
            if verb == "apply":
                # admission sees the CREATE or UPDATE an apply sends, not the
                # kubectl verb (found by the end-to-end corpus run)
                rule.over.append(f"{kind} apply: admission sees the CREATE or UPDATE an apply "
                                 f"sends, not the client verb, so every create and update of a "
                                 f"{kind} by an agent is denied (create, set image, label, "
                                 "annotate)" + ("" if scales else "; kubectl scale updates the "
                                 "scale subresource, which this rule does not match"))
            elif verb in _UPDATE_VERBS:
                rule.over.append(f"{kind} {verb}: label, annotate, scale, set image and rollout "
                                 "restart are all UPDATEs at admission, so an agent's "
                                 f"{kind} changes of every kind are denied, not only {verb}")
            if verb == "drain":
                rule.not_enforced.append("node: a drain's pod evictions are not tied to the "
                                         "node at admission (only its cordon is); a pod delete "
                                         "rule covers evictions")
        for verb, why in without:
            # `set env` has no clause here, but a rule that also names `patch` denies every
            # update, and so what `set env` sends: calling it not enforced was a false warning
            if (hit := _denied_with(verb, kind, flags, compiled)) is None:
                rule.not_enforced.append(f"{kind}: {why}")
                continue
            requests, owners = hit
            rule.enforced.append({"kind": kind, "action": verb, "through": owners, "requests": [
                f"{r.operation} {resource}" + (f"/{r.subresource}" if r.subresource else "")
                for r in requests]})

    # the namespace cascade: `kubectl delete ns x` is also a delete of */* in x,
    # so a namespace-scoped rule covering */* deletes also denies deleting x
    cascade = None
    if (("delete" in c.actions or ANY_ACTION in c.actions) and rule.namespaces
            and fnmatch.fnmatchcase("*/*", c.resource_pattern)):
        ns_match = " || ".join(f"({_NAME}).matches({_cel(glob_to_re2(n))})"
                               for n in rule.namespaces)
        cascade = ('(request.operation == "DELETE" && request.resource.resource == '
                   f'"namespaces" && request.resource.group == "" && ({ns_match}))')
        rules_by_group.setdefault(("", "namespaces"), set()).add("DELETE")
        rule.enforced.append({"kind": "namespace", "action": "delete",
                              "requests": ["DELETE namespaces"], "cascade": True})

    if not disjuncts and cascade is None:
        rule.status = "not-enforced"
        return rule
    _uncovered_deletions(rule, name, cascade is not None)
    match = []
    if disjuncts:
        body = " || ".join(disjuncts)
        if name != "*":
            body = f"({_NAME}).matches({_cel(glob_to_re2(name))}) && ({body})"
            if any(r.startswith("CREATE") for e in rule.enforced for r in e["requests"]):
                rule.notes.append("the API server fills in generateName before admission, so this "
                                  "policy matches the generated name (checked on Kubernetes "
                                  "1.36.1); the client hook does not know that name")
        if rule.namespaces:
            ns = " || ".join(f"variables.ns.matches({_cel(glob_to_re2(n))})"
                             for n in rule.namespaces)
            # a cluster-scoped request has namespace '', which `*` would match
            body = f"variables.ns != '' && ({ns}) && ({body})"
            changing = sorted({e["action"] for e in rule.enforced if e["kind"] == "*"
                               and any(r.startswith("UPDATE") for r in e["requests"])})
            if changing and name == "*":
                # seen on kind: request.namespace of a Namespace object is its own name
                rule.over.append("*: admission sees a Namespace object as inside itself, so "
                                 f"what this policy denies for {', '.join(changing)} it also "
                                 "denies on the Namespace the rule is scoped to; the client "
                                 "does not match that object")
        match.append(f"({body})")
    if cascade:
        match.append(cascade)
    rule.expression = "!(" + " || ".join(match) + ")"
    rule.resource_rules = [
        {"apiGroups": [g], "apiVersions": ["*"], "operations": sorted(ops), "resources": [r]}
        for (g, r), ops in sorted(rules_by_group.items())]
    if rule.not_enforced or rule.not_covered:
        rule.status = "partial"
    elif rule.over:
        rule.status = "over-enforced"
    else:
        rule.status = "exact"
    # a kind compiled under two resource names repeats what is said about it
    rule.over = list(dict.fromkeys(rule.over))
    rule.not_enforced = list(dict.fromkeys(rule.not_enforced))
    rule.not_covered = list(dict.fromkeys(rule.not_covered))
    return rule


def _policy_name(rule_id: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", rule_id.lower()).strip("-")[:200] or "rule"
    if slug != rule_id:
        slug += "-" + hashlib.sha256(rule_id.encode()).hexdigest()[:8]
    return f"aegis-{slug}"


def _guardrails() -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Self-protection that admission *can* see (design §4.3): no tokens for
    other ServiceAccounts, no pods (or pod templates) under another
    ServiceAccount than the agent's own."""
    own_sa = ("request.userInfo.username.startsWith('system:serviceaccount:' + variables.ns "
              "+ ':') ? request.userInfo.username.split(':')[3] : 'default'")
    spec_sa = "(has({s}.serviceAccountName) ? {s}.serviceAccountName : 'default')"
    workload = []
    for kind, (group, resource, _ns, flags) in sorted(REGISTRY.items()):
        tpl = _template(flags, "object")
        if tpl is None:
            continue
        workload.append(f"(request.resource.resource == {_cel(resource)} && "
                        f"request.resource.group == {_cel(group)} && "
                        f"{spec_sa.format(s=tpl)} != variables.ownSA)")
    rules = [{"apiGroups": [""], "apiVersions": ["*"], "operations": ["CREATE"],
              "resources": ["serviceaccounts/token"]}]
    by_group: dict[str, list[str]] = {}
    for kind, (group, resource, _ns, flags) in sorted(REGISTRY.items()):
        if _template(flags, "object") is not None:
            by_group.setdefault(group, []).append(resource)
    rules += [{"apiGroups": [g], "apiVersions": ["*"], "operations": ["CREATE", "UPDATE"],
               "resources": sorted(rs)} for g, rs in sorted(by_group.items())]
    validations = [
        {"expression": "variables.sub != 'token' || request.userInfo.username == "
                       "'system:serviceaccount:' + variables.ns + ':' + variables.name",
         "messageExpression": "'aegis guardrail: agents may not mint tokens for "
                              "ServiceAccount ' + variables.ns + '/' + variables.name"},
        {"expression": "variables.sub != '' || !(" + " || ".join(workload) + ")",
         "messageExpression": "'aegis guardrail: agents may run pods only as their own "
                              "ServiceAccount (' + variables.ownSA + ')'"},
    ]
    doc = {"variables": [{"name": "ownSA", "expression": own_sa}],  # after _VARIABLES
           "matchConstraints": {"resourceRules": rules}, "validations": validations}
    described = [
        {"name": "serviceaccount-token", "why": "agents cannot mint a token for another "
                                                "ServiceAccount (serviceaccounts/token)"},
        {"name": "pod-serviceaccount", "why": "pods and pod templates created or updated by an "
                                              "agent must run as the agent's own ServiceAccount "
                                              "(or 'default' for a non-ServiceAccount agent)"},
    ]
    return doc, described


def compile_kubernetes(
    snapshot: VerifiedSnapshot,
    model: IdentityModel,
    target: KubernetesTarget,
    *,
    identity_sha256: str = "",
) -> CompileResult:
    model.require_platform("kubernetes")
    agent_condition = match_condition(model)
    actions = ["Deny", "Audit"] if model.enforcement == "enforce" else ["Warn", "Audit"]
    docs: list[dict[str, Any]] = []
    labels = {"app.kubernetes.io/managed-by": "aegis",
              "aegis.dev/snapshot": snapshot.digest[:16]}

    def add(name: str, spec: dict[str, Any], rule_id: str) -> None:
        docs.append({"apiVersion": API_VERSION, "kind": "ValidatingAdmissionPolicy",
                     "metadata": {"name": name, "labels": labels,
                                  "annotations": {"aegis.dev/rule": rule_id}},
                     "spec": {"failurePolicy": "Fail",
                              "matchConditions": [{"name": "aegis-agent",
                                                   "expression": agent_condition}],
                              **spec,
                              "variables": [*_VARIABLES, *spec.get("variables", [])]}})
        docs.append({"apiVersion": API_VERSION, "kind": "ValidatingAdmissionPolicyBinding",
                     "metadata": {"name": name, "labels": labels},
                     "spec": {"policyName": name, "validationActions": actions}})

    guard_spec, guard_desc = _guardrails()
    add("aegis-guardrails", guard_spec, "self-protection")

    rules = []
    policies: dict[str, str] = {"aegis-guardrails": "self-protection"}
    for c in snapshot.constraints:
        rule = _compile_rule(c, target)
        if rule.expression:
            rule.policy = _policy_name(c.id)
            if rule.policy in policies:
                raise CompileError(f"two rules compile to policy {rule.policy}")
            policies[rule.policy] = c.id
            message = f"aegis: rule {c.id} blocks this request"
            if c.effect == "ESCALATE":
                # admission cannot ask, and an approval at the client hook does not reach it:
                # without this an agent reads the refusal as final
                message += (" without a person's approval. Ask your operator, who can approve it "
                            "and run it as a trusted identity")
            add(rule.policy, {
                "matchConstraints": {"resourceRules": rule.resource_rules},
                "validations": [{"expression": rule.expression,
                                 "messageExpression": _cel(message + ": ") +
                                 " + request.operation + ' ' + request.resource.resource"
                                 " + (variables.sub != '' ? '/' + variables.sub : '')"
                                 " + ' ' + variables.name"}],
            }, c.id)
        rules.append(rule.to_dict())

    text = yaml.safe_dump_all(docs, sort_keys=False, width=100)
    files = {"policies.yaml": text}
    counts: dict[str, int] = {}
    for r in rules:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    coverage = {
        "target": "kubernetes-vap", "cluster": target.cluster, "env": target.env,
        "mode": model.mode, "enforcement": model.enforcement,
        "validation_actions": actions,
        "summary": dict(sorted(counts.items())), "rules": rules,
        "excluded": list(snapshot.excluded),
        "self_protection": guard_desc,
        "dry_run": DRY_RUN,
        "not_enforced_by_this_layer": list(NOT_ENFORCED_BY_THIS_LAYER),
    }
    files["coverage.json"] = pretty_json(coverage)
    files["coverage.md"] = _coverage_md(coverage)
    manifest = {
        "aegis_version": snapshot.aegis_version, "target": "kubernetes-vap",
        "cluster": target.cluster, "env": target.env, "mode": model.mode,
        "enforcement": model.enforcement, "validation_actions": actions,
        "escalate": target.escalate, "snapshot_digest": snapshot.digest,
        "identity_model_sha256": identity_sha256, "policies": policies,
        "files": sorted(files),
    }
    manifest["output_digest"] = sha256_text(canonical_json(
        {rel: sha256_text(t) for rel, t in sorted(files.items())}))
    files["manifest.json"] = pretty_json(manifest)
    return CompileResult(files, coverage, manifest, docs)


def _coverage_md(cov: dict[str, Any]) -> str:
    lines = [f"# Aegis coverage: Kubernetes ValidatingAdmissionPolicy for cluster "
             f"{cov['cluster']}", "",
             f"Environment: {cov['env'] or 'not mapped'}; identity model: {cov['mode']}, "
             f"{cov['enforcement']} (validationActions {cov['validation_actions']}).", ""]
    if cov["enforcement"] != "enforce":
        lines += ["**Report only.** Bindings warn and audit instead of denying. Review the "
                  "warnings and `aegis audit-identity`, then set `enforcement: enforce` in "
                  "agents.yaml (a signed change) and compile again.", ""]
    lines += ["| status | rules |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in cov["summary"].items()]
    lines += no_policy_lines(cov["rules"])
    lines += reading_lines("RBAC", "`-n work`, `--server-side`, `--force`")
    lines.append(NOT_COVERED)
    lines += ["", "## Rules", ""]
    for r in cov["rules"]:
        if r["status"] == "not-applicable":
            continue
        lines.append(f"### `{r['id']}`: {r['status']}"
                     + (f" (policy `{r['policy']}`)" if r.get("policy") else ""))
        for e in r.get("enforced", []):
            through = (f"; denied because this rule also names {', '.join(e['through'])}"
                       if "through" in e else "")
            guess = "; resource name not confirmed" if e.get("resource_unconfirmed") else ""
            gone = (f"; except when the object goes with {', '.join(e['except'])}"
                    if "except" in e else "")
            lines.append(f"- enforced: {e['kind']} {e['action']} ({', '.join(e['requests'])}"
                         f"{through}{guess}{gone})")
        for key, label in (("not_enforced", "not enforced"), ("not_covered", "not covered"),
                           ("over_enforced", "over-enforced"),
                           ("notes", "note")):
            lines += [f"- {label}: {item}" for item in r.get(key, [])]
        widened = r["client_parity"]["widened_verbs"]
        if widened:
            lines.append(f"- client parity: this policy also denies {', '.join(widened)} when "
                         "they send a request it covers (some only with a flag, such as "
                         "`replace --force`); admission does not see the kubectl verb, and the "
                         "client hook lets them through unless another rule covers them")
        lines += coverage_lines(r)
        lines.append("")
    skipped = [r for r in cov["rules"] if r["status"] == "not-applicable"]
    if skipped:
        lines += ["## Not applicable to this target", ""]
        lines += [f"- `{r['id']}`: {r['reason']}" for r in skipped]
        lines.append("")
    if cov["excluded"]:
        lines += ["## Excluded from the snapshot", ""]
        lines += [f"- `{e['id']}`: {e['reason']}" for e in cov["excluded"]]
        lines.append("")
    lines += ["## Self-protection (policy `aegis-guardrails`)", ""]
    lines += [f"- {s['name']}: {s['why']}" for s in cov["self_protection"]]
    lines += ["", "## Dry runs", "", cov["dry_run"]]
    lines += ["", "## Not enforced by this layer", ""]
    lines += [f"- {n}" for n in cov["not_enforced_by_this_layer"]]
    return "\n".join(lines) + "\n"
