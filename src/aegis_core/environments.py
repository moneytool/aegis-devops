"""Environment identity mapping: turns provider-specific identifiers (a kube
context, an AWS account ID, a GCP project, an Azure subscription, a GitHub
repo, an ArgoCD app, a terraform workspace) into a normalised ``env``
(``prod`` | ``staging`` | ``dev`` | ...) so constraints can scope on
``{env: prod}`` instead of repeating raw IDs that vary per cluster/
account/subscription.

Fail-safe by design: an identifier that isn't in the map resolves to
``None`` (unmapped), never to a default like "dev". Silently treating an
unrecognised prod account as non-prod would be exactly the kind of
under-block this project exists to prevent. (And the interceptor turns
"a rule scoped on ``env`` matched but the intent has no ``env``" into an
ESCALATE -- see ``interceptor.py``, REVIEW-4 T1.3.)

Resolution is **provider-agnostic** (REVIEW-4 T1.3): whatever tool
produced the intent, every identifier its parser put in ``metadata`` is
looked up -- ``context``/``cluster``/``kubeconfig`` (kubectl, helm, flux,
argocd ``--kube-context``, ``KUBECONFIG=…``), ``profile``/``account``
(aws, terraform), ``project`` (gcloud, pulumi, terraform), ``subscription``/
``resource_group`` (az), ``repo`` (gh), ``workspace`` (terraform), and the
ArgoCD app name (glob).

Deliberately NOT included: a kubectl-namespace heuristic (e.g. inferring
``env=prod`` from a namespace literally named ``prod``). Namespace is a
user-controlled string an attacker (or a careless agent) can set to
anything -- inferring trust from it is the same class of poisoning vector
this project's constraint-provenance model exists to defend against, just
moved one field over. Only cluster/context/account/project/subscription
identifiers -- values the agent doesn't choose -- are used here.

:func:`resolve_current_context` is the opt-in (``--resolve-current-context``)
that fills a *missing* ``context``/``profile``/``project``/... from the
invoking environment (``$KUBECONFIG`` current-context, ``$AWS_PROFILE``,
``$CLOUDSDK_CORE_PROJECT``, ...). It **trusts the invoking environment**:
whoever controls the process environment controls what Aegis believes the
target is. Never enabled by default.
"""

import fnmatch
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from aegis_core.intent import InfrastructureIntent, canonical_key
from aegis_core.signing import check_signature


@dataclass
class EnvironmentMap:
    kubernetes_contexts: dict[str, str] = field(default_factory=dict)
    kubernetes_clusters: dict[str, str] = field(default_factory=dict)
    kubernetes_kubeconfigs: dict[str, str] = field(default_factory=dict)
    """kubeconfig *path* -> env (``KUBECONFIG=/etc/kube/prod.yaml kubectl …``)."""
    aws_accounts: dict[str, str] = field(default_factory=dict)
    aws_profiles: dict[str, str] = field(default_factory=dict)
    gcp_projects: dict[str, str] = field(default_factory=dict)
    azure_subscriptions: dict[str, str] = field(default_factory=dict)
    azure_resource_groups: dict[str, str] = field(default_factory=dict)
    github_repos: dict[str, str] = field(default_factory=dict)
    """``owner/repo`` -> env (gh ``-R``/``--repo`` or a URL in the argv)."""
    argocd_apps: dict[str, str] = field(default_factory=dict)
    """glob on the ArgoCD app name (``prod-*``) -> env; first glob that matches wins."""
    terraform_workspaces: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    """Load-time notes, e.g. ``"unsigned: <path>"`` (see load_environment_map)."""

    def _tables(self) -> list[tuple[str, dict[str, str]]]:
        """``(metadata key, table)`` in lookup order: most specific first."""
        return [
            ("context", self.kubernetes_contexts),
            ("cluster", self.kubernetes_clusters),
            ("kubeconfig", self.kubernetes_kubeconfigs),
            ("profile", self.aws_profiles),
            ("account", self.aws_accounts),
            ("project", self.gcp_projects),
            ("project_number", self.gcp_projects),
            ("subscription", self.azure_subscriptions),
            ("subscription_name", self.azure_subscriptions),
            ("resource_group", self.azure_resource_groups),
            ("repo", self.github_repos),
            ("workspace", self.terraform_workspaces),
        ]

    def resolve(self, intent: InfrastructureIntent) -> str | None:
        """Looks up ``intent``'s environment from the identifiers its parser
        put in ``metadata``, regardless of ``intent.provider``. First hit
        wins (most specific identifier first); returns None if nothing in
        the map matches -- an unmapped identifier is never assumed to be
        any particular env."""
        md = intent.metadata
        for key, table in self._tables():
            value = md.get(key)
            if value is None or not table:
                continue
            value = str(value)
            if value in table:
                return table[value]
            if key == "kubeconfig":
                expanded = os.path.expanduser(value)
                for path, env in table.items():
                    if os.path.expanduser(path) == expanded:
                        return env
        app = _argocd_app_name(intent)
        if app is not None:
            for pattern, env in self.argocd_apps.items():
                if fnmatch.fnmatchcase(app, pattern):
                    return env
        return None

    def annotate(self, intent: InfrastructureIntent) -> InfrastructureIntent:
        """Sets ``intent.metadata["env"]`` from :meth:`resolve` if it isn't
        already set (never overwrites an explicit value) and resolution
        finds a match. Mutates and returns the same intent."""
        if "env" not in intent.metadata:
            env = self.resolve(intent)
            if env is not None:
                intent.metadata["env"] = env
        return intent


def _argocd_app_name(intent: InfrastructureIntent) -> str | None:
    if intent.provider != "argocd":
        return None
    app = intent.metadata.get("app")
    if isinstance(app, str) and app:
        return app
    if intent.resource.startswith("app/"):
        return intent.resource[len("app/"):]
    return None


def _str_table(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items()}


def load_environment_map(
    path: str | Path, *, key: bytes | None = None, insecure: bool = False
) -> EnvironmentMap:
    """Reads a YAML file shaped like:

    environments:
      kubernetes:
        contexts: {prod-us-east: prod, staging: staging, kind-local: dev}
        clusters: {gke_acme_us-east1_prod: prod}
        kubeconfigs: {/etc/kubernetes/prod.kubeconfig: prod}
      aws:
        accounts: {"123456789012": prod, "210987654321": staging}
        profiles: {prod-admin: prod, staging: staging}
      gcp:
        projects: {acme-prod: prod, acme-staging: staging}
      azure:
        subscriptions: {"11111111-1111-1111-1111-111111111111": prod}
        resource_groups: {rg-prod: prod, rg1: staging}
      github:
        repos: {acme/shop: prod}
      argocd:
        apps: {"prod-*": prod, "staging-*": staging}
      terraform:
        workspaces: {prod: prod, staging: staging}

    With ``key``, the file must carry a valid ``<path>.sig``
    (:class:`aegis_core.signing.SignatureError` otherwise). Without a key
    and without ``insecure``, ``"unsigned: <path>"`` is recorded in the
    returned map's ``warnings``.
    """
    warnings: list[str] = []
    check_signature(path, key, insecure, warnings)
    with open(path) as f:
        raw: dict[str, Any] = yaml.safe_load(f) or {}
    if not isinstance(raw, dict) or not isinstance(raw.get("environments", {}), dict):
        raise ValueError(f"{path}: environments file must be a mapping with an 'environments' key")

    envs = raw.get("environments", {}) or {}

    def section(name: str) -> dict[str, Any]:
        value = envs.get(name) or {}
        if not isinstance(value, dict):
            raise ValueError(f"{path}: environments.{name} must be a mapping")
        return value

    kubernetes, aws, gcp, azure = (section(n) for n in ("kubernetes", "aws", "gcp", "azure"))
    github, argocd, terraform = (section(n) for n in ("github", "argocd", "terraform"))

    return EnvironmentMap(
        kubernetes_contexts=_str_table(kubernetes.get("contexts")),
        kubernetes_clusters=_str_table(kubernetes.get("clusters")),
        kubernetes_kubeconfigs=_str_table(kubernetes.get("kubeconfigs")),
        aws_accounts=_str_table(aws.get("accounts")),
        aws_profiles=_str_table(aws.get("profiles")),
        gcp_projects=_str_table(gcp.get("projects")),
        azure_subscriptions=_str_table(azure.get("subscriptions")),
        azure_resource_groups=_str_table(azure.get("resource_groups")),
        github_repos=_str_table(github.get("repos")),
        argocd_apps=_str_table(argocd.get("apps")),
        terraform_workspaces=_str_table(terraform.get("workspaces")),
        warnings=warnings,
    )


# --- --resolve-current-context ------------------------------------------------------


_KUBE_PROVIDERS = frozenset({"kubernetes", "helm", "flux"})


def _load_kubeconfig(
    environ: Mapping[str, str], home: str | Path | None, kubeconfig: str | None
) -> tuple[str, str | None, dict[str, dict]] | None:
    """The kubeconfig kubectl would use, parsed with ``yaml.safe_load``
    (``kubectl`` is never executed): ``(label path, current-context,
    {context name: context})``.

    An explicit ``--kubeconfig`` is the only file read; if it cannot be
    read the answer is ``None`` (unresolved), never a fallback to another
    file. Otherwise every path in ``$KUBECONFIG`` is merged as kubectl
    merges them -- the first file to set ``current-context`` wins, and the
    first file to define a context name wins -- skipping files that do not
    exist; ``~/.kube/config`` when ``$KUBECONFIG`` is unset. A malformed
    file, or nothing readable at all, is ``None``."""
    if kubeconfig:
        files, strict = [Path(kubeconfig).expanduser()], True
    else:
        raw = environ.get("KUBECONFIG", "")
        files = [Path(p).expanduser() for p in raw.split(os.pathsep) if p.strip()]
        files, strict = files or [Path(home or Path.home()) / ".kube" / "config"], False
    current: str | None = None
    contexts: dict[str, dict] = {}
    readable = False
    for path in files:
        if not strict and not path.exists():
            continue
        if not path.is_file():  # a pipe (/dev/fd/N, a FIFO) could block forever: unknown
            return None
        try:
            doc = yaml.safe_load(path.read_text()) or {}
        except (OSError, yaml.YAMLError):
            return None
        if not isinstance(doc, dict):
            return None
        readable = True
        cc = doc.get("current-context")
        if current is None and isinstance(cc, str) and cc:
            current = cc
        for entry in doc.get("contexts") or []:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                ctx = entry.get("context")
                contexts.setdefault(entry["name"], ctx if isinstance(ctx, dict) else {})
    return (str(files[0]), current, contexts) if readable else None


def kubeconfig_current_context(
    environ: Mapping[str, str] | None = None, home: str | Path | None = None,
    kubeconfig: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """``(kubeconfig path, current-context, its cluster)`` from the
    kubeconfig kubectl would use (see :func:`_load_kubeconfig`). A missing,
    unreadable or malformed configuration yields ``(path, None, None)``."""
    environ = os.environ if environ is None else environ
    loaded = _load_kubeconfig(environ, home, kubeconfig)
    if loaded is None:
        raw = environ.get("KUBECONFIG", "")
        first = kubeconfig or (raw.split(os.pathsep)[0].strip() if raw.strip() else "")
        label = str(Path(first).expanduser()) if first else str(
            Path(home or Path.home()) / ".kube" / "config")
        return label, None, None
    path, current, contexts = loaded
    if not current:
        return path, None, None
    cluster = contexts.get(current, {}).get("cluster")
    return path, current, cluster if isinstance(cluster, str) else None


def kubeconfig_context_namespace(
    context: str, environ: Mapping[str, str] | None = None, home: str | Path | None = None,
    kubeconfig: str | None = None,
) -> str | None:
    """The ``namespace`` of kubeconfig context ``context`` in the kubeconfig
    kubectl would use (an explicit ``--kubeconfig`` only, else the merged
    ``$KUBECONFIG``) -- ``"default"`` when the context sets none, as kubectl
    does -- or ``None`` when that configuration or the context cannot be
    read, which leaves the namespace unresolved."""
    environ = os.environ if environ is None else environ
    loaded = _load_kubeconfig(environ, home, kubeconfig)
    if loaded is None or context not in loaded[2]:
        return None
    ns = loaded[2][context].get("namespace")
    return ns if isinstance(ns, str) and ns else "default"


_DNS1123_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?")


def flux_default_namespace(
    intent: InfrastructureIntent, environ: Mapping[str, str], home: str | Path | None = None,
    kubeconfig: str | None = None,
) -> str | None:
    """The namespace flux uses when no ``-n`` is given (flux2 main.go): the kubeconfig
    context's own namespace when ``--ns-follows-kube-context`` or
    ``$FLUX_NS_FOLLOWS_KUBE_CONTEXT`` is set and the context names one, else
    ``$FLUX_SYSTEM_NAMESPACE`` when it is a valid DNS label, else ``flux-system``. None
    when flux would follow a context that cannot be read."""
    follows = (intent.params.get("ns_follows_kube_context") is True
               or bool(environ.get("FLUX_NS_FOLLOWS_KUBE_CONTEXT", ""))
               or intent.params.get("namespace_follows_kubeconfig") is True)
    if follows:
        context = intent.metadata.get("context")
        loaded = _load_kubeconfig(environ, home, kubeconfig)
        if loaded is None or not isinstance(context, str) or context not in loaded[2]:
            return None
        ns = loaded[2][context].get("namespace")
        if isinstance(ns, str) and ns:
            return ns
    from_env = environ.get("FLUX_SYSTEM_NAMESPACE", "")
    if from_env and len(from_env) <= 63 and _DNS1123_LABEL.fullmatch(from_env):
        return from_env
    return "flux-system"


def resolve_current_context(
    intent: InfrastructureIntent,
    environ: Mapping[str, str] | None = None,
    home: str | Path | None = None,
) -> InfrastructureIntent:
    """Fills identifiers the argv did not carry from the invoking
    environment -- opt-in, because it *trusts that environment*:

    * kubernetes/helm/flux: ``context`` (and ``cluster``) from the
      kubeconfig's ``current-context``; ``kubeconfig`` from ``$KUBECONFIG``;
      helm ``namespace`` from ``$HELM_NAMESPACE``; flux ``namespace`` as flux picks it
      (:func:`flux_default_namespace`); then, for kubernetes and
      helm, a still-missing ``namespace`` from the context's ``namespace``
      (``default`` when it sets none, as kubectl does) -- never for a
      cluster-scoped kind, with ``-A``, or for a manifest that was not read.
      An explicit ``--kubeconfig`` is the only file consulted;
    * aws: ``profile`` from ``$AWS_PROFILE``, ``region`` from
      ``$AWS_DEFAULT_REGION`` / ``$AWS_REGION``;
    * gcp: ``project`` from ``$CLOUDSDK_CORE_PROJECT``;
    * azure: ``subscription`` from ``$AZURE_SUBSCRIPTION_ID``;
    * argocd: ``server`` from ``$ARGOCD_SERVER``;
    * github: ``repo`` from ``$GH_REPO`` (``[HOST/]OWNER/REPO``).

    Only keys that are absent from ``metadata`` are filled (an explicit
    ``--context`` always wins), and the keys that were filled are listed
    in ``metadata["resolved_from_environment"]`` so the decision output
    shows exactly what was trusted. Mutates and returns the intent."""
    environ = os.environ if environ is None else environ
    md = intent.metadata
    filled: list[str] = []

    def fill(key: str, value: str | None) -> None:
        if value and key not in md:
            md[key] = value
            filled.append(key)
            # a key the configuration fills is no longer unresolved: the parser marked it
            # only because the argv did not give it
            marks = intent.params.get("unresolved_scope")
            if isinstance(marks, list):
                kept = [m for m in marks
                        if not (isinstance(m, str) and canonical_key(m) == canonical_key(key))]
                if kept:
                    intent.params["unresolved_scope"] = kept
                else:
                    intent.params.pop("unresolved_scope", None)

    provider = intent.provider
    if provider in _KUBE_PROVIDERS:
        # An explicit --kubeconfig on the argv is the only file kubectl reads.
        explicit = md.get("kubeconfig") if isinstance(md.get("kubeconfig"), str) else None
        if "context" not in md:
            path, current, cluster = kubeconfig_current_context(environ, home, explicit)
            fill("context", current)
            if "server" not in md:  # --server sends the request elsewhere
                fill("cluster", cluster)
            if current and not explicit and environ.get("KUBECONFIG", "").strip():
                fill("kubeconfig", path)
        if provider == "helm":
            fill("namespace", environ.get("HELM_NAMESPACE"))
        if provider == "flux" and "namespace" not in md:
            fill("namespace", flux_default_namespace(intent, environ, home, explicit))
        # The context's namespace is only a default: objects in a manifest
        # Aegis did not read may name their own, so it is not filled there
        # (review of #38) and the namespace stays unresolved. So does one the parser
        # marked: the namespace a deletion of unnamed namespaces reaches.
        if (provider in ("kubernetes", "helm") and "namespace" not in md
                and "namespace" not in intent.params and not md.get("all_namespaces")
                and intent.params.get("manifest_not_inspected") is not True
                and "namespace" not in (intent.params.get("unresolved_scope") or ())
                and isinstance(md.get("context"), str)):
            from aegis_core.store import _kind_is_cluster_scoped  # local: avoids a cycle

            if not _kind_is_cluster_scoped(intent.resource):
                fill("namespace", kubeconfig_context_namespace(md["context"], environ, home,
                                                               explicit))
    elif provider == "aws":
        fill("profile", environ.get("AWS_PROFILE"))
        # an endpoint override (--endpoint-url, $AWS_ENDPOINT_URL, $AWS_ENDPOINT_URL_<SVC>)
        # sends the request elsewhere: the region stays unresolved, as the parser left it
        if "endpoint_url" not in md and not any(
                k.startswith("AWS_ENDPOINT_URL") and v for k, v in environ.items()):
            fill("region", environ.get("AWS_DEFAULT_REGION") or environ.get("AWS_REGION"))
    elif provider == "gcp":
        if "project_number" not in md:  # the argv named a project, by number
            fill("project", environ.get("CLOUDSDK_CORE_PROJECT"))
    elif provider == "azure":
        if "subscription_name" not in md:  # the argv named a subscription, by name
            fill("subscription", environ.get("AZURE_SUBSCRIPTION_ID"))
    elif provider == "argocd":
        fill("server", environ.get("ARGOCD_SERVER"))
    elif provider == "github":
        # gh's own variable for the repository it acts on when -R is not given
        repo = environ.get("GH_REPO", "")
        fill("repo", repo.split("/", 1)[1] if repo.count("/") == 2 else repo)

    if filled:
        md["resolved_from_environment"] = filled
    return intent
