"""The ``client_unresolved`` record of a coverage report: for each compiled rule, the
request forms on which the client asks because it cannot tell what a command reaches,
while the compiled policy still decides on the object each request names.

The client's side of this is the interceptor's fail-closed notes
(``manifest-not-inspected``, ``target-unresolved``, ``<key>-unresolved``), and the record
uses the same names, so a decision's note can be looked up in the report. For Kubernetes
the forms below are read by the real parser and matched by the store's own functions, so
the record says what the client does rather than what a second table claims. For AWS, whose
commands differ per service, they are conditions on the command.

This never changes a compiled policy or a coverage status.
"""

from __future__ import annotations

import shlex
from collections.abc import Iterable
from functools import lru_cache
from typing import Any

from aegis_core.intent import InfrastructureIntent, canonical_key
from aegis_core.store import (
    _SCOPE_KEY_ALIASES,
    ANY_ACTION,
    Constraint,
    _kind_is_cluster_scoped,
    _may_be_runtime_target,
    _may_be_unresolved_target,
    _unresolved_scope_keys,
    resource_matches,
)

MANIFEST = "manifest-not-inspected"
TARGET = "target-unresolved"

_RESOLVE = "--resolve-current-context"

# Scope keys a command can leave to the tool's configuration, by provider: the forms that do.
_SCOPE_FORMS: dict[str, dict[str, tuple[str, ...]]] = {
    "kubernetes": {
        "env": ("a command whose context and cluster environments.yaml does not map, or that "
                f"gives neither (without {_RESOLVE})",),
        "namespace": (f"a command with no -n or --namespace (without {_RESOLVE}, which does not "
                      "fill it for a manifest)",
                      "a command with -A or --all-namespaces, or a --raw path with no namespace"),
        "cluster": (f"a command with no --cluster (without {_RESOLVE}), or with --server",),
        "context": (f"a command with no --context (without {_RESOLVE})",),
        "user": ("a command with no --user",
                 "a command that gives credentials (--token, --username, --password, "
                 "--client-certificate or --client-key), with --user or not"),
    },
    "aws": {
        "env": ("a command whose profile and account environments.yaml does not map, or that "
                f"gives neither (without {_RESOLVE})",),
        "region": (f"a command with no --region (without {_RESOLVE}) and no region in a target "
                   "ARN, or with --endpoint-url",),
        "account": ("a command with no account in a target ARN, or with --endpoint-url",),
        "profile": (f"a command with no --profile (without {_RESOLVE})",),
    },
}


class _Record:
    """Entries by note, in the order found; forms and actions without repeats."""

    def __init__(self) -> None:
        self._notes: dict[str, tuple[set[str], dict[str, None]]] = {}

    def add(self, note: str, actions: Iterable[str], forms: Iterable[str]) -> None:
        known_actions, known_forms = self._notes.setdefault(note, (set(), {}))
        known_actions.update(actions)
        known_forms.update(dict.fromkeys(forms))

    def entries(self) -> list[dict[str, Any]]:
        return [{"note": note, "actions": sorted(actions), "forms": list(forms)}
                for note, (actions, forms) in sorted(self._notes.items())]


def _scope_forms(provider: str, key: str) -> tuple[str, ...]:
    name = _SCOPE_KEY_ALIASES.get(canonical_key(key), key)
    return _SCOPE_FORMS[provider].get(name, ())


def coverage_lines(rule: dict[str, Any]) -> list[str]:
    """The record of one rule, for ``coverage.md``."""
    return [f"- client unresolved (`{e['note']}`), action {', '.join(e['actions'])}: the client "
            f"asks, and this policy still decides, on {'; '.join(e['forms'])}"
            for e in rule["client_unresolved"]]


# --- kubernetes -------------------------------------------------------------------------------

_CONTAINERS = frozenset({"template", "jobtemplate", "pod"})
_ROLLOUT_KINDS = frozenset({"deployment", "daemonset", "statefulset"})
_KINDS_FOR = {  # action -> the kinds it takes; the others take any
    "rollout-restart": _ROLLOUT_KINDS, "rollout-undo": _ROLLOUT_KINDS,
    "rollout-pause": {"deployment"}, "rollout-resume": {"deployment"},
    "cordon": {"node"}, "uncordon": {"node"}, "drain": {"node"}, "taint": {"node"},
    "exec": {"pod"}, "attach": {"pod"}, "port-forward": {"pod"}, "run": {"pod", "service"},
}


def _applies(action: str, kind: str, flags: frozenset[str]) -> bool:
    if action in ("set-image", "set-env", "set-resources"):
        return bool(_CONTAINERS & flags)
    if action == "scale":
        return "scale" in flags or not _is_builtin(kind)
    return kind in _KINDS_FOR.get(action, {kind})


# (action, command, the kinds the command is only for). An upper-case word stands for a value
# (_FILL has the one it is probed with); KIND is the rule's kind, CATEGORY a kubectl category,
# COLLECTION and OBJECT an API path (`/apis/apps/v1/namespaces/prod/deployments[/web]`).
# Only commands the client parses and asks about are here: the ones it refuses (`scale -f`,
# `edit -l`) are denied, not asked.
_FORMS: tuple[tuple[str, str, frozenset[str] | None], ...] = tuple(
    (action, command, frozenset(kinds.split()) if kinds else None)
    for action, command, kinds in (
        ("apply", "apply -f FILE", ""),
        ("apply", "apply -k DIR", ""),
        ("create", "create -f FILE", ""),
        ("create", "create -k DIR", ""),
        ("create", "create --raw COLLECTION -f FILE", ""),
        ("create", "create configmap NAME --from-file=FILE", "configmap"),
        ("create", "create configmap NAME --from-env-file=FILE", "configmap"),
        ("create", "create configmap NAME --append-hash", "configmap"),
        ("create", "create secret generic NAME --from-file=FILE", "secret"),
        ("create", "create secret generic NAME --from-env-file=FILE", "secret"),
        ("create", "create secret generic NAME --append-hash", "secret"),
        ("create", "expose TYPE -l SELECTOR --port=80", "service"),
        ("create", "expose TYPE NAME --port=80 --overrides=JSON", "service"),
        ("create", "autoscale TYPE --all --max=3", "horizontalpodautoscaler"),
        ("run", "run NAME --image=IMAGE --overrides=JSON", "pod"),
        ("run", "run NAME --image=IMAGE --expose --port=80 --overrides=JSON", "service"),
        ("replace", "replace -f FILE", ""),
        ("replace", "replace -k DIR", ""),
        ("replace", "replace --raw OBJECT -f FILE", ""),
        ("delete", "delete -f FILE", ""),
        ("delete", "delete -k DIR", ""),
        ("delete", "delete KIND --all", ""),
        ("delete", "delete KIND -l SELECTOR", ""),
        ("delete", "delete KIND --field-selector SELECTOR", ""),
        ("delete", "delete CATEGORY --all", ""),
        ("delete", "delete --raw COLLECTION", ""),
        ("delete", "apply --prune -l SELECTOR -f FILE", ""),
        *((action, f"{action} {target} KEY=VALUE", "")
          for action in ("label", "annotate")
          for target in ("KIND --all", "KIND -l SELECTOR", "KIND --field-selector SELECTOR",
                         "CATEGORY --all")),
        *(("scale", f"scale {target} --replicas=0", "")
          for target in ("KIND --all", "KIND -l SELECTOR", "all --all")),
        ("edit", "edit KIND", ""),
        ("edit", "edit CATEGORY", ""),
        *((f"set-{what}", f"set {what} {target} {rest}", "")
          for what, rest in (("image", "CONTAINER=IMAGE"), ("env", "KEY=VALUE"),
                             ("resources", "--limits=cpu=1"))
          for target in ("KIND --all", "KIND -l SELECTOR", "all --all")),
        ("set-env", "set env KIND/NAME --from=SOURCE", ""),
        *((f"rollout-{what}", f"rollout {what} {target}", "")
          for what in ("restart", "undo", "pause", "resume")
          for target in ("KIND", "KIND -l SELECTOR", "all")),
        ("cordon", "cordon -l SELECTOR", ""),
        ("uncordon", "uncordon -l SELECTOR", ""),
        ("drain", "drain -l SELECTOR", ""),
        ("taint", "taint KIND --all KEY=VALUE:NoSchedule", ""),
        ("taint", "taint KIND -l SELECTOR KEY=VALUE:NoSchedule", ""),
        ("exec", "exec TYPE/NAME -- COMMAND", ""),
        ("attach", "attach TYPE/NAME", ""),
        ("port-forward", "port-forward TYPE/NAME 80", ""),
    ))

_PROBE = "aegis-probe"
_FILL = {
    "FILE": f"{_PROBE}.yaml", "DIR": _PROBE, "SELECTOR": "a=b", "TYPE": "deployment",
    "IMAGE": "i", "CONTAINER": "c", "JSON": "{}", "KEY": "k", "VALUE": "v", "COMMAND": "ls",
    "SOURCE": "secret/s",
}
# Everything a command can give about where it runs, so what a probe leaves unresolved is
# unresolved however the command is completed.
_GIVEN = "kubectl --context c --cluster c --user u -n ns "
# A rule on every kind (`*/web`) is probed on one kind of each sort.
_SAMPLE_KINDS = ("deployment", "pod", "service", "configmap", "secret", "node",
                 "horizontalpodautoscaler")


def _is_builtin(kind: str) -> bool:
    from aegis_core.parser import _KUBECTL_BUILTIN_NAMES  # local: parser imports the store

    return kind in _KUBECTL_BUILTIN_NAMES


@lru_cache(maxsize=4096)
def _read(command: str) -> tuple[InfrastructureIntent, ...]:
    from aegis_core.parser import from_argv

    intents = from_argv(shlex.split(_GIVEN + command))
    for intent in intents:
        intent.metadata["env"] = "e"
    return tuple(intents)


def _raw_path(kind: str) -> str:
    from aegis_core.compile.kubernetes import REGISTRY  # local: it imports this module

    group, resource, namespaced, _flags = REGISTRY.get(
        kind, ("example.com", f"{kind}s", True, frozenset()))
    root = f"/apis/{group}/v1" if group else "/api/v1"
    return f"{root}{'/namespaces/ns' if namespaced else ''}/{resource}"


def _fill(command: str, kind: str, category: str, name: str) -> str:
    values = {**_FILL, "KIND": kind, "CATEGORY": category, "COLLECTION": _raw_path(kind),
              "OBJECT": f"{_raw_path(kind)}/{name}", "NAME": name}
    for word, value in values.items():
        command = command.replace(word, value)
    return command


def _probe_names(command: str, pattern: str) -> list[str]:
    """The names a command is tried with. ``--append-hash`` creates NAME-<hash>, so a rule
    on one object is only about it when that object's name starts with some ``NAME-``."""
    names = [_PROBE]
    if "--append-hash" in command:
        parts = pattern.partition("/")[2].split("-")
        names += [name for n in range(1, len(parts))
                  if (name := "-".join(parts[:n])) and not set("*?[") & set(name)]
    return names


def _client_notes(c: Constraint, command: str) -> set[tuple[str, str]]:
    """``(note, action)`` for each ask of the client under ``c`` on ``command``; empty when
    ``c`` applies outright to anything the command does, since the client then decides."""
    notes: set[tuple[str, str]] = set()
    for intent in _read(command):
        if intent.provider != "kubernetes" or not {intent.action, ANY_ACTION} & c.actions:
            continue
        if "namespace" in c.scope and _kind_is_cluster_scoped(intent.resource):
            continue  # it has no namespace, so the rule never matches it
        found = set()
        keys = {f"{key}-unresolved" for key in _unresolved_scope_keys(c.scope, intent)}
        kind, _, name = intent.resource.partition("/")
        if resource_matches(c.resource_pattern, intent):
            if not keys:
                return set()
            found |= keys
        else:
            if intent.params.get("manifest_not_inspected") is True:
                found.add(MANIFEST)
            if _may_be_unresolved_target(c.resource_pattern, intent):
                found.add(TARGET)
        if name == _PROBE and c.resource_pattern.partition("/")[0] in ("*", kind):
            found |= keys  # the same command on an object the rule names
        notes |= {(note, intent.action) for note in found}
    return notes


def kubernetes_unresolved(
    c: Constraint, enforced: Iterable[tuple[str, frozenset[str], str]],
) -> list[dict[str, Any]]:
    """The record for a compiled rule; ``enforced`` is each ``(kind, kind flags, action)`` its
    policy covers. A rule's other actions are not listed: the policy does not decide them."""
    from aegis_core.compile.kubernetes import REGISTRY
    from aegis_core.parser import _KUBECTL_CATEGORIES, _KUBECTL_CUSTOM_KIND_VERBS

    record = _Record()
    enforced = list(enforced)
    kinds = {kind for kind, _flags, _action in enforced}
    covered = {action for _kind, _flags, action in enforced}
    shown = next(iter(kinds)) if len(kinds) == 1 and "*" not in kinds else "KIND"
    for key in c.scope:
        if forms := _scope_forms("kubernetes", key):
            record.add(f"{key}-unresolved", {a for _k, _f, a in enforced}, forms)
    for rule_kind, rule_flags, rule_action in enforced:
        samples = ([(k, REGISTRY[k][3]) for k in _SAMPLE_KINDS] if rule_kind == "*"
                   else [(rule_kind, rule_flags)])
        for kind, flags in samples:
            for action, command, only in _FORMS:
                if (rule_action not in (action, ANY_ACTION) or not _applies(action, kind, flags)
                        or (only is not None and kind not in only)):
                    continue
                for category in _KUBECTL_CATEGORIES if "CATEGORY" in command else ("",):
                    form = "kubectl " + command.replace("KIND", shown).replace(
                        "CATEGORY", category)
                    for name in _probe_names(command, c.resource_pattern):
                        for note, asked in _client_notes(
                                c, _fill(command, kind, category, name)):
                            if rule_action == ANY_ACTION or asked in covered:
                                record.add(note, {ANY_ACTION if rule_action == ANY_ACTION
                                                  else asked}, [form])
        if rule_kind != "*" and not _is_builtin(rule_kind):
            # `widgets` may be the plural or short name of any custom kind
            for verb in sorted(_KUBECTL_CUSTOM_KIND_VERBS):
                if rule_action in (verb, ANY_ACTION) and verb in (
                        "annotate", "delete", "edit", "label", "patch", "scale"):
                    record.add(TARGET, {rule_action}, [
                        f"kubectl {verb} with another name of {rule_kind} (its plural or a "
                        "short name)"])
    return record.entries()


# --- aws ----------------------------------------------------------------------------------------


def aws_unresolved(c: Constraint, enforced: Iterable[tuple[str, str]]) -> list[dict[str, Any]]:
    """The record for a compiled rule; ``enforced`` is each ``(resource type, action)`` its
    statements cover."""
    record = _Record()
    enforced = list(enforced)
    actions = {action for _type, action in enforced}
    for key in c.scope if enforced else ():
        record.add(f"{key}-unresolved", actions, _scope_forms("aws", key) or (
            f"a command that takes {key} from a file (file://, fileb://, --cli-input-json or "
            "--cli-input-yaml) or, for an S3 key, reaches it with --recursive",))
    for rtype, action in enforced:
        if rtype == "s3/object":  # named <bucket>/<key>; the client asks when it knows the bucket
            bucket = "/".join(c.resource_pattern.split("/")[2:3]) or "*"
            if _may_be_runtime_target(c.resource_pattern, {"kinds": [f"{rtype}/{bucket}"]}):
                record.add(TARGET, {action}, [
                    f"{action} on {rtype} with --bucket on the command line and the key left "
                    "out or in --cli-input-json, --cli-input-yaml or --delete"])
            continue
        if not _may_be_runtime_target(c.resource_pattern, {"kinds": [rtype]}):
            continue  # the rule covers every name of the type: it applies outright
        forms = [f"{action} on {rtype} with the target in --cli-input-json or --cli-input-yaml",
                 f"{action} on {rtype} where the client finds no target name in the command"]
        if (rtype, action) != ("autoscaling/auto-scaling-group", "scale"):
            # set-desired-capacity is read apart: a file:// name there is taken as written
            forms.append(f"{action} on {rtype} with the target given as file:// or fileb://")
        if rtype.startswith("kms/"):
            forms.append(f"{action} on {rtype} naming the key by alias")
        if rtype == "secretsmanager/secret" and not c.resource_pattern.startswith(
                f"{rtype}/arn:"):
            # the ARN ends in a random suffix, so it may be the secret a rule names plainly
            forms.append(f"{action} on {rtype} naming the secret by full ARN")
        record.add(TARGET, {action}, forms)
    return record.entries()
