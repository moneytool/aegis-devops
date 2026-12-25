"""The ``client_unresolved`` record of a coverage report: for each compiled rule, the
request forms on which the client asks because it cannot tell what a command reaches,
while the compiled policy still decides on the object each request names.

The client's side of this is the interceptor's fail-closed notes
(``manifest-not-inspected``, ``target-unresolved``, ``<key>-unresolved``), and the record
uses the same names, so a decision's note can be looked up in the report. The commands
below (for AWS, those of aws-cli's own option table) are read by the real parser and matched
by the store's own functions, so the record says what the client does rather than what a
second table claims. What a command leaves to the tool's configuration is said in words.

A form is a command to complete: its upper-case words stand for any value, other flags may
be added, and it is listed when a completion that meets the rest of the rule's scope asks.

This never changes a compiled policy or a coverage status.
"""

from __future__ import annotations

import re
import shlex
import string
from collections.abc import Iterable
from fnmatch import fnmatchcase
from functools import lru_cache
from typing import Any

from aegis_core.intent import InfrastructureIntent, canonical_key
from aegis_core.store import (
    _SCOPE_KEY_ALIASES,
    ANY_ACTION,
    Constraint,
    _kind_is_cluster_scoped,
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
        ("create", "expose TYPE -l SELECTOR --port=PORT", "service"),
        ("create", "expose TYPE NAME --port=PORT --overrides=JSON", "service"),
        ("create", "autoscale TYPE --all --max=COUNT", "horizontalpodautoscaler"),
        ("run", "run NAME --image=IMAGE --overrides=JSON", "pod"),
        ("run", "run NAME --image=IMAGE --expose --port=PORT --overrides=JSON", "service"),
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
        *(("scale", f"scale {target} --replicas=COUNT", "")
          for target in ("KIND --all", "KIND -l SELECTOR", "all --all")),
        ("edit", "edit KIND", ""),
        ("edit", "edit CATEGORY", ""),
        *((f"set-{what}", f"set {what} {target} {rest}", "")
          for what, rest in (("image", "CONTAINER=IMAGE"), ("env", "KEY=VALUE"),
                             ("resources", "--limits=RESOURCE=QUANTITY"))
          for target in ("KIND --all", "KIND -l SELECTOR", "all --all")),
        ("set-env", "set env KIND/NAME --from=SOURCE", ""),
        *((f"rollout-{what}", f"rollout {what} {target}", "")
          for what in ("restart", "undo", "pause", "resume")
          for target in ("KIND", "KIND -l SELECTOR", "all")),
        ("cordon", "cordon -l SELECTOR", ""),
        ("uncordon", "uncordon -l SELECTOR", ""),
        ("drain", "drain -l SELECTOR", ""),
        ("taint", "taint KIND --all KEY=VALUE:EFFECT", ""),
        ("taint", "taint KIND -l SELECTOR KEY=VALUE:EFFECT", ""),
        ("exec", "exec TYPE/NAME -- COMMAND", ""),
        ("attach", "attach TYPE/NAME", ""),
        ("port-forward", "port-forward TYPE/NAME PORT", ""),
    ))

_PROBE = "aegis-probe"
_FILL = {
    "FILE": f"{_PROBE}.yaml", "DIR": _PROBE, "SELECTOR": "a=b", "TYPE": "deployment",
    "IMAGE": "i", "CONTAINER": "c", "JSON": "{}", "KEY": "k", "VALUE": "v", "COMMAND": "ls",
    "SOURCE": "secret/s", "PORT": "80", "COUNT": "3", "RESOURCE": "cpu", "QUANTITY": "1",
    "EFFECT": "NoSchedule",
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


def _glob_tokens(glob: str) -> list[str]:
    return re.findall(r"\[!?\]?[^\]]*\]|.", glob)


def _sample(tokens: Iterable[str]) -> str:
    """A name the glob ``tokens`` match."""
    letters = string.ascii_lowercase + string.digits + string.printable
    return "".join("x" if token in ("*", "?") else token if len(token) == 1 else
                   next((ch for ch in letters if fnmatchcase(ch, token)), "x")
                   for token in tokens)


def _probe_names(command: str, pattern: str) -> list[str]:
    """The names a command is tried with. ``--append-hash`` creates NAME-<hash>, so a rule
    on one object is only about it when that object's name can start with some ``NAME-``."""
    names = [_PROBE]
    if "--append-hash" in command:
        tokens = _glob_tokens(pattern.partition("/")[2])
        names += [_sample(tokens[:n]) for n in range(1, len(tokens))
                  if fnmatchcase("-", tokens[n])]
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

_AWS_GIVEN = " --region r --profile p"
_INPUT = " --cli-input-json file://FILE"
_AWS_FILL = {"FILE": "f", "DIR": "d"}
# The high-level s3 commands, which take no --cli-input-json: with a bucket, the IAM action.
_S3_FORMS = (("aws s3 rm s3://BUCKET --recursive", "s3:DeleteObject"),
             ("aws s3 mv s3://BUCKET DIR --recursive", "s3:DeleteObject"),
             ("aws s3 sync DIR s3://BUCKET --delete", "s3:DeleteObject"),
             ("aws s3 cp DIR s3://BUCKET --recursive", "s3:PutObject"),
             ("aws s3 mv DIR s3://BUCKET --recursive", "s3:PutObject"),
             ("aws s3 sync DIR s3://BUCKET", "s3:PutObject"))


@lru_cache(maxsize=8192)
def _read_aws(command: str) -> tuple[InfrastructureIntent, ...]:
    """The client's intents for an aws command, all it leaves to the configuration given;
    empty when the parser refuses it."""
    from aegis_core.parser import from_argv, lift_config_mark

    try:
        intents = from_argv(shlex.split(command + _AWS_GIVEN))
    except ValueError:
        return ()
    for intent in intents:
        intent.metadata.setdefault("account", "a")
        lift_config_mark(intent, "account")
        intent.metadata["env"] = "e"
    return tuple(intents)


@lru_cache(maxsize=64)
def _aws_operations(service: str) -> tuple[tuple[str, frozenset[str], frozenset[str]], ...]:
    """``(command, the flags that can name its target, all its options)`` of each operation
    of ``service``, from aws-cli's option table."""
    from aegis_core.parser import (
        _AWS_SINGLE_ID_FLAGS,
        _AWS_TARGET_FLAGS,
        _aws_command_table,
    )

    naming = {*_AWS_SINGLE_ID_FLAGS, *_AWS_TARGET_FLAGS.values(), "instance-ids"}
    cli = "s3api" if service == "s3" else service
    return tuple((f"aws {cli} {name}", frozenset(naming & set(node.get("o", {}))),
                  frozenset(node.get("o", {})))
                 for name, node in (_aws_command_table(cli) or {}).get("s", {}).items()
                 if "s" not in node)


def _iam_name(command: str) -> str:
    """The IAM action name of an operation, in lower case (``report_aws`` has the S3
    operations whose permission is named otherwise)."""
    from aegis_core.report_aws import _S3_EVENT_TO_IAM

    name = command.rsplit(" ", 1)[1].replace("-", "")
    if command.startswith("aws s3api "):
        renamed = {event.lower(): iam.lower() for event, iam in _S3_EVENT_TO_IAM.items()}
        name = {**renamed, "putpublicaccessblock": "putbucketpublicaccessblock"}.get(name, name)
    return name


def _aws_commands(c: Constraint, rtype: str, iam: Iterable[str]) -> Iterable[tuple[str, str]]:
    """``(form, the command it is tried as)`` for the operations whose IAM action is one of
    ``iam``. NAME is tried as a name the rule matches."""
    service = rtype.partition("/")[0]
    parts = c.resource_pattern.split("/", 2)
    name = _sample(_glob_tokens(parts[2] if len(parts) == 3 else "*"))
    bucket = name.split("/")[0]
    granted = {action.partition(":")[2].lower() for action in iam}
    for command, naming, options in _aws_operations(service):
        if _iam_name(command) not in granted:
            continue
        # a scope key given by a file, or left to the input
        keyed = [f" --{key} file://FILE" for key in c.scope if key in options - naming]
        if service == "s3":
            forms = [command + _INPUT] + [f"{command} --bucket BUCKET{rest}"
                                          for rest in ("", _INPUT, *keyed)]
        else:
            forms = [command + _INPUT] + [
                f"{command} --{flag} {rest}" for flag in sorted(naming)
                for rest in ("file://FILE", f"NAME{_INPUT}", *(f"NAME{k}" for k in keyed))]
            if not naming:
                forms.append(command)  # the client may read no name from it at all
            if "key-id" in naming:
                forms.append(f"{command} --key-id alias/NAME")
            if service == "secretsmanager" and "secret-id" in naming:
                forms.append(f"{command} --secret-id ARN")
        for form in forms:
            values = {**_AWS_FILL, "BUCKET": bucket, "NAME": name,
                      "ARN": f"arn:aws:secretsmanager:r:123456789012:secret:{name}-AbCdEf"}
            filled = [re.sub("|".join(values), lambda m: values[m[0]], word)
                      for word in form.split(" ")]
            yield form, shlex.join(filled)
    if service == "s3":
        for form, action in _S3_FORMS:
            if action in iam:
                yield form, shlex.join(w.replace("BUCKET", bucket) for w in form.split(" "))


def aws_unresolved(
    c: Constraint, enforced: Iterable[tuple[str, str, Iterable[str]]],
) -> list[dict[str, Any]]:
    """The record for a compiled rule; ``enforced`` is each ``(resource type, action, IAM
    actions)`` its statements cover."""
    record = _Record()
    enforced = list(enforced)
    for key in c.scope if enforced else ():
        if forms := _scope_forms("aws", key):
            record.add(f"{key}-unresolved", {action for _type, action, _iam in enforced}, forms)
    for rtype, action, iam in enforced:
        for form, command in _aws_commands(c, rtype, tuple(iam)):
            for note, asked in _aws_notes(c, _read_aws(command)):
                if asked == action:
                    record.add(note, {action}, [form])
    return record.entries()


def _aws_notes(c: Constraint, intents: Iterable[InfrastructureIntent]) -> set[tuple[str, str]]:
    notes: set[tuple[str, str]] = set()
    for intent in intents:
        if intent.provider != "aws" or not {intent.action, ANY_ACTION} & c.actions:
            continue
        if resource_matches(c.resource_pattern, intent):
            keys = _unresolved_scope_keys(c.scope, intent)
            if not keys:
                return set()  # the rule applies to the command outright
            notes |= {(f"{key}-unresolved", intent.action) for key in keys}
        elif _may_be_unresolved_target(c.resource_pattern, intent):
            notes.add((TARGET, intent.action))
    return notes
