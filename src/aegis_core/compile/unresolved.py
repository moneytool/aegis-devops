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
Each form is tried as such a completion: the rule's own values go where the form or a flag of
the command takes them (``_kubectl_tries``, ``_aws_tries``), and the store's matching says
whether the client then asks. A form no completion of which meets the scope is not listed.

This never changes a compiled policy or a coverage status.
"""

from __future__ import annotations

import re
import string
from collections.abc import Iterable
from fnmatch import fnmatchcase
from functools import lru_cache
from typing import Any

from aegis_core.intent import InfrastructureIntent, canonical_key
from aegis_core.parser import is_manifest_pattern
from aegis_core.store import (
    _SCOPE_KEY_ALIASES,
    ANY_ACTION,
    Constraint,
    _kind_is_cluster_scoped,
    _may_be_unresolved_target,
    _names_another_group,
    _unresolved_scope_keys,
    resource_matches,
    scope_matches,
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
    """Entries by note, in the order found; forms and actions without repeats. ``tried``
    keeps, for a form listed after a trial, the command it was tried as."""

    def __init__(self) -> None:
        self._notes: dict[str, tuple[set[str], dict[str, None]]] = {}
        self.tried: dict[tuple[str, str], tuple[str, ...]] = {}

    def add(self, note: str, actions: Iterable[str], forms: Iterable[str],
            tried: tuple[str, ...] | None = None) -> None:
        known_actions, known_forms = self._notes.setdefault(note, (set(), {}))
        known_actions.update(actions)
        known_forms.update(dict.fromkeys(forms))
        if tried is not None:
            for form in forms:
                self.tried.setdefault((note, form), tried)

    def entries(self) -> list[dict[str, Any]]:
        return [{"note": note, "actions": sorted(actions), "forms": list(forms)}
                for note, (actions, forms) in sorted(self._notes.items())]


def _scope_forms(provider: str, key: str) -> tuple[str, ...]:
    name = _SCOPE_KEY_ALIASES.get(canonical_key(key), key)
    return _SCOPE_FORMS[provider].get(name, ())


def _given(provider: str, scope: dict[str, Any]) -> set[str]:
    """The keys of ``scope`` a command is completed with the rule's own value for (``-n``,
    ``--region``...): the ones whose absence is said in words."""
    return {key for key in scope if _scope_forms(provider, key)}


def _asks(c: Constraint, intent: InfrastructureIntent, given: set[str]) -> set[str] | None:
    """The notes with which the client asks about ``intent`` under ``c``, as the store finds
    them (``get_scope_unresolved``, ``get_manifest_unresolved``, ``get_runtime_unresolved``):
    none when the rest of the scope is not met, and None when ``c`` decides the intent
    outright. The ``given`` keys count as met unless the intent leaves them unresolved. A
    dry run is allowed whatever a rule says, so it is never an ask."""
    if intent.params.get("dry_run") is True:
        return set()
    unknown = _unresolved_scope_keys(c.scope, intent, c.resource_pattern)
    gone = {canonical_key(key) for key in unknown}
    rest = {key: value for key, value in c.scope.items()
            if key not in unknown and key not in given}
    if not scope_matches(
            rest, {k: v for k, v in intent.metadata.items() if canonical_key(k) not in gone},
            {k: v for k, v in intent.params.items() if canonical_key(k) not in gone}):
        return set()
    if resource_matches(c.resource_pattern, intent):
        return {f"{key}-unresolved" for key in unknown} or None
    notes = set()
    if (intent.params.get("manifest_not_inspected") is True
            and not is_manifest_pattern(c.resource_pattern, c.provider)):
        notes.add(MANIFEST)
    if _may_be_unresolved_target(c.resource_pattern, intent):
        notes.add(TARGET)
    return notes


def _value(expected: Any) -> str | None:
    """A value the rule's ``expected`` matches, as a command line gives it."""
    if isinstance(expected, list):
        expected = expected[0] if expected else None
    if isinstance(expected, bool):
        return "true" if expected else "false"
    if isinstance(expected, (int, float)):
        return str(expected)
    if isinstance(expected, str):
        return _sample(_glob_tokens(expected))
    return None


# Said of every rule that has no policy in the output, whatever the reason: its
# ``client_unresolved`` list is empty too, and that must not read as "no questions".
NO_SERVER_POLICY = (
    "this rule produced no server-side policy: nothing in this output enforces it, so the server "
    "lets the request through unless something else refuses it. The client "
    "hook still applies it where the hook runs, and may ask about commands it cannot resolve; "
    "client_unresolved is empty because nothing was compiled, not because there are none")


def coverage_lines(rule: dict[str, Any]) -> list[str]:
    """The record of one rule, for ``coverage.md``."""
    if "no_server_policy" in rule:
        return [f"- **no server-side policy**: {rule['no_server_policy']}"]
    return [f"- client unresolved (`{e['note']}`), action {', '.join(e['actions'])}: the client "
            f"asks, and this policy still decides, on {'; '.join(e['forms'])}"
            for e in rule["client_unresolved"]]


# Said once in ``coverage.md``, before the rules: what its records leave a reader to guess.
READING = (
    "**not enforced**: this policy lets the request through, and the server accepts it unless "
    "{access} or another policy refuses it. The client hook refuses it or asks only where "
    "the rule applies to the command, and lets it through elsewhere.",
    "**client unresolved**: the client asks a person because it cannot tell what the command "
    "reaches. The listed forms are not exact strings: upper-case words stand for any value, and a "
    "command with more flags ({flags}) or with its flags in another "
    "place has the same form. A dry run is allowed without a question.",
    "**ESCALATE**: where the client can tell what a command reaches and the rule covers it, the "
    "client asks a person as well. That is the rule's own question and is not listed.",
)


def reading_lines(access: str, flags: str) -> list[str]:
    return ["", "## How to read a record", "",
            *(f"- {line.format(access=access, flags=flags)}" for line in READING)]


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

# The deletions that may reach a namespace the command does not name, and so everything in
# it: asked about under a rule scoped to a namespace that covers what a namespace holds
# (``*/*``), whatever kind the rule is on. ``-n`` does not choose that namespace, so these
# are tried without one.
_NAMESPACE_FORMS = (
    "delete namespace --all", "delete namespace -l SELECTOR",
    "delete namespace --field-selector SELECTOR", "delete --raw /api/v1/namespaces",
    "delete -f FILE", "delete -k DIR", "apply --prune -l SELECTOR -f FILE",
)

# The verbs that take a custom kind by another of its names, with the rest of the command.
_OTHER_NAME = {"annotate": " KEY=VALUE", "delete": "", "edit": "", "label": " KEY=VALUE",
               "patch": " -p JSON", "scale": " --replicas=COUNT"}

_PROBE = "aegis-probe"
_FILL = {
    "FILE": f"{_PROBE}.yaml", "DIR": _PROBE, "SELECTOR": "a=b", "TYPE": "deployment",
    "IMAGE": "i", "CONTAINER": "c", "JSON": "{}", "KEY": "k", "VALUE": "v", "COMMAND": "ls",
    "SOURCE": "secret/s", "PORT": "80", "COUNT": "3", "RESOURCE": "cpu", "QUANTITY": "1",
    "EFFECT": "NoSchedule",
}
_WORD = re.compile(r"[A-Z]{2,}")
_PAIR = re.compile(r"(?:--[a-z-]+=)?[A-Z]+=[A-Z]+")  # KEY=VALUE, --limits=RESOURCE=QUANTITY


class _Set(str):
    """A word of a command that already holds a rule's value: not one to fill."""


# Everything a command can give about where it runs, so what a probe leaves unresolved is
# unresolved however the command is completed.
_ANYWHERE = ("kubectl", "--context", "c", "--cluster", "c", "--user", "u")
_GIVEN = (*_ANYWHERE, "-n", "ns")
# A rule on every kind (`*/web`) is probed on one kind of each sort.
_SAMPLE_KINDS = ("deployment", "pod", "service", "configmap", "secret", "node",
                 "horizontalpodautoscaler")


def _is_builtin(kind: str) -> bool:
    from aegis_core.parser import _KUBECTL_BUILTIN_NAMES  # local: parser imports the store

    return kind in _KUBECTL_BUILTIN_NAMES


@lru_cache(maxsize=8192)
def _read(argv: tuple[str, ...],
          where: tuple[str, ...] = _GIVEN) -> tuple[InfrastructureIntent, ...]:
    """The client's intents for a kubectl command; empty when the parser refuses it."""
    from aegis_core.parser import from_argv

    try:
        intents = from_argv([*where, *argv])
    except ValueError:
        return ()
    for intent in intents:
        intent.metadata["env"] = "e"
    return tuple(intents)


def _raw_path(kind: str) -> str:
    from aegis_core.compile.kubernetes import REGISTRY, plural_names  # local: a cycle

    word, _dot, given = kind.partition(".")  # a kind given with its API group
    group, resource, namespaced, _flags = REGISTRY.get(
        kind, (given or "example.com", plural_names(word)[0], True, frozenset()))
    root = f"/apis/{group}/v1" if group else "/api/v1"
    return f"{root}{'/namespaces/ns' if namespaced else ''}/{resource}"


def _fill(words: Iterable[str], kind: str, category: str, name: str) -> tuple[str, ...]:
    values = {**_FILL, "KIND": kind, "CATEGORY": category, "COLLECTION": _raw_path(kind),
              "OBJECT": f"{_raw_path(kind)}/{name}", "NAME": name}
    return tuple(word if isinstance(word, _Set) else
                 _WORD.sub(lambda m: values.get(m[0], m[0]), word) for word in words)


@lru_cache(maxsize=256)
def _kubectl_flags(command: str) -> dict[str, str]:
    """``{canonical key: flag}`` of the flags the kubectl command of a form has, its own and
    the global ones, and ``{-letter: flag}`` of its letters, from the parser's table of
    ``kubectl <command> --help`` (``-l`` is --selector on delete and --labels on expose)."""
    from aegis_core.parser import _KUBECTL_TABLE, _kubectl_letters

    words = []
    for word in command.split(" "):
        if not word.islower() or word.startswith("-"):
            break
        words.append(word)
    while words and " ".join(words) not in _KUBECTL_TABLE:
        words.pop()
    own = _KUBECTL_TABLE.get(" ".join(words), {}) if words else {}
    flags = {canonical_key(flag): flag for flag in (*_KUBECTL_TABLE["options"], *own)}
    letters = _kubectl_letters(" ".join(words) or None)
    return {**flags, **{f"-{letter}": flag for letter, (flag, _kind) in letters.items()}}


def _kubectl_tries(command: str, scope: dict[str, Any],
                   given: set[str]) -> list[tuple[str, ...]]:
    """``command`` (a form of the table) with the rule's scope values in: in the flag or the
    ``KEY=VALUE`` word of the form that sets the key, or in a flag the command has, added
    to it. A key the command has no place for is left out, and matching then says the scope
    is not met. The form as it is comes last: an added flag can change what a command does."""
    words = command.split(" ")
    added: list[str] = []
    pair = next((n for n, word in enumerate(words) if _PAIR.fullmatch(word)), None)
    flags = _kubectl_flags(command)
    for key, expected in scope.items():
        value = _value(expected)
        if key in given or value is None:
            continue
        want = canonical_key(key)
        at = next((n for n, word in enumerate(words) if word.startswith("-") and want in (
            canonical_key(word.lstrip("-").partition("=")[0]),
            canonical_key(flags.get(str(word), "")))), None)
        if at is not None and "=" in words[at]:
            words[at] = _Set(f"{words[at].partition('=')[0]}={value}")
        elif at is not None and at + 1 < len(words) and _WORD.fullmatch(words[at + 1]):
            words[at + 1] = _Set(value)
        elif at is not None:
            continue  # the form has the flag already, with no value to set (--all)
        elif "." in key and pair is not None:
            head = words[pair][:words[pair].index("=") + 1] if words[pair].startswith("-") else ""
            leaf = key.rpartition(".")[2]
            if not isinstance(words[pair], _Set):
                words[pair] = _Set(f"{head}{leaf}={value}")
            elif not head:
                words.insert(pair + 1, _Set(f"{leaf}={value}"))
        elif want in flags:
            added.append(_Set(f"--{flags[want]}" if expected is True
                              else f"--{flags[want]}={value}"))
    return [(*words, *added), tuple(words)] if added else [tuple(words)]


def _glob_tokens(glob: str) -> list[str]:
    return re.findall(r"\[!?\]?[^\]]*\]|.", glob)


def _sample(tokens: Iterable[str]) -> str:
    """A name the glob ``tokens`` match."""
    letters = string.ascii_lowercase + string.digits + string.printable
    return "".join("x" if token in ("*", "?") else token if len(token) == 1 else
                   next((ch for ch in letters if fnmatchcase(ch, token)), "x")
                   for token in tokens)


def _probe_names(command: str, pattern: str) -> list[str]:
    """The names a command is tried with: one no rule names and one the rule matches.
    ``--append-hash`` creates NAME-<hash>, so a rule on one object is only about it when
    that object's name can start with some ``NAME-``."""
    tokens = _glob_tokens(pattern.partition("/")[2])
    names = [_PROBE, _sample(tokens) or _PROBE]
    if "--append-hash" in command:
        names += [_sample(tokens[:n]) for n in range(1, len(tokens))
                  if fnmatchcase("-", tokens[n])]
    return list(dict.fromkeys(names))


def _client_notes(c: Constraint, argv: tuple[str, ...],
                  where: tuple[str, ...] = _GIVEN) -> set[tuple[str, str]]:
    """``(note, action)`` for each ask of the client under ``c`` on a command; empty when
    ``c`` applies outright to anything the command does, since the client then decides."""
    notes: set[tuple[str, str]] = set()
    given = _given("kubernetes", c.scope)
    for intent in _read(argv, where):
        if intent.provider != "kubernetes" or not {intent.action, ANY_ACTION} & c.actions:
            continue
        if ("namespace" in c.scope and _kind_is_cluster_scoped(intent.resource)
                and not _names_another_group(c.resource_pattern)):
            continue  # it has no namespace, so the rule never matches it
        found = _asks(c, intent, given)
        if found is None:
            return set()
        notes |= {(note, intent.action) for note in found}
    return notes


def kubernetes_unresolved(
    c: Constraint, enforced: Iterable[tuple[str, frozenset[str], str]],
) -> list[dict[str, Any]]:
    """The record for a compiled rule; ``enforced`` is each ``(kind, kind flags, action)`` its
    policy covers. A rule's other actions are not listed: the policy does not decide them."""
    return _kubernetes_record(c, enforced).entries()


def no_policy_lines(rules: Iterable[dict[str, Any]]) -> list[str]:
    """The sentence at the top of ``coverage.md`` that names the rules with no policy."""
    none = [r for r in rules if "no_server_policy" in r]
    ids = [f"`{r['id']}`" for r in none if r["status"] != "not-applicable"]
    lines = []
    if ids:
        lines += ["", f"**No server-side policy for {len(ids)} rule{'s' if len(ids) > 1 else ''}"
                  f"**: nothing in this output enforces {', '.join(ids)}. Each is explained below."]
    if len(none) > len(ids):
        lines += ["", f"The rules under \"Not applicable to this target\" "
                  f"({len(none) - len(ids)}) have no policy in this output either."]
    return lines


def _kubernetes_record(
    c: Constraint, enforced: Iterable[tuple[str, frozenset[str], str]],
) -> _Record:
    from aegis_core.compile.kubernetes import REGISTRY, plural_names
    from aegis_core.parser import _KUBECTL_CATEGORIES, _KUBECTL_CUSTOM_KIND_VERBS

    record = _Record()
    enforced = list(enforced)
    kinds = {kind for kind, _flags, _action in enforced}
    covered = {action for _kind, _flags, action in enforced}
    shown = next(iter(kinds)) if len(kinds) == 1 and "*" not in kinds else "KIND"
    given = _given("kubernetes", c.scope)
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
                tries = _kubectl_tries(command, c.scope, given)
                for category in _KUBECTL_CATEGORIES if "CATEGORY" in command else ("",):
                    form = "kubectl " + command.replace("KIND", shown).replace(
                        "CATEGORY", category)
                    for tried in (_fill(attempt, kind, category, name) for attempt in tries
                                  for name in _probe_names(command, c.resource_pattern)):
                        for note, asked in _client_notes(c, tried):
                            if rule_action == ANY_ACTION or asked in covered:
                                record.add(note, {ANY_ACTION if rule_action == ANY_ACTION
                                                  else asked}, [form], (*_GIVEN, *tried))
        if rule_kind != "*" and not _is_builtin(rule_kind):
            # `widgets` may be the plural or short name of any custom kind: tried as the
            # plural, on a name the rule matches
            name = _probe_names("", c.resource_pattern)[-1]
            word = rule_kind.partition(".")[0]
            # a built-in name in another API group: its own plural is read as the built-in kind
            other = _PROBE if _is_builtin(word) else plural_names(word)[0]
            for verb, rest in _OTHER_NAME.items():
                if rule_action not in (verb, ANY_ACTION) or verb not in _KUBECTL_CUSTOM_KIND_VERBS:
                    continue
                for attempt in _kubectl_tries(f"{verb} KIND NAME{rest}", c.scope, given):
                    tried = _fill(attempt, other, "", name)
                    if (TARGET, verb) in _client_notes(c, tried):
                        record.add(TARGET, {rule_action}, [
                            f"kubectl {verb} with another name of {rule_kind} (its plural or "
                            "a short name)"], (*_GIVEN, *tried))
    if "namespace" in c.scope and covered & {"delete", ANY_ACTION}:
        shown_action = "delete" if "delete" in covered else ANY_ACTION
        for command in _NAMESPACE_FORMS:
            for attempt in _kubectl_tries(command, c.scope, given):
                tried = _fill(attempt, "namespace", "", _PROBE)
                for note, asked in _client_notes(c, tried, _ANYWHERE):
                    if asked == "delete":
                        record.add(note, {shown_action}, [f"kubectl {command}"],
                                   (*_ANYWHERE, *tried))
    return record


# --- aws ----------------------------------------------------------------------------------------

_AWS_GIVEN = ("--region", "r", "--profile", "p")
_INPUT = " --cli-input-json file://FILE"
_AWS_FILL = {"FILE": "f", "DIR": "d"}
# The high-level s3 commands, which take no --cli-input-json: with a bucket, the IAM action.
_S3_FORMS = (("aws s3 rm s3://BUCKET --recursive", "s3:DeleteObject"),
             ("aws s3 rm s3://BUCKET/KEY", "s3:DeleteObject"),
             ("aws s3 rb s3://BUCKET --force", "s3:DeleteObject"),
             ("aws s3 mv s3://BUCKET DIR --recursive", "s3:DeleteObject"),
             ("aws s3 mv s3://BUCKET/KEY FILE", "s3:DeleteObject"),
             ("aws s3 sync DIR s3://BUCKET --delete", "s3:DeleteObject"),
             ("aws s3 cp DIR s3://BUCKET --recursive", "s3:PutObject"),
             ("aws s3 cp FILE s3://BUCKET/KEY", "s3:PutObject"),
             ("aws s3 mv DIR s3://BUCKET --recursive", "s3:PutObject"),
             ("aws s3 mv FILE s3://BUCKET/KEY", "s3:PutObject"),
             ("aws s3 sync DIR s3://BUCKET", "s3:PutObject"))


@lru_cache(maxsize=16384)
def _read_aws(argv: tuple[str, ...]) -> tuple[InfrastructureIntent, ...]:
    """The client's intents for an aws command, all it leaves to the configuration given;
    empty when the parser refuses it."""
    from aegis_core.parser import from_argv, lift_config_mark

    try:
        intents = from_argv([*argv, *_AWS_GIVEN])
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
        name = renamed.get(name, name)
    return name


@lru_cache(maxsize=64)
def aws_operation_reads(
    service: str,
) -> tuple[tuple[str, str, frozenset[tuple[str, str]]], ...]:
    """``(operation, IAM action name in lower case, the (resource type, action) pairs the
    client reads it as)`` for each operation of ``service``, s3control's among S3's (they are for
    S3 on Outposts, or for types of their own, so their permissions carry another service)."""
    from aegis_core.parser import from_argv

    out = []
    for cli in ("s3", "s3control") if service == "s3" else (service,):
        outposts = "s3-outposts:" if cli == "s3control" else ""
        for command, _naming, _options in _aws_operations(cli):
            words = tuple(command.split(" "))
            reads = set()
            # with an input file too: it may name a target of another type (an upload's key)
            for argv in (words, (*words, "--cli-input-json", "file://FILE")):
                try:
                    intents = from_argv(list(argv))
                except ValueError:
                    continue
                reads |= {("/".join(i.resource.split("/", 2)[:2]), i.action) for i in intents
                          if i.provider == "aws"}
            name = f"s3control {words[-1]}" if cli == "s3control" else words[-1]
            out.append((name, f"{outposts}{_iam_name(command)}", frozenset(reads)))
    return tuple(out)


def _aws_tries(form: str, scope: dict[str, Any], options: Iterable[str],
               values: dict[str, str]) -> list[tuple[str, ...]]:
    """``form`` as commands to try: its upper-case words filled from ``values``, with and
    without the rule's scope values in the options of the command (``options``) the form
    does not give. Without comes last: an option given beside an input file is read, so the
    file no longer decides it."""
    words = form.split(" ")
    filled = tuple(re.sub("|".join(values), lambda m: values[m[0]], word) for word in words)
    named = {canonical_key(option): option for option in options}
    added: list[str] = []
    for key, expected in scope.items():
        option, value = named.get(canonical_key(key)), _value(expected)
        if option is None or f"--{option}" in words or value is None:
            continue
        if isinstance(expected, bool):
            flag = option if expected else f"no-{option}"
            added += [f"--{flag}"] if flag in options else []
        else:
            added += [f"--{option}", value]
    return [(*filled, *added), filled] if added else [filled]


def _aws_commands(
    c: Constraint, rtype: str, iam: Iterable[str],
) -> Iterable[tuple[str, tuple[str, ...]]]:
    """``(form, a command it is tried as)`` for the operations whose IAM action is one of
    ``iam``. NAME is tried as a name the rule matches."""
    from aegis_core.parser import _aws_s3_spec

    service = rtype.partition("/")[0]
    parts = c.resource_pattern.split("/", 2)
    name = _sample(_glob_tokens(parts[2] if len(parts) == 3 else "*"))
    bucket = name.split("/")[0]
    values = {**_AWS_FILL, "BUCKET": bucket, "NAME": name,
              "KEY": _value(c.scope.get("key")) or name.partition("/")[2] or "k",
              "ARN": f"arn:aws:secretsmanager:r:123456789012:secret:{name}-AbCdEf"}
    granted = {action.partition(":")[2].lower() for action in iam}
    keys = {canonical_key(key) for key in c.scope}
    for command, naming, options in _aws_operations(service):
        if _iam_name(command) not in granted:
            continue
        # a scope key given by a file, or left to the input
        keyed = [f" --{option} file://FILE" for option in sorted(options - naming)
                 if canonical_key(option) in keys]
        if service == "s3":
            forms = [command + _INPUT] + [f"{command} --bucket BUCKET{rest}"
                                          for rest in ("", _INPUT, *keyed)]
            if "bucket" in options:
                forms.append(f"{command} --bucket file://FILE")
            if "key" in options:
                forms.append(f"{command} --bucket BUCKET --key file://FILE")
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
            for tried in _aws_tries(form, c.scope, options, values):
                yield form, tried
    for form, action in _S3_FORMS if service == "s3" else ():
        if action not in iam:
            continue
        options = _aws_s3_spec(form.split(" ")[2]).get("o", {})
        # an option of the command read from a file (--exclude file://FILE)
        for keyed in ("", *(f" --{option} file://FILE" for option in sorted(options)
                            if canonical_key(option) in keys)):
            for tried in _aws_tries(form + keyed, c.scope, options, values):
                yield form + keyed, tried


def aws_unresolved(
    c: Constraint, enforced: Iterable[tuple[str, str, Iterable[str]]],
) -> list[dict[str, Any]]:
    """The record for a compiled rule; ``enforced`` is each ``(resource type, action, IAM
    actions)`` its statements cover."""
    return _aws_record(c, enforced).entries()


def _aws_record(c: Constraint, enforced: Iterable[tuple[str, str, Iterable[str]]]) -> _Record:
    record = _Record()
    enforced = list(enforced)
    for key in c.scope if enforced else ():
        if forms := _scope_forms("aws", key):
            record.add(f"{key}-unresolved", {action for _type, action, _iam in enforced}, forms)
    for rtype, action, iam in enforced:
        for form, tried in _aws_commands(c, rtype, tuple(iam)):
            for note, asked in _aws_notes(c, _read_aws(tried)):
                if asked == action:
                    record.add(note, {action}, [form], tried)
    return record


def _aws_notes(c: Constraint, intents: Iterable[InfrastructureIntent]) -> set[tuple[str, str]]:
    notes: set[tuple[str, str]] = set()
    given = _given("aws", c.scope)
    for intent in intents:
        if intent.provider != "aws" or not {intent.action, ANY_ACTION} & c.actions:
            continue
        found = _asks(c, intent, given)
        if found is None:
            return set()  # the rule applies to the command outright
        notes |= {(note, intent.action) for note in found}
    return notes
