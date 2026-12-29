"""Other readings of a kubectl command: with the API group and version of its kinds in full.

A second evaluation, beside the one every intent has had, that can only add concerns.
:meth:`AegisInterceptor.intercept` decides the intent as before and each reading made here, and
returns the strictest verdict. A reading is the same intent with its kind written out, such as
``deployments.apps/web`` or ``nodes.example.com/a``, so the store matches it with the code it has.
Nothing here is seen by the first evaluation, and a command the parser refuses has no reading.

Two things make a reading:

* a rule whose kind has a wildcard and a dot (``*.apps/*``, ``*.v1.apps/*``) is about kinds in
  full, while an intent has the bare singular (``deployment/web``). The kind is then written in
  the way that meets the rule, if there is one. The version is not compared: any will do.
* a command that gives an API group which is not that of a built-in kind of the name
  (``kubectl delete nodes.example.com a``, ``InfrastructureIntent.named_as``) may name a custom
  resource, whose other names and scope no table here has, so a rule on a custom kind may be
  about it.
"""

from __future__ import annotations

import fnmatch
import re
import string
from collections.abc import Iterable, Iterator
from dataclasses import replace
from functools import lru_cache
from typing import TYPE_CHECKING, Any

from aegis_core.intent import InfrastructureIntent

if TYPE_CHECKING:
    from aegis_core.store import Constraint

_GLOB_CHARS = frozenset("*?[")

# What Kubernetes calls a version, and the same as a table to read one of any length along a
# pattern: state -> {character: next state}, where "0" stands for a digit.
API_VERSION = re.compile(r"v[0-9]+(?:(?:alpha|beta)[0-9]+)?")
_VERSION_STEPS: dict[int, dict[str, int]] = {
    0: {"v": 1}, 1: {"0": 2}, 2: {"0": 2, "a": 3, "b": 7},
    3: {"l": 4}, 4: {"p": 5}, 5: {"h": 6}, 6: {"a": 10},
    7: {"e": 8}, 8: {"t": 9}, 9: {"a": 10}, 10: {"0": 11}, 11: {"0": 11}}
_VERSION_ENDS = frozenset({2, 11})


def is_about_full_names(pattern: str) -> bool:
    """Whether the kind of a kubernetes rule's pattern has both a wildcard and a dot."""
    head = pattern.partition("/")[0]
    return "." in head and bool(_GLOB_CHARS & set(head))


def _builtin_groups(kind: str) -> tuple[str, ...]:
    """The API groups the API server serves a built-in kind in; ``""`` is the core one."""
    from aegis_core.compile.kubernetes import _OTHER_GROUPS, REGISTRY  # local: a cycle

    if kind not in REGISTRY:
        return ()
    return (REGISTRY[kind][0], *([_OTHER_GROUPS[kind]] if kind in _OTHER_GROUPS else []))


def may_be_builtin(kind: str, group: str) -> bool:
    """Whether ``kind.group`` may name the built-in ``kind``: kubectl also takes the start of a
    group (``deployments.app``), and a version alone (``deployments.v1``) says no group."""
    return any(g.startswith(group) for g in _builtin_groups(kind))


@lru_cache(maxsize=4096)
def _versions(pattern: str, before: str) -> tuple[str, ...]:
    """Versions that stand for all: if ``pattern`` matches ``before`` + some version + some text,
    it matches with one of these. Every way to read a version from each position of the pattern
    is followed, and one version is kept for each position it can end at."""
    from aegis_core.store import _pattern_tokens  # local: it imports the parser

    tokens = _pattern_tokens(pattern)

    def skip(states: set[int]) -> set[int]:
        """With the positions behind each ``*``, which can match nothing."""
        out = set(states)
        for state in states:
            while state < len(tokens) and tokens[state] == "*":
                state += 1
                out.add(state)
        return out

    def read(states: set[int], char: str) -> set[int]:
        return skip({s if tokens[s] == "*" else s + 1 for s in states
                     if s < len(tokens) and fnmatch.fnmatchcase(char, tokens[s])})

    states = skip({0})
    for char in before:
        states = read(states, char)
    found = {(s, 0): "" for s in states}
    todo = list(found)
    while todo:
        state, step = todo.pop(0)
        for char, after in _VERSION_STEPS[step].items():
            for one in string.digits if char == "0" else char:
                for new in read({state}, one):
                    if (new, after) not in found:
                        found[new, after] = found[state, step] + one
                        todo.append((new, after))
    return tuple(dict.fromkeys(v for (_s, step), v in found.items() if step in _VERSION_ENDS))


def _spellings(pattern: str, word: str, group: str) -> Iterator[str]:
    """``word`` in full, as kubectl takes it: with the group or the start of it, with a version
    or not, and with a version alone. Versions are those that can meet ``pattern``."""
    starts = [group[:n] for n in range(len(group), 0, -1)]
    yield from (f"{word}.{start}" for start in starts)
    for version in _versions(pattern, f"{word}."):
        yield from (f"{word}.{version}.{start}" for start in (starts or [""]))
        yield f"{word}.{version}"


@lru_cache(maxsize=8192)
def _full_name(pattern: str, kind: str, name: str | None, prefix: str,
               named_as: tuple[str, ...]) -> str | None:
    """A full spelling of ``kind`` with which ``pattern`` matches ``kind/name``; for a ``name``
    only known when kubectl runs (None), one with which it may match a name that starts with
    ``prefix``. ``named_as`` is what a command called a kind that may be a custom one."""
    from aegis_core.parser import _KUBECTL_BUILTIN_KINDS, split_kubernetes_pattern
    from aegis_core.store import _pattern_may_start_with

    given = [split_kubernetes_pattern(full)[1:3] for full in named_as]
    ways = [(word, group) for group in _builtin_groups(kind)
            if not given or any(group.startswith(g or "") for _word, g in given)
            for word in (kind, *_KUBECTL_BUILTIN_KINDS[kind])]
    ways += [(w, group) for word, group in given if group for w in dict.fromkeys((word, kind))]
    for word, group in ways:
        for full in _spellings(pattern, word, group):
            if (_pattern_may_start_with(pattern, f"{full}/{prefix}") if name is None
                    else fnmatch.fnmatchcase(f"{full}/{name}", pattern)):
                return full
    return None


def covers_kind(kind_glob: str, kind: str) -> bool:
    """Whether the kind part of a pattern, with a wildcard and a dot, covers a built-in kind in
    some full spelling: what the compiler asks, by the same matching as the client's."""
    return _full_name(f"{kind_glob}/x", kind, "x", "", ()) is not None


# A word with a dot names a pod or a field there, not a kind.
_NO_KIND = frozenset({"run", "debug", "explain"})


def attach_names(
    argv: list[str], intents: list[InfrastructureIntent],
) -> list[InfrastructureIntent]:
    """``intents``, each with the ``KIND.GROUP`` words of the command that are about its kind and
    whose group is not that of the built-in kind. A word that is no kind (a file, a label) is the
    kind of no intent. Nothing else of an intent changes."""
    from aegis_core.compile.kubernetes import builtin_group  # local: a cycle
    from aegis_core.parser import split_kubernetes_pattern

    for token in argv[1:]:
        for word in _kind_words(token):
            kind, plain, group, _rest = split_kubernetes_pattern(word)
            if not group or builtin_group(kind, group) or _GLOB_CHARS & set(word):
                continue
            for intent in intents:
                if (intent.resource.partition("/")[0] == kind
                        and intent.action not in _NO_KIND
                        and ("file" not in intent.params or "raw" in intent.params)
                        and f"{plain}.{group}" not in intent.named_as):
                    intent.named_as = (*intent.named_as, f"{plain}.{group}")
    return intents


def _kind_words(token: str) -> Iterator[str]:
    """The words of an argument that may be a kind: ``TYPE``, ``TYPE/NAME``, ``TYPE,TYPE``, the
    resource of a ``--raw`` path and the kind of a ``--prune-allowlist`` entry."""
    value = token.partition("=")[2] if token.startswith("-") else token
    parts = value.split("/")
    if value.startswith("/apis/") and len(parts) > 4:
        rest = parts[4:]
        rest = rest[2:] if rest[0] == "namespaces" and len(rest) > 2 else rest
        yield f"{rest[0]}.{parts[2]}"
        return
    if len(parts) == 3 and API_VERSION.fullmatch(parts[1]) and parts[0] != "core":
        yield f"{parts[2]}.{parts[0]}"
    for word in value.split(","):
        yield word.partition("/")[0]


def readings(
    intent: InfrastructureIntent, rules: Iterable[Constraint],
) -> list[InfrastructureIntent]:
    """The other intents to decide beside ``intent``, under ``rules``. Empty for most."""
    if intent.provider != "kubernetes" or "/" not in intent.resource:
        return []
    kind, _, name = intent.resource.partition("/")
    target = intent.params.get("resolved_at_runtime")
    target = target if isinstance(target, dict) else {}
    # the object is only known when kubectl runs: a collection, or the start of a name
    is_open = name == "*" or (bool(target) and target.get("name") is None)
    out: dict[str, InfrastructureIntent] = {}

    def add(full: str, custom: bool) -> None:
        found: dict[str, Any] = {**target, "from": f"{full}/{name}", "kinds": [full]}
        if custom:
            found["custom_kinds"] = True
            if not is_open:
                found["name"] = name
        params = {**intent.params, "resolved_at_runtime": found} if custom or is_open \
            else dict(intent.params)
        out.setdefault(f"{full}/{name}", replace(
            intent, resource=f"{full}/{name}", params=params, metadata=dict(intent.metadata),
            named_as=()))

    for full in intent.named_as:
        add(full, custom=True)
    for rule in rules:
        if rule.provider != "kubernetes" or not is_about_full_names(rule.resource_pattern):
            continue
        if ("namespace" in rule.scope and "namespace" not in intent.metadata
                and not intent.named_as and _has_no_namespace(intent)):
            continue  # as without this reading: the rule is not about a cluster-scoped kind
        full = _full_name(rule.resource_pattern, kind, name, "", intent.named_as)
        if full is None and is_open:
            full = _full_name(rule.resource_pattern, kind, None, target.get("name_prefix") or "",
                              intent.named_as)
        if full is not None:
            add(full, custom=False)
    return list(out.values())


def _has_no_namespace(intent: InfrastructureIntent) -> bool:
    from aegis_core.store import is_cluster_scoped  # local: it imports the parser

    return is_cluster_scoped(intent)
