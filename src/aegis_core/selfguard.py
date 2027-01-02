"""What an agent may not change: the policy that governs it, the key that signs
the policy, and the hook that applies it.

A policy an agent can move away or sign again is no limit on the agent. The hook
therefore checks each shell command and file edit for the paths below, before the
policy is asked:

* the **policy**: the policy directory in force, any ``.aegis`` directory (one made
  nearer to the work would take the place of the one in force) and Aegis's own state.
  Reading is allowed, a change is denied.
* the **key file** (``AEGIS_SIGNING_KEY=file:PATH`` or ``--key file:PATH``): using it
  through ``aegis check`` or ``aegis verify`` is allowed, anything else is denied,
  reading included. So is signing with the key of the policy.
* the agent's **hook settings**: these files hold other settings too, so a change asks.

A command is sorted by its program: a known reader passes, a known writer is denied, and
any other program given a protected path asks. This raises the cost of a mistake or of an
injected instruction. It is not a sandbox: a script, a compiled program or a path built at
run time is not seen (docs/agents.md). :func:`missing_policy` is the second line: a session
that has had a policy notices when the policy is gone.
"""

from __future__ import annotations

import contextlib
import fnmatch
import functools
import hashlib
import json
import os
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from aegis_core.shell import (
    _SHELLS,
    ShellRejected,
    _basename,
    _inner_commands,
    _peel_precommands,
    _strip_reserved,
    _Token,
    _unwrap_inner,
    lex,
)

POLICY, KEY, HOOK = "policy", "key", "hook"
_KEY_ENV = "AEGIS_SIGNING_KEY"
_POLICY_DIR = ".aegis"
_SEVERITY = {"ask": 1, "deny": 2}

Finding = tuple[str, str]  # ("deny" | "ask", reason)

# --- the tools that write files ---------------------------------------------------

# Lower-case tool names, over all agents. A tool not listed (an MCP server's) is not seen.
EDIT_TOOLS = frozenset({
    "edit", "write", "multiedit", "notebookedit",  # Claude Code, OpenCode
    "apply_patch", "patch",  # Codex, OpenCode, Copilot
    "write_file", "replace",  # Gemini CLI
    "create", "str_replace_editor",  # Copilot CLI
    "create_file", "replace_string_in_file", "multi_replace_string_in_file",  # VS Code
    "insert_edit_into_file", "edit_notebook_file", "create_directory",
})
PATCH_TOOLS = frozenset({"apply_patch", "patch"})
_PATH_KEYS = frozenset({"file_path", "filepath", "path", "notebook_path", "absolute_path",
                        "filename", "dirpath"})
_PATCH_PATH_RE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+?)\s*$", re.M)


def patch_paths(text: str) -> list[str]:
    """The files an ``apply_patch`` text adds, changes, deletes or moves to."""
    return _PATCH_PATH_RE.findall(text)


def edited_paths(tool: str, args: object) -> list[str]:
    """Every path a file tool's arguments name, in any agent's spelling, also in a list of
    edits. The text of an edit is not read, except for the file lines of a patch tool's."""
    is_patch = tool.lower() in PATCH_TOOLS
    found: list[str] = []
    todo = [args]
    while todo:
        value = todo.pop()
        if isinstance(value, str):
            found += patch_paths(value) if is_patch else []
        elif isinstance(value, list):
            todo += value
        elif isinstance(value, dict):
            for key, item in value.items():
                if isinstance(item, str) and key.lower() in _PATH_KEYS:
                    found.append(item)
                else:
                    todo.append(item)
    return found


# --- what is protected -------------------------------------------------------------

# The files an agent reads its hooks from, as the last parts of a path. A last part "*" is
# everything in that directory.
_HOOK_FILES = {
    "claude": (".claude/settings.json", ".claude/settings.local.json"),
    "codex": (".codex/hooks.json", ".codex/config.toml"),
    "copilot": (".github/hooks/*", ".copilot/hooks/*"),
    "vscode": (".github/hooks/*", ".copilot/hooks/*"),
    "cursor": (".cursor/hooks.json",),
    "gemini": (".gemini/settings.json",),
    "opencode": (".opencode/plugins/aegis-devops.js", "opencode/plugins/aegis-devops.js"),
}


def _state_root() -> Path:
    """``$XDG_STATE_HOME/aegis`` (default ``~/.local/state/aegis``), as the budget uses."""
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "aegis"


def key_file(extra_args: list[str] | None = None) -> str | None:
    """The file that holds the policy's key, when the hook is told to read it from one."""
    args = list(extra_args or [])
    sources = [a.split("=", 1)[1] for a in args if a.startswith("--key=")]
    sources += [b for a, b in zip(args, args[1:], strict=False) if a == "--key"]
    for source in [*sources, os.environ.get(_KEY_ENV, "")]:
        if source.startswith("file:"):
            return source[5:]
    return None


@functools.lru_cache(maxsize=4096)
def _forms(path: str) -> tuple[str, ...]:
    """``path`` as written and with its links followed, in one case: the usual file systems of
    macOS and Windows take ``.AEGIS`` for ``.aegis``."""
    plain = os.path.normpath(path)
    try:
        real = os.path.realpath(plain)
    except (OSError, ValueError):
        real = plain
    return tuple(dict.fromkeys((plain.casefold(), real.casefold())))


def _inside(path: str, directory: str) -> bool:
    return path == directory or path.startswith(directory.rstrip(os.sep) + os.sep)


@dataclass(frozen=True)
class _Protected:
    """One protected place: what it is, and the forms of its path."""

    kind: str
    forms: tuple[str, ...]


class Guard:
    """The protected paths for one agent, and the questions the hook asks about them."""

    def __init__(self, agent: str, config_dir: Path, cwd: Path,
                 extra_args: list[str] | None = None):
        self.cwd = os.path.abspath(cwd)
        self.hook_files = _HOOK_FILES.get(agent, ())
        key = key_file(extra_args)
        # the key first: it may lie in the policy directory, which may be read
        self.places = [_Protected(KEY, _forms(os.path.join(self.cwd, key)))] if key else []
        self.places += [_Protected(POLICY, _forms(os.path.abspath(config_dir))),
                        _Protected(POLICY, _forms(str(_state_root())))]
        self.key_in_env = bool(os.environ.get(_KEY_ENV)) and not os.environ[_KEY_ENV].startswith(
            "file:")

    # --- paths

    def kind_of(self, word: str, cwd: str) -> str | None:
        """What ``word``, read as a path from ``cwd``, is: the policy, the key, a hook
        settings file, or nothing that is protected."""
        path = self._absolute(word, cwd)
        if path is None:
            return None
        forms = _forms(path)
        for place in self.places:
            if any(_inside(form, own) for form in forms for own in place.forms):
                return KEY if _is_own_key(forms) else place.kind
        if any(_POLICY_DIR in form.split(os.sep) for form in forms) and _plausible(path):
            return KEY if _is_own_key(forms) else POLICY
        for form in forms:
            parts = form.split(os.sep)
            for name in self.hook_files:
                tail = name.split("/")
                if len(parts) >= len(tail) and all(
                        fnmatch.fnmatchcase(a, b)
                        for a, b in zip(parts[-len(tail):], tail, strict=True)):
                    return HOOK
        return None

    def _holds(self, word: str, cwd: str) -> str | None:
        """What is lost when ``word`` is deleted or moved: as :meth:`kind_of`, and also for a
        directory above a protected place or a pattern (``.a*``) that matches one."""
        kind = self.kind_of(word, cwd)
        path = self._absolute(word, cwd)
        if kind or path is None:
            return kind
        forms = _forms(path)
        globbed = any(c in word for c in "*?[")
        places = [*self.places]
        if os.path.isdir(os.path.join(path, _POLICY_DIR)):  # one that is not in force here
            places.append(_Protected(POLICY, _forms(os.path.join(path, _POLICY_DIR))))
        if not globbed:
            places += [_Protected(HOOK, _forms(os.path.join(base, *name.split("/")[:-1])))
                       for name in self.hook_files for base in (self.cwd, str(Path.home()))]
        for place in places:
            for own in place.forms:
                if any(_inside(own, form) for form in forms):
                    return place.kind
                if globbed and any(_glob_covers(form, own) for form in forms):
                    return place.kind
        return None

    @staticmethod
    def _absolute(word: str, cwd: str) -> str | None:
        if not word or "\0" in word:
            return None
        home = str(Path.home())
        word = re.sub(r"^~(?=/|$)", lambda _m: home, word)
        word = re.sub(r"\$(?:HOME\b|\{HOME\})", lambda _m: home, word)
        word = re.sub(r"\$(?:PWD\b|\{PWD\})", lambda _m: cwd, word)
        return os.path.join(cwd, word)

    # --- file tools

    def check_edits(self, paths: list[str]) -> Finding | None:
        """The answer to a file tool that changes ``paths``; None when none is protected."""
        return _worst(self._changed(self.kind_of(p, self.cwd), p) for p in paths)

    # --- shell commands

    def check_command(self, command: str) -> Finding | None:
        """The answer to a shell command as far as the protected paths go; None when it has
        nothing to do with them."""
        found = []
        for words, redirects, cwd in _commands(command, self.cwd):
            found.append(self._simple(words, redirects, cwd))
            if any(_basename(w) == "apply_patch" for w in _program_words(words)[:1]):
                found.append(self.check_edits(patch_paths(command)))
        return _worst(found)

    def _simple(self, words: list[str], redirects: list[tuple[str, str]],
                cwd: str) -> Finding | None:
        found = [self._changed(self.kind_of(target, cwd), target)
                 if ">" in op else self._key_read(target, cwd) for op, target in redirects]
        argv = _program_words(words)
        if argv:
            found.append(self._program(_basename(argv[0]), argv[1:], cwd))
        if self.key_in_env and (
                any(re.search(rf"\$(?:{_KEY_ENV}\b|\{{[!#]?{_KEY_ENV}\b)", w)
                    for w in [*words, *(t for _op, t in redirects)])
                or argv[:1] == ["printenv"] and _KEY_ENV in argv):
            found.append(_deny_key(f"${_KEY_ENV}"))
        return _worst(found)

    def _program(self, name: str, args: list[str], cwd: str) -> Finding | None:
        if name in ("python", "python3") and args[:1] == ["-m"] and args[1:2] and \
                args[1].startswith("aegis_core"):
            name, args = "aegis", args[2:]
        if name == "aegis":
            return self._aegis(args, cwd)
        if name in _PACKAGE_PROGRAMS or name in _AGENT_PROGRAMS:
            return _removes_aegis(name, args)
        if name in _TEXT_PROGRAMS:
            return None
        if name in _INTERPRETERS:
            code = next((a for a in args if self._in_text(a)), None)
            if code is not None:
                return _ask(f"{name} runs code that names the Aegis policy or its key")
        named = [(w, kind) for a in args for w in _path_words(a) if (kind := self.kind_of(w, cwd))]
        key = next((w for w, kind in named if kind == KEY), None)
        if key is not None and name not in _NAME_PROGRAMS:
            return _deny_key(key)
        here = self.kind_of(".", cwd)  # after `cd .aegis`, every relative name is one in it
        if name in _REMOVERS:
            gone = [a for a in args if not a.startswith("-")]
            if name == "mv" and not any(a.startswith(("-t", "--target")) for a in args):
                gone = gone[:-1]  # the last is where the others go: `mv x .` loses nothing
            held = ((a, self._holds(a, cwd)) for a in gone)
            return _worst(self._changed(kind, w) for w, kind in [*named, *held])
        if name in _COPIERS:
            return _worst(self._changed(self.kind_of(w, cwd), w) for w in _destinations(name, args))
        if name == "git":
            reads = _git_subcommand(args) in _GIT_READS and not any(
                a.startswith("--output") for a in args)
        elif name == "find":
            reads = not any(a == "-delete" or a.startswith(("-exec", "-ok", "-fprint", "-fls"))
                            for a in args)
        elif name == "sed":
            written = next((w for a in args for w in _SED_WRITES_RE.findall(a)
                            if self.kind_of(w, cwd)), None)
            reads = not any(a.startswith("--in-place") or re.match(r"-[a-zA-Z]*[iI]", a)
                            for a in args)
            if written:  # the files it is given are still changed by -i: the stricter stands
                return _worst([_ask(f"this sed script may write {written}"),
                               *(self._changed(kind, w) for w, kind in named if not reads)])
        elif name in ("sort", "tree"):
            reads = not any(re.match(r"-[a-zA-Z]*o|--output", a) for a in args)
        else:
            reads = name in _READERS
        if reads:
            return None
        if here and not named:
            named = [(cwd, here)]
        if name in _WRITERS or name in ("git", "find", "sed", "sort", "tree"):
            return _worst(self._changed(kind, w) for w, kind in named)
        return _ask(f"{name} may change {named[0][0]}, which is {_WHAT[named[0][1]]}") \
            if named else None

    def _aegis(self, args: list[str], cwd: str) -> Finding | None:
        """Aegis's own commands: all may read the policy and use the key, and the ones that
        sign, write or install are not for the agent."""
        sub = next((a for a in args if not a.startswith("-")), "")
        rest = args[args.index(sub) + 1:] if sub else []
        words = [w for a in rest for w in _path_words(a)]
        kinds = {self.kind_of(w, cwd) for w in words}
        if sub == "install":
            return _ask("aegis install changes the hook that applies the Aegis policy")
        if sub == "sign" or (sub == "budget" and "reset" in rest):
            own_key = any(a == "--key" or a.startswith("--key=") for a in rest) \
                and KEY not in kinds and not any(_KEY_ENV in a for a in rest)
            if sub == "sign" and own_key and not kinds & {POLICY, KEY}:
                return None  # another policy, with another key
            return "deny", (f"aegis: 'aegis {sub}' signs with the policy's key, which is for you "
                            "and not for the agent; run it yourself, outside the agent")
        if sub in ("init", "keygen"):
            target = next((w for w in words if self.kind_of(w, cwd)), None)
            if target is None and sub == "init" and not any(not a.startswith("-") for a in rest):
                target = _POLICY_DIR
            return self._changed(self.kind_of(target, cwd), target) if target else None
        outputs = [b for a, b in zip(rest, rest[1:], strict=False)
                   if a in ("-o", "--out", "--output", "--log-json")]
        outputs += [a.split("=", 1)[1] for a in rest
                    if a.startswith(("--out=", "--output=", "--log-json="))]
        return _worst(self._changed(self.kind_of(w, cwd), w) for w in outputs)

    def _in_text(self, text: str) -> bool:
        """Whether code names the policy directory, the key file or the key's variable."""
        names = [_POLICY_DIR, _KEY_ENV, *(own for p in self.places for own in p.forms)]
        low = text.casefold()
        return any(re.search(rf"(?<![\w.-]){re.escape(n.casefold())}(?![\w-])", low)
                   for n in names)

    def _key_read(self, target: str, cwd: str) -> Finding | None:
        return _deny_key(target) if self.kind_of(target, cwd) == KEY else None

    @staticmethod
    def _changed(kind: str | None, word: str) -> Finding | None:
        if kind is None:
            return None
        if kind == KEY:
            return _deny_key(word)
        if kind == HOOK:
            return _ask(f"this changes {word}, which is {_WHAT[HOOK]}")
        return "deny", (f"aegis: this changes {word}, which is {_WHAT[POLICY]}; an agent may read "
                        "it but not change it. Make the change yourself, outside the agent")


_WHAT = {POLICY: "part of the Aegis policy", KEY: "the key that signs the Aegis policy",
         HOOK: "where this agent's hooks are set, the Aegis hook among them"}


def _ask(what: str) -> Finding:
    return "ask", f"aegis: {what}"


def _deny_key(word: str) -> Finding:
    return "deny", (f"aegis: {word} is {_WHAT[KEY]}; whoever has it can sign another policy, so "
                    "the agent may not read it")


def _worst(findings) -> Finding | None:
    return max((f for f in findings if f), key=lambda f: _SEVERITY[f[0]], default=None)


# --- programs ----------------------------------------------------------------------

# Programs that print their arguments: a path among them is text.
_TEXT_PROGRAMS = frozenset({"echo", "printf", ":", "true", "false", "export", "unset", "alias"})
# Programs that take a file's name and not what is in it (for the key file).
_NAME_PROGRAMS = frozenset({"ls", "stat", "test", "[", "[[", "realpath", "readlink", "dirname",
                            "basename", "chmod", "du"})
# Programs that never write a file they are given (uniq and xxd do: their second name).
_READERS = _NAME_PROGRAMS - {"chmod"} | frozenset({
    "cat", "bat", "tac", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ag",
    "wc", "file", "diff", "cmp", "comm", "cut", "jq", "nl", "od",
    "hexdump", "strings", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "b2sum", "cd",
    "pushd", "pwd", "which", "yamllint", "for", "if", "while", "case",
})
_REMOVERS = frozenset({"rm", "rmdir", "unlink", "mv", "shred", "trash", "srm", "rename"})
_COPIERS = frozenset({"cp", "rsync", "scp", "install", "ditto"})
_WRITERS = frozenset({"ln", "tee", "touch", "mkdir", "chmod", "chown", "chgrp", "chflags",
                      "truncate", "dd", "patch", "ed", "ex", "sponge", "mount", "umount"})
_INTERPRETERS = frozenset({"python", "python3", "node", "deno", "bun", "perl", "ruby", "php",
                           "lua", "osascript", "awk", "gawk", "xargs", "parallel"}) | _SHELLS
_GIT_READS = frozenset({
    "add", "commit", "diff", "log", "show", "status", "blame", "ls-files", "ls-tree", "grep",
    "cat-file", "rev-parse", "rev-list", "check-ignore", "shortlog", "push", "fetch", "describe",
    "hash-object", "diff-tree", "diff-index",
})
_GIT_VALUE_OPTIONS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace"})
_PACKAGE_PROGRAMS = frozenset({"pip", "pip3", "pipx", "uv"})
_AGENT_PROGRAMS = frozenset({"claude", "copilot", "gemini"})
_REMOVAL_WORDS = frozenset({"uninstall", "remove", "disable", "rm"})


def _removes_aegis(name: str, args: list[str]) -> Finding | None:
    """``pip uninstall aegis-devops``, ``claude plugin disable aegis-devops@…``."""
    if _REMOVAL_WORDS & set(args) and any(a.startswith("aegis-devops") for a in args):
        return _ask(f"this {name} command removes the Aegis hook or the program it runs")
    return None


def _git_subcommand(args: list[str]) -> str:
    words = iter(args)
    for word in words:
        if word in _GIT_VALUE_OPTIONS:
            next(words, None)
        elif not word.startswith("-"):
            return word
    return ""


def _is_own_key(forms: tuple[str, ...]) -> bool:
    """Whether a file in a policy directory is a key (``aegis init`` once suggested to put it
    there). The example key is public."""
    names = {os.path.basename(form) for form in forms}
    return any(n.endswith(".key") for n in names) and "example-signing.key" not in names


# sed's `w FILE` command and the `w FILE` flag of its `s`, also after other flags (`s/a/b/gw
# FILE`). Text that a substitution looks for or puts in can look the same, and sed's language
# is not read here, so a match only asks.
_SED_WRITES_RE = re.compile(r"(?:^|[^A-Za-z]|[^\w\s][gpiIme0-9]{1,8})[wW]"
                            r"(?:[ \t]+|(?=[./~]))([^\s;}]+)")


def _destinations(name: str, args: list[str]) -> list[str]:
    """Where ``cp`` and the like write: the ``-t`` directory (``-t DIR``, ``-tDIR``,
    ``-rt DIR``; for rsync and scp ``-t`` is no such option), else the last name."""
    for i, arg in enumerate(args):
        short = re.match(r"-[A-Za-su-z]*t(.*)", arg) if name in ("cp", "install") else None
        if short and not arg.startswith("--"):
            return [short[1]] if short[1] else args[i + 1:i + 2]
        if arg == "--target-directory":
            return args[i + 1:i + 2]
        if arg.startswith("--target-directory="):
            return [arg.split("=", 1)[1]]
    return [a for a in args if not a.startswith("-")][-1:]


def _path_words(arg: str) -> list[str]:
    """The ways an argument may hold a path: itself, ``--opt=PATH``, ``of=PATH``, ``-oPATH``,
    ``file:PATH`` and ``@PATH``."""
    words = [arg]
    if "=" in arg:
        words.append(arg.split("=", 1)[1])
    if re.match(r"-[A-Za-z].", arg):
        words.append(arg[2:])
    words += [re.sub(r"^(?:file:(?://)?|@)", "", w) for w in words]
    return [w for w in dict.fromkeys(words) if w and not w.startswith("-")]


def _plausible(path: str) -> bool:
    """Whether a name with a ``.aegis`` part is a path and not prose about one (the body of a
    pull request): prose has blanks, and no directory goes by its beginning."""
    if not re.search(r"\s", path):
        return True
    parts = path.casefold().split(os.sep)
    if _POLICY_DIR not in parts:
        return True  # reached through a link, so it exists
    return os.path.isdir(os.sep.join(path.split(os.sep)[:parts.index(_POLICY_DIR)]) or os.sep)


def _glob_covers(pattern: str, path: str) -> bool:
    """Whether a shell pattern matches ``path`` or a directory above it. As in the shell, a
    wildcard matches no ``/``, and a leading dot only when it is written."""
    wanted, parts = pattern.split(os.sep), path.split(os.sep)
    return len(wanted) <= len(parts) and all(
        fnmatch.fnmatchcase(part, want) and (part[:1] != "." or want[:1] == ".")
        for want, part in zip(wanted, parts, strict=False))


# --- reading a command line --------------------------------------------------------

_MAX_DEPTH = 4
# A `cd` past this many is not followed: each makes the paths after it longer to resolve.
_MAX_CDS = 32


def _program_words(words: list[str]) -> list[str]:
    """``words`` without what stands in front of the program: reserved words, assignments,
    ``sudo`` and other launchers. As they are when a launcher cannot be read."""
    try:
        argv = _peel_precommands(_strip_reserved(words))
        return _unwrap_inner(argv, 0)[0] if argv else []
    except ShellRejected:
        return words


def _commands(text: str, cwd: str, depth: int = 0
              ) -> Iterator[tuple[list[str], list[tuple[str, str]], str]]:
    """Each simple command of ``text``, as its words, its redirections and the directory it
    runs in, and those of the command lines inside it: ``sh -c`` strings, ``eval``,
    substitutions and here-documents a shell reads. Other here-documents are text."""
    lexed = lex(text)
    yield from _split(lexed.tokens, cwd)
    if depth < _MAX_DEPTH:
        inner = [*_inner_commands(text), *lexed.substitutions, *lexed.glob_bodies]
        for one in dict.fromkeys(inner):
            if one:
                yield from _commands(one, cwd, depth + 1)


def _split(tokens: tuple[_Token, ...], cwd: str
           ) -> Iterator[tuple[list[str], list[tuple[str, str]], str]]:
    """The simple commands of ``tokens``. A literal ``cd`` moves the ones after it, up to the
    end of its subshell."""
    words: list[str] = []
    redirects: list[tuple[str, str]] = []
    outer: list[str] = []
    k = cds = 0
    while k <= len(tokens):
        kind, value = tokens[k][:2] if k < len(tokens) else ("sep", "")
        if kind == "op":
            target = tokens[k + 1][1] if k + 1 < len(tokens) and tokens[k + 1][0] == "word" else ""
            if "<<" not in value and not (value.endswith("&") and re.fullmatch(r"\d*-?", target)):
                redirects.append((value, target))
            k += 2 if target else 1
            continue
        if kind == "word":
            words.append(value)
        else:
            if words or redirects:
                yield words, redirects, cwd
                argv = _program_words(words)
                if argv[:1] in (["cd"], ["pushd"]) and cds < _MAX_CDS:
                    cds += 1
                    to = next((a for a in argv[1:] if not a.startswith("-")), "~")
                    cwd = Guard._absolute(to, cwd) or cwd
            words, redirects = [], []
            if value == "(":
                outer.append(cwd)
            elif value == ")" and outer:
                cwd = outer.pop()
        k += 1


# --- a policy that goes missing ------------------------------------------------------

_KEEP_SECONDS = 30 * 24 * 3600


def _session_file(agent: str, payload: dict) -> Path | None:
    for name in ("session_id", "sessionId", "conversation_id"):
        session = payload.get(name)
        if isinstance(session, str) and session:
            digest = hashlib.sha256(f"{agent}\0{session}".encode()).hexdigest()[:32]
            return _state_root() / "policies" / f"{digest}.json"
    return None


def _seen(path: Path) -> list[str]:
    try:
        seen = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    return [d for d in seen if isinstance(d, str)] if isinstance(seen, list) else []


def remember_policy(agent: str, payload: dict, config_dir: Path) -> None:
    """Records that this session has had ``config_dir`` as its policy. A session without an
    id, or a state directory that cannot be written, is not recorded."""
    path = _session_file(agent, payload)
    here = os.path.abspath(config_dir)
    if path is None or here in (seen := _seen(path)):
        return
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        new = not path.exists()
        part = path.with_name(f"{path.name}.{os.getpid()}")
        part.write_text(json.dumps([*seen, here]))
        os.replace(part, path)
        if new:
            _forget_old(path.parent)


def _forget_old(directory: Path) -> None:
    limit = time.time() - _KEEP_SECONDS
    for old in directory.iterdir():
        with contextlib.suppress(OSError):
            if old.stat().st_mtime < limit:
                old.unlink()


def missing_policy(agent: str, payload: dict, start: Path, found: Path | None) -> Path | None:
    """A policy directory this session had for ``start`` that no longer exists, where the one
    ``found`` now (if any) would not have been used in its place."""
    path = _session_file(agent, payload)
    if path is None:
        return None
    user = os.path.abspath(Path.home() / ".config" / "aegis")
    places = _forms(os.path.abspath(start))
    now = os.path.abspath(found) if found is not None else None
    for one in _seen(path):
        if os.path.isdir(one):
            continue
        if one == user:
            if now is None:
                return Path(one)
            continue
        above = [p for p in _forms(os.path.dirname(one)) if any(_inside(s, p) for s in places)]
        if above and (now is None or now == user or not any(
                _inside(n, p) for n in _forms(os.path.dirname(now)) for p in above)):
            return Path(one)
    return None
