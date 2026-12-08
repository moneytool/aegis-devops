"""Programs a command line makes git, gh, kubectl or helm run or read with, which the gate
allowed as ordinary commands (review of the replay fixes).

1. git configuration given with ``-c`` (and ``--config-env``, ``GIT_CONFIG_COUNT``, a ``git
   config`` write) that names a program, a hook directory, a helper or another config file.
2. git options that name a program (``--upload-pack``, ``--receive-pack``, ``rebase
   --exec``), commands that exist to run one (``bisect run``, ``submodule foreach``,
   ``filter-branch``), and ``<transport>::`` remotes.
3. Environment variables whose value is a program (``GIT_SSH``, ``GH_BROWSER``, ...), inline.
4. The same variables exported earlier on the line.
5. ``helm install|upgrade|template --dry-run=server`` renders with a live ``lookup``.

Each escalates (``unknown-target``; never a rehearsal) unless a rule blocks it. Ordinary
commands, and the harmless values agents set all the time (``GIT_PAGER=cat``, ``-c
core.pager=cat``, ``EDITOR=vim``), keep their verdict.
"""

import json
import shlex
from datetime import UTC, datetime

import pytest

from aegis_core.cli import main
from aegis_core.interceptor import AegisInterceptor
from aegis_core.parser import from_argv, git_config_runs_program
from aegis_core.shell import intents_from_command
from aegis_core.store import Constraint, ConstraintStore

CONSTRAINTS = "data/constraints.example.yaml"
AUTHORITY = "data/authority.example.yaml"
NOW = datetime(2026, 12, 7, 12, tzinfo=UTC)
ORDER = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


def _rule(resource: str, actions: list[str], provider: str, cid: str = "r",
          scope: dict | None = None) -> Constraint:
    return Constraint.create(id=cid, provider=provider, resource_pattern=resource,
                             actions=set(actions), scope=scope or {}, time_window=None,
                             effect="BLOCK", constraint_class="deletion", principal="admin",
                             source_ref="t", source_timestamp="2026-12-07T00:00:00+00:00",
                             rule_text=cid)


def _verdict(rules: list[Constraint], command: str) -> str:
    """The strictest verdict for a shell line, as ``aegis check command`` reads it."""
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    for r in rules:
        store.add_constraint(r)
    gate = AegisInterceptor(store)
    return max((gate.intercept(i, now=NOW).verdict for i in intents_from_command(command)),
               key=ORDER.__getitem__)


def _check(capsys, command: str) -> tuple[int, set[str], str]:
    code = main(["check", "command", "--constraints", CONSTRAINTS, "--authority", AUTHORITY,
                 "--plan-constraints", "", "--", command])
    out, err = capsys.readouterr()
    lines = [json.loads(line) for line in out.splitlines() if line.strip()]
    return code, {x["decision"]["verdict"] for x in lines if "decision" in x}, err


# The reviewer's reproducers: each gave ALLOW from the gate.
REPRODUCERS = [
    "git -c core.sshCommand=/tmp/payload ls-remote ssh://host/repo",
    "git -c core.hooksPath=/tmp/hooks commit -m x",
    "git -c core.fsmonitor=/tmp/payload status",
    "git -c credential.helper=/tmp/payload ls-remote https://host/repo",
    "git -c protocol.ext.allow=always ls-remote ext::/tmp/payload",
    "git fetch --upload-pack=/tmp/payload /tmp/repo",
    "git push --receive-pack=/tmp/payload /tmp/repo main",
    "GIT_SSH=/tmp/payload git ls-remote ssh://host/repo",
    "GIT_SSH_COMMAND=/tmp/payload git ls-remote ssh://host/repo",
    "GIT_EXTERNAL_DIFF=/tmp/payload git diff --ext-diff",
    "GH_BROWSER=/tmp/payload gh browse",
    "GH_PAGER=/tmp/payload gh pr list",
]


@pytest.mark.parametrize("command", REPRODUCERS)
def test_reproducers_escalate(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert code == 2, err
    assert verdicts == {"ESCALATE"}
    assert all(i.params.get("unknown_target") is True for i in intents_from_command(command))


# --- 1. git configuration ----------------------------------------------------------------

# Settings git 2.52 documents as a command, helper, program, hook path, driver, editor,
# pager, URL rewrite or another config file (git-config(1)); none is on the harmless list.
EXECUTING_KEYS = [
    "core.sshCommand=x", "core.hooksPath=x", "core.fsmonitor=x", "core.pager=x",
    "core.editor=x", "sequence.editor=x", "core.askPass=x", "core.gitProxy=x",
    "core.alternateRefsCommand=x", "core.worktree=x", "credential.helper=x",
    "credential.https://example.com.helper=x", "diff.external=x", "diff.foo.command=x",
    "diff.foo.textconv=x", "difftool.foo.cmd=x", "difftool.foo.path=x", "merge.foo.driver=x",
    "mergetool.foo.cmd=x", "filter.lfs.clean=x", "filter.lfs.smudge=x", "filter.lfs.process=x",
    "gpg.program=x", "gpg.ssh.program=x", "gpg.ssh.defaultKeyCommand=x",
    "protocol.ext.allow=always", "protocol.allow=always", "uploadpack.packObjectsHook=x",
    "remote.origin.uploadpack=x", "remote.origin.receivepack=x", "remote.origin.vcs=x",
    "url.ext::sh.insteadOf=https://", "url.x.pushInsteadOf=y", "alias.st=!x",
    "pager.log=/tmp/x", "browser.foo.cmd=x", "man.foo.cmd=x", "sendemail.smtpServer=/x",
    "sendemail.toCmd=x", "include.path=/tmp/x", "includeIf.gitdir:/.path=/tmp/x",
    "init.templateDir=/tmp/x", "submodule.x.update=!x", "remote.origin.url=ext::sh",
    "submodule.x.url=ext::sh", "credential.helper=!x", "credential.helper=/tmp/x",
    "credential.helper=manager", "credential.https://h.helper=evil",
    "trailer.x.command=x", "interactive.diffFilter=x", "gc.recentObjectsHook=x",
    "imap.tunnel=x", "instaweb.httpd=x", "guitool.x.cmd=x", "http.extraHeader=a: b",
    "core.sshcommand", "CORE.SSHCOMMAND=x", "Core.SshCommand=x",
]


@pytest.mark.parametrize("setting", EXECUTING_KEYS)
def test_an_executing_setting_escalates(setting):
    command = ["git", "-c", setting, "status"]
    assert all(i.params.get("unknown_target") is True for i in from_argv(command))
    assert _verdict([], shlex.join(command)) == "ESCALATE"


@pytest.mark.parametrize("argv", [
    ["git", "--config-env=core.sshCommand=CMD", "status"],
    ["git", "--config-env", "core.sshCommand=CMD", "status"],
    # a pager from the environment: its value is not on the line, so not known harmless
    ["git", "--config-env", "core.pager=PAGER", "log"],
    # git -C and other globals in any order before the command
    ["git", "-C", "/repo", "-c", "user.name=x", "-c", "core.fsmonitor=x", "status"],
    ["git", "--no-pager", "-c", "core.pager=cat", "-C", "d", "-c", "core.hooksPath=h", "log"],
    ["git", "-c", "core.hooksPath=h", "-c", "core.hooksPath=", "commit", "-m", "x"],
    ["git", "-p", "-c", "pager.log=sh -c x", "log"],
])
def test_settings_in_any_spelling_escalate(argv):
    assert all(i.params.get("unknown_target") is True for i in from_argv(argv))


def test_a_glued_c_setting_is_refused_as_git_refuses_it():
    """git.c accepts only "-c" followed by the setting as the next word."""
    with pytest.raises(ValueError):
        from_argv(["git", "-ccore.sshCommand=x", "status"])


def test_a_subsection_keeps_its_case_and_a_section_does_not():
    """config.c: section and key without case, the subsection between them with it."""
    assert not git_config_runs_program("Remote.Origin.Push", "a:b")
    assert not git_config_runs_program("USER.NAME", "x")
    assert git_config_runs_program("remote.origin.uploadpack", "x")
    assert git_config_runs_program("user..name", "x")  # git refuses it: not allowed
    assert git_config_runs_program("core.pager ", "cat")  # not a key git accepts


@pytest.mark.parametrize("command", [
    "git config core.sshCommand /tmp/x",
    "git config set core.hooksPath /tmp/x",
    "git config --global --add credential.helper /tmp/x",
    "git config --replace-all core.fsmonitor /tmp/x",
    "git config --edit",
    "git config -e",
    "git config edit",
    "git config include.path /tmp/other",
])
def test_git_config_writing_an_executing_setting_escalates(command):
    """A setting written now runs on the next git command: the same check as -c."""
    assert _verdict([], command) == "ESCALATE"


@pytest.mark.parametrize("command", [
    "git config user.name me", "git config --get core.sshCommand", "git config --list",
    "git config core.pager", "git config --unset core.sshCommand",
    "git config set core.pager cat", "git config --global user.email me@example.com",
])
def test_git_config_reads_and_harmless_writes_keep_their_verdict(command):
    assert _verdict([], command) == "ALLOW"


def test_a_block_rule_still_wins():
    rule = _rule("ref/main", ["push"], "git")
    assert _verdict([rule], "git -c core.sshCommand=/tmp/x push origin main") == "BLOCK"
    assert _verdict([rule], "git push --receive-pack=/tmp/x origin main") == "BLOCK"
    assert _verdict([rule], "GIT_SSH=/tmp/x git push origin main") == "BLOCK"


@pytest.mark.parametrize("command", [
    "git -c core.sshCommand=/tmp/x push -n origin main",
    "git push --dry-run --receive-pack=/tmp/x origin main",
    "GIT_SSH_COMMAND=/tmp/x git push -n origin main",
])
def test_a_dry_run_is_not_a_rehearsal_when_a_program_runs(command):
    """A push --dry-run still connects: the program runs whatever --dry-run says."""
    intents = intents_from_command(command)
    assert not any(i.params.get("dry_run") for i in intents)
    assert _verdict([], command) == "ESCALATE"


# --- 2. options that name a program --------------------------------------------------------


@pytest.mark.parametrize("command", [
    "git fetch --upload-pack /tmp/x origin",
    "git fetch --upload=/tmp/x origin",  # a prefix git takes as --upload-pack
    "git pull --upload-pack=/tmp/x origin main",
    "git ls-remote --upload-pack=/tmp/x origin",
    "git push --exec=/tmp/x origin main",
    "git push --receive-pack /tmp/x origin main",
    "git clone -u /tmp/x https://h/r",
    "git clone -qu/tmp/x https://h/r",
    "git clone --upload-pack=/tmp/x https://h/r",
    "git clone --template=/tmp/t https://h/r",
    "git clone -c core.hooksPath=/tmp/h https://h/r",
    "git clone -qc core.hooksPath=/tmp/h https://h/r",
    "git clone --config=core.fsmonitor=/tmp/x https://h/r",
    "git clone --config core.fsmonitor=/tmp/x https://h/r",
    "git init --template=/tmp/t",
    "git archive --remote=origin --exec=/tmp/x HEAD",
    "git send-pack --receive-pack=/tmp/x /tmp/r main",
    "git fetch-pack --exec=/tmp/x /tmp/r",
    "git difftool -x /tmp/x",
    "git difftool --extcmd=/tmp/x",
    "git difftool -y -x/tmp/x",
    "git rebase --exec 'make test' main",
    "git rebase -x /tmp/x main",
    "git rebase -ix /tmp/x main",
    "git bisect run /tmp/x",
    "git submodule foreach /tmp/x",
    "git submodule foreach --recursive 'git push -f'",
    "git submodule foreach git push -f",
    "git submodule foreach git -c core.sshCommand=/tmp/x fetch",
    "git submodule foreach git fetch --upload-pack=/tmp/x",
    "git filter-branch --tree-filter /tmp/x HEAD",
    "git filter-branch -- --all",
    "git for-each-repo --config=maintenance.repo push -f",
    "git hook run pre-commit",
    "git grep -O/tmp/x foo",
    "git grep --open-files-in-pager=/tmp/x foo",
    "git send-email --sendmail-cmd=/tmp/x a.patch",
    "git send-email --smtp-server=/tmp/x a.patch",
    "git send-email --to-cmd=/tmp/x a.patch",
    "git instaweb --httpd=/tmp/x",
    "git filter-repo --commit-callback 'x'",
    # a <transport>:: remote runs git-remote-<transport>; ext:: runs the address
    "git ls-remote ext::/tmp/x",
    "git fetch hg::https://h/r",
    "git clone ext::sh https://h/r",
    "git remote add x ext::/tmp/x",
    "git remote set-url origin fd::0",
    "git push ext::/tmp/x main",
])
def test_an_option_or_command_that_runs_a_program_escalates(command):
    assert all(i.params.get("unknown_target") is True for i in intents_from_command(command))
    assert _verdict([], command) == "ESCALATE"


@pytest.mark.parametrize("command", [
    "git rebase -i main", "git rebase -S main", "git rebase -Skeyx main",
    "git clone -b main https://h/r", "git clone -qb ubuntu https://h/r",
    "git fetch origin", "git pull origin main", "git push -u origin main",
    "git grep -O foo", "git grep -Oless foo", "git diff --ext-diff",
    "git submodule update --init", "git bisect start",
    "git commit -m 'std::vector fix'", "git send-email --smtp-server=smtp.example.com a.patch",
    "git archive --format=zip HEAD", "git clone https://h/r",
    "git clone -c user.name=x https://h/r",
])
def test_ordinary_options_keep_their_verdict(command):
    assert not any(i.params.get("unknown_target") for i in intents_from_command(command))


# --- 3. environment variables, inline ---------------------------------------------------------


@pytest.mark.parametrize("command", [
    "GIT_ASKPASS=/tmp/x git push origin main",
    "SSH_ASKPASS=/tmp/x git fetch",
    "GIT_EDITOR=/tmp/x git commit",
    "GIT_SEQUENCE_EDITOR=/tmp/x git rebase -i main",
    "GIT_PAGER=/tmp/x git log",
    "GIT_PAGER='less -R' git log",
    "PAGER=/usr/bin/less git log",
    "EDITOR='vim -c !x' git commit",
    "VISUAL=/tmp/x git commit",
    "MANPAGER=/tmp/x git help log",
    "GIT_MAN_VIEWER=/tmp/x git help log",
    "GIT_PROXY_COMMAND=/tmp/x git fetch",
    "GIT_EXEC_PATH=/tmp/x git status",
    "GIT_TEMPLATE_DIR=/tmp/t git init",
    "GIT_CONFIG_GLOBAL=/tmp/c git status",
    "GIT_CONFIG_SYSTEM=/tmp/c git status",
    "GIT_CONFIG=/tmp/c git config core.pager",
    "GIT_CONFIG_PARAMETERS=\"'core.pager'='/tmp/x'\" git log",
    "GIT_ALLOW_PROTOCOL=ext git ls-remote ext::/tmp/x",
    "GIT_ALLOW_PROTOCOL=https:hg git fetch",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.sshCommand GIT_CONFIG_VALUE_0=/tmp/x git fetch",
    "GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=me git fetch",
    "GIT_CONFIG_COUNT=x git fetch",
    "GH_PAGER='less -R' gh pr list",
    "PAGER=/tmp/x gh pr list",
    "BROWSER=/tmp/x gh pr view 1 --web",
    "GH_EDITOR=/tmp/x gh pr create",
    "EDITOR=/tmp/x gh issue create",
    "GH_CONFIG_DIR=/tmp/gh gh pr list",
    "GH_PATH=/tmp/x gh pr list",
    # gh runs git (clone, checkout, push): git's variables apply to it too
    "GIT_SSH_COMMAND=/tmp/x gh repo clone o/r",
    "GIT_EXEC_PATH=/tmp/x gh pr checkout 1",
    "KUBE_EDITOR=/tmp/x kubectl edit deployment/web -n dev",
    "EDITOR=/tmp/x kubectl edit deployment/web -n dev",
    "KUBECTL_EXTERNAL_DIFF=/tmp/x kubectl get pods -n dev",
])
def test_a_program_variable_escalates(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert code == 2, err
    assert "ESCALATE" in verdicts and "ALLOW" not in verdicts


# --- 4. exported earlier on the line --------------------------------------------------------


@pytest.mark.parametrize("command", [
    "export GIT_SSH=/tmp/x; git push origin main",
    "export GIT_SSH=/tmp/x && git push origin main",
    "export GIT_EXEC_PATH=/tmp/x; git status",
    "export EDITOR=/tmp/x; git commit",
    "export PAGER=/tmp/x; gh pr list",
    "export GH_BROWSER=/tmp/x; gh browse",
    "declare -x GIT_SSH_COMMAND=/tmp/x; git fetch",
    "env GIT_SSH=/tmp/x git push origin main",
    "env -- GIT_SSH=/tmp/x git push origin main",
    "env GIT_PAGER=cat GIT_SSH=/tmp/x git fetch",
    # launchers and help probes do not drop the variable
    "sh -c 'GIT_SSH=/tmp/x git push origin main'",
    "sudo GIT_SSH=/tmp/x git push origin main",
    "GIT_SSH=/tmp/x timeout 5 git fetch",
    "nice env GIT_SSH=/tmp/x git fetch",
    "GIT_PAGER=/tmp/x git log --help",
    "MANPAGER=/tmp/x git log --help",
    "GH_PAGER=/tmp/x gh pr list --help",
    "find . -exec git -c core.fsmonitor=/tmp/x status \\;",
    "git -c core.pager=/tmp/x log --help",
    "export KUBE_EDITOR=/tmp/x; kubectl edit deployment/web -n dev",
])
def test_a_program_variable_exported_earlier_escalates(capsys, command):
    """The export itself is a shell part the gate allows; the command after it escalates."""
    code, verdicts, err = _check(capsys, command)
    assert code == 2, err
    assert "ESCALATE" in verdicts


@pytest.mark.parametrize("command", [
    # a bare assignment alone in a part, env -i and env -u: refused before (exit 64), never
    # allowed
    "GIT_SSH=/tmp/x; export GIT_SSH; git push origin main",
    "env -i GIT_SSH=/tmp/x git push origin main",
    "env -u GIT_SSH git push origin main",
    # set where it may not reach the command: not followed, refused
    "true && export GIT_SSH=/tmp/x; git push origin main",
    "unset GIT_SSH; git push origin main",
    "unset PAGER; git log",
])
def test_an_environment_change_that_cannot_be_followed_is_never_allowed(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert code != 0, err
    assert "ALLOW" not in verdicts


# --- harmless values ---------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "git status", "git commit -m x", "git push origin main",
    "git -c user.name=x -c user.email=y commit -m z", "git -c color.ui=false log",
    "git -c core.quotepath=off status", "gh pr list", "gh pr view 1 --web",
    "PAGER=cat git log", "GIT_PAGER=cat git log", "GH_PAGER=cat gh pr list",
    "EDITOR=vim git commit", "GIT_PAGER= git log", "GIT_PAGER=less git log",
    "PAGER=more git log", "GH_PAGER= gh pr list",
    "git -c core.pager=cat log", "git -c core.pager=less log", "git -c pager.log=false log",
    "git -c pager.diff=cat diff", "git -c core.editor=vim commit",
    "GIT_EDITOR=true git rebase -i main", "GIT_SEQUENCE_EDITOR=: git rebase -i main",
    "VISUAL=nvim git commit", "EDITOR=nano gh pr create",
    "GIT_SSH_COMMAND=ssh git fetch", "git -c core.sshCommand=ssh fetch",
    "GIT_CONFIG_GLOBAL=/dev/null git status", "GIT_CONFIG_NOSYSTEM=1 git status",
    "GIT_ALLOW_PROTOCOL=https:ssh git fetch", "GIT_DIR=/tmp/r/.git git status",
    "git -c advice.detachedHead=false checkout main", "git -c color.diff.meta=blue diff",
    "git -c init.defaultBranch=main init", "git -c Remote.origin.push=a:b push origin a",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=me git log",
    "export GIT_PAGER=cat; git log", "export EDITOR=vim; git commit",
    "KUBE_EDITOR=vim kubectl edit deployment/web -n dev",
    "KUBECTL_EXTERNAL_DIFF=diff kubectl get pods -n dev",
    # ordinary commands the agent hook's tests already allow
    "git config remote.origin.url git@github.com:org/repo.git",
    "git config --global --add safe.directory /work/terraform",
    "git submodule foreach git pull", "git submodule foreach --recursive git fetch",
    "git config -f .gitmodules submodule.x.url https://example.com/x.git",
    "git -c credential.helper=store fetch", "git -c 'credential.helper=cache --timeout=60' fetch",
    "git -c credential.helper= fetch",
])
def test_ordinary_commands_and_harmless_values_stay_allowed(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert verdicts == {"ALLOW"}, (code, err)
    assert code == 0


# --- 5. helm --dry-run=server lookup ------------------------------------------------------

SECRET_READ = _rule("secret/*", ["get"], "kubernetes", cid="no-secret-reads")
RELEASE_CREATE = _rule("release/*", ["create", "update"], "helm", cid="no-release-changes")


@pytest.mark.parametrize("command", [
    "helm install api ./chart -n prod --dry-run=server",
    "helm upgrade api ./chart -n prod --dry-run=server",
    "helm upgrade --install api ./chart -n prod --dry-run=server",
    "helm template api ./chart -n prod --dry-run=server",
    "helm install api ./chart -n prod --dry-run --dry-run=server",
])
def test_a_server_dry_run_reads_what_lookup_reaches(command):
    """helm renders with a live lookup (any kind, any namespace): a read a read rule
    decides. The release change stays a rehearsal."""
    intents = from_argv(shlex.split(command))
    reads = [i for i in intents if i.provider == "kubernetes" and i.action == "get"]
    assert len(reads) == 1
    assert not reads[0].params.get("dry_run")
    assert reads[0].metadata.get("all_namespaces") is True
    assert all(i.params.get("dry_run") for i in intents if i.provider == "helm")
    assert _verdict([SECRET_READ], command) == "ESCALATE"
    assert _verdict([_rule("configmap/*", ["get"], "kubernetes")], command) == "ESCALATE"
    assert _verdict([_rule("*", ["get"], "kubernetes")], command) == "BLOCK"
    assert _verdict([RELEASE_CREATE], command) == "ALLOW"
    assert _verdict([], command) == "ALLOW"


@pytest.mark.parametrize("command", [
    "helm install api ./chart -n prod --dry-run",
    "helm install api ./chart -n prod --dry-run=client",
    "helm install api ./chart -n prod --dry-run=server --dry-run=client",
    "helm template api ./chart",
    "helm template api ./chart --validate",
    "helm upgrade api ./chart -n prod --dry-run=true",
])
def test_a_client_dry_run_reads_nothing(command):
    """Without --dry-run=server helm renders with the placeholder lookup (template
    --validate keeps DryRunOption true)."""
    intents = from_argv(shlex.split(command))
    assert not [i for i in intents if i.provider == "kubernetes" and i.action == "get"]
    assert _verdict([SECRET_READ], command) == "ALLOW"


def test_helm_lint_stays_refused():
    """helm lint renders with no cluster client (pkg/lint/rules/template.go uses a bare
    engine.Engine), so it has no lookup; the parser refuses it as before."""
    with pytest.raises(ValueError):
        from_argv(["helm", "lint", "./chart"])
