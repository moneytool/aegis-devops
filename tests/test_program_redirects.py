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
from aegis_core.shell import ShellRejected, intents_from_command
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
    "url.ext::sh.insteadOf=https://", "url.ext::x.pushInsteadOf=y", "alias.st=!x",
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
    # a pager option beside a pattern given with -e still asks
    "git grep -e foo -O/tmp/x",
    "git grep -e -Option -O/tmp/x",
    "git grep -O/tmp/x -e -Option",
    "git grep -ie foo --open-files-in-pager=/tmp/x",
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
    # the word after -e (or glued to it) is the search pattern, whatever it looks like
    "git grep -e -Option", "git grep -e-Option", "git grep -ie -Option",
    "git grep -e -O/tmp/x", "git grep -e --open-files-in-pager=/tmp/x",
    "git grep -f -O/tmp/x", "git grep -C -O/tmp/x foo", "git grep -m -O/tmp/x foo",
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
    # helm 4.3 turns template --validate into a server dry run (pkg/cmd/template.go); the
    # line does not say which helm runs
    "helm template api ./chart -n prod --validate",
    # the last --dry-run is the mode; a value flag takes the next word whatever it is
    "helm install api ./chart -n prod --dry-run=server --description --dry-run=client",
    "helm upgrade api ./chart -n prod --dry-run=server --description --dry-run=client",
    "helm template api ./chart -n prod --dry-run=server --description --dry-run=client",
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
    "helm install api ./chart -n prod",
    "helm upgrade api ./chart -n prod",
    "helm upgrade --install api ./chart -n prod",
    "helm upgrade api ./chart -n prod --install --atomic --wait",
    "helm install ./chart --generate-name -n prod",
    # none and false run for real, and the last --dry-run decides
    "helm install api ./chart -n prod --dry-run=none",
    "helm upgrade api ./chart -n prod --dry-run=false",
    "helm install api ./chart -n prod --dry-run=client --dry-run=none",
])
def test_a_real_install_or_upgrade_reads_what_lookup_reaches(command):
    """A real install or upgrade renders with the live lookup too: the same read as a server
    dry run, and the release change is real."""
    intents = from_argv(shlex.split(command))
    reads = [i for i in intents if i.provider == "kubernetes" and i.action == "get"]
    assert len(reads) == 1
    assert reads[0].resource == "*/*"
    assert reads[0].params["helm_lookup"] is True
    assert not reads[0].params.get("dry_run")
    assert reads[0].metadata.get("all_namespaces") is True
    assert not any(i.params.get("dry_run") for i in intents if i.provider == "helm")
    assert _verdict([SECRET_READ], command) == "ESCALATE"
    assert _verdict([_rule("configmap/*", ["get"], "kubernetes")], command) == "ESCALATE"
    assert _verdict([_rule("*", ["get"], "kubernetes")], command) == "BLOCK"
    assert _verdict([RELEASE_CREATE], command) == "BLOCK"
    assert _verdict([], command) == "ALLOW"


@pytest.mark.parametrize("command", [
    "helm rollback api 1 -n prod", "helm uninstall api -n prod", "helm status api -n prod",
    "helm get values api -n prod", "helm history api -n prod", "helm list -n prod",
    "helm pull oci://r/chart",
])
def test_helm_commands_that_render_no_chart_read_nothing(command):
    """rollback uses the stored release's manifest; the others render nothing."""
    intents = from_argv(shlex.split(command))
    assert not [i for i in intents if i.params.get("helm_lookup")]


@pytest.mark.parametrize("command", [
    "helm install api ./chart -n prod --dry-run",
    "helm install api ./chart -n prod --dry-run=client",
    "helm install api ./chart -n prod --dry-run=server --dry-run=client",
    "helm template api ./chart",
    "helm template api ./chart --validate=false",
    "helm upgrade api ./chart -n prod --dry-run=true",
    "helm install api ./chart -n prod --dry-run=client --description --dry-run=server",
    "helm upgrade api ./chart -n prod --dry-run=client --description --dry-run=server",
])
def test_a_client_dry_run_reads_nothing(command):
    """Without --dry-run=server (or template --validate) helm renders with the placeholder
    lookup. A --dry-run=server that is another flag's value is not the mode."""
    intents = from_argv(shlex.split(command))
    assert not [i for i in intents if i.provider == "kubernetes" and i.action == "get"]
    assert _verdict([SECRET_READ], command) == "ALLOW"


def test_helm_lint_stays_refused():
    """helm lint renders with no cluster client (pkg/lint/rules/template.go uses a bare
    engine.Engine), so it has no lookup; the parser refuses it as before."""
    with pytest.raises(ValueError):
        from_argv(["helm", "lint", "./chart"])


# --- review round 1 -----------------------------------------------------------------------
# Every harmless value is compared whole; every decision comes from the parsed arguments.


@pytest.mark.parametrize("command", [
    # 1. credential.helper: git runs "git credential-<value> <op>" through the shell
    "git -c 'credential.helper=store ; /tmp/x' fetch https://host/private",
    "git -c 'credential.helper=store --file=/tmp/x' fetch",
    "git -c 'credential.helper=cache --timeout=1;x' fetch",
    "git -c 'credential.helper=osxkeychain|x' fetch",
    "git -c 'credential.https://h.helper=store x' fetch",
    "git config credential.helper 'store ; /tmp/x'",
    "git config set credential.helper 'cache && /tmp/x'",
    "git clone -c 'credential.helper=store;x' https://h/r",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.helper "
    "GIT_CONFIG_VALUE_0='store ; /tmp/x' git fetch",
    # the same whole-value rule on every other allowance
    "git -c 'core.pager=cat ; /tmp/x' log",
    "git -c 'core.pager=less /tmp/x' log",
    "git -c 'core.editor=vim -c x' commit",
    "git -c 'pager.log= true' log",
    "git -c 'pager.log=false;x' log",
    "GIT_PAGER='cat;x' git log",
    "GIT_EDITOR='true ; x' git commit",
    "GIT_SSH='ssh -i k' git fetch",
    "git grep '-Oless;x' foo",
    "KUBECTL_EXTERNAL_DIFF='diff -u' kubectl get pods -n dev",
    "GIT_CONFIG_COUNT=' 1' GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=x git log",
    # 2. git config: options that take a value consume it
    "git config set --comment --get core.sshCommand /tmp/x",
    "git config set --comment --unset core.sshCommand /tmp/x",
    "git config --comment --get core.sshCommand /tmp/x",
    "git config --comment=x core.sshCommand /tmp/x",
    "git config --comm x core.sshCommand /tmp/x",
    "git config --type bool core.sshCommand /tmp/x",
    "git config -t bool core.sshCommand /tmp/x",
    "git config --global set core.sshCommand /tmp/x",
    "git config core.sshCommand --get",
    "git config --frobnicate core.pager cat",
    "git config --get --add core.pager x",
    "git config -f ~/.bashrc user.name x",
    "git config --file=/tmp/x user.name x",
    # 3. moving keys
    "git config rename-section color core",
    "git config --rename-section color core",
    "git config rename-section user core",
    # 4. companion variables of an allowed pager or editor (or git's default ones)
    "EDITOR=vim VIMINIT='! /tmp/x' git commit",
    "PAGER=less LESSOPEN='|- /tmp/x %s' git log",
    "LESSOPEN='|/tmp/x %s' git log",
    "LESSCLOSE=/tmp/x git log",
    "LESSKEY_CONTENT=x git log",
    "LESS='--lesskey-src=/tmp/k' git log",
    "LESS=-k/tmp/k git log",
    "LESS='FRX -o/tmp/log' git log",
    "MORE='-n 5' git log",
    "EXINIT='!x' git commit",
    "MYVIMRC=/tmp/x git commit",
    "VIMRUNTIME=/tmp/x git commit",
    "NVIM_APPNAME=x git commit",
    "HOME=/tmp/x git log",
    "XDG_CONFIG_HOME=/tmp/x git log",
    "PATH=/tmp/x git log",
    "export VIMINIT='!x'; git commit",
    "env LESSOPEN='|x %s' git log",
    "sudo LESSOPEN='|x %s' git log",
    "VIMINIT='!x' gh pr create",
    "VIMINIT='!x' kubectl edit deployment/web -n dev",
    "EDITOR=emacs git commit",
    # 5. remote helpers: a transport may start with a digit; any scheme:// git does not have
    # built in runs git-remote-<scheme>
    "git ls-remote 1foo::host",
    "git ls-remote hg://host/repo",
    "git ls-remote HTTPS://host/repo",
    "git -c remote.origin.url=hg://host/repo fetch",
    "git -c remote.origin.pushurl=9x::y push origin main",
    "git -c submodule.x.url=svn://h/r submodule update",
    "git -c url.hg://h/.insteadOf=https://h/ fetch",
    "git -c url.1x::y.insteadOf=https:// fetch",
    "git clone --bundle-uri=hg://h/b https://h/r",
    "git submodule add hg://h/r sub",
    "git remote add o 1x::y",
    "git config remote.origin.url hg://h/r",
    # 8. sshCommand outside the strict form, TLS verification off, an unknown protocol
    "GIT_SSH_COMMAND='ssh -o ProxyCommand=/tmp/x' git fetch",
    "GIT_SSH_COMMAND='ssh -o StrictHostKeyChecking=no' git fetch",
    "GIT_SSH_COMMAND='ssh -F /tmp/cfg' git fetch",
    "GIT_SSH_COMMAND='ssh -i k;x' git fetch",
    "GIT_SSH_COMMAND='ssh -i $(x)' git fetch",
    "GIT_SSH_COMMAND='ssh  -i k' git fetch",
    "GIT_SSH_COMMAND='ssh -i -oProxyCommand=x' git fetch",
    "GIT_SSH_COMMAND='ssh -p 22x' git fetch",
    "GIT_SSH_COMMAND='ssh -i' git fetch",
    "git -c 'core.sshCommand=ssh -J jump' fetch",
    "git -c http.sslVerify=false fetch",
    "git -c protocol.version=3 fetch",
])
def test_round1_escalates(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert code == 2, (verdicts, err)
    assert "ESCALATE" in verdicts


# The reviewer's usability table and the allowances above in their exact form: each keeps
# the ordinary verdict.
@pytest.mark.parametrize("command", [
    "GIT_TERMINAL_PROMPT=0 git fetch",
    "GIT_PAGER=cat git log", "git -c core.pager=cat log",
    "git -c user.name=Agent commit -m x", "git -c commit.gpgsign=false commit -m x",
    "git -c protocol.version=2 fetch", "git -c protocol.version=0 fetch",
    "git -c protocol.version=1 fetch",
    "git -c http.sslVerify fetch", "git -c http.sslVerify=true fetch",
    "git -c core.autocrlf=false status", "git -c advice.detachedHead=false checkout main",
    "git -c init.defaultBranch=main init", "git -c gc.auto=0 fetch",
    "git -c fetch.prune=true fetch", "git -c pull.rebase=true pull",
    "git -c core.longpaths=true status", "git -c core.fileMode=false status",
    "git -c 'safe.directory=*' status", "git -c credential.helper= fetch",
    "LESS=FRX git log", "LESS=-FRX git log", "LESS=R git log", "MORE=-d git log",
    "GH_PROMPT_DISABLED=1 gh pr list", "GH_PAGER= gh pr list", "NO_COLOR=1 gh pr list",
    "GIT_SSH_COMMAND='ssh -i key -o IdentitiesOnly=yes' git fetch",
    "GIT_SSH_COMMAND='ssh -i ~/.ssh/deploy_key -p 2222 -o IdentitiesOnly=yes "
    "-o StrictHostKeyChecking=accept-new' git fetch",
    "GIT_SSH_COMMAND='ssh -o StrictHostKeyChecking=yes' git fetch",
    "git -c 'core.sshCommand=ssh -i key' fetch",
    "git -c credential.helper=store fetch", "git -c credential.helper=cache fetch",
    "git -c credential.helper=osxkeychain fetch",
    "git -c 'credential.helper=cache --timeout=3600' fetch",
    "git -c pager.log=FALSE log",
    "git ls-remote https://host/repo", "git ls-remote ssh://host/repo",
    "git ls-remote git@host:org/repo.git", "git ls-remote git+ssh://host/repo",
    "git ls-remote file:///tmp/repo", "git ls-remote /tmp/repo", "git ls-remote ../repo",
    "git -c url.https://github.com/.insteadOf=git@github.com: fetch",
    "git -c remote.origin.url=https://h/r fetch",
    "git config --get core.sshCommand", "git config get core.sshCommand",
    "git config --unset core.sshCommand", "git config unset core.sshCommand",
    "git config remove-section core", "git config --list --show-origin",
    "git config list", "git config set --comment agent user.name Agent",
    "git config --type=bool core.filemode false", "git config --global user.name Agent",
    "git config -f .gitmodules submodule.x.url https://example.com/x.git",
    "git config --worktree core.longpaths true",
    "EDITOR=nvim git commit", "EDITOR=nano git commit", "EDITOR=vi git commit",
    "helm template api ./chart", "helm install api ./chart -n prod --dry-run=client",
])
def test_round1_usability_rows_keep_their_verdict(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert verdicts == {"ALLOW"}, (code, err)


# --- review round 2 -----------------------------------------------------------------------
# The claim: a program, plugin, helper URL or program-selecting setting named on the checked
# command line for git, gh, kubectl or helm asks a human; process environment is covered by
# a named list that is not exhaustive.


@pytest.mark.parametrize("command", [
    # named environment: loaders, interpreters, crypto, man, nano's spell checker
    "LD_PRELOAD=/tmp/x git status", "LD_LIBRARY_PATH=/tmp/x kubectl get pods -n dev",
    "LD_AUDIT=/tmp/x git status", "DYLD_INSERT_LIBRARIES=/tmp/x gh pr list",
    "DYLD_LIBRARY_PATH=/tmp/x helm list -n dev", "DYLD_FRAMEWORK_PATH=/tmp/x git status",
    "DYLD_FALLBACK_LIBRARY_PATH=/tmp/x git status", "export LD_PRELOAD=/tmp/x; helm list",
    "env LD_PRELOAD=/tmp/x kubectl get pods -n dev", "sudo LD_PRELOAD=/tmp/x git status",
    "GIT_DIFFTOOL_EXTCMD=/tmp/x git difftool --no-prompt",
    "MERGE_TOOLS_DIR=/tmp git mergetool --tool=x",
    "PYTHONPATH=/tmp/x git p4 sync", "PYTHONSTARTUP=/tmp/x git status",
    "PYTHONHOME=/tmp/x git status", "PYTHONUSERBASE=/tmp/x git status",
    "PERL5OPT=-MX PERL5LIB=/tmp git send-email a.patch", "PERLLIB=/tmp git status",
    "OPENSSL_CONF=/tmp/x git fetch https://h/r", "OPENSSL_MODULES=/tmp/x git fetch https://h/r",
    "OPENSSL_ENGINES=/tmp/x git fetch", "GCONV_PATH=/tmp/x git log",
    "MANOPT=-P/tmp/x git help log", "MANPAGER=/tmp/x gh help",
    "EDITOR=nano SPELL=/tmp/x git commit",
    # empty PATH searches the current directory; empty HOME moves ~/.gitconfig
    "PATH= git status", "PATH= git fetch", "HOME= git log", "XDG_CONFIG_HOME= git log",
    "PATH= kubectl get pods -n dev", "HOME= helm list",
    # 3. merge strategies git runs as git-merge-<name>
    "git merge -s custom topic", "git merge --strategy=custom topic",
    "git merge --strategy custom topic", "git merge -scustom topic",
    "git merge -qs custom topic", "git rebase --strategy=custom main",
    "git rebase -s custom main", "git pull -s custom origin main",
    "git cherry-pick --strategy=custom abc", "git revert --strategy custom abc",
    # 4. gh forwards git flags to git clone
    "gh repo clone o/r -- -c core.sshCommand=/tmp/x",
    "gh repo clone o/r -- --template=/tmp/x", "gh repo clone o/r dir -- --upload-pack=/x",
    "gh gist clone 123 -- -c core.sshCommand=/tmp/x",
    "gh repo fork o/r --clone -- --template=/tmp/x",
    # 5. gh forwards ssh and scp flags
    "gh codespace ssh -c x -- -F /tmp/x", "gh codespace ssh -c x -- -o ProxyCommand=/tmp/x",
    "gh codespace ssh -c x -- -oProxyCommand=/tmp/x", "gh codespace ssh -c x -- -J h",
    "gh codespace cp --codespace=x -- -F /tmp/x a remote:b",
    "gh codespace cp --codespace=x -- -S /tmp/x a remote:b",
    # 6. gh configuration that names a program, and shell aliases
    "gh config set editor /tmp/x", "gh config set pager /tmp/x",
    "gh config set browser /tmp/x", "gh config set browser firefox",
    "gh config set editor /tmp/x --host github.com", "gh config set -h h.example pager x",
    "gh config set pager 'less -R'", "gh alias set co '!rm -rf x'",
    "gh alias set --shell co 'echo x'", "gh alias set -s co 'echo x'",
    "gh alias import aliases.yml",
    # 7. kubectl credential programs
    "kubectl config set-credentials x --exec-command=/tmp/x",
    "kubectl config set-credentials x --exec-arg=a", "kubectl config set-credentials x "
    "--auth-provider=oidc", "kubectl config set users.x.exec.command /tmp/x",
    "kubectl config set users.x.exec.args a", "kubectl config set users.x.auth-provider.name x",
    "kubectl config set users.x.exec /tmp/x",
    # 8. kustomize plugins and helm
    "kubectl kustomize /tmp/c --enable-helm",
    "kubectl kustomize /tmp/c --enable-helm --helm-command /tmp/x",
    "kubectl kustomize /tmp/c --helm-command=/tmp/x",
    "kubectl kustomize /tmp/c --enable-alpha-plugins",
    # 9. helm post-renderers
    "helm template api ./chart --post-renderer /tmp/x",
    "helm install api ./chart -n dev --dry-run=client --post-renderer /tmp/x",
    "helm upgrade api ./chart -n dev --post-renderer=x --post-renderer-args a",
    # 10. helm downloader plugins and plugin directories
    "helm pull x://chart", "helm repo add r x://h/r", "helm install api x://c -n dev",
    "helm template api ./chart -f x://h/values.yaml",
    "helm template api ./chart --values=x://h/values.yaml",
    "helm template api ./chart --set-file=x=x://h/value",
    "HELM_PLUGINS=/tmp/x helm list", "HELM_DATA_HOME=/tmp/x helm list",
    "XDG_DATA_HOME=/tmp/x helm list",
    # 11. an empty transport is a helper too (git-remote-)
    "git ls-remote ::host", "git -c remote.origin.url=::host fetch",
    "git -c url.::host.insteadOf=https:// fetch", "git clone ::host",
    "git submodule add ::host sub",
    # 16. near values of the newly allowed keys
    "git -c core.preloadindex=maybe status", "git -c fetch.parallel=4x fetch",
    "git -c http.version=HTTP/3 fetch", "git -c 'http.postBuffer=1;x' fetch",
])
def test_round2_escalates(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert code == 2, (verdicts, err)
    assert "ESCALATE" in verdicts


@pytest.mark.parametrize("command", [
    # shipped merge strategies
    "git merge -s ort topic", "git merge -s recursive topic", "git merge -s resolve topic",
    "git merge -s octopus a b", "git merge -s ours topic", "git merge -s subtree topic",
    "git merge -Xtheirs topic", "git merge -X ours topic", "git rebase -s ort main",
    "git pull -s recursive origin main", "git cherry-pick --strategy=ort abc",
    "git merge -m 'use -s custom later' topic", "git cherry-pick -s abc",
    # gh forwarding with ordinary flags
    "gh repo clone o/r -- --depth=1", "gh repo clone o/r dir -- --branch main",
    "gh gist clone 123", "gh repo fork o/r --clone",
    "gh codespace ssh -c x", "gh codespace ssh -c x -- -i key -p 2222",
    "gh codespace ssh -c x -- -o IdentitiesOnly=yes", "gh codespace ssh -c x ls",
    "gh config set editor vim", "gh config set pager cat",
    "gh config set git_protocol ssh", "gh codespace cp --codespace=x -- -P 2222 a remote:b",
    "gh config get editor", "gh alias set co 'pr checkout'",
    "gh extension install o/gh-x",
    # kubectl config without programs
    "kubectl config set-credentials x --token=t",
    "kubectl config set users.x.token t", "kubectl config set clusters.c.server https://h",
    "kubectl kustomize /tmp/c",
    # helm
    "helm pull oci://r/c", "helm repo add r https://h/r", "helm install api oci://r/c -n dev",
    "helm template api ./chart -f values.yaml", "helm template api ./chart -f https://h/v.yaml",
    "helm template api ./chart --set-file x=file.txt",
    "helm template api file:///tmp/chart",
    # 15. --no-<value option>
    "git config get --no-type user.name", "git config --no-type --get user.name",
    "git config set --no-type user.name Agent", "git config --no-comment user.name Agent",
    # 16. everyday keys with exact values
    "git -c core.preloadindex=false status", "git -c core.preloadindex status",
    "git -c fetch.parallel=4 fetch", "git -c http.version=HTTP/1.1 fetch",
    "git -c http.version=HTTP/2 fetch", "git -c submodule.fetchJobs=8 fetch",
    "git -c merge.ff=only merge topic", "git -c fetch.pruneTags=true fetch",
    "git -c http.postBuffer=524288000 push origin main", "git -c http.postBuffer=500m fetch",
    "git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 fetch",
    "git -c credential.interactive=never fetch", "git -c credential.interactive=false fetch",
    "git -c feature.manyFiles=true status", "git -c maintenance.auto=false fetch",
    # 17. a companion of a program that is not reached
    "GIT_PAGER=cat LESSOPEN=/tmp/x git log", "GIT_PAGER= LESS=-k/tmp/k git log",
    "LESSOPEN=/tmp/x git --no-pager log", "GH_PAGER=cat LESSOPEN=/tmp/x gh pr list",
    "GIT_EDITOR=true VIMINIT=x git commit", "GIT_EDITOR=: SPELL=/tmp/x git commit",
    "VIMINIT=x kubectl get pods -n dev", "LESSOPEN=x kubectl get pods -n dev",
    "XDG_DATA_HOME=/home/agent/.local/share kubectl get pods -n dev",
    "VIMINIT=x helm list", "KUBE_EDITOR=true VIMINIT=x kubectl edit deployment/web -n dev",
    # 18. a clone directory or a remote name is not a URL
    "git clone https://h/r hg::directory", "git clone -b main https://h/r 1x::dir",
    "git submodule add https://h/r x::path", "git remote add x::name https://h/r",
    # remove-section writes nothing that runs
    "git config remove-section core", "git config --remove-section alias",
])
def test_round2_keeps_its_verdict(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert verdicts == {"ALLOW"}, (code, verdicts, err)


@pytest.mark.parametrize("command", [
    "VIMINIT=x git commit", "LESSOPEN=x git log", "VIMINIT=x kubectl edit deployment/web -n d",
    "GIT_EDITOR=true GIT_SEQUENCE_EDITOR=vim VIMINIT=x git rebase -i main",
    "GIT_EDITOR=vim VIMINIT=x git commit", "GIT_PAGER=less LESSOPEN=x git log",
    "GIT_PAGER=cat LESSOPEN=x git help log", "GIT_PAGER=cat LESSOPEN=x git log --help",
    "GH_PAGER=less LESSOPEN=x gh pr list", "LESSOPEN=x gh pr list",
    "HOME=/home/agent git status", "XDG_CONFIG_HOME=/home/agent/.config gh pr list",
    "PATH=/usr/bin git status", "HOME=/home/agent kubectl get pods -n dev",
    "PATH=/usr/bin helm list", "XDG_DATA_HOME=/home/agent/.local/share git log",
])
def test_round2_a_reachable_companion_still_escalates(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert code == 2, (verdicts, err)


def test_round2_gh_config_empty_values_are_harmless():
    """The shell reader refuses an empty word (exit 64), so this is the parser's view:
    an empty pager or browser runs nothing."""
    from aegis_core.parser import gh_program_reasons
    assert gh_program_reasons(["gh", "config", "set", "pager", ""]) == []
    assert gh_program_reasons(["gh", "config", "set", "browser", ""]) == []
    assert gh_program_reasons(["gh", "config", "set", "browser", "x"]) != []


# --- review round 3 -----------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    # B1: remote add --mirror takes an attached value only
    "git remote add -f --mirror origin x::host",
    "git remote add --mirror origin x::host",
    "git remote add --mirror=fetch origin x::host",
    "git remote add -f --tags origin x::host",
    "git remote add --no-tags origin x::host",
    "git submodule add --progress x::host path",
    "git submodule add --dissociate x::host path",
    "git clone --recurse-submodules x::host dir",
    "git clone --recurse-submodules=sub x::host dir",
    "git clone --mirror x::host dir",
    "git clone -4 x::host dir",
    # B2: the last of -p/--paginate and -P/--no-pager wins
    "LESSOPEN=/tmp/x git --no-pager --paginate log",
    "LESSOPEN=/tmp/x git -P -p log",
    "LESSOPEN=/tmp/x git --no-pager -C d --paginate log",
    "LESSOPEN=/tmp/x git -C -P log",
    # B3: a string-valued credential flag asks for any value
    "kubectl config set-credentials x --exec-command=false",
    "kubectl config set-credentials x --exec-arg=false",
    "kubectl config set-credentials x --exec-interactive-mode=Never",
    "kubectl config set-credentials x --auth-provider=false",
    "kubectl config set-credentials x --exec-provide-cluster-info",
    # B5: the property path under users.<name>
    "kubectl config set users.a.b.exec.command /tmp/x",
    "kubectl config set users.exec.exec.command /tmp/x",
    "kubectl config set users.x.auth-provider.name oidc",
    "kubectl config set --kubeconfig f users.x.exec.command /tmp/x",
    "kubectl config set --set-raw-bytes users.x.exec.command /tmp/x",
    # B6: a scheme as net/url reads it, with or without //
    "helm template api ./chart -f x:h/values.yaml",
    "helm template api ./chart --set-file a=x:h/a",
    "helm template api ./chart --set-file a=f.txt,b=x:h/b",
    "helm template api ./chart -f X+y.z:v",
    "helm template api ./chart -f C:/values.yaml",
    "helm install api x:c -n dev", "helm repo add r x:h/r",
    "helm install api ./c --repo x:h/r -n dev",
    # follow-up: difftool and mergetool name a tool
    "git difftool --tool=meld", "git mergetool --tool=meld", "git difftool -t meld",
    "git mergetool -t meld", "git mergetool -tmeld", "git difftool -y -tmeld",
    "git difftool --extcmd=diff", "git difftool -x diff",
])
def test_round3_escalates(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert code == 2, (verdicts, err)
    assert "ESCALATE" in verdicts


@pytest.mark.parametrize("command", [
    "git remote add -f --mirror origin https://h/r",
    "git remote add --mirror=push x::name https://h/r",
    "git submodule add --progress https://h/r x::path",
    "git clone --recurse-submodules https://h/r hg::dir",
    "LESSOPEN=/tmp/x git -p -P log", "LESSOPEN=/tmp/x git --paginate --no-pager log",
    "kubectl config set-credentials x --exec-provide-cluster-info=false",
    "kubectl config set-credentials x --token=false",
    "gh config set -hgithub.com git_protocol ssh", "gh config set -hgithub.com pager cat",
    "gh config set -h=github.com pager cat", "gh config set --host=github.com pager cat",
    "gh alias set -s=false co 'pr checkout'",
    "kubectl config set contexts.dev.context.namespace exec",
    "kubectl config set clusters.exec.server https://h",
    "kubectl config set users.exec.token t",
    "kubectl config set users.x.token exec",
    "helm template api ./chart -f dir/a:b.yaml", "helm template api ./chart -f ./x:y.yaml",
    "helm template api ./chart --set-file a=dir/x:y", "helm template api ./chart -f 1x:y",
    "helm template api ./chart -f https://h/v.yaml", "helm template api ./chart -f FILE:v",
    "git difftool", "git mergetool", "git difftool --tool-help", "git mergetool --tool-help",
    "git difftool -y", "git difftool --gui", "git difftool --dir-diff",
])
def test_round3_keeps_its_verdict(capsys, command):
    code, verdicts, err = _check(capsys, command)
    assert verdicts == {"ALLOW"}, (code, verdicts, err)


# --- environment allowlist for git, gh, kubectl and helm --------------------------------
# A variable set on the checked line asks unless it is on the tool's allowlist or checked by
# value. Other tools keep the named list.

from aegis_core import shell as _shell  # noqa: E402

TOOL_COMMANDS = {
    "git": "git status",
    "gh": "gh pr list",
    "kubectl": "kubectl get pods -n dev",
    "helm": "helm list -n dev",
}
# every way the parser sees a variable set for the command
FORMS = [
    "{var}=x {cmd}",
    "env {var}=x {cmd}",
    "env -- {var}=x {cmd}",
    "sudo {var}=x {cmd}",
    "{var}=x timeout 5 {cmd}",
    "nice env {var}=x {cmd}",
    "sh -c '{var}=x {cmd}'",
    "export {var}=x; {cmd}",
    "export {var}=x && {cmd}",
    "export {var}; {cmd}",
    "declare -x {var}=x; {cmd}",
    "typeset -gx {var}=x; {cmd}",
    "export -f {var}; {cmd}",
    "true && export {var}=x; {cmd}",
    "export A=1 {var}=x; {cmd}",
]


def _unknown(command: str) -> bool:
    return any(i.params.get("unknown_target") for i in intents_from_command(command))


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("var", ["AEGIS_TEST_UNKNOWN", "SSH_AUTH_SOCK"])
def test_a_variable_off_the_allowlist_asks(tool, form, var):
    command = form.format(var=var, cmd=TOOL_COMMANDS[tool])
    assert _unknown(command), command
    assert _verdict([], command) == "ESCALATE"


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", FORMS[:9] + ["declare -x {var}=x; {cmd}"])
def test_a_watched_variable_off_the_allowlist_asks(tool, form):
    """AWS_PROFILE picks a profile whose credential_process is a program. A watched name is
    followed by value where it is set (an export where it may not reach the command, or of a
    function, is refused as before)."""
    command = form.format(var="AWS_PROFILE", cmd=TOOL_COMMANDS[tool])
    assert _unknown(command), command


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", ["{var}=1 {cmd}", "env {var}=1 {cmd}",
                                  "export {var}=1; {cmd}"])
def test_the_bare_command_and_a_listed_name_keep_their_verdict(tool, form):
    command = form.format(var="LC_ALL", cmd=TOOL_COMMANDS[tool])
    assert not _unknown(TOOL_COMMANDS[tool])
    assert not _unknown(command), command
    assert _verdict([], command) == "ALLOW"


# a value a name takes without being refused by the parser for other reasons
_VALUES = {"GH_REPO": "o/r", "HELM_NAMESPACE": "dev", "KUBECONFIG": "/tmp/k",
           "HELM_KUBECONTEXT": "dev", "HELM_DRIVER": "secret"}


@pytest.mark.parametrize("tool, name", sorted(
    (tool, name) for tool, (_provider, names) in _shell._ENV_ALLOWLIST.items()
    for name in names))
def test_each_allowlisted_name_keeps_its_verdict(tool, name):
    command = f"{name}={_VALUES.get(name, '1')} {TOOL_COMMANDS[tool]}"
    assert not _unknown(command), command
    assert not _unknown(f"export {name}={_VALUES.get(name, '1')}; {TOOL_COMMANDS[tool]}")


@pytest.mark.parametrize("command", [
    "LC_MESSAGES=C git status", "LC_CTYPE=UTF-8 kubectl get pods -n dev",
    "GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=/tmp/x git status",
    "GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 LANG=C NO_COLOR=1 git fetch",
    "GH_TOKEN=t GH_PROMPT_DISABLED=1 GH_PAGER=cat gh pr list",
    "TERM=dumb PAGER=cat kubectl get pods -n dev", "KUBERC=off kubectl get pods -n dev",
    "LESSOPEN=/tmp/x kubectl get pods -n dev", "LESSOPEN=/tmp/x helm list -n dev",
])
def test_patterns_and_value_checked_names_keep_their_verdict(command):
    """LC_*, GIT_CONFIG_KEY_<n>/VALUE_<n> without a count, and the names checked by value or
    only where a pager or editor can run, keep the verdict they had."""
    assert not _unknown(command), command


@pytest.mark.parametrize("command", [
    # value-checked names: unchanged, a bad value asks and a harmless one does not
    "GIT_PAGER=/tmp/x git log", "EDITOR=/tmp/x git commit", "GIT_EXEC_PATH=/tmp/x git status",
    "GIT_CONFIG_GLOBAL=/tmp/c git status", "KUBE_EDITOR=/tmp/x kubectl edit deploy/w -n d",
    "HELM_PLUGINS=/tmp/p helm list -n dev", "PATH=/usr/bin git status",
    "HOME=/home/agent gh pr list", "XDG_CONFIG_HOME=/tmp/c git status",
    "LESSOPEN=/tmp/x git log",
    # left off the allowlist on purpose
    "GIT_TRACE=/tmp/t git status", "GIT_SSL_NO_VERIFY=1 git fetch",
    "GIT_ATTR_SOURCE=HEAD git diff", "HTTPS_PROXY=http://p git fetch",
    "HELM_KUBEASUSER=admin helm list -n dev", "HELM_KUBETOKEN=t helm list -n dev",
    "HELM_KUBEAPISERVER=https://h helm list -n dev",
    "HELM_REGISTRY_CONFIG=/tmp/c helm list -n dev",
    "HELM_REPOSITORY_CONFIG=/tmp/r helm list -n dev", "HELM_CONFIG_HOME=/tmp/c helm list -n dev",
    "XDG_CONFIG_HOME=/tmp/c helm list -n dev", "KUBECACHEDIR=/tmp/c kubectl get pods -n dev",
    "KUBECTL_ENABLE_CMD_SHADOW=true kubectl get pods -n dev",
])
def test_these_ask(command):
    assert _unknown(command), command


@pytest.mark.parametrize("command", [
    "GIT_PAGER=cat git log", "GIT_PAGER= git log", "EDITOR=vim git commit",
    "GIT_EXEC_PATH= git status", "GIT_CONFIG_GLOBAL=/dev/null git status",
    "GIT_SSH_COMMAND=ssh git fetch", "GIT_ALLOW_PROTOCOL=https:ssh git fetch",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=me git log",
    "LESS=FRX git log", "KUBE_EDITOR=vim kubectl edit deploy/w -n d",
    "KUBECTL_EXTERNAL_DIFF=diff kubectl get pods -n dev", "HELM_PLUGINS= helm list -n dev",
])
def test_harmless_values_of_checked_names_keep_their_verdict(command):
    assert not _unknown(command), command


@pytest.mark.parametrize("command", [
    "AEGIS_TEST_UNKNOWN=1 terraform plan", "AEGIS_TEST_UNKNOWN=1 aws s3 ls s3://b",
    "export AEGIS_TEST_UNKNOWN=1; aws s3 ls s3://b",
    "AEGIS_TEST_UNKNOWN=1 flux get kustomizations -n dev",
    "AEGIS_TEST_UNKNOWN=1 argocd app get x", "AEGIS_TEST_UNKNOWN=1 psql -c 'select 1'",
    # a bare assignment, a loop and a removal set nothing a later program starts with
    "for f in a b; do git add a; done", "env -u LANG git status",
    "export -n AEGIS_TEST_UNKNOWN; git status", "export -p; git status",
    "declare AEGIS_TEST_UNKNOWN=1; git status",
])
def test_other_tools_and_forms_that_export_nothing_keep_their_verdict(command):
    assert not _unknown(command), command


def test_exported_names_reads_the_declaration():
    names = _shell.exported_names
    assert names(["export", "A=1", "B", "C+=x", "D[1]=y"]) == ["A", "B", "C", "D"]
    assert names(["declare", "-x", "A=1"]) == ["A"]
    assert names(["declare", "A=1"]) == []
    assert names(["export", "-n", "A"]) == []
    assert names(["export", "PATH=/x", "KUBECONFIG=/k", "A=1"]) == ["A"]  # watched: by value
    assert names(["echo", "A=1"]) == []


@pytest.mark.parametrize("command", [
    "export AEGIS_TEST_UNKNOWN=$X; git status",
    "export AEGIS_TEST_UNKNOWN=\"$X\"; kubectl get pods -n dev",
    "declare -x AEGIS_TEST_UNKNOWN=$X; helm list -n dev",
    "for i in 1 2; do export AEGIS_TEST_UNKNOWN=$i; done; gh pr list",
    # was allowed (test_hook's benign expansion list) before the allowlist
    'kubectl get ns && export X="$HOME" && kubectl get pods -n dev',
])
def test_the_hook_keeps_an_export_it_cannot_read(tmp_path, monkeypatch, command):
    """In a part the parser rejects (a computed value), the hook drops the assignment and
    checks the rest; the exported name stays, so the tool after it still asks."""
    from aegis_core import hook
    from aegis_core.signing import load_key
    from tests.test_hook import EXAMPLE_SIGNING_KEY_PATH, opt_in

    monkeypatch.setenv("AEGIS_SIGNING_KEY", load_key(f"file:{EXAMPLE_SIGNING_KEY_PATH}").hex())
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    config = opt_in(tmp_path)
    assert hook.decide(command, config).decision == "ask"
    other = command.replace("git status", "echo hi").replace(
        "kubectl get pods -n dev", "echo hi").replace("helm list -n dev", "echo hi").replace(
        "gh pr list", "echo hi")
    assert hook.decide(other, config).decision == "allow"


# --- review round 1: hand-written expectations, independent of _ENV_ALLOWLIST ----------

MUST_ASK = {
    "git": ["GIT_COMMON_DIR", "GIT_DISCOVERY_ACROSS_FILESYSTEM", "SSH_AUTH_SOCK", "AWS_PROFILE",
            "GIT_SSL_NO_VERIFY", "GIT_TRACE", "GIT_ATTR_SOURCE", "HTTPS_PROXY", "TMPDIR",
            "HELM_REGISTRY_CONFIG", "KUBECONFIG", "GH_HOST"],
    "gh": ["GIT_COMMON_DIR", "SSH_AUTH_SOCK", "AWS_PROFILE", "GIT_SSL_NO_VERIFY",
           "HELM_REGISTRY_CONFIG", "GH_CONFIG_DIR", "KUBECONFIG"],
    "kubectl": ["SSH_AUTH_SOCK", "AWS_PROFILE", "HELM_REGISTRY_CONFIG", "GIT_SSL_NO_VERIFY",
                "GIT_COMMON_DIR", "KUBECACHEDIR", "XDG_CONFIG_HOME", "HELM_NAMESPACE",
                "GIT_DIR", "GH_TOKEN"],
    "helm": ["SSH_AUTH_SOCK", "AWS_PROFILE", "HELM_REGISTRY_CONFIG", "HELM_CONFIG_HOME",
             "HELM_REPOSITORY_CONFIG", "HELM_KUBEASUSER", "HELM_KUBETOKEN", "GIT_SSL_NO_VERIFY",
             "GIT_COMMON_DIR", "XDG_CONFIG_HOME", "GIT_DIR"],
}
MUST_NOT_ASK = {
    "git": ["LANG", "LC_ALL", "LC_MESSAGES", "TZ", "TERM", "NO_COLOR", "CI",
            "GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS", "GIT_AUTHOR_NAME", "GIT_INDEX_VERSION",
            "GIT_NO_REPLACE_OBJECTS", "GIT_CEILING_DIRECTORIES", "GIT_DIR", "GIT_WORK_TREE",
            "GIT_NAMESPACE"],
    "gh": ["LANG", "NO_COLOR", "GH_TOKEN", "GITHUB_TOKEN", "GH_PROMPT_DISABLED", "GH_HOST",
           "GIT_TERMINAL_PROMPT", "GIT_DIR"],
    "kubectl": ["LANG", "TERM", "KUBECONFIG", "KUBECTL_COMMAND_HEADERS", "PAGER"],
    "helm": ["LANG", "KUBECONFIG", "HELM_NAMESPACE", "HELM_KUBECONTEXT", "HELM_DEBUG",
             "HELM_MAX_HISTORY"],
}
_HAND_VALUES = {"HELM_NAMESPACE": "dev", "GH_REPO": "o/r"}


@pytest.mark.parametrize("tool, name", [(t, n) for t, names in MUST_ASK.items() for n in names])
def test_hand_written_names_that_ask(tool, name):
    command = f"{name}={_HAND_VALUES.get(name, '/tmp/a')} {TOOL_COMMANDS[tool]}"
    assert _unknown(command), command
    assert _verdict([], command) == "ESCALATE"


@pytest.mark.parametrize("tool, name",
                         [(t, n) for t, names in MUST_NOT_ASK.items() for n in names])
def test_hand_written_names_that_do_not_ask(tool, name):
    command = f"{name}={_HAND_VALUES.get(name, '1')} {TOOL_COMMANDS[tool]}"
    assert not _unknown(command), command
    assert _verdict([], command) == "ALLOW"


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", [
    "export -p SSH_AUTH_SOCK=/tmp/a; {cmd}",
    "declare -px SSH_AUTH_SOCK=/tmp/a; {cmd}",
    "typeset -px SSH_AUTH_SOCK=/tmp/a; {cmd}",
    # an assignment in front of a special builtin stays set in POSIX sh
    "SSH_AUTH_SOCK=/tmp/a export LANG=C; {cmd}",
    "sh -c 'SSH_AUTH_SOCK=/tmp/a export LANG=C; {cmd}'",
    "SSH_AUTH_SOCK=/tmp/a readonly Z=1; {cmd}",
    "SSH_AUTH_SOCK=/tmp/a :; {cmd}",
    "SSH_AUTH_SOCK=/tmp/a set -e; {cmd}",
    "SSH_AUTH_SOCK=/tmp/a shift; {cmd}",
    "SSH_AUTH_SOCK=/tmp/a times; {cmd}",
])
def test_round1_export_forms_ask(tool, form):
    command = form.format(cmd=TOOL_COMMANDS[tool])
    assert _unknown(command), command


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", [
    "export -p; {cmd}", "declare -p; {cmd}", "export -n SSH_AUTH_SOCK; {cmd}",
    "declare +x SSH_AUTH_SOCK; {cmd}", "LANG=C export LC_ALL=C; {cmd}",
])
def test_round1_forms_that_export_nothing_off_the_list(tool, form):
    command = form.format(cmd=TOOL_COMMANDS[tool])
    assert not _unknown(command), command


@pytest.mark.parametrize("command", [
    "SSH_AUTH_SOCK=/tmp/a export LANG=C; aws s3 ls s3://b",
    "SSH_AUTH_SOCK=/tmp/a :; terraform plan",
])
def test_round1_special_builtin_prefix_leaves_other_tools_alone(command):
    assert not _unknown(command), command


# Each selector with an accepted flag, beside its flag form, and a rule the flag form trips.
SELECTOR_PAIRS = [
    ("KUBECONFIG=/tmp/k kubectl delete pod x -n d",
     "kubectl --kubeconfig /tmp/k delete pod x -n d",
     _rule("pod/*", ["delete"], "kubernetes", scope={"kubeconfig": "/tmp/k"})),
    ("KUBECONFIG=/tmp/k helm uninstall api -n prod",
     "helm uninstall api -n prod --kubeconfig /tmp/k",
     _rule("release/*", ["delete"], "helm", scope={"kubeconfig": "/tmp/k"})),
    ("HELM_NAMESPACE=prod helm uninstall api", "helm uninstall api -n prod",
     _rule("release/*", ["delete"], "helm", scope={"namespace": "prod"})),
    ("HELM_KUBECONTEXT=c helm uninstall api -n prod",
     "helm uninstall api -n prod --kube-context c",
     _rule("release/*", ["delete"], "helm", scope={"context": "c"})),
    ("GIT_DIR=/tmp/x.git git push origin main", "git --git-dir=/tmp/x.git push origin main",
     _rule("ref/main", ["push"], "git")),
    ("GIT_WORK_TREE=/w git push origin main", "git --work-tree=/w push origin main",
     _rule("ref/main", ["push"], "git")),
    ("GIT_NAMESPACE=n git push origin main", "git --namespace=n push origin main",
     _rule("ref/main", ["push"], "git")),
    ("GH_HOST=h.example gh api user", "gh api --hostname h.example user",
     _rule("api/*", ["read"], "github")),
    ("GH_REPO=o/r gh pr merge 1", "gh pr merge 1 -R o/r", _rule("pr/*", ["merge"], "github")),
]


@pytest.mark.parametrize("variable, flag, rule", SELECTOR_PAIRS,
                         ids=[p[0].split("=")[0] + "-" + p[1].split()[0] for p in SELECTOR_PAIRS])
def test_a_selector_keeps_its_flags_verdict(variable, flag, rule):
    assert _verdict([], flag) == "ALLOW"
    assert _verdict([], variable) == _verdict([], flag)
    assert _verdict([rule], flag) == "BLOCK"
    assert _verdict([rule], variable) == _verdict([rule], flag)


def test_gh_repo_stays_stricter_than_its_flag_under_a_repo_scope():
    """gh's parser leaves ``repo`` unresolved without -R whatever GH_REPO says (as before
    this change), so a rule scoped on the repository escalates where -R blocks."""
    rule = _rule("pr/*", ["merge"], "github", scope={"repo": "o/r"})
    assert _verdict([rule], "gh pr merge 1 -R o/r") == "BLOCK"
    assert _verdict([rule], "GH_REPO=o/r gh pr merge 1") == "ESCALATE"


@pytest.mark.parametrize("command", [
    "SSH_AUTH_SOCK=/tmp/a . ./x.sh; git fetch", "SSH_AUTH_SOCK=/tmp/a source ./x.sh; git fetch",
    "SSH_AUTH_SOCK=/tmp/a eval true; git fetch", "SSH_AUTH_SOCK=$X export LANG=C; git fetch",
    "export -p SSH_AUTH_SOCK=$X; git fetch",
])
def test_the_hook_never_allows_a_prefix_or_export_it_cannot_read(tmp_path, monkeypatch,
                                                                    command):
    """``.``, ``source`` and ``eval`` are refused by the parser; a computed value is not
    read. None of these reaches an allow."""
    from aegis_core import hook
    from aegis_core.signing import load_key
    from tests.test_hook import EXAMPLE_SIGNING_KEY_PATH, opt_in

    monkeypatch.setenv("AEGIS_SIGNING_KEY", load_key(f"file:{EXAMPLE_SIGNING_KEY_PATH}").hex())
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert hook.decide(command, opt_in(tmp_path)).decision != "allow"



# --- review round 2 -----------------------------------------------------------------------


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", [
    # bash reads options only up to the first operand or --: -n after it is an operand
    "export SSH_AUTH_SOCK=/tmp/a -n; {cmd}",
    "export -- SSH_AUTH_SOCK=/tmp/a -n; {cmd}",
    "export -- -n SSH_AUTH_SOCK=/tmp/a; {cmd}",
    "declare -x SSH_AUTH_SOCK=/tmp/a +x; {cmd}",
    "typeset -x SSH_AUTH_SOCK=/tmp/a -n; {cmd}",
    "declare -x -- SSH_AUTH_SOCK=/tmp/a; {cmd}",
    "export -f SSH_AUTH_SOCK; {cmd}",
])
def test_round2_options_end_at_the_first_operand(tool, form):
    """Never allowed: the export asks, or (typeset ... -n, read as a possible nameref by the
    shell reader) the line is refused as before."""
    command = form.format(cmd=TOOL_COMMANDS[tool])
    try:
        assert _unknown(command), command
    except ShellRejected:
        pass


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", [
    "export -np; {cmd}", "export -pn SSH_AUTH_SOCK=/tmp/a; {cmd}",
    "export -n SSH_AUTH_SOCK; {cmd}", "export -n -- SSH_AUTH_SOCK=/tmp/a; {cmd}",
    "declare SSH_AUTH_SOCK=/tmp/a -x; {cmd}",
])
def test_round2_unexport_and_non_export_forms_stay_as_before(tool, form):
    """-n before the operands un-exports; declare without -x before its operands exports
    nothing (a trailing -x is an operand)."""
    command = form.format(cmd=TOOL_COMMANDS[tool])
    assert not _unknown(command), command


@pytest.mark.parametrize("tool", ["git", "gh"])
@pytest.mark.parametrize("name", ["GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                                  "GIT_INDEX_FILE", "GIT_REPLACE_REF_BASE"])
def test_round2_git_names_with_an_indirect_path_ask(tool, name):
    for command in (f"{name}=/tmp/x {TOOL_COMMANDS[tool]}",
                    f"export {name}=/tmp/x; {TOOL_COMMANDS[tool]}"):
        assert _unknown(command), command
    assert _unknown(f"{name}=/tmp/x git rev-list --alternate-refs --all")


@pytest.mark.parametrize("value", ["", "auto", "dark", "light", "notty", "ascii", "pink",
                                   "dracula"])
def test_round2_glamour_style_built_in_names_keep_their_verdict(value):
    for command in (f"GLAMOUR_STYLE={value} gh pr list",
                    f"export GLAMOUR_STYLE={value}; gh pr list"):
        assert not _unknown(command), command


@pytest.mark.parametrize("value", ["/tmp/style.json", "./s.json", "dark.json", "Dark",
                                   "dark ", "~/s.json", "https://h/s.json"])
def test_round2_glamour_style_other_values_ask(value):
    for command in (f"GLAMOUR_STYLE={shlex.quote(value)} gh pr list",
                    f"export GLAMOUR_STYLE={shlex.quote(value)}; gh pr list"):
        assert _unknown(command), command


@pytest.mark.parametrize("tool", ["git", "kubectl", "helm"])
def test_round2_glamour_style_asks_for_the_tools_that_do_not_read_it(tool):
    assert _unknown(f"GLAMOUR_STYLE=dark {TOOL_COMMANDS[tool]}")


@pytest.mark.parametrize("variable, flag, rule", [
    ("GH_REPO=o/r gh pr merge 1", "gh pr merge 1 -R o/r",
     _rule("pr/*", ["merge"], "github", scope={"repo": "o/r"})),
    ("HELM_NAMESPACE=prod helm uninstall api", "helm uninstall api -n prod",
     _rule("release/*", ["delete"], "helm", scope={"namespace": "prod"})),
    ("KUBECONFIG=/tmp/k kubectl delete pod x -n d",
     "kubectl --kubeconfig /tmp/k delete pod x -n d",
     _rule("pod/*", ["delete"], "kubernetes", scope={"kubeconfig": "/tmp/k"})),
    ("GIT_DIR=/tmp/x.git git push origin main", "git --git-dir=/tmp/x.git push origin main",
     _rule("ref/main", ["push"], "git")),
])
def test_round2_a_selector_is_allowed_only_where_its_flag_is(variable, flag, rule):
    """The variable never gets ALLOW where the flag form does not. It is not always the same
    verdict: GH_REPO leaves ``repo`` unresolved, so a rule scoped on it asks where -R
    blocks."""
    other = _rule(rule.resource_pattern, sorted(rule.actions), rule.provider, cid="other",
                  scope={k: "elsewhere" for k in rule.scope})
    for rules in ([], [rule], [other], [_rule("*", ["*"], rule.provider, cid="all")]):
        if _verdict(rules, flag) != "ALLOW":
            assert _verdict(rules, variable) != "ALLOW", rules


# -- an export reaches the programs of its own shell, until it is removed (PR 88 review)
@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", [
    # removed for certain before the tool runs
    "export BUILD_LABEL=test; unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; unset -v BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; unset OTHER BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; export -n BUILD_LABEL; {cmd}",
    "bash -c 'export BUILD_LABEL=test; export -n BUILD_LABEL; {cmd}'",
    "declare -x BUILD_LABEL=test; unset BUILD_LABEL; {cmd}",
    "export -f build_label; unset -f build_label; {cmd}",
    "export -f build_label; export -nf build_label; {cmd}",
    "BUILD_LABEL=test :; unset BUILD_LABEL; {cmd}",
    # exported in a child shell: the line's own shell never has it
    "sh -c 'export BUILD_LABEL=test'; {cmd}",
    "bash -c 'export BUILD_LABEL=test; echo hi'; {cmd}",
    "sh -c 'BUILD_LABEL=test :'; {cmd}",
    "sh -c 'export BUILD_LABEL=test'; sh -c '{cmd}'",
    "sudo sh -c 'export BUILD_LABEL=test'; {cmd}",
    # second maintainer recheck: the launcher gives the child a variable once and the child
    # removes it; an export in a background list stays in that list
    "BUILD_LABEL=test sh -c 'unset BUILD_LABEL; {cmd}'",
    "env BUILD_LABEL=test sh -c 'unset BUILD_LABEL; {cmd}'",
    "BUILD_LABEL=test bash -c 'export -n BUILD_LABEL; {cmd}'",
    "BUILD_LABEL=test sh -c 'unset BUILD_LABEL; set -e; {cmd}'",
    "BUILD_LABEL=test sh -c 'unset BUILD_LABEL'; {cmd}",
    "export BUILD_LABEL=test & wait; {cmd}",
    "export BUILD_LABEL=test & {cmd}",
    "true && export BUILD_LABEL=test & wait; {cmd}",
    "export BUILD_LABEL=test | cat & {cmd}",
    "sh -c 'export BUILD_LABEL=test' & {cmd}",
    # third maintainer recheck: the same background export inside a child shell
    "sh -c 'export BUILD_LABEL=test & wait; {cmd}'",
    "bash -c 'export BUILD_LABEL=test & {cmd}'",
    "sudo sh -c 'export BUILD_LABEL=test & wait; {cmd}'",
    "sh -c 'true && export BUILD_LABEL=test & wait; {cmd}'",
    "sh -c 'export BUILD_LABEL=test | cat & {cmd}'",
    "sh -c 'export BUILD_LABEL=test & wait'; {cmd}",
    "true & sh -c 'export BUILD_LABEL=test & wait; {cmd}'",
    # removed inside the child, before the tool the child runs
    "export BUILD_LABEL=test; sh -c 'unset BUILD_LABEL; {cmd}'",
    "sh -c 'export BUILD_LABEL=test; unset BUILD_LABEL; {cmd}'",
])
def test_a_removed_or_child_shell_export_keeps_the_verdict(tool, form):
    command = form.format(cmd=TOOL_COMMANDS[tool])
    assert not _unknown(command), command


@pytest.mark.parametrize("tool", sorted(TOOL_COMMANDS))
@pytest.mark.parametrize("form", [
    # the tool runs before the removal, or inside the child that exported
    "export BUILD_LABEL=test; {cmd}; unset BUILD_LABEL",
    "export BUILD_LABEL=test; {cmd}; export -n BUILD_LABEL",
    "sh -c 'export BUILD_LABEL=test; {cmd}'",
    "sh -c 'export BUILD_LABEL=test; {cmd}; unset BUILD_LABEL'",
    "sh -c 'export BUILD_LABEL=test'; sh -c 'export BUILD_LABEL=test; {cmd}'",
    # a child starts with what the line exported, and its removal stays in the child
    "export BUILD_LABEL=test; sh -c '{cmd}'",
    "export BUILD_LABEL=test; sh -c 'unset BUILD_LABEL'; {cmd}",
    "export BUILD_LABEL=test; sh -c 'unset BUILD_LABEL; echo hi'; sh -c '{cmd}'",
    # a removal that may not run, runs apart, or is not this shell's builtin
    "export BUILD_LABEL=test; true && unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; false || unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; unset BUILD_LABEL & {cmd}",
    "export BUILD_LABEL=test; unset BUILD_LABEL | cat; {cmd}",
    "export BUILD_LABEL=test; if true; then unset BUILD_LABEL; fi; {cmd}",
    "export BUILD_LABEL=test; env unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; sh -c 'true && unset BUILD_LABEL; {cmd}'",
    # a removal of something else
    "export BUILD_LABEL=test; unset OTHER; {cmd}",
    "export BUILD_LABEL=test; unset BUILD_LABEL=x; {cmd}",
    "export BUILD_LABEL=test; unset -f BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; unset -n BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; export -nf BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; declare -g +x BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; export -p -n; {cmd}",
    # a removal that fails or is undone (review of the fix): readonly, an assignment in
    # front (bash restores the exported value), a failed redirection, a program by path
    "export BUILD_LABEL=test; readonly BUILD_LABEL; unset BUILD_LABEL; {cmd}",
    "readonly BUILD_LABEL=test; export BUILD_LABEL; unset BUILD_LABEL; {cmd}",
    "declare -rx BUILD_LABEL=test; unset BUILD_LABEL; {cmd}",
    "export -r BUILD_LABEL=test; unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; readonly OTHER; unset BUILD_LABEL; {cmd}",
    "readonly BUILD_LABEL; sh -c 'export BUILD_LABEL=test; unset BUILD_LABEL; {cmd}'",
    "export BUILD_LABEL=test; BUILD_LABEL=other unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; BUILD_LABEL=other export -n BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; BUILD_LABEL=other declare +x BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; OTHER=1 unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; unset BUILD_LABEL </dev/null/nope; {cmd}",
    "export BUILD_LABEL=test; unset BUILD_LABEL >/nonexistent/x; {cmd}",
    "export BUILD_LABEL=test; /does/not/exist/unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; ./unset BUILD_LABEL; {cmd}",
    "alias unset=:; export BUILD_LABEL=test; unset BUILD_LABEL; {cmd}",
    # round 2: a background list runs whole apart, a coproc too, a function operand
    # with a value fails
    "export BUILD_LABEL=test; unset BUILD_LABEL && true & {cmd}",
    "export BUILD_LABEL=test; unset BUILD_LABEL || true & {cmd}",
    "export BUILD_LABEL=test; coproc unset BUILD_LABEL; {cmd}",
    "export -f build_label; export -nf build_label=foo; {cmd}",
    "export -f build_label; unset -f build_label=foo; {cmd}",
    "sh -c 'export BUILD_LABEL=test; unset BUILD_LABEL && true & {cmd}'",
    # round 3: a word passed over in front however it is spelt, and an assigning
    # removal (exported again under set -a)
    'export BUILD_LABEL=test; co"proc" unset BUILD_LABEL; {cmd}',
    "export BUILD_LABEL=test; ! unset BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; {{ unset BUILD_LABEL; }}; {cmd}",
    "export BUILD_LABEL=test; command unset BUILD_LABEL; {cmd}",
    "set -a; export BUILD_LABEL=test; declare +x BUILD_LABEL=other; {cmd}",
    "set -a; export BUILD_LABEL=test; typeset +x BUILD_LABEL=other; {cmd}",
    "set -a; export BUILD_LABEL=test; export -n BUILD_LABEL=other; {cmd}",
    "export BUILD_LABEL=test; export -n BUILD_LABEL=other; {cmd}",
    # round 5: a shell's own readonly variables, a name the line gave no value, and
    # removals a POSIX sh does not have
    "bash -c 'export SHELLOPTS; unset SHELLOPTS; {cmd}'",
    "export SHELLOPTS=x; unset SHELLOPTS; {cmd}",
    "export UID=1 EUID=1 PPID=1; unset UID EUID PPID; {cmd}",
    "export BUILD_LABEL; unset BUILD_LABEL; {cmd}",
    "dash -c 'export BUILD_LABEL=test; declare +x BUILD_LABEL; {cmd}'",
    "export BUILD_LABEL=test; declare +x BUILD_LABEL; {cmd}",
    "export BUILD_LABEL=test; typeset +x BUILD_LABEL; {cmd}",
    "sh -c 'export BUILD_LABEL=test; export -n BUILD_LABEL; {cmd}'",
    "dash -c 'export BUILD_LABEL=test; export -n BUILD_LABEL; {cmd}'",
    # second maintainer recheck: the launcher's variable still reaches the tool, and a
    # background list's export reaches the tools of that list
    "BUILD_LABEL=test sh -c '{cmd}'",
    "BUILD_LABEL=test sh -c '{cmd}; unset BUILD_LABEL'",
    "BUILD_LABEL=test sh -c 'unset OTHER; {cmd}'",
    "BUILD_LABEL=test sh -c 'true && unset BUILD_LABEL; {cmd}'",
    "BUILD_LABEL=test sh -c 'unset BUILD_LABEL; BUILD_LABEL=2 {cmd}'",
    "BUILD_LABEL=test sh -c 'BUILD_LABEL=2 true; {cmd}'",
    "BUILD_LABEL=test sh -c 'unset BUILD_LABEL >/dev/null; {cmd}'",
    "BUILD_LABEL=test sh -c 'export -n BUILD_LABEL; {cmd}'",
    "SHELLOPTS=x bash -c 'unset SHELLOPTS; {cmd}'",
    # review: an & inside a group or body leaves what ran before it in the foreground,
    # and zsh runs all but the last pipeline of a background list in the line's own shell
    "{{ export BUILD_LABEL=test; true & wait; }}; {cmd}",
    "{{ {{ export BUILD_LABEL=test; true & }}; wait; }}; {cmd}",
    "if true; then export BUILD_LABEL=test; true & wait; fi; {cmd}",
    "for i in 1; do export BUILD_LABEL=test; true & wait; done; {cmd}",
    '{{ export BUILD_LABEL=test; "}}" & wait; }}; {cmd}',
    'if true; then export BUILD_LABEL=test; "fi" & wait; fi; {cmd}',
    "{{ export BUILD_LABEL=test; }} & {cmd}",
    "export BUILD_LABEL=test && true & wait; {cmd}",
    "export BUILD_LABEL=test || true & wait; {cmd}",
    "true; export BUILD_LABEL=test && true & wait; {cmd}",
    "export BUILD_LABEL=test && {cmd} &",
    "export BUILD_LABEL=test && sh -c '{cmd}' &",
    "{{ export BUILD_LABEL=test; {cmd}; }} &",
    "export BUILD_LABEL=test; true & {cmd}",
    "export BUILD_LABEL=test; {cmd} &",
    "export BUILD_LABEL=test; sh -c '{cmd}' &",
    # the same inside a child shell: what the child or its launcher holds still reaches
    # the tool, in the child's foreground and in its background pipeline
    "sh -c 'export BUILD_LABEL=test; true & wait; {cmd}'",
    "sh -c 'export BUILD_LABEL=test; {cmd} & wait'",
    "sh -c 'export BUILD_LABEL=test && {cmd} &'",
    "sh -c 'export BUILD_LABEL=test && true & wait; {cmd}'",
    "sh -c 'export BUILD_LABEL=test & wait; export BUILD_LABEL=again; {cmd}'",
    "BUILD_LABEL=test sh -c 'true & wait; {cmd}'",
    "BUILD_LABEL=test sh -c '{cmd} & wait'",
    "export BUILD_LABEL=test; sh -c 'true & {cmd}'",
    "export BUILD_LABEL=test; sh -c '{cmd} &'",
    # round 6: a reserved word split over a line continuation
    'export BUILD_LABEL=test; i\\\nf false; th\\\nen "f\\\ni"; unset BUILD_LABEL; f\\\ni; {cmd}',
    # round 4: a quoted word that ends a body, and a plain name next to an assigning one
    'export BUILD_LABEL=test; if false; then "fi"; unset BUILD_LABEL; fi; {cmd}',
    'export BUILD_LABEL=test; if false; then f"i"; unset BUILD_LABEL; fi; {cmd}',
    'export BUILD_LABEL=test; {{ false && "}}"; unset BUILD_LABEL; }}; {cmd}',
    "set -a; export BUILD_LABEL=test; declare +x BUILD_LABEL BUILD_LABEL=other; {cmd}",
    "set -a; export BUILD_LABEL=test; typeset +x BUILD_LABEL BUILD_LABEL=other; {cmd}",
    "export BUILD_LABEL=test; export -n BUILD_LABEL BUILD_LABEL=other; {cmd}",
    "export BUILD_LABEL=test; enable -n unset; unset BUILD_LABEL; {cmd}",
    # a function of that name stays exported when the variable goes
    "export -f build_label; unset build_label; {cmd}",
    "export -f build_label; export -n build_label; {cmd}",
    # exported again after the removal
    "export BUILD_LABEL=test; unset BUILD_LABEL; export BUILD_LABEL=again; {cmd}",
])
def test_an_export_that_still_reaches_the_tool_asks(tool, form):
    command = form.format(cmd=TOOL_COMMANDS[tool])
    assert _unknown(command), command
    assert _verdict([], command) == "ESCALATE"


def test_unexported_names_reads_the_removal():
    gone = _shell.unexported_names
    assert gone(["unset", "A", "B"]) == (["A", "B"], False)
    assert gone(["unset", "-v", "A"]) == (["A"], False)
    assert gone(["unset", "-f", "A"]) == (["A"], True)
    assert gone(["unset", "-n", "A"]) == ([], False)
    assert gone(["unset", "A=1", "$N", "B[0]", "C"]) == ([], False)
    assert gone(["export", "-n", "A", "B=2"]) == ([], False)
    assert gone(["export", "-nf", "A"]) == (["A"], True)
    assert gone(["export", "-nf", "A=x", "B"]) == ([], True)
    assert gone(["export", "A"]) == ([], False)
    assert gone(["declare", "+x", "A"]) == ([], False)
    assert gone(["/bin/unset", "A"]) == ([], False)
    assert gone(["echo", "unset", "A"]) == ([], False)
