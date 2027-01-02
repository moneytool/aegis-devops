"""``aegis`` -- a command-line front end for the Aegis Interceptor, so it can
sit in front of an agent's shell and gate kubectl/terraform/tofu/aws/az/gcloud/
helm/argocd/flux/git/gh actions before they run.

Usage:
    aegis check kubectl [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- kubectl <argv...>
    aegis check aws     [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- aws <argv...>
    aegis check az      [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- az <argv...>
    aegis check gcloud  [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- gcloud <argv...>
    aegis check helm    [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- helm <argv...>
    aegis check argocd  [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- argocd <argv...>
    aegis check flux    [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- flux <argv...>
    aegis check git     [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- git <argv...>
    aegis check gh      [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] -- gh <argv...>
    aegis check argv    [--split-compound] [...] -- <any supported CLI argv...>
    aegis check command [...] -- "<shell command string>"
    aegis check terraform [--constraints PATH] [--authority PATH] [--now ISO8601] \
        [--json | --pretty] <plan.json>
    aegis check tofu      (same as terraform; OpenTofu plans use the same schema)
    aegis sign   [--key SOURCE] PATH...     (a directory gets one AEGIS-MANIFEST.sig)
    aegis verify [--key SOURCE] PATH...
    aegis init   DIR                        (seed DIR with the packaged example policy files)
    aegis keygen [--out FILE]                (write a real signing key)

Every subcommand also takes ``--config-dir PATH`` and, when ``--constraints``/
``--authority``/``--environments``/``--plan-constraints`` are left unset,
resolves them from it -- search order: ``--config-dir``,
``$AEGIS_CONFIG_DIR``, ``$PWD/.aegis``, ``$PWD/data`` (only if it already has
a ``constraints*.yaml``), ``~/.config/aegis``, ``/etc/aegis``; see
aegis_core.config. Nothing found and no explicit path given is exit 66
(``no config found ...; run 'aegis init <dir>'``).

``--log-json PATH`` appends one JSON object per decision (every verdict,
intent, decision, store_health, constraints_sha256, timestamp) -- separate
from the ledger, which only ever records executed ALLOWs. ``--metrics-textfile
PATH`` (over)writes Prometheus textfile-collector metrics for the invocation:
``aegis_decisions_total{verdict=...}``, ``aegis_store_loaded``,
``aegis_store_quarantined``, ``aegis_decision_latency_ms{quantile=...}``.

**Signing.** Every policy file (constraints, authority, environments, plan
constraints, sources and their PRINCIPALS.yaml) must verify under a keyed
MAC (aegis_core.signing). The key comes from ``--key SOURCE``
(``env:VAR`` | ``file:PATH`` | hex), then ``$AEGIS_SIGNING_KEY``, then
``<dir of --constraints>/example-signing.key`` if it exists (with the
warning ``using example signing key`` -- that key is public). With none
of those, ``--insecure`` loads everything unverified (warning
``insecure: signatures not verified``); otherwise the CLI refuses (exit
65). ``--insecure`` always disables verification, even when a key could
have been found.

Every output carries a ``store_health`` object (``loaded``, ``quarantined``,
``principals``, ``constraints_sha256``, ``warnings``): a degraded store must
never look like a clean ALLOW. The CLI refuses to decide at all (exit 65)
when the store loaded zero constraints, the authority map grants nothing to
anyone, or more than ``--max-quarantine-ratio`` (default 0.10) of the
constraints were quarantined.

Exit codes (``--exit-style aegis``, the default):
    0   ALLOW               2   ESCALATE            3   BLOCK
    64  usage error         65  bad data (YAML/JSON/argv/--now, degraded store,
    66  missing input file      missing or bad signature)
    70  internal error (exception class on stderr)
``--exit-style claude-hook``: 0 for ALLOW (prints nothing); 2 for ESCALATE
and BLOCK, printing one ``{"decision": "block", "reason": ...}`` object.
``--exit-style ci``: 0 for ALLOW, 1 otherwise. Tool errors (64/65/66/70) are
identical in every style. A verdict's exit code is the max across all
intents produced by the command.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from aegis_core import config as config_module
from aegis_core import hook as hook_module
from aegis_core import signing
from aegis_core.authority import load_authority_map
from aegis_core.environments import (
    EnvironmentMap,
    load_environment_map,
    resolve_current_context,
)
from aegis_core.gitsource import (
    GIT_PREFIX,
    REPOS_FILE,
    SIGNERS_FILE,
    DispatchingSourceFetcher,
    GitSourceFetcher,
    load_repos,
    load_signers,
)
from aegis_core.hook import BUDGET_AGENTS
from aegis_core.identity import AGENTS_FILE, load_identity_model
from aegis_core.intent import InfrastructureIntent
from aegis_core.interceptor import AegisInterceptor, Decision
from aegis_core.ledger import DecisionLedger, JsonlLedger, SqliteLedger, parse_window
from aegis_core.parser import (
    from_argocd_multi,
    from_argv,
    from_aws_multi,
    from_az_multi,
    from_flux_multi,
    from_gcloud_multi,
    from_gh_multi,
    from_git_multi,
    from_helm_multi,
    from_kubectl_multi,
    from_terraform_plan,
    mark_config_scope,
)
from aegis_core.parsers.pulumi import from_pulumi_argv, from_pulumi_preview
from aegis_core.parsers.sql import (
    from_migration_argv,
    from_mongosh,
    from_mysql,
    from_psql,
    from_sql,
    from_sqlite3,
)
from aegis_core.plan import PlanConstraintStore, evaluate_plan
from aegis_core.provenance import FileSourceFetcher
from aegis_core.shell import ShellRejected, intents_from_command, split_segments
from aegis_core.signing import SignatureError
from aegis_core.store import ConstraintStore, StoreHealth

DEFAULT_CONSTRAINTS = "data/constraints.example.yaml"
DEFAULT_AUTHORITY = "data/authority.example.yaml"
DEFAULT_ENVIRONMENTS = "data/environments.example.yaml"
DEFAULT_PLAN_CONSTRAINTS = "data/plan_constraints.example.yaml"
DEFAULT_MAX_QUARANTINE_RATIO = 0.10
EXAMPLE_KEY_NAME = "example-signing.key"
SIGNING_KEY_ENV = "AEGIS_SIGNING_KEY"
SOURCES_DIR_NAME = "sources"
WARN_EXAMPLE_KEY = "using example signing key"
WARN_INSECURE = "insecure: signatures not verified"
NO_KEY_MESSAGE = f"no signing key: pass --key, set {SIGNING_KEY_ENV}, or --insecure"

# sysexits.h
EX_USAGE = 64
EX_DATAERR = 65
EX_NOINPUT = 66
EX_SOFTWARE = 70

_VERDICT_RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}
_EXIT_CODES = {
    "aegis": {"ALLOW": 0, "ESCALATE": 2, "BLOCK": 3},
    "claude-hook": {"ALLOW": 0, "ESCALATE": 2, "BLOCK": 2},
    "ci": {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 1},
}

# argv mode assumes the caller runs the argv without a shell: an element is one argument,
# so ";", "|", "&" or "(" anywhere in it, a newline inside it or punctuation at its edge
# ("jsonpath={.metadata.name}|", "MODE=debug&") is text the program gets as it is. What is
# refused (a usage error without --split-compound; use ``aegis check command`` for strings):
# - an element that is, in its entirety (spaces, tabs and newlines around it aside), one of
#   bash's control operators (bash(1) DEFINITIONS: || & && ; ;; ;& ;;& | |& ( ) and
#   newline) or a redirection operator: it can only be a shell line cut on spaces, whose
#   later words would otherwise be read as more arguments of the first command. Reserved
#   words (! { } [[ if ...) are not refused: they count only where a command starts, which
#   in a cut line is after a control operator (refused) or argv[0] (not a CLI Aegis reads);
# - command substitution anywhere ("$(", "`") and an element that starts with process
#   substitution ("<(", ">("): an argv carrying one is either about to be handed to a
#   shell after all, or was written by a caller expecting an expansion no exec makes, so
#   either way the argv checked is not the command meant.
_SHELL_OPERATOR_TOKENS = frozenset({
    ";", ";;", ";&", ";;&", "&", "&&", "|", "||", "|&", "(", ")", "&>", "&>>", "",
})
# Every bash redirection operator alone (bash(1) REDIRECTION): an optional descriptor
# number or {varname}, then <, >, >|, >>, <<, <<-, <<<, <>, <& or >&, and for the last two
# an optional target descriptor, moved with "-" or closed with "-": 2<<, 2<>, 2>&-, {fd}>&1.
_REDIRECTION_RE = re.compile(
    r"(?:\d+|\{[A-Za-z_][A-Za-z0-9_]*\})?"
    r"(?:<<<|<<-|<<|<>|>>|>\||<&(?:\d+-?|-)?|>&(?:\d+-?|-)?|<|>)")
_SHELL_SUBSTITUTION_MARKERS = ("$(", "`")
_PROCESS_SUBSTITUTION_STARTS = ("<(", ">(")

# Targets whose argv is parsed straight from the wrapped command line (as
# opposed to "terraform", which reads a plan JSON file instead). Each maps
# to the parser that turns its argv into a list of InfrastructureIntents.
_ARGV_TARGET_PARSERS = {
    "kubectl": from_kubectl_multi,
    "aws": from_aws_multi,
    "az": from_az_multi,
    "gcloud": from_gcloud_multi,
    "helm": from_helm_multi,
    "argocd": from_argocd_multi,
    "flux": from_flux_multi,
    "git": from_git_multi,
    "gh": from_gh_multi,
    "psql": from_psql,
    "mysql": from_mysql,
    "sqlite3": from_sqlite3,
    "mongosh": from_mongosh,
    "migrate": from_migration_argv,
    "pulumi": lambda argv: [from_pulumi_argv(argv)],
    "argv": from_argv,
}

_SQLITE_SUFFIXES = (".db", ".sqlite", ".sqlite3")


class UsageError(Exception):
    """A command-line usage error (exit 64)."""


class DataError(Exception):
    """Bad input data or a store too degraded to decide with (exit 65)."""


class ConfigNotFoundError(Exception):
    """No config directory found and no explicit policy file paths given
    (exit 66) -- see ``aegis_core.config`` and REVIEW-4 T2.6."""


class _ArgumentParser(argparse.ArgumentParser):
    """argparse exits 2 on usage errors, which collides with ESCALATE; raise
    instead so ``main`` can map it to EX_USAGE (64)."""

    def error(self, message: str) -> None:  # type: ignore[override]
        prefix = f"{self.prog}: " if self.prog != "aegis" else ""
        raise UsageError(f"{prefix}{message}")


class _StderrHandler(logging.Handler):
    """Writes to whatever ``sys.stderr`` is *at emit time* (so pytest's
    capture and redirects both see it)."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            sys.stderr.write(self.format(record) + "\n")
        except Exception:  # pragma: no cover - logging must never raise
            pass


_LOGGING_CONFIGURED = False


def _configure_logging() -> None:
    """Routes ``aegis_core`` warnings (e.g. quarantines at load) to stderr
    as ``aegis: WARNING ...`` lines, once per process."""
    global _LOGGING_CONFIGURED
    if _LOGGING_CONFIGURED:
        return
    handler = _StderrHandler()
    handler.setFormatter(logging.Formatter("aegis: %(levelname)s %(message)s"))
    package_logger = logging.getLogger("aegis_core")
    package_logger.addHandler(handler)
    package_logger.setLevel(logging.WARNING)
    _LOGGING_CONFIGURED = True


def _add_key_options(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--key",
        default=None,
        metavar="SOURCE",
        help="signing key: env:VAR | file:PATH | hex (default: $AEGIS_SIGNING_KEY, then "
        "<dir of --constraints>/example-signing.key if present)",
    )


def _add_agents_option(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--agents",
        default=None,
        metavar="PATH",
        help="agents.yaml, the identity model (default: <dir of --constraints>/agents.yaml)",
    )


def _add_allow_excluded_option(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--allow-excluded",
        action="append",
        metavar="ID",
        help="compile although this rule is refused (unauthorized, forged, ...) and so missing "
        "from the output; repeatable. Without it --out writes nothing when a refused rule may be "
        "one the previous output has",
    )


def _add_common_options(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--config-dir",
        default=None,
        help="directory of policy files (search order: --config-dir, "
        f"${config_module.CONFIG_ENV_VAR}, $PWD/.aegis, $PWD/data (if it has constraints*.yaml), "
        "~/.config/aegis, /etc/aegis); fills in any of --constraints/--authority/"
        "--environments/--plan-constraints left unset (see 'aegis init')",
    )
    subparser.add_argument(
        "--constraints",
        default=None,
        help="path to the constraint store (default: resolved from --config-dir)",
    )
    subparser.add_argument(
        "--authority",
        default=None,
        help="path to the authority map (default: resolved from --config-dir)",
    )
    subparser.add_argument(
        "--environments",
        default=None,
        help="path to an environment identity map (data/environments.example.yaml shape); "
        "default resolved from --config-dir; omit entirely (no config dir either) to skip "
        "env annotation",
    )
    subparser.add_argument(
        "--plan-constraints",
        default=None,
        help="path to set-level plan constraints evaluated over the whole intent batch; "
        "default resolved from --config-dir; omit entirely to skip",
    )
    subparser.add_argument(
        "--sources",
        default=None,
        help="directory of <source_ref>.json files (default: <dir of --constraints>/sources "
        "when it exists; pass '' to disable); constraints whose cited source does not back "
        "them are quarantined as forged at load time",
    )
    subparser.add_argument(
        "--repos",
        default=None,
        help="repos.yaml configuring the local clones of policy repositories that "
        "constraints may cite as git:<repo>@<sha>:<path> (default: <dir of --constraints>/"
        "repos.yaml when it exists); needs --signers",
    )
    subparser.add_argument(
        "--signers",
        default=None,
        help="signers.yaml mapping SSH signing keys to principals; a git-sourced "
        "constraint's principal is the verified signer of the commit it cites (default: "
        "<dir of --constraints>/signers.yaml)",
    )
    subparser.add_argument(
        "--max-source-age",
        type=float,
        default=None,
        metavar="HOURS",
        help="quarantine git-sourced constraints from a repository whose tracked ref has no "
        "commit newer than this (default: only warn after 24h)",
    )
    _add_key_options(subparser)
    subparser.add_argument(
        "--insecure",
        action="store_true",
        default=False,
        help="load policy files without verifying signatures (never for real use)",
    )
    subparser.add_argument(
        "--ledger",
        default=None,
        help="decision ledger path (.jsonl, or .db/.sqlite for SQLite); enables rate-limited "
        "constraints and records every executed (ALLOW, non-dry-run) action",
    )
    subparser.add_argument("--now", default=None, help="ISO8601 evaluation timestamp")
    subparser.add_argument(
        "--exit-style",
        choices=sorted(_EXIT_CODES),
        default="aegis",
        help="aegis: 0/2/3 for ALLOW/ESCALATE/BLOCK (default); claude-hook: 0 for ALLOW, "
        "2 for ESCALATE and BLOCK with a {decision, reason} JSON object; ci: 0 for ALLOW, "
        "1 otherwise",
    )
    subparser.add_argument(
        "--fail-closed",
        action="store_true",
        default=False,
        help="ESCALATE (instead of ALLOW) any intent that no constraint covers",
    )
    subparser.add_argument(
        "--escalate-scripts",
        action="store_true",
        default=False,
        help="ESCALATE commands that run code Aegis cannot read: a script file "
        "(bash x.sh, ./x.sh, python3 x.py), a task runner (make, npm run), inline "
        "code (python3 -c) or a shell fed through a pipe",
    )
    subparser.add_argument(
        "--on-untrusted-match",
        choices=("discard", "escalate"),
        default="discard",
        help="what a matching but untrustworthy constraint (tampered, forged or "
        "unauthorized) does to the verdict: 'discard' (default) gives it no vote, "
        "so whoever poisoned it cannot steer the decision; 'escalate' makes it "
        "force ESCALATE, which stops the line but lets anyone who can write a "
        "rule stop the line. Either way it is reported in discarded[] and "
        "store_health",
    )
    subparser.add_argument(
        "--resolve-current-context",
        action="store_true",
        default=False,
        help="fill a missing context/profile/project/... from the invoking environment "
        "($KUBECONFIG current-context, $AWS_PROFILE, $CLOUDSDK_CORE_PROJECT, ...); "
        "TRUSTS THE INVOKING ENVIRONMENT",
    )
    subparser.add_argument(
        "--max-quarantine-ratio",
        type=float,
        default=DEFAULT_MAX_QUARANTINE_RATIO,
        help="refuse to decide (exit 65) when quarantined/(loaded+quarantined) exceeds this "
        f"(default {DEFAULT_MAX_QUARANTINE_RATIO})",
    )
    subparser.add_argument(
        "--log-json",
        default=None,
        metavar="PATH",
        help="append one JSON object per decision (every verdict, intent, decision, "
        "store_health, constraints_sha256, timestamp) to this file, separate from the "
        "ledger",
    )
    subparser.add_argument(
        "--metrics-textfile",
        default=None,
        metavar="PATH",
        help="write Prometheus textfile-collector metrics for this invocation "
        "(aegis_decisions_total, aegis_store_loaded, aegis_store_quarantined, "
        "aegis_decision_latency_ms); overwrites the file",
    )
    output_group = subparser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--json", action="store_true", default=False, help="JSON output (default)"
    )
    output_group.add_argument(
        "--pretty", action="store_true", default=False, help="human-readable output"
    )


def _add_argv_target(check_sub: argparse._SubParsersAction, name: str, help_text: str) -> None:
    """Adds a "check <name> -- <argv...>" subparser sharing the common
    options and REMAINDER argv-capture pattern used by kubectl/aws/az/gcloud/argv."""
    subparser = check_sub.add_parser(name, help=help_text)
    _add_common_options(subparser)
    if name == "argv":
        subparser.add_argument(
            "--split-compound",
            action="store_true",
            default=False,
            help="treat the argv as a shell command line: split on ; && || | and unwrap "
            "sudo/env/timeout (same as 'aegis check command')",
        )
    subparser.add_argument("target_argv", nargs=argparse.REMAINDER)


def _build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(prog="aegis")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="Evaluate a proposed action")
    check_sub = check.add_subparsers(dest="target", required=True)

    _add_argv_target(check_sub, "kubectl", "Evaluate a kubectl invocation")
    _add_argv_target(check_sub, "aws", "Evaluate an aws CLI invocation")
    _add_argv_target(check_sub, "az", "Evaluate an az CLI invocation")
    _add_argv_target(check_sub, "gcloud", "Evaluate a gcloud CLI invocation")
    _add_argv_target(check_sub, "helm", "Evaluate a helm invocation")
    _add_argv_target(check_sub, "argocd", "Evaluate an argocd CLI invocation")
    _add_argv_target(check_sub, "flux", "Evaluate a flux CLI invocation")
    _add_argv_target(check_sub, "git", "Evaluate a git invocation")
    _add_argv_target(check_sub, "gh", "Evaluate a gh (GitHub CLI) invocation")
    _add_argv_target(
        check_sub, "argv", "Evaluate any supported CLI invocation, dispatched by binary name"
    )
    command_parser = check_sub.add_parser(
        "command",
        help="Evaluate a shell command string: splits compound commands, unwraps launchers",
    )
    _add_common_options(command_parser)
    command_parser.add_argument("command_string", nargs=argparse.REMAINDER)

    for tool, help_text in (
        ("terraform", "Evaluate a terraform plan JSON"),
        ("tofu", "Evaluate an OpenTofu plan JSON (same schema as terraform)"),
        ("pulumi-preview", "Evaluate a 'pulumi preview --json' document"),
    ):
        plan_parser = check_sub.add_parser(tool, help=help_text)
        _add_common_options(plan_parser)
        plan_parser.add_argument("plan_path")

    for name, help_text in (
        ("psql", "Evaluate a psql invocation (-c SQL / -f file)"),
        ("mysql", "Evaluate a mysql invocation (-e SQL)"),
        ("sqlite3", "Evaluate a sqlite3 invocation"),
        ("mongosh", "Evaluate a mongosh invocation (--eval)"),
        ("migrate", "Evaluate alembic/flyway/rails/prisma migration commands"),
        ("pulumi", "Evaluate a pulumi up/destroy/refresh/stack rm invocation"),
    ):
        _add_argv_target(check_sub, name, help_text)

    sql_parser = check_sub.add_parser("sql", help="Evaluate raw SQL text (one or more statements)")
    _add_common_options(sql_parser)
    sql_parser.add_argument("--database", default=None)
    sql_parser.add_argument("--dialect", default="generic")
    sql_parser.add_argument("sql", help="SQL text, or '-' to read from stdin")

    for name, help_text in (
        ("sign", "Sign policy files (a directory gets one AEGIS-MANIFEST.sig)"),
        ("verify", "Verify policy file signatures"),
    ):
        sign_parser = subparsers.add_parser(name, help=help_text)
        _add_key_options(sign_parser)
        sign_parser.add_argument("paths", nargs="+")

    init_parser = subparsers.add_parser(
        "init", help="Seed a config directory with the packaged example policy files"
    )
    init_parser.add_argument("dir", help="directory to create/populate (e.g. ~/.config/aegis)")

    keygen_parser = subparsers.add_parser(
        "keygen", help="Generate a real signing key (32 random bytes, hex-encoded, mode 0600)"
    )
    keygen_parser.add_argument(
        "--out", default="aegis-signing.key", help="path to write the key to"
    )

    snapshot_parser = subparsers.add_parser(
        "snapshot",
        help="Verify the policy and print its verified snapshot: the constraints that may "
        "vote, those excluded (with reasons) and one digest over every input; refuses "
        "unsigned policy",
    )
    _add_common_options(snapshot_parser)
    _add_agents_option(snapshot_parser)

    compile_parser = subparsers.add_parser(
        "compile",
        help="Compile the verified snapshot to server-side policy (design v0.3 §6); writes "
        "policy files, coverage.json/.md and manifest.json",
    )
    compile_sub = compile_parser.add_subparsers(dest="target", required=True)
    aws_parser = compile_sub.add_parser(
        "aws",
        help="AWS Service Control Policies scoped to agent identities (agents.yaml), for "
        "one member account",
    )
    _add_common_options(aws_parser)
    _add_agents_option(aws_parser)
    aws_parser.add_argument("--account", required=True,
                            help="12-digit id of the member account the SCPs attach to; its "
                            "environment comes from environments.yaml")
    out_group = aws_parser.add_mutually_exclusive_group(required=True)
    out_group.add_argument("--out", metavar="DIR", help="write the output here")
    out_group.add_argument("--check", metavar="DIR",
                           help="exit 1 if DIR differs from a fresh compile (drift check)")
    _add_allow_excluded_option(aws_parser)
    aws_parser.add_argument("--partition", default="aws", choices=("aws", "aws-cn", "aws-us-gov"))
    aws_parser.add_argument("--escalate", default="deny", choices=("deny", "omit"),
                            help="ESCALATE rules: 'deny' (default; clouds cannot ask) or "
                            "'omit' (left client-only, reported as not enforced)")
    aws_parser.add_argument("--max-policies", type=int, default=4,
                            help="SCPs available on the target (default 4: five may attach, "
                            "one is usually FullAWSAccess)")
    kube_parser = compile_sub.add_parser(
        "kubernetes",
        help="Kubernetes ValidatingAdmissionPolicies scoped to agent identities (agents.yaml), "
        "for one cluster",
    )
    _add_common_options(kube_parser)
    _add_agents_option(kube_parser)
    kube_parser.add_argument("--cluster", required=True,
                             help="the cluster (or kube context) name; its environment comes "
                             "from environments.yaml (kubernetes.clusters / contexts)")
    kube_out = kube_parser.add_mutually_exclusive_group(required=True)
    kube_out.add_argument("--out", metavar="DIR", help="write the output here")
    kube_out.add_argument("--check", metavar="DIR",
                          help="exit 1 if DIR differs from a fresh compile (drift check)")
    _add_allow_excluded_option(kube_parser)
    kube_parser.add_argument("--escalate", default="deny", choices=("deny", "omit"),
                             help="ESCALATE rules: 'deny' (default; admission cannot ask) or "
                             "'omit' (left client-only, reported as not enforced)")

    audit_parser = subparsers.add_parser(
        "audit-identity",
        help="Read-only: check agents.yaml against the identities that exist on a platform "
        "(who the compiled policy would restrict, missing break-glass, trust-policy escapes)",
    )
    audit_sub = audit_parser.add_subparsers(dest="target", required=True)
    audit_aws = audit_sub.add_parser("aws", help="an AWS account's IAM roles and users")
    _add_common_options(audit_aws)
    _add_agents_option(audit_aws)
    audit_aws.add_argument("--profile", default=None,
                           help="aws CLI profile for the read-only inventory "
                           "(iam:GetAccountAuthorizationDetails)")
    audit_aws.add_argument("--inventory", default=None, metavar="FILE",
                           help="use a saved 'aws iam get-account-authorization-details' "
                           "output instead of calling AWS")
    audit_aws.add_argument("--would-restrict", action="store_true",
                           help="print only the identities the compiled policy would restrict")
    audit_kube = audit_sub.add_parser(
        "kubernetes", help="a cluster's ServiceAccounts, RBAC subjects and escape permissions")
    _add_common_options(audit_kube)
    _add_agents_option(audit_kube)
    audit_kube.add_argument("--context", dest="kube_context", default=None,
                            help="kube context to read (read-only: get and SubjectAccessReviews)")
    audit_kube.add_argument("--inventory", default=None, metavar="FILE",
                            help="use a saved inventory (JSON) instead of calling the cluster")
    audit_kube.add_argument("--save-inventory", default=None, metavar="FILE",
                            help="also write the collected inventory here")
    audit_kube.add_argument("--would-restrict", action="store_true",
                            help="print only the identities the compiled policies would "
                            "restrict")

    report_parser = subparsers.add_parser(
        "report",
        help="Read-only: what the compiled server-side policies have denied (preview)")
    report_sub = report_parser.add_subparsers(dest="target", required=True)
    report_aws = report_sub.add_parser(
        "aws", help="denials by the compiled SCPs, from CloudTrail: real vs test, per rule; "
        "zero real denials over --quiet-days is a warning")
    report_aws.add_argument("--compiled", required=True, metavar="DIR",
                            help="the 'aegis compile aws --out' directory (manifest.json)")
    events_src = report_aws.add_mutually_exclusive_group(required=True)
    events_src.add_argument("--events", nargs="+", metavar="FILE",
                            help="CloudTrail events: 'aws cloudtrail lookup-events' output, "
                            "CloudTrail log files (Records, .gz ok) or JSON lines")
    events_src.add_argument("--collect", action="store_true",
                            help="read events with 'aws cloudtrail lookup-events' (read-only)")
    report_aws.add_argument("--days", type=int, default=30,
                            help="with --collect: how far back, 1..90 (default 30)")
    report_aws.add_argument("--profile", default=None, help="with --collect: aws CLI profile")
    report_aws.add_argument("--region", default=None, help="with --collect: region to read")
    report_aws.add_argument("--policy-id", action="append", default=[], metavar="p-...",
                            help="Organizations id of an attached Aegis SCP (repeatable); "
                            "needed to attribute denials to Aegis")
    report_aws.add_argument("--test-principal", action="append", default=[], metavar="GLOB",
                            help="principal ARN glob whose denials are deliberate tests "
                            "(repeatable), e.g. 'arn:aws:iam::*:role/aegis-test-*'")
    report_aws.add_argument("--quiet-days", type=int, default=30,
                            help="warn when no real denial in a window at least this long "
                            "(default 30)")
    report_aws.add_argument("--since", default=None, help="ISO 8601 start of the window")
    report_aws.add_argument("--json", action="store_true", help="machine-readable output")
    report_kube = report_sub.add_parser(
        "kubernetes", help="requests the compiled admission policies denied (or warned about, "
        "report-only), from the API server's audit log: real vs test, per rule; zero real "
        "denials over --quiet-days is a warning")
    report_kube.add_argument("--compiled", required=True, metavar="DIR",
                             help="the 'aegis compile kubernetes --out' directory "
                             "(manifest.json)")
    report_kube.add_argument("--audit-log", nargs="+", required=True, metavar="FILE",
                             help="API server audit events: --audit-log-path files (JSON "
                             "lines, .gz ok), an EventList, or 'aws logs filter-log-events' "
                             "output for EKS")
    report_kube.add_argument("--test-principal", action="append", default=[], metavar="GLOB",
                             help="username glob whose denials are deliberate tests "
                             "(repeatable), e.g. 'system:serviceaccount:aegis-test:*'")
    report_kube.add_argument("--quiet-days", type=int, default=30,
                             help="warn when no real denial in a window at least this long "
                             "(default 30)")
    report_kube.add_argument("--since", default=None, help="ISO 8601 start of the window")
    report_kube.add_argument("--json", action="store_true", help="machine-readable output")

    agents_parser = subparsers.add_parser(
        "agents",
        help="Verify agents.yaml (the identity model server-side enforcement is compiled "
        "for) and print it: mode, enforcement, break-glass, trusted or agent identities, "
        "warnings; exit 1 on any identity-model warning",
    )
    _add_common_options(agents_parser)
    _add_agents_option(agents_parser)

    sources_parser = subparsers.add_parser(
        "sources",
        help="Report every constraint's source verification: which transport (git, file), "
        "the verified principal, or why it is quarantined; exit 1 if any is",
    )
    _add_common_options(sources_parser)

    hook_parser = subparsers.add_parser(
        "hook",
        help="Run as a coding agent's pre-tool hook: read its JSON payload on stdin, answer "
        "in its format (see 'aegis install')",
    )
    hook_parser.add_argument("agent", choices=hook_module.AGENTS)
    hook_parser.add_argument(
        "--escalate-as",
        choices=("ask", "deny"),
        default="ask",
        help="what an ESCALATE verdict becomes: 'ask' the user (default, where the agent "
        "supports it; Codex does not, so it always denies) or 'deny'",
    )
    hook_parser.add_argument(
        "check_args",
        nargs=argparse.REMAINDER,
        help="extra 'aegis check command' options after --, e.g. -- --fail-closed",
    )

    install_parser = subparsers.add_parser(
        "install", help="Register 'aegis hook' in a coding agent's hook config"
    )
    install_parser.add_argument("agent", choices=hook_module.AGENTS)
    scope = install_parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--user", action="store_true", help="install for every project (the user's config)"
    )
    scope.add_argument(
        "--project", default=".", help="project directory to install into (default: .)"
    )
    install_parser.add_argument(
        "--remove", action="store_true", help="remove the aegis hook instead"
    )
    budget_flag = install_parser.add_mutually_exclusive_group()
    budget_flag.add_argument(
        "--budget", dest="budget", action="store_true", default=None,
        help="install the budget-cap hooks (every tool call, and the prompt hook where the "
        "agent has one) even if no budget.yaml is found now",
    )
    budget_flag.add_argument(
        "--no-budget", dest="budget", action="store_false",
        help="install only the shell-command hook (default: budget hooks when the policy "
        "directory that applies holds a budget.yaml)",
    )
    install_parser.add_argument(
        "--escalate-scripts", action="store_true",
        help="register the hook with '-- --escalate-scripts': commands that run a script, a "
        "task runner, inline or piped code ask first (block where the agent has no ask)",
    )

    budget_parser = subparsers.add_parser(
        "budget", help="The session budget cap: status, check, and the signed day reset "
        "(docs/budget.md)")
    budget_sub = budget_parser.add_subparsers(dest="budget_command", required=True)

    def _budget_common(p):
        p.add_argument("--project", default=".",
                       help="project directory (default: .); its policy directory is found as "
                       "the hook finds it")
        p.add_argument("--key", help="signing key (file:PATH, env:VAR or hex)")
        p.add_argument("--insecure", action="store_true",
                       help="do not verify signatures (not accepted by reset)")

    status_p = budget_sub.add_parser(
        "status", help="today's project total and each session in it, rebuilt from the logs")
    _budget_common(status_p)
    status_p.add_argument("--agent", choices=sorted(BUDGET_AGENTS))
    status_p.add_argument("--json", action="store_true", help="machine-readable output")
    check_p = budget_sub.add_parser(
        "check", help="exit 0 under budget, 3 over (65: budget.yaml unusable, 66: no budget)")
    _budget_common(check_p)
    check_p.add_argument("--agent", choices=sorted(BUDGET_AGENTS),
                         help="with --session: also check that session's limit")
    check_p.add_argument("--session", help="a session id of --agent")
    reset_p = budget_sub.add_parser(
        "reset", help="acknowledge one day's incomplete history (signed with the policy key), "
        "so on_unknown_log: deny stops denying for it")
    _budget_common(reset_p)
    reset_p.add_argument("--day", nargs="?", const="today", required=True,
                         help="the day to acknowledge, YYYY-MM-DD (default: today in the "
                         "policy's tz)")

    return parser


def _parse_now(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        now = datetime.fromisoformat(value)
    except ValueError as exc:
        raise DataError(f"--now {value!r} is not an ISO8601 timestamp: {exc}") from None
    if now.tzinfo is None:
        raise DataError("--now must include a timezone offset")
    return now


# Binaries whose argv legitimately carries a script string ("psql -c
# 'DELETE ...; SELECT 1'", "mongosh --eval 'db.x.drop()'"): their parsers
# classify that string themselves, so the compound-shell check is skipped.
_SCRIPT_ARGUMENT_BINARIES = {"psql", "mysql", "sqlite3", "mongosh", "alembic", "flyway",
                             "rails", "prisma"}


def _shell_fragment(tok: str) -> bool:
    """Whether an argv element is a shell operator or a substitution rather than one
    argument (see :data:`_SHELL_OPERATOR_TOKENS`). An element made only of blanks around
    a newline is the newline control operator; one made only of blanks is an empty word
    and passes."""
    bare = tok.strip(" \t\r\n")
    if bare == "" and "\n" not in tok:
        return False
    return (bare in _SHELL_OPERATOR_TOKENS
            or _REDIRECTION_RE.fullmatch(bare) is not None
            or tok.startswith(_PROCESS_SUBSTITUTION_STARTS)
            or any(m in tok for m in _SHELL_SUBSTITUTION_MARKERS))


def _reject_compound_argv(argv: list[str]) -> None:
    """An argv whose elements look like a split shell line can't be evaluated by the argv
    parsers; refuse it as a usage error instead of treating ``;`` as a resource name.
    Metacharacters inside an element (a JSON patch, a jsonpath filter) are its text."""
    if os.path.basename(argv[0]) in _SCRIPT_ARGUMENT_BINARIES:
        return
    for tok in argv:
        if _shell_fragment(tok):
            raise UsageError(
                f"compound shell command not supported (token {tok!r}); "
                "use 'aegis check command' or --split-compound, or check each simple "
                "command separately"
            )


def _intents_from_shell_string(command: str) -> list[InfrastructureIntent]:
    try:
        return intents_from_command(command)
    except ShellRejected as exc:
        raise UsageError(f"command rejected: {exc.reason}{_rejected_part(command)}") from None


def _rejected_part(command: str) -> str:
    """`` in 'echo "exit=$?"'`` for the first part of a compound command that
    cannot be checked, so the caller knows which one to change; ``""`` for a
    simple command."""
    segments = split_segments(command) or []
    if len([text for text, _sep in segments if text.strip()]) < 2:
        return ""
    for text, _sep in segments:
        try:
            intents_from_command(text)
        except ShellRejected:
            return f" in {text.strip()!r}"
        except ValueError:
            continue
    return ""


# --- signing key resolution ------------------------------------------------------


def _resolve_key(args: argparse.Namespace, warnings: list[str]) -> tuple[bytes | None, bool]:
    """``(key, insecure)`` per the module docstring's resolution order.
    Records the ``using example signing key`` / ``insecure`` warnings;
    raises :class:`DataError` when there is no key and no ``--insecure``."""
    if args.insecure:
        warnings.append(WARN_INSECURE)
        return None, True
    if args.key:
        return signing.load_key(args.key), False
    if os.environ.get(SIGNING_KEY_ENV):
        return signing.load_key(f"env:{SIGNING_KEY_ENV}"), False
    example = os.path.join(os.path.dirname(os.path.abspath(args.constraints)), EXAMPLE_KEY_NAME)
    if os.path.exists(example):
        warnings.append(WARN_EXAMPLE_KEY)
        return signing.load_key(f"file:{example}"), False
    raise DataError(NO_KEY_MESSAGE)


def _resolve_config_paths(args: argparse.Namespace) -> None:
    """Fills in any of ``--constraints``/``--authority``/``--environments``/
    ``--plan-constraints`` the caller left unset (``None``) from
    ``--config-dir`` (see ``aegis_core.config``). ``--environments`` and
    ``--plan-constraints`` are allowed to stay ``None`` (those features are
    just skipped); ``--constraints``/``--authority`` are not, and a search
    that finds nothing for them is a hard ``ConfigNotFoundError`` (exit 66)
    -- falling back to the historical ``data/*.example.yaml`` paths only
    when neither a config dir nor an explicit path is available, so a repo
    checkout with no ``.aegis``/env var still works."""
    needs_any = any(
        getattr(args, name) is None
        for name in ("constraints", "authority", "environments", "plan_constraints")
    )
    if not needs_any:
        return
    search = config_module.search_config_dir(args.config_dir)
    resolved = (
        config_module.resolve_defaults(search.found)
        if search.found is not None
        else config_module.ResolvedConfig()
    )
    if args.constraints is None:
        args.constraints = resolved.constraints
    if args.authority is None:
        args.authority = resolved.authority
    if args.environments is None:
        args.environments = resolved.environments
    if args.plan_constraints is None:
        args.plan_constraints = resolved.plan_constraints

    if args.constraints is None and os.path.exists(DEFAULT_CONSTRAINTS):
        args.constraints = DEFAULT_CONSTRAINTS
    if args.authority is None and os.path.exists(DEFAULT_AUTHORITY):
        args.authority = DEFAULT_AUTHORITY

    if args.constraints is None or args.authority is None:
        searched = ", ".join(str(p) for p in search.searched)
        raise ConfigNotFoundError(
            f"no config found (searched: {searched}); run 'aegis init <dir>'"
        )


def _git_source_fetcher(args: argparse.Namespace, load: dict) -> GitSourceFetcher | None:
    """A :class:`GitSourceFetcher` when a ``repos.yaml`` is given or sits
    next to the constraints file; ``None`` otherwise. ``repos.yaml`` without
    a ``signers.yaml`` is a data error: git sources cannot verify anyone."""
    base = os.path.dirname(os.path.abspath(args.constraints))
    repos = args.repos or os.path.join(base, REPOS_FILE)
    if not os.path.exists(repos):
        if args.repos:
            raise FileNotFoundError(2, "No such file or directory", repos)
        return None
    signers = args.signers or os.path.join(base, SIGNERS_FILE)
    if not os.path.exists(signers):
        raise DataError(f"{repos} is configured but there is no {signers}: git sources need "
                        "a signers file to verify commit signatures")
    warnings: list[str] = []
    fetcher = GitSourceFetcher(
        load_repos(repos, warnings=warnings, **load),
        load_signers(signers, warnings=warnings, **load),
        max_source_age=args.max_source_age * 3600 if args.max_source_age is not None else None,
    )
    fetcher.warnings[:0] = warnings
    return fetcher


def _default_sources(args: argparse.Namespace) -> str | None:
    """``--sources`` as given; ``''`` disables; ``None`` means the
    ``sources`` directory next to the constraints file, when it exists."""
    if args.sources is not None:
        return args.sources or None
    candidate = os.path.join(os.path.dirname(os.path.abspath(args.constraints)), SOURCES_DIR_NAME)
    return candidate if os.path.isdir(candidate) else None


# --- output ----------------------------------------------------------------


class _Output:
    """Collects what the run prints. ``claude-hook`` style suppresses the
    per-intent/plan lines entirely and prints one decision object at the
    end; every other style prints as it goes."""

    def __init__(self, *, pretty: bool, style: str, store_health: StoreHealth):
        self.pretty = pretty
        self.style = style
        self.store_health = store_health
        self.quiet = style == "claude-hook"

    def decision(self, intent: InfrastructureIntent, decision: Decision) -> None:
        if self.quiet:
            return
        if self.pretty:
            if decision.dry_run:
                dry_run_suffix = (
                    f" (dry-run; would be {decision.would_be})"
                    if decision.would_be is not None
                    else " (dry-run; uncovered)"
                )
            else:
                dry_run_suffix = ""
            print(
                f"{decision.verdict}: {intent.provider} {intent.action} {intent.resource}"
                f"{dry_run_suffix}"
            )
            if decision.citations:
                print(f"  citations: {', '.join(decision.citations)}")
            if decision.discarded:
                print(f"  discarded: {decision.discarded}")
            for note in decision.notes:
                print(f"  note: {note}")
            plan_sha = intent.metadata.get("plan_sha256")
            if plan_sha:
                print(f"  plan_sha256: {str(plan_sha)[:12]}")
            resolved = intent.metadata.get("resolved_from_environment")
            if resolved:
                print(f"  resolved_from_environment: {', '.join(resolved)}")
            print(f"  covered: {decision.covered}  latency_ms: {decision.latency_ms:.4f}")
        else:
            payload = {
                "intent": intent.to_dict(),
                "decision": asdict(decision),
                "store_health": self.store_health.to_dict(),
            }
            print(json.dumps(payload))

    def plan(self, plan_decision, *, plan_health: StoreHealth) -> None:
        """Prints the batch-level verdict once, after the per-intent lines."""
        if self.quiet:
            return
        plan_citations = [
            c for c in plan_decision.citations
            if not any(c in d.citations for d in plan_decision.per_intent)
        ]
        if self.pretty:
            print(f"PLAN {plan_decision.verdict}: {plan_decision.n_intents} intent(s)")
            if plan_citations:
                print(f"  plan citations: {', '.join(plan_citations)}")
            for note in plan_decision.notes:
                print(f"  note: {note}")
            if plan_decision.discarded:
                print(f"  discarded: {plan_decision.discarded}")
            if plan_health.quarantined:
                print(f"  plan constraints quarantined at load: {plan_health.quarantined}")
        else:
            payload = {
                "plan": {
                    "verdict": plan_decision.verdict,
                    "n_intents": plan_decision.n_intents,
                    "citations": plan_decision.citations,
                    "plan_citations": plan_citations,
                    "discarded": plan_decision.discarded,
                    "notes": plan_decision.notes,
                    "latency_ms": plan_decision.latency_ms,
                    "quarantined_at_load": self.store_health.quarantined,
                    "store_health": self.store_health.to_dict(),
                    "plan_store_health": plan_health.to_dict(),
                }
            }
            print(json.dumps(payload))

    def finish(self, verdict: str, reason_parts: list[str]) -> None:
        """The trailing STORE line (--pretty) or the claude-hook object."""
        if self.style == "claude-hook":
            if verdict != "ALLOW":
                reason = f"{verdict}: {', '.join(reason_parts) or 'no citations'}"
                print(json.dumps({"decision": "block", "reason": reason}))
                print(f"aegis: {reason}", file=sys.stderr)
            return
        if self.pretty:
            h = self.store_health
            # REVIEW-4 L3: every store_health.warnings entry prints one
            # line under the STORE: summary, alongside the quarantined
            # entries, instead of scattered above it -- everything the
            # store has to say about its own health lives in one place.
            print(
                f"STORE: loaded={h.loaded} quarantined={len(h.quarantined)} "
                f"principals={h.principals}"
            )
            for entry in h.quarantined:
                print(f"  quarantined: {entry['id']} ({entry['reason']})")
            for warning in h.warnings:
                print(f"  warning: {warning}")


class _StructuredLog:
    """Collects one JSON record per decision for ``--log-json`` (every
    verdict -- unlike the ledger, which only ever records executed ALLOWs)
    and per-verdict counts / latencies for ``--metrics-textfile``."""

    def __init__(self, store_health: StoreHealth, constraints_sha256: str):
        self.store_health = store_health
        self.constraints_sha256 = constraints_sha256
        self.records: list[dict] = []
        self.verdict_counts: dict[str, int] = {}
        self.latencies_ms: list[float] = []

    def record(self, *, intent: InfrastructureIntent | None, decision) -> None:
        self.verdict_counts[decision.verdict] = self.verdict_counts.get(decision.verdict, 0) + 1
        self.latencies_ms.append(decision.latency_ms)
        self.records.append(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "intent": intent.to_dict() if intent is not None else None,
                "decision": asdict(decision),
                "store_health": {
                    "loaded": self.store_health.loaded,
                    "quarantined": len(self.store_health.quarantined),
                    "principals": self.store_health.principals,
                },
                "constraints_sha256": self.constraints_sha256,
            }
        )

    def write_log(self, path: str) -> None:
        with open(path, "a") as f:
            for rec in self.records:
                f.write(json.dumps(rec) + "\n")

    def write_metrics(self, path: str) -> None:
        lines = []
        for verdict in ("ALLOW", "ESCALATE", "BLOCK"):
            count = self.verdict_counts.get(verdict, 0)
            lines.append(f'aegis_decisions_total{{verdict="{verdict}"}} {count}')
        lines.append(f"aegis_store_loaded {self.store_health.loaded}")
        lines.append(f"aegis_store_quarantined {len(self.store_health.quarantined)}")
        if self.latencies_ms:
            ordered = sorted(self.latencies_ms)
            for quantile, label in ((0.5, "0.5"), (0.9, "0.9"), (0.99, "0.99")):
                idx = min(len(ordered) - 1, int(quantile * len(ordered)))
                lines.append(
                    f'aegis_decision_latency_ms{{quantile="{label}"}} {ordered[idx]:.4f}'
                )
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")


# --- evaluation --------------------------------------------------------------


def _load_or_data_error(loader, path: str, what: str):
    """Runs a loader, converting malformed-but-parseable files (wrong shape,
    missing keys) into a one-line DataError. Missing files propagate as
    FileNotFoundError (exit 66) and YAML syntax errors as yaml.YAMLError
    (exit 65) untouched."""
    try:
        return loader()
    except (KeyError, TypeError, AttributeError) as exc:
        raise DataError(f"malformed {what} file {path}: {exc.__class__.__name__}: {exc}") from None


def _check_store_health(
    health: StoreHealth, *, constraints_path: str, authority_path: str, max_ratio: float
) -> None:
    """The hard-fail gate: a store this degraded is refused, no verdict."""
    total = health.loaded + len(health.quarantined)
    if health.loaded == 0:
        raise DataError(
            f"constraint store {constraints_path} has 0 loaded constraints "
            f"({len(health.quarantined)} quarantined); refusing to decide"
        )
    if health.principals == 0:
        raise DataError(
            f"authority map {authority_path} grants nothing to anyone (0 principals); "
            "refusing to decide"
        )
    if health.quarantine_ratio > max_ratio:
        raise DataError(
            f"{len(health.quarantined)}/{total} constraints in {constraints_path} quarantined "
            f"(ratio {health.quarantine_ratio:.2f} > --max-quarantine-ratio {max_ratio}); "
            "refusing to decide"
        )


def _open_ledger(
    path: str, store: ConstraintStore, now: datetime | None
) -> DecisionLedger:
    """Picks ``SqliteLedger`` for ``.db``/``.sqlite``/``.sqlite3``, else
    ``JsonlLedger``; sizes its retention window to the largest
    ``rate_limit.per`` in the store; validates every ``rate_limit.key``
    and folds the resulting warnings (and a broken hash chain) into the
    store's warnings so ``store_health`` shows them."""
    rate_limited = [c for c in store.constraints.values() if c.rate_limit]
    max_window = timedelta(hours=24)
    for c in rate_limited:
        max_window = max(max_window, parse_window(c.rate_limit["per"]))
    cls = SqliteLedger if path.lower().endswith(_SQLITE_SUFFIXES) else JsonlLedger
    ledger = cls(path, max_window=max_window)
    for c in rate_limited:
        for warning in ledger.validate_rate_key(c.rate_limit.get("key") or []):
            store.warnings.append(f"{c.id}: {warning}")
    ledger.load(now)
    if not ledger.chain_ok:
        store.warnings.append("ledger: chain-broken")
    if ledger.skipped_lines:
        store.warnings.append(f"ledger: {ledger.skipped_lines} malformed line(s) skipped")
    return ledger


def _load_policy(args: argparse.Namespace):
    """Resolves the config, verifies and loads the authority map and the
    constraint store (with file and git source verification). Returns
    ``(store, authority_map, load, fetcher)``; shared by ``check`` and
    ``sources``."""
    _resolve_config_paths(args)
    if not os.path.exists(args.constraints):
        raise FileNotFoundError(2, "No such file or directory", args.constraints)
    key_warnings: list[str] = []
    key, insecure = _resolve_key(args, key_warnings)
    load = {"key": key, "insecure": insecure}

    authority_map = _load_or_data_error(
        lambda: load_authority_map(args.authority, **load), args.authority, "authority"
    )
    sources = _default_sources(args)
    fetcher = FileSourceFetcher(sources, **load) if sources else None
    git_fetcher = _git_source_fetcher(args, load)
    if fetcher is not None or git_fetcher is not None:
        # always dispatch, so a git: citation is never handed to the file
        # fetcher and is rejected as unknown-repo when git is not configured
        # (with no fetcher at all, ConstraintStore.load rejects it itself)
        fetcher = DispatchingSourceFetcher(fetcher, git_fetcher)
    store = _load_or_data_error(
        lambda: ConstraintStore.load(
            args.constraints, authority_map=authority_map, source_fetcher=fetcher, **load
        ),
        args.constraints,
        "constraints",
    )
    store.warnings[:0] = key_warnings
    return store, authority_map, load, fetcher


def _evaluate(intents: list[InfrastructureIntent], args: argparse.Namespace) -> int:
    now = _parse_now(args.now)
    pretty = bool(args.pretty)
    store, authority_map, load, _fetcher = _load_policy(args)
    plan_store = None
    if args.plan_constraints:
        plan_store = _load_or_data_error(
            lambda: PlanConstraintStore.load(
                args.plan_constraints, authority_map=authority_map, **load
            ),
            args.plan_constraints,
            "plan constraints",
        )

    if plan_store is not None and plan_store.health.quarantine_ratio > args.max_quarantine_ratio:
        ph = plan_store.health
        raise DataError(
            f"{len(ph.quarantined)}/{ph.loaded + len(ph.quarantined)} plan constraints in "
            f"{args.plan_constraints} quarantined (ratio {ph.quarantine_ratio:.2f} > "
            f"--max-quarantine-ratio {args.max_quarantine_ratio}); refusing to decide"
        )

    # a hook decision past its time budget writes nothing (the hook logged its answer)
    ledger = _open_ledger(args.ledger, store, now) \
        if args.ledger and not hook_module.decision_abandoned() else None
    interceptor = AegisInterceptor(
        store,
        ledger=ledger,
        fail_closed=args.fail_closed,
        on_untrusted_match=args.on_untrusted_match,
        escalate_scripts=getattr(args, "escalate_scripts", False),
    )
    env_map = (
        _load_or_data_error(
            lambda: load_environment_map(args.environments, **load),
            args.environments,
            "environments",
        )
        if args.environments
        else EnvironmentMap()
    )
    for w in env_map.warnings:
        if w not in store.warnings:
            store.warnings.append(w)
    for intent in intents:
        if args.resolve_current_context:
            resolve_current_context(intent)
        env_map.annotate(intent)

    health = store.health
    _check_store_health(
        health,
        constraints_path=args.constraints,
        authority_path=args.authority,
        max_ratio=args.max_quarantine_ratio,
    )

    output = _Output(pretty=pretty, style=args.exit_style, store_health=health)
    structured_log = (
        _StructuredLog(health, store.constraints_sha256)
        if (args.log_json or args.metrics_textfile)
        else None
    )

    if plan_store is not None:
        plan_decision = evaluate_plan(interceptor, plan_store, intents, now=now)
        for intent, decision in zip(intents, plan_decision.per_intent):
            output.decision(intent, decision)
            if structured_log is not None:
                structured_log.record(intent=intent, decision=decision)
        output.plan(plan_decision, plan_health=plan_store.health)
        if structured_log is not None:
            structured_log.record(intent=None, decision=plan_decision)
            if args.log_json and not hook_module.decision_abandoned():
                structured_log.write_log(args.log_json)
            if args.metrics_textfile:
                structured_log.write_metrics(args.metrics_textfile)
        reason_parts = list(plan_decision.citations)
        if not reason_parts:
            reason_parts = [n for n in plan_decision.notes if _is_fail_closed_note(n)]
        if not reason_parts:
            for d in plan_decision.per_intent:
                reason_parts.extend(
                    n for n in d.notes if _is_fail_closed_note(n) and n not in reason_parts)
        output.finish(plan_decision.verdict, reason_parts)
        return _EXIT_CODES[args.exit_style][plan_decision.verdict]

    worst = "ALLOW"
    citations: list[str] = []
    fail_closed_notes: list[str] = []
    for intent in intents:
        decision = interceptor.intercept(intent, now=now)
        output.decision(intent, decision)
        if structured_log is not None:
            structured_log.record(intent=intent, decision=decision)
        if _VERDICT_RANK[decision.verdict] > _VERDICT_RANK[worst]:
            worst = decision.verdict
        citations.extend(c for c in decision.citations if c not in citations)
        fail_closed_notes.extend(n for n in decision.notes if _is_fail_closed_note(n))
    if structured_log is not None:
        if args.log_json and not hook_module.decision_abandoned():
            structured_log.write_log(args.log_json)
        if args.metrics_textfile:
            structured_log.write_metrics(args.metrics_textfile)
    output.finish(worst, citations or fail_closed_notes)
    return _EXIT_CODES[args.exit_style][worst]


def _is_fail_closed_note(note: str) -> bool:
    return note.startswith(
        ("fail-closed", "env-unresolved", "namespace-unresolved", "manifest-not-inspected",
         "plan-not-inspected", "target-unresolved", "unknown-target", "ledger:",
         "time-window-unresolved", "runs-code:")
    )


def _strip_leading_separator(argv: list[str]) -> list[str]:
    """argparse.REMAINDER captures a leading "--" as part of the remainder
    when it's used to separate our own flags from the wrapped command; drop
    it if present."""
    if argv and argv[0] == "--":
        return argv[1:]
    return argv


def _read_plan_json(path: str) -> dict:
    with open(path) as f:
        try:
            return json.load(f)
        except json.JSONDecodeError as exc:
            raise DataError(f"{path}: invalid JSON: {exc}") from None


_PLAN_SHAPE_KEY = {
    "terraform": "resource_changes",
    "tofu": "resource_changes",
    "pulumi-preview": "steps",
}


def _require_plan_shape(plan_json: object, target: str, path: str) -> None:
    """Raises ``DataError`` (exit 65) when ``plan_json`` is valid JSON but
    not the plan document ``target`` expects -- e.g. the wrong file, or
    ``{}`` -- instead of letting the parser silently see zero entries and
    the run decide an empty ALLOW (REVIEW-4 L1)."""
    key = _PLAN_SHAPE_KEY[target]
    if not isinstance(plan_json, dict):
        raise DataError(f"{path}: not a {target} plan (expected a JSON object)")
    if key not in plan_json:
        raise DataError(f"{path}: not a {target} plan (missing top-level {key!r})")
    if not isinstance(plan_json[key], list):
        raise DataError(f"{path}: not a {target} plan ({key!r} must be a list)")


def _run_signing(args: argparse.Namespace) -> int:
    source = args.key or (f"env:{SIGNING_KEY_ENV}" if os.environ.get(SIGNING_KEY_ENV) else None)
    if source is None:
        raise UsageError(f"{args.command}: pass --key SOURCE or set {SIGNING_KEY_ENV}")
    key = signing.load_key(source)
    for raw in args.paths:
        if not os.path.exists(raw):
            raise FileNotFoundError(2, "No such file or directory", raw)
    return signing.run(args.command, key, args.paths)


def _run_init(args: argparse.Namespace) -> int:
    written = config_module.init_config_dir(args.dir)
    if written:
        print(f"aegis: wrote {len(written)} file(s) to {args.dir}")
    else:
        print(f"aegis: {args.dir} already has every example file; nothing written")
    print("Next steps:")
    # outside args.dir: a project's .aegis/ is committed, and a key in it would be too
    print('  1. Generate a real signing key:  aegis keygen --out "$HOME/aegis.key"')
    print(
        '  2. Sign your policy files:       aegis sign --key "file:$HOME/aegis.key" '
        f"{args.dir}/*.yaml {args.dir}/sources\n"
        '     and tell aegis where it is:   export AEGIS_SIGNING_KEY="file:$HOME/aegis.key"'
    )
    print(
        f"  3. Replace the *.example.yaml files in {args.dir} with your own constraints.yaml / "
        "authority.yaml / ... (aegis prefers a real file over the .example one when both exist)"
    )
    print(
        "  4. Optional, rules backed by signed Git commits: copy repos.example.yaml and "
        "signers.example.yaml to repos.yaml / signers.yaml (see docs/configuration.md), then "
        "check them with: aegis sources --pretty"
    )
    print(
        "  5. Before compiling server-side policy: copy agents.example.yaml to agents.yaml, "
        "list your break-glass and trusted identities, sign it, then check it with: "
        "aegis agents --pretty"
    )
    return 0


def _transport(source_ref: str, fetcher) -> str:
    if source_ref.startswith(GIT_PREFIX):
        return "git"
    has_file = fetcher is not None and getattr(fetcher, "file_fetcher", fetcher) is not None
    return "file" if has_file else "unchecked"


def _run_sources(args: argparse.Namespace) -> int:
    """``aegis sources``: one line per constraint -- loaded (with the
    principal its source verified) or quarantined (with the reason)."""
    store, _authority, _load, fetcher = _load_policy(args)
    rows = []
    for c in store.constraints.values():
        rows.append({"id": c.id, "status": "ok", "reason": None, "principal": c.principal,
                     "transport": _transport(c.source_ref, fetcher),
                     "source_ref": c.source_ref})
    # Walk the quarantine log entry by entry, in order. Entries that parsed
    # into a Constraint were appended to quarantined_constraints in the same
    # order; "invalid: ..." entries (bad shape, duplicate id) never parsed.
    # Matching by id instead would drop a duplicate-id entry whose id is
    # also a loaded rule, and confuse two quarantined entries sharing an id.
    parsed = iter(store.quarantined_constraints)
    for q in store.health.quarantined:
        c = None if q["reason"].startswith("invalid: ") else next(parsed, None)
        rows.append({"id": q["id"], "status": "quarantined", "reason": q["reason"],
                     "principal": None,
                     "transport": _transport(c.source_ref, fetcher) if c else None,
                     "source_ref": c.source_ref if c else None})
    rows.sort(key=lambda r: (r["status"] != "quarantined", r["id"]))  # stable
    if args.pretty:
        for r in rows:
            label = "OK" if r["status"] == "ok" else f"QUARANTINED ({r['reason']})"
            print(f"{label:<44} {r['id']:<40} {r['principal'] or '-':<12} "
                  f"{r['transport'] or '-':<9} {r['source_ref'] or ''}")
        h = store.health
        print(f"STORE: loaded={h.loaded} quarantined={len(h.quarantined)} "
              f"principals={h.principals}")
        for w in h.warnings:
            print(f"  warning: {w}")
    else:
        for r in rows:
            print(json.dumps(r))
    return 1 if store.health.quarantined else 0


def _sha256_file(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _snapshot_inputs(args: argparse.Namespace, fetcher) -> dict[str, str]:
    """sha256 of every file besides the constraints and authority map that
    shapes a decision, plus the commit each Git source ref points at."""
    base = os.path.dirname(os.path.abspath(args.constraints))
    inputs: dict[str, str] = {}
    for name, path in (
        ("environments", args.environments),
        ("plan_constraints", args.plan_constraints),
        ("repos", args.repos or os.path.join(base, REPOS_FILE)),
        ("signers", args.signers or os.path.join(base, SIGNERS_FILE)),
        ("agents", _agents_path(args)),
    ):
        if path and os.path.exists(path):
            inputs[name] = _sha256_file(path)
    sources = _default_sources(args)
    manifest = os.path.join(sources, "AEGIS-MANIFEST.sig") if sources else None
    if manifest and os.path.exists(manifest):
        inputs["sources_manifest"] = _sha256_file(manifest)
    git = getattr(fetcher, "git_fetcher", None)
    for repo, head in sorted((getattr(git, "ref_heads", None) or {}).items()):
        inputs[f"git:{repo}"] = head
    return inputs


def _verify_snapshot_inputs(args: argparse.Namespace, authority_map, load: dict) -> list[str]:
    """Every decision-shaping file besides the constraints and authority map
    must verify (signature and shape) before its hash may stand in a
    snapshot. The loaders enforce the signature with the resolved key; a
    file that fails raises, which is the right outcome for a snapshot."""
    if load.get("key") is None:
        raise DataError("snapshot: no signing key resolved; cannot verify the policy files")
    if args.environments:
        _load_or_data_error(lambda: load_environment_map(args.environments, **load),
                            args.environments, "environments")
    if args.plan_constraints:
        _load_or_data_error(
            lambda: PlanConstraintStore.load(args.plan_constraints, authority_map=authority_map,
                                             **load),
            args.plan_constraints, "plan constraints")
    warnings: list[str] = []
    agents = _agents_path(args)
    if os.path.exists(agents):
        model = _load_or_data_error(
            lambda: load_identity_model(agents, authority_map=authority_map, **load),
            agents, "agents")
        warnings.extend(f"agents: {w}" for w in model.warnings)
    elif getattr(args, "agents", None):
        raise FileNotFoundError(2, "No such file or directory", args.agents)
    # repos.yaml / signers.yaml were loaded (and signature-checked) by
    # _git_source_fetcher when present
    return warnings


def _agents_path(args: argparse.Namespace) -> str:
    explicit = getattr(args, "agents", None)
    if explicit:
        return explicit
    return os.path.join(os.path.dirname(os.path.abspath(args.constraints)), AGENTS_FILE)


def _load_identity(args: argparse.Namespace):
    """``(model, warnings)`` from agents.yaml, verified like ``aegis agents``."""
    _resolve_config_paths(args)
    path = _agents_path(args)
    if not os.path.exists(path):
        raise FileNotFoundError(2, "No such file or directory", path)
    key_warnings: list[str] = []
    key, insecure = _resolve_key(args, key_warnings)
    load = {"key": key, "insecure": insecure}
    authority_map = _load_or_data_error(
        lambda: load_authority_map(args.authority, **load), args.authority, "authority")
    model = _load_or_data_error(
        lambda: load_identity_model(path, authority_map=authority_map, **load), path, "agents")
    return model, [*key_warnings, *authority_map.warnings, *model.warnings]


def load_budget_with_key(config_dir: Path, extra_args: list[str] | None = None):
    """``(policy, key, insecure)`` for ``budget.yaml`` in a policy directory,
    verified like every other policy file (signature, and its principal must
    hold ``budget``); ``(None, key, insecure)`` when there is no budget. The
    key is resolved as for ``aegis check`` (``--key``/``--insecure`` among
    ``extra_args``, ``$AEGIS_SIGNING_KEY``, the example key next to the
    constraints). Raises when the budget cannot be used."""
    from aegis_core.budget.policy import BUDGET_FILE, load_budget_policy

    path = Path(config_dir) / BUDGET_FILE
    opts = argparse.ArgumentParser(add_help=False)
    opts.add_argument("--key")
    opts.add_argument("--insecure", action="store_true")
    known, _ = opts.parse_known_args(extra_args or [])
    args = argparse.Namespace(config_dir=str(config_dir), constraints=None, authority=None,
                              environments=None, plan_constraints=None, key=known.key,
                              insecure=known.insecure)
    _resolve_config_paths(args)
    key, insecure = _resolve_key(args, [])
    if not path.exists():
        return None, key, insecure
    authority_map = load_authority_map(args.authority, key=key, insecure=insecure)
    policy = load_budget_policy(path, authority_map=authority_map, key=key, insecure=insecure)
    return policy, key, insecure


def _run_budget(args: argparse.Namespace) -> int:
    """``aegis budget status|check|reset`` (docs/budget.md)."""
    from aegis_core.budget import BudgetStore, default_logs, evaluate, price_table, refresh
    from aegis_core.budget.accounting import Snapshot, day_of, find_project_root, rebuild
    from aegis_core.budget.evaluate import Acknowledgement
    from aegis_core.budget.report import (
        check_exit,
        project_status,
        render_status,
        reset_acknowledged,
        write_reset,
    )

    project = Path(args.project).resolve()
    config_dir = hook_module.find_opt_in_config(project)
    if config_dir is None:
        raise ConfigNotFoundError(f"no policy directory for {project} (.aegis/ here or above, "
                                  "$AEGIS_CONFIG_DIR, ~/.config/aegis)")
    extra = [*(["--key", args.key] if args.key else []), *(["--insecure"] if args.insecure
                                                          else [])]
    policy, key, insecure = load_budget_with_key(config_dir, extra)
    if policy is None:
        raise ConfigNotFoundError(f"no budget: {config_dir / 'budget.yaml'} does not exist")
    root = find_project_root(str(project))
    store, logs, prices = BudgetStore(), default_logs(), price_table(policy)
    measured = {a: lg for a, lg in logs.items() if policy.measures(a)}
    now = time.time()
    today = day_of(datetime.fromtimestamp(now, tz=UTC), policy.zone)

    if args.budget_command == "reset":
        if key is None:
            raise UsageError("budget reset must be signed with the policy key; --insecure is "
                             "not accepted")
        if root is None:
            raise DataError(f"{project} is not inside a project with .aegis/: project/day "
                            "totals (and their history) exist only there")
        day = today if args.day == "today" else args.day
        try:
            datetime.strptime(day, "%Y-%m-%d")
        except ValueError:
            raise UsageError(f"--day {day!r} is not YYYY-MM-DD") from None
        # the baseline is the day as the logs show it now: only that is excused
        pd = rebuild(store, measured, root, day, policy.zone)
        path = write_reset(store, root, day, key, Acknowledgement.of(pd), now)
        print(f"aegis budget: history for {day} acknowledged for {root} ({path})")
        return 0

    if args.budget_command == "status":
        if root is None:
            print(f"aegis budget: {project} is not inside a project with .aegis/; only session "
                  "limits apply here")
            return 0
        status = project_status(policy, prices, store, logs, root, now=now, key=key,
                                insecure=insecure, agent=args.agent)
        print(json.dumps(status, indent=2, sort_keys=True) if args.json
              else render_status(status))
        return 0

    # check
    if bool(args.agent) != bool(args.session):
        raise UsageError("--agent and --session go together")
    if args.session:
        if not policy.measures(args.agent):
            print(f"aegis budget: {args.agent} is not measured by this budget")
            return 0
        loc = logs[args.agent].locate(args.session)
        if loc is None:
            raise DataError(f"cannot find the log of {args.agent} session {args.session}")
        snap = refresh(store, measured, loc, policy.zone, now=now, fallback_cwd=str(project))
        ack = None
        if snap.record.project_root:
            # a refresh only updates this session; rebuild the project day from
            # every measured agent's logs, as status and an unscoped check do
            pd = rebuild(store, measured, snap.record.project_root, snap.day, policy.zone)
            snap = Snapshot(snap.record, snap.day, pd, snap.session_usage, pd.usage(),
                            {**pd.providers(), **snap.record.providers})
            ack = reset_acknowledged(store, snap.record.project_root, snap.day, key, insecure)
        verdict = evaluate(policy, prices, snap, ack=ack)
        decision, messages = verdict.decision, verdict.messages
    elif root is None:
        print(f"aegis budget: {project} is not inside a project with .aegis/; pass --agent "
              "and --session to check a session")
        return 0
    else:
        status = project_status(policy, prices, store, logs, root, now=now, key=key,
                                insecure=insecure)
        decision, messages = status["decision"], status["messages"]
    for m in messages:
        print(f"aegis {m}")
    print(f"aegis budget: {'over' if decision == 'deny' else 'under'} budget")
    return check_exit(decision)


def load_budget_for_hook(config_dir: Path, extra_args: list[str] | None = None):
    """The budget policy alone (see :func:`load_budget_with_key`)."""
    return load_budget_with_key(config_dir, extra_args)[0]


def _run_report_aws(args: argparse.Namespace) -> int:
    """``aegis report aws``: read-only. Exit 0 when the compiled SCPs denied real
    calls (or the window is too short to tell), 1 when there were none in at
    least --quiet-days or no denial could be attributed (no --policy-id)."""
    from aegis_core.report_aws import (
        EventsError,
        collect_events,
        coverage_start,
        load_compiled,
        read_events,
    )
    from aegis_core.report_aws import render as render_report
    from aegis_core.report_aws import report as build_report

    since = None
    if args.since:
        since = _parse_now(args.since)
    for pid in args.policy_id:
        if not re.fullmatch(r"p-[a-z0-9]+", pid):
            raise UsageError(f"--policy-id {pid!r} is not an Organizations policy id (p-...)")
    try:
        manifest, policies, coverage = load_compiled(args.compiled)
        until = None
        if args.collect:
            got = collect_events(days=args.days, profile=args.profile, region=args.region)
            events, until = got.events, got.end
            inputs = [(got.events, got.truncated)]
            # the window is the one queried, not just the span of what came back
            since = max(since, got.start) if since else got.start
        else:
            inputs = [read_events(f) for f in args.events]
            events = [e for read, _ in inputs for e in read]
        rep = build_report(events, manifest, policies, coverage=coverage,
                           policy_ids=args.policy_id,
                           test_principals=args.test_principal, quiet_days=args.quiet_days,
                           since=since, until=until, covered_from=coverage_start(inputs))
    except EventsError as exc:
        raise DataError(f"report aws: {exc}") from None
    print(json.dumps(rep.to_dict(), indent=2, sort_keys=True) if args.json
          else render_report(rep))
    return 0 if rep.status == "ok" else 1


def _run_report_kubernetes(args: argparse.Namespace) -> int:
    """``aegis report kubernetes``: read-only. Exit 0 when the compiled admission
    policies failed real requests (or the window is too short to tell), 1 when
    there were none in at least --quiet-days or no events were read."""
    from aegis_core.report_kubernetes import AuditError, load_compiled, read_audit_log
    from aegis_core.report_kubernetes import render as render_report
    from aegis_core.report_kubernetes import report as build_report

    since = _parse_now(args.since) if args.since else None
    try:
        manifest = load_compiled(args.compiled)
        events = [e for f in args.audit_log for e in read_audit_log(f)]
        rep = build_report(events, manifest, test_principals=args.test_principal,
                           quiet_days=args.quiet_days, since=since)
    except AuditError as exc:
        raise DataError(f"report kubernetes: {exc}") from None
    print(json.dumps(rep.to_dict(), indent=2, sort_keys=True) if args.json
          else render_report(rep))
    return 0 if rep.status == "ok" else 1


def _run_audit_aws(args: argparse.Namespace) -> int:
    """``aegis audit-identity aws``: read-only; exit 1 on a problem."""
    from aegis_core.audit_aws import InventoryError, audit, collect_inventory

    model, warnings = _load_identity(args)
    try:
        inventory = (json.loads(Path(args.inventory).read_text()) if args.inventory
                     else collect_inventory(args.profile))
        result = audit(inventory, model)
    except InventoryError as exc:
        raise DataError(f"audit-identity: {exc}") from None
    doc = result.to_dict()
    if args.would_restrict:
        doc = {"account": result.account, "would_restrict": result.would_restrict}
    if not args.pretty:
        print(json.dumps({**doc, "warnings": warnings}, sort_keys=True))
        return 1 if result.problems else 0
    print(f"AUDIT aws account {result.account} ({result.mode}, {result.enforcement})")
    print(f"  would restrict ({len(result.would_restrict)}):")
    for r in result.would_restrict:
        hint = f"  <- {r['hint']}" if r.get("hint") else ""
        print(f"    {r['kind']:<5} {r['arn']}  last used {r['last_used'] or 'never'}{hint}")
    if not args.would_restrict:
        print(f"  exempt ({len(result.exempt)}):")
        for r in result.exempt:
            print(f"    {r['kind']:<5} {r['arn']}")
        print(f"  service-linked, never restricted by SCPs: {len(result.service_linked)}")
        for m in result.missing:
            print(f"  MISSING {m['listed_as']}: {m['arn']} ({m['detail']})")
        for f in result.findings:
            label = "PROBLEM" if f["severity"] == "high" else "note"
            print(f"  {label} {f['kind']}: {f['role']}: {f['detail']} ({f['why']})")
    for w in warnings:
        print(f"  warning: {w}")
    return 1 if result.problems else 0


def _run_audit_kubernetes(args: argparse.Namespace) -> int:
    """``aegis audit-identity kubernetes``: read-only; exit 1 on a problem."""
    from aegis_core.audit_kubernetes import (
        GITOPS_CHECK,
        InventoryError,
        audit,
        collect_inventory,
    )

    model, warnings = _load_identity(args)
    try:
        if args.inventory:
            inventory = json.loads(Path(args.inventory).read_text())
        else:
            inventory = collect_inventory(args.kube_context, model)
            if args.save_inventory:
                Path(args.save_inventory).write_text(json.dumps(inventory, indent=2) + "\n")
        result = audit(inventory, model, args.kube_context or "")
    except InventoryError as exc:
        raise DataError(f"audit-identity: {exc}") from None
    doc = result.to_dict()
    if args.would_restrict:
        doc = {"context": result.context, "would_restrict": result.would_restrict}
    if not args.pretty:
        print(json.dumps({**doc, "warnings": warnings}, sort_keys=True))
        return 1 if result.problems else 0
    print(f"AUDIT kubernetes {result.context or '(current context)'} "
          f"({result.mode}, {result.enforcement})")
    print(f"  would restrict ({len(result.would_restrict)}):")
    for r in result.would_restrict:
        pods = f", {r['pods']} pod(s)" if r.get("pods") else ""
        roles = f"{len(r['bindings'])} binding(s)" if r["bindings"] else "no bindings"
        hint = f"  <- {r['hint']}" if r.get("hint") else ""
        print(f"    {r['kind']:<14} {r['id']}  ({roles}{pods}){hint}")
    if not args.would_restrict:
        print(f"  exempt ({len(result.exempt)}):")
        for r in result.exempt:
            print(f"    {r['kind']:<14} {r['id']}")
        print(f"  control plane, always exempt: {result.control_plane}")
        for m in result.missing:
            print(f"  MISSING {m['listed_as']}: {m['identity']} ({m['detail']})")
        by_identity: dict[str, list[str]] = {}
        gitops = [f for f in result.findings if f["kind"] == GITOPS_CHECK]
        for f in result.findings:
            if f["kind"] != GITOPS_CHECK:
                by_identity.setdefault(f["identity"], []).append(f["kind"])
        for identity, kinds in by_identity.items():
            print(f"  PROBLEM {identity} can: {', '.join(kinds)} (admission cannot see or stop "
                  "these; RBAC must not grant them to an identity the policies restrict)")
        for f in gitops:
            print(f"  PROBLEM {f['identity']} {f['detail']}: {f['why']}")
        if not result.gitops["checked"]:
            print("  GitOps objects NOT CHECKED: the inventory was saved by an earlier version; "
                  "collect it again")
        else:
            print("  GitOps kinds in this cluster: "
                  f"{', '.join(result.gitops['kinds']) or 'none of those looked for'}")
        print(f"  GitOps check: {result.gitops['limits']}")
    for w in warnings:
        print(f"  warning: {w}")
    return 1 if result.problems else 0


def _run_agents(args: argparse.Namespace) -> int:
    """``aegis agents``: verify ``agents.yaml`` (signature, shape, the
    principal's ``identity`` class) and print the identity model."""
    _resolve_config_paths(args)
    path = _agents_path(args)
    if not os.path.exists(path):
        raise FileNotFoundError(2, "No such file or directory", path)
    key_warnings: list[str] = []
    key, insecure = _resolve_key(args, key_warnings)
    load = {"key": key, "insecure": insecure}
    authority_map = _load_or_data_error(
        lambda: load_authority_map(args.authority, **load), args.authority, "authority")
    model = _load_or_data_error(
        lambda: load_identity_model(path, authority_map=authority_map, **load), path, "agents")
    warnings = [*key_warnings, *authority_map.warnings, *model.warnings]
    if args.pretty:
        print(f"AGENTS {model.path}")
        print(f"  mode={model.mode} enforcement={model.enforcement} "
              f"principal={model.principal}")
        for platform in model.platforms:
            print(f"  {platform}:")
            for ident in model.break_glass:
                if ident.platform == platform:
                    print(f"    break-glass  {ident.kind:<16} {ident.id}")
            listed = model.trusted if model.mode == "deny-by-default" else model.agents
            label = "trusted" if model.mode == "deny-by-default" else "agent"
            for ident in listed:
                if ident.platform == platform:
                    print(f"    {label:<12} {ident.kind:<16} {ident.id}")
            if model.mode == "deny-by-default":
                print("    (every other identity is treated as an agent)")
        for w in warnings:
            print(f"  warning: {w}")
    else:
        print(json.dumps({**model.to_dict(), "warnings": warnings}, sort_keys=True))
    return 1 if model.warnings else 0


def _build_snapshot(args: argparse.Namespace):
    """The verified snapshot from signed policy only (shared by ``snapshot``
    and ``compile``). Returns ``(store, snapshot, authority_map, load)``."""
    if args.insecure:
        raise UsageError(f"{args.command}: refusing --insecure; a snapshot must come from "
                         "signed policy")
    if args.sources == "":
        raise UsageError(f"{args.command}: refusing --sources ''; a snapshot needs source "
                         "verification (rules without it are excluded as source-unverified)")
    store, authority_map, load, fetcher = _load_policy(args)
    store.warnings.extend(_verify_snapshot_inputs(args, authority_map, load))
    unsigned = [w for w in store.warnings if w.startswith("unsigned:")]
    if unsigned:
        raise DataError(f"{args.command}: policy is not signed ({unsigned[0]})")
    return store, store.verified_snapshot(inputs=_snapshot_inputs(args, fetcher)), \
        authority_map, load


def _compile_inputs(args: argparse.Namespace):
    """``(store, snapshot, model, env_map, identity path)`` for a compile."""
    store, snap, authority_map, load = _build_snapshot(args)
    path = _agents_path(args)
    if not os.path.exists(path):
        raise DataError(f"compile: no {path}; server-side policy needs the identity model "
                        "(copy agents.example.yaml, see docs/configuration.md)")
    model = _load_or_data_error(
        lambda: load_identity_model(path, authority_map=authority_map, **load), path, "agents")
    env_map = None
    if args.environments:
        env_map = _load_or_data_error(lambda: load_environment_map(args.environments, **load),
                                      args.environments, "environments")
    return store, snap, model, env_map, path


def _report_lost_rules(args: argparse.Namespace, snap) -> None:
    """Says which rules this compile leaves out, and refuses to write when a rule that was
    refused may be one the previous output enforces.

    The snapshot is built from the current files alone, so an edit that is refused
    (unauthorized, forged, ...) takes the accepted version of its rule with it, and a deleted rule
    leaves nothing at all. What was accepted before is known only from the output of the
    previous compile, in the same directory. A refused rule that output does not have, with
    every rule it does have still there, is an addition: leaving it out weakens nothing. A
    deletion is reported and not refused, since the signed policy does not say who made it."""
    from aegis_core.compile import previous_rules

    out = args.out or args.check
    voting = {c.id for c in snap.constraints}
    allowed = set(args.allow_excluded or ())
    # an identical copy of a rule that votes is no rule of its own
    refused = [e for e in snap.excluded
               if e["id"] not in voting or e["reason"] != "invalid: duplicate id"]
    previous = previous_rules(out)
    before = previous or {}
    gone = sorted(set(before) - voting - {e["id"] for e in refused})
    lost = sorted(set(before) - voting)
    for rule_id in gone:
        print(f"aegis: removed: rule {rule_id} is in the previous output in {out} "
              f"({before[rule_id]}) and not in the policy any more; if nobody meant to delete it, "
              "restore it before you apply this output")
    for e in refused:
        copy = "; another entry with this id is" if e["id"] in voting else ""
        print(f"aegis: excluded: rule {e['id']} ({e['reason']}) is not compiled{copy}")
    open_ = [e for e in refused if e["id"] not in allowed]
    if args.check or not open_:
        if previous is None and args.out:
            print(f"aegis: no previous output in {out} to compare with: a rule deleted since an "
                  "earlier compile cannot be reported")
        return
    if previous is not None and not gone and not {e["id"] for e in open_} & set(lost):
        return
    names = ", ".join(f"{e['id']} ({e['reason']})" for e in open_)
    why = (f"there is no previous output in {out} to show that they are new" if previous is None
           else "the previous output has rules that this one would lose: " + ", ".join(
               lost))
    raise DataError(
        f"compile: refusing to write a policy that may be weaker. Excluded: {names}; {why}. "
        "Nothing was written. Restore or fix the rules in the signed policy, or pass "
        "--allow-excluded ID for each excluded rule to compile without it")


def _write_or_check(args: argparse.Namespace, result, snap) -> int | None:
    from aegis_core.compile import check_outputs, write_outputs

    _report_lost_rules(args, snap)
    if args.check:
        drift = check_outputs(args.check, result.files)
        for line in drift:
            print(f"drift: {line}")
        if not drift:
            print(f"aegis: {args.check} matches the current policy "
                  f"(snapshot {snap.digest[:16]})")
        return 1 if drift else 0
    write_outputs(args.out, result.files)
    return None


def _run_compile_kubernetes(args: argparse.Namespace) -> int:
    """``aegis compile kubernetes``: ValidatingAdmissionPolicies for one cluster."""
    from aegis_core.compile import CompileError
    from aegis_core.compile.kubernetes import KubernetesTarget, compile_kubernetes

    store, snap, model, env_map, path = _compile_inputs(args)
    env = None
    if env_map is not None:
        env = (env_map.kubernetes_clusters.get(args.cluster)
               or env_map.kubernetes_contexts.get(args.cluster))
    try:
        result = compile_kubernetes(snap, model,
                                    KubernetesTarget(cluster=args.cluster, env=env,
                                                     escalate=args.escalate),
                                    identity_sha256=_sha256_file(path))
    except (CompileError, ValueError) as exc:
        raise DataError(f"compile: {exc}") from None
    checked = _write_or_check(args, result, snap)
    if checked is not None:
        return checked
    summary = ", ".join(f"{k}={v}" for k, v in result.coverage["summary"].items())
    print(f"aegis: wrote {len(result.manifest['policies'])} ValidatingAdmissionPolicies for "
          f"cluster {args.cluster} to {args.out} (snapshot {snap.digest[:16]}; {summary})")
    if model.enforcement != "enforce":
        print("aegis: agents.yaml is report-only: bindings warn and audit instead of denying")
    for w in [*store.warnings, *(f"agents: {w}" for w in model.warnings)]:
        print(f"  warning: {w}")
    return 0


def _run_compile_aws(args: argparse.Namespace) -> int:
    """``aegis compile aws``: SCPs, coverage and manifest for one account."""
    from aegis_core.compile import CompileError
    from aegis_core.compile.aws import AwsTarget, compile_aws

    store, snap, authority_map, load = _build_snapshot(args)
    path = _agents_path(args)
    if not os.path.exists(path):
        raise DataError(f"compile: no {path}; server-side policy needs the identity model "
                        "(copy agents.example.yaml, see docs/configuration.md)")
    model = _load_or_data_error(
        lambda: load_identity_model(path, authority_map=authority_map, **load), path, "agents")
    env = None
    if args.environments:
        env_map = _load_or_data_error(lambda: load_environment_map(args.environments, **load),
                                      args.environments, "environments")
        env = env_map.aws_accounts.get(args.account)
    try:
        target = AwsTarget(account=args.account, env=env, partition=args.partition,
                           escalate=args.escalate, max_policies=args.max_policies)
        result = compile_aws(snap, model, target, identity_sha256=_sha256_file(path))
    except CompileError as exc:
        raise DataError(f"compile: {exc}") from None
    checked = _write_or_check(args, result, snap)
    if checked is not None:
        return checked
    summary = ", ".join(f"{k}={v}" for k, v in result.coverage["summary"].items())
    print(f"aegis: wrote {len(result.policies)} SCP(s) for account {args.account} to "
          f"{args.out} (snapshot {snap.digest[:16]}; {summary})")
    if not result.deployable:
        print("aegis: agents.yaml is report-only: the SCPs are under report-only/ and are not "
              "for attaching; review coverage.md, then set enforcement: enforce")
    for w in [*store.warnings, *(f"agents: {w}" for w in model.warnings)]:
        print(f"  warning: {w}")
    return 0


def _run_snapshot(args: argparse.Namespace) -> int:
    """``aegis snapshot``: the verified snapshot as JSON (``--pretty`` for a
    summary). Refuses to produce one from policy that was not signature-
    checked, since server-side artifacts are built from it."""
    store, snap, _authority_map, _load = _build_snapshot(args)
    doc = {**snap.to_dict(), "warnings": list(store.warnings)}
    if args.pretty:
        print(f"SNAPSHOT {snap.digest}")
        print(f"  aegis {snap.aegis_version}; verified={len(snap.constraints)} "
              f"excluded={len(snap.excluded)}")
        for e in snap.excluded:
            print(f"  excluded: {e['id']} ({e['reason']})")
        for name, value in snap.inputs.items():
            print(f"  input: {name} {value}")
        for w in store.warnings:
            print(f"  warning: {w}")
    else:
        print(json.dumps(doc, sort_keys=True))
    return 0


def _run_keygen(args: argparse.Namespace) -> int:
    path = config_module.generate_signing_key(args.out)
    print(f"aegis: wrote signing key to {path}")
    return 0


def _run(argv: list[str]) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command in ("sign", "verify"):
        return _run_signing(args)
    if args.command == "init":
        return _run_init(args)
    if args.command == "keygen":
        return _run_keygen(args)
    if args.command == "sources":
        return _run_sources(args)
    if args.command == "snapshot":
        return _run_snapshot(args)
    if args.command == "agents":
        return _run_agents(args)
    if args.command == "compile":
        if args.target == "kubernetes":
            return _run_compile_kubernetes(args)
        return _run_compile_aws(args)
    if args.command == "report":
        if args.target == "kubernetes":
            return _run_report_kubernetes(args)
        return _run_report_aws(args)
    if args.command == "audit-identity":
        if args.target == "kubernetes":
            return _run_audit_kubernetes(args)
        return _run_audit_aws(args)
    if args.command == "hook":
        return hook_module.main_hook(
            args.agent,
            escalate_as=args.escalate_as,
            extra_args=_strip_leading_separator(args.check_args),
        )
    if args.command == "budget":
        return _run_budget(args)
    if args.command == "install":
        return hook_module.main_install(
            args.agent, user=args.user, project=args.project, remove=args.remove,
            budget=args.budget, escalate_scripts=args.escalate_scripts,
        )
    if args.command != "check":
        raise UsageError("unknown command")

    if args.target == "command":
        parts = _strip_leading_separator(args.command_string)
        command = " ".join(parts).strip()
        if not command:
            raise UsageError("check command: no command string given after --")
        return _evaluate(_intents_from_shell_string(command), args)

    if args.target in _ARGV_TARGET_PARSERS:
        target_argv = _strip_leading_separator(args.target_argv)
        if not target_argv:
            raise UsageError(f"check {args.target}: no {args.target} argv given after --")
        if getattr(args, "split_compound", False):
            # The argv *is* the shell text here ("kubectl get pods; kubectl
            # delete node/w1" as one or several tokens), so it is re-joined
            # verbatim, not re-quoted.
            return _evaluate(_intents_from_shell_string(" ".join(target_argv)), args)
        _reject_compound_argv(target_argv)
        intents = mark_config_scope(_ARGV_TARGET_PARSERS[args.target](target_argv))
        return _evaluate(intents, args)

    if args.target == "sql":
        sql_text = sys.stdin.read() if args.sql == "-" else args.sql
        intents = from_sql(sql_text, dialect=args.dialect, database=args.database)
        return _evaluate(intents, args)

    if args.target in ("terraform", "tofu", "pulumi-preview"):
        plan_json = _read_plan_json(args.plan_path)
        # REVIEW-4 L1: valid JSON that isn't a plan (e.g. the wrong file, or
        # an empty `{}`) must not silently parse to zero intents and decide
        # an empty ALLOW -- it's a usage/data mistake, not "nothing to check".
        _require_plan_shape(plan_json, args.target, args.plan_path)
        if args.target == "pulumi-preview":
            intents = from_pulumi_preview(plan_json)
        else:
            intents = from_terraform_plan(plan_json, tool=args.target)
        return _evaluate(intents, args)

    raise UsageError("unknown check target")


def main(argv: list[str] | None = None) -> int:
    """Entry point. Every failure is a one-line ``aegis: error: ...`` on
    stderr with a sysexits code; a traceback never reaches the caller."""
    argv = sys.argv[1:] if argv is None else argv
    _configure_logging()
    try:
        return _run(argv)
    except UsageError as exc:
        print(f"aegis: error: {exc}", file=sys.stderr)
        return EX_USAGE
    except ConfigNotFoundError as exc:
        print(f"aegis: error: {exc}", file=sys.stderr)
        return EX_NOINPUT
    except (FileNotFoundError, IsADirectoryError, PermissionError) as exc:
        target = exc.filename or exc
        print(f"aegis: error: cannot read {target}: {exc.strerror or exc}", file=sys.stderr)
        return EX_NOINPUT
    except (DataError, ValueError, yaml.YAMLError, SignatureError) as exc:
        message = str(exc).replace("\n", " ")
        print(f"aegis: error: {message}", file=sys.stderr)
        return EX_DATAERR
    except Exception as exc:  # noqa: BLE001 - the contract is "never a traceback"
        print(f"aegis: error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return EX_SOFTWARE


if __name__ == "__main__":
    sys.exit(main())
