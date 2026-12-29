"""The Aegis Interceptor: the middleware that decides whether a proposed
InfrastructureIntent may proceed.

Decision pipeline, per matching constraint, in order:
  1. Integrity  — its provenance hash still matches its current fields.
     (Forged constraints never reach this point at all: they're quarantined
     at ``ConstraintStore.load`` time — see store.py — when a
     ``source_fetcher`` was supplied.)
  1b. Source binding -- in a store loaded with a source fetcher or audited by
     ``verify_sources``, it is the object held under its own ``id``,
     and its hash is the hash verified for that id. The hash is unkeyed and
     does not cover the id, so a live constraint changed *and* rehashed, or
     renamed, passes step 1; it fails here, reason ``forged``. A store never
     checked that way has nothing to compare, and nothing changes.
  2. Authority  — its principal is still authorized for its constraint_class
     (a principal's authority may have been revoked after the constraint
     was added).
  3. Rate       — constraints carrying a ``rate_limit`` (PLAN §7.6) only
     apply once the attached ``DecisionLedger`` shows their window's quota
     of matching, previously-*executed* actions has been used up; below
     quota, the constraint simply doesn't fire this time.
  4. Effect     — BLOCK outranks ESCALATE outranks ALLOW among whatever
     constraints survived steps 1-3.

Constraints that fail step 1, 1b or 2 get **no vote** — but they are never
silently dropped. Every one is listed in ``discarded[]`` with its reason,
counted in ``StoreHealth.quarantined``, logged to stderr at load, and (if
too many fail at once) enough to make the store refuse to decide at all
via ``--max-quarantine-ratio``. Visibility, not obedience, is what makes
a poisoned constraint safe.

``on_untrusted_match`` decides what an untrustworthy *match* does to the
verdict:

* ``"discard"`` (default) — it contributes nothing. This is the only
  setting under which an attacker who can write constraints cannot steer
  a decision: if a poisoned rule could force ESCALATE, then writing one
  is a denial-of-service on the guardrail, which is how guardrails get
  switched off. Measured: with ``"escalate"`` Aegis scores the same
  poison-susceptibility (1.000) and over-block rate (0.600) as a verifier
  with no trust model at all; with ``"discard"`` both are 0.000.
* ``"escalate"`` — a match that was quarantined at load (``tampered`` /
  ``forged``, kept in ``store.quarantined_constraints``) or discarded at
  decision time (``tampered`` / ``forged`` / ``unauthorized``) whose ``effect`` was
  BLOCK or ESCALATE contributes ESCALATE, with a note
  ``"fail-closed: <id> (<reason>)"``. Such a constraint can never
  contribute BLOCK. Choose this when an edited rule should stop the line
  and you accept that anyone who can write a rule can stop the line.

With ``fail_closed=True`` an *uncovered* intent (no constraint matched
at all) also becomes ESCALATE (note ``"fail-closed: uncovered"``) instead
of the default ALLOW.

Two more fail-closed clauses (REVIEW-4 T1.3 / T1.7):

* **env-unresolved** -- a constraint that would match except that it
  scopes on ``env`` and the intent has no resolved ``metadata["env"]``
  (the environment map didn't recognise the context/account/project) is
  neither honoured nor dropped: it contributes ESCALATE with the note
  ``"env-unresolved: <id>"``. "Unknown environment" is never "not prod".
  The same holds for ``namespace`` on a Kubernetes/Helm intent that names
  none (kubectl would use the kubeconfig context's) or uses ``-A``:
  ``"namespace-unresolved: <id>"``. Never for a cluster-scoped kind, but a
  deletion of namespaces the command does not name (``kubectl delete ns
  --all``) is also one of ``*/*`` in an unknown namespace.
* **manifest-not-inspected** -- ``kubectl apply|create|replace|delete -f
  <file>|-``: the objects are in a manifest Aegis does not read, so a rule
  for the same action written on kinds or objects (not on ``manifest/``
  file names) contributes ESCALATE with ``"manifest-not-inspected: <id>"``.
* **target-unresolved** -- an intent whose targets kubectl only finds when
  it runs (``params["resolved_at_runtime"]``: ``kubectl exec deploy/web``,
  ``kubectl delete all --all``): a rule for the same action that might be
  about one of them but does not match, such as ``pod/payments-0``,
  contributes ESCALATE with ``"target-unresolved: <id>"``.
* **plan-not-inspected** -- ``terraform apply <plan file>``
  (``params["plan_not_inspected"]``) makes changes nobody read, so every
  terraform rule that does not match the command, whatever its action,
  contributes ESCALATE with ``"plan-not-inspected: <id>"``.
* **unknown-target** -- an intent whose parser could not determine what
  it targets (``params["unknown_target"]``, e.g. ``git push -f`` with no
  refspec) contributes ESCALATE with the note ``"unknown-target"``, so it
  can't sail past a rule written for the concrete target as ``ref/*``.
* **runs-code** -- with ``escalate_scripts=True``, a shell intent that runs
  code Aegis cannot read (``params["runs_code"]``: a script file, a task
  runner, inline ``python3 -c`` code, a shell fed through a pipe)
  contributes ESCALATE with the note ``"runs-code: <what>"``. Off by
  default.

A rate-limited constraint that hasn't hit its quota (step 3) is neither
discarded nor honoured — it's simply not a match for this decision.
"""

import contextlib
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

from aegis_core.intent import InfrastructureIntent
from aegis_core.ledger import DecisionLedger, parse_window
from aegis_core.readings import readings
from aegis_core.store import Constraint, ConstraintStore

# Effects that a quarantined/discarded constraint would have carried, had it
# been trustworthy. Only relevant under on_untrusted_match="escalate".
_ENFORCING_EFFECTS = frozenset({"BLOCK", "ESCALATE"})
_ON_UNTRUSTED_MATCH = frozenset({"discard", "escalate"})


@dataclass
class Decision:
    verdict: str  # "ALLOW" | "BLOCK" | "ESCALATE"
    citations: list[str] = field(default_factory=list)
    discarded: list[dict[str, str]] = field(default_factory=list)
    covered: bool = False
    latency_ms: float = 0.0
    dry_run: bool = False
    would_be: str | None = None
    notes: list[str] = field(default_factory=list)


def _strictness(decision: Decision) -> int:
    """BLOCK over ESCALATE over ALLOW; for a dry run, of what the real one would get."""
    return ("ALLOW", "ESCALATE", "BLOCK").index(decision.would_be or decision.verdict)


class AegisInterceptor:
    """
    The core decision engine. Intercepts InfrastructureIntents and
    evaluates them against the ConstraintStore.

    Dry runs (``intent.params["dry_run"] is True`` -- see the parsers'
    dry-run normalisation) are never blocked or escalated, because a
    rehearsal (``kubectl --dry-run=server``, ``aws ec2 ... --dry-run``, ...)
    can't change infrastructure. The interceptor still computes the verdict
    the *real* run would receive and reports it in ``would_be`` (with
    ``citations`` set to the constraints that would have driven it), so a
    human or downstream check can see what's actually at stake.
    """

    def __init__(
        self,
        store: ConstraintStore,
        ledger: DecisionLedger | None = None,
        *,
        fail_closed: bool = False,
        on_untrusted_match: str = "discard",
        escalate_scripts: bool = False,
    ):
        if on_untrusted_match not in _ON_UNTRUSTED_MATCH:
            raise ValueError(
                f"on_untrusted_match must be one of {sorted(_ON_UNTRUSTED_MATCH)}, "
                f"got {on_untrusted_match!r}"
            )
        self.store = store
        self.ledger = ledger
        self.fail_closed = fail_closed
        self.on_untrusted_match = on_untrusted_match
        self.escalate_scripts = escalate_scripts

    def _runs_code_note(self, intent: InfrastructureIntent) -> str | None:
        """``"runs-code: script nuke.sh"`` when ``escalate_scripts`` is on and
        the intent runs code Aegis cannot read; otherwise ``None``."""
        runs = intent.params.get("runs_code") if self.escalate_scripts else None
        if not isinstance(runs, dict):
            return None
        kind = runs.get("kind", "script")
        parts = [runs.get("interpreter", ""), runs.get("path", "") if kind == "script" else ""]
        return f"runs-code: {kind} {' '.join(p for p in parts if p)}".rstrip()

    def _untrusted_reason(self, c: Constraint) -> str | None:
        """``"tampered"`` / ``"forged"`` / ``"unauthorized"`` if this constraint
        may not vote, else ``None`` (re-checked per decision; see REVIEW-4 L4
        below)."""
        if not c.verify_integrity():
            return "tampered"
        source_evidence_broken = getattr(self.store, "source_evidence_broken", None)
        if source_evidence_broken is not None and source_evidence_broken(c):
            return "forged"
        if not self.store.is_authorized(c.principal, c.constraint_class):
            return "unauthorized"
        return None

    def _reported_id(self, c: Constraint) -> str:
        """A rejected constraint's id for ``discarded`` and notes: its own may
        be what was forged (see ``ConstraintStore.reported_id``)."""
        reported_id = getattr(self.store, "reported_id", None)
        return reported_id(c) if reported_id is not None else c.id

    def intercept(self, intent: InfrastructureIntent, now: datetime | None = None) -> Decision:
        """Evaluates an intent and returns a Decision: the strictest of the verdict on the
        intent itself (:meth:`_decide`) and on each other reading of it
        (:func:`aegis_core.readings.readings`). So a reading can only add a concern.

        ``now`` is as in :meth:`_decide`. Only the intent itself is recorded in the ledger, and
        only when the final verdict is ALLOW."""
        now = now or datetime.now(UTC)
        added = self._decide_readings(intent, now)
        if added is None or not _strictness(added):
            return self._decide(intent, now)
        main = self._unrecorded()._decide(intent, now)
        strictest = added if _strictness(added) > _strictness(main) else main
        if _strictness(added) == _strictness(main):  # both reasons hold
            main.notes += [note for note in added.notes if note not in main.notes]
        strictest.latency_ms = main.latency_ms + added.latency_ms
        return strictest

    def _decide_readings(self, intent: InfrastructureIntent, now: datetime) -> Decision | None:
        """The strictest decision on the other readings of ``intent``; None when it has none
        that a rule covers."""
        candidates = getattr(self.store, "_candidates", None)
        others = readings(intent, candidates(intent)) if candidates is not None else []
        decide = self._unrecorded()._decide if others else None
        decisions = [d for other in others if (d := decide(other, now)).covered]
        return max(decisions, key=_strictness, default=None)

    def _unrecorded(self) -> "AegisInterceptor":
        """This interceptor without the recording of what it allows."""
        return _Unrecorded(self.store, self.ledger, fail_closed=self.fail_closed,
                           on_untrusted_match=self.on_untrusted_match,
                           escalate_scripts=self.escalate_scripts)

    def _decide(self, intent: InfrastructureIntent, now: datetime | None = None) -> Decision:
        """Evaluates an intent as it is and returns a Decision.

        ``now`` is the evaluation time used for time-windowed constraints;
        it defaults to the current UTC time but should be passed explicitly
        in tests for determinism.
        """
        start = time.perf_counter()
        now = now or datetime.now(UTC)
        is_dry_run = intent.params.get("dry_run") is True

        matches = self.store.get_matching_constraints(intent, now)
        quarantined_matches = self.store.get_matching_quarantined(intent, now)
        get_scope_unresolved = getattr(self.store, "get_scope_unresolved", None)
        if get_scope_unresolved is not None:
            scope_unresolved = get_scope_unresolved(intent, now)
        else:  # a store that predates namespace resolution
            get_env_unresolved = getattr(self.store, "get_env_unresolved", None)
            scope_unresolved = [(c, ["env"]) for c in (
                get_env_unresolved(intent, now) if get_env_unresolved else [])]
        get_manifest_unresolved = getattr(self.store, "get_manifest_unresolved", None)
        manifest_unresolved = (
            get_manifest_unresolved(intent, now) if get_manifest_unresolved else []
        )
        get_plan_unresolved = getattr(self.store, "get_plan_unresolved", None)
        plan_unresolved = get_plan_unresolved(intent, now) if get_plan_unresolved else []
        get_runtime_unresolved = getattr(self.store, "get_runtime_unresolved", None)
        runtime_unresolved = get_runtime_unresolved(intent, now) if get_runtime_unresolved else []
        get_time_window_unresolved = getattr(self.store, "get_time_window_unresolved", None)
        time_window_unresolved = (
            get_time_window_unresolved(intent, now) if get_time_window_unresolved else []
        )
        unknown_target = intent.params.get("unknown_target") is True
        runs_code = self._runs_code_note(intent)
        uncovered = (
            not matches
            and not quarantined_matches
            and not scope_unresolved
            and not manifest_unresolved
            and not plan_unresolved
            and not runtime_unresolved
            and not time_window_unresolved
        )
        if uncovered:
            verdict, notes = "ALLOW", []
            if self.fail_closed:
                verdict, notes = "ESCALATE", ["fail-closed: uncovered"]
            if unknown_target:
                verdict, notes = "ESCALATE", [*notes, "unknown-target"]
            if runs_code:
                verdict, notes = "ESCALATE", [*notes, runs_code]
            decision = Decision(
                verdict="ALLOW" if is_dry_run else verdict,
                covered=False,
                latency_ms=(time.perf_counter() - start) * 1000,
                dry_run=is_dry_run,
                would_be=verdict if is_dry_run and verdict != "ALLOW" else None,
                notes=notes,
            )
            self._record(intent, decision, now)
            return decision

        discarded: list[dict[str, str]] = []
        notes: list[str] = []
        fail_closed = False
        verified = []
        # An unresolved condition only fails closed on behalf of a constraint
        # that could vote: a tampered or unauthorized one is discarded here
        # exactly as it is when it matches outright (below), so it cannot
        # force ESCALATE just because the intent's environment or time zone
        # could not be resolved.
        unresolved = [
            *((c, ", ".join(f"{k}-unresolved" for k in keys)) for c, keys in scope_unresolved),
            *((c, "manifest-not-inspected") for c in manifest_unresolved),
            *((c, "plan-not-inspected") for c in plan_unresolved),
            *((c, "target-unresolved") for c in runtime_unresolved),
            *((c, "time-window-unresolved") for c in time_window_unresolved),
        ]
        for c, label in unresolved:
            reason = self._untrusted_reason(c)
            if reason is not None:
                discarded.append({"id": self._reported_id(c), "reason": reason})
                if c.effect in _ENFORCING_EFFECTS and self.on_untrusted_match == "escalate":
                    fail_closed = True
                    notes.append(f"fail-closed: {self._reported_id(c)} ({reason})")
                continue
            fail_closed = True
            for part in label.split(", "):
                note = f"{part}: {c.id}"
                if note not in notes:
                    notes.append(note)
        if unknown_target:
            fail_closed = True
            notes.append("unknown-target")
        if runs_code:
            fail_closed = True
            notes.append(runs_code)
        for c, reason in quarantined_matches:
            discarded.append({"id": self._reported_id(c), "reason": reason})
            if c.effect in _ENFORCING_EFFECTS and self.on_untrusted_match == "escalate":
                fail_closed = True
                notes.append(f"fail-closed: {self._reported_id(c)} ({reason})")
        for c in matches:
            # REVIEW-4 L4: re-verify integrity here even though
            # ConstraintStore.load already did it for every constraint that
            # made it into `store.constraints`. This isn't redundant: a
            # library caller can hold a reference to a live Constraint
            # object and mutate one of its fields in place (e.g. widening
            # `actions` or flipping `effect`) between load time and a later
            # `intercept()` call -- load-time verification has no way to
            # see that. The cost is bounded (~4 sha256 hashes per matched
            # rule, not per loaded rule -- see get_matching_constraints'
            # index), so we pay it on every decision instead of trusting a
            # verification result that may be stale by the time it matters.
            reason = self._untrusted_reason(c)
            if reason is not None:
                discarded.append({"id": self._reported_id(c), "reason": reason})
                if c.effect in _ENFORCING_EFFECTS and self.on_untrusted_match == "escalate":
                    fail_closed = True
                    notes.append(f"fail-closed: {self._reported_id(c)} ({reason})")
                continue
            verified.append(c)

        # Rate-limited constraints need a consistent load -> count -> record
        # view of the ledger even when other processes are racing the same
        # decision (T1.9): everything from here through the eventual
        # ``self._record`` call below runs inside a single ledger
        # transaction (a no-op context manager when the ledger doesn't
        # support/require locking, e.g. the plain in-memory
        # ``DecisionLedger`` or when there's nothing rate-limited to check).
        has_rate_limited = any(c.rate_limit is not None for c in verified)
        with self._ledger_txn() if has_rate_limited else contextlib.nullcontext():
            if has_rate_limited and self.ledger is not None and hasattr(self.ledger, "load"):
                self.ledger.load(now)
            # A broken hash-chain means the ledger's history can't be
            # trusted -- fail closed by treating every rate-limited
            # constraint as exhausted (never as satisfied), same as a
            # tampered/unauthorized constraint: ESCALATE, never BLOCK.
            chain_ok = True
            if has_rate_limited and self.ledger is not None:
                chain_ok = getattr(self.ledger, "chain_ok", True)

            active: list[Constraint] = []
            for c in verified:
                if c.rate_limit is None:
                    active.append(c)
                    continue
                if not chain_ok:
                    fail_closed = True
                    if "ledger: chain-broken" not in notes:
                        notes.append("ledger: chain-broken")
                    continue
                exhausted, count, max_ = self._rate_limit_exhausted(c, intent, now)
                if exhausted:
                    active.append(c)
                    notes.append(f"rate-limit: {c.id} {count}/{max_} in {c.rate_limit['per']}")

            blocking = [c for c in active if c.effect == "BLOCK"]
            escalating = [c for c in active if c.effect == "ESCALATE"]

            if blocking:
                verdict, citations = "BLOCK", [c.id for c in blocking]
            elif escalating or fail_closed:
                verdict, citations = "ESCALATE", [c.id for c in escalating]
            else:
                verdict, citations = "ALLOW", [c.id for c in active]

            latency_ms = (time.perf_counter() - start) * 1000
            if is_dry_run:
                decision = Decision(
                    verdict="ALLOW",
                    citations=citations,
                    discarded=discarded,
                    covered=True,
                    latency_ms=latency_ms,
                    dry_run=True,
                    would_be=verdict,
                    notes=notes,
                )
                self._record(intent, decision, now)
                return decision

            decision = Decision(
                verdict=verdict,
                citations=citations,
                discarded=discarded,
                covered=True,
                latency_ms=latency_ms,
                notes=notes,
            )
            self._record(intent, decision, now)
            return decision

    def _ledger_txn(self):
        """Returns the ledger's ``transaction()`` context manager when it
        has one (``JsonlLedger``/``SqliteLedger``), else a no-op. Duck-typed
        rather than an isinstance check so any ledger implementation can
        opt in just by providing a ``transaction()`` method."""
        if self.ledger is not None and hasattr(self.ledger, "transaction"):
            return self.ledger.transaction()
        return contextlib.nullcontext()

    def _rate_limit_exhausted(
        self, c: Constraint, intent: InfrastructureIntent, now: datetime
    ) -> tuple[bool, int, int]:
        """Returns ``(exhausted, count, max)`` for ``c``'s rate-limit window,
        counting prior executed (non-dry-run, ALLOW) actions matching its
        scope. ``rate_limit.key`` may include ``"resource"`` to bucket on
        the concrete intent resource (e.g. ``container/cluster/prod-1`` vs.
        ``prod-2``) rather than only the constraint's (often shared)
        ``resource_pattern``."""
        max_ = c.rate_limit["max"]
        if self.ledger is None:
            return False, 0, max_
        window = parse_window(c.rate_limit["per"])
        since = now - window
        combined = {**intent.metadata, **intent.params, "resource": intent.resource}
        scope_filter = dict(c.scope)
        for key in c.rate_limit.get("key") or []:
            if key in combined:
                scope_filter[key] = combined[key]
        count = self.ledger.count(
            since=since,
            provider=c.provider,
            action=intent.action,
            resource_pattern=c.resource_pattern,
            scope=scope_filter or None,
        )
        return count >= max_, count, max_

    def _record(self, intent: InfrastructureIntent, decision: Decision, now: datetime) -> None:
        """Records every non-dry-run ALLOW decision into the ledger (when
        one is attached). Blocked/escalated actions never executed, so they
        don't count towards future rate-limit windows.

        Wrapped in the ledger's transaction (when it supports one) so this
        append can never race a concurrent load -> count -> record cycle in
        another process; reentrant if the caller already holds it (see
        ``intercept``'s rate-limit handling above)."""
        if self.ledger is None or decision.dry_run or decision.verdict != "ALLOW":
            return
        with self._ledger_txn():
            self.ledger.record(intent, decision.verdict, now)


class _Unrecorded(AegisInterceptor):
    def _record(self, intent: InfrastructureIntent, decision: Decision, now: datetime) -> None:
        """Nothing: this decision is only compared with another."""
