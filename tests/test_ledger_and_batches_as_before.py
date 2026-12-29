"""A whole evaluation is never looser than in commit 5cd6881, ledger included: several rules, rate
limits, several objects in a command and several commands on a line.

The other readings of a command (aegis_core.readings) are decided without the ledger, after the
evaluation the command had. So the ledger is what that commit leaves, byte for byte, and each
verdict that depends on it is too. ``fixtures/batches_5cd6881.txt`` has the aggregate verdict and a
digest of the ledger after each line, for every set of rules and kind of ledger. To write it again,
run this file with the ``src`` of that commit first on the path."""

import contextlib
import datetime as dt
import hashlib
import io
import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

from aegis_core import interceptor as interceptor_module
from aegis_core.cli import main
from aegis_core.interceptor import AegisInterceptor
from aegis_core.ledger import DecisionLedger, JsonlLedger, SqliteLedger
from aegis_core.parser import from_kubectl_multi
from aegis_core.plan import PlanConstraintStore, evaluate_plan
from aegis_core.store import Constraint, ConstraintStore

FIXTURE = Path(__file__).parent / "fixtures" / "batches_5cd6881.txt"
NOW = dt.datetime(2026, 12, 28, 12, tzinfo=dt.UTC)
ORDER = ["ALLOW", "ESCALATE", "BLOCK"]


def _rule(id, pattern, *, limit=None, key=None, effect="BLOCK", namespace=None):
    rate = {"max": limit, "per": "1h", **({"key": key} if key else {})} if limit else None
    return Constraint.create(
        id=id, provider="kubernetes", resource_pattern=pattern, actions={"delete"}, effect=effect,
        constraint_class="deletion", principal="admin", source_ref="t", rule_text=id,
        scope={"namespace": namespace} if namespace else {}, rate_limit=rate,
        source_timestamp="2026-09-28T00:00:00+00:00")


RULES = {
    "review": [_rule("widget", "widget.example.com/a"), _rule("limit", "*/*", limit=1)],
    "limit-2": [_rule("widget", "widget/*"), _rule("limit", "*/*", limit=2)],
    "by-resource": [_rule("wild", "*.apps/a"), _rule("limit", "*/*", limit=1, key=["resource"])],
    "by-namespace": [_rule("wild", "node*.example.com/*", namespace="prod"),
                     _rule("limit", "*/*", limit=1, key=["namespace"])],
    "on-a-kind": [_rule("wild", "*.v1.apps/*"), _rule("nodes", "node/*", limit=1),
                  _rule("ask", "deployment/*", limit=2, effect="ESCALATE")],
    "wild-limit": [_rule("wild", "*.apps/*", limit=1), _rule("custom", "clusternode.x.io/*")],
    "two-limits": [_rule("one", "*/*", limit=3), _rule("two", "node/*", limit=1),
                   _rule("widget", "widget/a", effect="ESCALATE")]}

# Each line is a batch; the ledger goes on from one line to the next.
LINES = [
    ["delete nodes.example.com/a node/b"],
    ["delete nodes.example.com a", "delete node b"],
    ["delete node/b nodes.example.com/a node/c"],
    ["delete deployments.app a", "delete deploy b", "delete pod c"],
    ["delete deploy,nodes.example.com --all"],
    ["delete deployment.example.com/a deploy/b", "delete widget.example.com a"],
    ["delete nodes.example.com a --dry-run=client", "delete node b"],
    ["delete nodes.example.com a -n prod", "delete node b -n prod", "delete pod a -n dev"],
    ["get nodes.example.com a", "delete nodes.exam a", "delete node a"],
    ["delete -f x.yaml", "delete nodes.example.com a", "delete ns prod"]]


def _store(rules):
    store = ConstraintStore(authority_map={"admin": {"deletion"}})
    for rule in rules:
        store.add_constraint(rule)
    return store


def _ledger(kind, folder, filled):
    """An empty ledger, or one with old records a load drops and one that counts. Not loaded:
    who loads it first, and when, shows in its hash chain."""
    ledger = {"memory": lambda: DecisionLedger(), "jsonl": lambda: JsonlLedger(folder / "l.jsonl"),
              "sqlite": lambda: SqliteLedger(folder / "l.db")}[kind]()
    if filled:
        (pod,) = from_kubectl_multi(["kubectl", "delete", "pod", "old"])
        for age in (90, 80, 70, 0.5):
            ledger.record(pod, "ALLOW", NOW - dt.timedelta(hours=age))
        if kind != "memory":
            ledger = type(ledger)(ledger.path)
    return ledger


def _content(ledger):
    if isinstance(ledger, JsonlLedger):
        return ledger.path.read_text() if ledger.path.exists() else ""
    if isinstance(ledger, SqliteLedger):
        if not ledger.path.exists():
            return ""
        with contextlib.closing(sqlite3.connect(ledger.path)) as db:
            return json.dumps(db.execute("SELECT * FROM records ORDER BY id").fetchall())
    return json.dumps([r.to_dict() for r in ledger.records])


def _run(name, kind, filled, through):
    """``(line, aggregate verdict, digest of the ledger)`` for each line."""
    out = []
    with tempfile.TemporaryDirectory() as folder:
        ledger = _ledger(kind, Path(folder), filled)
        gate = AegisInterceptor(_store(RULES[name]), ledger=ledger)
        for n, line in enumerate(LINES):
            now = NOW + dt.timedelta(minutes=n)
            intents = [i for c in line for i in from_kubectl_multi(["kubectl", *c.split()])]
            if through == "plan":
                verdict = evaluate_plan(gate, PlanConstraintStore(), intents, now=now).verdict
            else:
                verdict = max((gate.intercept(i, now=now).verdict for i in intents),
                              key=ORDER.index)
            digest = hashlib.sha256(_content(ledger).encode()).hexdigest()[:16]
            out.append((f"{name} {kind} {'filled' if filled else 'empty'} {through} {n}",
                        verdict, digest))
    return out


CASES = [(name, kind, filled, through) for name in RULES for kind in ("memory", "jsonl", "sqlite")
         for filled in (False, True) for through in ("intents", "plan")]


def _before():
    return {" ".join(words[:-2]): tuple(words[-2:]) for line in FIXTURE.read_text().splitlines()
            if (words := line.split(" "))}


def test_no_line_is_looser_and_the_ledger_is_the_same():
    before, stricter = _before(), 0
    for case in CASES:
        for label, verdict, digest in _run(*case):
            was, ledger = before.pop(label)
            assert digest == ledger, label
            assert ORDER.index(verdict) >= ORDER.index(was), (label, was, verdict)
            stricter += verdict != was
    assert before == {} and stricter > 50


def test_without_the_other_readings_every_line_is_as_before(monkeypatch):
    monkeypatch.setattr(interceptor_module, "readings", lambda intent, rules: [])
    now = {label: (verdict, digest) for case in CASES for label, verdict, digest in _run(*case)}
    assert now == _before()


def test_the_other_readings_are_decided_without_a_ledger(monkeypatch):
    """Also a load is a write: it drops old records and starts the hash chain again."""
    class Untouchable:
        def __getattr__(self, name):
            raise AssertionError(f"ledger.{name}")

    gate = AegisInterceptor(_store(RULES["review"]), ledger=Untouchable())
    (intent,) = from_kubectl_multi(["kubectl", "delete", "nodes.example.com", "a"])
    assert gate._decide_readings(intent, NOW).verdict == "ESCALATE"


@pytest.mark.parametrize("line", [
    "kubectl delete nodes.example.com/a node/b",
    "kubectl delete nodes.example.com a; kubectl delete node b"])
@pytest.mark.parametrize("plan", [False, True])
def test_a_quota_the_first_object_uses_blocks_the_second(tmp_path, line, plan):
    """From a review: the first object is asked about by another reading, and the second is over
    the limit. The line is blocked (3), not asked (2)."""
    import yaml

    _store(RULES["review"]).save(tmp_path / "constraints.yaml")
    (tmp_path / "authority.yaml").write_text(yaml.safe_dump({"principals": {
        "admin": ["deletion"]}}))
    (tmp_path / "plan.yaml").write_text(yaml.safe_dump({"plan_constraints": []}))
    ledger = tmp_path / "ledger.jsonl"
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(["check", "command", "--constraints", str(tmp_path / "constraints.yaml"),
                     "--authority", str(tmp_path / "authority.yaml"), "--insecure",
                     "--sources", "", "--environments", "",
                     "--plan-constraints", str(tmp_path / "plan.yaml") if plan else "",
                     "--now", NOW.isoformat(), "--ledger", str(ledger), "--", line])
    assert code == 3, out.getvalue()
    (record,) = map(json.loads, ledger.read_text().splitlines())
    assert record["intent"]["resource"] == "node/a"


if __name__ == "__main__":
    FIXTURE.write_text("".join(" ".join(row) + "\n" for case in CASES for row in _run(*case)))
    print(sum(1 for _ in FIXTURE.open()), "lines")
