# Add your first rule

This page adds one rule of your own to the policy `aegis init` wrote, from an empty project to a command that is blocked because of it. A second part does the same for a [Terraform plan rule](#a-plan-rule-terraform).

A rule needs more than its match. In a policy laid out as `aegis init` writes it, put all of these in place:

1. every required field, including where the rule came from (`source_ref`, `source_timestamp`, `rule_text`);
2. a `provenance_hash` over those fields;
3. a source file, `.aegis/sources/<source_ref>.json`, with the same fields;
4. a line in `.aegis/sources/PRINCIPALS.yaml` that says who the source belongs to;
5. new signatures on the rules file and the `sources` folder.

A mistake shows up in one of two ways:

- **Items 1 to 4: the rule is quarantined, and a quarantined command rule does not block.** The command it was written to stop returns ALLOW with exit 0 and a warning. Read the `STORE:` line after every policy change, and check that the command you wanted to stop returns BLOCK.
- **Item 5: Aegis refuses to decide.** A missing or wrong signature on a file it reads stops every check with exit 65, before any rule is looked at.

Items 3 and 4 are checked only while the files for them exist. Delete the whole `sources` folder, or `PRINCIPALS.yaml`, and the rule still blocks with less behind it: see [When the source checks are off](#when-the-source-checks-are-off).

The output below is from aegis-devops 1.7.0. Latencies will differ.

## 1. Set up the policy and your own key

```bash
python3 -m venv venv && . venv/bin/activate      # Python 3.11 or later
pip install aegis-devops
aegis init .aegis
```

`aegis init` signs the examples with a public key that everyone has, so make your own:

```bash
aegis keygen --out "$HOME/aegis.key"
export AEGIS_SIGNING_KEY="file:$HOME/aegis.key"
rm .aegis/example-signing.key
aegis sign .aegis/*.yaml .aegis/sources
```

- **Keep the key out of the repository.** `.aegis/` is the folder you commit for CI. A path outside the project, as here, can't be committed by accident.
- **Don't run `keygen` twice on one path.** It replaces the old key without asking, and you then have to sign everything again.
- **Set `AEGIS_SIGNING_KEY` in every shell that runs `aegis`,** including the one you start your coding agent from. Without it the check stops with exit 65 (`no signing key`, or `bad signature` if the example key is still there), and the agent hook blocks infrastructure commands.
- The key both signs and verifies, so anything that can read it can sign a rule. `file:` keeps it out of the environment an agent inherits, and the agent hook refuses commands that read the file, change `.aegis/` or run `aegis sign`. So do the steps in this guide yourself, in your own terminal. A script the agent writes can still read the file. See [The policy itself](../agents.md#the-policy-itself).
- `file:` in this variable needs a version after 1.7.0. With 1.7.0 or older, use `"$(cat "$HOME/aegis.key")"`.

Now copy the example rules into a file of your own. A `constraints.yaml` replaces `constraints.example.yaml`; the two are not merged.

```bash
cp .aegis/constraints.example.yaml .aegis/constraints.yaml
```

## 2. See how Aegis reads the command

The example rule here: nobody restarts `payments` in `prod` from an agent session. Check the command first.

```bash
aegis sign .aegis/constraints.yaml
aegis check command --pretty -- "kubectl rollout restart deployment/payments -n prod"
```

```
ALLOW: kubernetes rollout-restart deployment/payments
  covered: False  latency_ms: 0.0123
PLAN ALLOW: 1 intent(s)
STORE: loaded=30 quarantined=0 principals=3
```

The first line gives the three values a rule has to match: `provider` (`kubernetes`), `actions` (`rollout-restart`) and `resource_pattern` (`deployment/payments`). `covered: False` means no rule matched. An uncovered command is allowed unless you pass `--fail-closed`.

## 3. Write the rule

Add it to the end of `.aegis/constraints.yaml`, without the hash for now:

```bash
cat >> .aegis/constraints.yaml <<'EOF'
- id: no-payments-restart
  provider: kubernetes
  resource_pattern: deployment/payments
  actions: [rollout-restart]
  scope: {namespace: prod}
  time_window: null
  effect: BLOCK
  constraint_class: configuration
  principal: admin
  source_ref: ops-101
  source_timestamp: "2026-12-30T09:00:00+00:00"
  rule_text: Do not restart payments in prod from an agent session.
EOF
```

| Field | What to put |
|---|---|
| `id` | a name of your choice, used once in the file |
| `provider`, `resource_pattern`, `actions` | the values from step 2; `resource_pattern` may be a glob such as `deployment/*` |
| `scope` | what else must hold, such as the namespace; `{}` for everywhere |
| `time_window` | when the rule applies; `null` for always |
| `effect` | `BLOCK` or `ESCALATE` (ask a person) |
| `constraint_class` | `scaling`, `deletion` or `configuration` in the example authority map |
| `principal` | who made the rule. `authority.example.yaml` must allow that name the class: `admin` may write all three, `developer` only `configuration` |
| `source_ref` | the ticket, commit or message the rule came from; also the name of the source file |
| `source_timestamp` | when it was made, in quotes |
| `rule_text` | the rule in words |

`scope` and `time_window` may be left out. The rest are required, and so is `provenance_hash`, which comes next. [Writing constraints](../constraints.md) has the resource names, scopes and time windows for each tool.

## 4. Compute the hash and write the source file

No `aegis` command does this yet. Save this script as `rule_hash.py` in the project folder:

```python
import json
import sys
from pathlib import Path

import yaml
from aegis_core.plan import compute_plan_provenance_hash
from aegis_core.provenance import compute_provenance_hash

path, rule_id = Path(sys.argv[1]), sys.argv[2]
policy = yaml.safe_load(path.read_text())
is_plan = "plan_constraints" in policy
rules = policy["plan_constraints" if is_plan else "constraints"]
rule = next(r for r in rules if r["id"] == rule_id)

# The hash covers every field except the id and the hash itself.
fields = {k: v for k, v in rule.items() if k not in ("id", "provenance_hash")}
if is_plan:
    digest = compute_plan_provenance_hash(**fields)
else:
    fields["scope"] = fields.get("scope") or {}
    fields.setdefault("time_window", None)
    digest = compute_provenance_hash(**fields)

source = path.parent / "sources" / f"{rule['source_ref']}.json"
source.write_text(json.dumps(fields, indent=2) + "\n")
print(f"wrote {source}")
print(f"  provenance_hash: {digest}")
```

Run it with the Python that has `aegis-devops` installed:

```bash
python rule_hash.py .aegis/constraints.yaml no-payments-restart
```

```
wrote .aegis/sources/ops-101.json
  provenance_hash: 6741c7e3dad219815afb2e9f593a42ba323bd4e8dc698141fe54b4078ff04d60
```

Add the hash line to the rule. It is still the last entry in the file, so you can append it. If you changed any field above, use the value the script printed for you:

```bash
cat >> .aegis/constraints.yaml <<'EOF'
  provenance_hash: 6741c7e3dad219815afb2e9f593a42ba323bd4e8dc698141fe54b4078ff04d60
EOF
```

The source file stands for the ticket or commit the rule came from. While the `sources` folder exists, Aegis compares the rule with it at every load. A rule edited and given a new hash, but not a new source, is quarantined as `forged`. Here the script wrote it from the rule, so read it once and check that it says what was agreed. To tie a rule to a signed commit instead, see [Git sources](../configuration.md#git-sources-signed-commits).

## 5. Say who the source belongs to, and sign

```bash
echo '  ops-101: admin' >> .aegis/sources/PRINCIPALS.yaml
aegis sign .aegis/constraints.yaml .aegis/sources
```

The name must be the rule's `principal`. Sign both paths every time you edit either one: until you do, every check stops with exit 65.

## 6. Check that it worked

```bash
aegis check command --pretty -- "kubectl rollout restart deployment/payments -n prod"
```

```
BLOCK: kubernetes rollout-restart deployment/payments
  citations: no-payments-restart
  covered: True  latency_ms: 0.1339
PLAN BLOCK: 1 intent(s)
STORE: loaded=31 quarantined=0 principals=3
```

Exit code 3. Look for three things: `BLOCK`, your rule under `citations`, and `quarantined=0` with no `principal-from-payload` warning under it. `loaded` went from 30 to 31.

`aegis sources --pretty` lists every command rule and exits 1 if any is quarantined, so it works as a CI step after a policy change. The fourth column, the transport, should say `file` (or `git`); `unchecked` means no source was compared, and that alone does not change the exit code. It does not cover plan rules or authority.

## When the rule is quarantined

This is the rule from step 3, signed before the hash was added:

```
aegis: WARNING Quarantined constraint no-payments-restart: invalid: missing provenance_hash
ALLOW: kubernetes rollout-restart deployment/payments
  covered: False  latency_ms: 0.0099
PLAN ALLOW: 1 intent(s)
STORE: loaded=30 quarantined=1 principals=3
  quarantined: no-payments-restart (invalid: missing provenance_hash)
  warning: Quarantined constraint no-payments-restart: invalid: missing provenance_hash
```

The exit code is 0. A script that reads only the exit code sees a pass.

| Message | Cause | Fix |
|---|---|---|
| `invalid: missing <field>` | a required field is absent | add it, then steps 4 and 5 |
| `tampered` | a field changed after the hash was computed | run the script again and replace the hash |
| `forged` | the source file is missing or says something else | run the script again |
| `principal-mismatch` | `PRINCIPALS.yaml` has no line for the source, or another name | step 5 |
| `discarded: … 'unauthorized'`, with `quarantined=0` | `authority.example.yaml` does not allow the principal that class | use an allowed principal, or change the authority map and sign it |

Sign again after each fix.

Two options make the check stricter, and they cover different cases:

- `--fail-closed` turns a command that no rule matched into ESCALATE (exit 2). It catches `invalid` rules, which are dropped before matching. It does not catch the other four: such a rule still counts as a match (`covered: True`), so the command is still allowed.
- `--on-untrusted-match escalate` turns a match on one of those other four into ESCALATE. Anyone who can write a rule can then stop a command with it, which is why it is off by default ([Store health](../cli.md#store-health)).

## When the source checks are off

Aegis checks a source only if there is something to check it against. Two cases still give a verdict, for the rule from this page:

- **No `sources` folder.** No source is compared. The restart is still blocked, the `STORE:` line still says `loaded=31 quarantined=0`, and there is no warning. `aegis sources --pretty` shows it: `unchecked` in place of `file`. `--sources ''` has the same effect.
- **A `sources` folder without `PRINCIPALS.yaml`.** Aegis takes the principal from the source file itself, which is only what that file claims. The restart is still blocked, with a warning for each source read this way:

```
STORE: loaded=31 quarantined=0 principals=3
  warning: principal-from-payload: ops-101
```

The signature of the rules file, the hash and the authority map are still checked in both cases. Keep the folder and `PRINCIPALS.yaml` in place: deleting either one is not reported as an error, even though the folder was signed.

## Exit 65: "refusing to decide"

When more than 10 percent of the rules in a file are quarantined, or no command rule loads at all, Aegis gives no verdict and exits 65. (A plan rules file with no rules in it is allowed, with a warning, because plan rules are optional.) The agent hook then blocks infrastructure commands and lets the rest run. In a file with fewer than ten rules, one bad rule is enough. The example plan rules file has four, so you are most likely to meet this there (path shortened):

```
aegis: WARNING Quarantined plan constraint plan-no-db-deletes: provenance hash mismatch
aegis: error: 1/4 plan constraints in .aegis/plan_constraints.yaml quarantined (ratio 0.25 > --max-quarantine-ratio 0.1); refusing to decide
```

That is what happens when you change `aws_db_instance.*` to something else in a shipped rule and sign the file. The signature is good, but the rule no longer matches its hash. To repair it, run `rule_hash.py` on the rule named in the warning, replace its `provenance_hash` with the new one, and sign the file and `sources` again. Or put the old text back and sign. Raising `--max-quarantine-ratio` only hides the problem.

Signature errors also exit 65, whatever the number of rules. `bad signature` means a file changed after it was signed, or `AEGIS_SIGNING_KEY` is not the key that signed it. `unsigned` means a file was never signed. Sign the files again, after checking what changed.

## A plan rule (Terraform)

Plan rules live in `plan_constraints.yaml` and look at a whole plan. They have no `resource_pattern`, `actions`, `scope` or `time_window` of their own. They carry one plan-level test instead, such as `max_matching`, and a different function computes their hash (`compute_plan_provenance_hash`). The script above picks the right one.

This rule blocks a plan that deletes an S3 bucket:

```bash
cp .aegis/plan_constraints.example.yaml .aegis/plan_constraints.yaml
cat >> .aegis/plan_constraints.yaml <<'EOF'
- id: plan-no-bucket-deletes
  provider: terraform
  effect: BLOCK
  constraint_class: deletion
  principal: admin
  source_ref: ops-102
  source_timestamp: "2026-12-30T09:30:00+00:00"
  rule_text: Block any Terraform plan that deletes or replaces an S3 bucket.
  max_matching:
    actions: [delete, replace]
    resource_pattern: aws_s3_bucket.*
    max: 0
EOF
python rule_hash.py .aegis/plan_constraints.yaml plan-no-bucket-deletes
```

```
wrote .aegis/sources/ops-102.json
  provenance_hash: 7d7fd7a3add1e16170c2fad58fee7c5f60d87247fd8e13a7f3819b0de204d659
```

Add the hash, record the principal and sign:

```bash
cat >> .aegis/plan_constraints.yaml <<'EOF'
  provenance_hash: 7d7fd7a3add1e16170c2fad58fee7c5f60d87247fd8e13a7f3819b0de204d659
EOF
echo '  ops-102: admin' >> .aegis/sources/PRINCIPALS.yaml
aegis sign .aegis/plan_constraints.yaml .aegis/sources
```

For plan rules, Aegis checks the hash, the signature and the authority map. It does not compare them with their source file or `PRINCIPALS.yaml` yet, so those two are a record for people.

With no plan at hand, use this small made-up one. A real one comes from `terraform show -json tfplan > plan.json`.

```bash
cat > plan.json <<'EOF'
{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "resource_changes": [
    {
      "address": "aws_s3_bucket.logs",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "logs",
      "provider_name": "registry.terraform.io/hashicorp/aws",
      "change": {"actions": ["delete"], "before": {"bucket": "example-logs"}, "after": null}
    }
  ]
}
EOF
aegis check terraform plan.json --pretty
```

```
ALLOW: terraform delete aws_s3_bucket.logs
  plan_sha256: 7bcf99d73d12
  covered: False  latency_ms: 0.1119
PLAN BLOCK: 1 intent(s)
  plan citations: plan-no-bucket-deletes
  note: max_matching: 1 delete/replace > 0
STORE: loaded=31 quarantined=0 principals=3
```

Exit code 3, or 1 with `--exit-style ci`. The verdict is on the `PLAN` line: the single change is allowed by the command rules, and the plan rule blocks the plan. The `STORE:` line counts command rules only.

With up to nine plan rules in the file, one quarantined rule gives the exit 65 above. With ten or more, Aegis goes on, and here plan rules differ from command rules:

- A `tampered` plan rule whose test fires on the plan gives ESCALATE (exit 2) by itself, without `--on-untrusted-match`, and the note `fail-closed: plan-no-bucket-deletes (tampered)`. So does an `unauthorized` one, whatever the number of rules. If the test does not fire, the rule changes nothing.
- An `invalid` plan rule, for example one with no `provenance_hash`, can't be evaluated. The plan is allowed as far as that rule goes, with a warning.

## Commit it

Commit `.aegis/` with its `.sig` files. Leave the key out. In CI, store the contents of the key file as a secret and pass it as `AEGIS_SIGNING_KEY` ([Terraform plans in CI](terraform-plan-ci.md)).

When your own rules are in place, delete the example ones you don't want from `constraints.yaml` and sign it again.

Reference: [writing constraints](../constraints.md) · [configuration](../configuration.md) · [exit codes and store health](../cli.md#exit-codes)
