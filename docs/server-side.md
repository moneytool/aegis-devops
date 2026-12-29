# Server-side enforcement

The coding-agent hook stops a destructive command **before it runs on the agent's machine**. It
cannot stop an agent that calls a cloud API some other way: an SDK, a script it wrote, a
credential it found. Server-side enforcement compiles the same verified policy into the
platform's own controls, so the platform refuses the call whatever the client.

← back to the [README](https://github.com/moneytool/aegis-devops#readme) · design: [`dev/DESIGN-v0.3-server-side.md`](https://github.com/moneytool/aegis-devops/blob/main/docs/dev/DESIGN-v0.3-server-side.md)

> **Status: preview.** `aegis compile aws` is implemented, and the action map of that date was verified
> on 2026-09-28 in a sandbox AWS Organization: compiled SCPs denied each mapped action to an agent
> identity and allowed it to trusted, break-glass and path-qualified SSO roles, by live calls and
> the IAM policy simulator ([`dev/aws-acceptance/`](https://github.com/moneytool/aegis-devops/blob/main/docs/dev/aws-acceptance/README.md)). A mapping
> added later starts unverified, and the coverage report says so per rule.

**What the second layer adds, and what it doesn't.** The client hook and the compiled policy
come from the same signed policy, so a rule that is wrong is wrong in both. The server-side
layer adds enforcement for calls the hook never sees (an SDK script, a credential used from
somewhere else); it doesn't add a second opinion on whether the rule is right. For that,
review `coverage.md` and keep an independently written guardrail (your own SCPs, RBAC, admission
policies) alongside Aegis.

## How it fits together

1. **The verified snapshot.** Compilers start from `aegis snapshot`: only constraints that are
   signed, intact, authorized and source-verified. A tampered, forged or unauthorized rule never
   reaches a compiled policy ([CLI: Verified snapshot](cli.md#verified-snapshot)).
2. **The identity model.** A cloud API sees which identity made the call, not who typed the
   command, so compiled policies apply to agent identities. `agents.yaml` says which those are —
   by default every identity you have not listed as trusted
   ([Configuration: agents.yaml](configuration.md#agentsyaml-identity-model)).
3. **The compiler** writes policy files, a coverage report and a manifest. Aegis never holds
   cloud write credentials: you review the output and apply it with your own infrastructure as
   code.

### When a rule is refused or deleted

The snapshot is built from the current policy files, not from their history. So when somebody edits an
accepted rule and the edit is refused (an unauthorized author, a source that does not back it), the
accepted version is gone too. The only record of what was accepted before is the output of the
previous compile, so `aegis compile --out DIR` compares with what is in `DIR`:

| In the policy now | What `--out` does |
|---|---|
| a refused rule that the previous output has | names it, writes nothing, exits 65. The previous output stays as it was |
| any refused rule, while a rule of the previous output is missing (an edit that also changes the id looks like this) | the same |
| a refused rule, and no previous output in `DIR` | the same: nothing shows that the rule is new |
| a refused rule that the previous output does not have, and nothing missing | names it and compiles without it: a refused addition weakens nothing |
| a rule of the previous output is missing, and nothing is refused | prints `removed: rule ID`, compiles without it, exits 0 |

To go on, restore or fix the rule in the signed policy, or pass `--allow-excluded ID` to accept that
the output will not have it. `coverage.json` lists every refused rule under `excluded`.

Limits. **A deletion is reported, not refused**: the signed policy does not say who deleted a
rule, so an authorized deletion and any other look the same. The comparison needs the previous output,
so compile into the directory that holds it (the committed one), not into an empty one, and run
`--check` against the committed output in CI: it exits 1 on any difference and names the removed
rules. An accepted edit that weakens a rule is not reported here. Review policy changes where they
are made, with a gate that compares the old and the new version of a rule.

## AWS: Service Control Policies

```bash
aegis compile aws --account 123456789012 --out build/aegis-aws
```

A **Service Control Policy** sits above the account, so an agent holding IAM rights inside the
account cannot detach it. Every statement is an explicit `Deny` with the identity model's
condition:

- `deny-by-default`: applies unless `aws:PrincipalArn` is a trusted or break-glass role/user, or
  `aws:SourceIdentity` a trusted source identity;
- `agents-only`: applies when `aws:PrincipalArn` is a listed agent (or its `aws:SourceIdentity`
  is), and never to break-glass.

### Trusted source identities

**Trusted source identities must never carry an agent.** Source identity is set when a session
starts and survives role chaining. If a developer whose session carries a trusted source
identity runs an agent in that session, the agent's calls carry it too and are exempt. The
self-protection statements stop an agent from *setting* an exempt source identity; they cannot
stop it *inheriting* one. List a source identity as trusted only if no agent ever runs under
it, and give agents their own role and source identity (for example `agent:<name>`).
`aegis agents` warns about every trusted source identity (`source-identity-inherited`) until
the entry says `no_agents: true`
([Configuration: agents.yaml](configuration.md#agentsyaml-identity-model)).

`--account` is the **member account** the SCPs attach to. Its environment comes from
`environments.yaml` (`aws.accounts`), so an `env: prod` rule compiles into the prod account's
policy unconditionally and is left out of the others. An account with no environment mapping
gets env-scoped rules unconditionally (over-enforced, as the CLI escalates an unresolved
environment).

### What compiles

| Policy construct | In the SCP | Coverage |
|---|---|---|
| `BLOCK` on (aws, action, resource pattern) | `Deny` on the mapped IAM actions and ARNs | exact when every aws operation the client matches on the rule is denied, and nothing else |
| `ESCALATE` | `Deny` (a cloud API cannot ask) | over-enforced; `--escalate omit` leaves them client-only |
| `scope.env`, `scope.account` | compiled per account | exact |
| `scope.region` | `aws:RequestedRegion` | exact; over-enforced for global services (IAM, Route 53, Organizations) |
| other scope keys (`profile`, parameters) | dropped | over-enforced: the deny applies more widely |
| resource name patterns | ARN globs; a rule covering every name denies the action on any resource | exact for `*`/`?`; a `[...]` class becomes `?` (over-enforced). "Any resource" includes another account's resources reached cross-account, which the CLI blocks too |
| recurring `time_window`, `rate_limit` | none | not enforced: stays client-side |
| a resource type or action not in the action map | none | not enforced — never widened |
| an aws operation the client matches on the rule but whose permission is not denied | none | partial: the report names the operations. For example `delete` on `s3/bucket/*`: AWS authorizes `delete-bucket-cors` with `s3:PutBucketCORS`, which would also stop every put |
| a denied permission that also authorizes operations the client does not match on the rule | the same `Deny` | over-enforced: the report names the operations |
| rules for other providers | none | not applicable |

The action map (`src/aegis_core/compile/actions/aws.yaml`) is keyed by what the CLI parser
produces (`ec2/instance`, `s3/bucket`, `rds/db-instance`, …), so a rule written for the CLI
compiles. For each rule the coverage report also lists **same-effect actions** it does not block
— deleting a bucket's objects through a lifecycle rule, removing a stack's resources by updating
its template — so a rule never looks stronger than it is.

### Self-protection

Every compile includes statements that stop an agent from becoming an exempt identity or
escaping the policy (design §4.3). In `deny-by-default`:

- no `sts:AssumeRole` into a trusted or break-glass role, and no `iam:PassRole` of one;
- no changes to a trusted role's trust or permissions (e.g. to let the agent assume it), and no
  new credentials for a trusted user;
- no setting an exempt source identity on a session (`sts:SetSourceIdentity` with that value);
- no `organizations:LeaveOrganization` (an account outside the organization sheds its SCPs).

`agents-only` instead restricts agents to assuming and passing agent roles, and to creating no
new users or keys (they would be unlisted, hence exempt).

What this layer **does not** enforce is listed in every coverage report: the management account
and service-linked roles (SCPs never apply to them), federated role assumption
(`AssumeRoleWithWebIdentity`/`SAML`, which depends on trust policies — keep CI subjects
workflow-bound), and delegation to services that already run with exempt roles.

### Output

```
build/aegis-aws/
  manifest.json        snapshot digest, identity-model hash, per-file sha256, Sid → rule map
  coverage.json        every constraint: exact / over-enforced / partial / not-enforced / not-applicable
  coverage.md          the same, for review (requests the client asks about: see
                       "Requests the client cannot resolve")
  report-only/scp-1.json   while agents.yaml says enforcement: report-only
  scp-1.json               once it says enforce
```

Statements merge exactly — same resources pool their actions, same actions pool their
resources, never creating an action/resource pair that was not compiled — so the identity
condition is repeated as little as possible. SCP files are minified and each fits the
5,120-character limit; statements are split across up
to `--max-policies` SCPs (default 4, since one of the five a target can hold is usually
`FullAWSAccess`). If the policy cannot fit, the compile fails rather than drop anything.
Statement ids are `Aegis1`, `Aegis2`, … (AWS allows only alphanumerics); `manifest.json` maps each
to its rule or self-protection entry. `policy_description` identifies the snapshot, so put it in
the SCP's description when you attach it.

### Report first, then enforce

With `enforcement: report-only` (the default) the policies land under `report-only/` and the
manifest says `"deployable": false`. Review `coverage.md`, find every existing identity the
policy would restrict (`aegis audit-identity aws --would-restrict`, see
[CLI: Identity audit](cli.md#identity-audit)) and add the
legitimate ones — backup jobs, cleanup functions, deploy roles — to `trusted`. Then set
`enforcement: enforce` in `agents.yaml`, sign it, and compile again.

### Keep it in sync

```bash
aegis compile aws --account 123456789012 --check build/aegis-aws
```

exits 1 and names every file that is missing, different or stale. Run it in CI next to the
committed output so a policy change without a recompile fails the build.

### Is it denying anything?

`--check` says the committed policies are the ones the policy compiles to; it cannot say the
attached SCPs are doing anything. Zero denials over a month looks the same as a policy that was
detached. `aegis report aws` reads CloudTrail's record of denied calls (read-only) and answers
that:

```bash
aegis report aws --compiled build/aegis-aws --collect --days 30 \
    --policy-id p-abc12345 --test-principal 'arn:aws:iam::*:role/aegis-test-*'
```

- **Attribution.** A call an SCP denied carries "with an explicit deny in a service control
  policy" in its error, *sometimes* followed by the policy's ARN. With the ARN and the
  `--policy-id` you attached the Aegis SCP as, the denial is Aegis's; without the ARN it is
  reported as an SCP denial that may be Aegis's. The message never names the statement, so the
  rules shown are those whose mapped actions cover the denied call: the IAM action the message
  names, or else CloudTrail's operation name translated to it (Lambda's `DeleteFunction20150331`
  is `lambda:DeleteFunction`; S3's `PutBucketEncryption` is `s3:PutEncryptionConfiguration`).
  An explicit SCP deny counts whatever the service calls the error (SNS: `AuthorizationError`). EC2 encodes its reasons;
  those denials are counted as undetermined (`aws sts decode-authorization-message` shows one).
- **Real or a test.** Denials by `--test-principal` identities (the acceptance roles, say) are
  deliberate tests; the rest are real.
- **The warning.** No real denial in a window of at least `--quiet-days` (default 30) exits 1:
  that is not proof the policy works. Check it is attached
  (`aws organizations list-policies-for-target`) and that its tests still deny.
- **Events** come from `--collect` (`aws cloudtrail lookup-events`, the last 1–90 days, with
  your credentials; LookupEvents cannot filter on errors, so every management event in the
  window is read) or from files: that command's output, CloudTrail log files (`Records`,
  gzipped or not) or JSON lines. With `--collect` the window is the one queried, so a quiet
  month with few events still counts as a month. If CloudTrail had more events than were read
  (a `NextToken` left over), the window is cut back to the oldest event read and the report
  says so, rather than claim silence over days it never saw. `--json` for machines.

## Kubernetes: ValidatingAdmissionPolicy

```bash
aegis compile kubernetes --cluster prod-us-east --out build/aegis-k8s
kubectl apply -f build/aegis-k8s/policies.yaml
```

The API server evaluates **ValidatingAdmissionPolicies** itself (CEL, GA since Kubernetes
1.30): there is no webhook to run and no policy key in the cluster. Each compiled rule becomes
one policy and one binding, labelled `app.kubernetes.io/managed-by: aegis`. Every policy carries
a `matchConditions` expression generated from `agents.yaml`, so it applies only to agents, and
fails closed (`failurePolicy: Fail`).

`--cluster` is the cluster or kube context name; its environment comes from `environments.yaml`
(`kubernetes.clusters`, then `contexts`), so an `env: prod` rule compiles only into the prod
cluster's policies.

**The control plane is always exempt in `deny-by-default`**: `system:*` users other than
ServiceAccounts (the controller manager, scheduler, kubelets), `system:nodes` and kube-system
ServiceAccounts. Restricting them would stop the ReplicaSet controller replacing pods or the
namespace controller emptying a namespace you meant to delete. List your own controllers (Argo
CD, Flux) in `trusted`.

### What compiles

| Rule | At admission | Coverage |
|---|---|---|
| `delete` | DELETE; for pods also the eviction a `kubectl drain` sends. The name comes from `request.name`, else the object's — a `delete --all` is admitted per item with an empty `request.name` | exact for a kind that goes with no other object. Else partial: the request that deletes the namespace or an owner is [not covered](#deletions-the-rule-does-not-see) |
| `create`, `run` | CREATE (of an object created with `generateName`, admission sees the generated name, checked on Kubernetes 1.36.1; the client does not know it) | exact |
| `apply` | CREATE or UPDATE of the object (not its subresources) | over-enforced: admission sees the request, not the verb, so every create and update of the kind by an agent is denied (`create`, `set image`, `label`, `annotate`); `kubectl scale` updates the `scale` subresource and is not matched |
| `update`, `patch`, `edit`, `replace` | UPDATE — all the same request at the API | over-enforced: `label`, `annotate`, `scale`, `set image`, `set resources`, `set env` and `rollout restart` are UPDATEs too, so they are denied as well; the client matches only the verb named |
| `scale` | the `scale` subresource, or an UPDATE that changes `spec.replicas` | exact |
| `set-image`, `rollout-restart`, `cordon`, `taint`, `label`, `annotate` | an UPDATE whose old and new objects differ in that field (images: containers and init containers) | exact |
| `rollout-undo` | an UPDATE that changes the pod template (metadata included) | over-enforced: admission cannot tell an undo from any other template change, so a restart, `set image`, `set resources`, `set env` or `apply` of a changed template is denied too |
| `set-resources`, `set-env` | not compiled | not enforced: the client hook decides them. A rule that also names `patch`, `edit`, `apply` or another verb that denies every update of the kind denies them too, and its record lists them as enforced `through` that verb |
| `drain` | its cordon; its pod evictions are not tied to the node at admission | partial — add a pod `delete` rule |
| `exec`, `attach`, `port-forward` | CONNECT on the pod subresource | exact |
| `delete` on `*/*` scoped to a namespace | also DELETE of that namespace (the client parser emits the same cascade, and the client asks when the command does not name the namespace: `kubectl delete ns --all`) | partial: custom objects also go with their CustomResourceDefinition and pods with their node, which are in no namespace |
| `delete` on some kinds or names (`secret/*`, `*/web`), scoped to a namespace or not | nothing on the DELETE of the namespace that holds them | [not covered](#deletions-the-rule-does-not-see): the record says so |
| `scope.namespace` | `request.namespace`, which must be non-empty | exact; a cluster-scoped kind has no namespace, so it is not enforced there (the client never matches it either) |
| `scope.env` / `cluster` / `context` | compiled per cluster | exact |
| other scope keys | dropped | over-enforced |
| review kinds (`tokenreview`, `subjectaccessreview`, ...), admission policies (validating and mutating) and their bindings | nothing: the API server never shows them to an admission policy | not enforced: RBAC is the control. A rule on every kind that covers them is `partial` and names them |
| name and namespace globs | RE2 regular expressions | exact |
| a built-in kind by its plural, short name, API group or in upper case (`pvc/*`, `Deployment/*`, `deployments.apps/*`) | the kind itself, as on the client; a note says how it was read | as for the kind |
| a kind that is not built in (a CRD) | its likely plural (a word ending in `s` also as it is), in the API group the rule gives (`widget.example.com/*`) or in any. A CRD chooses its own plural, and a short name of a custom kind looks like a kind: the policy may then match nothing, so check the resource names against `kubectl api-resources` | partial, with `resource_unconfirmed` on its actions |
| a category (`all/*`, `api-extensions/*`) | nothing: no request names a category | not enforced: write rules on its kinds |
| `ESCALATE` | Deny (admission cannot ask); the message says that a person can approve the change | over-enforced; `--escalate omit` leaves it client-only |
| reads, `logs`, impersonation, time windows, rate limits | never admitted, or no clock at admission | not enforced |

**An approval at the client does not reach the server.** When a person approves a command the hook
asked about, the agent still sends it with its own identity, and a policy that covers the object
refuses it: admission sees an identity and a request, and nothing it could trust to say that a person
agreed. An approved change has to be made by a trusted or break-glass identity. The refusal by an
`ESCALATE` rule says so (`... blocks this request without a person's approval. Ask your operator,
...`), so an agent does not take it as final. The refusal by a `BLOCK` rule does not.

**Client parity is reported separately.** The coverage status says whether a rule's meaning reaches
the cluster, not whether both layers refuse the same commands. The client hook decides on the
kubectl verb, and a policy decides on the request, which does not name the verb. So a `set-image`
rule is `exact` and the policy also denies `kubectl patch`, `edit`, `replace`, `apply` or `rollout
undo` when they change the image, while the client hook lets those verbs through unless another
rule covers them. Each rule in `coverage.json` has a `client_parity` record, and `coverage.md`
shows the same list:

```json
"status": "exact",
"client_parity": {"status": "wider-than-client",
                  "widened_verbs": ["apply", "edit", "patch", "replace", "rollout-undo"]}
```

`client_parity.status` is `same`, `wider-than-client` or `not-compiled` (no policy for this rule).
The list covers the kubectl verbs the hook knows, not every client of the API: a controller, an SDK
or `curl` sends the same requests under no verb at all. It names verbs, and a verb is listed when any
of its flags makes it send a request the policy covers, since the client hook sees only the verb. A
`delete` rule lists `replace` (`--force`) and `apply` (`--prune`, `--force` on an immutable field),
and on pods also `drain` (evictions, `--disable-eviction`), `run` (`--rm`) and `debug` (`--copy-to
--replace`). A rule on `patch` or `update` lists everything that updates the kind, `rollout pause`
and `rollout resume` included. A `create` rule on services lists `run` (`--expose`), a `delete` rule
on them lists `run` too (`--rm --expose`), and `create` appears on subresource rules such as `exec`
or a pod `delete` because `create --raw` can POST to any URI. A rule's own verb is never listed: the
client decides on it too, for the objects behind a name as well (`kubectl exec deploy/web` against a
`pod/*` `exec` rule, `kubectl delete all --all` against a `deployment/*` `delete` rule, `kubectl run
web --expose` against a `service/*` `run` rule; see
[Kubernetes resource names](constraints.md#kubernetes-resource-names)). Commands the hook cannot
parse are refused on the client, so they are not listed: `set selector`, `set serviceaccount`,
`set subject`, `diff -f`, `proxy`, and plugins. Nor are `expose` and `autoscale` on a `create` rule for
services or HorizontalPodAutoscalers: the client reads them as creating that object (the Service
named by `--name` or after the source), so the rule holds there too.

### Deletions the rule does not see

An object can go without a request on it. Deleting a namespace removes everything in it, and
deleting a Deployment removes its ReplicaSets and pods: the API server gets one DELETE, on the
other object, and a controller of the control plane, which is always exempt, does the rest. A
policy can only stop that first request, and only if it looks at it:

| `delete` rule | DELETE of the namespace |
|---|---|
| `*/*`, no namespace scope | denied, for every namespace |
| `*/*` scoped to `namespace: prod` | denied for `prod` |
| some kinds or names (`secret/*`, `*/web`), no namespace scope | **not covered** |
| some kinds or names, scoped to `namespace: prod` | **not covered** |

A rule on one kind is not about the namespace itself, and the client hook reads it the same way
([Kubernetes resource names](constraints.md#kubernetes-resource-names)). To protect the objects
of a kind from it, add a `delete` rule on `namespace/prod` (or `namespace/*`) without a
namespace scope.

The record of a `delete` rule (or one on every action) says which such requests it does not look
at. `not_covered` has a sentence for each, the enforced action lists them under `except`, and the
rule is `partial`:

```json
{"status": "partial",
 "enforced": [{"kind": "secret", "action": "delete", "requests": ["DELETE secrets"],
               "except": ["DELETE namespaces", "DELETE serviceaccounts"]}],
 "not_covered": ["secret: DELETE namespaces. Deleting a namespace removes everything in it and what goes with that, ...",
                 "secret: DELETE serviceaccounts. ..."]}
```

Listed are the namespace, the owners that Kubernetes itself deletes with (a Deployment's pods, a
claim's volume, a ServiceAccount's token Secrets), step after step (a namespace takes its claims,
and a claim its volume, so a rule on volumes lists the namespace), and, for custom kinds, the
CustomResourceDefinition. Both layers let these requests through, so `client_parity` does not show
them. The list is per rule: another rule may deny the request.

**Not in any record**, and said once at the end of `coverage.md`: an agent that may update an object
can give it an owner that does not exist, and garbage collection then deletes the object;
scaling down, a `NoExecute` taint and a ttl delete pods; an operator deletes what it owns.

### Requests the client cannot resolve

For some commands the client cannot tell which objects they reach: the object is in a manifest file
it does not read, a selector picks it when kubectl runs, or the command leaves the namespace to the
kubeconfig. The client then asks instead of allowing or denying, while the compiled policy decides on the
real object of each request. The two layers can differ there, so each rule in `coverage.json`, for
Kubernetes and for AWS, has a `client_unresolved` list, and `coverage.md` shows it:

```json
"client_unresolved": [
  {"note": "manifest-not-inspected", "actions": ["delete"],
   "forms": ["kubectl delete -f FILE", "kubectl delete -k DIR"]},
  {"note": "target-unresolved", "actions": ["delete"],
   "forms": ["kubectl delete deployment --all", "kubectl delete deployment -l SELECTOR", "..."]}
]
```

- `note` is the note the client's decision carries (`<note>: <rule id>`): `manifest-not-inspected`,
  `target-unresolved`, or `<key>-unresolved` for a scope key the command leaves open (`namespace`,
  `env`, `cluster`, `region`, ...).
- `actions` are the rule's actions it holds for. Only actions the policy enforces are listed.
- `forms` are the requests: a kubectl or aws command to complete, or a condition in words when the
  command leaves something to the tool's configuration ("a command with no --region"). Upper-case
  words stand for any value (`COLLECTION` and `OBJECT` are API paths) and other flags may be added.
  A form is listed when a completion that meets the rest of the rule's scope asks: under a rule
  scoped to `replicas: 1`, `kubectl scale deployment --all --replicas=COUNT` asks with 1 and passes
  with 3. A form that no completion can bring to meet the scope is left out, because the client
  allows it: under that same rule `kubectl delete deployment --all` is not listed, since `delete`
  has no `--replicas`. For AWS, `--cli-input-yaml file://FILE` counts as
  `--cli-input-json file://FILE`, and `fileb://FILE` as `file://FILE`; input given inline is read.
  An option whose value is in a file
  (`aws s3 rm s3://BUCKET --recursive --exclude file://FILE`) is listed under a rule scoped on that
  option.

The list depends on the rule. `kubectl delete deployment -l app=web` asks under a rule on
`deployment/web`, and is blocked outright by one on `deployment/*`, which therefore does not list
it. An empty list means the rule has no such form, or compiled to nothing. A rule that compiled to
nothing (`not-enforced`, `not-applicable`) also has a `no_server_policy` sentence, and the top of
`coverage.md` names the not-enforced ones: nothing in the output enforces it, and the client may still ask
about commands under it. The coverage status and `client_parity` do not depend on it.

An entry says that the client asks, not what the policy answers: the policy denies the request if the
object is one the rule covers and lets it through if not. A person who approves the client's
question does not change that answer. The list is about one rule at a time, so another rule may still
block the command on the client. Questions the hook asks before it reaches any rule, such as a script it
cannot read, are not in the list, and neither are commands it cannot parse, which it refuses
(`kubectl scale -f`, `kubectl patch -f`).

Known limits. The list is a record of what was tried, and it is not a proof that nothing else
asks:

- The kubectl forms come from a fixed table of the commands that leave a target open (a manifest,
  a deletion of namespaces it does not name, a selector, `--all`, a category, `--raw`,
  `--overrides`, a file of data, `--append-hash`,
  `TYPE/NAME`). The aws forms come from aws-cli's own option table, for the operations whose IAM
  action the statement denies, and from the `aws s3` commands. A command outside these can still
  ask.
- Each form is tried with the rule's own scope values placed where the command takes them: in a
  flag of that name (from `kubectl <command> --help` or the aws option table) or in the
  `KEY=VALUE` word of the form. A scope key that a command can only meet some other way is taken as
  not met, and the form is then left out. A dry run is allowed by the client and is never listed
  (see [Dry runs](#dry-runs)).
- The conditions in words ("a command with no --region") are listed for every enforced action of
  a rule scoped on that key. They hold for a command that meets the rule's other scope keys, and
  whether an action has such a command is not checked.
- The list is about questions only. A command that the client allows while the policy denies the
  request is a difference in what the two layers enforce, and it does not appear here.

### Dry runs

A server-side dry run (`kubectl --dry-run=server`, `dryRun=All` in the API) goes through admission
like the real request. The compiled policies and the guardrails do not look at the flag, so they
deny it where they deny the real request, and only warn in report-only mode. The client hook allows
a dry run whatever a rule says. The two layers therefore differ on every dry run of a request a
policy denies. `kubectl --dry-run=client` sends no write, so no policy sees it. On AWS, `aws ec2 ...
--dry-run` is authorized like the real call, so an SCP denies it too, and `aws s3 --dryrun` sends no
write. Each coverage report has this under "Dry runs" (`dry_run` in `coverage.json`).

### Guardrails

A policy named `aegis-guardrails` stops the identity escapes admission can see: agents cannot
mint a token for another ServiceAccount (`serviceaccounts/token`), and pods or pod templates
they create or update must run as the agent's own ServiceAccount (or `default` for an agent that
is not a ServiceAccount).

Admission cannot protect the policies themselves — ValidatingAdmissionPolicies,
MutatingAdmissionPolicies and their bindings are never shown to an admission policy (verified on
kind 1.34.3 and 1.36.1; webhook configurations are, so a rule on those is enforced) — so agents must have no RBAC
write access to `admissionregistration.k8s.io`, and no `impersonate` verb (impersonation happens
before admission, which then sees the impersonated identity). Both are listed in every coverage
report under "not enforced by this layer".
`aegis audit-identity kubernetes` asks the API server which identities the policies restrict
still hold those permissions ([CLI: Identity audit](cli.md#identity-audit)).

**GitOps controllers.** A trusted Argo CD or Flux controller applies what its objects say. An agent
that may write an Argo CD Application can point it at a folder with another image for a protected
Deployment, and the controller makes the change with its own identity, which no policy restricts.
`aegis audit-identity kubernetes` lists the identities whose RBAC allows such a write. Take the
right away, or write a rule that blocks `apply`, `create`, `edit`, `patch`, `replace` and `delete`
on the kind (`application.argoproj.io/*`): admission does see the write to the Application.

### Report first, then enforce

With `enforcement: report-only` the bindings use `validationActions: [Warn, Audit]`: agents see a
warning and the audit log records it, but nothing is denied. After review, `enforcement:
enforce` compiles `[Deny, Audit]`. `--check DIR` reports drift, as for AWS.

### Is it denying anything? (Kubernetes)

The bindings carry the `Audit` action, so the API server writes every failed validation into
the request's audit event (the annotation
`validation.policy.admission.k8s.io/validation_failure`, naming the policy and the binding's
actions). `aegis report kubernetes` reads the audit log, read-only:

```bash
aegis report kubernetes --compiled build/aegis-kube --audit-log /var/log/kubernetes/audit.log \
    --test-principal 'system:serviceaccount:aegis-test:*'
```

- **Attribution is exact.** Each policy is named after its rule (`manifest.json` lists them),
  so a denial counts for that rule; `aegis-guardrails` is self-protection. A request an agent
  made by impersonation counts as the identity it impersonated.
- **Report-only.** With `[Warn, Audit]` the request goes through and is counted as *warned*.
  A binding that ran with other actions than the compiled ones (edited by hand, or an older
  apply) is reported as `binding-drift`; an `aegis-*` policy that the output does not list
  (left from an older compile) as `stale-policy`.
- **The warning.** No real denial in at least `--quiet-days` (default 30) exits 1, as for AWS.
  When enforcing, only a denial counts: a warning from a drifted binding does not. In
  report-only mode the warnings are what the bindings produce, so they count. An empty log
  also exits 1. The audit policy must log writes at `Metadata` level or above, or no
  denial can show up (`no-writes` says so).
- **Events** are the files `--audit-log-path` writes (JSON lines, rotated `.gz` files fine), an
  `EventList`, or for EKS the output of `aws logs filter-log-events` on the cluster's
  `kube-apiserver-audit` log streams (control-plane audit logging must be on). GKE and AKS
  export audit logs in their own formats; convert them to `audit.k8s.io/v1` events first. A
  server-side dry run (`--dry-run=server`) fails validation exactly like the real request and
  the audit event does not say which it was, so run tests as a `--test-principal` identity.
  Verified on kind (Kubernetes 1.36.1) with the acceptance rules: denials, a test identity, an
  impersonated request and a `[Warn, Audit]` binding (`tests/fixtures/kube-audit/`).

### Verified

`scripts/kube_acceptance.py` applies a compiled policy to a local kind cluster and runs 22 cases
as an agent ServiceAccount, the admin and a break-glass identity, comparing the agent's result
with the client-side verdict for the same kubectl command. On Kubernetes 1.36.1: 66 of 66 as
expected; the two layers agreed on every case that exists on both, and differed only where the
coverage report says so (`rollout-undo`)
([`dev/kube-acceptance/`](https://github.com/moneytool/aegis-devops/blob/main/docs/dev/kube-acceptance/README.md)).
