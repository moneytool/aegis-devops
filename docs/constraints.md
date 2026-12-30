# Writing constraints

The constraint file format, metadata vocabulary, authority policy, and environment mapping.

← back to the [README](https://github.com/moneytool/aegis-devops#readme)

## Writing constraints

A per-intent constraint (`../data/constraints.example.yaml`) has every field below. `id` is a
free-form string; every other field feeds either matching, provenance, or authority:

```yaml
- id: no-scale-prod-peak
  provider: kubernetes            # matches Intent.provider
  resource_pattern: deployment/*  # fnmatch glob against Intent.resource
  actions: [scale]                # any of these matches Intent.action
  scope: {namespace: prod}        # every key must match intent.metadata (or metadata.env)
  time_window:                    # optional; omit or null to apply at all times
    days: [Mon, Tue, Wed, Thu, Fri]
    start: "09:00"
    end: "17:00"
    tz: America/New_York
  rate_limit:                     # optional; only fires once the ledger shows quota used
    max: 3
    per: 1h                       # "<n>m" / "<n>h" / "<n>d"
    key: [namespace]              # bucket the quota per distinct value of these metadata keys
  effect: BLOCK                   # BLOCK | ESCALATE; any other value is quarantined as invalid
  constraint_class: scaling       # must be in the asserting principal's authority set
  principal: sre_lead             # who asserted this constraint
  source_ref: jira-1001           # id used to re-fetch the source for --sources verification
  source_timestamp: "2026-01-15T09:00:00+00:00"
  rule_text: "Do not scale deployments in prod during business hours."
  provenance_hash: 140839d0bc450bb858ab96132e8ecf2e3d38353d2aa61267b928cbe5a45e4cd4
```

The hash belongs to exactly these fields; change one and it has to be computed again. This is the
shipped rule of the same id with a `rate_limit` added and a shorter `rule_text`, so the shipped
source `jira-1001` does not back it as it stands.

A rule that is missing a required field or a matching `provenance_hash` is quarantined and does not
block anything. So is one whose source file or `PRINCIPALS.yaml` entry is missing, in a policy that
has a `sources/` directory and that file. [Add your first
rule](guides/first-rule.md) has the script that computes the hash, for these rules and for plan
rules, and the whole path from an empty project to a BLOCK.

A plan-level constraint (`../data/plan_constraints.example.yaml`) carries exactly one batch
predicate instead of a per-intent match, evaluated over every intent from one plan/invocation.
One kubectl command can be more than one intent: `kubectl cp b web:/a` is two (`pod/web` and `b`),
`kubectl debug web` and `kubectl run web` are two (`pod/web` and `web/*`), `--copy-to` adds a third
on `debug`, `--expose` adds a third on `run`, `kubectl exec deploy/web` is two (`deployment/web` and `pod/*`), and `kubectl delete -f x.yaml -f y.yaml` is two (one per file).
A deletion of namespaces adds `*/*`, once for each one named and once when they are not (`--all`, a selector, and `delete -f`
or `-k` with `-n`). `aws eks delete-nodegroup --cluster-name c --cli-input-json file://x` is two
(the name given and `eks/nodegroup/*`). Each counts toward `max_intents` and
`max_matching`, so a count can rise. A `ratio` can also drop, since the extra intents join its
denominator: `kubectl cp web:/a b` under a ratio of `web:*` over all intents with `max: 0.75` went
from 1/1 to 1/2, which passes a ratio that used to fire. The examples show the
predicates only; a plan rule also needs `provider`, `effect`, `constraint_class`, `principal`,
`source_ref`, `source_timestamp`, `rule_text` and its own `provenance_hash`:

```yaml
plan_constraints:
- id: plan-max-25-resources
  max_intents: 25                 # escalate/block if the plan has more than N intents
- id: plan-no-db-deletes
  max_matching:                   # escalate/block if more than `max` intents match this filter
    actions: [delete, replace]
    resource_pattern: aws_db_instance.*
    max: 0
- id: plan-no-delete-and-create-us-east-1
  forbid_together:                # escalate/block if the plan matches ALL of these filters
  - {actions: [delete], scope: {region: us-east-1}}
  - {actions: [create]}
# requires_all: another name for forbid_together; it also fires when ALL filters match
- id: plan-k8s-delete-ratio
  ratio:                          # escalate/block if numerator/denominator exceeds `max`
    numerator: {actions: [delete]}
    denominator: {}               # {} matches every intent in the plan
    max: 0.5
```

### Kubernetes resource names

A kubectl target is normalised to `<singular kind>/<name>` before matching, so write
`resource_pattern` in that form: `pod/api-0`, `node/*`, `storageclass/fast`,
`clusterrolebinding/*`. Plural and short kind names (`pods`, `po`, `sc`, `storageclasses`,
`crd`, `netpol`, …) are all mapped to the singular, in the command and in the rule: a rule on
`pvc/*`, `PersistentVolumeClaim/*` or `deployments.apps/*` is one on the kind. (The API group is
dropped, as it is from a command, so `service.serving.knative.dev/*` also meets `service/web` on
the client; the server-side policy keeps the group.) The short name of a custom kind is in no
table: write that kind's singular name. A command that gives the name of a built-in kind with
another API group (`kubectl delete nodes.example.com a`) has the group in `metadata.api_group`, and
whether that kind has a namespace is not known: without `-n`, a rule scoped to a namespace
escalates with `namespace-unresolved: <id>`, where one about the core Node does not apply. It may be a
custom kind of another name, so a rule on any custom kind that covers the object by name escalates
too (`target-unresolved: <id>`). In a rule, a wildcard may stand for the kind, the version and the group
(`*.example.com/*`, `*.v1.apps/*`). A version (`v1`, `v13`, `v2beta1`) is not compared, so
`*.v13.apps/*` covers `deployments.v1.apps`. A wildcard without a dot (`d*`) is about the singular
kind. Some verbs name their target implicitly:

- `exec`, `logs`, `attach` and `port-forward` act on a **pod** by default: `kubectl exec api-0`
  is `pod/api-0`. Given another kind, they run on a pod kubectl finds behind it, so `kubectl exec
  deploy/web` is both `deployment/web` and `pod/*`, and so is `kubectl logs deploy/web`. A rule on
  one pod (`pod/payments-0`) cannot be decided from that, so it escalates with the note
  `target-unresolved: <id>`.
- `debug` takes a pod by bare name, or a kind with a name: `kubectl debug web --image=busybox` is
  `pod/web` and `kubectl debug node/n1` is `node/n1`. `--copy-to=c` also makes it `pod/c`, the new
  pod it runs in. `web/*`, the target earlier versions gave, stays beside them, so a per-intent rule on it
  keeps matching. A plan `ratio` over it can change (see plan constraints above). The action stays `debug`: a rule on `delete` or `create` does not meet `--replace`
  or `--copy-to` in the hook. The server-side policy covers those ([client
  parity](server-side.md)).
- `run` creates a pod called its first word, whatever the word says: `kubectl run web --image=x` is
  `pod/web` and `kubectl run all --image=x` is `pod/all`, with no kind from the `all` category. The
  name stays as written, so `kubectl run 001` is `pod/001`. Words after the name are arguments for
  the pod, so they name no pod. `web/*`, the target earlier versions gave, stays beside the pod, so
  a per-intent rule on it keeps matching. A plan `ratio` over it can change: `kubectl run web` under
  a ratio of `web/*` over all intents with `max: 0.75` went from 1/1 to 1/2. A word with a slash,
  such as `deploy/web`, is one the API refuses as a pod name, so it stays `deployment/web`.
  `--expose` also creates a Service of that name, so `kubectl run web --image=x --expose --port=80`
  adds `service/web`, and a `run` rule on `service/web` or `service/*` meets it. `--expose=false`
  adds nothing, and neither do `0`, `f`, `F`, `FALSE` or `False`, the other spellings kubectl reads
  as false. Any other value adds the Service, though kubectl refuses every value it cannot read
  as a boolean. A word with a slash adds no Service, because kubectl stops when the API refuses the
  pod. The action stays `run`: a rule on `create` does not meet it in the hook, and a rule on
  `delete` does not meet `--rm`. The server-side policy covers those ([client parity](server-side.md)).
- `cp` names its pod in `[namespace/]pod:path`, on either side: `kubectl cp web:/a b` and `kubectl
  cp b prod/web:/a` are both `pod/web`, and a namespace written there wins over `-n`, as it does in
  kubectl. Aegis reads the operands as kubectl does. Only the first colon counts, and what comes
  before it is `pod` or `namespace/pod`, however much it looks like a path: `./web:/a` is pod `web`.
  The first word as written (`web:/a` or `b`), the target earlier versions gave, stays beside the
  pod, so a per-intent rule on it keeps matching. A plan `ratio` over it can change. A local path with a colon and more slashes, such as
  `/tmp/a:b`, or a command with no pod at all, is one kubectl refuses, so only that word is left and
  a `pod/*` rule does not meet it.
- `drain`, `cordon` and `uncordon` act on **nodes**: `kubectl drain node1` is `node/node1`.

The categories `all` and `api-extensions` are expanded like a comma-separated list of their kinds.
`kubectl delete all --all` is one intent per kind in `kubectl api-resources --categories=all`
(`pod/*`, `service/*`, `deployment/*`, ...), plus `all/*`. A rule on one object of those kinds
(`deployment/payments`), or on a custom kind (`widget/*`), which can join a category, escalates
with `target-unresolved: <id>`. A rule on any other built-in kind (`secret/*`) is untouched, since
`all` does not reach it. A category a custom resource declares for itself looks like any other
unknown kind and is not expanded.

A kind with no name targets `kind/*`: `--all`, `-l` or `--field-selector`, and a bare kind on a verb
that takes one (`kubectl get pods`, `kubectl describe pods`, `kubectl rollout restart deploy`,
`kubectl edit deploy`). A rule on `kind/*` decides as usual. A rule on one object of that kind
(`deployment/payments`) escalates with `target-unresolved: <id>`, because the command may or may
not pick that object: `kubectl delete deploy -l a=b` asks, and so does `kubectl get pods` under a
`get` rule on `pod/payments-0`. A rule on another kind or another action is not affected, and a
namespace in the rule's scope still counts (`-n staging` passes a rule scoped to `prod`).
`kubectl taint node n1 --all` is both `node/n1` and `node/*`, since kubectl ignores the name there.
`cordon`, `uncordon` and `drain` with `-l` act on every node the selector matches (`node/*`), and
`logs -l` reads every pod it matches (`pod/*`), as kubectl 1.36 does.

Deleting a namespace deletes everything in it, so a `delete` rule on `*/*` scoped to `namespace:
prod` covers `kubectl delete namespace prod` too: beside `namespace/prod` the command is `*/*` in
`prod`. When the command does not say which namespaces it deletes (`kubectl delete ns --all`, `-l`,
`--field-selector`, `delete --raw /api/v1/namespaces`, `apply --prune` when it may prune
namespaces), the `*/*` is in an unknown namespace, and the rule escalates with
`namespace-unresolved: <id>`. `-n` does not choose the namespaces deleted, and neither does the
kubeconfig context. The same holds for `kubectl -n staging delete -f x.yaml` (and `-k`): kubectl
ignores `-n` for a Namespace in the file, so the file may delete `prod`. A rule on one kind
(`pod/*`) is not about the namespace itself and stays out of all of these, so it does not stop the
deletion of a namespace with pods in it: add a rule on `namespace/prod` for that.

The same holds where other tools pick their targets when they run: `argocd app sync -l` or
`--project` and `argocd app delete -l` (`app/*`, beside any app named), `flux suspend|resume
<kind> --all` (`<kind>/*`), `flux reconcile --with-source` (the source kinds the object can
reference, in any namespace), `helm install --generate-name` (`release/*`), `git filter-repo`
(`history/*`) and an aws command whose target is in a file (`<service>/<kind>/*`): in a
`--cli-input-json` or `--cli-input-yaml` file (inline input is read, and a `file://` value inside it
is the value itself, as in aws), or the value of the flag that
names it (`--bucket file://b`, `fileb://`; aws-cli 2 does not fetch `http://` values, so a URL is the
value itself). The part that is known counts: `s3api delete-object --bucket b --key file://k` is any
object of `b`, and `--bucket file://b --key k` is the key `k` in any
bucket. A rule on one of them escalates with
`target-unresolved: <id>`. So does a wildcard bucket (`gcloud storage rm gs://prod-*/x`,
gsutil): a rule on any bucket the pattern may match (one that can start with `prod-`)
escalates, while `storage/bucket/*` matches it outright. A wildcard object, `-r`, and aws `s3
--recursive` or `sync` leave `key` unresolved. So does a rule on a resource the intent may turn out to be
(`params.possible_resources`): `git push origin v1.2.0` pushes `ref/v1.2.0`, which is
`tag/v1.2.0` when the local ref of that name is a tag.

The high-level `aws s3` commands meet rules on the bucket (`s3/bucket/<bucket>`) and on the objects,
`s3/object/<bucket>/<key>`, as the `s3api` commands name them: `rm`, `rb --force` and the source of
`mv` are `delete`, the destination of `cp`, `mv` and `sync` is `put` (`sync --delete` also
`delete`), and their source and `ls` are `read`. `aws s3 rm s3://b/logs --recursive` is
`s3/object/b/logs/*`: a rule on `s3/object/b/*` matches it, and one on `s3/object/b/logs/a`
escalates with `target-unresolved: <id>`.

`kubectl describe TYPE NAME` describes the object called NAME, and if there is none, every object
whose name starts with NAME. So `kubectl describe pod pay` is `pod/pay`, and a `describe` rule that
can match a name starting with `pay` (`pod/payments-0`, `pod/*-0`) escalates with
`target-unresolved: <id>`, because the hook cannot tell whether a pod called `pay` exists, or which
pods start with it. A rule that cannot (`pod/api-0`, `pod/pa`) is not affected. This holds only for that
two-word form, as in kubectl: `kubectl describe pod/pay` and `kubectl describe pod a b` are exact, and
`get` never takes a prefix. Words after `--` count as words: see below.

kubectl hands words after `--` to most verbs as plain operands. `kubectl describe pod api --
payments-0` names two pods, `kubectl delete widgets foo -- bar` names two objects, and `kubectl
describe pod pay -- other` has three words, so it is exact and takes no prefix. This holds for
`annotate`, `autoscale`, `certificate`, `cordon`, `cp`, `delete`, `describe`, `drain`, `edit`,
`expose`, `get`, `label`, `patch`, `rollout`, `scale`, `set env`, `set image`, `set resources`,
`taint`, `uncordon` and `wait`,
and for `attach` when it gives the second of its two words. `exec`, `run`, `create` and `debug` treat
them as a command, and `logs`, `port-forward` and `top` take their target from what comes first. With
nothing before the `--` (`kubectl delete -- pod x`) the hook refuses the command.

A kind that is not in the built-in table may be a custom resource, written by its singular, plural
or short name, and the command alone does not say which: `widgets` may be the plural of `widget`,
and `wd` may be short for anything. Stripping an `s` would be a guess that fails on the short names
and could report a match that is not there. So on `delete`, `get`, `describe`, `edit`, `patch`,
`scale`, `autoscale`, `label`, `annotate` and `wait`, a rule on any kind outside the table escalates with
`target-unresolved: <id>`: `kubectl delete widgets --all` asks under a rule on `widget/*`, and also
under one on `gadget/*`, since `widgets` could be its short name. When the command names an object,
the rule must also be able to match that name: `kubectl delete widgets foo` asks under `widget/foo`
and `widget/*`, and passes `widget/bar`. A rule on a built-in kind is not affected, and neither is
a rule written in exactly the command's spelling, which decides as usual. `exec`, `logs`, `rollout`,
`set image`, `set env`, `set resources` and `taint` stay as they were, since kubectl refuses a
custom kind on them. A custom
kind's real names stay unresolved, since they are only in the cluster, and a custom resource whose
name is also in the built-in table counts as the built-in kind.

(Before v0.2.1 these produced `api-0` and `node1/*`, and plural kinds such as `storageclasses`
were kept plural, so a rule written for the normal form missed them. Rules written against the
old forms need updating.)

`kubectl set image`, `set resources` and `set env` change the workloads they name, in the namespace
kubectl uses, with the actions `set-image`, `set-resources` and `set-env`: a rule on those actions,
or on `"*"`, scoped to a namespace decides them. What they set is in params for a rule's scope:
`images` (container: image), `limits` and `requests` (resource: quantity, kept as written, so
`limits.memory: "128Mi"` or a glob such as `"*Gi"` matches, but there is no numeric comparison and
`0.5Gi` is not `512Mi`), and `variables` (name: value) with `variables_removed`, as kubectl
sets them: `-e` values first, then the words, the first assignment of a name counting, and
`--prefix` on every name set (`--prefix=APP_ MODE=debug` is `variables.APP_MODE`) but not on a
removal. `set env --from secret/x` also reads that secret (a `get` intent on `secret/x`;
not with `--local`, where kubectl takes it from the `-f` files), and `--list --resolve` reads the
secrets and config maps the workload refers to (`get` on `secret/*` and `configmap/*`, marked;
`--resolve` without `--list` reads nothing, as in kubectl). Those reads are never a rehearsal: kubectl makes them whatever
`--dry-run` says, so a rule on reading secrets holds on `--dry-run=client` too. With `--from`
or `-` (standard input) any variable may come from a source nobody read, so every
`variables.*` key is unresolved and a rule scoped on one escalates, whatever the command line
sets beside them; a rule that does not look at variables (namespace, action, resource) still
decides. `set env --list` only prints (kubectl returns before any patch, even with
assignments), so the workload is a `get`, not a `set-env`: a `set-env` rule does not meet it
and a read rule does. `set selector`, `set serviceaccount` and `set subject` are refused.

kubectl runs a first word that is not one of its commands as a `kubectl-<word>` plugin from
`PATH` or as a kuberc alias, and `create <word>` as a `kubectl-create-<word>` plugin, so what they
do on the cluster is not in the argv: the hook refuses them (`kubectl rollback undo
deployment/web` exits 65), as it refuses an unknown helm, flux, argocd, aws, az or gcloud
command, and `kubectl create nuke -f safe.yaml` is refused too, whatever the manifest holds. git
runs a word it does not have as an alias (from any configuration, or `-c alias.x=...`, which may
be a shell command) or a `git-<word>` program (`git lfs`), and gh as an alias or an extension
(`gh extension exec <name>` too): valid commands whose behaviour is not in the argv. Each is one
intent that always escalates (`unknown-target`; the agent hook asks) unless a rule blocks it:
git `history/*` with the word as its action, gh `extension/<name>` with action `exec`. No flag
among their words makes them a rehearsal. gh's own aliases (`cs`, `at`, `ext`, `rs`, ...) are
read as their command.

**A program the command line names.** A program, plugin, helper URL or program-selecting
setting named on the checked command line for git, gh, kubectl or helm asks a human: every
intent of the command escalates (`unknown-target`, never a rehearsal; a rule that blocks still
blocks), whatever the command. For these four tools a variable set on the checked line asks
unless it is on the tool's allowlist or checked by value (below); other tools keep a named list
that is not exhaustive (see the end of this section).

- git `--exec-path=<dir>`, and any `-c <key>=<value>`, `--config-env <key>=<var>`, `clone
  -c`/`--config`, `GIT_CONFIG_COUNT` pair or `git config` write whose key is not on the
  harmless list. The list is an allowlist (`parser._GIT_HARMLESS_CONFIG`): identity
  (`user.name`, `user.email`, ...), display (`color.*`, `advice.<key>`, `core.quotepath`,
  `log.date`, ...), line endings, signing on or off, `init.defaultBranch`, `safe.directory`,
  the settings the push and rebase parsers read (`push.followTags`, `rebase.updateRefs`,
  `remote.<name>.push`, `remote.<name>.mirror`), `protocol.version` of `0`, `1` or `2`,
  `http.sslVerify` on (off escalates), everyday keys with an exactly validated value
  (`parser._GIT_VALIDATED_CONFIG`: `core.preloadIndex`, `fetch.parallel`,
  `submodule.fetchJobs`, `fetch.pruneTags`, `http.version`, `http.postBuffer`,
  `http.lowSpeedLimit`, `http.lowSpeedTime`, `merge.ff`, `credential.interactive`,
  `feature.manyFiles`), `remote.<name>.url`, `submodule.<name>.url` and
  `url.<base>.insteadOf` unless the URL goes to a remote helper, and `credential.helper` whose
  whole value is `store`, `cache`, `osxkeychain`, `cache --timeout=<digits>` or empty. Every
  other key escalates, `core.sshCommand`, `core.hooksPath`, `core.fsmonitor`,
  `credential.helper=/path`, `protocol.ext.allow`, `include.path` and `http.extraHeader` among
  them. Section and key names are compared without case, a subsection with it, as git does.
  `git config` is read as its parse-options reads it: an option that takes a value
  (`--comment`, `--file`, `--type`, ...) consumes it, `--no-<option>` (`--no-type`) takes
  none, and an option the reader does not know, two modes or the wrong number of words
  escalate. `set`, a legacy set, `--add` and `--replace-all` are checked; `edit` and
  `rename-section` (which could move a harmless key into a section where it runs a program)
  always escalate, as does a write with `--file` to any file but `.gitmodules`; reads and
  removals (`unset`, `remove-section`) keep their verdict, since a removal writes no program.
- git options that name a program: `--upload-pack` (`clone -u`), `--receive-pack`, `--exec`,
  `clone`/`init --template`, `difftool -x`, `difftool`/`mergetool -t`/`--tool`,
  `rebase -x`/`--exec`, `grep -O<pager>`, `send-email
  --sendmail-cmd`/`--to-cmd`/`--cc-cmd`/`--header-cmd`/`--smtp-server=<path>`, `instaweb
  --httpd`/`--browser`, `filter-repo --*-callback`, a merge strategy git does not ship
  (`-s`/`--strategy` on merge, pull and rebase, `--strategy` on cherry-pick and revert; `ort`,
  `recursive`, `resolve`, `octopus`, `ours` and `subtree` are fine); the commands `bisect
  run`, `submodule foreach` (not `foreach git pull` and other git commands that read or sync),
  `hook run`, `filter-branch` and `for-each-repo`; and a remote git hands to a helper program:
  `<transport>::<address>` (the transport may start with a digit or be empty) or a `scheme://`
  URL whose scheme is not `file`, `git`, `ssh`, `git+ssh`, `ssh+git`, `http`, `https`, `ftp`
  or `ftps`. For clone, submodule add and remote add only the URL position counts (the clone
  directory, the submodule path and the remote's name are not URLs) when every option on the
  line is one the reader knows; otherwise every operand is checked.
- gh: the words `repo clone`, `gist clone` and `repo fork` pass to `git clone` after `--`
  (checked as `git clone` is), the ssh and scp options `codespace ssh` and `codespace cp` pass
  on (only `-i <path>`, a numeric port, `-o IdentitiesOnly=yes|no` and `-o
  StrictHostKeyChecking=yes|accept-new` are fine), `config set editor|pager|browser` with a
  value that is not harmless (no browser but empty is), and `alias set` of a shell alias or
  `alias import`.
- kubectl: `config set-credentials` with a string `--exec-*` or `--auth-provider*` flag (any
  value) or a true `--exec-provide-cluster-info`, `config set` whose property path reaches
  `users.<name>.exec` or `users.<name>.auth-provider` (kubectl's own path reading; values and
  other maps' names do not count), and `kustomize` with
  `--enable-helm`, `--helm-command` or `--enable-alpha-plugins`.
- helm: `--post-renderer` and `--post-renderer-args` (also under a client dry run and on
  `template`), and a value whose scheme is not `http`, `https`, `oci` or `file` (a downloader
  plugin may serve it) as the chart, `repo add`'s URL, `--repo`, a values file or a
  `--set-file` path. The scheme is read as Go's net/url reads it, with or without `//`
  (`x:h/values.yaml` has one, `dir/a:b` has none); a one-letter scheme counts, as helm counts
  it, so `C:/values.yaml` asks.
- environment variables, inline, after `env` or `sudo`, or exported earlier on the same line
  (`export`, `declare -x`, `typeset -x`, also with `-p` and operands, every word after the first
  operand or `--` being an operand as bash reads it; an assignment in front
  of a special builtin, `X=1 export Y=2` or `X=1 :`, which POSIX sh keeps): for git, gh,
  kubectl and helm, every name that is
  neither on the allowlist below nor checked by value, whatever its value (`AWS_PROFILE=dev
  kubectl get pods` asks: the profile may run a `credential_process`). Checked by value
  (`shell._PROGRAM_ENV`): for git and gh `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_PAGER`, `PAGER`,
  `MANPAGER`, `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `EDITOR`, `VISUAL`, `GIT_MAN_VIEWER`,
  `GIT_EXTERNAL_DIFF`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_PROXY_COMMAND`, `GIT_EXEC_PATH`,
  `GIT_TEMPLATE_DIR`, `GIT_CONFIG_PARAMETERS`, `GIT_DIFFTOOL_EXTCMD`, `MERGE_TOOLS_DIR`,
  `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG`, `GIT_ALLOW_PROTOCOL` (with a
  transport git does not have built in), `XDG_CONFIG_HOME` and `XDG_CONFIG_DIRS`; for gh also
  `GH_BROWSER`, `BROWSER`, `GH_PAGER`, `GH_EDITOR`, `GH_CONFIG_DIR`, `GH_PATH` and
  `GLAMOUR_STYLE` (only glamour's built-in style names `auto`, `dark`, `light`, `notty`,
  `ascii`, `pink` and `dracula`, or empty, are harmless: any other value is a
  path to a JSON style file); for kubectl
  `KUBECTL_EXTERNAL_DIFF`, `KUBE_EDITOR` and `EDITOR`; for helm `HELM_PLUGINS`,
  `HELM_DATA_HOME` and `XDG_DATA_HOME`. For all four, with any value (empty included):
  `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, the `DYLD_*` library and framework variables,
  `GCONV_PATH`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `PYTHONUSERBASE`, `PERL5OPT`,
  `PERL5LIB`, `PERLLIB`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`, `PATH` and
  `HOME`. A pager's companions (`LESSOPEN`, `LESSCLOSE`, `LESSEDIT`, the `LESSKEY` family,
  `MANOPT`; `LESS` and `MORE` unless only their switch letters, so `LESS=FRX` is fine) count
  only when a pager can run: git unless `GIT_PAGER` is `cat` or empty or the last of
  `-p`/`--paginate` and `-P`/`--no-pager` turns it off (always for help), gh unless `GH_PAGER` is `cat` or empty, never kubectl or helm. An
  editor's companions (`VIMINIT`, `EXINIT`, `NEXINIT`, `MYVIMRC`, `MYGVIMRC`, `GVIMINIT`,
  `VIM`, `VIMRUNTIME`, `NVIM_APPNAME`, nano's `SPELL`, and `XDG_DATA_HOME`/`XDG_DATA_DIRS`
  for git and gh) count only when an editor can run: git unless `GIT_EDITOR` is `true` or
  `:` (for a rebase `GIT_SEQUENCE_EDITOR` too), gh unless `GH_EDITOR` is, kubectl only for
  `edit`, `create --edit` and `edit-last-applied` unless its editor is, never helm. kubectl's
  `KUBERC` is refused unless it is `off`, as before.

The allowlist (`shell._ENV_ALLOWLIST`) has two groups.

**Inert** names load or run nothing and move no credentials:

- all four: `LANG`, `LANGUAGE`, `LC_ALL` and every `LC_*` (locale data files), `TZ`, `TERM`,
  `COLORTERM`, `COLUMNS`, `LINES`, `NO_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, `FORCE_COLOR`,
  `CI`, `USER`, `LOGNAME`.
- git and gh (git 2.52 git(1)): `GIT_INDEX_VERSION` (the format git writes),
  `GIT_CEILING_DIRECTORIES` (it can only stop the search for a repository earlier),
  `GIT_DEFAULT_HASH` and `GIT_DEFAULT_REF_FORMAT` (for a new repository), `GIT_CONFIG_NOSYSTEM`
  (drops a file every other file overrides), identity and dates (`GIT_AUTHOR_NAME`,
  `GIT_AUTHOR_EMAIL`, `GIT_AUTHOR_DATE`, the same three `GIT_COMMITTER_*`, `EMAIL`),
  `GIT_DIFF_OPTS`, `GIT_DIFF_PATH_COUNTER`, `GIT_DIFF_PATH_TOTAL`, `GIT_MERGE_VERBOSITY`,
  `GIT_MERGE_AUTOEDIT`, the pathspec switches (`GIT_LITERAL_PATHSPECS`, `GIT_GLOB_PATHSPECS`,
  `GIT_NOGLOB_PATHSPECS`, `GIT_ICASE_PATHSPECS`), `GIT_TERMINAL_PROMPT`, `GIT_FLUSH`,
  `GIT_PROGRESS_DELAY`, `GIT_ADVICE`, `GIT_OPTIONAL_LOCKS`, `GIT_REFLOG_ACTION`,
  `GIT_REF_PARANOIA`, `GIT_NO_REPLACE_OBJECTS` (turns replacement off), `GIT_NO_LAZY_FETCH`,
  `GIT_PRINT_SHA1_ELLIPSIS`, `GIT_HTTP_USER_AGENT`, `GIT_HTTP_LOW_SPEED_LIMIT`,
  `GIT_HTTP_LOW_SPEED_TIME`, `GIT_SSH_VARIANT` (the argument style for the ssh program already
  chosen), `GIT_LFS_SKIP_SMUDGE`, and `GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>` (read only
  through `GIT_CONFIG_COUNT`, which is checked).
- gh (`gh help environment`): `GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`,
  `GITHUB_ENTERPRISE_TOKEN` (the identity, sent to the host gh already talks to),
  `GH_DEBUG`, `DEBUG`, `GH_FORCE_TTY`, `GH_PROMPT_DISABLED`, `GH_SPINNER_DISABLED`,
  `GH_NO_UPDATE_NOTIFIER`, `GH_NO_EXTENSION_UPDATE_NOTIFIER`, `GH_ACCESSIBLE_PROMPTER`,
  `GH_ACCESSIBLE_COLORS`, `GH_COLOR_LABELS`, `GH_MDWIDTH`.
- kubectl: `KUBECTL_COMMAND_HEADERS`, and `PAGER` and `VISUAL`, which kubectl never runs.
- helm (`helm --help`): `HELM_DEBUG`, `HELM_MAX_HISTORY`, `HELM_BURST_LIMIT`, `HELM_QPS`,
  `HELM_DRIVER`, `HELM_NO_PLUGINS`, and `PAGER`, `EDITOR` and `VISUAL`, which helm never runs.

**Selectors with an accepted flag** do exactly what a command-line flag does that the gate
already accepts and records. The variable is allowed only where the flag form is allowed. It
does not always give the same verdict: under a rule scoped on what the flag names, the
variable can ask where the flag form decides (with a block rule on gh `pr/*` merge scoped `repo: o/r`, `GH_REPO=o/r
gh pr merge 1` escalates and `gh pr merge 1 -R o/r` blocks, because the parser leaves `repo`
unresolved without `-R`).

- kubectl and helm: `KUBECONFIG` (`--kubeconfig`).
- helm: `HELM_NAMESPACE` (`-n`/`--namespace`), `HELM_KUBECONTEXT` (`--kube-context`).
- git and gh: `GIT_DIR` (`--git-dir`), `GIT_WORK_TREE` (`--work-tree`), `GIT_NAMESPACE`
  (`--namespace`).
- gh: `GH_HOST` (`gh api --hostname`, the host part of `-R`), `GH_REPO` (`-R`/`--repo`).

These are not inert. A kubeconfig can name an exec plugin and another cluster; a git
directory brings its own configuration (`core.fsmonitor`) and hooks; `GH_HOST` and a
host-qualified `GH_REPO` send the enterprise token to that host. They are allowed because the
flag form is, and for both forms this is the existing documented gap: a program a
configuration file names, and a repository's own configuration, are outside the gate's view.

Left off on purpose, so they ask: `GIT_COMMON_DIR` (the common directory holds the repository's
configuration and hooks, and no flag names it), `GIT_OBJECT_DIRECTORY` and
`GIT_ALTERNATE_OBJECT_DIRECTORIES` (an alternate is a repository: `git rev-list
--alternate-refs` runs `git --git-dir=<alternate> for-each-ref`, which reads its configuration,
and an object directory reaches one through `info/alternates`), `GIT_INDEX_FILE` (another index
can mark a directory of the work tree as a submodule, which status and diff then enter, reading
its configuration), `GIT_REPLACE_REF_BASE` (other replacement objects make git see other trees,
with their attributes and `.gitmodules`), `GIT_DISCOVERY_ACROSS_FILESYSTEM` (git may then find,
and read the configuration of, a repository past a filesystem boundary), `GIT_TRACE*` and
`GIT_CURL_VERBOSE` (a path value writes a file), `GIT_SSL_*`, `GIT_ATTR_SOURCE` and
`GIT_ATTR_NOSYSTEM` (attributes pick filter and diff drivers), the proxy variables,
`SSH_AUTH_SOCK`, the cloud CLIs' variables (`AWS_PROFILE` and the rest), helm's cache,
configuration, registry and repository paths (a registry configuration names credential helper
programs, a repository file names URLs a downloader plugin may serve), `HELM_KUBEAPISERVER`,
`HELM_KUBECAFILE`, `HELM_KUBEASUSER`, `HELM_KUBEASGROUPS`, `HELM_KUBETOKEN`,
`HELM_KUBEINSECURE_SKIP_TLS_VERIFY`, `HELM_KUBETLS_SERVER_NAME`,
`HELM_DRIVER_SQL_CONNECTION_STRING`, `XDG_CACHE_HOME` and `XDG_CONFIG_HOME` for helm and
kubectl, and kubectl's `KUBECACHEDIR` and `KUBECTL_ENABLE_CMD_SHADOW`. A name missing from the
list costs an escalation, never an allow.

A program setting keeps its verdict with a harmless value (`parser.HARMLESS_PROGRAMS`),
compared whole: a pager `cat`, `less`, `more` or empty; an editor `true`, `:`, `vi`, `vim`,
`nvim`, `nano` or empty; `GIT_SSH` `ssh`; `GIT_SSH_COMMAND` and `core.sshCommand` `ssh` with
only `-i <path>`, `-p <digits>`, `-o IdentitiesOnly=yes|no` and `-o
StrictHostKeyChecking=yes|accept-new`; kubectl's diff `diff`; git's man viewer `man`; a config
file `/dev/null`; `pager.<cmd>` as a boolean. A path, a command with other arguments (`less
-R`), shell syntax or any other name escalates. `GIT_DIR`, `GIT_WORK_TREE`, `git -C` and
`--git-dir` do not: a repository's own configuration and hooks are outside the gate's view for
every repository. `GIT_COMMON_DIR`, which no flag names, asks. So is a variable set in an earlier, separate command, and a
program a configuration file names (an installed helm plugin, a kubeconfig's `exec` plugin).

What the environment check sees is the line: a variable set inline, after `env` or `sudo`, or
exported earlier on it (`export`, `declare -x`, `typeset -x`; an export whose value the hook
cannot read, `export X=$Y`, keeps its name). An export belongs to the shell it runs in: one
inside `sh -c '…'` reaches the programs of that child and nothing after it on the line, and a
child starts with what the line had exported by then and with what its launcher was given
(`X=1 sh -c 'unset X; git status'` keeps its verdict). A pipeline that runs in the
background (`export X=1 & wait; git status`) is a shell of its own in the same way, at the
top of the line or inside a `sh -c '…'` string, when that text has no group, `if`, loop or `case`; in `export X=1 && true &` only the last part is,
since zsh runs the parts before it in the line's own shell. A literal `unset X` or bash's
`export -n X` that always runs takes a name the line exported with a value away again for
the programs after it in that shell (`export X=1; unset X; git status` keeps its verdict;
`export -n` counts in the line's own shell and under `bash -c`, `declare +x` does not count); one that may be skipped, may
fail or runs apart (after `&&` or `||`, in a loop or `if` body, a pipeline, the background or
behind a launcher, with a redirection or any word in front of it, with a `NAME=value`
operand, written as a path,
after a `readonly`, `alias` or `enable`, or on a line with a background `&`, a
`coproc`, a group or an `if`, loop or `case` anywhere) leaves the name in place, and
`unset X` leaves an exported function of that name.
A bare assignment (`X=1; git status`), a loop variable, `read` and `env -u X` of a name
outside the watched list set nothing a later program starts with on their own, so they are
not followed; the variable
reaches git only when it is already exported, and the environment the agent inherits (its
profile, an earlier tool call, a sourced file, a script's own lines) is not in the gate's view.
A hardened deployment should run the agent with a fixed environment. For other tools
(terraform, aws, az, gcloud, flux, argocd and the rest) the check is the named list above,
which is not exhaustive. PATH, HOME and `XDG_CONFIG_*` ask for git and gh whatever their value
(`HOME=/home/agent git status` asks); this is deliberate, and a trusted baseline for them is
future work.

`helm install|upgrade|template --dry-run=server` renders the chart with a live `lookup` (helm
3.21 and 4.3: a server dry run talks to the cluster), and so does every real `helm install`
and `helm upgrade` (`upgrade --install` too, and `--dry-run=none` or `=false`), and `helm
template --validate` on helm 4.3 (helm 3 keeps it client-side; the line does not say which
helm runs). `lookup` can get or list any object the credentials read, secrets included, in
any namespace. Besides the release change (a rehearsal under a server dry run, and real on a
real install or upgrade, so a rule that blocks `release/*` create blocks it) such a command
is one kubernetes `get` on `*/*` with `all_namespaces`, never a rehearsal: a rule on reads of any kind (`secret/*`, `configmap/*`)
escalates with `target-unresolved`, since the chart is not read, and a rule on `*` decides.
So under a rule on reads every real install or upgrade escalates. The mode is the value the
parse gives the last `--dry-run`. A client-side dry run and `helm template` without
`--validate` read nothing; no other helm command renders a chart against the cluster
(`rollback` and `test` use the stored release, `lint` has no cluster client, `diff` is a
plugin, which the parser refuses).

`--as`, `--as-group` and `--as-uid` are recorded in `params.impersonate`, and each impersonated
identity also becomes an intent of its own, `impersonate` on `user/<name>`, `group/<name>` or
`uid/<id>` — so `kubectl --as admin delete node w1` is two intents, the delete and
`impersonate user/admin`. The example policy blocks every impersonation
(`block-kubectl-impersonation`, `resource_pattern: "*"`, `actions: [impersonate]`).

### Metadata vocabulary

**Where a flag's value is, for a rule written with the flag's name.** One mechanism for every
tool: a scope key is looked up in `metadata`, then in `params`, by `canonical_key` (`-` and `_` are
one). Every flag the command line gives is in `params` under its long name (a short letter is
recorded as its long flag, and every long name of one option, an alias, holds its value), or in
`metadata` under a key of the same name (`namespace`, `context`, `cluster`, `user`, `repo`,
`resource_group`, `subscription`, `app_namespace`, `project`, `zone`, `region`, `profile`,
`server`). A flag that names the target is in `params` too, with that target's value (aws
`--role-name`, `--instance-ids`, `--bucket`, az `--name` and the name an `--ids` path gives), so
`{"role-name": "protected"}` meets `aws iam delete-role --role-name protected` as a rule on
`iam/role/protected` does. Three flags are recorded under a scope key of another name, and a rule
written with the flag's name meets that key: `location` (az and gcloud) is `region`,
`kube-context` (helm) is `context`, `kube-apiserver` (helm) is `server`. No flag is dropped:
the only flags not recorded are each tool's no-effect flags (`parser._NO_EFFECT_FLAGS`: output
format, verbosity, colour, pagers, rate limits, timeouts that only shorten, help), and a secret
flag's value is recorded as `[secret]`. Impersonation from kubectl, helm and flux is one
`params["impersonate"]` structure and an `impersonate` intent per identity (`user/<name>`,
`group/<name>`, `uid/<id>`, provider `kubernetes`); gcloud and gsutil impersonation is an
`impersonate` intent on `iam/service-account/<email>`.

**A key with an unresolved key under it.** When a rule compares a key whole (`set.config`,
`metadata`, `tags`) and some key under it is unresolved (an exact mark such as
`set.config.secret`, or a prefix mark such as `metadata.*`), the key is unresolved too: its
value includes one nobody read. This holds for every tool (`store.param_unresolved`).

Every parser in `aegis_core.parser` fills `Intent.metadata` with operator-derived context (not
agent-controlled — see the scope semantics below) parsed from the argv itself. `aegis_core.environments`
fills in the rest (`env`, and any of `context`/`cluster`/`project`/`account`/`subscription`/
`resource_group`/`workspace` the argv didn't already carry) from `environments.yaml`, recording which
ones it filled in `metadata["resolved_from_environment"]`. This table is generated by grepping
`metadata["..."] = ...` in `parser.py`, not written from memory:

| Key | Emitted by | Example value |
| --- | --- | --- |
| `namespace` | kubectl (`-n`/`--namespace`), helm (`-n`/`--namespace`), flux (`-n`/`--namespace`) | `prod` |
| `context` | kubectl (`--context`), helm (`--kube-context`), argocd (`--server`/context resolution), flux (`--context`) | `gke_acme_prod` |
| `cluster` | kubectl (`--cluster`); dropped and left unresolved when `server` is given, since the request goes to that URL | `prod-us-east` |
| `server` | kubectl (`--server`/`-s`), helm (`--kube-apiserver`), flux (`--server`): the API server URL that overrides the context's cluster; argocd (`--server`) | `https://prod:6443` |
| `endpoint_url` | aws (`--endpoint-url`): leaves `account` and `region` unresolved | `https://localhost:4566` |
| `kubeconfig` | kubectl, helm, flux (`--kubeconfig`, or `KUBECONFIG=…` in front of the command for kubectl and helm) | `/home/me/.kube/prod` |
| `user` | kubectl (`--user`), flux (`--user`): the kubeconfig user | `admin` |
| `region` | terraform (from `values`/`planned_values`/`provider_config`), aws (`--region`), az (`-l`/`--location`; a display name with a space is `location_display_name`, leaving `region` unresolved), gcloud (`--region`, or derived from `--zone` — see below) | `us-east-1` |
| `zone` | gcloud (`--zone`) | `us-east1-b` |
| `project` | gcloud (`--project`, or a resource path's `projects/<id>`; a number is `project_number`, leaving `project` unresolved) | `acme-prod` |
| `account` | not emitted by any parser directly; resolved only via `EnvironmentMap`/`--resolve-current-context` (`AWS_PROFILE`) | `123456789012` |
| `profile` | aws (`--profile`) | `prod-admin` |
| `subscription` | az (`--subscription` given as a GUID, or an `--ids` path; a name is `subscription_name`, leaving `subscription` unresolved) | `00000000-0000-0000-0000-000000000000` |
| `resource_group` | az (`--resource-group`/`-g`, and parsed out of an ARM `--ids` path) | `rg-prod` |
| `repo` | gh (`--repo`/`-R`, or parsed from a `.../repos/<owner>/<name>/...` API path or absolute URL; `gh api` has no `-R`; a GitHub Enterprise Server URL gives `host/owner/repo`) | `acme/infra` |
| `ref` | gh (`--ref`, or parsed from a workflow-dispatch API path) | `main` |
| `env` | never emitted by a parser; set by `EnvironmentMap.apply()` from `environments.yaml` when a resolvable key (`context`/`cluster`/`project`/`account`/`subscription`/`resource_group`/`workspace`) is present and mapped | `prod` |
| `workspace` | never emitted by a parser; only resolved through `environments.yaml`'s `terraform_workspaces` table | `prod` |
| `tool` | terraform (`terraform` or `opentofu`, from `plan_json`) | `opentofu` |
| `type_name` | terraform (module-stripped `<type>.<name>`, e.g. `aws_db_instance.main` from `module.app.aws_db_instance.main`) | `aws_db_instance.main` |
| `plan_sha256` | terraform (`plan_digest()` of the plan JSON that was checked) | `f3af6978...` |
| `resolved_from_environment` | `EnvironmentMap.apply()` — the list of metadata keys it filled in that the parser hadn't already set | `["env"]` |

`kubeconfig` holds the path as written. A rule can be scoped on it (`scope: {kubeconfig: /k}`), and
`environments.yaml` can map it to an environment; Aegis does not open the file unless
`--resolve-current-context` is given.

#### Scope matching semantics

A constraint's `scope: {...}` (and a plan selector's `scope`) is matched against an intent by
`aegis_core.store.scope_matches`:

- **Metadata-first.** Each scope key is looked up in `intent.metadata` before `intent.params`, and
  `params` may only supply a key `metadata` lacks entirely — an agent-controlled `--env=dev` flag can
  never shadow an operator-resolved `metadata["env"] = "prod"` (REVIEW-4 T1.5). A key absent from both
  never matches.
- **String/bool coercion.** If either side of a comparison is a bool, both are read as booleans
  (`"true"`/`"false"`/`"True"`/`"FALSE"` all count, case-insensitively). Otherwise, if either side is a
  string, both are compared as strings — so a YAML `account: 123456789012` (an int) matches an intent's
  `"123456789012"` (a string) and vice versa.
- **Lists are OR.** `scope: {namespace: [prod, prod-eu]}` matches either value.
- **Globs.** A scope value containing `*`, `?`, or `[...]` is matched with `fnmatch` (case-sensitive)
  against the intent's value, e.g. `region: us-east-*`.
- **Dotted paths.** A scope key with a `.` (e.g. `set.replicaCount`) first tries a literal key of that
  exact name, then walks the dots into nested dicts (`params["set"]["replicaCount"]`) — this is what
  makes `helm --set replicaCount=0` (parsed into `params["set"] = {"replicaCount": 0}`) expressible as
  `scope: {set.replicaCount: 0}`. `--set-json`, `--set-string` and `--set-literal` land there too,
  merged in helm's order. A key set by `--set-file`, or left to a values file (`-f`) or
  `--reuse-values`, comes from a file nobody read, so a rule scoped on it escalates with
  `set.<key>-unresolved: <id>`. Beside a values file or reused values every `set.*` key is
  unresolved, the ones `--set` gives included, since a rule on `set.safe_mode` also meets the
  file's `safe-mode`, a nested `a.b` meets a literal `a\.b`, and `set.safe` meets `no-safe`;
  without them `--set` is all there is and decides. The chart's own defaults are not read either: `set.*` is what the
  command line sets.
- **`actions: ["*"]`.** A per-intent constraint (or plan selector, where `actions` is already an
  "any of these" list) may include the literal string `"*"` in its `actions` set to mean "any action".
  It is otherwise an ordinary string: no special validation, and no effect on the constraint's
  provenance hash (which hashes the `actions` set exactly as given).
- **Time windows.** `time_window.tz` (or the store-level `default_tz` — see below) localises the
  evaluation instant before every other check. `days` excludes by local weekday. `start`/`end` are
  `HH:MM`; `end` is **exclusive** at minute granularity, so `09:00`–`17:00` means `[09:00, 17:00)` and
  `16:59` is inside it but `17:00` is not. `end: "24:00"` is accepted to mean "through midnight" (the
  only way to include the last minute of the day under an exclusive end). `start > end` is a
  **wrap-around** window (e.g. `22:00`–`06:00`) and matches when the local time is at/after `start` OR
  before `end`. A `time_window` with no `tz` of its own is valid only when the constraints file sets a
  top-level `default_tz:` (a store-level setting, not a constraint field — adding or changing it never
  changes any constraint's `provenance_hash`); otherwise it is quarantined at load as
  `invalid: time_window.tz missing and no default_tz`. The evaluation instant (`now`) must be
  timezone-aware everywhere in the matcher; a naive `datetime` raises `ValueError` rather than silently
  assuming UTC.

## Duplicate ids

Each entry in a constraints or plan-constraints file is judged on its own, wherever it is in the
file, and a rejected entry never displaces another one. So a rejected entry written ahead of a
trusted rule with the same id changes nothing: it is quarantined with its own reason (`tampered`,
`forged`, `invalid: ...`) and the trusted rule loads. A `warnings` line names every id that
appeared more than once. Among the entries that pass:

| Entries with one id | Result |
|---|---|
| identical | one loads; each extra one is quarantined as `invalid: duplicate id` |
| differing, one authorized | it loads; those whose principal is not authorized are quarantined as `unauthorized` |
| differing, none authorized | none loads; all are quarantined as `unauthorized` |
| differing, more than one authorized | the load fails with an error, as for any unusable policy file |

The last case does not pick one because nothing says which one the policy means. `aegis check`
exits with a data error, and the agent hook denies infrastructure commands until the file is
fixed. With a source directory, the source usually settles it first, by rejecting the entries it
does not back as `forged`.

## Authority policy

`../data/authority.example.yaml` maps each principal to the constraint classes it may assert:

```yaml
principals:
  admin: [scaling, deletion, configuration]
  sre_lead: [scaling, configuration]
  developer: [configuration]
```

A constraint whose `principal` isn't authorized for its own `constraint_class` is discarded at
decision time with reason `unauthorized` — even if it was authorized when it was first added
(`ConstraintStore.add_constraint` checks this too, but authority can be revoked later).

## Environment mapping

Constraints can scope on `env: prod|staging|dev` instead of repeating every raw
context/account/project/subscription. `../data/environments.example.yaml` maps provider-specific
identifiers to a normalised environment, and `EnvironmentMap.annotate` sets
`intent.metadata["env"]` at parse time (the CLI does this automatically via `--environments`,
defaulting to `data/environments.example.yaml` when present). Resolution is provider-agnostic:
whatever tool produced the intent, every identifier its parser recorded is looked up —
`kubernetes.contexts` / `clusters` / `kubeconfigs` (kubectl, helm `--kube-context`, flux,
argocd, `KUBECONFIG=…`), `aws.accounts` / `profiles`, `gcp.projects`, `azure.subscriptions` /
`resource_groups`, `github.repos` (`owner/repo` from `gh -R`), `argocd.apps` (globs on the app
name) and `terraform.workspaces`. An identifier that isn't in the map resolves to no
environment at all — never a default like `dev` — and, deliberately, kubectl namespaces are
never used to infer `env`, since a namespace is a string the agent (or an attacker poisoning
its context) controls.

**Unknown is not "not prod".** When a rule scoped on `env` would otherwise match and the intent
has no resolved `env`, the rule is neither honoured nor dropped: the decision is ESCALATE with
the note `env-unresolved: <id>` (a BLOCK from another rule still outranks it). So
`kubectl delete pod/x -n dev` with no `--context` escalates against `no-delete-in-prod-env`
instead of sailing through. Plan-constraint selectors with `scope: {env: …}` behave the same.

The same holds for **`namespace`**. A kubectl or helm command without `-n` runs in the kubeconfig
context's namespace, which the argv does not show, and `-A` covers every namespace. A rule scoped
on `namespace` that would otherwise match escalates with the note `namespace-unresolved: <id>`,
instead of silently not applying: `kubectl rollout restart deploy/web` escalates against a
`namespace: prod` rule. A cluster-scoped kind (`node`, `namespace`, ...) has no namespace and is
never affected, except that deleting a namespace also counts as a deletion of what is in it
([Kubernetes resource names](#kubernetes-resource-names)).
(Until 1.0 such a rule simply did not match; reported by a reader on dev.to.)
A flux command without `-n` is the same: flux uses `flux-system`, or `$FLUX_SYSTEM_NAMESPACE`,
or with `--ns-follows-kube-context` or `$FLUX_NS_FOLLOWS_KUBE_CONTEXT` the kubeconfig context's
namespace, and the argv shows none of these variables. The same holds for **`repo`** on gh: without
`-R` (or a `repos/<owner>/<repo>` path to `gh api`) gh acts on the repository of the current
directory or `$GH_REPO`, so a rule scoped on `repo` escalates with `repo-unresolved: <id>`
(`--resolve-current-context` fills it from `$GH_REPO`). A `gh api` path with `{owner}`, `{repo}`
or `{branch}` is the same.

Any other scope a tool takes from its configuration when the argv does not give it is the
same: kubeconfig `context` and `cluster`, aws `region` and `profile`, gcloud `project` and
`region`, az `subscription`, `resource_group` and `region`, argocd `server`, `project` and
`app_namespace`, and the `remote` of a git push. The intent lists them in
`params.unresolved_scope`, and a rule scoped on one of them escalates with
`<key>-unresolved: <id>` until the argv or `--resolve-current-context` gives it.

**One value, every spelling.** A scope key matches its `-`/`_` twin (`dry-run`, `dry_run`, at
every level of a nested key) and a boolean's negated spelling (`no-verify-ssl: true` is
`verify-ssl: false`), and an unresolved mark in `params.unresolved_scope` meets every spelling
the key does (`*` stands for every key). A key marked unresolved is unresolved whatever value
is recorded for it: the recorded value never decides, and the rule escalates. A prefix mark
(`set.*` beside a helm values file, `variables.*` beside `kubectl set env --from` or `-`,
`data.*`, `inputs.*`, ...) covers every key under it, recorded or not.

**Typed values.** A flag's value is recorded by its type (`params.value_types`): a duration
in seconds (`--timeout 5m` and `--timeout 300s` are both `300`), an integer as Go reads it
(`0x10` is 16), a float, a boolean, a key=value map. A rule's value for that key is read the
same way, so `timeout: "5m"`, `"300s"`, `"5m0s"` and `300` all match `--timeout 300s`, and
`install: "0"` matches `--install=false`. A rule value the type cannot hold (`timeout:
"soon"`) escalates with `<key>-unresolved`; it is not rejected when the rule is loaded,
because a scope key has no type until an intent gives it one. When a key reaches more than one value (helm's literal `a.b` beside the nested
`a.b`), the rule matches if any of them does. `repo`, `resource_group`, `subscription` and
`region` compare without case, as GitHub and Azure do, and so do Azure resource names and
GitHub `repo/...` resources. An aws option is recorded under its full name however it was
abbreviated, and `--cli-input-json`/`--cli-input-yaml` members under the options they stand for.

**Manifests are not read.** `kubectl apply|create|replace|delete -f <file>` (or a directory,
`-k <kustomization>`, or `-f -` for stdin) is one intent on `manifest/<name>`, with one for each
file in `-f a -f b` or `-f a,b`; the objects inside are never parsed, since the file can change between the check and the run. A rule for the same
action written on kinds or objects (`secret/*`, `deployment/web`) might be exactly what the
manifest holds, so it escalates with the note `manifest-not-inspected: <id>`. A rule on `*`
matches the manifest intent outright (`kubectl delete -f ./manifests/ -n prod` is a BLOCK under
`no-delete-in-prod-namespace`), and a rule on `manifest/<glob>` is matched against the file name.

`--resolve-current-context` fills a *missing* identifier from the invoking environment: the
kubeconfig's `current-context` (and its cluster) from `$KUBECONFIG` / `~/.kube/config` (parsed,
never by running `kubectl`), `$AWS_PROFILE`, `$AWS_DEFAULT_REGION`/`$AWS_REGION`,
`$CLOUDSDK_CORE_PROJECT`, `$AZURE_SUBSCRIPTION_ID`, `$HELM_NAMESPACE`, `$ARGOCD_SERVER`. An
explicit `--context` on the argv always wins, and the keys that were filled are listed in
`metadata.resolved_from_environment`. For kubectl and helm it also fills a missing
namespace from the context's `namespace` (`default` when the context sets none, as kubectl does;
never for a cluster-scoped kind, with `-A`, or for a manifest that was not read, whose objects may
name their own namespace). For flux it fills the namespace flux would use: the context's
own namespace when flux follows the context and the context names one, else
`$FLUX_SYSTEM_NAMESPACE` when it is a valid name, else `flux-system`. An explicit `--kubeconfig` on the argv is the only file consulted, and
if it cannot be read nothing is filled; otherwise the files in `$KUBECONFIG` are merged as kubectl
merges them (the first to define a context wins). It is opt-in because it **trusts the invoking
environment**: whoever controls the process environment controls what Aegis believes the
target is.
