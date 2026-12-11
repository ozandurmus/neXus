# Ship runner on HOST-A as a "shipping container" fed by a plain-Git queue (design)

## Status

**DRAFT** -- design only, written 2026-12-11 by a worker lane for phase 2 of the multi-engineer delivery decision. It
authorizes nothing: no manifest, script, key or host change may be made from it until the Product Owner answers the
questions in section 10 and approves this document.

Inputs (read for this design; nothing was run on any host):

- `docs/design/PO_DECISION_RECORD_2026_12_11_MULTI_ENGINEER_DELIVERY.md` (RATIFIED; on its own lane, not yet on main):
  M3 (every seat is fully capable and ships through one shared queue), M4 (migration and lane numbers reserved by an
  atomic Git push, first push wins), M5 (the ship runner moves to HOST-A as its own container with set limits, below
  production priority; any contributor feeds its queue), M6 (plain Git refs and branches only: no labels, merge queue
  or Actions, because the repository moves to Bitbucket), M8 (four lane engines on the seats) and the phase table
  (phase 1 Git reservation, phase 2 this design, phase 3 module ownership).
- `docs/operations/delivery/README.md` and `docs/operations/delivery/SHIP_FAILURE_CLASSES.md` (same lane).
- [SHIP_RUNNER_ON_HOST_A_PLAN_2026_12_02.md](SHIP_RUNNER_ON_HOST_A_PLAN_2026_12_02.md) (DRAFT, 2026-12-02). That plan
  moved the loop to a systemd unit on the host, kept GitHub pull requests with a token on the host and fed the host
  from the Mac through an inbox/outbox relay. Decisions M5 and M6 change all three: a container instead of a unit, no
  pull request and no provider API, and a queue every seat writes directly. Its custody, log and rollback ideas are
  reused here where they still fit; where the two disagree, this document is the newer proposal.
- Today's pipeline: `tools/delivery/ops/` (`ship-runner.sh`, `shipq3.sh`, `ops_lib.sh`, `harness-gate.sh`,
  `lane-runner.sh`, `jt.sh`, `jt_hosta.py`, `main-green.sh`, `watch-check.sh`, `status.sh`, `reserve-migration.sh`,
  `renumber-migrations.sh`, `counter.sh`, `lanename.sh`, `pretest_reuse.py`, `project_json_merge.py`,
  `platform_backup_wait.sh`, `pipeline_state.py`), `tools/delivery/standalone_orchestrate.py`,
  `tools/delivery/hosta_deploy.sh`, `deploy/ui2-image-build/run_build.sh`, `tools/delivery/hosta_test_run.py` and
  `hosta_test_run_remote.py`, `tools/e2e/hosta_e2e.sh`, `tools/e2e/hosta_preview_e2e.py`,
  [DELIVERY_RUNNER_SWITCHOVER.md](../operations/DELIVERY_RUNNER_SWITCHOVER.md),
  [HOSTA_TEST_NAMESPACE_2026_11_24.md](HOSTA_TEST_NAMESPACE_2026_11_24.md),
  [PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md](PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md),
  `deploy/ui2-test/`.

This document names no hostname, address, account or key. `HOST-A`, `<node-address>`, `<deploy-account>`,
`<provider>` and `<repo>` are placeholders; real values live in the operator's store (`docs/design/HOST_REGISTER.md`).

## 1. Today and the target, in one table

| Concern | Today (PO's Mac, launchd) | Target (phase 2) |
|---|---|---|
| Ship queue | files in `$NEXUS_OPS_STATE/ship-queue/` on the Mac | files on one dedicated Git branch `ship-state` in the repository; every seat pushes to it |
| Who can queue | only the Mac (its lane runner and harness gate) | any seat with contributor rights: push the lane branch, then push one record |
| Lane branches | local branches `lane/q-<name>` in the Mac's checkout; pushed only by the ship | pushed to the repository by the seat before it queues |
| Merge | `gh pr create`, wait (checks advisory since PO 2026-12-05), `gh pr merge --rebase --match-head-commit` | fast-forward `git push` of the one batch commit to `main` by the runner's key; no pull request |
| Ship loop | `ship-runner.sh` + `shipq3.sh` + `standalone_orchestrate.py ship` on the Mac | the same scripts, in a "local" mode, in one pod in namespace `ui2-ship` on HOST-A |
| Pretest | `jt.sh` -> `jt_hosta.py` -> `hosta_test_run.py` over SSH into `ui2-test` | the same Job template in `ui2-test`, created through the Kubernetes API from the pod (origin `pretest`) |
| Deploy, production e2e, rollback | `hosta_deploy.sh` and `hosta_e2e.sh` send their host half over SSH from the Mac | the same host halves, started through a narrow host bridge (section 4.5) on HOST-A itself; no VPN in the path |
| Status and alerts | `status.sh`, `watch-check.sh`, `ayyas-waiter.sh` read local files | the runner writes `ship-status` (a second branch); every seat's waiter fetches it |
| Fix and port lanes | the runner writes briefs into the Mac's `lane-queue/` | the runner writes briefs into `ship-state` under `briefs/`; a seat's lane runner takes them |
| Lane engines, harness, reviews | on the Mac | on each seat (M8); unchanged |

The rest of the batch logic does not change: oldest first with `prio=1` first, express for frontend-only items,
module affinity, one commit per batch on `main`, the guarded-path hold, pretest reuse, blame and isolation, the ship
windows, automatic rollback and revert, one deploy at a time.

## 2. The queue in plain Git (decision M6)

### 2.1 Shapes considered

| Shape | How | Verdict |
|---|---|---|
| A. One state branch | an orphan branch `ship-state` that never meets `main`; one file per item, directories per state (the layout of today's `ship-queue/`) | **proposed** (question Q1) |
| B. One branch per item | `ship/q/<lane>`, `ship/held/<lane>`, ...; a state change deletes one branch and creates another in one atomic push | branch clutter in the provider UI, history of an item lost when its branch is deleted, needs `git push --atomic` on every provider (Bitbucket support UNKNOWN) |
| C. Custom refs | `refs/ship/queue/<lane>` outside `refs/heads/` | invisible in the UI and not in a normal clone; whether the corporate Bitbucket accepts and keeps refs outside `refs/heads/` and `refs/tags/` is UNKNOWN, so M6 is not safely met |

Shape A uses only an ordinary branch and ordinary commits, so it works unchanged on GitHub and on Bitbucket (Cloud or
Data Center). Its one cost is that every writer contends for one branch tip; with a few seats and a few writes per
item that is a retry now and then (section 2.6).

### 2.2 Layout of `ship-state`

The tree mirrors today's `ship-queue/`, so `ops_lib.sh` helpers such as `after_resolve` and `field` run on a worktree
of the branch with `NEXUS_OPS_STATE` pointing at it:

```
ship-queue/<lane>.ship                 queued items (written by a seat)
ship-queue/held/<lane>.ship            held for a person (written by the runner)
ship-queue/inflight/<ID>/<lane>.ship   the items of batch <ID> in flight (runner)
ship-queue/inflight/<ID>/batch.conf    the batch's stage lines (runner, section 4.8)
ship-queue/failed/ done/ superseded/ reland/ isolating/   as today (runner)
grants/<lane>@<tip12>.conf             prio, allow_paths, approved, single, mainfix granted by a seat (section 2.3)
reports/<lane>@<tip12>.json            the lane's harness report (written by the seat with the record)
control/PAUSED  control/MAIN_RED  control/ONE_BY_ONE  control/PO_HOLD  control/RUNNER
control/delivery-settings.conf         today's delivery-settings.conf (wip_limit, batch_size, windows, ...)
briefs/<lane>.brief  briefs/<lane>.meta   fix and port lanes the runner asks for (seat= names who takes them)
counters/D.total  counters/D-<yyyymmdd>   deploy numbering (runner only; lane numbers are phase 1's)
```

Logs, batch messages, failure records and the express cache stay on the pod's volume (section 4.7); they are not
queue state.

### 2.3 Record format and who may write which field

A record is today's `.ship` file (`key=value` lines) with three new keys. A seat writes the record; a different file
carries the fields that today only the orchestrator may set (failure class 6: `allow_paths`, `approved` and `prio` are
never copied from a lane meta). The runner reads grant-type keys only from `grants/` and drops them from a record with
a `WARN` event, so a record can never approve itself.

| Key | Written by | Meaning |
|---|---|---|
| `branch`, `name`, `title`, `backlog_id` | queuing seat | as today; `branch` is the pushed lane branch |
| `tip` (new) | queuing seat | the exact commit to ship (40 hex); a later push to the branch is not shipped until the record is re-queued with the new tip |
| `seat` (new) | queuing seat | the seat id (`seat-<short name>` from the seat's settings, not a person's account name) |
| `engine` (new, information) | queuing seat | Codex, Claude Code, Antigravity or Copilot (M8) |
| `harness`, `harness_report`, `queued_at`, `harness_done_at`, `hotfix`, `review_returned`, `after` | queuing seat | as today; `harness_report` names `reports/<lane>@<tip12>.json`; `after=<lane>` (new on a record) keeps the item unselected until that lane is in `done/` |
| `prio`, `allow_paths`, `approved`, `single`, `mainfix` | a seat, in `grants/<lane>@<tip12>.conf` | bound to the tip: a new tip needs a new grant; who may grant `allow_paths`/`approved` is question Q5 |
| `mainfix` | also the runner | set by the runner on the fix of a red main (deploy-gate failure, `main-green`) as today |
| stage stamps (`review_done_at`, `batch_start_at`, `live_at`, `deploy_gate_failed_at`), `deferred`, `group`, `retries`, `relanded_as`, `superseded_*`, `held_reason` (new) | runner | as today |

The hotfix rule of `harness-gate.sh` (`gate_hotfix_fields`: `hotfix=1` with a harness PASS adds `prio=1` and
`single=1`) stays the one derived exception; the runner derives it itself from `hotfix=1` and `harness=PASS`.

### 2.4 How a contributor queues a branch

The seat's harness gate (or a person) does, in one small tool (`tools/delivery/ops/ship-queue.sh`, new, phase 2):

1. `git push origin <tip>:refs/heads/lane/q-<lane>` (the branch must exist on the remote before the record does: ref
   first, record second, as in the 2026-12-02 plan).
2. In a throw-away worktree of `origin/ship-state`: write `ship-queue/<lane>.ship` and `reports/<lane>@<tip12>.json`,
   commit (`ship: queue <lane> <tip12> from <seat>`), push without force.
3. On a rejected push (the tip moved): fetch, re-apply the same two files on the new tip, push again; at most 5 tries
   with 1-8 s random back-off; after that print `QUEUE INFRA` and leave the lane to the next harness round.

Withdrawing an item is the reverse: delete `ship-queue/<lane>.ship` while it is still at the top level (not inflight).
Re-queuing after a fix: a new record with the new `tip`; the old record's grants do not carry over.

### 2.5 States and who moves an item

| From -> to | Who | How |
|---|---|---|
| (none) -> queued | any seat | section 2.4 |
| queued -> held | runner | guarded path without a grant, `after=` unresolvable, bad record (`held_reason=`) |
| held -> queued | any seat (Q5 limits approvals) | one commit: the grant file plus `git mv held/<lane>.ship ship-queue/` |
| queued -> inflight/<ID> | runner | the claim commit (section 2.6) |
| inflight -> done / failed / queued / isolating / reland / superseded | runner | as `finish_batch`, `blame_and_route`, `queue_port`, `supersede` do today |
| queued -> withdrawn | the queuing seat | delete the record |

A seat never writes under `inflight/`, `done/`, `failed/`, `superseded/`, `reland/`, `isolating/` or `counters/`.

### 2.6 No races: every write is a compare-and-swap

- The provider keeps `ship-state` protected against force pushes and deletion; every contributor may push to it. A
  plain push succeeds only as a fast-forward of the tip the writer read, so every write is a compare-and-swap on the
  branch tip, on any Git server. Two seats that push at the same moment: one wins, the other re-reads and re-applies.
- Writers touch different files (a seat its own record; the runner the state directories), so re-applying is
  conflict-free. A real clash (a seat withdraws the item the runner is claiming) shows up as a failed re-apply: the
  runner re-reads and the item is either claimed or gone, never both.
- **The claim is the atomic step.** The runner reads the tip, checks `control/PAUSED`, `control/MAIN_RED` and
  `control/RUNNER` in that same tree, builds the batch, and only then pushes one commit moving the selected records
  into `inflight/<ID>/`. If a seat pushed `PAUSED` meanwhile, the claim push is rejected, the runner re-reads, sees
  the pause and starts nothing. This is the general form of the failure class 31 control.
- The runner's `main` push is the same pattern on `main` (section 3.1).
- Lane and migration numbers are not here: phase 1 reserves them the same way on their own ref (section 6).

### 2.7 Checking what others wrote

Every round the runner looks at the commits since the last tip it validated. A commit not made by the runner that
touches a runner-owned path (section 2.5) is undone by a runner commit with an `ALERT` event naming the commit and
`seat`. The runner recognises its own commits by an SSH signature made with its key (`gpg.format=ssh`; verification
against a public key committed under `deploy/ui2-ship/`). Seat commits are not authenticated beyond the provider's
own push rights: every contributor is a co-owner (M3), and the checks guard against an agent's mistake, not against a
co-owner. Question Q5 covers approvals, the one place where that matters.

## 3. Merging without provider features

### 3.1 The merge is a fast-forward push

The runner builds the batch exactly as today (one commit on `origin/main` from each lane's own diff, generated files
re-rendered, `project/*.json` merged by id). After the pretest, the privacy gate and (when on) the preview pass:

1. `git fetch origin main`; if `main` is no longer the base the batch was built on, rebuild (the pretest-reuse rules
   decide whether the tests run again) -- never merge a tree that was not checked.
2. `git push origin <batch-sha>:refs/heads/main` without force. The server refuses anything but a fast-forward, so a
   push that races another push to `main` fails and is retried from step 1. Transport errors (HTTP 408/5xx, "RPC
   failed", "remote end hung up", SSH reset) are retried 3 times with back-off and then count as INFRA (class 34).
3. Push `main` into HOST-A's own bare repository through the bridge (`receive-pack` verb, section 4.5); the host's
   pre-receive privacy hook keeps running there.
4. Delete the shipped lane branches on the remote (`git push origin --delete lane/q-<lane>`), only after the item is
   in `done/`.

Who else may push `main` is question Q4. The recommended rule: the provider's branch permission lets only the runner's
key push `main`; the PO keeps the provider's admin bypass for an emergency, and any such push is visible to the
runner (step 1 sees a foreign commit on `main` and logs an `ALERT`, then builds on it).

The "one commit per batch, fast-forward" shape is what `gh pr merge --rebase` of a one-commit branch produces today,
so `main`'s history looks the same.

### 3.2 What replaces `gh`

| Today | Where | Phase 2 |
|---|---|---|
| `gh pr create`, `gh pr view` (url), `gh pr comment` | `standalone_orchestrate.py` `open_pull_request`, post-deploy comments | none; the ship log and the `ship-status` event carry the same facts |
| `gh pr merge --rebase/--squash --match-head-commit` | `_merge_once`, `_merge_pull_request` | `git push origin <sha>:refs/heads/main` (section 3.1); the pin to the checked commit is the push of that exact sha |
| `gh pr view --json state` ("merged?") | `ship-runner.sh` pipelining, `_pull_request_merged`, `_merge_landed` | `git merge-base --is-ancestor <batch-sha> origin/main` after a fetch, or the batch's `merged=` stage line |
| `gh pr view --json statusCheckRollup`, `gh run rerun/cancel`, close+reopen, empty commit | `_wait_for_checks`, `_rerun_missing_checks`, `_rerun_pending_checks`, `push_empty_commit` (classes 35, 36) | removed: provider checks are already advisory (PO 2026-12-05); `main-green` in the pod is the gate after a merge |
| `gh pr list --head <branch>` piped into `gh pr close` | `shipq3.sh` re-ship of a branch | removed |
| CI log excerpt (`ci_failed_excerpt`) | `ship-runner.sh` blame | removed; blame reads the pretest's `failures.json` as it already does first |
| `git push --receive-pack='sudo -n -u nexus git-receive-pack' ssh://<host>/opt/nexus.git main` | `standalone_orchestrate.py`, `hosta_deploy.sh` | the bridge's `receive-pack` verb (same sudo rule on the host) |

`gh` is not in the container image. The Mac mode keeps its `gh` code path until the Mac runner is retired (rollback,
section 7.3), behind one switch (`merge_mode=pr|push`, a delivery setting).

### 3.3 What stays optional while GitHub is the host

- GitHub Actions keep running on every push to `main` (validate, CodeQL) as tracking signals only, as today; nothing
  in the ship path waits for or reads them. On Bitbucket the same checks become Bitbucket Pipelines or nothing; the
  ship path does not change (question Q7).
- A tracking pull request per batch could still be opened by a seat with its own `gh`; the runner never does.
- The provider UI shows `ship-state` and `ship-status` as two extra branches; nothing else of the provider is used.

## 4. The container on HOST-A

### 4.1 What runs in the pod and what goes through the host

Two kinds of steps exist today:

- **Kubernetes-only steps**: create a test Job in `ui2-test`, stream the source in with `kubectl exec ... tar`, wait,
  read the result, delete the Job (`hosta_test_run_remote.py`); read pod and deployment state; read the database's
  activity for the backup wait. These run in the pod through the Kubernetes API (in-cluster config), with no SSH.
- **Host-bound steps**: `run_build.sh` reads `/opt/nexus` (owned by the service account `nexus`, written through
  `sudo -n -u nexus`), the security gate configuration under the deploy account's home, the release snapshots, the
  build proxy manifest, and is started detached on the host; the production e2e Job in namespace `ui2` can mount
  every production Secret there; the rollback, the platform-backup check (`systemctl is-active`) and the test-runner
  image rebuild act on host files. Giving the pod the rights to do these itself would give it the host account's
  power (hostPath mounts) or create rights in `ui2` (which means read access to every Secret in `ui2`).

Proposal (question Q2): Kubernetes-only steps run in the pod now; host-bound steps run through a **host bridge**
(section 4.5): one SSH key whose only possible command is a versioned dispatcher with a fixed list of verbs, called
from the pod to the node it runs on. No VPN, no shell, no forwarding. Moving the host-bound steps into the cluster
too ("everything in the pod") is a later step, best taken together with the separate development and test
environment that decision M5 waits for.

`hosta_deploy.sh`, `hosta_e2e.sh` and `hosta_test_run.py` get a local mode (`NEXUS_HOSTA_MODE=local|ssh`, default
`ssh`, so the Mac and the seats keep working): in local mode a host half that is Kubernetes-only runs as a local
process, and a host-bound half becomes one bridge verb instead of `ssh host bash -s <script text>`. The host halves
that are sent as script text today become versioned files (`tools/delivery/hosta_deploy_host.sh`,
`tools/e2e/hosta_e2e_host.sh`), run from `/opt/nexus` at the deployed commit.

### 4.2 Image

`deploy/ui2-ship/Containerfile` (new), built by the existing kaniko build Job, pinned by digest:

- Base: the same UBI 9 minimal family the product images use.
- Tools: bash 5, git, openssh-client, coreutils, findutils, procps, python 3.12 with PyYAML (the harness and
  `pretest_reuse.py` need it), kubectl at the cluster's version, the gitleaks binary the docs fast path calls, the
  corporate CA bundle only for HTTPS through the build proxy (section 4.6).
- Not in the image: JDK, Node, npm, Gradle, `gh`, any lane engine CLI, any model API key. The batch step that runs
  Gradle on the Mac today (`RouteAuthorizationDecisionTableTest` in record mode to re-render the route-authorization
  goldens after a conflict) moves into a `render` phase of the pretest Job in `ui2-test` (prerequisite P4).
- Runner code: not baked in. The pod checks out `tools/delivery/**` from `main` at a recorded commit into its volume
  (today's `nexus-ops-runner` checkout) and updates it only when idle (section 4.9). The image changes only when the
  toolchain changes.
- Runs as a fixed non-root user, `readOnlyRootFilesystem`, all capabilities dropped, `seccompProfile:
  RuntimeDefault`, `allowPrivilegeEscalation: false`; writable paths are the volume and an `emptyDir` for `/tmp`.

### 4.3 Namespace, priority, quota, limits, network

| Object | Value | Why |
|---|---|---|
| Namespace | `ui2-ship` | its own quota, policies and RBAC; nothing else runs there |
| Workload | Deployment, `replicas: 1`, `strategy: Recreate` | never two runners; a new pod starts only after the old one is gone |
| PriorityClass | `ui2-ship`, value -300, `preemptionPolicy: Never` | below every production class (`ui2-db` 1000000 ... `ui2-low` -100) and the default (0); above `ui2-test-ship` (-500) and `ui2-test` (-1000), so test pods are evicted first; never preempts anything (decision M5) |
| Container resources | requests 250m CPU / 512 Mi; limits 2 CPU / 3 Gi; ephemeral storage 2 Gi | the loop is git, Python and kubectl; Gradle, vitest and image builds run in their own namespaces' Jobs under their own quotas |
| ResourceQuota | requests.cpu 1, limits.cpu 3, requests.memory 2 Gi, limits.memory 4 Gi, pods 2, PVCs 1, Secrets 3, Services 0 | room for the runner and one short maintenance pod |
| Volume | one PVC, 30 Gi | section 4.7; the k3s local-path provisioner does not enforce the size (to verify), so the runner checks its own usage too |
| NetworkPolicy | default deny; egress only to the API server, cluster DNS, the node's SSH port (bridge), and the corporate proxy (Git over SSH or HTTPS to `<provider>`); no ingress | the pod reaches nothing in `ui2`, no device, no internet except the code host through the proxy |
| Probes | liveness: the loop's heartbeat file is younger than 10 min; no readiness (no Service) | a hung loop is restarted (class 33) |

The node's and the proxy's addresses are rendered into the NetworkPolicy at install time from the operator's store;
they are never in the repository.

### 4.4 Service account scope

ServiceAccount `ui2-shipper` in `ui2-ship`, token mounted (it needs the API), bound by Roles only; no ClusterRole
beyond what `kubectl version` needs; no cluster-admin.

| Namespace | Rights | For |
|---|---|---|
| `ui2-ship` | `leases` get/create/update; `configmaps` get/create/update (only `ship-status`) | the single-runner lease, the deploy lock (section 4.8), a status copy readable over the seats' existing HOST-A access |
| `ui2-test` | `jobs` create/get/list/watch/delete; `pods` get/list/watch; `pods/exec` create; `pods/log` get | pretest and `main-green` Jobs, with the existing template and labels (`nexus-test/origin=pretest` or `main-green`) |
| `ui2` | `pods`, `deployments`, `jobs` get/list/watch; `pods/exec` create on `resourceNames: [ui2-db-0]` | the deployed-state probes of `standalone_orchestrate.py` and the backup check (a read of `pg_stat_activity` for a running `pg_dump`, class 40) |
| `ui2-build` | `pods`, `jobs` get/list/watch; `pods/log` get | to follow builds the bridge started |

`ui2-test` holds no Secret (quota `secrets: 0`), so the right to create Jobs there gives no access to any credential.
No create right in `ui2` or `ui2-build` and no namespace right exists: deploy, e2e, rollback, preview and image builds
go through the bridge, which runs them as the deploy account does today.

### 4.5 The host bridge

- One line in the deploy account's `authorized_keys`: `restrict,command="/opt/nexus/deploy/hosta/ship-bridge.sh"`
  with the bridge public key. `restrict` turns off port, agent and X11 forwarding and the TTY. The script is
  versioned under `deploy/hosta/` (a guarded path: PO review) and is read from `/opt/nexus` at the deployed `main`.
- The pod connects to `<node-address>` (downward API `status.hostIP`) with the class 47 options
  (`ServerAliveInterval=15`, `ServerAliveCountMax=8`, `ConnectTimeout=20`) and a pinned host key.
- Verbs (`$SSH_ORIGINAL_COMMAND`, every argument checked against a strict pattern; anything else is refused and
  logged):

| Verb | Does | Answer |
|---|---|---|
| `git-receive-pack '/opt/nexus.git'` | `sudo -n -u nexus git-receive-pack /opt/nexus.git` (today's one sudo rule) | Git protocol |
| `deploy <sha40> <targets> [flags]` | starts the host half of `hosta_deploy.sh` detached, under the deploy lease, with a run id; targets validated by `module_deploy.py --validate-targets` | run id |
| `deploy-status <run-id>` | exit code and the last masked lines of that run's log | one JSON line |
| `e2e <run-id> <quick or full> [grep-b64]` / `e2e-status <run-id>` | the host half of `hosta_e2e.sh`; the verdict is read from the run-labelled Job, never from a live session (class 47) | run id / one JSON line |
| `rollback <reason-b64>` / `rollback-status <run-id>` | the rollback (`rollback-now.sh`, versioned first: prerequisite P2) | run id / one JSON line |
| `backup-state` | `systemctl is-active nexus-platform-backup.service` | `active`, `activating` or `inactive` |
| `test-image <sha40>` | the lane test-runner image build `hosta_test_run_remote.py` starts today on IMAGE_STALE | run id |
| `preview <sha40>` / `preview-status <run-id>` | the isolated preview (skipped by default since PO 2026-12-03) | run id / one JSON line |

Every long verb runs detached on the host and survives a pod restart; the pod re-attaches by run id (section 4.8).
The bridge prints no environment, no file under the deploy account's configuration and no unmasked log line.

### 4.6 Git credentials

- One SSH **deploy key with write access to the one repository** (GitHub "deploy key", Bitbucket "access key" on the
  repository; whether the corporate Bitbucket edition allows a write access key is UNKNOWN and is checked before the
  move). It can push branches of this repository and nothing else; it cannot read other repositories or call the
  provider's API. The provider's branch permissions protect `main` (only this key, question Q4) and `ship-state` /
  `ship-status` (no force push, no deletion).
- Stored as a Kubernetes Secret `ship-git-key` in `ui2-ship`, mounted as a file (mode 0400) into the runner container
  only (not into an init container, never as an environment variable). Kubernetes Secrets on HOST-A are not encrypted
  at rest today (`HOST_A_HARDENING_DRAFT.md` H3); question Q3 proposes turning on k3s secrets encryption first. The
  bridge key is a second Secret of the same kind.
- Git uses it through `GIT_SSH_COMMAND` with `-i <file> -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
  -o UserKnownHostsFile=<pinned provider host keys>`. A pinned SSH host key fails closed on the corporate TLS
  inspection path, which an HTTPS token would not (the 2026-12-02 plan, section 4 point 6). The SSH connection goes
  through the corporate proxy (a `ProxyCommand` to the provider's SSH-over-443 endpoint); whether the proxy allows
  it is UNKNOWN and checked in prerequisite P1. If it does not, the fallback is an HTTPS repository access token with
  the same scope (question Q3).
- Never printed: no `set -x` in any script that handles the key, the key path is the only thing logs may name, the
  log writer masks PEM-shaped text, and a daily gitleaks pass over the pod's logs raises an `ALERT` and a key
  rotation on any hit. Not in the platform backup: after a rebuild a new key is created, not restored. Rotation at
  least every 180 days; revocation is the first step of any credential incident or credential-driven rollback.
- Not on the seats: seats push with their own contributor rights. The key exists only on HOST-A.

### 4.7 Persistent state

Git is the source of truth; the volume is a cache and a log store.

| Where | What | Lost volume means |
|---|---|---|
| `ship-state` branch | queue, held/failed/done, inflight batches with their stage lines, grants, reports, controls, briefs, deploy counter | nothing lost |
| `ship-status` branch | status snapshot and the event stream (section 5) | nothing lost |
| PVC `ui2-ship-state` | a bare mirror of the repository, the batch worktree, the runner code checkout, `logs/` (`ship-runner.log`, `ship-<ID>.log/.out`, pretest outputs, `failures.json`), `batches/<ID>.msg`, the express cache | logs and caches only; the mirror is re-cloned, the logs of finished batches are gone |

Logs keep their names, so `status.sh`, `watch-check.sh` and `daily-metrics.py` read them unchanged in the pod.
Retention 30 days; the loop pauses with an `ALERT` before a batch when the volume is over 80 % full or the node's
root filesystem crosses the PO's threshold (question in the 2026-12-02 plan, still open).

### 4.8 Restart and crash behaviour

- **One runner.** `replicas: 1` with `Recreate`, a Kubernetes Lease `ship-runner` renewed every 15 s (the pod stops
  acting within 30 s of losing it), and `control/RUNNER` in `ship-state` naming the active runner (`hosta` or `mac`).
  A runner whose name is not in `control/RUNNER` claims nothing. The claim commit carries the pod's id.
- **One deploy.** A Lease `ship-deploy` replaces the process-text `busy()` checks (classes 45 and 49). The bridge's
  `deploy`, `rollback` and `e2e` verbs take it, and so does a person's manual `hosta_deploy.sh` (its host half takes
  the same Lease through the deploy account's kubectl), so a manual deploy and a runner deploy exclude each other.
- **Stages are written down.** At each step the runner appends a line to `inflight/<ID>/batch.conf` in one push:
  `built=<sha>`, `pretest=<verdict>`, `merged=<main-sha>`, `deploy_run=<run-id>`, `deployed=<rc>`, `e2e_run=<run-id>`,
  `e2e=<verdict>`, `rollback_run=<run-id>`.
- **A pod that dies with a batch in flight.** The next pod reads every `inflight/<ID>/` from Git and continues from
  the last stage:

| Last stage written | The new pod |
|---|---|
| `built` or `pretest`, not merged (`main` does not contain the batch) | gives the items back to the queue unchanged as INFRA (no blame, no fix lane); deletes the stale Jobs by label |
| `merged`, no `deploy_run` | starts the deploy (deploying the current `main` is idempotent) |
| `deploy_run` without `deployed` | asks `deploy-status`; the host half kept running while the pod was gone; waits for it |
| `deployed`, no `e2e_run` | starts the production e2e |
| `e2e_run` without `e2e` | reads the run-labelled Job (`e2e-status`); a lost Job is one new e2e run, never a rollback by itself |
| `e2e` written, items not booked | books them as `finish_batch` does |

- The runner's own crash never rolls a deploy back. A second restart within the same batch sets `control/PAUSED`
  with an `ALERT`. On SIGTERM (node drain, update) the pod stops starting new stages, writes its stage line and exits
  within `terminationGracePeriodSeconds: 300`; detached host work goes on.
- A node reboot during a deploy ends the host half too: `deploy-status` answers `lost`, and the existing rules apply
  (module state check, then the automatic rollback when any module was replaced).

### 4.9 Runner code updates (class 42)

As today, a shipped batch that touched `tools/delivery/**`, `deploy/ui2-ship/**` or `deploy/hosta/ship-bridge.sh`
updates the runner's code checkout to `main` once no batch is in flight, and the loop re-executes itself. A change to
`deploy/ui2-ship/Containerfile` or the manifests cannot apply itself: the runner writes an `ACTION` event ("image or
manifest change shipped; a seat rebuilds and applies it"), and the status shows the running image digest against the
one `main` names. The status shows the runner's code commit; an `ALERT` follows when it lags `main` on those paths for
more than 15 minutes while idle.

## 5. Switches and visibility

### 5.1 Switches

All switches are files in `ship-state/control/`; setting one is a commit and a push by any seat.

| Switch | Who sets it | Effect |
|---|---|---|
| `PAUSED` (one line: who, why) | any seat; the runner after two INFRA failures in a row, a second restart in one batch, or a full disk | no new claim (checked in the claim's own tree, section 2.6); a batch in flight finishes |
| `PO_HOLD` | the PO | as `PAUSED`, but no automatic step ever removes it |
| `MAIN_RED` | the runner (`main-green` in the pod, a deploy-gate failure after the merge); any seat | only `mainfix` items are claimed |
| `ONE_BY_ONE` | any seat | batch size 1 |
| `RUNNER` | a PO seat, at the switch and at a rollback (section 7) | which runner may claim |
| `delivery-settings.conf` | any seat | today's settings (`wip_limit`, `batch_size`, ship windows, `nightly_e2e_hold`, ...) |

WIP limit: computed by the runner as today (`wip_limit` in `ops_lib.sh`) over the one shared queue and published in
the status. Each seat's lane runner stops refilling when the shared queue depth is at the limit. Within the same
priority the runner takes items oldest first but never two batches in a row from one seat while another seat has an
eligible item older than 30 minutes, so one busy seat cannot starve another.

Held items are listed with their reason and age in the status, and a seat releases one with a grant (section 2.5).

### 5.2 The event stream and the status

The runner alone writes the branch `ship-status`:

- `status.json`: heartbeat time, runner name and code commit, image digest, `main` sha, `PAUSED`/`PO_HOLD`/
  `MAIN_RED` with their age, WIP limit and its source, queue depth per seat, held items with reason and age, inflight
  batches with stage and age, the last 20 events. Every age is the age of the evidence, every count says what it
  counts, a capped list ends with `+N more`.
- `events/<yyyy-mm-dd>.jsonl`: one line per event (`QUEUED`, `CLAIMED`, `SHIPPING`, `MERGED`, `DEPLOYED`, `SHIPPED`,
  `FAILED`, `HELD`, `CONFLICT`, `PORT_QUEUED`, `BRIEF`, `PAUSED`, `MAIN_RED`, `ALERT`, `ACTION`, `WARN`), each with
  lane names, `seat`, batch id and a fixed failure-class token; no log text, path, address or commit message.
- Written on every event and at least every 5 minutes (heartbeat), one commit each, no force push. A day is a few
  hundred small commits; whether to start the branch afresh each month is decided after a month of data.

Each seat's waiter (`ayyas-waiter.sh`) fetches `ship-status` every 30 s, wakes on an event for its seat or a global
one (`FAILED`, `HELD`, `PAUSED`, `MAIN_RED`, `ALERT`, `ACTION`), and shows the runner as **UNKNOWN**, never as
healthy, when the heartbeat is older than 10 minutes or the fetch has failed for 15 minutes. `status.sh` gets a
`--git` mode that reads the branch instead of local files.

Fallback when the code host is unreachable: the pod mirrors `status.json` into the ConfigMap `ship-status`, which a
seat reads over its existing HOST-A access (`kubectl -n ui2-ship get configmap ship-status`). There is no HTTP
endpoint: HOST-A allows no forwarding and the namespace has no Service.

### 5.3 Alerts

`ALERT` events in the stream are the only alert path: every seat's waiter surfaces them to its person. HOST-A sends
no mail or chat (no new egress) unless the PO decides otherwise (question Q8). The HOST-A pipeline watchdog
(`pipeline_state.py`) reads the pod's state directly instead of a push from the Mac.

## 6. Phase 1 and the lane runners on the seats

- **Phase 1 is a prerequisite.** The runner creates port, fix and revert lanes and renumbers migrations
  (`renumber-migrations.sh`, class 43); both need numbers. Phase 1 reserves lane and migration numbers by an atomic
  push of one reservation file on its own branch (M4). The pod uses the same tool with its own key, so a number it
  takes can never collide with a seat's. Reservations stay on their own branch so their pushes never contend with the
  queue's. The deploy counter (`D<yyyymmdd>-NN`) is written only by the runner and lives in `ship-state/counters/`, so
  a rollback to the Mac runner continues the numbering.
- **What a seat's lane runner does (any engine of M8):** take a brief from its local queue or from
  `ship-state/briefs/` addressed to it (`seat=<its id>` or `seat=any`); run it with the seat's engine; run the harness
  on HOST-A through `hosta_test_run.py` as today; on PASS push the lane branch and queue the record with the report
  (section 2.4); sweep its own worktrees when the lane appears in `done/`. `after=` waits read `done/` from a fetched
  `ship-state`, so `after_resolve` and `after_repoint` keep working across seats.
- **Fix and port lanes** the runner creates name the seat that queued the failing item; a seat that has not taken
  such a brief within 2 hours is reported, and any seat may take it by changing `seat=` in one commit.
- **Reviews that call a model** (the AGY_ONLY guarded review through `consult_argon.py`, the tier B review) need model
  credentials, which the pod never holds. They run on a seat: a held item is reviewed by a seat's job, which writes
  the grant on PASS (subject to question Q5).
- **Pretest reuse** needs the seat's harness report: it travels in `reports/`. Whether the runner trusts it as it is
  or checks it against HOST-A's own record of the test run is question Q6.
- **Phase 3** (module ownership) adds a `modules=` key to the record; the runner then holds an item that changes a
  module outside it. Nothing in this design blocks that.

## 7. Cutover

### 7.1 Prerequisites

| # | Prerequisite |
|---|---|
| P1 | PO answers section 10; a HOST-A decision record for namespace `ui2-ship`, the deploy key, the bridge key and its `authorized_keys` line (as the 2026-12-02 plan asked for its account); checked: the proxy lets SSH (or HTTPS) to the code host through; the corporate Bitbucket edition supports a write access key |
| P2 | `rollback-now.sh` and every other unversioned helper the ship path calls (`$NEXUS_OPS_STATE/...`) versioned under `tools/delivery/ops/` |
| P3 | Phase 1 live: Git reservation of lane and migration numbers; runner paths from settings |
| P4 | The route-authorization golden re-render moved from Mac Gradle into a pretest Job phase |
| P5 | Local mode in `hosta_deploy.sh`, `hosta_e2e.sh`, `hosta_test_run.py` (ssh stays default); host halves as versioned files; the bridge dispatcher; the `merge_mode=push` path in `standalone_orchestrate.py`; the Lease-based deploy lock |

Every code step touches guarded paths (`tools/delivery/`, `deploy/`) and waits for the PO's review as today.

### 7.2 Steps

| Step | What | Done when |
|---|---|---|
| C0 | Baseline for 7 days: INFRA failures per day by cause, ship lead time p50/p95, from the ship logs and `daily-metrics.py` | numbers written into this document |
| C1 | **Git queue with the Mac runner.** `ship-state` created from the current `ship-queue/` (one commit); the Mac runner reads and writes the branch instead of the directory (`control/RUNNER=mac`); peer seats queue directly | 3 days, every item queued by any seat ships; no lost or doubled item |
| C2 | **Push merge on the Mac.** `merge_mode=push`: the Mac runner merges by fast-forward push with the PO's own repository rights (no new key on the Mac); the branch permission that limits `main` to the runner's key (Q4) is set only at C5 | 5 batches merged by push |
| C3 | Host preparation: namespace, quota, PriorityClass, RBAC, NetworkPolicy, Secrets, bridge line; the Deployment with `replicas: 0` | each object read back |
| C4 | **Shadow.** The pod runs with `NEXUS_SHIP_DRY=1`: it reads `ship-state`, selects and builds the batch it would claim, runs only the smoke pretest (no full test run: the `ui2-test` quota stays for real work), never pushes `ship-state`, `main` or the host repository and never calls a writing bridge verb; it writes its decisions to `ship-shadow` | for at least 10 claims, the same batch composition as the Mac runner, or each difference explained; heartbeat steady for 48 h |
| C5 | **The switch**, at an empty pipeline: commit `PAUSED`; wait until `inflight/` is empty; unload the Mac ship-runner job (the plist stays); set the `main` branch permission of Q4; scale the Deployment to 1; one commit `control/RUNNER=hosta` and remove `PAUSED`; the first 3 batches single-item | 3 single batches SHIPPED from the pod |
| C6 | Observe 7 days against C0 | no in-flight batch lost to VPN, Mac sleep or Mac disk |
| C7 | After 30 days without a rollback: remove the Mac ship path (`gh` code, launchd job), record the outcome in `project/build_history.json` | build record written |

### 7.3 Rollback to the Mac runner

Because both runners use the same `ship-state` branch, a rollback moves no data:

1. Commit `control/PAUSED`. Let a batch in flight finish; never stop it inside merge or deploy. If the pod must stop,
   its stage lines say where the batch is (section 4.8) and the Mac runner continues it the same way.
2. Scale the Deployment to 0.
3. Load the Mac ship-runner job; commit `control/RUNNER=mac` and remove `PAUSED`.
4. If the reason is a credential: revoke the deploy key (and the bridge key) first, before step 1.

Triggers: two batches in a row failing for a reason only the pod has, any credential incident, CPU, memory or disk
pressure on production caused by the runner, or the PO's word. A rollback after C7 needs the Mac code path back from
Git history.

### 7.4 The failure-class controls that must survive

| Class | Control today | In the pod |
|---|---|---|
| 9 | pause with one alert on unreachable HOST-A; no batch burned | **changed**: HOST-A is no longer far away; the new unreachable thing is the code host or the proxy (fetch, push) and the bridge. Same rule: INFRA, items stay queued, `PAUSED` after two in a row, one `ALERT`; seats see a stale heartbeat as UNKNOWN |
| 15 | usage limit or network loss: the lane is re-queued, never done | **kept** on the seats' lane runners (lanes never run in the pod); the queue record exists only after a harness PASS |
| 27 | a lane killed by a signal is committed as WIP and re-queued | **kept** on the seats; the pod's own SIGTERM follows section 4.8 (stage line, continue, never FAILED) |
| 31 | re-check `PAUSED` and `MAIN_RED` right before a batch starts | **changed**: the check is part of the claim's compare-and-swap (section 2.6); a pause pushed at any moment before the claim wins |
| 33 | `TIMING` lines per loop phase; bounded loop; alert on a silent log while a batch is done | **kept and extended**: the same `TIMING` lines; the liveness probe restarts a hung loop; the status heartbeat makes silence visible on every seat |
| 34 | push and fetch transport errors are INFRA, retried 3 times, never blamed | **kept**, extended to the pushes of `main`, `ship-state`, `ship-status` and the host repository; a rejected compare-and-swap is not a transport error but a re-read |
| 35 | close and reopen a pull request with no checks | **retired**: no pull request (kept only in the Mac `merge_mode=pr` path until C7) |
| 36 | CodeQL summary counts as passed when every Analyze job passed | **retired**: provider checks are not read (Mac path only until C7) |
| 40 | the deploy waits while the platform backup runs (90 min bound, `ALERT`); Flyway `lock_timeout` | **changed**: the wait asks the bridge's `backup-state` (or reads `pg_stat_activity` for a running `pg_dump`); bound, alert and `lock_timeout` unchanged |
| 42 | self-update on any shipped path the runners execute; alert when the checkout lags `main` | **changed**: section 4.9; image and manifest changes become an `ACTION` |
| 45, 49 | `busy()` skips SSH and inline-script processes | **changed**: the Lease `ship-deploy` replaces process-text matching; lane test runs never appear in the pod's process table |
| 46 | rollback skips unchanged modules; check `module_runtime_control` after an incomplete rollback | **kept**; needs `rollback-now.sh` versioned (P2) and run through the bridge |
| 47 | SSH keepalive and timeouts; e2e verdict read from the Job; transport failure is INFRA, no rollback | **kept**: the bridge uses the same SSH options; verdicts by run id; Kubernetes calls carry `--request-timeout`; an alert on a batch in flight for 45 min with no log growth |
| 52 | the ship pretest runs at `ui2-test-ship` with a reserved pod | **kept**: pretest Jobs keep `nexus-test/origin=pretest`; the runner pod itself is in `ui2-ship` and takes nothing from the `ui2-test` quota; `main-green` runs as origin `main-green` within the lane share |

## 8. Night-time package downloads (ECONNRESET)

On 2026-12-11 the image builds of batches D20261211-01 and -02 failed at night when npm and registry downloads from
HOST-A were reset (ECONNRESET). The ship pod itself downloads nothing at run time (its image carries every tool); the
downloads happen in the kaniko build Jobs in `ui2-build` that the deploy starts, and in test-runner image builds.
Today those builds run with `--cache=false` and `npm ci` fetches every package on every build.

Proposed, in order of effect (question Q9):

1. **Layer cache.** kaniko with `--cache=true` and a cache repository in the in-cluster registry: the `npm ci` layer
   and the Gradle dependency layer are reused whenever `package-lock.json` and the Gradle lockfiles did not change,
   which is most batches; only a batch that changes a lockfile downloads.
2. **Retries inside the build.** `npm config set fetch-retries 6`, `fetch-retry-mintimeout 20000`,
   `fetch-retry-maxtimeout 120000` and a lower `maxsockets` in `ui2/Containerfile`; the Gradle stage uses the seeded
   dependency cache the test-runner image already builds and runs `--offline` when the lockfiles match it.
3. **INFRA, not blame.** `_registry_fetch_failed` also matches npm and Gradle transport errors (`ECONNRESET`,
   `ETIMEDOUT`, `EAI_AGAIN`, `socket hang up`, "Could not GET"); the deploy retries the build 3 times with 2, 5 and
   10 minute pauses; after that the batch goes back to the queue unchanged as INFRA and nothing is rolled back,
   because no module changed (class 46).
4. **Lockfile changes by day.** A batch whose diff touches a dependency file waits for a day window
   (`deps_build_window`, a delivery setting, default 08:00-20:00), so the rare full download happens when the proxy
   path has been reliable.

An in-cluster package mirror (one more service and its own egress) would remove the dependency on the night path
entirely; it is listed as an option in Q9, not proposed now.

## 9. Risks

| Risk | Mitigation |
|---|---|
| The runner shares HOST-A with production | its own namespace and quota, priority below production, no Gradle, Node or image build in the pod, disk pause |
| A write key for the repository lives on the production host | repository-scoped deploy key, cannot call the provider API, Secret encryption at rest (Q3), not in backups, rotation, revocation first in an incident |
| The bridge is a way from a pod into the host account | `restrict` key with one forced command, a fixed list of verbs with checked arguments, every call logged on the host; a compromised pod can deploy (any ship runner can) but gets no shell |
| Contention on `ship-state` | writers touch different files; bounded retries with back-off; measured in C1 |
| A seat edits runner-owned state by mistake | section 2.7: undone with an `ALERT` |
| Self-approval by an agent on a seat | grants bound to the tip and shown in the event stream; Q5 decides who may approve |
| Two runners at once during switch or rollback | `control/RUNNER`, the Lease, `Recreate`, and the switch only at an empty pipeline |
| The code host is unreachable from HOST-A | INFRA, items stay queued; ConfigMap fallback for visibility |
| Repository move to Bitbucket | only branches, fast-forward pushes and an access key are used; the move changes the remote URL, the key and the host keys file |

## 10. Open questions for the Product Owner

Each question lists the options with pros and cons; the recommended option is first.

**Q1. What should the shared ship queue look like in Git?**

- **A. One dedicated branch (`ship-state`) with one small file per waiting item (recommended).** Pros: a normal
  branch works the same on GitHub and Bitbucket; one fetch shows the whole queue; full history of every item; the
  pause check becomes part of the same atomic step. Cons: all seats write to one branch, so two pushes at the same
  second make one of them retry.
- B. One branch per waiting item. Pros: no write contention. Cons: many short-lived branches in the provider's
  branch list; an item's history disappears with its branch; moving an item needs an atomic multi-branch push
  whose Bitbucket support is not confirmed.
- C. Hidden Git references outside the branch list. Pros: invisible, no contention. Cons: whether the corporate
  Bitbucket accepts and keeps them is unknown; they are not in a normal clone, so harder to inspect.

**Q2. How does the container run the steps that need the host itself (deploy, production e2e, rollback)?**

- **A. A narrow "bridge" on the host now; move everything into the cluster later (recommended).** Pros: today's
  deploy scripts and host configuration stay as they are; the container never holds host or production-namespace
  rights; a deploy keeps running if the container restarts. Cons: one local SSH hop remains (with its timeouts);
  a new small host script to maintain.
- B. Everything inside the cluster now. Pros: no SSH at all; ready for a separate development and test environment.
  Cons: the biggest change (build script, rollback, security gate configuration all rewritten); the container needs
  wide production rights including access to production Secrets; more risk during the move.
- C. Mount host directories into the container. Pros: least code change. Cons: the container becomes as powerful as
  the host account; breaks the isolation the container is for.

**Q3. Where is the repository write key kept on HOST-A?**

- **A. As a Kubernetes Secret, after turning on the cluster's encryption of Secrets at rest (recommended).** Pros:
  a copied disk does not reveal the key; this also closes hardening item H3 for every other Secret. Cons: one more
  host change first, with its own small risk and a recovery key to keep safe.
- B. As a Kubernetes Secret, without encryption at rest. Pros: no host change. Cons: anyone with a copy of the disk
  or the database of the cluster can read the key.
- C. An HTTPS repository token instead of an SSH key. Pros: works if the proxy does not let SSH through. Cons: the
  corporate TLS inspection could see the token; tokens expire and need rotation more often.

**Q4. Who may push directly to `main`?**

- **A. Only the ship runner's key; the PO keeps the provider's emergency override (recommended).** Pros: everything
  on `main` went through the pipeline; an emergency is still possible and the runner reports it. Cons: a seat can
  no longer fix `main` by hand except through the queue.
- B. The runner and every co-owner. Pros: fast hand fixes. Cons: an unchecked change can reach `main` and the next
  deploy; the runner's fast-forward push then fails more often.
- C. Only the runner, no override. Pros: strongest. Cons: if the runner is broken, nothing reaches `main` until it
  is repaired.

**Q5. Who may approve a change to guarded paths (deploy, delivery tools, security, migrations)?**

- **A. Any seat except the one that queued it, bound to the exact commit, shown to everyone in the event stream
  (recommended).** Pros: a second pair of eyes; no single person is a bottleneck; an approval cannot drift onto
  later commits. Cons: a seat working alone at night waits for another seat; the check trusts the seat name written
  in the approval (co-owners are trusted, agents can make mistakes).
- B. Any seat, including its own. Pros: no waiting. Cons: an agent can release its own guarded change; the hold
  loses its point.
- C. Only the PO. Pros: one accountable person, as today. Cons: the PO stays the bottleneck the 2026-12-11 decision
  wants to remove.

**Q6. May the runner skip the second test run when a seat's harness report already covers the exact code?**

- **A. Yes, but only when the runner can confirm on HOST-A that this test run really happened with that result
  (recommended).** Pros: keeps today's speed; a wrong or hand-made report cannot skip the tests. Cons: needs a small
  record of test runs kept on HOST-A by the test tool.
- B. Yes, trusting the report as today. Pros: no new work. Cons: with several seats, a broken or edited report on
  one machine can let untested code through.
- C. No, always run the pretest. Pros: simplest and strictest. Cons: every ship takes longer and uses more of the
  shared test capacity.

**Q7. What happens to GitHub's own checks while the repository is still on GitHub?**

- **A. Keep them running on every push to `main`, for information only; no pull requests (recommended).** Pros:
  extra signal for free; nothing to switch off before the move. Cons: two places show results; a red GitHub check
  does not stop anything.
- B. Also open a tracking pull request per batch. Pros: the familiar GitHub view. Cons: uses a GitHub feature the
  move will drop; needs an API credential on HOST-A.
- C. Turn them off now. Pros: one source of truth. Cons: loses the CodeQL signal until a replacement exists.

**Q8. How should alerts reach people?**

- **A. Only through the status branch that every seat's waiter reads (recommended).** Pros: no new outbound
  connection from the production host; the same path for every seat. Cons: nobody is told while no seat is running.
- B. Also mail or chat from HOST-A. Pros: reaches people when no seat runs. Cons: new outbound traffic and another
  credential on the production host.

**Q9. How do builds avoid the night-time download failures?**

- **A. Reuse cached build layers, retry downloads inside the build, treat download failures as infrastructure, and
  build dependency changes in the daytime (recommended).** Pros: most builds download nothing; no new service.
  Cons: a dependency change can wait until morning; build files change (`ui2/Containerfile`, the build Job).
- B. Run a package mirror inside the cluster. Pros: no dependence on the night path at all. Cons: one more service
  to run, update and secure, with its own outbound access.
- C. Retries only. Pros: smallest change. Cons: a long outage still fails the build; every build still downloads
  everything.

**Q10. In which order do we switch?**

- **A. First the Git queue with today's Mac runner, then merge-by-push, then the container in shadow, then the
  switch (recommended).** Pros: each step is small and can be undone alone; peer seats can queue from step one.
  Cons: the Mac runner gets a few weeks of changes that are later retired.
- B. Queue and container together in one switch. Pros: less temporary work. Cons: a problem is hard to place
  (queue, merge or container), and the rollback is bigger.

## 11. What this design does not change

The guarded-path hold itself, the repository privacy gate, the deploy-time security gate on the production image,
the production e2e and the automatic rollback and revert, one deploy at a time, the ship windows and the nightly e2e
hold, one commit per batch on `main`, module-scoped deploy from `ui2/MODULE_MAP.yaml`, the `ui2-test` isolation (no
Secret, no network beyond its database and registry, priority below production), HOST-A never used as a jump
server, tests never on a seat's laptop, and no device command, gate row or frequency.
