# Ship runner on HOST-A: plan (delivery top-10 row 10, first part)

## Status

**DRAFT** — plan only; not implementation authority. Nothing in it may be built until the Product Owner answers the
questions in section 10 and ratifies a HOST-A decision record for the ship service account and the GitHub credential
on the host (section 4). Written 2026-12-02 by a worker lane, no code, no host access.

Inputs:

- `FABLE_DELIVERY_EFFECTIVENESS_REVIEW_2026_12_02.md` (REVIEW, no authority; on its own lane branch, not yet on
  main, so cited by name only): row 10, "Move the
  ship-runner to HOST-A (D6 follow-up); concurrent dual review; no 20-min sleep on missing verdict"; risk "host owns
  Git credentials, needs the HOST-A decision record"; measure "infra failures per day, review p95". This plan covers
  only the move. The concurrent dual review and the missing-verdict sleep (`tools/delivery/ops/b-review.sh:97-123`)
  are a separate runner-policy lane and stay on the Mac either way.
- `docs/design/PO_DECISION_RECORD_2026_11_24_DELIVERY_ORCHESTRATION.md` D6: "Moving the deploy runner to HOST-A
  follows once the harness and the test namespace are stable."
- PO approval 2026-12-02 01:35: roll out the remaining delivery changes as the ship queue drains.
- Host law: `docs/design/HOST_REGISTER.md` (FROZEN), `docs/design/PO_DECISION_RECORD_2026_09_24_HOST_A_OWNED_BY_NEXUS_AGENT_SUDO.md`
  (RATIFIED: logged sudo, ask first for deleting commands, never a jump server),
  `docs/design/HOST_A_REBUILD_RUNBOOK.md` section 6 ("No GitHub credential on the host"),
  `docs/design/HOST_A_HARDENING_DRAFT.md` (H3: Kubernetes Secrets not encrypted at rest).

This document names no address, hostname, account name, proxy name or key fingerprint. Account names below are
placeholders (`<ship-account>`); the real names live in the operator's store (HOST_REGISTER.md).

## 1. The failure class this removes

Today every ship leg that touches HOST-A or GitHub starts on the PO's Mac:

| Leg | Started from the Mac by | Network it needs |
|---|---|---|
| ship loop, batch commit, conflict handling | launchd `com.securityexpert.overwatch.ship-runner` (`tools/delivery/ops/ship-runner.sh:14`) | local |
| pretest | `tools/delivery/ops/jt.sh` (Gradle on the Mac, `jt.sh:13`) | local |
| security pregate | Git bundle streamed over SSH (`tools/security/hosta_security_pregate.sh:31-37`) | VPN to HOST-A |
| preview e2e, ui2-test runs | SSH command text (`tools/delivery/hosta_test_run.py:144`) | VPN to HOST-A |
| PR, checks, merge, branch delete | `gh` and `git push` (`tools/delivery/standalone_orchestrate.py:1604-1621`, `:139-162`, `:1698`) | GitHub |
| deploy | push to the host's bare repository with `sudo -n -u nexus git-receive-pack`, then SSH (`standalone_orchestrate.py:67-68`, `:1701`; `tools/delivery/hosta_deploy.sh:81-84`) | VPN to HOST-A |
| configuration image sync | `ssh host kubectl ...` (`standalone_orchestrate.py:572-578`) | VPN to HOST-A |

A VPN drop, a Mac sleep or a full Mac disk in the middle of a batch fails it. The runner classifies such a failure as
infrastructure (`ship-runner.sh:189-191`: `Connection|timed out|ssh|...`), keeps the items queued and pauses itself
after the second one in a row (`ship-runner.sh:9-10`), so the queue stops until a person removes `ship-queue/PAUSED`.
The review names VPN loss as one of the measured failure classes; the per-day count is not in the repository
(UNKNOWN; step M0 measures it).

Once the loop runs on HOST-A, every leg in the table except GitHub is host-local: SSH from the Mac disappears from
the ship path. A VPN drop then delays only the hand-off of new lanes (section 2), never a batch in flight.

## 2. Target shape

Split by what each side needs:

- **Stays on the Mac** (needs the vendor CLIs and the PO's subscriptions): lane runner, lane agents, the lane
  harness (`harness-gate.sh`, already carries heavy tests to HOST-A pods), the tier-B review (`b-review.sh`), the
  AGY_ONLY guarded-path review (`ship-runner.sh:38-60`, calls `scripts/consult_argon.py`), `main-green.sh`, the PO
  session, `status.sh` and `watch-check.sh`.
- **Moves to HOST-A**: `ship-runner.sh`, `shipq3.sh`, the pretest, `standalone_orchestrate.py ship`, the security
  pregate, the preview e2e, the deploy and the production e2e.

Hand-off, always opened by the Mac (HOST-A never connects to the Mac or onward: no-jump-server rule, 2026-09-24
record item 5):

1. **Inbox (Mac to HOST-A).** A small Mac-side relay (new, `tools/delivery/ops/`) takes a ship entry only after the
   Mac-side gates are done (harness PASS, review verdict PASS, AGY_ONLY release for guarded paths), pushes the lane
   branch to a lane ref namespace in the host's bare repository (`refs/lanes/<lane>`), then writes the `.ship`
   entry into the host's inbox. Ref first, entry second, so the host never sees an entry without its commit.
2. **Outbox (HOST-A to Mac).** What the runner writes today into Mac directories it writes into an outbox instead:
   fix and port lane briefs (`lane_brief`, `ship-runner.sh:230`, `:359`), `done/` markers that `after=` dependencies
   read (`tools/delivery/ops/ops_lib.sh` `after_shipped`), lane-worktree removals (`rm_lane_wt`, `sweep_lane_wts`
   act on Mac worktrees), ALERT lines and a status snapshot. The relay pulls the outbox and applies it on the Mac.
3. The relay uses the Mac's existing SSH route to HOST-A with a key of its own, restricted on the host by a forced
   command to exactly three verbs: receive a lane ref, put an inbox entry, read the outbox. No shell.

The `.ship` format, the batch logic, the guarded-path hold and the ship windows do not change. The scripts become
host-agnostic (one code base, a "local" host mode), so the Mac can run the loop again for a rollback (section 8).

## 3. Service account

- One system account `<ship-account>`, separate from the sudo-holding agent account and from `nexus`: an unattended
  loop never holds `sudo`. No password; SSH login only for the relay key with its forced command. Member of group
  `nexus` to read `/opt/nexus` as the deploy account does today (`docs/operations/HOST_A_RUNBOOK.md` section 2).
- Pushing `main` into `/opt/nexus.git` keeps today's single narrow rule: run `git-receive-pack` as `nexus`, nothing
  else. Whether `sudo-rs` 0.2.13 enforces a command-restricted rule for this exactly is UNKNOWN; verify on the host
  before relying on it, else use a setgid group-writable bare repository.
- Kubernetes: its own kubeconfig with a ServiceAccount token bound to Roles in `ui2` (rollout and image set of the
  named deployments, exec into the database pod for the preview copy), `ui2-build` (build jobs), `ui2-test` (test
  jobs) and the preview namespaces. Namespace create and delete is cluster-scoped and RBAC cannot restrict it by name
  prefix; a ValidatingAdmissionPolicy limiting this ServiceAccount to the preview prefix closes that. No
  cluster-admin. The rights the Mac's deploy kubeconfig holds today are UNKNOWN in the repository; M2 lists them and
  grants the account no more.
- Home of the runner: `/srv/<ship-account>/` with `state/` (lane-queue outbox, ship-queue, logs, counters, batches:
  the same layout `ops_lib.sh` documents, set by `NEXUS_OPS_STATE`), `codo/` (the `nexus-ship` checkout and the
  `nexus-shiprun` worktree, `NEXUS_OPS_CODO`, `NEXUS_OPS_REPO`), each on a size-capped volume (section 5).
- Toolchain on the host: git, `gh`, python3 at the version the tools tests use, bash 5 (the scripts are bash 3.2
  compatible and already tested on Linux, `ops_lib.sh` header). No JDK and no Node on the host: the pretest runs in a
  ui2-test pod through the existing carrier (`hosta_test_run.py`), not as host Gradle, so it stays under the ui2-test
  quota and its priority below production (D6) instead of competing with production pods for host CPU.
- systemd unit (replaces the launchd plist): `Restart=always`, `StartLimitBurst` with an `OnFailure=` alert unit,
  `MemoryMax=`/`CPUQuota=` so the loop itself can never starve production, `ProtectSystem=strict`,
  `ReadWritePaths=/srv/<ship-account>`, `NoNewPrivileges=yes` (the receive-pack rule above is the one exception to
  check against this setting), `PrivateTmp=yes`.

## 4. Git credentials custody

Today the host holds no GitHub credential (rebuild runbook section 6); the Mac's `gh` login does the PR work. Moving
the loop moves that credential to the host. This is the decision the review flags; it needs its own PO decision
record before step M2.

What the runner needs on GitHub: push and delete `batch/*` branches; create, view, comment, close, reopen and merge
pull requests (`--match-head-commit`); read check runs and failed run logs (`ship-runner.sh:136-144`).

| Option | Covers the need | Lifetime | Verdict |
|---|---|---|---|
| GitHub App installed on the one repository; private key on the host mints 1-hour installation tokens | yes | token 1 h; key until rotated | best; needs an organisation owner to create and install the App (UNKNOWN whether allowed) |
| Fine-grained personal access token: this repository only; contents RW, pull requests RW, actions R, checks R, commit statuses R, metadata R | yes | at most 90 days | recommended now |
| SSH deploy key with write | push only, no pull-request API | until removed | insufficient alone |
| Classic token | yes, far too broad | any | rejected |

Custody rules for the recommended token:

1. Stored with `systemd-creds encrypt` under `/etc/credstore.encrypted/`, delivered to the unit by
   `LoadCredentialEncrypted=`; the process reads it from `$CREDENTIALS_DIRECTORY` and hands it to `gh` and to a git
   credential helper only. Whether the VM offers a TPM for `systemd-creds` is UNKNOWN; without one the host key
   protects it, which guards against a copied disk image only together with the key.
2. Never in a Kubernetes Secret (H3 open), never in `ui2-test` (D6: no secrets), never in the repository, a log, a
   ship entry, a preview namespace or the bundle streamed to a job.
3. Readable by root and the unit only. The agent account holds `sudo` and can therefore read it; that read is
   recorded in `journalctl _COMM=sudo` (2026-09-24 record item 6). The plan claims nothing stronger.
4. Not in the host backup (`deploy/hosta/nexus-platform-backup.sh`): after a rebuild the token is re-issued, not
   restored.
5. Rotation every 90 days at the latest; the runner reads the expiry from GitHub's API response header and raises an
   ALERT 14 days before it. Revocation is the first step of any credential incident and of a credential-driven
   rollback.
6. Transport: the host reaches GitHub only through the corporate proxy; the direct path is TLS-intercepted
   (rebuild runbook section 6). The host trust store contains the corporate inspection CA (the build namespace's CA
   ConfigMap is made from it), so plain verification would also accept an intercepted connection and expose the
   token to the inspecting device. The runner's git and `gh` therefore use a CA bundle without the inspection CA
   (`GIT_SSL_CAINFO`, `SSL_CERT_FILE`) so an intercepted path fails closed. Certificate verification is never
   disabled.
7. Blast radius: the token can push branches and merge pull requests in one repository. Branch protection and
   required checks stay enforced by GitHub as long as the token's owner cannot bypass them (whether "include
   administrators" is set is UNKNOWN; Q4).

## 5. Logs

- The unit's stdout goes to the journal (`journalctl -u <unit>`) and, as today, to
  `state/logs/ship-runner.log`; per-batch files keep their names (`ship-<ID>.log`, `ship-<ID>.out`,
  `pretest-ship-<ID>.out`, `review-guarded-<n>.md`), so `status.sh`, `watch-check.sh` and `daily-metrics.py` read
  the pulled copy unchanged.
- Retention 30 days, size cap per file through logrotate, journal capped by `SystemMaxUse=`.
- Disk is the host's real risk: production database, artefact store and backups share it, and on 2026-11-30 lane
  worktrees filled the Mac disk (`ship-runner.sh` sweep comment). The runner's volume is size-capped; the loop
  pauses (`ship-queue/PAUSED` plus an ALERT) when root filesystem use crosses a threshold (PO to set, Q6) before a
  new batch starts.
- Privacy: the same masking as today (lane names, repository-relative paths, masked test output; no device data:
  previews are aiview-masked and use synthetic or golden data). A daily gitleaks pass over `state/logs/` checks that
  no token-shaped value ever reached a log; a hit is an ALERT and a rotation.

## 6. Alerting

- ALERT lines stay where `status.sh` and `watch-check.sh` already look; the relay pulls them to the Mac.
- Heartbeat: the loop writes a timestamp every round. `watch-check.sh` on the Mac alarms when the pulled heartbeat is
  older than 10 minutes, and separately when the pull itself has failed for 15 minutes. "Cannot see HOST-A" is shown
  as UNKNOWN, never as a healthy runner. Every age shown is the age of the pulled evidence.
- `OnFailure=` unit: a crash loop past `StartLimitBurst` writes an ALERT and creates `PAUSED`.
- Also ALERT: token expiry (section 4), disk threshold (section 5), proxy or GitHub unreachable for two rounds
  (classified infrastructure, items stay queued: the existing rule, `ship-runner.sh:189-191`).
- No mail, chat or other outbound notification from HOST-A unless the PO decides one (Q7): the host's only new
  egress in this plan is GitHub through the proxy.

## 7. Migration steps

Each step is its own lane or host task. Code steps touch guarded paths (`tools/delivery/`, `tools/security/`,
`deploy/`), so each one waits for the PO review the ship runner already enforces.

| Step | What | Done when |
|---|---|---|
| M0 | Baseline: count infrastructure failures per day and their causes from `ship-*.log` and `daily-metrics.py` for 7 days; take the stage timestamps of top-10 row 1 if shipped | numbers recorded in this document |
| M1 | PO answers section 10; HOST-A decision record for the account and the GitHub credential (ratified) | record RATIFIED |
| M2 | Host preparation by the agent account under the 2026-09-24 record: account, directories, volumes, toolchain, kubeconfig and RBAC, admission policy, credential, CA bundle, systemd unit (disabled). No deletion | each item verified by a read-back; sudo lines visible in the journal |
| M3 | Code: a local host mode in `standalone_orchestrate.py`, `hosta_deploy.sh`, `hosta_security_pregate.sh`, `hosta_test_run.py` and the preview (run the command, no SSH, when the runner is on the host); pretest through the ui2-test carrier; outbox writes behind `lane_brief`, `rm_lane_wt`, `after_shipped`; unit file and relay forced-command script under `deploy/hosta/` | Linux tests for both modes green; Mac mode unchanged |
| M4 | Code: the Mac relay (inbox push, outbox pull, apply) and `watch-check.sh` heartbeat rule | relay tests green on macOS and Linux |
| M5 | Shadow: the host loop in a dry mode (builds the batch commit, runs pretest and preview, never pushes, merges or deploys) beside the Mac loop, off ship windows, for at least 5 batches; compare verdicts | same verdicts, or each difference explained |
| M6 | Cut-over at an empty pipeline: Mac loop `PAUSED` with no batch in flight; launchd plist unloaded (file kept); queue entries handed over by the relay; host unit enabled; first 3 batches single-item | 3 single batches SHIPPED from the host |
| M7 | Observe 7 days: infrastructure failures per day against M0, ship p50 | no VPN-class failure of an in-flight batch |
| M8 | Clean-up: retire the Mac ship-runner plist after 30 days without a rollback; record the outcome in `project/build_history.json` | build record written |

The pretest move (M3) also removes the Mac's Gradle run from the ship path; the review's test-sharding step (row 4)
then applies to one place.

## 8. Rollback

Possible at every step after M6, without a code change, because the scripts keep the Mac mode:

1. Create `ship-queue/PAUSED` on the host. Let an in-flight batch finish; never stop it inside merge or deploy
   (the deploy lock, `standalone_orchestrate.py:1428-1433`). If it must stop, its state is read from GitHub
   (`gh pr view` state) and its `DONE` line, exactly as `finish_batch` already does on the Mac.
2. Pull the host's queue, `inflight/`, `held/`, `failed/` and `done/` entries to the Mac with the relay; the
   format is the same.
3. Push the lane refs the Mac lacks back from `refs/lanes/*` (normally none: the lanes started on the Mac).
4. Disable the host unit; load the kept launchd plist; remove `PAUSED` on the Mac.
5. If the reason is the credential: revoke the token first, before step 1.

Triggers: two consecutive batches failing for a host-only reason, any credential incident, disk or CPU pressure on
production attributable to the runner, or the PO's word.

## 9. Risks

| Risk | Mitigation |
|---|---|
| The runner shares CPU, memory and disk with production | pretest in ui2-test (priority below production, quota); unit limits; disk pause |
| A GitHub token lives on a host where the agent holds sudo | fine-grained, one repository, 90 days, encrypted at rest, journaled sudo; GitHub App later (Q2) |
| New failure class: proxy or GitHub unreachable from the host | infrastructure classification keeps items queued; ALERT after two rounds |
| VPN loss still stops lane writing and the hand-off | accepted: it delays, it no longer fails an in-flight batch |
| Self-update: the runner updates its own checkout from `origin/main` after a batch touched `tools/delivery/ops/` (`ship-runner.sh:247-268`) | on the host it fetches through the proxy like the batch; failure keeps the running scripts (existing ALERT path) |
| Two loops running at once during cut-over or rollback | cut-over and rollback only with `PAUSED` on the other side and no batch in flight; the relay refuses to hand over while the Mac loop runs |

## 10. Questions for the Product Owner

1. May a GitHub credential live on HOST-A at all (the rebuild runbook says none does today), and does corporate
   policy allow a token for the code host to travel through the corporate proxy?
2. Fine-grained token now, or wait for a GitHub App? If a token: on the PO's own GitHub account (pull requests stay
   attributed to the PO as today) or on a machine account?
3. Name of the ship service account (kept in the operator's store, not in the repository).
4. Does the branch protection on `main` bind administrators, so the token's owner cannot merge past failing checks?
5. Pretest in a ui2-test pod (recommended) or Gradle on the host itself?
6. Disk threshold at which the runner pauses (proposal: 80 % root filesystem use).
7. Any alert channel beyond the Mac's `watch-check.sh` (mail, chat), knowing it adds host egress?
8. Start M2 before or after rows 1 to 4 of the top-10 have shipped? (Recommendation: after row 1, so M0 and M7 have
   stage timestamps to compare.)

## 11. What this plan does not change

The guarded-path hold and its PO review; the repository privacy gate; the deploy-time security gate on the
production image; preview and production e2e; automatic rollback; one deploy at a time; the ship windows; one commit
per batch on `main`; the ui2-test namespace isolation (no secrets, no network, priority below production); HOST-A
never used as a jump server; no device command, gate row or frequency.
