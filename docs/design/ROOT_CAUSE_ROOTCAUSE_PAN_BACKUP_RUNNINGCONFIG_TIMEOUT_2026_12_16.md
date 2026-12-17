# Palo Alto Device-State Backup — Root-Cause Analysis for `stored without running-config.set (show config running: TimedOut)` (2026-12-16)

## Status

`DRAFT` — root-cause investigation, contract-safe SSH prompt/setup/telemetry fixes, and Product Owner gate options (2026-12-16).
This document **does not** authorize any change to device commands, command timeout values, retry rules, collection frequency, or `gate_registry` rows. Any timeout, streaming-extension, retry, or Panorama bundle-policy change requires an explicit Product Owner decision.

---

## 1. Problem Statement and Evidence Scope

### 1.1 Recurring Failure Evidence (Orchestrator Counts)

- **Window**: 7 days ending `2026-12-16`.
- **Recurring count**: `7` `pan_device_state_backup` jobs finished `FAILED` with `terminal_reason` matching `partial: stored without running-config.set (show config running: TimedOut)` (`2` in the last 2 days — consistent with a daily scheduled backup failing every day on at least one target).
- **Historical repository evidence (masked pseudonyms only)**:
  - `docs/history/backlog/vendor_panorama_backup.md` records `2` enrolled Panorama management servers backed up daily (`pan_device_state_backup`).
  - `docs/design/UI_REVIEW_2026_10_18_FABLE_PART2.html` records Panorama `FW-JULIET-01` (managing `17` clusters, `38` gateways, `139` virtual systems) already failing on `2026-10-04`, `2026-10-07`, and `2026-10-09` with the identical error: `FAILED: partial: stored without running-config.set (show config running: TimedOut)`.
  - `docs/design/VENDOR_BACKUP_MEASUREMENTS_2026_09_22.md` §4 records the Backbox Panorama device-bundle reference trail (`34411025`) at **`33 MB`**, vs. `0.6–2.9 MB` for a single PAN-OS firewall (`PAN_BACKUP_COMMAND_GATE_ENTRIES.md`).

### 1.2 Lane Access Boundary Disclosure (`UNKNOWN` Live HOST-A Fields)

Per `AGENTS.md` (authority conflict reporting and `UNKNOWN`/fail-closed law):

- The task brief asks to inspect HOST-A DB/logs as counts/booleans/opaque IDs, while the lane's common and standing rules explicitly prohibit direct SSH or HOST-A contact (`"never ssh, never reach HOST-A or any device ... hosta_test_run.py is the only HOST-A access a lane has"`).
- In compliance with that boundary, **no direct HOST-A DB query or `kubectl` log read was executed from this lane**.
- The following live HOST-A runtime metrics are therefore explicitly marked **`UNKNOWN`** until the orchestrator or an authorized HOST-A session runs the read-only queries in §6:
  1. Distinct opaque `target_device_id` count across the 7 failed runs (1 Panorama failing 7/7 days vs. 2 Panoramas failing intermittently).
  2. Per-job `backup_artefact.plaintext_bytes` (bundle size of the stored `device-state.tgz` / `running-config.xml` half) and job `finished_at - started_at` elapsed latency.
  3. `[SHELL] timed out` / `[SHELL] timed out raw:` pod log fields (`sawData`, `bytes`, `echoSeen`, `firstByteMs`, `idleMs`, `prompt shape`, `tail shape`) and `[PAN] running-config read:` `duration_ms` vs `timeout_ms`.

---

## 2. Exact Code Path and Deductive Facts

### 2.1 Execution Path Producing the Exact Error String

1. **`BackupJobExecutor.java:363-378`**:
   - Dispatches `pan_device_state_backup` based on `devices.role`:
     `boolean panorama = deviceRecord.map(r -> "management_server".equals(r.role())).orElse(false);`
   - Calls `panBackupExecutor.executePanoramaBackup(...)` when `panorama == true`, else `panBackupExecutor.executeBackup(...)`.
2. **`PaloAltoBackupExecutor.java:100-224`**:
   - Step 1 (XML API): `type=keygen` (`180 s`), `type=config&action=show` (`180 s`) -> `currentConfigXml`.
   - Step 2 (XML API): `type=export&category=device-state` (`900 s`). On Panorama, if `device-state` is refused and `currentConfigXml` is non-empty, `deviceStateOk = false` and `running-config.xml` becomes the stored member.
   - Step 3 (SSH interactive): opens SSH port `22` to the API host using `new PanSetConfigReader(transport).read(sshTarget, credentialRef, trustRuleRef)`.
   - On `PanSetConfigReader.Outcome.Unavailable(why)`:
     - **Firewall (`!panorama`)**: returns `PanBackupResult(false, ..., "pan_set_config_unavailable: " + why)` — **stores nothing** (`BackupResult.ConnectFailed`).
     - **Panorama (`panorama`)**: sets `missing = "running-config.set (" + why + ")"`, stores the encrypted gzip tar containing `device-state.tgz` (if `deviceStateOk`) and `running-config.xml`, and returns `PanBackupResult(true, ..., missing)`.
3. **`BackupJobExecutor.java:372-373, 417-427`**:
   - Maps `panResult.success() && panResult.missing() != null` to `BackupResult.Partial`.
   - Records the `backup_artefact` manifest row and `ArchiveContentListingService` entries, then transitions the job to `JobState.FAILED` with:
     `"partial: stored without " + partial.missing()` ->
     `"partial: stored without running-config.set (show config running: TimedOut)"`.
4. **`PanSetConfigReader.java:96-160` -> `SshExecTransport.java:478-598` -> `InteractiveShellSession.java:118-290`**:
   - Connects SSH (`CONNECT_TIMEOUT = 30 s`).
   - Runs 3 setup commands (`SETUP_TIMEOUT = 20 s` each, preceded by `resyncPrompt(session, 700 ms)`):
     1. `set cli scripting-mode on`
     2. `set cli pager off`
     3. `set cli config-output-format set`
   - Calls `resyncPrompt(session, 700 ms)` and runs `show config running` via `transport.execInteractive(session, new ExecSpec("show config running"), showTimeout)` where `streamingExtensionMs = 0`.
   - `SshExecTransport.execInteractiveRaw` delegates to `InteractiveShellSession.runForResult("show config running", (int) showTimeout.toMillis(), 0)`.
   - On `Result.Kind.TIMED_OUT`, `SshExecTransport` closes the interactive shell and returns `new ExecResult.TimedOut(result.streaming())`.

### 2.2 Deductively Proven Facts

1. **100% of the 7 `PARTIAL` runs are Panorama targets** (`vendor_hint = 'palo_alto'`, `role = 'management_server'`). Non-Panorama firewalls cannot reach `BackupResult.Partial` (`PaloAltoBackupExecutor.java:219-222`).
2. **XML API backup already succeeded on all 7 runs**: the encrypted archive (`device-state.tgz` and/or `running-config.xml`) was stored and manifested before the job ended `FAILED (partial)`.
3. **SSH connect and setup commands 1–3 did not time out**: an SSH connect failure returns `ssh connect: ...` and a setup timeout returns `cli setup timed out at step 1|2|3`. Every one of the 7 runs reached step 4 (`show config running`).

---

## 3. Gate Row vs. Code vs. Deployment Audit

| Source | Artifact | `platform_role_scope` | Command | Timeout | Retry / Streaming Extension | Notes |
|---|---|---|---|---|---|---|
| **Frozen contract** | `docs/design/PAN_BACKUP_COMMAND_GATE_ENTRIES.md:27-30` (2026-09-22) | `pan_firewall` | `show config running` | **`180 s`** | `retry: none` | Sized for firewall configs ("hundreds of lines"). |
| **Gate migration** | `V43__pan_backup_ssh_set_config_gates.sql:33-38` | `pan_firewall` | `show config running` | **`180 s`** | `retry_rule: 'none'` | `gate_id = pan_backup_ssh_show_config_running`. |
| **Gate fixture** | `gate_registry_fixture.yaml:1141-1156` | `pan_firewall` | `show config running` | **`180 s`** | `retry_rule: none` | Matches V43. |
| **Panorama contract** | `docs/design/VENDOR_BACKUP_CONTRACTS_2026_09_22.md` §3 | `panorama` | 4 × `pan_backup_ssh_*` | *(unspecified — reused V43)* | `none` | Mandated 4 `panorama`-scoped SSH gate rows. |
| **Panorama migration** | `V83__panorama_inventory_backup.sql` | `panorama` | XML API only (`export` 300 s, `config_show` 120 s) | **Missing** | **Missing** | **Governance drift**: V83 never seeded the 4 `panorama`-scoped SSH gate rows; `PaloAltoBackupExecutor` reuses `PanSetConfigReader` under the firewall capability `pan_set_config_read`. |
| **Runtime code** | `PanSetConfigReader.java:62-63` (commit `163d189b2e`, 2026-09-30) | firewall + panorama | `show config running` | **`300 s`** default (`UI2_PAN_BACKUP_RUNNING_CONFIG_TIMEOUT_SECONDS`) | `streamingExtensionMs = 0`, `retry = none` | **Timeout drift**: bumped from `180 s` to `300 s` in code without updating V43 / `gate_registry_fixture.yaml` / gate doc. |
| **Deployment** | `deploy/ui2/53-backup-deployment.yaml` | `ui2-backup` pod | — | *(env var unset -> `300 s`)* | — | Pod memory limit `2Gi`; `terminationGracePeriodSeconds: 900`. |

**Key governance finding**: The runtime worker is already running `show config running` with a **`300 s`** timeout (120 s above the `180 s` declared in `pan_backup_ssh_show_config_running`), and Panorama has no `panorama`-scoped SSH gate rows in `V83` / `gate_registry_fixture.yaml` despite `VENDOR_BACKUP_CONTRACTS_2026_09_22.md` §3 requiring them.

---

## 4. Ranked Root Causes

### Rank 1 (High Confidence for Panorama — PO Gate Decision Needed): Panorama `show config running` Size / CLI Serialization Latency Exceeds Fixed 300 s Hard Deadline

- **Mechanism**: On a Panorama managing `17` clusters / `38` firewalls / `139` virtual systems (`FW-JULIET-01`; Backbox reference trail `34411025` = `33 MB`), `show config running` in operational CLI forces `mgmtsrvr` to serialize every Device Group, Shared object tree, Template, and Template Stack into human-readable text over a single SSH PTY.
- Unlike Check Point policy reads (`CheckPointPolicyCollector` passes `streamingExtensionMs = 120_000`), `PanSetConfigReader.java:127` constructs `new ExecSpec("show config running")` with **`streamingExtensionMs = 0`**. Even when bytes are actively arriving every few milliseconds at `t = 300.0 s`, `InteractiveShellSession.runForResult` breaks immediately at the fixed deadline, closes the shell, discards the partial buffer, and returns `ExecResult.TimedOut(streaming=true)`.
- **Why firewalls pass while Panorama fails**: Single-firewall running configs measured `~2 MB` (`PanSetConfigReader.java:145`) and complete well under `300 s`; Panorama aggregates the entire managed fleet's templates and device groups into one monolithic CLI dump.
- **Why this lane did NOT change the timeout**: Extending `showTimeout` past `300 s`, setting `streamingExtensionMs > 0`, or adding retries changes the command timeout/retry envelope beyond `pan_backup_ssh_show_config_running` (`180 s`, `retry: none`) and requires an explicit PO decision.

### Rank 2 (Provable Product Defect — Fixed in This Lane): Doubled PAN-OS Prompt Repaint on Final Line Never Matched in `InteractiveShellSession`

- **Mechanism**: Commit `eb6f3ec8af` (2026-09-27) measured that PAN-OS repaints its prompt twice on one line (`"admin@fw(active)> admin@fw(active)>"`) and added `InteractiveShellSession.singlePrompt(line)` to `promptCandidateOfStripped` so the **learned** prompt is `"admin@fw(active)>"`.
- **Defect**: `runForResult` (`InteractiveShellSession.java:219, 227`), prompt stripping (`:278`), and `runStreaming` (`:514`) compared `lastLine(current)` directly against `prompt` and `isPromptVariant(lastLine)` **without** calling `singlePrompt(...)`. In addition, `:278` checked only the literal last element of `text.split("\n", -1)`, so a trailing `\r` after the prompt left an empty final element and failed to strip the prompt.
- **Result**: Whenever PAN-OS or Panorama emits a doubled prompt on the final line of `show config running`, `runForResult` never recognizes completion and sits idle until the full `300 s` timeout expires, returning `TIMED_OUT (streaming=false)`.

### Rank 3 (Provable Product Defect — Fixed in This Lane): Silent Swallowing of Setup-Step `ChannelFailed` Leaves PAN-OS Pager Enabled on Large Outputs

- **Mechanism**: `PanSetConfigReader.java:117-123` treated **every** non-`TimedOut` `ExecResult.ChannelFailed` from setup steps 1–3 (`set cli scripting-mode on`, `set cli pager off`, `set cli config-output-format set`) as success, assuming the only possible reason was `"empty output"`.
- **Defect**: `SshExecTransport.execInteractiveRaw` also returns `ExecResult.ChannelFailed` for `"cli error"`, `"channel closed"` (which calls `sshSession.closeInteractiveShell()`, causing the next `resyncPrompt` to lazily open a **fresh** `ChannelShell` with `pager` reset to ON and `scripting-mode` reset to OFF), `"command not sent"`, `"prompt not answered"`, and JSch/IO exceptions.
- **Why Panorama is selectively hit**: `InteractiveShellSession` sets PTY size to `4096 × 10000` (`:58`). If `set cli pager off` fails or is wiped by a shell reopen, any firewall with `< 10,000` lines still completes without paging, whereas a Panorama config (`> 10,000` lines) pauses at the PAN-OS pager (`lines 1-10000` / `--more--` / `:`), which `InteractiveShellSession.pagerMarkerAtEnd` does **not** recognize (it matches only case-sensitive `--More--` and `<--- More --->`), resulting in a `300 s` idle `TimedOut`.

### Rank 4 (Diagnostic Blind Spot — Fixed in This Lane): `streaming` vs. `idle` Timeout Evidence Discarded Before Persistence

- `ExecResult.TimedOut` already carries `boolean streaming()` (true when bytes arrived within the last `1000 ms` of the deadline; false when the shell was idle).
- `PanSetConfigReader.java:132-137` logged `outcome=TimedOut returned_bytes=0 duration_ms=... timeout_ms=300000` to ephemeral pod stdout without `streaming`, omitted any timeout note from `BackupTranscript`, and collapsed both active-transfer and idle-stall timeouts into the identical `jobs.terminal_reason` string `(show config running: TimedOut)`.

### Rank 5 (`UNKNOWN` — Verify Against HOST-A Logs): Direct PAN-OS Pager Under Valid Setup, `mgmtsrvr` Hang, or Silent Idle TCP Drop

- Whether Panorama ever emits a pager prompt even after a clean `set cli pager off` (e.g., interaction with `set cli scripting-mode on`), stalls silently in `mgmtsrvr` before emitting bytes (`firstByteMs=-1`), or suffers an intervening firewall idle-TCP timeout (`SshExecTransport` does not set JSch `ServerAliveInterval`) cannot be proven without live HOST-A log output (§6).

---

## 5. Contract-Safe Fixes Implemented in This Lane

All three changes stay strictly inside frozen contracts (zero device command, timeout, retry, frequency, schema, or gate-row change):

1. **`InteractiveShellSession.java`** (`matchesPrompt` + trailing blank strip):
   - Uses `singlePrompt(line)` inside `matchesPrompt(line)` for completion detection (`runForResult`, `runStreaming`) and final prompt stripping, and drops trailing blank lines before prompt stripping so a trailing `\r` after a doubled PAN-OS prompt never causes a false `TimedOut` or leaves a trailing prompt line in `running-config.txt`.
   - Reproducing test: `InteractiveShellSessionReadTest.completesAndStripsPromptWhenPanOsRepaintsPromptTwiceOnFinalLine`.
2. **`PanSetConfigReader.java`** (fail closed on non-empty CLI setup failures):
   - Accepts only `ExecResult.Completed` and `ExecResult.ChannelFailed("empty output")` as setup success for steps 1–3; any other failure (`"channel closed"`, `"cli error"`, `"command not sent"`, `"prompt not answered"`, IO failure) fails closed immediately with `cli setup failed at step <N>: <reason>` instead of running `show config running` on a reset or unconfigured shell.
   - Reproducing test: `PanSetConfigReaderFormatTest.setupNonEmptyChannelFailureStopsBeforeShowConfigRunning`.
3. **`PanSetConfigReader.java`** (AIView-safe `streaming` vs. `idle` timeout telemetry):
   - Logs `streaming=<bool>` in `[PAN] running-config read:`, writes a safe `BackupTranscript.note(...)` with `streaming`, `durationMs`, and `timeoutMs`, and surfaces closed deterministic tokens in `Outcome.Unavailable` -> `jobs.terminal_reason`:
     - `show config running: TimedOut (streaming, timeout=300s)` — active transfer still flowing at deadline (proves Rank 1).
     - `show config running: TimedOut (idle, timeout=300s)` — shell idle >= 1 s at deadline (proves stall/pager/prompt).
   - Preserves compatibility with `ui2/frontend/src/shared-domain/backupWords.tsx` (`/timed?\s*out/i` -> `"stored without running config (timeout)"`).
   - Reproducing tests: `PanSetConfigReaderFormatTest.showConfigRunningTimeoutDistinguishesStreamingFromIdleAndRecordsTranscript` and `PaloAltoBackupExecutorTest.panoramaStoresPartialBackupWithStreamingAndIdleTimeoutDiagnosticsWhileFirewallFailsClosed`.

---

## 6. AIView-Safe HOST-A Verification Queries (For Orchestrator / Authorized Session)

Run read-only on HOST-A (returns counts, opaque UUIDs, byte counts, durations, and sanitized shapes only — never raw hostnames, IPs, serials, or config values):

```sql
-- 1. Target distribution, elapsed duration, and stored XML/device-state bundle size (opaque IDs + counts only)
SELECT j.target_device_id,
       d.role,
       COUNT(*) AS job_count,
       COUNT(*) FILTER (WHERE j.terminal_reason LIKE 'partial: stored without running-config%') AS partial_timeout_count,
       ROUND(AVG(EXTRACT(EPOCH FROM (j.finished_at - j.started_at))))::int AS avg_job_s,
       MAX(EXTRACT(EPOCH FROM (j.finished_at - j.started_at)))::int AS max_job_s,
       MAX(m.plaintext_bytes) AS max_stored_bundle_bytes
  FROM jobs j
  JOIN devices d ON d.device_id = j.target_device_id
  LEFT JOIN backup_artefact m
    ON m.device_id = j.target_device_id
   AND m.created_at BETWEEN j.started_at AND j.finished_at + interval '1 minute'
 WHERE j.job_type = 'pan_device_state_backup'
   AND j.submitted_at >= now() - interval '7 days'
 GROUP BY j.target_device_id, d.role
 ORDER BY partial_timeout_count DESC, job_count DESC;
```

```bash
# 2. Sanitized shell/PAN timeout shapes from the ui2-backup pod (never values: shapes only)
kubectl -n ui2 logs deploy/ui2-backup --since=168h \
  | grep -E '\[PAN\] running-config read:|\[SHELL\] timed out|\[SSH_EXEC_INTERACTIVE\] cmd="show config running"' \
  | tail -n 40
```

**How to interpret the result:**

| Observed Signal | Confirmed Cause | Next Action |
|---|---|---|
| `TimedOut (streaming, timeout=300s)` or `idleMs < 1000` with multi-MB `bytes=` | **Rank 1** — Panorama config dump actively streaming past `300 s` | Execute PO choice from **Options A / B / C** below. |
| `TimedOut (idle, timeout=300s)` + `tail shape` shows `a 9-9` or `--a--` or `:` | **Rank 5 (pager)** — Panorama paged despite `set cli pager off` | Investigate `set cli scripting-mode on` + `set cli pager off` ordering or stream-pager handling (**Option D**). |
| `TimedOut (idle, timeout=300s)` + `firstByteMs=-1` / `afterEcho=0` | **Rank 5 (`mgmtsrvr` hang / TCP drop)** | Consider **Option C** (XML-only Panorama backup) or SSH `ServerAliveInterval` + Panorama `mgmtsrvr` review. |
| Failures stop after deploying this lane | **Rank 2 or Rank 3** (doubled prompt repaint or silent setup failure) | Still reconcile the `V43`/`V83` gate-row drift (**Option A0**). |

---

## 7. Fix Options and Capability-Gate Impact (Requires PO Decision)

| Option | Summary | Gate / Contract / Schema Impact | Pros & Risks |
|---|---|---|---|
| **Option A — Reconcile gate rows + increase Panorama `show config running` timeout (e.g. `600 s` or `900 s`)** | Seed the 4 missing `panorama`-scoped SSH gate rows (`VENDOR_BACKUP_CONTRACTS_2026_09_22.md` §3) with an explicitly approved Panorama timeout (e.g. `600 s`), and align `pan_backup_ssh_show_config_running` (`pan_firewall`) `timeout_s` (`180 s` vs `300 s`) with runtime reality. | **New Flyway migration + `gate_registry_fixture.yaml` + `PAN_BACKUP_COMMAND_GATE_ENTRIES.md` amendment.** Changes timeout ceiling for Panorama; keeps `retry_rule = none`, same 4 commands, same frequency. | Simple and keeps `running-config.txt` in Panorama bundles. Risk: holding a single `StringBuilder` + `TarWriter` for very large Panorama configs increases worker heap pressure (monitor against `2Gi` limit) and ties up the backup worker longer. |
| **Option B — Bounded streaming extension (`streamingExtensionMs = 120_000`) on active byte flow only** | Pass `new ExecSpec("show config running", false, 120_000)` (matching `CheckPointPolicyCollector`) so an actively streaming transfer gets one `+120 s` grace window (`300 s -> 420 s`) while idle stalls still fail at `300 s`. Combine with gate-row reconciliation (`A0`). | **Gate timeout-envelope amendment** (max command duration becomes `420 s` on active streams; zero command/retry/frequency change). | Avoids waiting 10+ minutes on genuine stalls while giving large streaming configs +2 minutes. Insufficient alone if Panorama needs `> 420 s`. |
| **Option C — Panorama XML-only backup policy (skip SSH `show config running` on Panorama; keep it on firewalls)** | On Panorama (`role = management_server`), store `device-state.tgz` + `running-config.xml` (already retrieved cleanly via XML API in steps 1–2) as a `COMPLETED` backup without running CLI `show config running`. Firewalls remain unchanged (device-state + CLI running config). | **Contract amendment** (`VENDOR_BACKUP_CONTRACTS_2026_09_22.md` §3). Reduces device load (removes 4 SSH commands per daily Panorama run); no new commands or retries. | Eliminates Panorama CLI timeout class and heavy `mgmtsrvr` CLI serialization completely; `running-config.xml` already captures the full Panorama running config (device groups + templates) for diff/restore. Trade-off: Panorama bundles contain `running-config.xml` (and `device-state.tgz` if supported) rather than a second `running-config.txt` / `.set` text copy. |
| **Option D — Stream `show config running` directly to disk/tar (`execInteractiveStreaming`) + PAN-OS pager support** | Only if HOST-A logs show PAN-OS paging despite `set cli pager off` or heap pressure from huge Panorama output: stream lines directly via `execInteractiveStreaming` instead of buffering in `StringBuilder`. | No new commands if pager-off stays; **transport/session contract update** if pager handling is added for PAN-OS. | Solves memory scaling for > 50 MB Panorama text dumps; does not speed up Panorama's own `mgmtsrvr` generation rate. |
| **Option E — Add a retry on `show config running` timeout** | Re-issue `show config running` after `TimedOut`. | **Gate `retry_rule` amendment** (currently `none`). | **NOT recommended**: retrying a `300 s` Panorama CLI dump doubles `mgmtsrvr` CPU load during the nightly backup window and will time out identically if the config exceeds the deadline. |

---

## 8. Product Owner Questions

1. **After reading the HOST-A diagnostic query (§6) or the next run's `TimedOut (streaming|idle, timeout=300s)` reason**:
   - **Q1 (Panorama bundle policy)**: For Panorama (`management_server`), where XML API already stores `device-state.tgz` and/or `running-config.xml`, do you prefer **Option C** (make Panorama backup XML-only and drop the redundant SSH `show config running`), or keeping the CLI text member with **Option A / B** (higher timeout / streaming extension)?
   - **Q2 (Gate-row reconciliation)**: Regardless of Q1, may a follow-up migration reconcile the existing drift between `V43` / `gate_registry_fixture.yaml` (`pan_backup_ssh_show_config_running` = `180 s`, `pan_firewall` only) and runtime (`PanSetConfigReader` default `300 s`, also used on Panorama)?
   - **Q3 (Retry rule)**: Confirm `retry_rule = none` stays unchanged (Option E rejected).
