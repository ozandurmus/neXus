# Root Cause Analysis — Check Point Hit-Count Retention Measurement Empty Answer (2026-12-18)

## Status

`DRAFT — ROOT CAUSE ANALYSIS AND IN-CONTRACT TRANSPORT FIX` (2026-12-18). Movement type: `ROOT_CAUSE`.
Not a command, gate, or frequency change; following `D20261218-09`, the Product Owner approved one third and final live measurement attempt on `2026-12-18`, raising `CpHitCountRetentionMeasurement.MAX_ATTEMPTS` from `2` to `3` (see §5).

---

## 1. Observed Symptom and Timing Signature

Both authorized live executions of `cp_hitcount_retention_measurement` against the Check Point Multi-Domain Server (MDS) completed with job state `COMPLETED` (`CP_RETENTION_MEASUREMENT_RECORDED`) and stored a `VENDOR_ERROR` projection in `system_log_measurement` (`vendor = 'check_point'`, `source = 'cp_policy_global_properties_hit_count'`):

- **Attempt 1 (`2026-12-17`, pre-`failureShape`):** `elapsedMs ≈ 168`, `sizeBucket = "<4KiB"`, `status = "UNKNOWN"`, `outcome = "VENDOR_ERROR"`.
- **Attempt 2 (`2026-12-18`, last authorized attempt under the 2026-12-18 PO addendum):**
  ```json
  {
    "status": "UNKNOWN",
    "outcome": "VENDOR_ERROR",
    "elapsedMs": 159,
    "sizeBucket": "<4KiB",
    "failureShape": {
      "answerForm": "EMPTY",
      "exitStatusClass": "ZERO",
      "lineCountBucket": "0"
    }
  }
  ```

Gated command (`gate_id = cp_policy_global_properties_hit_count`, `MEASUREMENT_ONLY`, `transport_kind = SSH_EXEC`, `shell_context = expert`, `timeout_s = 30`, `retry_policy = none`):

```text
mgmt_cli -r true -d '<DOMAIN uid>' -f json show-global-properties
```

Three facts follow deterministically from `CpHitCountRetentionMeasurementJobExecutor` and `CpHitCountRetentionProjection`:

1. **`SshExecTransport.exec` returned `ExecResult.Completed("", 0)`.** Neither `ExecResult.TimedOut` nor `ExecResult.ChannelFailed` occurred; both route through `CpHitCountRetentionProjection.failed(...)` (`CpHitCountRetentionProjection.java:180-187`), which emits `answerForm = "NOT_READ"` and `exitStatusClass = "NO_EXIT_STATUS"`.
2. **The remote SSH channel genuinely reported exit status `0`.** In JSch `0.2.26`, an unset exit status is `-1`, which `CpHitCountRetentionProjection.exitStatusClass` (`CpHitCountRetentionProjection.java:287-293`) maps to `"OUT_OF_RANGE"`, not `"ZERO"`.
3. **No Check Point Management API round-trip occurred (`159 ms` / `168 ms`).** `SshExecTransport.execRaw` polls with `Thread.sleep(50)` (`SshExecTransport.java:452`), so `159 ms`–`168 ms` is `ChannelExec` open/connect plus ~3 poll ticks and immediate EOF. Even the simplest single-object `mgmt_cli -r true -f json show-ha-status` call inside an already-open interactive Expert shell on the verified R82 MDS takes `0.5 s` (`500 ms`; `docs/design/CP_MEASUREMENTS_2026_11_06_AFTERNOON.md` §6 line 75).

---

## 2. Side-by-Side Comparison with Working Check Point `mgmt_cli` Reads

Every working Check Point `mgmt_cli` read in Overwatch was compared against `CpHitCountRetentionMeasurementJobExecutor`:

| Dimension | `CheckPointPolicyCollector` / `CpPolicyParallelCollection` / `CpShowChangesReader` | `MgmtCliEnumerationAdapter` (`discovery`) | `InventoryCapabilityExecutor` (`CP_MDS_HA_STATUS`, `V194`) | `CpHitCountRetentionMeasurementJobExecutor` (before fix) |
| --- | --- | --- | --- | --- |
| Gate metadata (`gate_registry_fixture.yaml`) | `SSH_EXEC`, `shell_context: expert` | `SSH_EXEC`, `shell_context: expert` | `SSH_EXEC`, `shell_context: expert` | `SSH_EXEC`, `shell_context: expert` |
| Auth flags (`-s` session file vs `-r true`) | `-r true` (no `-s` login session file; `MgmtCliCommands.java:26-99`) | `-r true` (no `-s` file; `MgmtCliCommands.java:19-24`) | `-r true` (no `-s` file; `InventoryReadPlan.java:125`) | `-r true` (no `-s` file) |
| Domain flag (`-d`) | `-d '<DOMAIN name>'` single-quoted via `MgmtCliCommands.quote` (`CheckPointPolicyCollector.java:231,243,259`) | `-d '<DOMAIN name>'` single-quoted (`MgmtCliEnumerationAdapter.java:169,188`) | None (MDS-level `show-ha-status`) | `-d '<DOMAIN uid>'` single-quoted (`CpHitCountRetentionMeasurement.java:59`) |
| `CheckPointCommand.PREFIX` (`/etc/profile.d/CP.sh`) | None (unprefixed bare `mgmt_cli`) | None (unprefixed bare `mgmt_cli`) | None (unprefixed bare `mgmt_cli`) | None (unprefixed bare `mgmt_cli`) |
| **`DeviceTransport` method & JSch channel** | **`transport.execInteractive`** → persistent **`ChannelShell` with PTY** (`vt100` `4096×10000`, `InteractiveShellSession`) | **`transport.execInteractive`** → persistent **`ChannelShell` with PTY** (`MgmtCliEnumerationAdapter.java:328`) | **`transport.execInteractive`** → persistent **`ChannelShell` with PTY** (`InventoryCapabilityExecutor.java:579`) | **`ssh.exec`** → one-shot **`ChannelExec` with `pty = false`** (`CpHitCountRetentionMeasurementJobExecutor.java:150`) |
| Transcript suppression | `JobTranscriptScope.withoutRecording(...)` (`CheckPointPolicyCollector.java:996`) | Default job scope (or caller scope) | Default job scope | `ExecSpec(..., outputLimitBytes = 16 MiB)` (`derivedOnly = true` in `execRaw`) |
| `stdout` vs `stderr` handling | Remote PTY merges `stdout` + `stderr` into one stream | Remote PTY merges `stdout` + `stderr` into one stream | Remote PTY merges `stdout` + `stderr` into one stream | Separate `InputStream` (`stdout`) and `ErrStream` (`stderr`); **`stderr` drained and discarded** |

---

## 3. Ranked Evaluation of Candidates `(a)`–`(e)`

| Rank | Candidate | Verdict | Role in the `2026-12-17` and `2026-12-18` Empty Answers |
| --- | --- | --- | --- |
| **1** | **(a)** Channel / shell-environment & stream-capture mismatch (`ssh.exec` bare non-PTY `ChannelExec` instead of interactive Expert PTY `ChannelShell` + `withoutRecording`); vs narrow `(a.1)` "`outputLimitBytes > 0` drops `stdout`" | **`(a)` PROVEN primary product defect**; narrow `(a.1)` `stdout`-drop bug **RULED OUT** | Bare `mgmt_cli` ran over a non-PTY, non-login `ChannelExec` without `/etc/profile.d/CP.sh` or the interactive Expert login environment — a known Check Point failure mode across the repository that produces **`exit 0` with `0` bytes on `stdout`**. |
| **2** | **(c)** `mgmt_cli` (or the remote shell) writes error output to `stderr`; or writes JSON to `stderr` | **`stderr` discard on `ssh.exec` PROVEN**; JSON-on-`stderr` **RULED OUT**; whether `stderr` was non-empty on attempts 1–2 is **`UNKNOWN`** | `SshExecTransport.execRaw` drains `channel.getErrStream()` and discards it whenever `this.derivedOnly` (`strictFailoverSsh`) or `outputLimitBytes > 0` is active (`SshExecTransport.java:381,419-441`), hiding any `stderr` diagnostic emitted during the `159 ms` run. |
| **3** | **(b)** Session lands in `clish`, not `expert`, so the line is not executed as a shell command | **RULED OUT** on the verified R82 MDS policy-collection credential (bounded residual check only if a different MDS/credential row was targeted) | The verified MDS policy-collection credential lands directly in `/bin/bash` (Expert), and Gaia Clish prints `CLINFR0329 Invalid command` on `stdout` (`answerForm = "NOT_JSON"`, not `"EMPTY"`). |
| **4** | **(e)** `-r true` is not permitted on this MDS for that domain, or `-d` requires domain name instead of UID | **RULED OUT** as cause of `EMPTY` + `exit 0` in `159 ms`; `-d` UID vs name acceptance by `show-global-properties` remains **`UNKNOWN`** for a future attempt | `-r true` works across all MDS policy/discovery/HA reads; an API permission or domain refusal from `mgmt_cli -f json` returns a JSON `{code, message}` object on `stdout` with non-zero exit after `>= ~500 ms`, never `0` bytes + `exit 0` in `159 ms`. |
| **5** | **(d)** Quoting of the domain argument | **RULED OUT** | `DOMAIN_ID` (`^[0-9A-Za-z-]{8,64}$`) contains zero shell metacharacters and uses the exact single-quoting helper (`'<DOMAIN>'`) proven across 28+ `MgmtCliCommands` gates. |

### Rank 1 — Candidate `(a)`: Non-PTY `ChannelExec` vs Interactive Expert PTY `ChannelShell` (Primary Defect)

1. **Why `(a)` is proven by repository contracts, history, and tests:**
   - **Frozen shell-normalization contract (`docs/design/CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md`, FROZEN 2026-12-05):** Section 0.3 (`lines 72-74`) and Section 3 (`lines 173-177`) explicitly left `mgmt_cli` gate rows bare (without `CheckPointCommand.PREFIX` = `unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; ...`) *because* Check Point management-plane `mgmt_cli` reads execute inside `InteractiveShellSession` (`ChannelShell` with PTY), never over non-interactive `ChannelExec` where `/etc/profile.d/CP.sh` (`PATH`, `$CPDIR`, `$MDSDIR`, `$CPMDIR`, library paths) is not loaded.
   - **Prior defect fix and test guard (`10cab6a254`, 2026-09-30):** Commit `10cab6a254` (*"Run Check Point management reads in interactive SSH shell"*) migrated Check Point management `mgmt_cli` reads off `DeviceTransport.exec` onto `DeviceTransport.execInteractive`, and `FakeDeviceTransport.java:52` (`ui2/worker-devices/src/test/java/com/securityexpert/nexus/ui2/worker/discovery/cp/FakeDeviceTransport.java`) explicitly fails tests with `AssertionError("management read used an exec channel")` if `exec` is called.
   - **MDS `show-ha-status` precedent (`V194__cp_mds_ha_status_gate.sql:8-9`, `InventoryReadPlan.java:123-125`, `InventoryCapabilityExecutor.java:578-580`):** Even though `cp_mds_ha_status` is registered in `gate_registry_fixture.yaml` with `transport_kind: SSH_EXEC` and `shell_context: expert`, `InventoryCapabilityExecutor` dispatches it through `transport.execInteractive(...)` because bare `mgmt_cli` requires the interactive Expert shell environment.
   - **Gate proposal intent vs executor implementation:** `docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md` §2 columns 7 and 9 (`lines 66, 68`) specified reusing the `CheckPointPolicyCollector` SSH session mechanics and `JobTranscriptScope.withoutRecording`. Instead, `CpHitCountRetentionMeasurementJobExecutor.java:150` called `ssh.exec(session, new ExecSpec(command, false, 0, MAX_BYTES), ...)` — opening a bare, non-PTY `ChannelExec` without `CheckPointCommand.PREFIX` and without an interactive shell.
   - **Measured Check Point fleet precedent for `exit 0` + `0 bytes stdout` on bare non-PTY `ChannelExec`:**
     - `V49__cp_cpinfo_login_shell.sql:1-5`, `docs/design/CP_PLATFORM_IDENTITY_MEASUREMENTS.md:20-22`, and `InventoryReadPlan.java:85-86`: across 62 live Check Point appliances, issuing a bare Check Point binary over `SshExecTransport.exec` (`ChannelExec`) without the Check Point profile environment returned **`exit 0` with empty `stdout`**.
     - `BackupCapabilityExecutor.java:189, 466-479` (commit `163d189b2e`, 2026-09-30): Check Point commands over bare `ChannelExec` returned **`exit 0` with zero `stdout`** until the Check Point environment was loaded.
     - `ExecSpec.java:6-10`: documents Check Point commands returning zero bytes over a non-PTY `exec` channel.

2. **Why the narrow sub-hypothesis `(a.1)` ("`SshExecTransport.exec` with `outputLimitBytes > 0` drops `stdout` when `stdout` is produced") is ruled out:**
   - In `SshExecTransport.java:365-375, 397-441`, `outputLimitBytes > 0` sets local `derivedOnly = true`, which suppresses `JobTranscriptScope` recording and `<redacted>` log lines, **not** `stdout` buffering. `channel.getInputStream()` is read into `buffer`, any trailing `in.available() > 0` after `channel.isClosed()` is drained (`lines 430-433`), and `buffer.toString(UTF_8)` is returned in `ExecResult.Completed`.
   - `SshTranscriptCaptureTest.BoundedExecKeepsAnswerOutOfTranscript` (`ui2/worker-core/src/test/java/com/securityexpert/nexus/ui2/worker/transport/ssh/SshTranscriptCaptureTest.java:21-45`) proves against a real SSH server that `exec` with `outputLimitBytes = 4096` returns `ExecResult.Completed(secret, 0)` intact while keeping the transcript empty.
   - Prefixed Check Point `ChannelExec` jobs (`CpSpikeLayoutReviewJobExecutor`, `CpSystemLogCollectJobExecutor`) use positive `outputLimitBytes` over `SshExecTransport.exec` and receive `stdout` normally because their commands carry `CheckPointCommand.PREFIX`.

### Rank 2 — Candidate `(c)`: `stderr` Behaviour on Non-PTY `ChannelExec` vs JSON Output Stream

- **`mgmt_cli` writing JSON to `stderr` is RULED OUT:** Before commit `10cab6a254`, `MgmtCliEnumerationAdapter` parsed `mgmt_cli -r true -f json ...` from `SshExecTransport.exec` `stdout` when wrapped in a login environment; likewise `CheckPointPolicyCollector` and `CpPolicyParallelCollection` parse both normal JSON responses and `{ "code": "...", "message": "..." }` Management API errors from `mgmt_cli -f json`.
- **`stderr` discard on `SshExecTransport.exec` is PROVEN:** `CpHitCountRetentionMeasurementJobExecutor` runs on `strictFailoverSsh` (`Ui2WorkerMain.java:192-195, 502`, where `this.derivedOnly = true`) and also passes `outputLimitBytes = 16 MiB` (`SshExecTransport.java:381`). In `SshExecTransport.execRaw` (`lines 398, 419-441`), `channel.getErrStream()` is read into `errors` solely to enforce `outputLimitBytes`; `ExecResult.Completed` receives only `buffer` (`stdout`), line 436 skips `JobTranscriptScope.add` when `derivedOnly` is true, and `if (channel.isClosed())` (`lines 430-433`) drains only `in.available()`, not `err.available()`. Consequently, **any `stderr` diagnostic written by the remote non-interactive shell or `mgmt_cli` wrapper during the `159 ms` execution was silently discarded**. Whether `stderr` was empty or held a diagnostic message during attempts 1–2 is therefore `UNKNOWN`. Switching to PTY-backed `execInteractiveStreaming` merges `stdout` and `stderr` at the remote PTY so any shell or CLI refusal text reaches `CpHitCountRetentionProjection.failureShape` (as closed `MessageClass` / `lengthBucket` tokens, never raw text).

### Rank 3 — Candidate `(b)`: Landing in `clish` Instead of `expert`

- **RULED OUT on the verified R82 MDS policy-collection credential:**
  1. `InteractiveShellSession` (`InteractiveShellSession.java:55-74`) never sends `expert` or `clish`, yet `CheckPointPolicyCollector`, `MgmtCliEnumerationAdapter`, `CP_MDS_HA_STATUS` (`V194`), and `CP_CPINFO_HOTFIXES_MDS` (`V195`) all succeed directly in `InteractiveShellSession` on the verified R82 MDS (`docs/design/CP_MEASUREMENTS_2026_11_06_AFTERNOON.md:75-85`).
  2. `InventoryCapabilityExecutor` and `ConfigurationCapabilityExecutor` execute Expert shell commands (`ip -4 addr show`, `clish -c 'show configuration'`, `CheckPointCommand.PREFIX + ...`) over `ChannelExec` on the same MDS (`docs/design/CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md` §1.1 `lines 87-91`), proving the account's default login shell is `/bin/bash` (Expert), not `/etc/cli.sh` (Clish).
  3. When Gaia Clish rejects an unknown command on `ChannelExec`, it writes `CLINFR0329  Invalid command:...` to `stdout` with exit status `0` (`BackupCapabilityExecutor.java:159, 575`), which `CpHitCountRetentionProjection` classifies as `outcome = "UNSUPPORTED_COMMAND"`, `answerForm = "NOT_JSON"`, `textClass = "SYNTAX"` — not `answerForm = "EMPTY"`.
- **Bounded residual `UNKNOWN`:** Two Check Point management servers exist in enrollment (`docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md` §2 col 2: one verified R82 MDS and one unreachable/unverified server), and `WorkerClaimLoop.java:1032-1041` uses `devices.credential_reference_id` of the targeted `device_id`. Confirming locally (via opaque UUID equality) that the targeted device shares the working MDS `credential_reference_id` closes this residual check without device contact.

### Rank 4 — Candidate `(e)`: `-r true` Permission or `-d` Domain UID vs Domain Name

- **RULED OUT as the cause of `EMPTY` + `exit 0` in `159 ms`:**
  1. `-r true` is proven permitted for the MDS collection account across all MDS and per-domain policy, session, HA-status, and discovery reads (`MgmtCliCommands.java:19-99`, `InventoryReadPlan.java:125`).
  2. A Check Point `mgmt_cli -f json` authentication, permission, or domain-lookup refusal requires starting `mgmt_cli` and contacting the local `cpm` Management API (`>= ~500 ms`) and emits a JSON `{ "code": "...", "message": "..." }` error object on `stdout` with a non-zero exit code (`CpHitCountRetentionProjection.java:368-386`), never `0` bytes + `exit 0` in `159 ms`.
- **Remaining `UNKNOWN` for any future third attempt (`-d '<DOMAIN uid>'` vs `-d '<DOMAIN name>'`):**
  - Because defect `(a)` prevented `mgmt_cli` from running in its interactive Expert environment, `show-global-properties` has not yet reached the R82 Management API with `-d '<DOMAIN uid>'`.
  - Vendor documentation for `mgmt_cli -d` states domain name or UID (`docs/design/POLICY_INSIGHTS_S7_CP_HITCOUNT_VENDOR_RESEARCH_2026_12_16.md` §1.4), **but every working domain-scoped `mgmt_cli` read in Overwatch passes the domain `name`** from `show-domains` (`CheckPointPolicyCollector.java:231, 243, 259`; `MgmtCliEnumerationAdapter.java:169, 188`).
  - `CpHitCountRetentionMeasurement.DOMAIN_ID` (`^[0-9A-Za-z-]{8,64}$`, `CpHitCountRetentionMeasurement.java:42`) already accepts any 8–64 character alphanumeric/hyphen domain name as well as a 36-character UUID without changing the command template or gate row.

### Rank 5 — Candidate `(d)`: Quoting of the Domain Argument

- **RULED OUT:** `CpHitCountRetentionMeasurement.DOMAIN_ID` restricts `<DOMAIN>` to `[0-9A-Za-z-]{8,64}` (no spaces, quotes, `$`, or shell metacharacters) and formats `"mgmt_cli -r true -d '" + id + "' -f json show-global-properties"` (`CpHitCountRetentionMeasurement.java:58-60`), byte-for-byte identical to `MgmtCliCommands.quote` (`MgmtCliCommands.java:12-17, 26-29`) used across 28+ working Check Point policy and discovery commands.

---

## 4. In-Contract Product Fix Applied

Inside existing frozen contracts — with **zero** changes to the command literal, `gate_registry_fixture.yaml`, `V404`, `CpHitCountRetentionMeasurement.MAX_ATTEMPTS`, or command context — `CpHitCountRetentionMeasurementJobExecutor` (`ui2/worker-operations`) was updated to execute the single gated command over the session's persistent interactive Expert PTY shell:

1. **Interactive Expert PTY shell execution (`DeviceTransport.execInteractiveStreaming`):**
   - Calls `ssh.execInteractiveStreaming(session, new ExecSpec(command), Duration.ofSeconds(gate.timeoutS()), null, held)` inside `JobTranscriptScope.withoutRecording(...)` (with `ssh.connect` and `ssh.disconnect` also wrapped in `withoutRecording`).
   - Uses `SshTransportSession.interactiveShell()` (`InteractiveShellSession`, `ChannelShell`, PTY `vt100` `4096×10000`), matching `CheckPointPolicyCollector`, `MgmtCliEnumerationAdapter`, and `InventoryCapabilityExecutor` (`CP_MDS_HA_STATUS`), while `JobTranscript.safeSshCommand` masks `'<DOMAIN>'` to `'[argument]'` in transport log metadata and logs only line/byte counts (`SshExecTransport.java:517-519`).
2. **Why `execInteractiveStreaming` was chosen over `execInteractive`:**
   - **Enforces the `16 MiB` memory bound (`CpHitCountRetentionMeasurement.MAX_BYTES`):** `Held implements LineSink` counts UTF-8 bytes line by line, throws `IOException("OUTPUT_OVER_BOUND")` immediately upon crossing `16 MiB` (causing `InteractiveShellSession.runStreaming` to send Ctrl-C, close the shell, and return `Kind.SINK_ABORTED` → `Outcome.TRANSPORT_ERROR`), and wipes its `StringBuilder` in `finally`. `execInteractive` has no `outputLimitBytes` bound.
   - **Preserves `CpHitCountRetentionProjection.failureShape` on CLI/API errors and empty replies:** `SshExecTransport.execInteractiveRaw` (`lines 555-565`) discards `stdout` on `Result.Kind.CLI_ERROR` and `Result.Kind.EMPTY`, turning them into `ExecResult.ChannelFailed` (`Outcome.TRANSPORT_ERROR`, `answerForm = "NOT_READ"`). Because `InteractiveShellSession.CLI_ERROR_PATTERNS` matches substrings such as `"not authorized"`, `"permission denied"`, `"unknown command"`, and `"invalid command"`, `execInteractive` would discard short Management API JSON errors as well as shell/Clish refusals. `execInteractiveStreaming` delivers every line to `Held` before returning `Kind.COMPLETED` or `Kind.CLI_ERROR`, allowing `CpHitCountRetentionProjection.project(...)` to record the masked `failureShape` (`code`, `messageClass`, `textClass`, `exitStatusClass`) while treating short valid non-error JSON objects whose values happen to contain a refusal word as `exitStatus = 0` (`Outcome.OK`).
3. **Synthetic test coverage (`CpHitCountRetentionMeasurementJobExecutorTest`):**
   - Bare `DeviceTransport.exec` and non-streaming `execInteractive` now fail the test harness with `AssertionError`.
   - Verifies exact command literal, 30 s gate timeout, `withoutRecording` suppression across `connect` / `execInteractiveStreaming` / `disconnect` with an active `JobTranscriptScope`, `16 MiB` `LineSink` abort (`SINK_ABORTED` → `TRANSPORT_ERROR`, zero canary leak), PTY-merged shell `"command not found"` and Clish `"CLINFR0329 Invalid command"` masked projections, short valid JSON containing refusal words (`Outcome.OK`), and unchanged 2-attempt ceiling (`CP_RETENTION_MEASUREMENT_ATTEMPTS_USED`).

---

## 5. Third and Last Attempt (PO Approved 2026-12-18) and Domain Form Proven by `CheckPointPolicyCollector`

Following delivery of the §4 interactive Expert PTY shell fix in `D20261218-09`, the Product Owner approved a third and last execution on `2026-12-18` (verbatim answer to *"Check Point ölçümünü üçüncü ve son kez göndereyim mi?"*: *"Evet, gönder"*, recorded in `docs/design/PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md`, "Addendum 2026-12-18 (third attempt)").

1. **Attempt cap (`MAX_ATTEMPTS = 3`):**
   - `CpHitCountRetentionMeasurement.MAX_ATTEMPTS` (`ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/diagnostic/CpHitCountRetentionMeasurement.java:55`) is raised from `2` to `3`, with zero change to the command literal, `gate_registry_fixture.yaml`, `V404`, or the `30 s` timeout.
   - `CpHitCountRetentionMeasurementJobExecutor` (`ui2/worker-operations/src/main/java/com/securityexpert/nexus/ui2/worker/diagnostic/CpHitCountRetentionMeasurementJobExecutor.java:274-283`) allows attempt 3 only when every recorded prior attempt stored a readable non-`OK` outcome, and refuses attempt 4 (or any attempt after an `OK` or unreadable projection) before opening any SSH session (`CP_RETENTION_MEASUREMENT_ATTEMPTS_USED` / `CP_RETENTION_MEASUREMENT_ALREADY_RECORDED`).
2. **Domain form passed to `-d` by the working `CheckPointPolicyCollector` (operator sets the same form):**
   - The working `CheckPointPolicyCollector` passes the **domain `name`** (not `uid`) to `-d`:
     - `ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/CheckPointPolicyCollector.java:231` reads `String domainUid = required(domain, "uid"), domainName = required(domain, "name");` from `show-domains` (`CheckPointPolicyCollector.java:220`). It uses `domainUid` solely for Overwatch's internal container reference (`ref(request.sourceId(), domainUid)` at `CheckPointPolicyCollector.java:232`) and passes **`domainName`** to `-d` in every domain-scoped `mgmt_cli` command:
       - `ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/CheckPointPolicyCollector.java:243` → `MgmtCliCommands.showLastPublishedSession(domainName)` (`ui2/worker-core/src/main/java/com/securityexpert/nexus/ui2/worker/discovery/cp/MgmtCliCommands.java:18-20`: `"mgmt_cli -r true -d " + quote(domain) + " -f json show-last-published-session"`).
       - `ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/CheckPointPolicyCollector.java:259` (`packagePages` at `CheckPointPolicyCollector.java:379,389`) → `MgmtCliCommands.showPackages(domain, offset, ...)` (`MgmtCliCommands.java:26-30`).
       - `ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/CheckPointPolicyCollector.java:291` (`access` at `CheckPointPolicyCollector.java:683,691`) → `MgmtCliCommands.showAccessRulebase(domain, uid, name, offset)` (`MgmtCliCommands.java:45-49`).
       - `ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/CheckPointPolicyCollector.java:302` → `MgmtCliCommands.showNatRulebase(domainName, name, offset)` (`MgmtCliCommands.java:51-55`).
       - `ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/CheckPointPolicyCollector.java:252,268,436` → `MgmtCliCommands.showPolicyObjects(domain, type, offset)` (`MgmtCliCommands.java:70-75`).
     - Parallel policy collection (`ui2/worker-policy/src/main/java/com/securityexpert/nexus/ui2/worker/policy/CpPolicyParallelCollection.java:262,270,292,328,339,440`) and discovery (`ui2/worker-devices/src/main/java/com/securityexpert/nexus/ui2/worker/discovery/cp/MgmtCliEnumerationAdapter.java:169,188`) likewise pass the domain **`name`** to `-d`.
   - **Operator setting for attempt 3:** Set `UI2_CP_RETENTION_MEASURE_DOMAIN_ID` to the target domain's **`name`** (selecting a domain on the verified MDS whose exact `name` fits `CpHitCountRetentionMeasurement.DOMAIN_ID` = `[0-9A-Za-z-]{8,64}`, `ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/diagnostic/CpHitCountRetentionMeasurement.java:63`) so `show-global-properties` issues `-d '<DOMAIN name>'` in the exact same form as `CheckPointPolicyCollector`.
3. **Operational execution checklist (AIView-compliant, one execution):**
   - Confirm the deployed worker runs both `D20261218-09` (`execInteractiveStreaming`) and this `MAX_ATTEMPTS = 3` build, and verify locally via opaque UUID comparison (`MATCH` / `MISMATCH` only) that the target MDS `devices.credential_reference_id` matches working scheduled `CheckPointPolicyCollector` runs.
   - Arm `UI2_CP_RETENTION_MEASURE_DOMAIN_ID` with the domain **`name`**, run the `cp_hitcount_retention_measurement` job once, and remove `UI2_CP_RETENTION_MEASURE_DOMAIN_ID` (resetting it to empty) immediately after the single measurement records.

---

## 6. Correction 2026-12-22: attempt 3 was armed with the wrong identifier

- Attempt 3 stored `UNKNOWN` / `VENDOR_ERROR`, `answerForm = NOT_JSON`, `textClass = LOGIN`, exit status class `ZERO`, `1080 ms`.
- It was armed with `CpChangedOnlyDomains.TRIAL_DOMAIN`, not with a domain name. That value is Overwatch's own internal domain
  reference (`policy_collection_domain.domain_ref`), **not a vendor uid** and not a name, so the management server could not have
  known it. The operator missed §5, which already required the domain `name`.
- Consequently attempt 3 says nothing about whether `show-global-properties` accepts `-d` with a domain name or uid: both remain
  `UNKNOWN`. The `<DOMAIN uid>` label in §1-§3 describes how the placeholder was read at the time; it does not prove that any
  attempt was given a vendor uid. Which value attempts 1 and 2 were given is not established here (`UNKNOWN`).
- Remedy (PO 2026-12-22, "Addendum 2026-12-22 (fourth attempt)" of the decision record): one more attempt (cap `4`), and a
  UUID-shaped setting value is refused before any session opens, so an internal reference or uid cannot be armed again.

