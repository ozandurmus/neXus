# Root Cause Analysis — Palo Alto API Key Generation Failures and System-Log `AUTH_UNAVAILABLE`

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-16)  
**Trigger:** PO standing rule 2026-12-16 (recurring failure repeating 3+ times for the same cause).  
**Observed symptom (7 days / last 2 days, from task brief):**
- **93** failed jobs (29 in last 2 days) with `palo alto key generation failed` / `palo alto key generation did not return a usable key` (`pan keygen TIMEOUT`, `TRANSPORT_ERROR`, `no usable key after N attempts`) across `pan_inventory_collect`, `pan_device_state_backup`, and `pan_configuration_collect`.
- **56** `pan_system_log_collect` jobs (16 in last 2 days) ending with `partial:AUTH_UNAVAILABLE` (`system_log_run.outcome = 'UNKNOWN'`, `detail.reason = 'AUTH_UNAVAILABLE'`).

---

## 1. Executive Summary

1. **Same authentication path across all four job families (PROVEN from source).**  
   `pan_inventory_collect`, `pan_device_state_backup`, `pan_configuration_collect`, and `pan_system_log_collect` all authenticate through the single shared `PanXmlApiTransport.xmlApiCall(...)` → `PanKeygenRetry.run(...)` → `PanXmlApiTransport.xmlApiCallOnce(...)` path using `device.credentialReferenceId()` resolved via `StoreBackedPanCredentialResolver`. A failure in `type=keygen` on a firewall therefore fails all four job families simultaneously, explaining why `pan_system_log_collect` `partial:AUTH_UNAVAILABLE` tracks the other three job types in lockstep.

2. **Live HOST-A target attribution is `UNKNOWN / NOT_EVALUABLE` from this lane (lane isolation boundary).**  
   Per the lane isolation rules (`AGENTS.md`, PO 2026-11-24 / 2026-12-09), a worker lane has no SSH, DB, or pod-log access to live HOST-A (`tools/delivery/hosta_test_run.py` runs only in `ui2-test` against an ephemeral PostgreSQL sidecar). No device command or keygen was issued, and no live claim is fabricated.  
   *Schedule-cadence arithmetic on the brief's counts (hypothesis to verify on HOST-A, not proof):* `pan_system_log_collect` runs 4×/day (28 runs/7d, 8 runs/2d per firewall): `56 / 28 = 2.0` and `16 / 8 = 2.0`. The other three families total 6 runs/day (4× inventory + 1× configuration + 1× backup = 42 runs/7d, 12 runs/2d per firewall): 2 persistently failing firewalls account for 84 of 93 (7d) and 24 of 29 (2d), leaving ~9 (7d) / ~5 (2d) additional failures (intermittent timeouts, manual runs, or a third intermittently affected target). Section 5 gives the exact bounded, masked (counts/booleans/opaque UUIDs only) HOST-A queries to confirm this in under one minute.

3. **Concrete source-level root causes and amplifiers proven from code, migrations, and gate rows:**
   - **TLS validity check vs ratified TLS-off decision (primary candidate for persistent `TRANSPORT_ERROR`):** Ratified `docs/design/PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md` directs that `PanXmlApiTransport` accept *"Any certificate"*. However, `PanXmlApiTransport.paloAltoDeviceTrustManager()` (`ui2/worker/.../PanXmlApiTransport.java:358-368`, PR #448, pinned by `PanProductionSourceScanTest` and `PanXmlApiTransportTest`) still executes `certificate.checkValidity()` on every certificate in the presented chain. Any firewall with an expired or not-yet-valid self-signed management certificate throws `SSLHandshakeException` (`CertificateExpiredException`), which was caught as `IOException`, retried 3× by `PanKeygenRetry`, and masked into `pan keygen TRANSPORT_ERROR: no usable key after 3 attempt(s)`.
   - **Diagnostic blindness across the keygen failure path (PROVEN, fixed safely inside frozen contracts in this lane):**
     1. `PanXmlApiTransport.xmlApiCallOnce()` returned `"xml api call did not complete: " + e.getMessage()` and `PanKeygenRetry.run()` overwrote all `IOException` causes on exhaustion with `"pan keygen TRANSPORT_ERROR: no usable key after N attempt(s)"` or `"pan keygen TIMEOUT: ..."`, erasing whether the cause was `TLS_CERT_EXPIRED`, `TLS_HANDSHAKE`, `CONNECT_TIMEOUT`, `READ_TIMEOUT`, `CONNECT_REFUSED`, `DNS_UNRESOLVED`, or `NO_ROUTE`.
     2. `ConfigurationCapabilityExecutor.collectPaloAlto()` discarded `XmlApiResult.Failed.reason()` and HTTP/XML error codes completely, always reporting `"palo alto key generation did not return a usable key"`.
     3. `InventoryCapabilityExecutor` and `ConfirmCapabilityExecutor` discarded HTTP status and PAN numeric error codes on explicit rejections (`Completed` without `<key>`, e.g. HTTP 403 / code 403).
     4. `PanSystemLogCollectJobExecutor.apiKey()` silently collapsed credential resolution errors, timeouts, TLS/transport errors, and HTTP 403 rejections into `"partial:AUTH_UNAVAILABLE"` with no structured log line.
   - **Per-job uncached keygen + retry amplification + zero PAN lockout protection:** Every job generates a fresh API key (10 scheduled keygen POSTs/day/firewall; up to 30/day/firewall under 3× `PanKeygenRetry`). There is no API key cache, no PAN credential canary, and no V207 credential-failure alert / early-stop circuit-breaker for Palo Alto.
   - **Backup-specific anomalies:** `PaloAltoBackupExecutor` passes `CONFIG_TIMEOUT = 180s` (6× the 30s gate timeout on `pan_backup_config_show`) to keygen, causing a stalled keygen with 3 retries to hold 1 of `ui2-backup`'s 2 threads and the device's endpoint lease for up to **546 seconds (9m 6s)**. Additionally, `BackupJobExecutor` drops any explicit non-443 port from `endpoint.addressRef()` and passes Check Point's `UI2_CP_BACKUP_CREDENTIAL_REF` (`request.credentialRef()`) into `credentialAlerts.succeeded(...)` when a PAN backup succeeds.

4. **What was implemented in this lane vs stopped for PO decision:**
   - **Implemented (100% inside frozen contracts; zero changes to device commands, gate rows, retries, frequency, or TLS policy):** fixed-token secret-free I/O cause preservation in `PanKeygenRetry` + `PanXmlApiTransport` (in-place line edit, zero line-shift in `PanXmlApiTransport.java`), failure-cause propagation in `ConfigurationCapabilityExecutor` / `InventoryCapabilityExecutor` / `ConfirmCapabilityExecutor`, and sanitized fixed-code `WARNING` logging in `PanSystemLogCollectJobExecutor` (preserving `partial:AUTH_UNAVAILABLE` and `AUTH_UNAVAILABLE` verbatim), backed by reproducing unit tests.
   - **Stopped for PO decision:** all behavioral changes affecting TLS certificate validity, retry predicates, timeouts, API key caching (`session_reuse_rule` gate rows), V207 alert scope, or scheduling (Section 6).

---

## 2. Code Path and Test Map

| Layer | Production Source | Existing Tests |
| --- | --- | --- |
| Shared PAN XML API transport & TLS trust manager | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransport.java` (`xmlApiCall` L112-117, `xmlApiCallOnce` L119-160, `buildClient` L296-305, `paloAltoDeviceTrustManager` L326-375) | `ui2/worker-core/src/test/java/.../xmlapi/PanXmlApiTransportTest.java`, `ui2/worker-devices/src/test/java/.../discovery/pan/PanProductionSourceScanTest.java` |
| Keygen bounded retry & classification | `ui2/worker-core/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanKeygenRetry.java` | `ui2/worker-core/src/test/java/.../xmlapi/PanKeygenRetryTest.java` |
| Trust rule resolver | `ui2/worker-devices/src/main/java/.../discovery/pan/EnvironmentPanTrustRuleResolver.java` (always returns `AcceptAnyValidCertificate`) | `PanXmlApiTransportTest.java` |
| Credential resolution | `ui2/worker-devices/src/main/java/.../discovery/pan/StoreBackedPanCredentialResolver.java` (`SSH_PASSWORD` / `API_PASSWORD`) | `ui2/worker/src/test/java/.../discovery/pan/StoreBackedPanCredentialResolverTest.java` |
| `pan_inventory_collect` | `ui2/worker-devices/src/main/java/.../inventory/InventoryCapabilityExecutor.java` (L98 `READ_TIMEOUT=30s`, L621-645 `collectPaloAlto`) & `InventoryJobExecutor.java` | `InventoryJobExecutorEndToEndTest.java`, `InventoryPanKeygenFailureTest.java` (added) |
| `pan_configuration_collect` | `ui2/worker-configuration/src/main/java/.../configuration/ConfigurationCapabilityExecutor.java` (L66 `IDENTITY_TIMEOUT=30s`, L350-371 `collectPaloAlto`) & `ConfigurationJobExecutor.java` | `ConfigurationJobExecutorEndToEndTest.java`, `ConfigurationPanKeygenFailureTest.java` (added) |
| `pan_device_state_backup` | `ui2/worker-backup/src/main/java/.../backup/pan/PaloAltoBackupExecutor.java` (L33 `CONFIG_TIMEOUT=3m`, L100-130 `executeRecorded`) & `BackupJobExecutor.java` (L363-378, L405-434) | `PaloAltoBackupExecutorTest.java`, `BackupJobExecutorEndToEndTest.java`, `AuthenticationFlagTest.java` |
| `pan_system_log_collect` | `ui2/worker-operations/src/main/java/.../diagnostic/PanSystemLogCollectJobExecutor.java` (L187-220, L532-550 `apiKey`), `ui2/job-engine/.../diagnostic/PanSystemLogCollect.java` (L40 `TIMEOUT_S=30`) | `PanSystemLogCollectJobExecutorTest.java` |
| Claim exclusion & endpoint admission | `ui2/job-engine/src/main/java/.../jobs/lease/ClaimStatementText.java` (L74-82), `ui2/persistence/.../runtime/EndpointAdmissionRepository.java` (L49-54), `ui2/worker-core/.../transport/EndpointRuntime.java` (L122-158), `ui2/app/.../confirm/WorkerClaimLoop.java` | `ClaimIsAtomicNoReadThenWriteTest.java` |
| Schedulers | `NightlyInventoryScheduler.java` (00/06/12/18), `ConfigurationRefreshScheduler.java` (00:00), `BackupScheduler.java` (02:00), `SystemLogCollectionScheduler.java` (00/06/12/18 staggered `hash(device_id) mod 40` min) | Corresponding scheduler unit tests |

---

## 3. Investigation Findings Across All Seven Required Dimensions

### 3.1 Which targets fail repeatedly vs succeed
- **Status:** `UNKNOWN / NOT_EVALUABLE` from this lane (no live HOST-A DB/log access permitted).
- **Evidence established from source + brief counts:** All four failing job families share one transport/auth path (`PanXmlApiTransport` + `PanKeygenRetry` + `StoreBackedPanCredentialResolver`). Because scheduled runs per firewall are fixed (`pan_system_log_collect`: 4/day = 28/7d, 8/2d; `pan_inventory_collect`: 4/day; `pan_configuration_collect`: 1/day; `pan_device_state_backup`: 1/day), the brief's exact counts (56 syslog failures in 7d, 16 in 2d; 93 non-syslog failures in 7d, 29 in 2d) strongly suggest **2 persistently failing firewalls** (28×2 = 56 syslog, 42×2 = 84 non-syslog in 7d; 8×2 = 16 syslog, 12×2 = 24 non-syslog in 2d) plus a smaller number of intermittent failures (~9 in 7d / ~5 in 2d). Live verification via Section 5 SQL Query 1 is required to confirm the exact target UUID counts and failing vs succeeding split.

### 3.2 Keygen lifecycle: per job vs cached/reused
- **PROVEN from source & migrations:** Keygen is **strictly per job — never cached or reused across jobs.**
  - All 12 production call sites of `type=keygen` in `ui2/` invoke `transport.xmlApiCall(..., "keygen", ...)` fresh, hold the returned key only in a local variable/header map for the duration of that job, and discard it on return.
  - Every PAN gate migration explicitly codifies per-run keygen:
    - `V15__inventory_command_gate_entries.sql` (`pan_inventory_*`): `session_reuse_rule = 'the one key-generation session per run'`
    - `V16__device_configuration.sql` (`pan_configuration_*`): `session_reuse_rule = 'the one key-generation session per run'`
    - `V40__backup_gates_df_and_pan_device_state.sql` (`pan_backup_*`): `session_reuse_rule = 'the one key-generation session per run'`
    - `V160__system_log_phase_b.sql` (`pan_syslog_collect_*`): `session_reuse_rule = 'one existing-authentication API key per job; serial per firewall'`
    - `V172__pan_firewall_type_version_identity.sql` (`pan_identity_version`): `session_reuse_rule = 'the one key-generation session per run'`
    - `V237__support_bundle_vendor_gates.sql` (`pan_tsf_*`): `session_reuse_rule = 'one API key per run (the existing keygen); one request at a time'`
  - Scheduled load per enrolled PAN firewall: **10 `type=keygen` POSTs/day** on healthy devices (4 inventory + 4 system-log + 1 configuration + 1 backup), expanding to **up to 30 keygen POSTs/day/firewall** when `PanKeygenRetry` exhausts 3 attempts per job.

### 3.3 Concurrency of keygen requests to the same firewall
- **PROVEN from source:** Per-firewall concurrency is **strictly 1** at two independent layers:
  1. **Job claim exclusion (`ClaimStatementText.java:74-79`):** Under PostgreSQL advisory lock `294611`, a job is claimed only when no other `CLAIMED`/`EXECUTING` non-expired job exists for the same `target_device_id` across all worker pods (`ui2-worker` 10 threads, `ui2-backup` 2 threads, `ui2-policy` 1 thread).
  2. **Endpoint admission exclusion (`EndpointAdmissionRepository.java:49-54`, `EndpointRuntime.java:122-158`, `WorkerClaimLoop.java:407,525-530`):** Every PAN job has `parallelPolicy = false` (only `cp_policy_collect` sets `parallelPolicy = true`). `EndpointAdmissionRepository.acquire()` refuses any second `LEASED`/`QUARANTINED` holder on the same `addr:<host>:<port>` key.
- **Residual concurrency risks:**
  1. **Fleet-wide synchronized wave at `00:00` Europe/Istanbul:** `NightlyInventoryScheduler`, `ConfigurationRefreshScheduler`, and `SystemLogCollectionScheduler` all fire in the `00:00` window. Up to **9** non-failover jobs run concurrently across the fleet (`ClaimStatementText.java:80-82`). If PAN firewalls authenticate API users against a shared central AD/LDAP/RADIUS/TACACS+ server, 9 simultaneous keygen waves (up to 27 attempts under retry) hit that authentication backend together, and each individual firewall receives back-to-back keygen calls (`pan_inventory_collect` → `pan_configuration_collect` → `pan_system_log_collect`) within seconds.
  2. **Port-key mismatch on `pan_device_state_backup` (custom ports only):** `WorkerClaimLoop.java:526-529` preflights `EndpointAddress.key(endpoint.addressRef(), 443)`, whereas `BackupJobExecutor.java:368` constructs `ApiTarget(targetDeviceId, request.connectionTarget().host())`, stripping any explicit port and causing `PanXmlApiTransport` to target port 443 instead of the configured port.

### 3.4 Timeouts vs gate rows
- **`type=keygen` gate status:** `type=keygen` has **no gate row**; per `pan_inventory_collect.yaml:19-23` (C4 §2.3), it is modeled as the `connect` step (`NOT_APPLICABLE`).
- **Comparison against each family's first gated read:**

| Job Family | Keygen Caller Timeout | First Gated Read Timeout (Migration) | `PanKeygenRetry` Worst-Case Wall Time (3 attempts, 2s+4s backoff) | `HttpClient` `connectTimeout` |
| --- | --- | --- | --- | --- |
| `pan_inventory_collect` | `30s` (`READ_TIMEOUT`) | `30s` (`pan_identity_version`, V172; `retry_rule='none'`) | `96s` | Unset (bound by request timeout `30s`) |
| `pan_configuration_collect` | `30s` (`IDENTITY_TIMEOUT`) | `30s` (`pan_identity_version`, V172; `pan_configuration_active`, V16) | `96s` | Unset (`30s`) |
| `pan_system_log_collect` | `30s` (`PanSystemLogCollect.TIMEOUT_S`) | `30s` (`pan_syslog_collect_*`, V160) | `96s` | Unset (`30s`) |
| `pan_device_state_backup` | **`180s` (`CONFIG_TIMEOUT = 3m`)** | `30s` (`pan_backup_config_show`, V40) | **`546s` (9m 6s)** | Unset (`180s`) |

- **Manifest overrides:** None of `NEXUS_PAN_KEYGEN_ATTEMPTS`, `NEXUS_PAN_KEYGEN_BACKOFF_MS`, or `NEXUS_PAN_KEYGEN_MAX_WAIT_MS` are set in `deploy/ui2/*.yaml`; defaults (`3` attempts, `2000ms` initial backoff, `15000ms` max total wait) apply everywhere.
- **Additional transport overhead:** `PanXmlApiTransport.xmlApiCallOnce()` allocates a brand-new `SSLContext` (`new SecureRandom()`) and `HttpClient` (with selector/worker threads, default `HTTP_2` ALPN, no `connectTimeout`) per call and closes it in `finally` (`EndpointRuntime.closeHttpClients()`), performing a full TCP + TLS handshake on every retry attempt and every subsequent XML API call inside the same job.
- **Lease safety:** Job leases are 10 minutes (heartbeated every 200s); endpoint leases are 60s (heartbeated every 10s). A `96s` timeout does not expire either lease, but a `546s` backup keygen stall consumes 1 of `ui2-backup`'s 2 worker threads for ~9 minutes per failing firewall.

### 3.5 TLS-off setting (ratified decision vs implemented trust manager)
- **Ratified PO decision (`docs/design/PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md`):**
  > *"`PanXmlApiTransport`'s trust manager stops verifying the presented certificate's chain and stops consulting `management_endpoint_pan_cert_trust` or any pinned-fingerprint value. **Any certificate is accepted.**"*
- **Actual implementation (`PanXmlApiTransport.java:296-375`, PR #448 commit `75e76726a5`):**
  - Chain trust and hostname verification (`setEndpointIdentificationAlgorithm("")`) are disabled, and `EnvironmentPanTrustRuleResolver` returns `AcceptAnyValidCertificate`.
  - **HOWEVER**, `paloAltoDeviceTrustManager().verify(chain)` (L358-368) **enforces `certificate.checkValidity()` on every certificate in the presented chain.**
  - This check is explicitly pinned by two tests: `PanXmlApiTransportTest.expiredCertificateIsRejected()` and `PanProductionSourceScanTest.tlsProductionSourceUsesValidityOnlyAndNoEnrollmentOrPin()`.
  - `deploy/ui2/52-worker-deployment.yaml:162`, `53-backup-deployment.yaml:118`, and `57-policy-deployment.yaml:136` still pass the inert `PAN_DISCOVERY_TRUST_PINNED_FINGERPRINT_SHA256` variable (confirmed unused in code).
- **Failure mechanism when a firewall presents an expired or not-yet-valid certificate (or chain):**
  1. `certificate.checkValidity()` throws `CertificateExpiredException` / `CertificateNotYetValidException` inside the TLS handshake → `SSLHandshakeException` (an `IOException`).
  2. `PanXmlApiTransport.xmlApiCallOnce()` catches `IOException` and returns `XmlApiResult.Failed("xml api call did not complete: ...")`.
  3. `PanKeygenRetry.run()` treats any reason starting with `"xml api call did not complete"` as retryable → retries 3× (uselessly against a permanent certificate error) → classifies it as `Reason.TRANSPORT_ERROR` → previously discarded the exception cause and returned only `"pan keygen TRANSPORT_ERROR: no usable key after 3 attempt(s)"`.
- **Plain `http://` check (M-07, PO 2026-12-15, commit `54817bf6f3`):** Targets whose `address_ref` starts with `http://` are refused immediately before TLS/retry with `PLAIN_HTTP_REFUSED` (never retried, never producing `"after N attempts"`).

### 3.6 Credential reference per target
- **PROVEN from source:**
  - All four job types resolve the device's own `devices.credential_reference_id` via `StoreBackedPanCredentialResolver` (accepting `SSH_PASSWORD` or `API_PASSWORD` kinds from `credentials` via `credential_references`).
  - Live per-target credential sharing / null / kind distribution on HOST-A is `UNKNOWN / NOT_EVALUABLE` from this lane (verify via Section 5 SQL Query 2).
  - **Secondary defects found in `BackupJobExecutor` (`ui2/worker-backup/.../BackupJobExecutor.java`):**
    1. `WorkerClaimLoop.java:925-934` routes `pan_device_state_backup` through the Check Point backup branch, passing `UI2_CP_BACKUP_CREDENTIAL_REF` in `BackupRequest.credentialRef()` and `portOf(addressRef)` (defaulting to SSH port `22`).
    2. `BackupJobExecutor.java:366` overrides the credential with `device.credentialReferenceId()` for PAN execution, **but** line 408 calls `credentialAlerts.succeeded(request.credentialRef())` on PAN completion — passing Check Point's backup credential ref and risking falsely closing an open Check Point backup credential alert.
    3. `BackupJobExecutor.java:377` returns `new BackupResult.ConnectFailed(errorMessage)` with `authentication = false`, so PAN authentication failures never trigger V207 alerts or holds.

### 3.7 Firewall-side lockout possibility
- **Assessment: MODERATE-TO-HIGH risk if credentials drift/rotate or external auth throttles; exact live occurrence `UNKNOWN` without HOST-A logs/DB.**
  - On explicit credential rejection (HTTP 403 / PAN XML `status="error"`), `PanKeygenRetry.classify()` returns `null` (does **not** retry within one job — 1 attempt per job).
  - However, across scheduled jobs, **every failing firewall still receives 10 failed login attempts per day** (4 inventory + 4 system-log + 1 config + 1 backup), and if multiple firewalls share one central AD/LDAP/RADIUS account, a bad/rotated password generates `10 × N_firewalls` failed logins/day with **zero circuit-breaker or early-stop** (V207 `CredentialFailureReporter` and `CredentialCanaryJobExecutor` cover Check Point only).
  - *Vendor semantics note (`AGENTS.md` Vendor Semantics Law):* Whether repeated `type=keygen` calls for the same PAN admin user trigger external LDAP/RADIUS binds on every call or interact with PAN-OS API key lifetime/lockout policies depends on each firewall's Authentication Profile and Management Profile configuration — marked `UNKNOWN` until corroborated on the live environment / PAN-OS admin settings.

---

## 4. Contract-Safe Diagnostic Fix Implemented in This Lane

Per task item 3 (*"If the fix stays inside frozen contracts and changes no device command, retry or frequency, implement it with a test that reproduces the failure first; otherwise write options with gate/contract impact and stop"*), the following strictly contract-safe observability defects were fixed without altering any device command, gate row, retry policy, frequency, or TLS trust rule:

1. **Fixed-token, secret-free transport failure classification (`PanKeygenRetry.java` + 1-line in-place edit in `PanXmlApiTransport.java:153`):**
   - `PanKeygenRetry.ioFailureReason(IOException)` maps the exception chain to fixed, hostname-free, secret-free tokens (`TLS_CERT_EXPIRED`, `TLS_CERT_NOT_YET_VALID`, `TLS_HANDSHAKE`, `CONNECT_TIMEOUT`, `READ_TIMEOUT`, `CONNECT_REFUSED`, `DNS_UNRESOLVED`, `NO_ROUTE`, `CONNECTION_RESET`, `IO_ERROR`), keeping the `"xml api call did not complete: "` prefix and `"timed out"` substring so retry classification and counts are unchanged.
   - `PanKeygenRetry.run(...)` preserves the token in the final failure reason: e.g. `pan keygen TRANSPORT_ERROR [TLS_CERT_EXPIRED]: no usable key after 3 attempt(s)` or `pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)`.
   - Zero line-number shift in `PanXmlApiTransport.java` (preserves `security/baseline.yaml` semgrep pin).
2. **Unified keygen failure reporting (`ConfigurationCapabilityExecutor`, `InventoryCapabilityExecutor`, `ConfirmCapabilityExecutor`):**
   - All three now use `PanKeygenRetry.describeKeygenFailure(keyResult)`, preserving `Failed.reason()` (fixing `ConfigurationCapabilityExecutor` completely swallowing it) and extracting only safe HTTP status + numeric PAN error code (never raw `<msg>` text, usernames, or keys) on explicit `Completed` rejections.
   - `OverviewService.reasonKey(...)` continues to group these cleanly under `connect_failed: palo alto key generation failed`.
3. **Sanitized fixed-code auth-failure logging in `PanSystemLogCollectJobExecutor`:**
   - Keeps `finalReason = "partial:AUTH_UNAVAILABLE"` and `system_log_run.detail.reason = "AUTH_UNAVAILABLE"` unchanged (frozen `DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md` §9).
   - Emits one `WARNING` log `[PAN_SYSLOG_AUTH] device=<opaque-uuid> cause=<FIXED_TOKEN>` (`CREDENTIAL_UNRESOLVABLE`, `TRANSPORT_ERROR_TLS_CERT_EXPIRED`, `TIMEOUT_CONNECT_TIMEOUT`, `HTTP_403_CODE_403`, etc.) with zero device text, hostnames, IPs, usernames, or keys.

---

## 5. Bounded Live Verification Queries for HOST-A (PO / Operator Seat)

Run on HOST-A with **AIView mentality** (opaque UUIDs, counts, booleans, and fixed tokens only — never select hostnames, IP addresses, serials, usernames, or raw XML). No device command is issued.

### Query 1 — Per-target opaque UUID breakdown (7d and 2d, failing vs succeeding across all 4 PAN job types)
```sql
SELECT j.target_device_id AS device_uuid,
       j.job_type,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.state = 'COMPLETED') AS ok_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.state = 'FAILED') AS fail_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '2 days' AND j.state = 'COMPLETED') AS ok_2d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '2 days' AND j.state = 'FAILED') AS fail_2d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.terminal_reason LIKE '%TIMEOUT%') AS timeout_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.terminal_reason LIKE '%TRANSPORT_ERROR%') AS transport_err_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.terminal_reason LIKE '%AUTH_UNAVAILABLE%') AS auth_unavail_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.terminal_reason LIKE '%did not return a usable key%') AS no_key_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.terminal_reason LIKE '%code 403%' OR j.terminal_reason LIKE '%HTTP 403%') AS http403_7d
FROM jobs j
WHERE j.job_type IN ('pan_inventory_collect', 'pan_device_state_backup', 'pan_configuration_collect', 'pan_system_log_collect')
  AND j.finished_at >= now() - interval '7 days'
GROUP BY j.target_device_id, j.job_type
HAVING count(*) FILTER (WHERE j.state = 'FAILED') > 0
ORDER BY fail_7d DESC, j.target_device_id, j.job_type;
```

### Query 2 — Credential reference sharing, endpoint scheme/port flags, and enrollment state (booleans & opaque UUIDs only)
```sql
SELECT d.device_id AS device_uuid,
       d.role,
       d.enrollment_state,
       d.disabled,
       d.credential_reference_id AS cred_ref_uuid,
       (d.credential_reference_id IS NOT NULL AND length(trim(d.credential_reference_id)) > 0) AS has_cred_ref,
       c.kind AS cred_kind,
       e.transport_kind,
       (e.address_ref ~* '^http://') AS has_plain_http,
       (e.address_ref ~ ':[0-9]+$') AS has_explicit_port
FROM devices d
LEFT JOIN management_endpoints e ON e.device_id = d.device_id
LEFT JOIN credential_references cr ON cr.reference_id = d.credential_reference_id
LEFT JOIN credentials c ON c.credential_id = cr.backend_pointer
WHERE d.vendor_hint = 'palo_alto'
ORDER BY d.device_id;
```

### Query 3 — Exact `IOException` class counts in `ui2-worker` and `ui2-backup` pod logs (no raw addresses/hosts printed)
```bash
# Count exception classes logged by PanXmlApiTransport (masks any host/IP before display):
for dep in deployment/ui2-worker deployment/ui2-backup; do
  echo "=== $dep ==="
  kubectl -n ui2 logs "$dep" --since=48h \
    | grep -E "xml api call IOException|CertificateExpired|CertificateNotYetValid|SSLHandshake|HttpConnectTimeout|HttpTimeout|ConnectException|NoRouteToHost|UnknownHost|\[PAN_SYSLOG_AUTH\]" \
    | sed -E 's/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/<IP>/g' \
    | grep -oE "(CertificateExpiredException|CertificateNotYetValidException|SSLHandshakeException|HttpConnectTimeoutException|HttpTimeoutException|ConnectException|NoRouteToHostException|UnknownHostException|SocketTimeoutException|SocketException|\[PAN_SYSLOG_AUTH\][^[:space:]]* cause=[A-Z0-9_]+)" \
    | sort | uniq -c | sort -rn
done
```

---

## 6. Fix Options (With Gate, Contract, and Security Impact)

Choose the option(s) matching what Section 5 confirms on HOST-A:

| Option | Target Failure Mode | Change Summary | Gate / Contract / Security Impact |
| --- | --- | --- | --- |
| **Option A1 (Operational — Recommended if `TLS_CERT_EXPIRED`)** | Expired PAN management TLS certificate(s) on specific firewall(s) | Renew the management WebUI certificate on the affected Palo Alto firewall(s). Keep `certificate.checkValidity()` enforced in `PanXmlApiTransport`. | **Zero** code, gate, contract, or security-posture change. |
| **Option A2 (Code — TLS validity bypass)** | Expired PAN management cert(s) that cannot be renewed promptly | Remove `certificate.checkValidity()` from `PanXmlApiTransport.paloAltoDeviceTrustManager()` so expired self-signed certs are accepted as written in `PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md` (*"Any certificate is accepted"*). | **Security boundary change:** requires explicit PO ratification amending PR #448, plus updating `PanXmlApiTransportTest` and `PanProductionSourceScanTest`. No device command or gate row changes. |
| **Option B (Transport retry & timeout hygiene)** | Persistent `TRANSPORT_ERROR` retry waste, 9-minute backup thread stalls, or custom-port PAN backups | (1) Do not retry non-transient `TLS_CERT_EXPIRED` / `TLS_CERT_NOT_YET_VALID` / `CONNECT_REFUSED` / `DNS_UNRESOLVED` in `PanKeygenRetry`; (2) align `PaloAltoBackupExecutor` keygen timeout from `180s` → `30s`; (3) add `.connectTimeout(Duration.ofSeconds(15))` to `PanXmlApiTransport.buildClient()` (matching `HttpsDeviceClient`); (4) preserve `endpoint.addressRef()` port in `BackupJobExecutor`. | **Changes retry predicate & backup keygen timeout** (requires PO approval; no gate row or device command changes). |
| **Option C (Bounded in-memory API key cache)** | High keygen volume (10–30 POSTs/day/firewall) or external AD/LDAP/RADIUS rate-limiting/lockout under `00:00` bursts | Cache each device's in-memory API key inside the worker process for a bounded TTL (e.g. 15–60 min, invalidated on HTTP 403 / `code 403`, never persisted to DB/disk). | **Contract & gate impact:** requires amending `session_reuse_rule` across PAN gate rows (`V15`, `V16`, `V40`, `V160`, `V172`, `V237` — currently `'one key-generation session per run'`) and updating key-disposal contract T-1 (in-memory lifetime beyond one job). Requires PO decision + migration. |
| **Option D (PAN credential failure alert & early-stop + `BackupJobExecutor` alert fix)** | Bad/rotated PAN credential hammering firewalls 10×/day/device (lockout risk) + PAN backups falsely closing Check Point V207 alerts | (1) Fix `BackupJobExecutor.java:408` so PAN backup completion never passes Check Point's `UI2_CP_BACKUP_CREDENTIAL_REF` to `credentialAlerts.succeeded(...)`; (2) optionally extend V207 `CredentialFailureReporter` early-stop / alerting to Palo Alto HTTP 403 / `code 403` rejections. | Part (1) is a pure bug fix (no gate change). Part (2) changes scheduled admission hold behavior for PAN and requires PO approval. |
| **Option E (Schedule stagger)** | Transient `TIMEOUT`s clustered at `00:00` Istanbul when inventory, configuration, and system-log waves collide on shared auth servers | Offset `ConfigurationRefreshScheduler` (e.g., to `00:20` or `03:00`) away from the `00:00` inventory + system-log burst. | **Scheduling/window policy change:** requires PO approval (`CURRENT_STATE.md` shared 00/06/12/18 windows). |

---

## 7. PO Decisions Needed

1. **Live HOST-A confirmation (Section 5):** Please run Queries 1–3 on HOST-A and share the sanitized counts/opaque UUIDs so we know whether the dominant live failure class is `TLS_CERT_EXPIRED`, `CONNECT_TIMEOUT` / `READ_TIMEOUT`, `CONNECT_REFUSED`, or `HTTP 403` (and how many distinct target UUIDs are failing vs succeeding).
2. **If `TLS_CERT_EXPIRED` is confirmed:** Do you prefer **Option A1** (renew the firewall management cert(s) operationally, keeping validity enforcement) or **Option A2** (accept expired PAN management certs per the literal wording of `PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md`)?
3. **Transport & backup hardening:** Do you authorize **Option B** (stop retrying non-transient TLS/refused/DNS errors in `PanKeygenRetry`, align `PaloAltoBackupExecutor` keygen timeout `180s → 30s`, add `15s` connect timeout, preserve custom port in `BackupJobExecutor`) and **Option D(1)** (stop PAN backups from calling `credentialAlerts.succeeded` on Check Point's backup credential ref)?
4. **Keygen reuse / lockout protection (only if auth-server load or credential lockout is observed):** Do you want a follow-up contract lane for **Option C** (bounded in-memory API key reuse) and/or **Option D(2)** (V207 PAN auth-failure circuit-breaker)?
