# Root Cause Analysis — Recurring `pan_inventory_collect` Keygen `TIMEOUT [CONNECT_TIMEOUT]` (Signature `383d47de39bb`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-17). Movement type: `ROOT_CAUSE`.  
**Trigger:** PO standing rule 2026-12-16 (recurring failure repeating 3 or more times for the same cause).  
**Normalised signature:** `job:pan_inventory_collect|connect_failed: palo alto key generation failed: pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after <N> attempt(s) (after <N>ms)`  
**Occurrences:** 4 (jobs: last 7 days; logs: last 24 h), detected 2026-12-17 18:02 (+03:00).

---

## 1. Executive Summary

1. **Direct continuation of the 2026-12-16 PAN keygen investigation — with a decisive new signal (PROVEN from source and commit history).**  
   Deploy `D20261217-10 #1109` (commit `927f6a7e02`, 2026-12-17 08:54 +03:00, from `docs/design/ROOT_CAUSE_ROOTCAUSE_PAN_KEYGEN_AUTH_UNAVAILABLE_2026_12_16.md`) shipped fixed-token `IOException` cause reporting in `PanKeygenRetry.ioFailureReason(IOException)`. Before that deploy, all transport timeouts were collapsed to `pan keygen TIMEOUT: no usable key after 3 attempt(s)`. Within ~9 hours of that deploy — spanning two scheduled `pan_inventory_collect` windows (`12:00` and `18:00` Europe/Istanbul) — **4** `pan_inventory_collect` jobs failed with the newly exposed **`TIMEOUT [CONNECT_TIMEOUT]`** token, crossing the >=3 recurring-failure threshold right after the `18:00` slot (~`18:01:36`).

2. **What `[CONNECT_TIMEOUT]` proves — and what it rules out (PROVEN from `PanXmlApiTransport`, `PanKeygenRetry`, and JDK 21 `ResponseTimerEvent`).**  
   `PanXmlApiTransport.buildClient()` creates a `java.net.http.HttpClient` with **no explicit `.connectTimeout(...)`** and default **`HttpClient.Version.HTTP_2`**; `xmlApiCallOnce()` sets only `HttpRequest.Builder.timeout(READ_TIMEOUT)` (`30s`). In OpenJDK 21 (`jdk.internal.net.http.ResponseTimerEvent.handle()`), when that 30-second timer expires, the runtime throws `HttpConnectTimeoutException("HTTP connect timed out")` (`CONNECT_TIMEOUT`) **if and only if** `exchange.exchImpl == null || !exchImpl.connection().connected()`. Because `exchImpl` is assigned only after DNS resolution, the TCP 3-way handshake, and TLS/ALPN negotiation complete, **`TIMEOUT [CONNECT_TIMEOUT]` proves that across all 3 consecutive attempts (~96 seconds total: 3 × 30s + 2s + 4s backoff), the worker never established a usable HTTPS connection to the target Palo Alto endpoint(s).**  
   This **rules out** for these 4 failures:
   - Expired or invalid TLS certificates (which fail immediately in `paloAltoDeviceTrustManager()` as `TRANSPORT_ERROR [TLS_CERT_EXPIRED]` / `[TLS_CERT_NOT_YET_VALID]` / `[TLS_HANDSHAKE]`),
   - Bad credentials or PAN-OS auth rejection (which return immediately on attempt 1 as `HTTP 403 code 403` / `code 19`, never retried),
   - Slow PAN-OS `type=keygen` / LDAP / RADIUS processing after TLS connect (which throws `HttpTimeoutException` → `TIMEOUT [READ_TIMEOUT]`),
   - Closed TCP port / TCP RST (`TRANSPORT_ERROR [CONNECT_REFUSED]`),
   - Immediate DNS failure (`DNS_UNRESOLVED`) or ICMP unreachable (`NO_ROUTE`),
   - Plain `http://` misconfiguration (`PLAIN_HTTP_REFUSED`, refused before any socket call),
   - Kubernetes egress `NetworkPolicy` blocking `ui2-worker` (`deploy/ui2/46-database-networkpolicy.yaml` is `Ingress`-only on the database pod; no egress policy selects `ui2-worker`).

3. **Why no code change was implemented in this lane (per Task Rule 3).**  
   - The contract-safe diagnostic observability fix already landed in commit `927f6a7e02` and is what produced `[CONNECT_TIMEOUT]`.
   - No bug in `WorkerClaimLoop`, `InventoryCapabilityExecutor`, `InventoryJobExecutor`, or `PanXmlApiTransport.resolveUri()` corrupts `pan_inventory_collect` targets or misclassifies other exceptions as `CONNECT_TIMEOUT`.
   - The primary candidate cause is **network/ACL/target unreachability** on specific enrolled Palo Alto endpoint(s) (most commonly PAN-OS Management Interface **Permitted IP Addresses** silently dropping TCP/443 SYN from HOST-A, an intermediate firewall/ACL silent drop, routing blackhole, or an offline/stale target), with **TLS/ALPN handshake stall under default `HTTP_2`** and **stalled DNS resolution** as secondary candidates.
   - Live HOST-A DB and pod-log verification is **`UNKNOWN / NOT_EVALUABLE`** from this isolated worker lane (per `AGENTS.md` and PO 2026-11-24 / 2026-12-09, `tools/delivery/hosta_test_run.py` against `ui2-test` is the only HOST-A access a lane has).
   - Every code-side mitigation (stopping retries on `CONNECT_TIMEOUT`, adding `.connectTimeout(...)`, forcing `HTTP_1_1`, aligning backup keygen timeout `180s -> 30s`, or auto-pausing persistently unreachable endpoints) changes retry policy, transport protocol/timeout, or scheduled admission and therefore requires PO approval after live HOST-A attribution.

---

## 2. Code Path, Migrations, Gate Rows, and Tests

### 2.1 End-to-End Code Path Producing the Signature

| Step | Component | Source Location | Exact Behavior |
| --- | --- | --- | --- |
| 1. Schedule / admission | `NightlyInventoryScheduler` & `InventoryCollectService` | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/device/inventory/NightlyInventoryScheduler.java:27-32`, `InventoryCollectService.java:44,131-140`, `JobWindowPolicy.java:18-19` | Fires at `00:00, 06:00, 12:00, 18:00` `Europe/Istanbul` (`0 0 0,6,12,18 * * *`), admitting `pan_inventory_collect` for every `ENROLLED` Palo Alto `gateway` and `management_server`. |
| 2. Claim & endpoint admission | `ClaimStatementText` & `WorkerClaimLoop` | `ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/lease/ClaimStatementText.java:74-95`, `ui2/app/src/main/java/com/securityexpert/nexus/ui2/worker/confirm/WorkerClaimLoop.java:540-545,919-926,1033-1035` | Enforces max 1 active job per `target_device_id` and max 9 non-failover fleet jobs; preflights `EndpointAddress.key(endpoint.addressRef(), 443)` via `EndpointRuntime`; builds `InventoryRequest.paloAlto(new ApiTarget(endpointId, addressRef), credentialRef)` (preserving any explicit port or `https://` scheme). |
| 3. Keygen call | `InventoryCapabilityExecutor.collectPaloAlto` | `ui2/worker-devices/src/main/java/com/securityexpert/nexus/ui2/worker/inventory/InventoryCapabilityExecutor.java:98,621-642` | Resolves credential via `StoreBackedPanCredentialResolver`, calls `transport.xmlApiCall(target, new XmlApiSpec("POST", "keygen", ...), READ_TIMEOUT)` with `READ_TIMEOUT = Duration.ofSeconds(30)`. |
| 4. Bounded keygen retry | `PanXmlApiTransport.xmlApiCall` & `PanKeygenRetry.run` | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransport.java:59,112-117`, `ui2/worker-core/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanKeygenRetry.java:50-61,195-220` | `Policy.fromEnvironment()` defaults (`NEXUS_PAN_KEYGEN_*` unset in `deploy/ui2/52-worker-deployment.yaml`): `maxAttempts = 3`, `initialBackoff = 2s`, `maxTotalWait = 15s` (sleeps `2s`, then `4s`). Retries every `XmlApiResult.Failed` starting with `"xml api call did not complete"`. |
| 5. Single HTTPS attempt | `PanXmlApiTransport.xmlApiCallOnce` & `buildClient` | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransport.java:90-99,119-160,296-305` | Resolves `https://<base>/api/`; creates a fresh `SSLContext("TLS")` and `HttpClient` per attempt (**no `.connectTimeout(...)`**, default **`HttpClient.Version.HTTP_2`**); sends `POST /api/` with `HttpRequest.Builder.timeout(30s)`. |
| 6. Timeout exception & classification | JDK 21 `ResponseTimerEvent` → `PanKeygenRetry.ioFailureReason` | JDK 21 `jdk.internal.net.http.ResponseTimerEvent.handle()` / `ExchangeImpl.get()`; `PanKeygenRetry.java:92-130,217-220` | After `30s` with `exchImpl == null \|\| !connection.connected()`, JDK 21 throws `HttpConnectTimeoutException("HTTP connect timed out")` (wrapping `ConnectException`). `ioFailureReason()` returns `"xml api call did not complete: connect timed out (CONNECT_TIMEOUT)"`. After 3 attempts (~96s), `run()` returns `"pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)"`. |
| 7. Terminal job reason | `InventoryCapabilityExecutor` → `InventoryJobExecutor` | `InventoryCapabilityExecutor.java:639-642`, `InventoryJobExecutor.java:166-175,283` | `describeKeygenFailure()` prepends `"palo alto key generation failed: "`; `InventoryJobExecutor.describeFailure()` prepends `"connect_failed: "` and appends `" (after " + elapsed + "ms)"`, writing `jobs.terminal_reason` and transitioning `EXECUTING -> FAILED`. |

### 2.2 Capability Spec, Migrations, and Gate Rows

- **Capability spec (`ui2/capability-registry/src/main/resources/capabilities/pan_inventory_collect.yaml:19-45`):**
  - `type=keygen` is modeled as the `connect` step (`NOT_APPLICABLE`, no gate row, C4 §2.3).
  - First gated read: `pan_identity_version` (`type=version`, `V172__pan_firewall_type_version_identity.sql`), `timeout_s = 30`, `retry_rule = 'none'`, `session_reuse_rule = 'the one key-generation session per run'`.
  - Subsequent inventory reads (`V15__inventory_command_gate_entries.sql`): `pan_inventory_show_ha_state`, `pan_inventory_show_interface_all`, `pan_inventory_show_routing_route` — all `timeout_s = 30`, `retry_rule = 'none'`, `session_reuse_rule = 'the one key-generation session per run'`.
  - None of these gated commands are ever sent when keygen fails with `CONNECT_TIMEOUT`.
- **Deployment manifests (`deploy/ui2/52-worker-deployment.yaml`, `46-database-networkpolicy.yaml`):**
  - No `NEXUS_PAN_KEYGEN_ATTEMPTS`, `NEXUS_PAN_KEYGEN_BACKOFF_MS`, or `NEXUS_PAN_KEYGEN_MAX_WAIT_MS` overrides are configured; defaults (`3` attempts, `2s/4s` backoff) run in production.
  - No Kubernetes `NetworkPolicy` restricts egress from `ui2-worker` (`46-database-networkpolicy.yaml` is `Ingress`-only on `app.kubernetes.io/component: database`).
- **Security baseline pin (`security/baseline.yaml:594-600`):**
  - Semgrep rule `weak-ssl-context` pins `PanXmlApiTransport.java`; any future edit to `PanXmlApiTransport.java` must keep that baseline alignment in mind.

### 2.3 Existing Tests Covering This Path

- `ui2/worker-core/src/test/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanKeygenRetryTest.java` — verifies `HttpConnectTimeoutException` → `CONNECT_TIMEOUT`, 3-attempt exhaustion → `"pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)"`, and `safeLogCode()` → `"TIMEOUT_CONNECT_TIMEOUT"` (lines 121-122, 146-153).
- `ui2/worker-devices/src/test/java/com/securityexpert/nexus/ui2/worker/inventory/InventoryPanKeygenFailureTest.java` — verifies `InventoryCapabilityExecutor` preserves `"palo alto key generation failed: pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)"` (lines 41-51).
- `ui2/worker-core/src/test/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransportTest.java` — verifies plain `http://` refusal, trust resolution, and X.509 validity checks.
- `ui2/worker-devices/src/test/java/com/securityexpert/nexus/ui2/worker/discovery/pan/PanProductionSourceScanTest.java` — static-scan invariants on `PanXmlApiTransport.java` and `PanKeygenRetry.java`.
- `ui2/worker-devices/src/test/java/com/securityexpert/nexus/ui2/worker/inventory/InventoryJobExecutorEndToEndTest.java` — end-to-end `InventoryJobExecutor` failure wrapping (`connect_failed: ... (after <N>ms)`).

---

## 3. Root Cause Analysis: What Is Proven vs What Stays `UNKNOWN`

### 3.1 Proven Facts

1. **Exact mechanism of `TIMEOUT [CONNECT_TIMEOUT]`:** Every failing attempt spent the full `30s` `READ_TIMEOUT` without JDK 21's `HttpClient` reaching `exchange.exchImpl != null && exchImpl.connection().connected()`. Because `PanXmlApiTransport.buildClient()` leaves `.connectTimeout(...)` unset and uses default `HTTP_2`, `ResponseTimerEvent` throws `HttpConnectTimeoutException` whenever **DNS resolution**, **TCP 3-way handshake**, or **TLS/ALPN handshake** fails to finish within 30 seconds.
2. **Why `pan_inventory_collect` specifically tripped the detector at 18:02 on 2026-12-17:**
   - Commit `927f6a7e02` deployed the `[CONNECT_TIMEOUT]` token at `2026-12-17 08:54 +03:00`.
   - Between `08:54` and `18:02`, `pan_inventory_collect` ran at two scheduled slots (`12:00` and `18:00` Istanbul); a 3-attempt connect timeout finishes ~96s after slot start (`~12:01:36` and `~18:01:36`), immediately preceding the `18:02` detection.
   - `pan_configuration_collect` (`00:00`) and `pan_device_state_backup` (`02:00`) had not yet run under the new code by `18:02`. `pan_system_log_collect` ran at `12:00` and `18:00`, but records `partial:AUTH_UNAVAILABLE` in `jobs.terminal_reason` (logging `cause=TIMEOUT_CONNECT_TIMEOUT` only to pod logs).
3. **Code-side amplifier (proven from source):**
   - `PanXmlApiTransport.buildClient()` omits `.connectTimeout(...)` (contrast `HttpsDeviceClient.java:138`, which sets `.connectTimeout(Duration.ofSeconds(15))`).
   - `PanKeygenRetry` retries `CONNECT_TIMEOUT` 3× with `2s + 4s` backoff, holding a `ui2-worker` thread and the device's endpoint lease for **~96s** per unreachable `pan_inventory_collect` job — and when `pan_device_state_backup` (`CONFIG_TIMEOUT = 180s`) hits the same unreachable target(s) at `02:00`, it will stall 1 of `ui2-backup`'s 2 threads for **~546s (9m 6s)** per device.
   - Because `buildClient()` leaves `.connectTimeout(...)` unset and uses `HTTP_2`, JDK 21 produces the same `HttpConnectTimeoutException` for both a **TCP SYN drop** and a **TLS/ALPN handshake stall**, so logs alone cannot split those two sub-causes without a live TCP/TLS check on HOST-A.

### 3.2 Ranked Candidate Causes

| Rank | Candidate Cause | Mechanism | How Live HOST-A Evidence Distinguishes It |
| --- | --- | --- | --- |
| **1 (Primary)** | **Network / ACL / PAN Permitted-IP silent drop or offline target** | TCP SYN from `ui2-worker` to `<target>:443` (or configured port) receives no SYN-ACK and no RST/ICMP unreachable for 30s × 3 attempts. Typical on PAN-OS when Management Interface **Permitted IP Addresses** omits HOST-A's source IP, an intermediate firewall silently drops TCP/443, return routing is asymmetric, or the enrolled device is powered off / decommissioned / has a stale `address_ref`. | Same opaque `target_device_id`(s) fail 100% of `pan_inventory_collect`, `pan_configuration_collect`, `pan_device_state_backup`, and `pan_system_log_collect` (`cause=TIMEOUT_CONNECT_TIMEOUT`), have `ok_7d = 0` (or failed continuously since a network/device change), and a TCP connect check from HOST-A times out at SYN. |
| **2 (Secondary)** | **TLS handshake / HTTP/2 ALPN stall on overloaded PAN-OS management web server or middlebox** | TCP SYN-ACK completes, but PAN-OS `appweb`/`nginx` or a middlebox stalls during TLS ServerHello / HTTP/2 ALPN negotiation for >=30s before `ExchangeImpl` is created, causing JDK 21 `ResponseTimerEvent` to throw `HttpConnectTimeoutException`. | Target(s) have a mix of `COMPLETED` and `CONNECT_TIMEOUT` runs, OR TCP SYN-ACK succeeds immediately from HOST-A while TLS ClientHello with `h2` ALPN hangs (whereas `http/1.1` succeeds). |
| **3 (Secondary)** | **Stalled DNS resolution for a hostname `address_ref`** | If an affected endpoint stores a hostname rather than an IP address and DNS times out for >=30s (no immediate NXDOMAIN), `ResponseTimerEvent` throws `HttpConnectTimeoutException`. | Query 2 shows `is_ip_literal = false` on the failing device UUID(s). |

### 3.3 What Stays `UNKNOWN` (Lane Isolation Boundary)

This lane operates under strict lane isolation (`AGENTS.md`, PO 2026-11-24 / 2026-12-09): its only HOST-A tool is `tools/delivery/hosta_test_run.py` against an ephemeral `ui2-test` PostgreSQL sidecar. No live HOST-A database query, pod log read, or network probe was executed. Consequently, the following remain **`UNKNOWN / NOT_EVALUABLE`** until verified on HOST-A:

1. **Distinct failing device count and continuity:** Whether the 4 occurrences are **2 devices × 2 slots (`12:00` + `18:00`)** — which would directly match the 2 persistently failing devices hypothesized from the `56/28 = 2.0` ratio in `ROOT_CAUSE_ROOTCAUSE_PAN_KEYGEN_AUTH_UNAVAILABLE_2026_12_16.md` — vs 1 device with manual retries, vs 4 different devices failing intermittently.
2. **Historical reachability:** Whether the affected device UUID(s) have **ever** completed a `pan_inventory_collect` / `device_confirm_palo_alto` job, or began failing after a specific timestamp/change.
3. **Cross-family correlation:** Whether `pan_system_log_collect` logged `[PAN_SYSLOG_AUTH] device=<uuid> cause=TIMEOUT_CONNECT_TIMEOUT` for the exact same UUID(s) in the same windows.
4. **Endpoint metadata flags:** Whether the failing UUID(s) use IP literals vs hostnames, custom ports vs default 443, `gateway` vs `management_server` (Panorama) role, and whether they are active or decommissioned in operations.
5. **TCP SYN vs TLS/ALPN split:** Whether the 30s hang occurs before TCP SYN-ACK (Cause 1) or during TLS/ALPN after TCP SYN-ACK (Cause 2).

---

## 4. Bounded, Masked HOST-A Verification Checks (Read-Only, AIView Mentality)

Run on HOST-A returning **only opaque UUIDs, counts, booleans, timestamps, and fixed tokens** (never hostnames, IPs, serials, usernames, or raw XML). No device command is issued by SQL/log checks.

### Check 1 — Per-target UUID breakdown for `[CONNECT_TIMEOUT]` and 7-day history across PAN job families
```sql
SELECT j.target_device_id AS device_uuid,
       j.job_type,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '24 hours'
                          AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%') AS conn_timeout_24h,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.state = 'COMPLETED') AS ok_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.state = 'FAILED') AS fail_7d,
       max(j.finished_at) FILTER (WHERE j.state = 'COMPLETED') AS last_ok_at,
       min(j.finished_at) FILTER (WHERE j.finished_at >= now() - interval '24 hours'
                                    AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%') AS first_ct_24h,
       max(j.finished_at) FILTER (WHERE j.finished_at >= now() - interval '24 hours'
                                    AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%') AS last_ct_24h,
       round(avg(extract(epoch FROM (j.finished_at - j.started_at)))
             FILTER (WHERE j.finished_at >= now() - interval '24 hours'
                       AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%'))::int AS avg_fail_sec
FROM jobs j
WHERE j.target_device_id IN (
    SELECT DISTINCT target_device_id
    FROM jobs
    WHERE job_type = 'pan_inventory_collect'
      AND finished_at >= now() - interval '7 days'
      AND terminal_reason LIKE '%[CONNECT_TIMEOUT]%'
)
  AND j.job_type IN ('pan_inventory_collect', 'pan_configuration_collect', 'pan_device_state_backup', 'pan_system_log_collect')
GROUP BY j.target_device_id, j.job_type
ORDER BY j.target_device_id, j.job_type;
```

### Check 2 — Endpoint shape flags on the failing UUID(s) (booleans & role only; no `address_ref` values)
```sql
SELECT d.device_id AS device_uuid,
       d.role,
       d.enrollment_state,
       d.disabled,
       e.transport_kind,
       (e.address_ref ~ '^(https?://)?[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?/?$') AS is_ipv4_literal,
       (e.address_ref ~ ':[0-9]+/?$') AS has_explicit_port,
       (e.address_ref ~* '^https://') AS has_https_scheme
FROM devices d
JOIN management_endpoints e ON e.device_id = d.device_id
WHERE d.device_id IN (
    SELECT DISTINCT target_device_id
    FROM jobs
    WHERE job_type = 'pan_inventory_collect'
      AND finished_at >= now() - interval '7 days'
      AND terminal_reason LIKE '%[CONNECT_TIMEOUT]%'
)
ORDER BY d.device_id;
```

### Check 3 — Correlate `[PAN_SYSLOG_AUTH]` fixed tokens in `ui2-worker` logs (last 24h, masked)
```bash
kubectl -n ui2 logs deployment/ui2-worker --since=24h \
  | grep -oE '\[PAN_SYSLOG_AUTH\] device=[0-9a-f-]+ cause=[A-Z0-9_]+' \
  | sort | uniq -c | sort -rn
```

*Interpretation guide:*
- If `ok_7d = 0` (and `last_ok_at` is null or before a network change) across all 4 PAN families + `avg_fail_sec ≈ 96` + `is_ipv4_literal = true`: **Cause 1 (network / Permitted IP / ACL / offline target)** is confirmed. Verify TCP SYN-ACK vs silent drop from HOST-A network layer for those specific UUIDs operationally.
- If `ok_7d > 0` intermittently on the same UUID(s), or TCP SYN-ACK succeeds while TLS/ALPN hangs: investigate **Cause 2 (PAN management web-server load or HTTP/2 ALPN stall)**.
- If `is_ipv4_literal = false`: investigate **Cause 3 (DNS stall on hostname endpoint)**.

---

## 5. Fix Options (With Gate, Contract, and Security Impact)

No production code was changed in this lane because every code option below alters retry policy, transport timeout/protocol, or scheduled admission, and operational causes require live HOST-A attribution first.

| Option | When to Choose | Summary of Change | Gate / Contract / Security Impact |
| --- | --- | --- | --- |
| **Option A (Operational — Recommended first if Check 1 confirms Cause 1)** | Persistent `ok_7d = 0` on specific UUID(s) due to Permitted IP, firewall ACL, routing, or decommissioned device | Fix network reachability (add HOST-A egress IP to PAN-OS Management Profile Permitted IP Addresses / allow TCP/443 through intermediate firewall / correct `address_ref`), or disable/retire decommissioned device(s) in inventory so scheduled collection stops targeting them. | **Zero** code, gate, contract, or security-posture change. Immediately stops the recurring failures across all 4 PAN job families (including preventing `02:00` 9-minute backup stalls). |
| **Option B (Transport timeout & retry hygiene — aligns with 2026-12-16 Option B)** | Reduce worker-thread / endpoint-lease waste whenever any PAN device is unreachable | (1) Set `.connectTimeout(Duration.ofSeconds(15))` on `PanXmlApiTransport.buildClient()` (matching `HttpsDeviceClient.java:138`); (2) stop retrying `CONNECT_TIMEOUT` (and non-transient `TLS_CERT_EXPIRED`, `CONNECT_REFUSED`, `DNS_UNRESOLVED`) in `PanKeygenRetry`, or cap `CONNECT_TIMEOUT` to 1 attempt; (3) align `PaloAltoBackupExecutor` keygen timeout from `180s` → `30s` (eliminating 9m 6s backup thread stalls). | **Changes retry predicate & transport connect timeout** (requires PO approval; no device command or gate-row change; note `security/baseline.yaml:596` line pin if `PanXmlApiTransport.java` line count changes). Does not make an unreachable IP reachable, but cuts wasted worker time from `96s` → `15s` (inventory) and `546s` → `15s` (backup). |
| **Option C (Force `HTTP_1_1` on `PanXmlApiTransport`)** | Only if HOST-A confirms TCP SYN-ACK succeeds while `HTTP_2` ALPN stalls (Cause 2) | Add `.version(HttpClient.Version.HTTP_1_1)` in `PanXmlApiTransport.buildClient()` so PAN XML API calls do not attempt HTTP/2 ALPN negotiation before `ExchangeImpl` creation. | **Transport protocol change** affecting all PAN XML API callers; requires PO approval and real-environment validation on PAN-OS (<12 and 12+). No device command or gate-row change. |
| **Option D (Repeated-unreachable backoff / operator alert)** | Fleet frequently has offline/firewalled PAN devices that remain `ENROLLED` | Surface a distinct "endpoint unreachable (`CONNECT_TIMEOUT`)" state or exponential schedule backoff after N consecutive connect timeouts instead of hammering every 6 hours. | **Admission / scheduling policy change**; requires PO design decision and contract update. |

---

## 6. PO Questions

1. **Live HOST-A attribution (Section 4):** Can an operator/HOST-A-authorized lane run Checks 1–3 and share the masked results (opaque UUID counts, `ok_7d`, `last_ok_at`, `is_ipv4_literal`, and `[PAN_SYSLOG_AUTH]` counts) to confirm whether these 4 `CONNECT_TIMEOUT` failures are the same ~2 persistently unreachable Palo Alto devices seen on 2026-12-16 (Cause 1) or intermittent/TLS-ALPN stalls (Cause 2)?
2. **Operational vs transport action:**
   - If Cause 1 (Permitted IP / ACL / offline target) is confirmed, do you want to remediate operationally via **Option A** (update Permitted IP / ACL or disable decommissioned target(s))?
   - Independently of Option A, do you authorize **Option B** (explicit `15s` `.connectTimeout(...)` in `PanXmlApiTransport`, fail-fast without 3× retry on `CONNECT_TIMEOUT` / permanent transport errors in `PanKeygenRetry`, and aligning `PaloAltoBackupExecutor` keygen timeout `180s -> 30s`) so unreachable targets fail in `15s` instead of blocking `ui2-worker` for `96s` and `ui2-backup` for `546s`?
3. **If Cause 2 is seen:** Should a follow-up lane test **Option C** (`HttpClient.Version.HTTP_1_1`) on `PanXmlApiTransport`?
