# Root Cause Analysis — Recurring `pan_configuration_collect` Keygen `TIMEOUT [CONNECT_TIMEOUT]` (Signature `d55ac86ead71`)

**Status:** `DRAFT — ROOT CAUSE ANALYSIS AND FIX OPTIONS FOR PO DECISION` (2026-12-19). Movement type: `ROOT_CAUSE`.  
**Trigger:** PO standing rule 2026-12-16 (recurring failure repeating 3 or more times for the same cause); PO 2026-12-18 (record as technical debt; do not implement the fix in this lane).  
**Normalised signature:** `job:pan_configuration_collect|connect_failed: palo alto key generation failed: pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after <N> attempt(s)`  
**Occurrences:** 4 (jobs: last 7 days; logs: last 24 h), detected `2026-12-19 01:04` (`+03:00`).  
**Technical debt item:** `tdb_recurring_d55ac86ead71` — **`P1`** (`category: technical_debt`, `backlog_classifications: java_debt`).

---

## 1. Executive Summary

1. **Same root transport signature as the 2026-12-17 `pan_inventory_collect` lane — now hitting the nightly `pan_configuration_collect` run (PROVEN from source and commit history).**  
   Deploy `D20261217-10 #1109` (commit `927f6a7e02`, `2026-12-17 08:54 +03:00`, from `docs/design/ROOT_CAUSE_ROOTCAUSE_PAN_KEYGEN_AUTH_UNAVAILABLE_2026_12_16.md`) shipped fixed-token `IOException` classification in `PanKeygenRetry.ioFailureReason(IOException)` and unified `ConfigurationCapabilityExecutor.collectPaloAlto()` onto `PanKeygenRetry.describeKeygenFailure(...)`. Before that deploy, `pan_configuration_collect` swallowed keygen errors as `"palo alto key generation did not return a usable key"`.  
   - At `2026-12-17 18:02 +03:00`, `pan_inventory_collect` (4×/day at `00/06/12/18` Istanbul) hit 4 occurrences of `TIMEOUT [CONNECT_TIMEOUT]` (`docs/design/ROOT_CAUSE_RECURRING_383d47de39bb_2026_12_17.md`).  
   - By `2026-12-19 01:04 +03:00` — roughly one hour after the **second** nightly `00:00 Europe/Istanbul` `ConfigurationRefreshScheduler` slot since `D20261217-10` (`2026-12-18 00:00` and `2026-12-19 00:00`) — `pan_configuration_collect` reached **4 occurrences** of the exact same `TIMEOUT [CONNECT_TIMEOUT]` failure.

2. **Target scope is narrower than inventory: Palo Alto `gateway` firewalls only (PROVEN from source).**  
   Unlike `pan_inventory_collect` (which targets both `gateway` and `management_server`), `ConfigurationCollectService.requestCollect(...)` explicitly refuses `management_server` devices with `MANAGEMENT_SERVER_UNGATED`. Therefore these 4 failures affect **enrolled Palo Alto `gateway` firewalls only** (never Panorama).

3. **Why the normalised signature omits `(after <N>ms)` (PROVEN from source).**  
   `ConfigurationJobExecutor.executeScoped(...)` writes `describeFailure(result)` verbatim to `jobs.terminal_reason` (`"connect_failed: " + connectFailed.reason()`), without appending `" (after <N>ms)"` as `InventoryJobExecutor` does. That matches the detected signature character-for-character.

4. **What `[CONNECT_TIMEOUT]` proves — and what it rules out (PROVEN from `PanXmlApiTransport`, `PanKeygenRetry`, and JDK 21 `HttpClient`).**  
   `PanXmlApiTransport.buildClient()` creates a fresh `java.net.http.HttpClient` per call with **no explicit `.connectTimeout(...)`** and default **`HttpClient.Version.HTTP_2`**; `xmlApiCallOnce()` sets only `HttpRequest.Builder.timeout(IDENTITY_TIMEOUT)` (`30s`). In JDK 21 (`jdk.internal.net.http.ResponseTimerEvent.handle()`), when that 30-second request timer fires before `exchange.exchImpl != null && exchImpl.connection().connected()`, it throws `HttpConnectTimeoutException` (`CONNECT_TIMEOUT`). Across all **3 retry attempts** (~`96s` total wall time: `3 × 30s + 2s + 4s` backoff), the worker never established a connected HTTPS exchange to the target firewall(s).  
   This rules out for these 4 failures:
   - Expired or not-yet-valid TLS certificates (`TRANSPORT_ERROR [TLS_CERT_EXPIRED]` / `[TLS_CERT_NOT_YET_VALID]` / `[TLS_HANDSHAKE]`),
   - Credential / PAN-OS auth rejections (returned on attempt 1 as `HTTP 403 code 403` / `code 19`, never retried),
   - Slow PAN-OS `type=keygen` / LDAP / RADIUS processing after TLS connect (`TIMEOUT [READ_TIMEOUT]`),
   - Closed TCP port / TCP RST (`TRANSPORT_ERROR [CONNECT_REFUSED]`),
   - Immediate DNS failure (`DNS_UNRESOLVED`) or ICMP unreachable (`NO_ROUTE`),
   - Plain `http://` misconfiguration (`PLAIN_HTTP_REFUSED`, refused before socket creation),
   - Kubernetes egress `NetworkPolicy` blocking `ui2-worker` (`deploy/ui2/46-database-networkpolicy.yaml` is `Ingress`-only on the database pod; no egress `NetworkPolicy` selects `ui2-worker`).

5. **Why priority is `P1` and why no fix was implemented (PO 2026-12-18).**  
   - **Priority `P1` (module blind):** Retries do **not** succeed. Every affected `pan_configuration_collect` job ends `FAILED` before issuing `type=version`, `ACTIVE`, `EFFECTIVE_RUNNING`, or `MERGED` reads, leaving Configuration, Compliance, deviation tracking, and parsed admin-account views blind/stale for those gateway firewall(s).
   - **No code change implemented:** Per PO 2026-12-18, recurring failures (product collection errors included) are recorded as technical debt (`tdb_recurring_d55ac86ead71`) for the PO to decide whether to interrupt current work. Live HOST-A DB/log attribution is also `UNKNOWN / NOT_EVALUABLE` from this isolated lane.

---

## 2. Code Path, Migrations, Gate Rows, and Tests

### 2.1 End-to-End Code Path Producing the Signature

| Step | Component | Source Location | Exact Behavior |
| --- | --- | --- | --- |
| 1. Schedule & admission | `ConfigurationRefreshScheduler` & `ConfigurationCollectService` | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/device/configuration/ConfigurationRefreshScheduler.java:25,35-44`, `ConfigurationCollectService.java:35-40,64-73,93-107` | Fires once daily at `00:00 Europe/Istanbul` (`0 0 0 * * *`). Admits `pan_configuration_collect` for every `ENROLLED` Palo Alto **`gateway`** (refuses `management_server` with `MANAGEMENT_SERVER_UNGATED`). |
| 2. Claim & endpoint preflight | `ClaimStatementText` & `WorkerClaimLoop` | `ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/lease/ClaimStatementText.java:74-99`, `ui2/app/src/main/java/com/securityexpert/nexus/ui2/worker/confirm/WorkerClaimLoop.java:77,544-553,1067-1069` | Enforces max 1 active job per `target_device_id` and max 9 non-failover fleet jobs; priority `2` (behind `pan_inventory_collect` at priority `1`, so config runs right after inventory in the `00:00` burst). Preflights `EndpointAddress.key(endpoint.addressRef(), 443)` and builds `ConfigurationRequest.paloAlto(new ApiTarget(endpointId, addressRef), credentialRef)`. |
| 3. Keygen call | `ConfigurationCapabilityExecutor.collectPaloAlto` | `ui2/worker-configuration/src/main/java/com/securityexpert/nexus/ui2/worker/configuration/ConfigurationCapabilityExecutor.java:66,350-371` | Resolves credential via `panCredentialResolver.resolve(...)`, calls `transport.xmlApiCall(target, new XmlApiSpec("POST", "keygen", ...), IDENTITY_TIMEOUT)` with `IDENTITY_TIMEOUT = Duration.ofSeconds(30)`. |
| 4. Bounded keygen retry | `PanXmlApiTransport.xmlApiCall` & `PanKeygenRetry.run` | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransport.java:59,112-117`, `ui2/worker-core/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanKeygenRetry.java:50-61,195-220` | `Policy.fromEnvironment()` defaults (`NEXUS_PAN_KEYGEN_*` unset in `deploy/ui2/52-worker-deployment.yaml`): `maxAttempts = 3`, `initialBackoff = 2s`, `maxTotalWait = 15s` (sleeps `2s`, then `4s`). Retries every `XmlApiResult.Failed` starting with `"xml api call did not complete"`. |
| 5. Single HTTPS attempt | `PanXmlApiTransport.xmlApiCallOnce` & `buildClient` | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransport.java:90-99,119-160,296-305` | Builds `https://<base>/api/`; allocates a fresh `SSLContext("TLS")` and `HttpClient` per attempt (**no `.connectTimeout(...)`**, default **`HttpClient.Version.HTTP_2`**); sends `POST /api/` with `HttpRequest.Builder.timeout(30s)`. |
| 6. Timeout & token mapping | JDK 21 `ResponseTimerEvent` → `PanKeygenRetry.ioFailureReason` | JDK 21 `HttpClient`; `PanKeygenRetry.java:92-130,217-220` | After `30s` with no connected exchange, JDK 21 throws `HttpConnectTimeoutException`. `ioFailureReason()` returns `"xml api call did not complete: connect timed out (CONNECT_TIMEOUT)"`. After 3 attempts (~`96s`), `run()` returns `"pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)"`. |
| 7. Terminal job reason | `ConfigurationCapabilityExecutor` → `ConfigurationJobExecutor` | `ConfigurationCapabilityExecutor.java:368-371`, `ui2/worker-configuration/src/main/java/com/securityexpert/nexus/ui2/worker/configuration/ConfigurationJobExecutor.java:162-166,291` | `describeKeygenFailure()` prepends `"palo alto key generation failed: "`; `ConfigurationJobExecutor.describeFailure()` prepends `"connect_failed: "` (no `" (after <N>ms)"` suffix) and transitions `EXECUTING -> FAILED`. |

### 2.2 Capability Spec, Migrations, Gate Rows, and Security Pins

- **Capability spec (`ui2/capability-registry/src/main/resources/capabilities/pan_configuration_collect.yaml:20-45`, `ConfigurationCapabilities.java:45-57`):**
  - `type=keygen` is modeled as the `connect` step (`not_applicable`, no gate row).
  - Gated reads (none sent when keygen fails):
    - `pan_identity_version` (`type=version`, `V172__pan_firewall_type_version_identity.sql:18-24`): `timeout_s = 30`, `retry_rule = 'none'`, `session_reuse_rule = 'the one key-generation session per run'`.
    - `pan_configuration_active` (`type=config&action=show&xpath=/config`, `V16__device_configuration.sql:239-242`): `timeout_s = 30`, `retry_rule = 'none'`.
    - `pan_configuration_effective_running` (`<show><config><effective-running/></config></show>`, `V16__device_configuration.sql:243-248`, `max_frequency` extended by `V252__static_route_r0_preview.sql:97`): `timeout_s = 120`, `retry_rule = 'none'`.
    - `pan_configuration_merged` (`<show><config><merged/></config></show>`, `V16__device_configuration.sql:249-253`): `timeout_s = 60`, `retry_rule = 'none'`.
- **Deployment manifests:**
  - `deploy/ui2/52-worker-deployment.yaml`: no `NEXUS_PAN_KEYGEN_ATTEMPTS`, `NEXUS_PAN_KEYGEN_BACKOFF_MS`, or `NEXUS_PAN_KEYGEN_MAX_WAIT_MS` overrides (defaults `3` attempts, `2s/4s` backoff apply).
  - `deploy/ui2/46-database-networkpolicy.yaml`: `Ingress`-only on the database pod; no egress `NetworkPolicy` restricts `ui2-worker`.
- **Security baseline pin:**
  - `security/baseline.yaml:595-596` pins `rules.java.lang.security.audit.weak-ssl-context.weak-ssl-context` at `PanXmlApiTransport.java:307`. Any future edit shifting lines in `PanXmlApiTransport.java` must keep that pin aligned.

### 2.3 Existing Tests Covering This Path

- `ui2/worker-configuration/src/test/java/com/securityexpert/nexus/ui2/worker/configuration/ConfigurationPanKeygenFailureTest.java` — verifies `ConfigurationCapabilityExecutor` preserves typed `XmlApiResult.Failed` reasons and safe HTTP/code rejections without leaking device text (currently exercises `TLS_CERT_EXPIRED` and `HTTP 403`; does not yet have a dedicated `CONNECT_TIMEOUT` case).
- `ui2/worker-configuration/src/test/java/com/securityexpert/nexus/ui2/worker/configuration/ConfigurationJobExecutorEndToEndTest.java` — end-to-end Palo Alto configuration collection over `ScriptedPaloAltoConfigTransport`.
- `ui2/worker-core/src/test/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanKeygenRetryTest.java:121-122,146-153` — verifies `HttpConnectTimeoutException` → `CONNECT_TIMEOUT`, 3-attempt exhaustion → `"pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)"`, and `safeLogCode()` → `"TIMEOUT_CONNECT_TIMEOUT"`.
- `ui2/worker-core/src/test/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransportTest.java` — plain `http://` refusal, trust resolution, and X.509 validity checks.
- `ui2/worker-devices/src/test/java/com/securityexpert/nexus/ui2/worker/discovery/pan/PanProductionSourceScanTest.java` — static-scan invariants on `PanXmlApiTransport.java` and `PanKeygenRetry.java`.

---

## 3. Root Cause Assessment: Proven vs `UNKNOWN`

### 3.1 Proven Facts

1. **Exact failure mechanism:** Every failing attempt waited the full `30s` `IDENTITY_TIMEOUT` without JDK 21's `HttpClient` reaching a connected exchange, throwing `HttpConnectTimeoutException` (`CONNECT_TIMEOUT`). `PanKeygenRetry` retried 3× (`2s + 4s` backoff), exhausting ~`96s` per job before returning `"pan keygen TIMEOUT [CONNECT_TIMEOUT]: no usable key after 3 attempt(s)"`.
2. **Code-side amplifier (proven from source):**
   - `PanXmlApiTransport.buildClient()` omits `.connectTimeout(...)` (unlike `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/https/HttpsDeviceClient.java:138`, which sets `.connectTimeout(Duration.ofSeconds(15))`).
   - `PanXmlApiTransport.buildClient()` uses default `HttpClient.Version.HTTP_2`, so a TCP SYN drop, a stalled DNS lookup, and a TLS/ALPN handshake stall all collapse into the same `HttpConnectTimeoutException`.
   - `PanKeygenRetry` retries `CONNECT_TIMEOUT` 3×, holding a `ui2-worker` thread and the device's endpoint lease for ~`96s` per unreachable target (and `pan_configuration_collect` queues at priority `2` right behind `pan_inventory_collect` in the `00:00` burst, so each unreachable firewall stalls twice back-to-back in the `00:00` window).
3. **Why detection fired at `2026-12-19 01:04 +03:00`:**
   - `ConfigurationRefreshScheduler` fires at `00:00 Europe/Istanbul` once per day. Between `D20261217-10` (`2026-12-17 08:54`) and `2026-12-19 01:04`, exactly two nightly runs occurred (`2026-12-18 00:00` and `2026-12-19 00:00`). Four occurrences fits **2 unreachable enrolled PAN `gateway` firewalls × 2 nightly runs** (same 2-device hypothesis as `ROOT_CAUSE_RECURRING_383d47de39bb_2026_12_17.md`), though manual retries or different targets remain possible until checked on HOST-A.

### 3.2 Ranked Candidate Causes

| Rank | Candidate Cause | Mechanism | How HOST-A Evidence Distinguishes It |
| --- | --- | --- | --- |
| **1 (Primary)** | **Network / ACL / PAN Permitted-IP silent drop or offline target** | TCP SYN to `<target>:443` (or configured port) receives no SYN-ACK, RST, or ICMP unreachable for `30s × 3`. Typical when PAN-OS Management Interface Permitted IP Addresses omits HOST-A's egress IP, an intermediate firewall drops TCP/443 silently, routing is asymmetric, or the enrolled gateway is offline / stale. | Same opaque `target_device_id`(s) have `ok_7d = 0` across `pan_configuration_collect`, `pan_inventory_collect`, `pan_device_state_backup`, and `pan_system_log_collect` (`cause=TIMEOUT_CONNECT_TIMEOUT`), `is_ipv4_literal = true`, and TCP connect from HOST-A times out at SYN. |
| **2 (Secondary)** | **TLS handshake / HTTP/2 ALPN stall on PAN-OS management web server or middlebox** | TCP SYN-ACK completes, but TLS ServerHello / `h2` ALPN stalls >=`30s` before `ExchangeImpl` is created, causing JDK 21 to throw `HttpConnectTimeoutException`. | Target(s) show mixed `COMPLETED` and `CONNECT_TIMEOUT` runs, or TCP SYN-ACK succeeds while TLS with `h2` ALPN hangs (`http/1.1` succeeds). |
| **3 (Secondary)** | **Stalled DNS resolution for a hostname `address_ref`** | Hostname lookup hangs >=`30s` without returning NXDOMAIN, throwing `HttpConnectTimeoutException`. | Endpoint flags show `is_ipv4_literal = false`. |

### 3.3 What Stays `UNKNOWN` (Lane Isolation Boundary)

This lane has no SSH, live DB, or pod-log access to HOST-A (`AGENTS.md`, PO 2026-11-24 / 2026-12-09: `tools/delivery/hosta_test_run.py` against an ephemeral `ui2-test` PostgreSQL sidecar is the only HOST-A access). Therefore the following remain **`UNKNOWN / NOT_EVALUABLE`**:

1. **Distinct failing `target_device_id` count & continuity:** Whether the 4 occurrences are 2 gateway UUIDs × 2 nightly runs (`2026-12-18 00:00` + `2026-12-19 00:00`), 1 UUID retried manually, or 4 distinct UUIDs.
2. **Overlap with `383d47de39bb` (`pan_inventory_collect`):** Whether the exact same opaque device UUID(s) are failing both `pan_inventory_collect` and `pan_configuration_collect`.
3. **Historical success (`ok_7d` / `last_ok_at`):** Whether the failing gateway UUID(s) ever completed a configuration collect or started failing after a specific change.
4. **Endpoint shape flags:** `is_ipv4_literal`, `has_explicit_port`, `has_https_scheme`, `disabled`, and `enrollment_state` for the failing UUID(s).
5. **TCP SYN vs TLS/ALPN split:** Whether the 30s hang occurs before SYN-ACK (Cause 1) or during TLS/`h2` ALPN after SYN-ACK (Cause 2).

---

## 4. Masked Read-Only Verification Checks for HOST-A (PO / Operator Seat)

Return **opaque UUIDs, counts, booleans, timestamps, and fixed tokens only** (never hostnames, IPs, serials, usernames, or raw XML).

```sql
-- Check 1: opaque UUID breakdown across PAN job families (7d) for pan_configuration_collect CONNECT_TIMEOUT targets
SELECT j.target_device_id AS device_uuid,
       j.job_type,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days'
                          AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%') AS conn_timeout_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.state = 'COMPLETED') AS ok_7d,
       count(*) FILTER (WHERE j.finished_at >= now() - interval '7 days' AND j.state = 'FAILED') AS fail_7d,
       max(j.finished_at) FILTER (WHERE j.state = 'COMPLETED') AS last_ok_at,
       min(j.finished_at) FILTER (WHERE j.finished_at >= now() - interval '7 days'
                                    AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%') AS first_ct_7d,
       max(j.finished_at) FILTER (WHERE j.finished_at >= now() - interval '7 days'
                                    AND j.terminal_reason LIKE '%[CONNECT_TIMEOUT]%') AS last_ct_7d
FROM jobs j
WHERE j.target_device_id IN (
    SELECT DISTINCT target_device_id
    FROM jobs
    WHERE job_type = 'pan_configuration_collect'
      AND finished_at >= now() - interval '7 days'
      AND terminal_reason LIKE '%[CONNECT_TIMEOUT]%'
)
  AND j.job_type IN ('pan_configuration_collect', 'pan_inventory_collect', 'pan_device_state_backup', 'pan_system_log_collect')
GROUP BY j.target_device_id, j.job_type
ORDER BY j.target_device_id, j.job_type;

-- Check 2: endpoint shape booleans (no address_ref values)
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
    WHERE job_type = 'pan_configuration_collect'
      AND finished_at >= now() - interval '7 days'
      AND terminal_reason LIKE '%[CONNECT_TIMEOUT]%'
)
ORDER BY d.device_id;
```

```bash
# Check 3: pod-log cross-check against pan_system_log_collect auth tokens (last 48h, masked)
kubectl -n ui2 logs deployment/ui2-worker --since=48h \
  | grep -oE '\[PAN_SYSLOG_AUTH\] device=[0-9a-f-]+ cause=[A-Z0-9_]+' \
  | sort | uniq -c | sort -rn
```

---

## 5. Fix Options (With Effort, Gate, Contract, and Security Impact)

| Option | Effort | Summary | Gate / Contract / Security Impact |
| --- | --- | --- | --- |
| **Option A — Operational reachability fix (Recommended first if Cause 1 confirmed)** | **S** (ops only, no deploy) | Add HOST-A egress IP to PAN-OS Management Profile Permitted IP Addresses / allow TCP/443 on intermediate firewall / fix stale `address_ref`, or disable decommissioned gateway(s). | Zero code, gate, contract, or security-posture change. Resolves `pan_configuration_collect`, `pan_inventory_collect` (`383d47de39bb`), `pan_device_state_backup`, and `pan_system_log_collect` together. |
| **Option B — Transport `connectTimeout` + fail-fast retry hygiene** | **S–M** (~1 lane) | (1) Set `.connectTimeout(Duration.ofSeconds(15))` on `PanXmlApiTransport.buildClient()` (matching `HttpsDeviceClient.java:138`); (2) stop retrying `CONNECT_TIMEOUT` (and non-transient `TLS_CERT_EXPIRED`, `CONNECT_REFUSED`, `DNS_UNRESOLVED`) in `PanKeygenRetry`; (3) add a `CONNECT_TIMEOUT` test to `ConfigurationPanKeygenFailureTest`. (Can pair with aligning `PaloAltoBackupExecutor` keygen timeout `180s → 30s`.) | Changes retry predicate and HTTP connect timeout (requires PO approval; no device command or gate-row change). Keep `security/baseline.yaml:596` line pin aligned if `PanXmlApiTransport.java` lines shift. Cuts wasted worker time from `~96s → 15s` per unreachable job (and `~546s → 15s` on backup). |
| **Option C — Force `HTTP_1_1` on `PanXmlApiTransport`** | **S** (1-line + real-env test) | Add `.version(HttpClient.Version.HTTP_1_1)` in `PanXmlApiTransport.buildClient()` if Check 1 + TCP check show SYN-ACK succeeds while `h2` ALPN stalls (Cause 2). | Transport protocol change across all PAN XML API callers; requires PO approval and real-env verification. |
| **Option D — Repeated-unreachable backoff / alert** | **M–L** (design + implementation) | Track consecutive `CONNECT_TIMEOUT` failures per device and surface an explicit endpoint-unreachable status or schedule backoff instead of retrying every scheduled slot. | Admission/scheduling contract change; requires PO design decision. |

*Note on `383d47de39bb` consolidation:* `ROOT_CAUSE_RECURRING_383d47de39bb_2026_12_17.md` (`pan_inventory_collect`) shares the exact same `PanXmlApiTransport` / `PanKeygenRetry` path and Options A–D. If Check 1 confirms the same device UUID(s), a single Option A + (optional) Option B remediation closes both recurring signatures at once.

---

## 6. Technical Debt Record & PO Question

- **Backlog item:** `tdb_recurring_d55ac86ead71`
  - **Priority:** `P1` (module blind — Configuration collection fails completely for the affected PAN gateway firewall(s); retries do not succeed)
  - **Category:** `technical_debt` (`backlog_classifications: java_debt`)
  - **Title:** `TDB-P1: pan_configuration_collect keygen CONNECT_TIMEOUT leaves config blind (no connectTimeout, 3x retry)`
- **PO question:**
  1. Should an operator/HOST-A-authorized lane run Checks 1–3 (Section 4) to confirm whether these 4 `pan_configuration_collect` failures hit the **same ~2 opaque gateway UUIDs** as `pan_inventory_collect` (`383d47de39bb`), and whether `ok_7d = 0` (Cause 1) or intermittent/ALPN stall (Cause 2)?
  2. Do you want **`tdb_recurring_d55ac86ead71` (`P1`)** to interrupt current work for **Option B** (15s `.connectTimeout`, fail-fast on `CONNECT_TIMEOUT` / non-transient errors, matching `383d47de39bb`), or keep it queued behind current work while resolving **Option A** operationally first?
