# Mythos 5.2 security review — engineer triage

Status: DRAFT (review only; authorizes no change; fixes become lane items after a Product Owner decision)
Date: 2026-12-15
Covers: `docs/design/MYTHOS_SECURITY_REVIEW_2026_12_15.md` (external output, unaltered, DRAFT) produced from
`docs/design/MYTHOS_SECURITY_REVIEW_2026_12_15_BRIEF.md` through `scripts/consult_fable_design.py --model claude-mythos-5-2`.
Method: each finding re-read in source by the engineering session. No tests run, no device or host contact.

Verdicts: **CONFIRMED** (code read, claim holds), **PLAUSIBLE** (code holds, impact needs runtime evidence),
**FALSE** (claim does not hold), **PARTLY FALSE** (core holds, a sub-claim does not).

## Verdict per finding

| id | Mythos sev. | verdict | evidence checked | note |
|---|---|---|---|---|
| M-01 | HIGH | CONFIRMED (core), PARTLY FALSE (one sub-claim) | `ScriptRunPodSpec.java:416-423`, `:506-515`; `ScriptExecutionService.java:56`; `ActionRegistry.java:596-598`; no `writes` field in `ui2/service/.../script/` | Script pods get cleartext device credentials plus an egress rule to the declared device address; run needs only `operator`. The "any credential id can be declared" sub-claim is false: write-time validation requires the ref to exist in `credential_references` (`ScriptExecutionService.java:1068`). The authority contradiction (AGENTS.md 2026-09-22 amendment vs `PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md` §2, both RATIFIED) is real and is reported, not reconciled. |
| M-02 | HIGH | CONFIRMED (config), PLAUSIBLE (exploit chain) | `58-packet-analysis-deployment.yaml:212-220`, `52-worker-deployment.yaml:323`, `50-service-deployment.yaml:190`, `10-configmap.yaml:60-64`, `46-database-networkpolicy.yaml:8`, `SessionHasher.java:8-10` | Same app login in the pcap parser pod, worker and service. Database NetworkPolicy is applied by hand, not by deploy tooling (live state on HOST-A: UNKNOWN). A session row is unkeyed SHA-256, so a database write can mint a session. Chain needs a parser bug first. |
| M-03 | MEDIUM | CONFIRMED | `Ui2WorkerMain.java:183-195`, `PersistedManagementEndpointTrustResolver.java:73-85`, `HostKeyVerifier.java:42-45`, no `UI2_SSH_ALLOW_TOFU` under `deploy/` | TOFU is on by default for the general/backup SSH transport; a failed enrollment is swallowed and still returns MATCH, so the next connect is first-use again. Production backup paths pass the prefixed `scopeRef` (`WorkerClaimLoop.java:898-899`), so the non-prefixed "always accept" path is latent, not live (PLAUSIBLE). Whether a class 1 write rides this transport on first contact: PLAUSIBLE, not traced. Comment at `HostKeyVerifier.java:8-9` ("never trust-on-first-use") contradicts the code. |
| M-04 | MEDIUM | CONFIRMED | `PrivacyMaskingResponseBodyAdvice.java:45-47` (`supports` returns true), `:192-245` ends with `return obj;` | Any record/POJO body type not listed reaches aiview unmasked. No current leaking route was identified; this is a fail-open default. |
| M-05 | MEDIUM | CONFIRMED (code), accepted risk | `DirectoryTrustPolicy.java:112-116`, `:201-209` | Operator-selectable mode, ratified by `PO_DECISION_RECORD_2026_11_11_LDAP_SERVICE_BIND.md` item 3. Live mode on HOST-A: UNKNOWN. Restate as accepted risk; propose a visible warning and moving to certificate mode. |
| M-06 | MEDIUM | CONFIRMED, behaviour ratified | `SshSupport.java:33-42` | `StrictHostKeyChecking=no`, password auth happens inside `connect()`, the key is recorded after. Ratified "never refused"; the proposal (check before auth, refuse only on a changed key with an override) keeps the PO rule for first connections. |
| M-07 | MEDIUM | PLAUSIBLE | `PanXmlApiTransport.java:81-85`, `EndpointAddress.java:10-20` | An explicit `http://` base is kept as is. No refusal of `http://` at endpoint save was found in a targeted search; not exhaustive. |
| M-08 | LOW | PARTLY FALSE | `deploy/ui2-image-build/05-registry.yaml:1-6`; `tools/delivery/module_deploy.py:381` | Registry is plain HTTP without auth (true). The e2e "by tag" claim is false: `module_deploy.py:381` replaces `SET_AT_DEPLOY` with `@sha256` digest. Residual: no NetworkPolicy on the registry. |
| M-09 | LOW | CONFIRMED | `54-service-status-rbac.yaml:15-26`; `automountServiceAccountToken` only in files 53, 57, 58, 59, 61 | `default` SA gets pod read; service, worker, configuration and compliance pods carry it. |
| M-10 | LOW | CONFIRMED | `GateChain.java:104-109` | `String.equals` on the CSRF secret, Origin presence only. `SameSite=Strict` cookie mitigates; low. |
| M-11 | LOW | CONFIRMED | `61-script-runner-deployment.yaml:199-200` | Plain HTTP inside a single-node cluster; precondition item for any multi-node move. |
| M-12 | LOW | PLAUSIBLE | `nexus-host-firewall.nft:38`; no `rp_filter` in `60-nexus-hardening.sysctl.conf` | Pod/service source ranges accepted on any interface; spoofing protection depends on kernel default reverse-path filtering (UNKNOWN on HOST-A). |
| M-13 | LOW | PLAUSIBLE | `LoginAttemptThrottle.java:24` | Global refusal at 10,000 tracked entries. Per-source cap (10/min) makes filling it need many sources; how `source` is derived behind Traefik was not traced. |
| M-14 | LOW | CONFIRMED (pattern), PLAUSIBLE (impact) | `DiagnosticRead.java:63` | A leading `-` is allowed; impact depends on which gated templates take the parameter as an argument. Cheap to close. |
| M-15 | INFO | QUESTION | `HttpsDeviceClient.java:457-468` | Transcript buffering versus Raw-evidence law; needs the transcript contract and retention, not read here. |
| M-16 | INFO | CONFIRMED | `deploy/ui2/50-service-deployment.yaml:126` | Opaque credential-reference identifier and its display label in a tracked manifest; not a secret. Housekeeping. |

## Accepted risks (restated, drift checked by Mythos and spot-checked here)

- PAN TLS verification off (`PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md`): the validity-only trust manager
  lives in `PanXmlApiTransport.java:315-357` and is used only there. No leak into LDAP/SMTP/support-bundle/advisory
  clients found. Edge to close: M-07 (encryption itself must not be optional).
- LDAP `TRUST_ANY` (2026-11-11), support-bundle upload SSH warn-only (2026-11-15), SSH WARN mode (2026-10-14): separate
  decisions, not drift of the PAN decision.
- Fast deploy, pipeline gates off, weekly Trivy: compensated by digest pinning and hardened pod specs; raises the weight of M-02.

## Proposed improvements, prioritized

1. **P1 — Script device path (M-01).** Product Owner decides which of the two ratified texts stands and amends the other.
   If the path stays: per-target `writes: allowed` set by `security_admin` before a device egress rule is emitted;
   `security_admin` to run a script with `egress_device_targets`; a per-credential "usable by scripts" flag; ledger the
   run's device targets and credential refs before pod creation.
2. **P1 — SSH first-use fail-closed (M-03).** Return MISSING when enrollment fails; allow first use only for `read`-class
   jobs; set `UI2_SSH_ALLOW_TOFU=false` once the fleet is pinned; fix the stale comments.
3. **P1 — Database blast radius (M-02).** Own LOGIN role for the packet-analysis pod first; move the database
   NetworkPolicy into the deploy set; consider an HMAC-keyed session id.
4. **P2 — aiview masking fail-closed (M-04).** Unknown body types are converted and masked, or refused, for a replay
   viewer; add a controller-return-type enumeration test.
5. **P2 — Credential-in-transit edges (M-07, M-06, M-05).** Refuse non-`https` Palo Alto addresses; compare the upload
   host key before authentication; show a permanent warning while LDAP `TRUST_ANY` is active.
6. **P3 — Hardening batch (M-08 residual, M-09, M-10, M-12, M-13, M-14).** Registry NetworkPolicy; dedicated service
   account and automount off; constant-time CSRF compare and Origin match; bind the firewall rule to overlay
   interfaces or set strict `rp_filter`; evict-oldest throttle; alphanumeric first character for diagnostic parameters.
7. **Open questions:** M-15 transcript contract and retention; live LDAP trust mode; whether the database
   NetworkPolicy is applied on HOST-A (both answerable with masked, count/boolean-only checks).
