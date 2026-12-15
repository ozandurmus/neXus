<!-- Fable consultation 2026-12-15T07:17:37Z, model claude-mythos-5-2; unaltered output -->

# Mythos 5.2 security review: Overwatch device-facing attack surface

Role: REVIEWER (read-only; no files created or edited, no device or host contact, no commands run). Date: 2026-12-15.

## 1. Summary

- The core control plane is well built: default-deny route mapping, class 1 never console-submittable, fixture-and-database gate resolution for diagnostic reads, AES-256-GCM credential storage, hashed session ids, hardened pods, digest-pinned images.
- The largest exposure is Script Execution: a run receives raw credential-store secrets and network egress straight to enrolled devices, outside the command gate and the job ledger. The 2026-11-18 decision ratified this as a warning, but it contradicts the five conditions `AGENTS.md` carries from 2026-09-22.
- The second is database blast radius: one shared application login is mounted in the service, worker and pcap-parsing pods, and a session is only a database row keyed by a hash.
- SSH trust-on-first-use is on by default for the general and backup transport, including class 1 recovery writes, and several code comments still claim "never TOFU".
- The Palo Alto "TLS verification off" has not leaked through shared code. Three other clients carry their own separate weakenings: LDAP `TRUST_ANY`, HTTPS-appliance pin-on-first-use with a WARN mode, and support-bundle upload SSH.
- The aiview masking advice fails open for any response body type it does not recognise.
- Not reviewed: failover and `RB.x` backup executors, `StaticRouteCli`, sanitizer, frontend, `JobTranscript`, `RoleBindingAdminService`, Containerfiles, fail2ban, `rollback.sh`. No static-route write executor was found under `ui2/**/staticroute/`; only the R0 read preview exists there.

## 2. Findings table

| id | area | severity | status | title | path:line |
|---|---|---|---|---|---|
| M-01 | 4 write paths / scripts | HIGH | CONFIRMED | Script run gets raw device credentials plus direct device egress, outside gate and ledger; contradicts the 2026-09-22 conditions | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/scriptrunner/ScriptRunPodSpec.java:416` |
| M-02 | 10 deploy / 9 pcap | HIGH | CONFIRMED (config), PLAUSIBLE (exploit chain) | One shared database login across service, worker and the pcap parser; database write equals session forgery | `deploy/ui2/58-packet-analysis-deployment.yaml:212` |
| M-03 | 2 transport trust | MEDIUM | CONFIRMED | SSH TOFU default-on for the general/backup transport incl. class 1 writes; enrollment failure still returns MATCH | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/Ui2WorkerMain.java:183` |
| M-04 | 7 aiview masking | MEDIUM | CONFIRMED | Masking advice returns unknown body types unmasked (fail-open) | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/privacy/PrivacyMaskingResponseBodyAdvice.java:244` |
| M-05 | 2 transport trust | MEDIUM | CONFIRMED (code), QUESTION (live setting) | LDAP `TRUST_ANY` mode accepts any certificate with no host check | `ui2/ldap-adapter/src/main/java/com/securityexpert/nexus/ui2/identity/ldap/DirectoryTrustPolicy.java:112` |
| M-06 | 2 transport trust | MEDIUM | CONFIRMED | Support-bundle upload SSH sends the password before the host key is compared; a change only warns afterwards | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/supportbundle/upload/SshSupport.java:35` |
| M-07 | 2 transport trust | MEDIUM | PLAUSIBLE | Palo Alto transport accepts an `http://` base URL, so credentials could travel in cleartext | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/xmlapi/PanXmlApiTransport.java:83` |
| M-08 | 10 deploy | LOW | CONFIRMED (config), PLAUSIBLE (impact) | Unauthenticated plain-HTTP registry; e2e image referenced by tag | `deploy/ui2-image-build/05-registry.yaml:1` |
| M-09 | 10 deploy | LOW | CONFIRMED | `default` service account holds pod read; service pod holds migration login and every key | `deploy/ui2/54-service-status-rbac.yaml:21` |
| M-10 | 6 auth | LOW | CONFIRMED | CSRF: Origin only checked for presence; token compare not constant-time; pass-through firewall | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/GateChain.java:104` |
| M-11 | 1 credentials | LOW | CONFIRMED | Device secrets and the per-run session cross the cluster over plain HTTP | `deploy/ui2/61-script-runner-deployment.yaml:199` |
| M-12 | 10 deploy | LOW | QUESTION | Host firewall accepts pod/service source ranges on any interface | `deploy/hosta/nexus-host-firewall.nft:38` |
| M-13 | 6 auth | LOW | QUESTION | Login throttle refuses all logins once 10,000 identities are tracked | `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/LoginAttemptThrottle.java:24` |
| M-14 | 3 command gate | LOW | PLAUSIBLE | Diagnostic read parameter may begin with `-` | `ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/diagnostic/DiagnosticRead.java:63` |
| M-15 | 8 leakage | INFO | QUESTION | Transport transcripts capture response bodies up to 64 MB | `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/https/HttpsDeviceClient.java:457` |
| M-16 | 8 leakage | INFO | CONFIRMED | Opaque credential-reference identifier in a tracked manifest | `deploy/ui2/50-service-deployment.yaml:126` |

## 3. Finding details

### M-01 Script run: raw device credentials plus direct device egress (HIGH, CONFIRMED)

**What.** At run start the service decrypts every credential reference the script version declares and hands the cleartext to the broker. The broker writes it into the execution pod as a file and as environment variables. The same pod receives a NetworkPolicy opening each declared `host:port`, and an enrolled device address is allowed with a warning.

**Evidence.**
- `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/script/ScriptRunDispatchService.java:196-208` resolves "exactly the version's declared references" into `BundleCredential(refId, alias, username, secret)`.
- `ScriptRunPodSpec.java:416-423` writes `NEXUS_CRED_<ALIAS>_USERNAME=` and `NEXUS_CRED_<ALIAS>_SECRET=`.
- `ScriptRunPodSpec.java:506-515` adds one `ipBlock` rule per declared egress entry.
- `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/script/ScriptExecutionService.java:56`: device matches are "surfaced as a warning, never refused".
- `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/script/ScriptCredentialSource.java:49-52`: a reference that is not found falls back to being read as a credential id, so any store entry can be declared, including collection and backup credentials.
- `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/ActionRegistry.java:597-598`: saving a script needs `security_admin`; running one needs only `operator`.
- I searched `ScriptExecutionService.java` for a `writes` permission field and found none (PLAUSIBLE that condition 5 has no implementation; not every script class was read).

**Why it matters.** A script holding a device password and a route to that device can open its own SSH or API session and send anything, including configuration changes. Nothing resolves a gate row, nothing is written to the job ledger before or after, and the only record is the masked stdout. This is the one place where free text reaches a firewall.

**Authority conflict (reported, not reconciled).**
- `AGENTS.md` "Network action taxonomy", PO Amendment 2026-09-22: a write needs all five conditions and "a write missing any condition is refused before the command is issued"; the record adds "Free text still never reaches a device".
- `docs/design/PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md` §2 (RATIFIED): device egress is "a warning, never a refusal", described as "a direct path outside neXus command gates". Its §2.3 keeps only `nexus-cli` writes under the 2026-09-22 record.
- The later decision accepts the path; the constitution text still says such a write is refused. The Product Owner should decide which statement stands and amend the other.

**Fix proposal.**
1. Record the decision in `AGENTS.md` explicitly, either way.
2. If the path stays: require a per-script, per-target `writes: allowed` flag set by `security_admin` before a device-target egress rule is emitted; otherwise emit no rule for that address.
3. Require `security_admin` (not `operator`) to run a script whose version has `egress_device_targets`.
4. Add a per-credential "usable by scripts" flag so collection, backup and failover credentials cannot be declared.
5. Write the run's device targets and credential references to the job ledger before pod creation, not only at finish.

### M-02 One shared database login; database write equals session forgery (HIGH)

**What.** The pcap-analysis pod, the worker and the service all mount the same `ui2-db` application login. Per-module roles exist but cannot log in yet.

**Evidence.**
- `deploy/ui2/58-packet-analysis-deployment.yaml:212-220` mounts `ui2-db` keys `app-user` / `app-password`.
- `deploy/ui2/52-worker-deployment.yaml:318-326` mounts the same.
- `deploy/ui2/10-configmap.yaml:60-64`: module roles are "NOLOGIN and passwordless: nothing connects as one of them yet".
- `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/SessionHasher.java:8-10`: `session_id = SHA-256(raw cookie value)`. That protects against a database read, not a write: whoever can insert a row can choose a cookie and become any actor.
- `deploy/ui2/46-database-networkpolicy.yaml:8`: the database ingress policy is "Applied by hand AFTER the deploy" and is not in the deploy tooling (QUESTION: is it live on HOST-A?).

**Why it matters.** The pcap pod parses untrusted files, and aiview, the lowest-privilege persona, may upload them. A parser bug in that pod would give an attacker the application login. With it they could mint a `security_admin` session, insert jobs, sign off gate rows, or replace SSH trust pins. The exploit chain depends on a parser vulnerability (PLAUSIBLE); the missing separation is CONFIRMED.

**Fix proposal.**
- Give `ui2_packet_analysis` its own LOGIN first, limited to its own tables, job lease and module row, as was done for `ui2_script_runner`.
- Then split worker roles.
- Move `46-database-networkpolicy.yaml` into the applied manifest set.
- Consider a keyed session id (HMAC under a service-only key) so a database write alone cannot mint a session.

Touches: `AGENTS.md` "Host action boundary" (blast radius), PO decision 2026-10-18 (aiview packet analysis).

### M-03 SSH trust-on-first-use default-on, including class 1 writes (MEDIUM, CONFIRMED)

**Evidence.**
- `Ui2WorkerMain.java:183`: `allowTofu = !"false".equalsIgnoreCase(OverwatchEnv.get("UI2_SSH_ALLOW_TOFU"))`. No manifest under `deploy/` sets the variable.
- `Ui2WorkerMain.java:184-191`: this resolver backs `sshTransport`, which goes to the backup role (`:214-215`) and the general capability executors. `strictFailoverSsh` (`:192-195`) has TOFU off and serves policy, diagnostics, failover, static route and support bundles.
- `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/ssh/HostKeyVerifier.java:42-45`: when no pin exists and TOFU is allowed, it records and returns `MATCH`.
- `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/ssh/PersistedManagementEndpointTrustResolver.java:78-85`: a failed enrollment is swallowed (`catch (RuntimeException ignored)`), yet the caller still returns `MATCH`. The connection proceeds unpinned and the next one is "first use" again.
- `PersistedManagementEndpointTrustResolver.java:73-75`: `allowTrustOnFirstUse` ignores the ref. For a ref without the `cp_discovery_endpoint:` prefix the pin is never read back (`:41-43`), so every connection would be accepted. The production callers I traced use `scopeRef(...)`; several executors pass `request.trustRuleRef()`, which I did not trace to its source (PLAUSIBLE, latent).
- Stale comments state the opposite of the code: `HostKeyVerifier.java:8-9`, `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/ssh/TrustRuleResolver.java:10-12`, `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/transport/ssh/SshExecTransport.java:1270-1272`.

**Why it matters.** `docs/design/PO_DECISION_RECORD_2026_10_14_SSH_HOST_KEY_WARN_MODE.md:14` says "A mutation must never follow an unverified identity". A first-contact backup job on `sshTransport` can issue class 1 recovery writes to a host whose key nobody verified, and it sends the backup credential to it.

**Accepted-risk status.** TOFU for discovered gateways is ratified (`docs/design/PO_DECISION_RECORD_2026_09_18A_UI2_K3S_REMEDIATION_AND_ORCHESTRATION_ALIGNMENT.md:33-38`). The drift is its scope (every job on that transport, not only discovery) and the swallowed enrollment failure.

**Fix proposal.**
- Return `MISSING` when `recordTrustOnFirstUse` fails.
- Allow first use only when the job's `action_class` is `read`, using the same `permits` shape as `SshHostKeyPolicyStore`.
- Make `allowTrustOnFirstUse` return false for non-prefixed refs.
- Set `UI2_SSH_ALLOW_TOFU=false` once the fleet is pinned.
- Correct the three comments.

Touches: `AGENTS.md` "Check Point" ("Production SSH requires trusted host keys").

### M-04 Masking advice fails open for unknown body types (MEDIUM, CONFIRMED)

**Evidence.** `PrivacyMaskingResponseBodyAdvice.java:192-245`: `maskObject` handles `JsonNode`, `String`, `JobEvent`, `JobPage`, `Map` and `List`, then ends with `return obj;`. The comment at `:225-226` records that this already leaked once: "before 2026-09-25 it passed through unmasked and showed real device names to the aiview persona". Stream and binary responses never reach the advice at all; 27 such return types exist across six controllers (`BackupController`, `JobLogController`, `PacketAnalysisController`, `PolicyChangesController`, `ReportsController`, `SanitizerController`), each relying on its own check.

**Why it matters.** Any new controller that returns a record or POJO shows raw hostnames, addresses and serials to aiview. That breaks the "Mandatory AIView inspection & post-parsing masking law" silently.

**Fix proposal.**
- For a replay viewer, convert any unrecognised body to a JSON tree and mask it, or refuse with 500.
- Add a test that enumerates every controller return type and fails on an unlisted one.
- Add a test that every stream/binary route refuses or self-masks for a replay viewer.

### M-05 LDAP `TRUST_ANY` (MEDIUM; code CONFIRMED, live setting QUESTION)

**Evidence.** `DirectoryTrustPolicy.java:112-116` installs `AcceptAnyTrustManager` (`:201-209`, "Checks nothing, by decision"), citing `PO_DECISION_RECORD_2026_11_11_LDAP_SERVICE_BIND.md` item 3. I did not read that record.

**Why it matters.** In this mode an attacker on the path to the directory sees the service-bind password and every operator password, and can answer group lookups. That is a direct route to a `security_admin` session and from there to device credentials. The certificate mode beside it (`:118-130`, endpoint identification "LDAPS" plus validity dates) is sound.

**Fix proposal.** Confirm which mode is live. If `TRUST_ANY`, switch to the pasted-certificate mode, which already works with an IP-addressed server that has an IP SAN. Show a permanent warning on the LDAP settings screen while `TRUST_ANY` is active.

### M-06 Support-bundle upload SSH: password sent before the host key is compared (MEDIUM, CONFIRMED; behaviour ratified)

**Evidence.** `SshSupport.java:35` sets `StrictHostKeyChecking` to `no`; `:39` connects and authenticates; `:40-42` only then computes the fingerprint and records it. `docs/design/PO_DECISION_RECORD_2026_11_15_SUPPORT_BUNDLE_COLLECTION.md:79-80` ratifies "recorded and warned about on the upload row, never refused".

**Why it matters.** The per-case upload password and a bundle of device diagnostics go to whoever answers. The warning appears after both have left.

**Fix proposal (keeps the PO rule that first connections never break).** Compare inside a `HostKeyRepository` hook before authentication. First use: record and continue. Changed key: stop and return a confirmation code the administrator can override with one explicit field on the same request.

### M-07 Palo Alto transport accepts `http://` (MEDIUM, PLAUSIBLE)

**Evidence.** `PanXmlApiTransport.java:83-85` only prepends `https://` when the base URL has neither scheme. `ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/runtime/EndpointAddress.java:15` does the same. I did not find, and did not exhaustively search for, a refusal of an `http://` endpoint address at enrollment.

**Why it matters.** The 2026-09-21 decision removed certificate verification, not encryption. An `http://` address would send the keygen username and password and the API key in cleartext.

**Fix proposal.** Refuse any scheme other than `https` in `resolveUri` and at endpoint save.

### M-08 Unauthenticated plain-HTTP registry (LOW)

**Evidence.**
- `deploy/ui2-image-build/05-registry.yaml:1-6` and `:31-33`: ClusterIP service, no auth settings, no NetworkPolicy in the file.
- `deploy/ui2-image-build/30-build-job.yaml:45`: `--insecure`.
- Workloads are pinned by digest (for example `deploy/ui2/50-service-deployment.yaml:62`), which defeats content swapping.
- `deploy/ui2/70-e2e-job.yaml:26` references the e2e image by tag.
- `deploy/ui2/56-service-internal.yaml:41-47` lets e2e pods reach port 8086.

**Impact.** Any pod that can reach the registry can overwrite the e2e tag. The next e2e run would execute that image with whatever the e2e job mounts (PLAUSIBLE; I did not read the e2e job's secret mounts).

**Fix proposal.** Pin the e2e image by digest as `module_deploy.py:502` already enforces for the others. Add a NetworkPolicy limiting registry ingress to the build namespace and the node.

### M-09 Service-account and key concentration (LOW, CONFIRMED)

**Evidence.**
- `54-service-status-rbac.yaml:21-24` binds pod `get`/`list` to the `default` service account.
- The service, worker, configuration and compliance deployments set no `automountServiceAccountToken` (the search found it only in files 53, 57, 58, 59, 61), so their pods carry that token.
- `50-service-deployment.yaml:189-196`: the service process holds the migration login at runtime, alongside the credential-store, artefact-store, role-binding and privacy keys (`:201-225`).

**Fix proposal.** Use a dedicated service account for the service. Set automount false on the others. Run migrations only from the existing Flyway job (`deploy/ui2/05-flyway-bootstrap.yaml`) and drop the migrate files from the service pod.

### M-10 CSRF details (LOW, CONFIRMED)

**Evidence.**
- `GateChain.java:104`: the CSRF header is compared with `String.equals`.
- `GateChain.java:107-109`: Origin is only required to be present; its value is never compared.
- `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/NexusSecurityFilterChainConfiguration.java:105-122`: the request firewall is a pass-through.
- Mitigation in place: `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/api/SessionCookieWriter.java:58-61` sets `HttpOnly` and `SameSite=Strict` unconditionally, and the per-session secret is required.

**Fix proposal.** Use `MessageDigest.isEqual`. Compare Origin to the request host for browser sessions. Consider `StrictHttpFirewall` with only the known exceptions allowed.

### M-11 Secrets over in-cluster HTTP (LOW, CONFIRMED)

**Evidence.** `61-script-runner-deployment.yaml:199-200` points the broker at `http://…:8086`. `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/api/ScriptRunnerInternalController.java:102-111` returns `secret` and `session_cookie` in that response. On a single node this is low; it becomes material on a multi-node cluster.

**Fix proposal.** Record it as a precondition for any multi-node move, or add TLS on port 8086.

### M-12 Host firewall source-range rule (LOW, QUESTION)

**Evidence.** `nexus-host-firewall.nft:38` accepts the pod and service source ranges on any interface, while `:37` already accepts the overlay interfaces by name. A LAN host that spoofs such a source reaches node ports unless reverse-path filtering drops it. I did not read `60-nexus-hardening.sysctl.conf`.

**Fix proposal.** Bind line 38 to the overlay interfaces, or confirm strict `rp_filter`.

### M-13 Login throttle global refusal (LOW, QUESTION)

**Evidence.** `LoginAttemptThrottle.java:24` returns false for everyone once either map holds 10,000 entries. If the `source` value can be varied by the client (I did not trace where it comes from), a script could lock every login for five minutes. State is also per process and lost on restart.

**Fix proposal.** Confirm `source` is the socket peer as seen behind Traefik. On overflow evict the oldest entry instead of refusing.

### M-14 Diagnostic parameter may start with `-` (LOW, PLAUSIBLE)

**Evidence.** `DiagnosticRead.java:63` allows `[A-Za-z0-9_.-]{1,31}`. A leading hyphen could be read as an option by a templated read command.

**Fix proposal.** Require the first character to be alphanumeric.

### M-15 Transcript captures of response bodies (INFO, QUESTION)

**Evidence.** `HttpsDeviceClient.java:457-468` and `PanXmlApiTransport.java:190-236` buffer up to 64 MB of a device response for the job transcript.

**Question.** `AGENTS.md` "Raw-evidence law" allows raw retention only under an explicit forensics contract with defined privacy handling. Which contract covers transcripts, and what is their retention? I did not read `JobTranscript`'s scrubbing.

### M-16 Identifier in a tracked manifest (INFO, CONFIRMED)

`deploy/ui2/50-service-deployment.yaml:126`, classification: opaque credential-reference identifier (not a secret, not a device identity). The comment above it names the credential's display label. Consider moving both into the ConfigMap or a Secret so the repository carries neither.

## 4. Accepted risks restated

**Palo Alto TLS verification off (`PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md`, RATIFIED).**
- The trust manager that checks only validity dates is defined at `PanXmlApiTransport.java:315-357` and used only at `:308`; a search of `ui2/**/src/main/**` found no other caller.
- Drift check on other TLS clients:
  - **SMTP:** `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/notification/SmtpRelaySender.java:66` sets endpoint identification "HTTPS" (single line seen).
  - **Support-bundle HTTPS PUT:** JVM default verification, `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/supportbundle/upload/HttpsPutTransfer.java:13`.
  - **Advisory fetch:** refuses to start if hostname verification is disabled, `ui2/platform-core/src/main/java/com/securityexpert/nexus/ui2/platform/advisoryfetch/AdvisoryFetchMain.java:39-42`.
  - **SAML:** not traced.
- Blast radius: still bounded to the Palo Alto device path, with M-07 as the one edge to close.
- Separate weakenings under their own decisions, not leaks of this one:
  - LDAP `TRUST_ANY` (M-05).
  - Support-bundle upload SSH (M-06).
  - HTTPS-appliance leaf pinning on first use with hostname check off (`HttpsDeviceClient.java:134-136`). Its WARN decision lets a changed certificate continue and then sends basic-auth credentials (`:120-125`). QUESTION: does that WARN apply to write-class calls such as `putRaw` (`:171`)? The SSH equivalent is restricted to `read`.

**Fast deploy, pipeline gates off, Trivy weekly.**
- Compensating controls present: digest-pinned workload images, a digest-format check in `tools/delivery/module_deploy.py:502`, non-root pods with read-only root, all capabilities dropped and seccomp.
- Drift: none found in what I read.
- Residual: no image signature, and the registry accepts unauthenticated pushes (M-08). A weekly scan means a vulnerable parser in the pcap pod can live for a week, which raises the weight of M-02.

**Script device egress as a warning (2026-11-18).** Accepted, but see M-01 for the contradiction with `AGENTS.md`.

**SSH WARN mode (2026-10-14) and support-bundle capabilities in WARN (2026-11-15).** Code matches: `ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/discovery/SshHostKeyPolicyStore.java:37-41` permits only `read`, plus the four named bundle capabilities, never failover and never after a rejection. Acceptance requires the exact phrase and re-checks the pin inside one transaction (`:155-185`; `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/api/SshHostKeyController.java:36`).

## 5. What looks solid

- **Credential store:** AES-256-GCM, 12-byte random nonce, 32-byte key enforced, key from a mounted file (`ui2/platform-core/src/main/java/com/securityexpert/nexus/ui2/platform/CredentialStoreCipher.java:38-56`). Views never carry a secret (`ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/credential/CredentialAdministration.java:117-124`). All four credential actions need `security_admin` (`ActionRegistry.java:498-501`).
- **Route authorization:** an unmapped route is refused (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/RouteActionGate.java:79-84`). Class 1 is refused for every role before RBAC (`GateChain.java:147-149`). Machine sessions are read-only apart from a closed list (`GateChain.java:98-102`, `:206-221`).
- **Internal port:** closed path list (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/MachinePortConfiguration.java:42-58`, `:112-119`), NetworkPolicy by component (`56-service-internal.yaml:41-73`), constant-time digest comparison (`ScriptRunnerInternalController.java:151-157`).
- **Diagnostic reads:** command text comes from the classpath fixture, must also resolve to a SIGNED_OFF class 0 gate row in the database, and the stored command must equal the rebuilt one (`DiagnosticRead.java:61-115`, `:142-149`). A database row alone cannot widen what is sent.
- **Static-route preview:** strict per-field patterns (`ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/staticroute/StaticRoutePreview.java:67-81`), re-validated in the worker (`ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/staticroute/StaticRoutePreviewJobExecutor.java:272`), each read tied to a resolved gate with a pre-contact ledger entry (`:785-829`).
- **SSH transport:** `StrictHostKeyChecking=yes` with a custom repository, exact fingerprint equality, and mismatch refused except in the ratified WARN case (`SshExecTransport.java:249`, `:302`, `:1232-1261`).
- **Script execution pod:** no service-account token, no secret in env, read-only root, dropped capabilities, deadline, default-deny policy, cluster/node/database addresses blocked (`ScriptRunPodSpec.java:164-228`, `:528-539`, `:622-629`). The broker role cannot read Secrets (`61-script-runner-deployment.yaml:69-71`). The per-run session is revoked at finish (`ScriptRunDispatchService.java:289`).
- **Packet upload:** id validation, format by magic bytes, size and store caps, random storage key, streamed to disk (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/packetanalysis/PacketCaptureStore.java:124-165`, `:254-270`), owner check before change (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/api/PacketAnalysisController.java:223`). The pod's egress is limited to DNS and the database (`58-packet-analysis-deployment.yaml:253-272`).
- **Local login:** Argon2 with a dummy verifier for unknown names (`ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/security/LocalCredentialVerification.java:29-39`).
- **XML parsing of device output:** DOCTYPE and external entities disabled in the parsers found (for example `ui2/worker/src/main/java/com/securityexpert/nexus/ui2/worker/discovery/pan/PanoramaXmlSupport.java:46-49`).
- **Host edge:** default-drop input chain, NodePorts blocked from outside, HTTP redirected to HTTPS, TLS 1.2+ with AEAD suites (`nexus-host-firewall.nft:28-43`, `deploy/hosta/traefik-config.yaml:14-32`). Secure cookie is on (`10-configmap.yaml:32`).

## 6. Top 5 fixes in recommended order

1. **M-01: decide and record the script device path, then gate it.** Add a per-target `writes: allowed`, script-usable credentials only, and `security_admin` to run device-target scripts. It is the only free-text route to a firewall and the constitution currently says it is refused.
2. **M-02: give the pcap pod its own restricted database login and put the database NetworkPolicy into the deploy set.** This removes the shortest path from the lowest-privilege persona to an administrator session.
3. **M-03: fail closed when TOFU enrollment fails and restrict first use to `read` jobs.** A recovery write should not be the first contact with an unverified host.
4. **M-04: make the masking advice fail closed for unknown body types and add the return-type test.** This stops the next silent aiview leak instead of finding it afterwards.
5. **M-05, M-06, M-07: tighten the three remaining trust edges.** Move LDAP to certificate mode, check the upload host key before authentication, and refuse non-HTTPS Palo Alto addresses. Each is small and each protects a credential in transit.

---

Instructions received: the brief "Mythos 5.2 security review brief — Overwatch device-facing attack surface" (Status DRAFT, 2026-12-15) as supplied in full, followed by one appended sentence: "You are Fable, acting as the neXus product and systems architect. The repository is your working directory; read what you need. Write the whole design document as your reply text; do not create or edit files." Per the brief, the "design" framing was ignored and this reply is a security review report.


<!-- stderr -->
Warning: this sign-in ends between 2026-12-16 and 2026-12-19 (in 1 day at the earliest). Renewing it does not move those dates. Run claude auth login before then, or use claude setup-token for unattended jobs.
