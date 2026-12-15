# Mythos 5.2 security review brief — Overwatch device-facing attack surface

Status: DRAFT (review input only; authorizes nothing)
Date: 2026-12-15
Requested by: Product Owner ("Mythos 5.2 support has arrived. Have it review the project and,
looking at the code where needed, propose improvements. Security must be ensured, because this
system connects directly to firewalls and security products.")
Consulted through: `scripts/consult_fable_design.py --model claude-mythos-5-2` (read-only tools:
Read, Grep, Glob). Output saved unaltered to `docs/design/MYTHOS_SECURITY_REVIEW_2026_12_15.md`.

## Role for this consultation

The script appends a sentence calling you an architect and asking for a design document. For this
run, ignore the "design" framing: you are an **independent security reviewer**. Your reply is a
**security review report**, not a design. Do not create or edit files.

## System in one paragraph

Overwatch (formerly neXus) is a network-security operations product. A Java service (`ui2/service`)
serves a browser console and API; a Java worker (`ui2/worker`, with `ui2/job-engine`) claims typed
jobs and talks to Check Point (SSH, Expert shell, `clish -c`), Palo Alto (XML API over HTTPS) and
FortiGate devices. It is mostly read-only, but narrow, ratified write paths exist: class 1
controlled recovery writes (`RB.x` contracts), network-device writes from scheduled Script
Execution runs, and single static IPv4 route add/delete. It runs on one Linux host ("HOST-A") in a
k3s cluster (namespace `ui2`) with a local image registry, Traefik ingress and PostgreSQL.

## Rules you must follow

1. Read **source, manifests and contract documents only**. Do NOT open `data/`, `output/`,
   `logs/`, `build/`, `node_modules/`, `relay/`, `.claude/`, any `*.env`, any real secret or key
   file, CAS/runtime objects or support artifacts. `deploy/**/*.example*` and secret *templates*
   are fine.
2. **Never reproduce a raw value** that looks like a hostname, IP address (other than RFC 5737
   `192.0.2.x` / RFC 3849 documentation ranges), serial number, username, password, key, token or
   certificate. If you find one, report **file + line + classification**, never the value.
   Refer to devices only by masked pseudonyms (for example `FW-TANGO-04`).
3. Ground every finding in code: give `path:line` and quote at most a few lines. Mark each finding
   `CONFIRMED` (you read the code path end to end), `PLAUSIBLE` (likely, but you could not follow
   every hop) or `QUESTION` (needs runtime/environment evidence). Do not invent code you did not
   read. Prefer fewer, well-grounded findings over a long speculative list.
4. Accepted risks are not defects. Restate them, say whether their blast radius is still bounded,
   and say if the code has drifted beyond what the decision allowed:
   - `docs/design/PO_DECISION_RECORD_2026_09_21_PAN_TLS_VERIFICATION_DISABLED.md` (RATIFIED):
     Palo Alto TLS certificate verification is deliberately off for this internal-only deployment.
     Check that the "off" is confined to the Palo Alto device path and has not leaked into LDAP,
     SAML, SMTP, support-bundle upload, advisory fetch or any other TLS client.
   - The PO has chosen fast deploy with pipeline security gates off and Trivy run weekly.
5. No device commands are run, and you propose no new device commands.

## Authority to read first (short)

- `AGENTS.md` — sections "Network action taxonomy", "Architectural invariants", "Diagnostic-path
  law", "Raw-evidence law", "Mandatory AIView inspection & post-parsing masking law",
  "Host action boundary".
- `PRIVACY_AND_DATA_HANDLING.md` (CLASS 0–3 vocabulary).
- `docs/design/PO_DECISION_RECORD_2026_09_22_SCHEDULED_DEVICE_WRITES_FROM_SCRIPTS.md` (five
  conditions for a scheduled script write).
- `docs/design/PO_DECISION_RECORD_2026_11_18_STATIC_ROUTE_CONFIGURATION_WRITES.md`.
- `docs/design/PO_DECISION_RECORD_2026_10_18_AIVIEW_PACKET_ANALYSIS_RUN.md`.
- `docs/design/PO_DECISION_RECORD_2026_09_24_HOST_A_OWNED_BY_NEXUS_AGENT_SUDO.md`,
  `docs/design/HOST_REGISTER.md`.

## Review areas (in priority order) and where to start

1. **Device credentials** — storage, encryption key handling, who can read/decrypt, where they
   flow. `ui2/persistence/.../credential/` (`CredentialStoreComposition`, `JooqCredentialRepository`,
   `CredentialRecord`, `CredentialAdministration`), `ui2/job-engine/.../bootstrap/CredentialAdministrationFactory.java`,
   `ui2/worker/.../credential/`, `ui2/service/.../script/ScriptCredentialSource.java`,
   `deploy/ui2/21-secret-credential-store-key.yaml` and the other `2x-secret-*.yaml` templates.
2. **Transport trust** — SSH host-key trust (`ui2/persistence/.../discovery/SshHostKeyPolicyStore.java`,
   `ui2/service/.../api/SshHostKeyController.java`, `ui2/worker/.../transport/ssh/`,
   `deploy/secrets/known_hosts.example`); TLS for Palo Alto (`ui2/worker/.../transport/https/`,
   `.../transport/xmlapi/`) versus every other TLS client (`ldap-adapter/.../DirectoryTrustPolicy.java`,
   `service/.../security/Saml*`, `service/.../notification/SmtpRelaySender.java`,
   `service/.../supportbundle/upload/` — `SshSupport`, `HostKeyLog`, `SftpTransfer`, `ScpTransfer`,
   `HttpsPutTransfer`). Is trust-on-first-use possible anywhere? Can an operator silently accept a
   changed host key?
3. **Command gate and action classes** — `ui2/platform-core/.../platform/ActionClass.java`,
   `ui2/service/.../service/security/ActionRegistry.java`, `ui2/capability-registry/`
   (`GateResolver`, `CapabilitySpecValidator`, `GateRegistryFixtureLoader`) and
   `ui2/capability-registry/src/main/resources/capabilities/gate_registry_fixture.yaml`. Can any
   command reach a device without resolving to a gate row of the right action class? Can a
   capability spec, a fixture row or a database row widen what is sent?
4. **Write paths and their refusal conditions** — class 1 `RB.x` recovery writes
   (`ui2/worker/.../backup/`, `.../confirm/`, `ui2/job-engine/.../policy`, failover packages);
   scheduled script writes (`ui2/service/.../script/`, `ui2/worker/.../scriptrunner/`,
   especially `ScriptRunPodSpec`, `InClusterKubernetesApi`, `ScriptSecretScanner`); static route
   writes (`ui2/service/.../staticroute/`, `ui2/worker/.../staticroute/`, `ui2/job-engine/.../staticroute/`,
   `ui2/cli/.../StaticRouteCli.java`). For each: are all ratified conditions enforced server-side,
   before the command is issued, and fail-closed? Is there a TOCTOU between check and send?
   What can a script running in the script-runner pod reach (service account, network, secrets)?
5. **No browser → device path** — the console submits typed intent (`job_type` + `entity_id`)
   against a closed registry. Check `ui2/job-engine/.../admission/`, the job submission
   controllers under `ui2/service/.../api/`, `ManualAdmissionInterceptor`, `RouteActionGate`,
   `GateChain*`. Look for any request field that becomes argv, a path, a URL, an XML API query,
   a regex, a script body or a Kubernetes object.
6. **Authentication, sessions and RBAC** — `ui2/service/.../security/` (filter chain, session
   tokens and hashing, `LoginAttemptThrottle`, local/LDAP/SAML mechanisms, `RbacEvaluator`,
   `NexusRouteActionAuthorizationManager`, `AdminWindowBypass`, `MachinePortConfiguration`,
   `NexusSecurityHeadersFilter`). Unauthenticated routes, CSRF, role escalation via role-binding
   administration, SAML signature/audience checks, the machine port.
7. **aiview masked projection** — `ui2/service/.../privacy/` (`PrivacyMaskingResponseBodyAdvice`,
   `TopologyNamePseudonymizer`, `SubnetPreservingIpMasker`, `ReportProjectionMasker`,
   `HmacKeyProvider`). Which responses bypass the advice (streams, downloads, SSE, error bodies,
   exports, reports)? Can the masking be inverted (short HMAC, small dictionary)?
8. **Secret leakage** — logging (`ui2/service/.../logging/`, worker `transcript/`, `ScriptRunLog`),
   support bundles (`ui2/service/.../supportbundle/`), sanitizer (`ui2/sanitizer`), exception
   messages returned to the browser, frontend (`ui2/frontend`).
9. **Packet Analysis upload** — `ui2/service/.../api/PacketAnalysisController.java`,
   `OfflineAnalysisController.java`, `ui2/service/.../packetanalysis/PacketCaptureStore.java`,
   `ui2/packet-analysis/`, `ui2/worker/.../packetanalysis/`, `ui2/Containerfile.packet-analysis`,
   `deploy/ui2/58-packet-analysis-deployment.yaml`. Size limits, path traversal, parser isolation
   (untrusted pcap parsed by what, with what privileges and network), case ownership for aiview.
10. **HOST-A deploy, k3s and registry** — `deploy/ui2/*.yaml` (network policies, ingress,
    service accounts/RBAC, securityContext, `54-service-status-rbac.yaml`,
    `61-script-runner-deployment.yaml`), `deploy/hosta/` (firewall, fail2ban, Traefik),
    `ui2/Containerfile*`, `tools/delivery/hosta_deploy.sh`, `tools/delivery/module_deploy.py`,
    `tools/delivery/rollback.sh`. Is the image registry reachable without auth? Are images
    pinned/signed? Does any pod run privileged or with a cluster-wide token?

## Required output format

1. **Summary** — 5 to 8 lines.
2. **Findings table** — id (`M-01`…), area, severity (CRITICAL/HIGH/MEDIUM/LOW/INFO),
   status (CONFIRMED/PLAUSIBLE/QUESTION), one-line title, `path:line`.
3. **Finding details** — for each: what, why it matters for a product that touches firewalls,
   evidence (`path:line`, short quote), concrete fix proposal (no code patch needed), and which
   AGENTS.md law or decision record it touches.
4. **Accepted risks restated** — the PAN TLS decision and the pipeline-gates decision, with
   drift check.
5. **What looks solid** — short list of controls you verified as correctly enforced.
6. **Top 5 fixes in recommended order** with a one-line reason each.
