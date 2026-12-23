# F5 BIG-IP read-only topology source — exact-literal command gate proposal

## Status

**DRAFT -- DO NOT FREEZE. Every row: PROPOSED -- awaiting PO approval.** This document is the T0 exact-literal
proposal of `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) section 6 for the F5 BIG-IP kind: the network-device
command gate (`docs/AI_DEVELOPMENT_PROTOCOL.md` "Network-device command gate") applied to the iControl REST reads
F0-F7 of TS design section 3.3, the read-set additions of `TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md`
(DRAFT) section 4.4, and two optional rows that are a PO question (T1 Q-3). An iControl REST read is a
network-device read exactly like a CLI read; the same gate columns apply. Movement: `DOCS`.

It approves no request, gate row, frequency, command context or credential use. No request has been sent to any
BIG-IP, and no code exists for any row. It does not touch the capability gate registry. Written from official
documentation read on 2026-12-16 (section 8), without contacting any device, host or Tufin server.

**Build status (2026-12-17, PO order network -> load balancer -> APIC; the orchestrator started this step).** The ten
request literals F0a, F1-F9 are in the gate registry as `MEASUREMENT_ONLY` rows `f5_measure_f0a`, `f5_measure_f1` ..
`f5_measure_f9` (migration V408, fixture `gate_registry_fixture.yaml`), byte-identical to section 3, class 0 read, 30 s, retry
none. `GateResolver` resolves that state `UNKNOWN`, so no collection, diagnostic read or capability step can issue them; only
the security_admin-started `f5_bigip_command_measurement` job (typed intent on `POST /api/v2/diagnostics`, no UI) can, each row
only while the server setting `UI2_F5_MEASURE_ALLOWED` names it (empty by default: nothing runs; a read row named without F0a
refuses the whole setting). Vendor token `f5_bigip` is registered `DRAFT` over `https` (role gateway) through add-single /
add-batch with no confirm job, like `cisco_nxos`. The section 4 projection is the only stored output (`system_log_measurement`,
vendor `f5_bigip`). No request has been sent: the worker has no iControl REST channel, because the existing HTTPS device client
trusts by endpoint pinning and 2026-11-14 Q4 requires bank-CA chain validation (a T2 precondition, section 4), so every job is
refused `F5_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE` before contact. This is still not the per-command execution approval of the
2026-09-26 amendment. Open: the bank-CA channel (its own build and review), and, as for Nexus, how a `DRAFT` unit is admitted
to the measurement job under FROZEN EC-J1.

**Addendum 2026-12-23** (this document stays DRAFT; no row is approved by it). The iControl REST channel is built on the
endpoint certificate pin (`PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md`), which supersedes the bank-CA
wording of this document for this vendor until bank-CA validation replaces it.

Planned step: PO 2026-12-16 09:00 (chat, `po-decisions` log): "network (Nexus) -> LB (F5) -> APIC; research
commands guided by what Tufin does; F5 and APIC gate proposals follow after Nexus". Shape, columns and approval path
follow `NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md`.

Approval path for each row (AGENTS.md, PO amendment 2026-09-26, ad hoc parser diagnostics; TS design section 6):
the Product Owner reviews the exact code, the exact literal, the target scope and the sanitized output projection
(section 4), and approves that one literal. "Approval of one command does not approve the next." The approved rows
are then issued in **one** PO-approved measurement run (T3) against the PO-chosen F5 pair. Only after the
measurement record is committed may a row be proposed for the live read set (T4: gate rows in a migration and the
gate fixture, a later build with its own PO approval).

Authority: `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED; Q2 roles, Q4 bank-CA TLS, Q5 frequency,
Q6 one unit per pair, Q7 names hashed, Q11 versions reported by the team, Q13 "Prensipte onay" — approval in
principle, exact literals come back after T3); `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md`
(RATIFIED; Q2 topology source, no inventory; Q5 Tufin never an input; Q11 first pair); `PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md`
(RATIFIED; D4 the F5 account is role Auditor, all partitions). AGENTS.md "Network action taxonomy", "Vendor
semantics law", "Raw-evidence law", "Identity law", "Diagnostic-path law".

## 1. What Tufin does (reference, not authority)

Source: Tufin knowledge centre "Monitoring F5 BIG-IP" (T-F5-1), footer "Version TOS 5", read 2026-12-16. Recorded as
reference only; no Tufin behaviour authorizes an Overwatch request (2026-12-15 record Q1, Q5).

| Item | What T-F5-1 states |
| --- | --- |
| Access | SSH ("Select whether to use SSH (preferred) or Telnet"); "The device must be configured to use SSH version 2". No iControl REST or SOAP use is described |
| User and role | "make sure that you have an F5 user that has a policy that has all the permissions you require"; "The user must have Terminal Access set to `tmsh`". **No role is named** (Auditor, Guest, Administrator: not stated) |
| Visibility and change tracking (revision) | `list auth partition`; `list ltm node` (and recursive); `list ltm pool` (and recursive); `list ltm snat-translation recursive`; `list ltm snatpool recursive`; `list ltm virtual recursive`; `list net route-domain partition id strict vlans`; `list net route`; `list net self`; `show running-config` (and recursive); `show sys clock`; `show sys version`; `show running-config sys global-settings` |
| Dynamic topology | `list auth partition`; `list ltm node`; `list ltm pool`; `list net route-domain partition id strict vlans`; `list net self`; `show net route static dynamic field-fmt` |
| Use | "Enable Topology: Collects routing information for building the network Map"; which objects feed the map is not stated (the Map page T-F5-3 has an "F5 devices" row with no description) |
| Partitions | an option "This device has Partitions configured"; partitions are imported after a first (empty) revision of the parent device (T-F5-2) |
| NAT, stand-alone SNAT | `ltm nat` and `ltm snat` are **not** on either list |

Observations that shape this proposal:

- Tufin reads configuration through tmsh and the full running configuration; Overwatch reads targeted REST
  collections and never the running configuration (raw-evidence law; TS design 3.4 "never issued").
- Tufin enumerates partitions (`list auth partition`) and reads `parent`-less route domains (`partition id strict
  vlans`); T1 F5-F3b shows `parent` changes the route lookup, so F3 keeps it.
- Tufin's topology group reads the runtime route table (`show net route static dynamic field-fmt`). F2 reads the
  configured routes only (`CONFIG_DERIVED`, 2026-11-14 Q10); no official source read in this pass gives the REST form
  of the runtime table, so none is proposed (section 5).
- Tufin reads neither stand-alone SNAT nor NAT. Whether Overwatch should is T1 Q-3 (rows F8, F9, PO question FQ-3).

## 2. Values common to every row

| Gate item | Value |
| --- | --- |
| 2 Class | `CLASS_0_READ` for F1-F9 (`GET` only). F0a is a **session start**, a `POST` that creates an authentication token on the BIG-IP; it changes no configuration object and is stated as its own class line in its row. No `PUT`, `PATCH` or `DELETE` is proposed (F0b is not proposed, section 3) |
| 3 Vendor / platform / shell / context | F5 BIG-IP, LTM module, iControl REST over HTTPS (port 443 unless the registration says otherwise), proposed kind token `F5_BIGIP` (TS design 2.2; not yet in any registry). From the worker that already runs device jobs, through `HttpsDeviceClient` (no redirects, same-host paths only). TLS: the server chain validated against the bank CA installed by security_admin, certificate names the endpoint; any failure refuses the connection **before** F0a sends a credential (TS design 2.3, 2026-11-14 Q4). The Palo Alto "TLS verification disabled" decision does not extend here. No browser-to-device path |
| Account | Dedicated local account, role **Auditor**, partition access "All" (D4 of the 2026-12-16 record; F5-ROLES: "read-only access to all configuration data on the system, except for ARP data, archives, and support tools", "All partitions (mandatory)"). Password in the credential store, kind `api_password`, referenced by `credential_reference_id`; never a literal in code, config, log or this document |
| 4 Timeout | 30 s per request; response cap 16 MiB; run ceiling 15 minutes (TS design 2.6) |
| 5 Retry | None. A failure, timeout or refusal ends that request with its outcome class; the run continues with the next row. A failed F0a ends the run (`AUTH_FAILED`) |
| 6 Maximum frequency per endpoint | Measurement: **exactly one PO-approved run** against one unit of the PO-chosen pair (the first endpoint that answers; recorded by ordinal only). After approval (T4): per TS design 2.6 and 2026-11-14 Q5 — one run per source at a time, daily in the 06:00 admission window plus manual runs, at most 2 requests per second, at most two source runs at once across all sources |
| 7 Session reuse | One F0a per run; the one token is sent as `X-F5-Auth-Token` on every row of that run; requests strictly serial; no second token, no parallel request to the same endpoint; logins serialized per `address:port`. No token refresh; the token is never written to disk, log or audit row |
| Paging | No `$top` / `$skip` is proposed. The measurement records `nextLink` / `totalItems` presence per row; a response that carries `nextLink` is `TRUNCATED` and is not used in part. A paged form, if needed, comes back as a new proposal |
| Partitions | No `$filter=partition eq ...` is proposed. Whether an unfiltered collection `GET` by an Auditor token returns objects of every partition is `UNKNOWN` (M-F1, section 4); section 3 row notes and PO question FQ-5 |
| Route-domain encoding | No row puts an address or object name in the URI, so the `%` → `%25` URI rule (F5-UG161 "About reserved ASCII characters") never applies. In response values an address may carry `%<id>` (T1 F5-D2). The parser splits it off and keeps `<id>` as an opaque string; it is joined to F3 `id` only by an exact comparison of F3's decimal rendering with the suffix string (no leading-zero stripping, no other normalization; AGENTS.md identity law). An address without a suffix gets context `UNKNOWN` until M-F2 settles the partition-default rule |
| Literal wire form | Sent byte for byte as written in the row, including `$select` with a literal `$` and unencoded commas (the form shown in F5-UG161 "About query parameters"). A client that re-encodes the query produces a different literal, which is not approved |
| Output handling | In memory only. The body is parsed by an allowlist-driven streaming parser: only the keys in the row's "parse scope" are materialized; every other subtree (named per row in column 9) is skipped without being materialized, logged or stored. Response headers are not logged. The raw body is discarded after parsing (raw-evidence law) |
| Masking | Object names are stored only as a keyed hash plus a masked label (2026-11-14 Q7); addresses through `SubnetPreservingIpMasker` for masked roles (TS design 2.7). Never printed in chat, docs, Git metadata or support reports |
| Field names | Every JSON field name in the parse scope is **`UNVERIFIED` until measured**, even where the F5 API reference lists it; the reference carries only its own documentation version 0.9.1 and states no BIG-IP range |
| Version range | F5-API: `UNSTATED`. F5-UG161: "Version 16.1", "also applicable to later versions". F5-ROLES: 17.0.0 - 21.0.0. Route-domain notation (T1 F5-D2): 14.1.0 - 21.0.0. The bank's BIG-IP version per unit is reported by the network team (2026-11-14 Q11), never read |

## 3. The rows

Columns: 1 why required; 8 unsupported behaviour; 9 secret-bearing output risk (subtree classes dropped **before**
parsing); 10 safe telemetry; parse scope (every field name `UNVERIFIED` until measured); partition / route-domain
behaviour; Auditor; Tufin cross-reference (section 1, reference only); official source (section 8 keys); status.
Items 2-7 are section 2 for every row unless the row says otherwise.

### 3.1 Session

| # | Exact literal | Class | 1 Why | 8 Unsupported behaviour | 9 Secret risk | 10 Safe telemetry | Parse scope | Auditor | Tufin | Source | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F0a | `POST /mgmt/shared/authn/login` with header `Content-Type: application/json` and body `{"username":"<USER>","password":"<SECRET>","loginProviderName":"tmos"}`; `<USER>` and `<SECRET>` filled only by code from the credential-store reference (kind `api_password`) | **Session start, not a configuration write.** A `POST` that makes the BIG-IP issue an authentication token; no configuration object is created or changed. Never console-submittable; issued only as the first request of a run | Non-admin users "must request a token" (F5-UG161); the Auditor account cannot use basic authentication | 401 → run `FAILED (AUTH_FAILED)`, nothing stored replaced, no further row issued (T1 CT-3: some versions refuse non-admin REST users until the team repairs `iControl_REST_API_User` permissions; that repair is the team's action, never Overwatch's). Any other non-200 or non-JSON → `FAILED (SESSION_START_FAILED)`. A remote (LDAP / RADIUS / TACACS) account would need a different `loginProviderName`; not proposed (FQ-6 asks for a local account) | **High.** The request body carries the password; the response carries the token and, per the F5-UG161 sample, `username`, `address` (the client address), `partition`, `groupReferences`, `selfLink` with the token id. Body never logged; request built in memory from the store; response: only `token.token` (memory) and `token.timeout` kept, everything else skipped | Status class; `token.timeout` number (M-F10); presence booleans of `token.token` and `token.timeout`; `token.partition` value class `ALL_MARKER` / `OTHER` (never the value) | `token.token`, `token.timeout` | Yes per F5-UG161 ("As of version 12.0, a user automatically has access to REST resources, but all user must acquire a token"); refusal possible per CT-3 (M-F8) | Tufin logs in over SSH (tmsh terminal access); no REST login | F5-UG161 "Requesting a token for iControl REST authentication", "About external authentication providers" | PROPOSED -- awaiting PO approval |
| F0b | **Not proposed. The token is left to expire.** | — | Session end | — | — | — | — | — | — | No official source read in this pass documents a per-token `DELETE /mgmt/shared/authz/tokens/<TOKEN>`. F5-UG161 has no logout. F5 bug pages show only a **collection** `restcurl -X DELETE /shared/authz/tokens` as an on-box workaround (F5-BUG1853721, F5-BUG1787517), which would remove tokens beyond the run's own and is never issued. T1 4.3 graded F0b MEDIUM from a release-note excerpt; this pass did not find the statement in the part of that note it read (section 6, C-1) | Not proposed (left to expire) |

Token lifetime and limits: F5-UG161 states "The lifetime of the token is eight hours" in its text, while its own
response sample shows `"timeout":1200` and F5-BUG1967589 states tokens "will only expire after 20 minutes" (T1 CT-2,
unresolved, reported). A run ceiling of 15 minutes is inside both. At most 100 active tokens per user from 13.1
(F5 K44237337, search excerpt only, MEDIUM): one run per day plus manual runs leaves at most a few unexpired tokens.
Tokens are bound to the client address by default (`httpd.matchclient`, T1 via F5-K20752925, MEDIUM), so the token is
used only from the worker that obtained it. No `PATCH` of the token timeout (K43590271 describes one) is proposed:
it is a write.

### 3.2 Reads

| # | Exact literal | 1 Why | 8 Unsupported behaviour | 9 Secret risk (subtrees skipped before parsing) | 10 Safe telemetry | Parse scope (`UNVERIFIED` until measured) | Partition / route domain | Auditor | Tufin | Source | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F1 | `GET /mgmt/tm/net/self?$select=name,partition,fullPath,address,vlan,floating,trafficGroup` | Self IPs: the LB's own data-plane addresses (`LB_SELF`, `LB_FLOATING`), attachment VLAN, and the automap source set (T1 F5-S2) | 400 on the query → `QUERY_FORM_REJECTED`, class `FAILED`; the unfiltered form is **not** a fallback (it would be a new literal). Non-JSON → `NOT_JSON`. Empty `items` is a result | None documented (F5-API `net_self` lists no secret field). Not selected, therefore not expected: `description`, `appService`, `fwEnforcedPolicy`, `fwStagedPolicy`, `servicePolicy`, the allow-service list, `fw-*` subcollections. If any of these appears despite `$select`, it is skipped and counted | Item count; value classes of `floating` (count per class); count with `%<id>` suffix; count per `trafficGroup` hash (number of distinct groups only) | `name`, `partition`, `fullPath` (hash + label); `address` (with prefix, `%<id>` split off); `vlan` (hash); `floating`; `trafficGroup` (hash) | M-F1: distinct partition-hash count. API reference names the partition key `tmPartition`, the guide's response samples show `partition` (M-F13) | Read-only access "Most objects on the system, in all partitions" (F5-ROLES); REST sufficiency M-F8 | `list net self` (both Tufin groups) | F5-API `net_self`; F5-UG161 "About query parameters" (`$select`); T1 F5-F1a-c | PROPOSED -- awaiting PO approval |
| F2 | `GET /mgmt/tm/net/route?$select=name,partition,fullPath,network,gw,tmInterface,blackhole,pool` | Configured static routes per route domain; next-hop kind `IP` / `INTERFACE` / `DISCARD` (`blackhole`) / `UNKNOWN` (`pool`, or none of the four). Delta vs TS F2: adds `blackhole`, `pool` (T1 4.4) and `fullPath` | As F1. A route with none of `gw`, `tmInterface`, `blackhole`, `pool` → next-hop kind `UNKNOWN` | None documented. Not selected: `description`, `appService`, `mtu` | Item count; count per next-hop field present; count of `network` in keyword form (`default`, `default-inet6`) vs prefix form (M-F5); count with `%<id>` | `name`/`partition`/`fullPath` (hash + label); `network`; `gw`; `tmInterface` (hash); `blackhole`; `pool` (hash; the gateway pool is not read) | As F1. Whether connected or dynamic entries appear is UNKNOWN (M-F6); rows stay `CONFIG_DERIVED` | As F1 | `list net route` (revision); Tufin's topology group reads the runtime table instead (`show net route static dynamic field-fmt`) | F5-API `net_route`; T1 F5-F2a-c | PROPOSED -- awaiting PO approval |
| F3 | `GET /mgmt/tm/net/route-domain?$select=name,partition,fullPath,id,parent,strict,vlans` | Routing contexts, their VLANs, the parent lookup chain (T1 F5-F3b) and cross-domain isolation (F5-F3c). Delta vs TS F3: adds `parent`, `strict` (T1 4.4) and `fullPath` | As F1. A `parent` that names no read route domain, or `strict` not `enabled` → context `UNKNOWN (LB_CONTEXT_UNPROVEN)` | None documented. Not selected: `description`, `appService`, `bwcPolicy`, `fwEnforcedPolicy`, `fwStagedPolicy`, `ipIntelligencePolicy`, `securityNatPolicy`, `servicePolicy`, `flowEvictionPolicy`, routing-protocol list, `fw-*` and `security-nat-rules` subcollections | Route-domain count; count with `parent` present; value classes of `strict`; VLAN-membership count | `name`/`partition`/`fullPath` (hash + label); `id` (opaque, compared as in section 2); `parent` (hash); `strict`; `vlans` (hashes) | Route domain 0 is in `Common` (F5-UG161 "About administrative partitions"); partition-default route domains are not in this row (T1 F5-D2, UNKNOWN) | As F1 | `list net route-domain partition id strict vlans` (both groups; Tufin does not list `parent`) | F5-API `net_route-domain`; T1 F5-F3a-c, F5-D2 | PROPOSED -- awaiting PO approval |
| F4 | `GET /mgmt/tm/ltm/virtual?expandSubcollections=true` | Virtual servers: destination, mask, source, protocol, pool, source translation, address / port translation, VLAN scope, enabled state, type flags; **presence** of iRules and LTM policies (`LB_PROGRAMMABLE_LOGIC`). Expansion is needed because an unexpanded `policiesReference` is a link only and cannot show whether policies are attached (F5-UG161 sample) | 400 or non-JSON → `FAILED`. `nextLink` present → `TRUNCATED`, not used. A virtual server with an unknown type marker → kind `UNKNOWN` | No password, key or certificate field is documented on `ltm_virtual`; iRules appear by **name** only, never bodies (F5-API). Skipped before parsing: `profilesReference` items (profile names, may name SSL profiles and so certificate use), `policiesReference` items beyond their count, `fwRulesReference`, `fw-active`, `fw-enforced-policy-rules`, `fw-staged-policy-rules`, `security-nat-rules`, `securityNatPolicy`, `metadata` (free-text `value`), `description`, `appService`, `auth`, `securityLogProfiles`, `persist`, `fallbackPersistence`, `clonePools`, `lastHopPool`, `perFlowRequestAccessPolicy`, `servicePolicy`, `ipIntelligencePolicy`, `relatedRules`, `trafficClasses`, rate and connection-limit fields. `rules` is reduced to a count; its names are not kept | Virtual-server count; counts with `rules` non-empty, with ≥ 1 policy item; counts per type flag present (`ipForward`, `l2Forward`, `reject`, `stateless`, `internal`, `dhcpRelay`; M-F4); `translateAddress` / `translatePort` present / absent (M-F3); `sourceAddressTranslation.type` value classes; count with deprecated `snat` / `snatpool` non-empty; destination form classes (partition prefix, `%<id>`, IPv6 `.` port) (M-F2) | `name`/`partition`/`fullPath` (hash + `VS-` label); `destination` (partition prefix, address, `%<id>`, port split); `mask`; `source`; `ipProtocol`; `pool` (hash); `sourceAddressTranslation.type`, `.pool` (hash); `translateAddress`; `translatePort`; `vlansEnabled`, `vlansDisabled`, `vlans` (hashes); `enabled`, `disabled`; type flags above; `rules` count; policy item count | As F1; `destination` carries the partition prefix in the guide's sample (T1 F5-V0, MEDIUM) | As F1 | `list ltm virtual recursive` (revision group only; not in Tufin's topology list) | F5-API `ltm_virtual`; F5-UG161 "About sub-collection expansion"; T1 F5-V0-V11, F5-S1, F5-T1 | PROPOSED -- awaiting PO approval |
| F5 | `GET /mgmt/tm/ltm/pool?expandSubcollections=true` | Pools and their members (the VIP → member translation); `allowSnat`, `allowNat` (T1 F5-S4); FQDN members (`LB_MEMBER_ADDRESS_DYNAMIC`, T1 F5-M2). Delta vs TS F5: adds `allowNat` and `fqdn` presence (T1 4.4) | As F4. A member with an `fqdn` structure carrying a name → address `UNKNOWN (LB_MEMBER_ADDRESS_DYNAMIC)` | No secret field documented on `ltm_pool` or `ltm_pool_members`; monitor passwords live in monitor objects, which are not read. Skipped before parsing: pool `monitor`, `description`, `appService`, `metadata`, `profiles`, load-balancing and queue fields; member `monitor`, `state`, `session` (health not read, 2026-11-14), `description`, `appService`, `metadata`, `ratio`, `priorityGroup`, `dynamicRatio`, `connectionLimit`, `rateLimit`, `logging`, `profiles`; `fqdn.name` reduced to a presence boolean (a host name) | Pool count; member count; counts of `allowSnat` / `allowNat` per value class; FQDN-member count; `ephemeral` true count; member address form classes (M-F2) | Pool `name`/`partition`/`fullPath` (hash + `POOL-` label); `allowSnat`; `allowNat`; members: `name` (`node:port`, hash; port taken after the last `:` for IPv4, IPv6 separator UNKNOWN), `address`, `ephemeral`, `fqdn` presence, `fqdn.autopopulate` | As F1 | As F1 | `list ltm pool` (both groups), `list ltm node` (members' addresses come with this row) | F5-API `ltm_pool`, `ltm_pool_members`; T1 F5-M1, F5-M2, F5-S4 | PROPOSED -- awaiting PO approval |
| F6 | `GET /mgmt/tm/ltm/snatpool?$select=name,partition,fullPath,members` | SNAT pools: the source set of `sourceAddressTranslation.type` `snat`. Delta vs TS F6: `$select` added so that `description` and `appService` are not sent | As F1 | None documented. Not selected: `description`, `appService`, `trafficAccelerationStatus` | SNAT-pool count; member-reference count | `name`/`partition`/`fullPath` (hash); `members` (references to F7 objects; matched by exact full path) | As F1 | As F1 | `list ltm snatpool recursive` (revision group) | F5-API `ltm_snatpool`; T1 F5-S3 | PROPOSED -- awaiting PO approval |
| F7 | `GET /mgmt/tm/ltm/snat-translation?$select=name,partition,fullPath,address` | SNAT translation addresses that F6 members name | As F1 | None documented. Not selected: `description`, `appService`, idle timeouts, `arp`, `trafficGroup`, `connectionLimit` | Translation count; count with `%<id>` | `name`/`partition`/`fullPath` (hash); `address` | As F1 | As F1 | `list ltm snat-translation recursive` (revision group) | F5-API `ltm_snat-translation`; T1 F5-S3b | PROPOSED -- awaiting PO approval |
| F8 | **PO question (FQ-3), optional.** `GET /mgmt/tm/ltm/snat?$select=name,partition,fullPath,origins,translation,snatpool,automap,vlans,vlansEnabled,vlansDisabled` | Stand-alone SNATs that can translate a virtual server's traffic whose own setting is `none`, and pass non-virtual-server traffic (T1 F5-S6, F5-R1). Without it every `none` branch carries `LB_STANDALONE_SNAT_NOT_READ` | As F1. The address key inside `origins` is not documented (F5-API lists only `app-service`): until measured, origins are `UNKNOWN` and the row only proves presence | None documented. Not selected: `description`, `appService`, `metadata`, `mirror`, `sourcePort`, `autoLasthop` | SNAT count; counts per translation mode (`automap` / `translation` / `snatpool`); origin-entry count; key names inside `origins` (M-F14) | `name`/`partition`/`fullPath` (hash); `origins` (addresses once the key is measured); `translation`; `snatpool` (hash); `automap`; `vlans`, `vlansEnabled`, `vlansDisabled` | As F1 | As F1 | Not on Tufin's lists | F5-API `ltm_snat`; T1 F5-S6, F5-R1 | PROPOSED -- awaiting PO approval (only if FQ-3 is answered "add") |
| F9 | **PO question (FQ-3), optional.** `GET /mgmt/tm/ltm/nat?$select=name,partition,fullPath,originatingAddress,translationAddress,vlans,vlansEnabled,vlansDisabled,enabled,disabled` | NAT objects: a NAT origin that also matches a virtual server gets the NAT translation unless the virtual server has a SNAT pool (T1 F5-S7) | As F1 | None documented. Not selected: `description`, `appService`, `arp`, `autoLasthop`, `trafficGroup`, `unit` | NAT count; enabled / disabled counts; count with `%<id>` | `name`/`partition`/`fullPath` (hash); `originatingAddress`; `translationAddress`; `vlans`, `vlansEnabled`, `vlansDisabled`; `enabled`, `disabled` | As F1 | As F1 | Not on Tufin's lists | F5-API `ltm_nat`; T1 F5-S7, F5-P4 | PROPOSED -- awaiting PO approval (only if FQ-3 is answered "add") |

Issue order within the one run: F0a, F3, F1, F2, F7, F6, F5, F4, then F8, F9 if approved. Route domains first (every
address needs its context), small and name-light collections next, the two expanded collections last (largest
responses, most skipped subtrees). Ten requests at most; at 2 per second the run takes well under the 15-minute
ceiling unless a response is slow.

Common fallback rule: a `$select` row that fails, or a `$select` key that turns out to be wrong (M-F7, M-F13), is
**not** retried in another form. The corrected literal comes back to the PO as a new proposal with the measurement
record attached.

## 4. Measurement run and its sanitized projection

Preconditions (none met today): T2 merged (topology-source registry, bank-CA trust manager, credential reference;
TS design section 6); the bank CA chain installed by security_admin; the Auditor account created (confirmed by the
PO, 2026-12-16 D4); the PO-chosen pair registered (FQ-2); the PO has reviewed the exact measurement code. The run uses
the existing controlled application path (worker, `HttpsDeviceClient`); no ad hoc client, no HOST-A jump, no browser
(AGENTS.md "Diagnostic-path law").

For each issued row the measurement produces, and the agent reports, only:

- outcome class: `OK` / `HTTP_4XX` (with the three-digit code) / `HTTP_5XX` / `NOT_JSON` / `QUERY_FORM_REJECTED` /
  `TIMEOUT` / `TLS_REFUSED` / `CHANNEL_FAILED` / `OVER_CAP`;
- elapsed milliseconds; response size bucket (< 4 KiB, < 64 KiB, < 1 MiB, < 16 MiB, larger); `items` count;
  `nextLink` present (boolean); `totalItems` present (boolean);
- the set of JSON key names seen at item level and one level below, compared with the row's documented list:
  documented names as present / absent, undocumented names as a count plus the name only if it matches
  `^[A-Za-z][A-Za-z0-9-]{0,39}$`;
- the row's value-class counts from column 10 (for example "`floating`: 2 classes", "`strict`: 1 class",
  "destinations with `%<id>`: 3");
- distinct-partition count (from hashes, never names) (M-F1);
- secret-shape booleans: any key whose name contains (case-insensitive) `pass`, `secret`, `key`, `cert`,
  `community`, `token` (outside F0a) or `apiAnonymous` (the iRule body field of `ltm rule`); no documented key of
  F1-F9 contains any of them. A `true` withdraws the row before any value is used;
- F0a only: outcome class, `token.timeout` number, `token.partition` value class.

Never reported: any address, object name, partition name, VLAN name, user name, token, header or body excerpt.
Values are hashed or counted in memory and discarded. The record is committed as
`docs/design/F5_BIGIP_MEASUREMENT_<date>.md` (one section per row, the answers to M-F1 to M-F14) before any row is
proposed for the live read set.

Measurement questions answered by that record: T1 section 5.1 M-F1 to M-F11 unchanged, plus:

| # | Question | Row | Recorded as |
| --- | --- | --- | --- |
| M-F13 | Is the partition key in responses `partition` (guide samples) or `tmPartition` (API reference), and does `$select` accept `partition` and `fullPath`? | F1-F9 | key-name presence per row |
| M-F14 | Key names inside `ltm snat` `origins` items | F8 | key-name presence |

## 5. Candidates not proposed (Tufin's list and others)

| Candidate | Source of the idea | Why not proposed |
| --- | --- | --- |
| `show running-config`, `show running-config sys global-settings` | T-F5-1 revision group | Raw configuration (raw-evidence law); TS design 3.4 never issued; no tmsh / SSH context exists for topology sources |
| `show sys version`, `show sys clock` | T-F5-1 | Versions are reported by the team (2026-11-14 Q11); evidence age is Overwatch's collection time; `/mgmt/tm/sys/*` is never issued (TS 3.4) |
| `list auth partition` (REST `/mgmt/tm/auth/partition`) | T-F5-1 both groups | Not needed if M-F1 shows unfiltered collections span all partitions. If they do not, a partition list plus per-partition `$filter` reads is a new literal family and comes back as its own proposal (FQ-5) |
| `list ltm node` | T-F5-1 | Member addresses come with F5 (`expandSubcollections`); a node read adds names and monitors, not path facts |
| `show net route static dynamic field-fmt` (runtime route table) | T-F5-1 topology group | Its REST form is not in the official sources read in this pass; F2 configured routes are accepted with `CONFIG_DERIVED` (2026-11-14 Q10). Revisit after T9 |
| `ltm virtual-address` | TS 3.3 | Destination already in F4; ARP / route-advertisement settings are not path facts in the first step |
| `ltm rule`, `ltm policy` bodies, `ltm monitor`, `ltm profile *`, `sys file ssl-*`, `sys snmp` | — | Bodies and secret-bearing objects (iRule body `apiAnonymous`, monitor passwords, certificates and keys, SNMP communities); presence alone taints the hop (TS 4.1) |
| `sys db tm.continuematching`, `sys db tm.rejectunmatched` | T1 Q-5 | `sys` never issued; asked of the team (T1 Q-5) |
| `cm *`, any `stats` path | — | HA, sync and health are not read (2026-11-14 Q6, TS 4.1) |
| `DELETE /mgmt/shared/authz/tokens/<TOKEN>` | TS F0b | No official source confirms it (section 3.1); left to expire |
| `DELETE /mgmt/shared/authz/tokens` (collection), `GET /mgmt/shared/authz/tokens` | F5-BUG1853721, F5-BUG1967589 | Deletes or lists tokens beyond the run's own; `/mgmt/shared/*` other than F0a is never issued |
| `PATCH` of a token's `timeout` | F5 K43590271 (excerpt) | A write; a run fits inside the default lifetime |
| `$top` / `$skip` paging, `$filter=partition eq ...` | F5-UG161 | Not proposed until the measurement shows the need (section 2) |

## 6. Corrections proposed to the DRAFT documents (not applied here)

The TS design and the T1 draft are not edited by this lane; these go to whoever freezes them.

| # | Document and text | This pass found | Proposed correction |
| --- | --- | --- | --- |
| C-1 | TS 2.3 "logout in a `finally` path"; TS 3.3 F0b; T1 CT-2 handling "logout (F0b) is still issued"; T1 4.3 "F0b MEDIUM (release-note excerpt only)" | No per-token logout in F5-UG161; the bug pages show only a collection delete; the release-note excerpt was not confirmed in the part read | For F5: no logout; the token is left to expire. F0b leaves the read set unless an official source is found before T4 |
| C-2 | TS 2.2 `scope` "F5 partitions (`Common` by default)" | The account is Auditor with all partitions (D4); F5-UG161 says to reach a partition other than Common "use the $filter query parameter" | Scope default "all partitions"; the read form depends on M-F1 (FQ-5) |
| C-3 | TS 3.3 F1, F2, F3, F7 `$select` lists | Partition key name differs between API reference (`tmPartition`) and guide samples (`partition`); a name is unique only within its partition | Add `fullPath` to every `$select` (it carries partition and folder); M-F13 |
| C-4 | TS 3.3 F6 without `$select` | `$select` is documented for any GET collection (F5-UG161) | Add `$select` so free-text fields are not sent |
| C-5 | T1 F5-T1 / TS 4.2: token lifetime "default 1200 s" | F5-UG161 text says eight hours; its sample and F5-BUG1967589 say 1200 s / 20 minutes | Keep as contradiction CT-2; M-F10 records the number |

## 7. Questions for the PO

| # | Question | Recommendation |
| --- | --- | --- |
| FQ-1 | Order and mode of approval | Approve row by row, each in writing: F0a first (alone it proves TLS trust, the account and the token lifetime, and reads nothing), then F3, F1, F2, F7, F6, F5, F4, then F8 and F9 if FQ-3 says so. All approved rows are then issued in **one** measurement run in the section 3 order; an unapproved row is simply not issued |
| FQ-2 | First F5 pair (2026-12-15 Q11: "the pair crossed by the most baseline flows") | Use that rule once the P2 baseline exists. If the measurement is wanted before P2, the PO names, with the network team, the pair in front of one known application (TS design section 6, "smallest valuable first step") and records the choice; the pair is referred to only by its `TSRC-` pseudonym in every record |
| FQ-3 | Add F8 `ltm snat` and F9 `ltm nat` (T1 Q-3), or keep them unread with caveat `LB_STANDALONE_SNAT_NOT_READ` on every `none` branch? | Add both to the measurement: small configuration objects, no secret field documented, and without them the one-arm-without-SNAT case can never lose its caveat. Tufin does not read them, so they add evidence Tufin lacks; F8's `origins` stays presence-only until M-F14 |
| FQ-4 | Accept F0b "left to expire" (C-1) | Yes. Revisit only if an official F5 page for the bank's version documents a per-token delete; never issue the collection delete |
| FQ-5 | If M-F1 shows that unfiltered collections return only `Common` (or only some partitions) for the Auditor token | Mark every class `PARTIAL (TOPOLOGY_SOURCE_SCOPE_NOT_READ)` for that run and bring a separate proposal: a partition-list read plus per-partition `$filter=partition eq <hash-resolved name>` reads, with its own gate rows. Do not widen this proposal in advance |
| FQ-6 | Account request text of T1 section 6 as it stands: "One local read-only account per F5 BIG-IP pair (role Auditor, all partitions), per Citrix ADC pair (system user bound to the built-in read-only command policy, default partition), and per APIC cluster (security domain all, role read-all, read privilege). REST / NITRO / API access over HTTPS with a certificate chain issued by the bank CA. Please also answer the questions in the attached list (Q-5)." | Keep the text; the F5 role is already confirmed (2026-12-16 D4). Add for F5: (1) the account is **local** (`loginProviderName` `tmos`); (2) the team confirms, before the measurement date, that the account gets a token and a 200 on a read with its own tools (CT-3); (3) the bank CA chain that signs the management certificates; (4) BIG-IP version per unit (Bug ID1070105 range, T1 F5-P3) and the db keys of T1 Q-5. No address, name or credential travels in the request text |
| FQ-7 | Accept the literal deltas against the in-principle tables (C-3 `fullPath`, C-4 `$select` on F6, F2 `blackhole`/`pool`, F3 `parent`/`strict`, F5 `allowNat`/`fqdn`) | Yes; each narrows or adds a documented field, and none adds a path, method or object family |

## 8. Sources

All read on 2026-12-16 by fetch unless marked "excerpt" (seen only in a search-result summary). Keys starting with
`T1` refer to the Sources list of `TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` section 8.

F5:

- F5-UG161: "iControl REST API User Guide Version 16.1" (PDF linked from https://clouddocs.f5.com/api/icontrol-rest/
  as "iControl REST User Guide Version 16.1+", "also applicable to later versions"; served from
  https://community.f5.com/uploads/short-url/qA72bCiMHfCgvtdcoj110LAYEHq.pdf). Sections read: "About iControl and
  authentication for user accounts" and "Requesting a token for iControl REST authentication" (p. 19-20), "About
  external authentication providers with iControl REST" (p. 21-22), "About query parameters" (p. 26-27), "Paging
  through large collections" (p. 27-28), "About sub-collection expansion" and "Expanding a sub-collection reference"
  (p. 28-30), "Returning resources from an administrative partition" (p. 31-32), "About reserved ASCII characters",
  "About REST resource identifiers", "About administrative partitions" (p. 40).
- F5-API: iControl REST API reference (documentation version 0.9.1),
  `https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_<module>_<object>.html`, read: `net_self`, `net_route`,
  `net_route-domain`, `ltm_virtual`, `ltm_pool`, `ltm_pool_members`, `ltm_snatpool`, `ltm_snat-translation`,
  `ltm_snat`, `ltm_nat`.
- F5-ROLES: https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-systems-user-account-administration/user-roles.html
  (Applies To 17.0.0 - 21.0.0), sections "User roles on the BIG-IP system", "User role permissions", "About universal
  access".
- F5-BUG1853721: https://cdn.f5.com/product/bugtracker/ID1853721.html ("User has reached maximum active login tokens";
  workaround `restcurl -X DELETE /shared/authz/tokens`; affected 15.1.0 - 17.5.1, fixed in 21.0.0, 17.1.3 and a 17.5.1 point release).
- F5-BUG1787517: https://cdn.f5.com/product/bugtracker/ID1787517.html (expired tokens not deleted after upgrade to
  17.1.2; same collection workaround).
- F5-BUG1967589: https://cdn.f5.com/product/bugtracker/ID1967589.html (tmsh `list mgmt` commands consume a token;
  "they will only expire after 20 minutes"; affected 17.1.2 up to a 17.5.1 point release).
- F5 K44237337 (100 tokens per user from 13.1) and K43590271 (default timeout 1200 s, `PATCH` to extend): excerpt
  only; https://my.f5.com/s/article/K44237337, https://my.f5.com/manage/s/article/K43590271. The my.f5.com pages
  render by script and returned no article text to the fetch.
- Release note https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/relnote-supplement-bigip-17-5-1-8.html:
  the first part read; no token `DELETE` statement found in it.
- T1 keys used: F5-TMSH, F5-RD-ID, F5-K7820, F5-K20752925, F5-K04326056, F5-K19294264, F5-K22162765.

Tufin (reference only):

- T-F5-1: "Monitoring F5 BIG-IP", https://forum.tufin.com/support/kc/latest/Content/Suite/6341.htm, sections
  "Overview", "Prerequisites", "Add a device", "Configure a monitored device"; footer "Version TOS 5".
- T-F5-2: "Importing Partitions", https://forum.tufin.com/support/kc/latest/Content/Suite/ImportPartitions.htm.
- T-F5-3: "Map", https://forum.tufin.com/support/kc/latest/Content/Suite/7755.htm (generic; "F5 devices" row without
  description).

## Cross-references

- `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) sections 2.2-2.7, 3.0, 3.3, 3.4, 6.
- `TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` (DRAFT - DO NOT FREEZE) sections 1, 4.4, 5.1, 6, 7.
- `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md`, `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md`,
  `PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md` (all RATIFIED).
- `NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md` — the shape this follows. The APIC proposal is written in a sibling lane.
- `docs/AI_DEVELOPMENT_PROTOCOL.md` — the gate's ten items.
