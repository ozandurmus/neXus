# Read-only API account for other systems: contract

## Status

`FROZEN` -- PO APPROVED 2026-12-30. His words after the proposal: "IP verebilirim. Sonraki Adımlar > Hızlıca mimariyi fable
üzerinden bağlayalım ve geliştirmeye geçelim" (all of them in section 11). Reviewed by Fable the same day
(`READ_ONLY_API_ACCOUNT_FABLE_REVIEW_2026_12_30.md`, verdict "FREEZE AFTER THE NAMED CHANGES"); section 12 says what became of
each finding. It authorizes the lanes of section 10, in their order. Scope: `PO_DECISION_RECORD_2026_12_30_READ_ONLY_API_ACCOUNT.md`.
A database account is not part of it.

An API account lets another system read stored network, route, device, network map and policy data over HTTPS with a key,
without password, session or role. Code paths are under `ui2/service/src/main/java/com/securityexpert/nexus/ui2/service/`.

## 1. What is reused from the machine session, and what is not

The machine session is `E2E_MACHINE_IDENTITY_DRAFT.md` (FROZEN), V99. The `aiview-e2e` identity is not widened.

| Part | Reuse | Why |
|---|---|---|
| SHA-256 digest of a 256-bit random token, constant-time comparison (`api/MachineSessionController.java`) | the method | Right for a random secret. The storage is new: one digest in a Kubernetes Secret cannot serve many accounts, expiry or revocation. |
| Port of its own behind a NetworkPolicy (`security/MachinePortConfiguration.java`) | the pattern | A new port, because 8086 must stay unreachable from outside. |
| Masked view (`IS_REPLAY_VIEWER_ATTRIBUTE`, `privacy/PrivacyMaskingResponseBodyAdvice.java`) | as it is | The one masking authority; no second masker. |
| Read-only refusal (`GateChain.machineWriteRefusal`) | no | It lets 17 POST actions through (`isReadOnlyPost`), among them collections. An API account gets none. |
| Session row, cookie, roles `viewer` + `replay_viewer` | no | One active session per identity: parallel callers would end each other's. A role opens every read route of its actions, and a route added later joins by itself. |
| `authz_decisions` row per request | no | `session_id` is mandatory there (V2), it has no retention and no place for what was asked. Section 7 has its own table. |

**Amendment to C3.** `UI2_0_C3_IDENTITY_SESSIONS_RBAC_CONTRACT.md` (FROZEN) sends every request through gates E1 to E6. Its
Amendment A-2026-12-30, written with this freeze, adds a second path for the API port only: E1 becomes key, account and address
(sections 2, 4), E2 and E3 stay the same lookup in `ActionRegistry`, run by a new `GateChain` method that takes no session, E4
becomes the allow-list (section 3). The path of people and of the machine session does not change.

## 2. Identity and key

- **Account**: opaque id, display name, purpose, responsible person, masked or real, allowed addresses, on or off. Its
  actor is `api:<account id>`. It has no role binding, so an action with a required role refuses it. All four
  actions behind the listed routes require one, so only the allow-list opens them. Side effect: the lookup of section 3.1 answers
  without policy names, because the controller asks for `policy_read` itself.
- **Key**: `owk_<key id>_<secret>`, read by position: the key id is 16 lowercase hex characters, random and not secret; the
  secret is 32 bytes from `SecureRandom` as 43 base64url characters. Any other shape is an unknown key. Stored: key id, SHA-256
  of the whole key, created, expires, revoked. Never the key. "Last used" is read from the usage table, so a request does not
  write the key row.
- **Create**: a `security_admin`, in a normal session, with a reason. The answer shows the key once, with
  `Cache-Control: no-store`; it cannot be shown again. No aiview, machine or API identity can manage accounts.
- **Expiry**: every key has one: 180 days (Product Owner: 6 months at first). The number is a product setting for new keys;
  "never" does not exist. A notification goes out 30, 14 and 3 days before.
- **Rotate**: creates a second key; the old one works until revoked or expired. At most two live keys per account.
- **Revoke**: one key, or the account. It counts from the next request: the key row is read for each request, not cached.
- **Presenting it**: only the header `Authorization: Bearer <key>` over HTTPS, never a query, path, cookie or body. A
  session cookie on the API port is refused. The caller must verify the server certificate.
- **Refusal**: unknown, wrong, expired, revoked, switched off, wrong address: always the same `401 API_KEY_REFUSED`, with
  the same work done, so a thief does not learn that a key is good: for an unknown key id the digest is compared, in constant
  time, with a fixed one. The real reason is in the usage record only.
- **Replay**: whoever holds a key can replay it. TLS stops that on the wire; a replayed read changes nothing and is
  limited by address, expiry and rate. Signed requests are left out: heavier for every caller.
- **Too many failures**: 10 answers `401` to one address in 5 minutes; for the next 15 minutes that address gets `429` in place of
  each further `401`. Only `401` counts, never `403`, `400` or a limit. **A request with a good key from an allowed address is
  not refused by this block**, so nobody can stop an account with wrong keys. Every kind of `401` counts, or the missing `429` would show that a key
  is good. The table is in memory, 10,000 addresses, the oldest leaves first.
- **No key in a URL, log, audit row, error or support bundle**; errors carry closed codes only.

## 3. Limits in the gate, before any controller

Order, first failure wins: product switch, key, account switch, address, rate limits, method, route, query.

1. **Port.** Keys work only on the API port (number fixed in lane 5), under `/read-api/v1`. A request wrapper
   removes that prefix from the request URI and the servlet path alike, never a forward, so the gate and Spring judge the same
   path. The raw path must be plain: `//`, `.` or `..` as a segment, `;`, `\`, an encoded `/`, `\`, `.`, `;` or `%`, or a slash
   at the end gives `403`. On 8080 a key is never read; on the API port nothing but the table below exists.
2. **Method.** `GET` and `HEAD` (looked up as its `GET`; `HEAD` has no route entry today). Others: `403`.
3. **Route.** The request is resolved against the full route map (`security/routes/ModuleRoutes.java`), and the route key
   found must be in the closed list; so a new literal route beside a listed wildcard is refused. Anything else, also an
   unknown path, a static file or a probe: `403 API_ROUTE_NOT_ALLOWED`.
4. **Query.** Only the listed parameters; names are compared exactly, after decoding. Another name, or the
   same name twice, is `400 API_PARAMETER_NOT_ALLOWED`. This keeps `format=csv` out.
5. `RouteActionGate` checks the route again from the request attribute `ui2.gate.apiAccount` that the filter set; a client
   cannot set one. The attribute says masked or real; on the API port a request without it is refused.

### 3.1 The allow-list

Class is the data class of `PRIVACY_AND_DATA_HANDLING.md` with **real** names. Masked, the same routes give CLASS 1.

| Existing route (`GET`) | Returns | Parameters | Class |
|---|---|---|---|
| `/api/v2/ipam/networks` | IPAM networks: block, VLAN, zone, role, environment | `page`, `size`, `block`, `vlan`, `description`, `zone`, `role`, `environment`, `state`, `conflict`, `suggested` | 2 |
| `/api/v2/ipam/dc-networks` | data center networks: network, VLAN, VRF, tenant, site | `page`, `size` | 2 |
| `/api/v2/ipam/dc-networks/lookup` | the data center network of an address; masked: refused by the service | `address` | 2 |
| `/devices` | firewalls and managers: name, model, version, role, cluster, addresses, serial and platform facts, identity check as words, state (**) | none | 2 |
| `/devices/*` | one device with the same facts (**) | none | 2 |
| `/devices/*/inventory` | interfaces, **routes** and HA facts per context (**) | none | 2 |
| `/clusters/*/inventory` | the same for a cluster | none | 2 |
| `/api/v2/generic-devices` | switches, routers, ACI, load balancers: list, connection and read state (**) | none | 2 |
| `/api/v2/generic-devices/*` | one of them with its stored tables, among them **routes** (**) | `table`, `filter`, `offset`, `limit` | 2 |
| `/api/v2/topology` (*), `/api/v2/topology/map` (*) | network map: state and counts; units, networks, links | none | 2 |
| `/api/v2/topology/exits` (*) | where paths leave the map | none | 2 |
| `/api/v2/topology/map/nodes/*/routes` | the **routes** of one unit of the map | none | 2 |
| `/api/v2/policy/tree` | managers, domains, policies | `source`, `container`, `device` | 2 |
| `/api/v2/policy/policies/*` | one page of rules (200) | `page`, `q` | 2 |
| `/api/v2/policy/policies/*/rules` | one rule | `ruleId` | 2 |
| `/api/v2/policy/devices/*` | the policy of one firewall, one page | `policy`, `page`, `q` | 2 |
| `/api/v2/policy/domains/*/objects` | address, service and group objects, one page (200) | `source`, `page`, `q`, `type` | 2 |
| `/api/v2/policy/domains/*/gateways` | firewalls of a domain, one page | `source`, `page` | 2 |
| `/api/v2/policy/objects/*` | one object with its members | `device`, `policy` | 2 |

(*) Opens only after lane 4, see 3.2. Rule names and comments are free text that people typed and may hold a person's name.

(**) **Fields withheld.** These bodies also carry fields of subjects that section 3.3 excludes. On the API port they are removed at
every depth before the answer is written, masked or real: credentials (`login_account`, `login_held`, `login_refused`,
`last_login_at`, `hold`), jobs (`job`, `last_job`, `latest_job_state`, `latest_job_type`, `latest_job_terminal_reason`,
`onboarding`, `check_requested`) and backups (`backup_target`, `backup_receiver_supported`). People's screens keep them. The file of
`ReadOnlyApiFieldPinTest` is the field contract of each route; lane 3 reviews it once in full, and a further field of an excluded
subject is withheld the same way.

### 3.2 Reads that start work: excluded

| Route | What it starts |
|---|---|
| `/api/v2/topology`, `/topology/map`, `/topology/exits` | With real names each calls `requestRefreshCheck()` (`policy/TopologyController.java`), which can start a background rebuild of the map. aiview does not trigger it. Excluded until an API account does not trigger it either (lane 4). |
| `/api/v2/policy/devices` (list) | Starts a background count of distinct rules when policies changed (`PolicyDistinctRuleCache.want`). Stays excluded; `/api/v2/policy/tree` gives the list. |
| `/devices/*/https-certificate` | Reaches no device, but writes permission decisions tied to a session. Stays excluded. |

The listed reads answer from the database or stored artefacts; this was read in the code, `ReadOnlyApiNoWorkTest`
(lane 3) has to prove it. A masked read may store a new pseudonym, as it does for aiview.

### 3.3 Never on the list

Sessions, users, roles, credentials, SSH trust, audit log, jobs, settings, backups, configuration text, administrator
accounts, packet analysis, support bundles, system logs, scripts, reports, sanitizer, Splunk, failover, change jobs, files
(`*.csv`, `*.xlsx`, `*.zip`) and `/internal/**`. Policy change history (names administrators) and hygiene lists (much
processor time) are left out too. Adding a route is an amendment.

## 4. Source addresses

**Rule.** Each account has a list of addresses or networks; an empty list means no access. A very wide network is warned
about, not refused.

**What the deployment files show today: the real client address is not proven.**
- The service calls `getRemoteAddr()` and has no forwarded-header setting (`service/src/main/resources/application.yml`).
  Behind the Ingress that is the proxy's address.
- `deploy/hosta/traefik-config.yaml` sets neither `forwardedHeaders` nor `externalTrafficPolicy`.
- Traefik documentation: outside forwarded headers are untrusted by default and the sender's address is appended to
  `X-Forwarded-For`; the standard `Forwarded` header passes through unchecked.
- Kubernetes documentation: the default policy `Cluster` hides the client address, `Local` keeps it. Which address
  Traefik itself sees on HOST-A is **UNKNOWN** and must be measured.
- Port 8080 is open to every pod in the cluster (`deploy/ui2/56-service-internal.yaml`), so a header there is forgeable.

**Design.**
1. Only the API port trusts a header, and a NetworkPolicy admits only the ingress proxy to it. The existing policy opens
   8087 to 65535 to everyone and policies add up, so its range must leave the API port out. That HOST-A enforces
   NetworkPolicy was measured (`ANALYSIS_CONTAINER_DESIGN_2026_11_05.md`, 11.1, M6).
2. The address is the **last** element of `X-Forwarded-For`, over all header lines: the one our own proxy wrote. Earlier
   elements, `Forwarded` and `X-Real-Ip` are ignored. OpenShift's router appends by default
   according to its documentation; what it does there is **UNKNOWN** until measured.
3. No header, an unreadable last element, a cluster address or the address of a further proxy in front: refused.
4. **Condition for switching on**: on HOST-A, a request from an allowed server shows its own address, one from another
   machine shows that one, and one with a forged `X-Forwarded-For` still shows the sender. The usage record
   holds the address of refused requests too, so this is measured with the product switch off; it stays off until then.

## 5. Limits that protect the service

The Product Owner expects more requests, so an account is not held tight. People's screens are protected by the
service-wide limits, which no account setting can lift.

**Per account**: settings of the account, changed by a `security_admin` with a reason, valid from the next request.

| Setting | Starting value | Before | Range |
|---|---|---|---|
| Requests a minute | 600 | 60 | 1 to 6,000 |
| Whole lists of all devices a minute (`/devices`, `/api/v2/generic-devices`, `/api/v2/topology/map`) | 30 | 6 | 1 to 600 |
| Requests at the same time | 4 | 2 | 1 to 8 |

**For all accounts together**: product configuration.

| Limit | Starting value | What it protects |
|---|---|---|
| Connector of the API port: own threads | 16 | People's requests run on the threads of port 8080; the API cannot take one of them, also not with wrong keys or slow callers. |
| Key checks at the same time | 2, others wait up to 2 seconds, then `429` | Wrong keys cannot take the database: a check is one read by primary key. |
| Answers being made at the same time | 8 | With the key checks, 10 of the 20 database connections of the service (`boot/DatabaseConfiguration.java`); 10 stay for people. |
| Policy reads at the same time | 1 of the 4 places in `PolicyBulkhead` | People keep 3. A second policy read waits up to 5 seconds **before** the bulkhead, holding no database connection, and only then gets `429`. When people hold all 4 places, the bulkhead's own `503 POLICY_BUSY` with `Retry-After` still comes and is recorded as `BUSY`. |
| Page size | 500 rows; the `limit` of one device's table allows 100,000 today and is cut to 5,000 | The answer. The table is read whole for each page, so pages of 500 would cost the service more, not less. The cut is said in the answer. |
| Size of one answer | 32 MB, then `413 API_ANSWER_TOO_LARGE`, recorded | Memory: the answer is held until it is recorded (section 7). 8 at once are 256 MB of a 6 GB heap. |

The inventory of one device or cluster has no pages either. It is not counted as a whole list: 300 devices at 30 a minute would
take 10 minutes, which is the tightness the Product Owner does not want. The parallel limit and the answer size bound it.

**Why these values.** For a person the gate already does a session read and one `authz_decisions` insert for each request; an
API request costs the same two steps, a key read and one usage insert (section 7). 600 a minute is 10 a second, and with 4 at
the same time each may take 0.4 seconds before the parallel limit is what counts. 30 whole lists a minute is one every 2
seconds, far more than stored data changes. How long each listed route takes and how large its largest answer is with real data is not
measured. Lane 3 measures both, among them `/api/v2/generic-devices/*`, which builds the whole device list and reads all tables of
the device for each call, and the role reads of the IPAM routes. The largest real answer must fit the size limit. Only the
starting values may follow from that, not the design.

**A limit answers `429` with `Retry-After`. It never switches an account off or revokes a key**; after `Retry-After`
the account can go on. A limit that is reached often shows on the account's page, so that it can be raised. Counters are in memory of the one replica; a second
replica would double them.

## 6. Real or masked names

- **Masked (default).** The account sees what aiview sees: pseudonyms, no real address or serial, no address lookup.
  Good for trying the connection and for counts; another system cannot match it with its own data.
- **Real.** The answers are CLASS 2, "local-only": hostnames, addresses, serials, topology, rules. The receiving system
  becomes a second place that holds them and must be protected like Overwatch. Choosing it needs a reason and is audited.
- The choice belongs to the account; no request can change it, and if it cannot be read the request is refused. Changing
  masked to real revokes the account's keys. AI agents: the choice on the account decides (Amendment B-2027-01-01).

## 7. Records: every request

- **Management**: create, change, rotate, revoke, switch, limits: one `audit_log` row each with person and reason (table
  trigger). The digest is redacted there.
- **First use**: the first accepted request of a key from an address writes one row in `api_account_key_address` (key id,
  address, first seen; a parallel second insert does nothing); its trigger writes one `audit_log` row. So `audit_log` says
  which key was used from where, and the usage table says everything else.
- **Every request**: one row in `api_account_usage`:

| Column | Content |
|---|---|
| time, duration | when the request came, milliseconds until the answer was ready |
| account, key id, client address | who; the key id is not secret |
| method, route | the route key of the list, for example `/devices/*/inventory` |
| ids | the values in the place of `*`, as the caller sent them: the device, cluster, policy or object asked for |
| parameters | the listed query parameters with their values, as the caller sent them, for example `page`, `address`, `q` |
| result, status | closed code (`OK`, `KEY_EXPIRED`, `ADDRESS_REFUSED`, `RATE_LIMITED`, ...) and HTTP status |
| rows, bytes | rows in the answer (empty where the answer is no list), bytes before compression |
| requests | 1; more only in a summary row, see below |

- **No record, no answer.** The answer is built in memory, the row is inserted, then the first byte is sent. If the insert
  fails: `503` and no data leaves; a refusal whose row cannot be written is `503` too. A caller that breaks off after the insert is still recorded; the record can say too much, never too little. `HEAD` is
  recorded with 0 bytes and no rows.
- **Cost.** One insert of about 500 bytes with its two indexes (account and time; time), in its own short transaction, without
  a trigger. The gate writes such a row for each permitted request of a person today. No request updates a row.
- **Never stored**: the key or any part of its secret, its digest, the `Authorization` header or any other header, the answer
  or a field of it, and the text of anything not on the list: an unknown path is "not on the list", an unknown parameter
  is "parameter not allowed", because a caller may have put a key there. A value longer than 200 characters is cut; a value
  that looks like a key (`owk_`) is replaced before storing; control characters are removed.
- **Refusals** are recorded the same way with their real reason; an unknown key is "unknown". To keep a flood from filling
  the disk, refusals above 60 a minute from one address, or 600 a minute from all, share one summary row for that minute with
  the exact number in `requests`. Accepted requests are never summed up.
- **Who may read it**: a `security_admin`, by the right that reads the audit log (`audit_log_read`); not aiview. The table is CLASS
  2 for every account, also a masked one, because it holds addresses and search text the caller typed: never in a support
  bundle, a shared report or Splunk forwarding.
- **Retention**: setting "keep API usage", 180 days, 30 to 730. A key lives 180 days; when a leak is found, everything that
  key ever read can still be listed. A daily pass removes older rows in batches; the service role has no right to change a row,
  and removal goes through one database function that refuses rows younger than 30 days. `audit_log` rows stay.
- **Size**: 10,000 requests a day make about 5 MB a day and 0.9 GB in 180 days. One account at its starting limit, 600 a
  minute day and night, makes about 430 MB a day and 78 GB; the table size stands on the account page, a notification goes out
  at 10 GB, and the disk alert of the product covers the rest.
- **Notification**: a new account or key, first use from a new address, use of a revoked or expired key, a good key from
  a refused address, unusual volume (section 9).

## 8. Switches

1. Product switch "API access", off by default, `security_admin` with a reason. **This stops all keys at once**: every
   key is refused from the next request; accounts and keys stay.
2. "Revoke all keys": ends every key for good, for a suspected leak, and turns the product switch off.
3. Account switch, off when created.
4. A switch that cannot be read gives `503`, never "on". Without the ingress rule of lane 5 nothing is reachable anyway.

## 9. Threats

| Threat | What limits it | What remains |
|---|---|---|
| Stolen key | useless outside the allowed addresses; expiry; revocation counts at once; notification | a thief on the allowed server reads what the account reads |
| Stolen database copy | digests of random 256-bit secrets cannot be turned back | none known |
| Insider: administrator makes an account for private use | reason, responsible person, audit row, notification to all `security_admin` | one administrator is enough; a second approval is not planned |
| Forged address | section 4: own port, proxy only, last element | open until the three measurements exist |
| Flood on the API port, with or without a key | own threads, two key checks at once, summary rows for refusals: people are not reached | other API callers wait or get `429` while it lasts |
| Mass export | pages, rate, no files, a record of each request; a notification when a day's bytes pass three times the account's usual day | a slow full copy is possible; that is the purpose of the account |
| New read route added later | the list is closed; `ReadOnlyApiAllowListTest.everyRouteOutsideTheListIsRefused` walks the full route map | none: a new route is refused until the list and the test both change |
| New field in a listed route | `ReadOnlyApiFieldPinTest` pins the field names per route; a new one fails the build until reviewed | a changed meaning of an old field |
| A listed read starts work later | `ReadOnlyApiNoWorkTest` calls every listed route, then finds no new job and no map rebuild | work it does not look for |

## 10. Build plan

Each lane ships alone and changes nothing for people. Migration numbers come from `reserve-migration.sh`.

| Lane | Content | Tests that prove it |
|---|---|---|
| 1 Accounts and keys | migration: `api_account`, `api_account_key`, `api_access_setting` with audit triggers, redaction and grants; admin routes for `security_admin`. No key opens anything yet. | key shown once; digest only; expiry, two live keys, revoke; 403 for every other role and aiview; `AuditCoverageCompletenessTest`, `AuditRedactionPolicyTest`, `ModuleDatabaseOwnershipArchTest` |
| 2 Screen | Administration > Access and identity > new tab "API accounts": list, create, key shown once, rotate, revoke, addresses, masked or real, limits, switches, "Revoke all keys" | screen tests; the key is not in the page after closing; locked for aiview |
| 3 Gate and usage | migration: `api_account_usage`, `api_account_key_address`; API port, filter, allow-list without (*), limits, masking, usage, notifications. Not reachable from outside. | `ReadOnlyApiAllowListTest` (list equals a literal copy; every other mapped, ungated and unknown route 403; every method but GET and HEAD 403; `..`, `//`, `;x=1`, `%2F`, `%2e` and a slash at the end on each listed route: refused, or the handler Spring selects is the listed one; unlisted and doubled parameters 400); every route reachable on the API port passes the API gate, and E2 and E3 run (C3 test `AG-J2`, extended, not relaxed); a good key is served while its address is throttled; one identical 401 for each reason; no key in logs or errors; last-element and forged-header cases; limits from the account's settings, a limit never changes an account; people's requests are answered while the API port is full; one usage row for each request with ids and parameters, usage failure gives 503, no key text in any row; `ReadOnlyApiFieldPinTest`, no withheld field in any answer and all of them still on port 8080; `ReadOnlyApiNoWorkTest`; answer above the size limit 413; times and sizes measured; masked answers hold no real test name |
| 4 Network map | `TopologyController` asks for no refresh when `ui2.gate.apiAccount` is set; the three (*) routes join the list | rebuild count stays 0 for a real-names account and is unchanged for people |
| 5 Reachability | `deploy/`: (1) container port and Service port of the API; (2) an ingress rule for the path `/read-api/v1` to it, on each host rule of `60-ingress.yaml`; (3) in `56-service-internal.yaml` the range 8087 to 65535 split around the port, and a rule that admits only the ingress proxy (`kube-system` on HOST-A; on the corporate platform its namespace is UNKNOWN until read there); (4) a second OpenShift Route with that path. `externalTrafficPolicy: Local` for Traefik if the measurement needs it. Guarded path: needs the Product Owner's release. | manifest tests; the three measurements of section 4, recorded |
| 6 First account | the Product Owner switches on; one masked account from one address, then the real one | real use seen in usage and audit; revoke tried once |

## 11. Answers of the Product Owner (2026-12-30 14:20)

His words: "saatte bir kayıt derken? Daha fazla istek gelebilir. Anahtarın 90 günlük olması süreci zorlaştırabilir ilk etapta
6 ay. Logların detayı güzel olur. Giriş ayarı direk değiştirilebilir sorun yok. IP verebilirim. Sonraki Adımlar > Hızlıca
mimariyi fable üzerinden bağlayalım ve geliştirmeye geçelim"

| Question | Decided | Where |
|---|---|---|
| 1. From which addresses? | He names them. They are entered in the product, never in the repository. | 4 |
| 2. Real or masked? | Asked when the first account is opened; masked is the default. | 6 |
| 3. How long is a key valid? | 6 months at first: 180 days. | 2 |
| 4. May the entry point of the server be changed? | Yes, directly, also in business hours. The three measurements stay the condition for switching on. | 4 |
| 5. One audit line per hour? | No. Every request is recorded in detail. | 7 |
| More requests may come | Limits are settings per account with higher starting values. | 5 |

## 12. The Fable review and what became of it

`READ_ONLY_API_ACCOUNT_FABLE_REVIEW_2026_12_30.md`, unaltered. Each finding was checked in the code on 2026-12-30. No blocker is
open and no finding contradicts a decision of section 11.

| Finding | Weight | Holds? | Result |
|---|---|---|---|
| F1 C3 amendment not written | BLOCKER | yes | Section 1; C3 Amendment A-2026-12-30, same commit. |
| F2 removal of the prefix undefined | BLOCKER | yes, for another reason | Section 3, item 1, and the test. The claim that a forward skips Spring Security does not hold: in Spring Boot 4.0.11 its filter covers all dispatcher types. The two forms of the path are real. |
| F3 failure block stops a good account | SHOULD | yes | Section 2. Wider than proposed: every `401` counts, else a missing `429` would show that a key is good. |
| F4 key cannot be parsed; unknown key id is faster | SHOULD | yes | Section 2. |
| F5 "column filters" undefined | SHOULD | yes | Section 3.1, nine names. |
| F6 `/devices` holds more than said | SHOULD | in part | Section 3.1, (**). `identity_check` holds words and a time, no fingerprint, key or address (`DeviceRegistrationController.toIdentityCheckBody`), so it stays. |
| F7 credential facts in the generic list | SHOULD | yes | Withheld, (**). |
| F8 lists without pages, memory | SHOULD | in part | Answer size limit, measurements, larger pages for tables. Inventory of one device does not count as a whole list: it would make the limit tight against his decision (section 5). |
| F9 the bulkhead answers `503` | SHOULD | yes | Section 5. |
| F10 usage table is always CLASS 2 | SHOULD | yes | Section 7. |
| F11 deployment objects | SHOULD | yes | Section 10, lane 5; section 4. |
| F12 first use twice at once | NOTE | yes | Section 7. |
| F13 undefined terms | NOTE | yes | Sections 2, 5, 7. |
| F14 "denied" only with a required role | NOTE | yes | Section 2. |
| F15 attribute for lane 4 | NOTE | yes | Sections 3 and 10. |
| F16 wrong class name | NOTE | no | `PolicyDistinctRuleCache` exists (`ui2/persistence-policy`); `PolicySnapshotRepository.distinctRules()` calls its `want`. |
| F17 parameter rules, `HEAD` | NOTE | yes | Sections 3 and 7. |

## Sources

Read 2026-12-30 through a search summary, not page by page; the versions on HOST-A and on the corporate platform must be
checked in lane 5: <https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/>,
<https://kubernetes.io/docs/tasks/access-application-cluster/create-external-load-balancer/>,
<https://docs.redhat.com/en/documentation/openshift_container_platform/4.14/html/networking/configuring-routes>.

---

## Amendment A-2026-12-30: which features an account may read

**FROZEN -- PO APPROVED 2026-12-30.** His words: "Ayrıca API'de verilecek usera hangi featurelerin gösterileceği de seçilebilsin."
(Which features the user given in the API gets to see must be selectable too.) The text above stays as it is; this adds to sections
2, 3, 3.1, 7 and 10. The closed list of section 3.1 does not grow.

**Features.** Each route of section 3.1 belongs to exactly one. A route added later needs one too, or a test fails.

| Feature | Routes (`GET`) |
|---|---|
| `IPAM` | `/api/v2/ipam/networks`, `/api/v2/ipam/dc-networks`, `/api/v2/ipam/dc-networks/lookup` |
| `FIREWALLS` | `/devices`, `/devices/*`, `/devices/*/inventory`, `/clusters/*/inventory` |
| `OTHER_DEVICES` | `/api/v2/generic-devices`, `/api/v2/generic-devices/*` |
| `NETWORK_MAP` | `/api/v2/topology`, `/api/v2/topology/map`, `/api/v2/topology/exits`, `/api/v2/topology/map/nodes/*/routes` |
| `POLICY` | the seven routes under `/api/v2/policy/` |

1. **The choice belongs to the account.** A `security_admin` makes it, with a reason, when the account is created or changed; the
   change needs the revision and leaves its audit row, as every other change does. No request can change it. Nothing is chosen for a
   new account.
2. **Empty means nothing.** An account without a feature may read nothing, as an empty address list means no access. It is warned
   about, not refused. Accounts that existed before this amendment have the empty set.
3. **Order of section 3**: product switch, key, account switch, address, rate limits, method, route, **feature**, query.
4. **Refusal**: `403 API_ROUTE_NOT_ALLOWED`, the same answer as for a route that is not on the list. The usage row holds the route
   and the real reason `FEATURE_NOT_ALLOWED`.
5. **It counts from the next request**: the set is in the row that is read for each request. `RouteActionGate` checks it again from
   the request attribute. A stored word that is not known opens nothing; a row that cannot be read is `503`, as before.
6. **`HEAD`** is judged as its `GET`.
7. **Keys stay.** Adding or taking away a feature revokes no key. (Masked to real still does, section 6.)
8. **A feature closes routes, not facts.** An answer of one feature can carry facts that another feature also shows. No field is cut
   for that (Amendment A-2026-12-31 closes the single device of the other kind);
   `READ_ONLY_API_ACCOUNT_FEATURES_DELIVERY_NOTE_2026_12_30.md` lists them for the Product Owner to decide.

---

## Amendment A-2026-12-31: a single device follows the chosen feature

2026-12-31, closes a gap of Amendment A-2026-12-30 (held for review before release). A device is of the kind the two device lists give
it (`GenericDevices`): a Generic Device is `OTHER_DEVICES`, every other device is `FIREWALLS`. On the API port a device of a kind
that is not chosen is answered like a device that does not exist (`404 NOT_FOUND`); the usage row holds `FEATURE_NOT_ALLOWED`.

| Route (`GET`) | Asked with | Answers |
|---|---|---|
| `/devices/*`, `/devices/*/inventory` | `FIREWALLS` or `OTHER_DEVICES` | a device of a chosen kind |
| `/clusters/*/inventory` | `FIREWALLS` | a cluster whose members are all of a chosen kind |

The other routes of the table of Amendment A-2026-12-30 are unchanged.

## Amendment B-2027-01-01: the choice made on the account is the permission

`FROZEN` -- PO APPROVED 2027-01-01: "API tarafında ben user yaratıyorsam ve canlı veri seçiyorsam izin vardır seçmiyorsam yoktur
kafana göre ek kısıt uygulama" ("On the API side, if I create a user and choose live data, there is permission; if I do not choose
it, there is none; do not apply extra restrictions of your own").

When the account is set to real names, its key may be used with real names by whoever holds it, an AI agent included; no second
approval is asked. When it is set to masked, the answers are masked. This is an exception under `AGENTS.md`, "Product Owner
exceptions", for the API port only.
