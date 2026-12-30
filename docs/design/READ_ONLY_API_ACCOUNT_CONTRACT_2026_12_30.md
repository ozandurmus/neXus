# Read-only API account for other systems: contract

## Status

`DO NOT FREEZE` -- 2026-12-30. Complete for review; waits for the answers to section 11. It authorizes no code, migration
or deployment change. Scope: `PO_DECISION_RECORD_2026_12_30_READ_ONLY_API_ACCOUNT.md`. A database account is not part of it.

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
| `authz_decisions` row per request | no | `session_id` is mandatory there (V2), and it is one row per request without retention. Section 7 replaces it. |

**Amendment needed.** `UI2_0_C3_IDENTITY_SESSIONS_RBAC_CONTRACT.md` (FROZEN) sends every request through gates E1 to E6.
Freezing this contract adds a second path for the API port only: E1 becomes key and address (sections 2, 4), E2 and E3
stay, E4 becomes the allow-list (section 3). The path of people and of the machine session does not change.

## 2. Identity and key

- **Account**: opaque id, display name, purpose, responsible person, masked or real, allowed addresses, on or off. Its
  actor is `api:<account id>`. It has no role binding, so code that asks for a role gets "denied".
- **Key**: `owk_<key id>_<secret>`. The key id is random and not secret. The secret is 32 bytes from `SecureRandom`,
  base64url. Stored: key id, SHA-256 of the whole key, created, expires, revoked, last used. Never the key.
- **Create**: a `security_admin`, in a normal session, with a reason. The answer shows the key once, with
  `Cache-Control: no-store`; it cannot be shown again. No aiview, machine or API identity can manage accounts.
- **Expiry**: every key has one; proposed 90 days (question 3). A notification goes out 14 days and 3 days before.
- **Rotate**: creates a second key; the old one works until revoked or expired. At most two live keys per account.
- **Revoke**: one key, or the account. It counts from the next request: the key row is read for each request, not cached.
- **Presenting it**: only the header `Authorization: Bearer <key>` over HTTPS, never a query, path, cookie or body. A
  session cookie on the API port is refused. The caller must verify the server certificate.
- **Refusal**: unknown, wrong, expired, revoked, switched off, wrong address: always the same `401 API_KEY_REFUSED`, with
  the same work done, so a thief does not learn that a key is good. The real reason is in the usage record only.
- **Replay**: whoever holds a key can replay it. TLS stops that on the wire; a replayed read changes nothing and is
  limited by address, expiry and rate. Signed requests are left out: heavier for every caller.
- **Too many failures**: 10 refusals from one address in 5 minutes give `429` for 15 minutes to that address, in a
  bounded table. An account is never locked by failures: that would let anyone stop it, and 256 bits cannot be guessed.
- **No key in a URL, log, audit row, error or support bundle**; errors carry closed codes only.

## 3. Limits in the gate, before any controller

Order, first failure wins: product switch, key, account switch, address, failure and rate limits, method, route, query.

1. **Port.** Keys work only on the API port (number fixed in lane 5), under `/read-api/v1`. That prefix is removed and
   the rest is looked up. On 8080 a key is never read; on the API port nothing but the table below exists.
2. **Method.** `GET` and `HEAD` (looked up as its `GET`; `HEAD` has no route entry today). Others: `403`.
3. **Route.** The request is resolved against the full route map (`security/routes/ModuleRoutes.java`), and the route key
   found must be in the closed list; so a new literal route beside a listed wildcard is refused. Anything else, also an
   unknown path, a static file or a probe: `403 API_ROUTE_NOT_ALLOWED`.
4. **Query.** Only the listed parameters; another one is `400 API_PARAMETER_NOT_ALLOWED`. This keeps `format=csv` out.
5. `RouteActionGate` checks the route again from the request attribute the filter set; a client cannot set one.

### 3.1 The allow-list

Class is the data class of `PRIVACY_AND_DATA_HANDLING.md` with **real** names. Masked, the same routes give CLASS 1.

| Existing route (`GET`) | Returns | Parameters | Class |
|---|---|---|---|
| `/api/v2/ipam/networks` | IPAM networks: block, VLAN, zone, role, environment | `page`, `size`, column filters | 2 |
| `/api/v2/ipam/dc-networks` | data center networks: network, VLAN, VRF, tenant, site | `page`, `size` | 2 |
| `/api/v2/ipam/dc-networks/lookup` | the data center network of an address; masked: refused by the service | `address` | 2 |
| `/devices` | firewalls and managers: name, model, version, role, addresses, state | none | 2 |
| `/devices/*` | one device with serial and version facts | none | 2 |
| `/devices/*/inventory` | interfaces, **routes** and HA facts per context | none | 2 |
| `/clusters/*/inventory` | the same for a cluster | none | 2 |
| `/api/v2/generic-devices` | switches, routers, ACI, load balancers: list and state | none | 2 |
| `/api/v2/generic-devices/*` | one of them with its stored tables, among them **routes** | `table`, `filter`, `offset`, `limit` | 2 |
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
   elements, `Forwarded` and `X-Real-Ip` are ignored. OpenShift's router appends by default, so the rule holds there.
3. No header, an unreadable last element, a cluster address or the address of a further proxy in front: refused.
4. **Condition for switching on**: on HOST-A, a request from an allowed server shows its own address, one from another
   machine shows that one, and one with a forged `X-Forwarded-For` still shows the sender. The usage record
   holds the address of refused requests too, so this is measured with the product switch off; it stays off until then.

## 5. Limits that protect the service

| Limit | Value | Answer |
|---|---|---|
| Requests per account | 60 a minute | `429` with `Retry-After` |
| Whole lists without pages (`/devices`, `/api/v2/generic-devices`, `/api/v2/topology/map`) | 6 a minute per account | `429` |
| At the same time | 2 per account, 4 for all accounts | `429` |
| Policy reads at the same time, all accounts | 1 of the 4 places in `PolicyBulkhead`, so people keep 3 | `429` |
| Page size | 500 rows; `limit` of one device's table allows 100,000 today and is cut to 500 | cut, and said in the answer |

Starting values, kept in configuration and counted in memory of the one replica; a second replica would double them.

## 6. Real or masked names

- **Masked (default).** The account sees what aiview sees: pseudonyms, no real address or serial, no address lookup.
  Good for trying the connection and for counts; another system cannot match it with its own data.
- **Real.** The answers are CLASS 2, "local-only": hostnames, addresses, serials, topology, rules. The receiving system
  becomes a second place that holds them and must be protected like Overwatch. Choosing it needs a reason and is audited.
- The choice belongs to the account; no request can change it, and if it cannot be read the request is refused. Changing
  masked to real revokes the account's keys. AI agents keep to the AIView rule of `AGENTS.md`: masked accounts only.

## 7. Audit

- **Management**: create, change, rotate, revoke, switch: one `audit_log` row each with person and reason (table
  trigger). The digest is redacted there.
- **Use**: a table `api_account_usage` with one row per account, key id, route key, client address, result and **hour**,
  carrying count, bytes, first and last time. Each request raises its row before the answer is sent; if that fails, it is
  `503` and no data leaves. The first request of each row writes one `audit_log` row, so each use is covered by an audit
  row and the exact number stands in the usage table (question 5).
- **Size**: all 20 routes from one address with one key around the clock make 480 audit rows a day for good answers.
- **Refusals** are counted the same way with their real reason; an unknown key is "unknown", never its text. At most 100
  addresses an hour get their own row, the rest share one row "other addresses".
- **Not recorded**: query values, device and policy ids, answers. The audit says which kind of data, not which device.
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
| Mass export | pages, rate, no files, usage per hour; a notification when a day's bytes pass three times the account's usual day | a slow full copy is possible; that is the purpose of the account |
| New read route added later | the list is closed; `ReadOnlyApiAllowListTest.everyRouteOutsideTheListIsRefused` walks the full route map | none: a new route is refused until the list and the test both change |
| New field in a listed route | `ReadOnlyApiFieldPinTest` pins the field names per route; a new one fails the build until reviewed | a changed meaning of an old field |
| A listed read starts work later | `ReadOnlyApiNoWorkTest` calls every listed route, then finds no new job and no map rebuild | work it does not look for |

## 10. Build plan

Each lane ships alone and changes nothing for people. Migration numbers come from `reserve-migration.sh`.

| Lane | Content | Tests that prove it |
|---|---|---|
| 1 Accounts and keys | migration: `api_account`, `api_account_key`, `api_access_setting` with audit triggers, redaction and grants; admin routes for `security_admin`. No key opens anything yet. | key shown once; digest only; expiry, two live keys, revoke; 403 for every other role and aiview; `AuditCoverageCompletenessTest`, `AuditRedactionPolicyTest`, `ModuleDatabaseOwnershipArchTest` |
| 2 Screen | Administration > Access and identity > new tab "API accounts": list, create, key shown once, rotate, revoke, addresses, masked or real, switches, "Revoke all keys" | screen tests; the key is not in the page after closing; locked for aiview |
| 3 Gate and usage | migration: `api_account_usage`; API port, filter, allow-list without (*), limits, masking, usage, notifications. Not reachable from outside. | `ReadOnlyApiAllowListTest` (list equals a literal copy; every other mapped, ungated and unknown route 403; every method but GET and HEAD 403); one identical 401 for each reason; no key in logs or errors; last-element and forged-header cases; limits; usage failure gives 503; `ReadOnlyApiFieldPinTest`; `ReadOnlyApiNoWorkTest`; masked answers hold no real test name |
| 4 Network map | an API account triggers no rebuild; the three (*) routes join the list | rebuild count stays 0 for a real-names account and is unchanged for people |
| 5 Reachability | `deploy/`: service port, ingress rule, NetworkPolicy, `externalTrafficPolicy: Local` for Traefik if the measurement needs it; OpenShift route. Guarded path: needs the Product Owner's release. | manifest tests; the three measurements of section 4, recorded |
| 6 First account | the Product Owner switches on; one masked account from one address, then the real one | real use seen in usage and audit; revoke tried once |

## 11. Questions for the Product Owner

1. From which server addresses may the first system connect? *Recommendation: one or two exact addresses, no network.*
2. Should the first account see real or masked names? *Recommendation: start masked to try the connection, then real,
   because another system cannot use masked addresses.*
3. How long should a key be valid? *Recommendation: 90 days, with reminders.*
4. May we change the entry point of the Overwatch server so that Overwatch sees the caller's real address?
   *Recommendation: yes, outside business hours; without it the address limit cannot be trusted and the API stays off.*
5. Is one audit line per hour, account, address and kind of data enough, with the exact number of reads beside it?
   *Recommendation: yes; a line for each single read would fill the audit log.*

## Sources

Read 2026-12-30 through a search summary, not page by page; the versions on HOST-A and on the corporate platform must be
checked in lane 5: <https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/>,
<https://kubernetes.io/docs/tasks/access-application-cluster/create-external-load-balancer/>,
<https://docs.redhat.com/en/documentation/openshift_container_platform/4.14/html/networking/configuring-routes>.
