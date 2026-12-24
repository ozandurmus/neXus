# Citrix ADC (NetScaler) read-only topology and load-balancing source -- exact-literal command gate proposal

## Status

**DRAFT -- DO NOT FREEZE. Every row: PROPOSED -- awaiting PO approval.** This is the exact-literal proposal for the
Citrix ADC source of `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) section 3.2 and
`LOAD_BALANCER_ARCHITECTURE_2026_11_05.md` section 3.2 (rows N1-N16, login, logout): the network-device command gate
(`docs/AI_DEVELOPMENT_PROTOCOL.md` "Network-device command gate") applied to NetScaler NITRO REST requests. A NITRO
read is a network-device read exactly like a CLI read; the same gate columns apply. It approves no request, gate row,
frequency, command context or credential use. No request had been sent to any NetScaler when it was written. Written from official
documentation read on 2026-12-23 (section 8), without contacting any device or host.

**Note 2026-12-24 (measured).** The fifteen literals were sent once to one unit; section 9 records the value-free
result. The document stays DRAFT and no row is approved for regular use.

**Build status (2026-12-23, PO chat: add one NetScaler as a test device and test reading).** The fifteen request literals of
section 3 are in the gate registry as `MEASUREMENT_ONLY` rows `citrix_measure_n0a` .. `citrix_measure_n13b` and
`citrix_measure_n0b` (migration V421, fixture `gate_registry_fixture.yaml`), byte-identical to section 3, class 0 read,
30 s, retry none. `GateResolver` resolves that state `UNKNOWN`, so no collection, diagnostic read or capability step can
issue them; only the security_admin-started `citrix_adc_command_measurement` job (typed intent on
`POST /api/v2/diagnostics`, no UI) can, each row only while the server setting `UI2_CITRIX_ADC_MEASURE_ALLOWED` names it
(empty by default: nothing runs; anything named without both N0a and N0b refuses the whole setting). Vendor token
`citrix_adc` is registered `DRAFT` over `https` (role gateway) through add-single / add-batch with no confirm job. The
section 4 projection is the only stored output (`system_log_measurement`, vendor `citrix_adc`). The certificate is pinned
on first contact (`PO_DECISION_RECORD_2026_12_23_CITRIX_ADC_CERTIFICATE_PINNING.md`). This is still not the per-command
execution approval of the 2026-09-26 amendment.

Approval path for each row (AGENTS.md, PO amendment 2026-09-26, ad hoc parser diagnostics): the Product Owner reviews
the exact code, the exact literal, the target scope and the sanitized output projection (section 4), and approves that
literal. The approved rows are then named in the server setting and issued in one PO-approved measurement run against
the PO-chosen test unit. Only after the measurement record is committed may a row be proposed for a live read set (gate
rows in a later migration and fixture, a later build with its own PO approval).

Authority: `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED; Q2 Citrix built-in `read-only` command policy
account, Q5 frequency, Q6 health and HA state not read, Q7 names hashed, Q11 versions reported by the team, Q13 approval
in principle only); `PO_DECISION_RECORD_2026_12_23_CITRIX_ADC_CERTIFICATE_PINNING.md` (RATIFIED, certificate trust).
AGENTS.md "Network action taxonomy", "Vendor semantics law", "Raw-evidence law", "Identity law", "Diagnostic-path law".

## 1. Scope

Only what a topology and load-balancing reading needs: the unit's forwarding modes, its own addresses and their VLANs,
its static routes, its virtual servers, what they are bound to, and the services, service groups and servers behind
them. `GET` only, apart from session login and logout. Never issued: `nsrunningconfig`, any `nsconfig` request, any
`systemfile`, `systembackup`, certificate or key resource, any `?action=`, any `/nitro/v1/stat/` request, any `POST`,
`PUT` or `DELETE` other than login and logout (`TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` section 3.4).

## 2. Values common to every row

| Gate item | Value |
| --- | --- |
| 2 Class | `CLASS_0_READ` for the 13 `GET` rows. N0a and N0b are **session start** and **session end**: a `POST` that creates and one that ends a NITRO session for the read account; neither changes a configuration object. No `PUT` or `DELETE` is proposed |
| 3 Vendor / platform / shell / context | Citrix ADC (NetScaler), NITRO REST over HTTPS (port 443 unless the registration says otherwise), vendor token `citrix_adc`, platform role scope `citrix_adc_lb`, shell context not applicable. From the worker that already runs device jobs, through the same pinned HTTPS client as F5 and APIC: no redirect followed, one new connection per request, certificate pinned on first contact and a changed one refused before anything is sent. No browser-to-device path |
| Account | A local system user of the unit, bound to the built-in `read-only` command policy (2026-11-14 Q2), **default partition** only, no second factor (the two-factor login needs a further request that is not proposed). Password in the credential store, kind `api_password`, referenced by `credential_reference_id`; never a literal in code, configuration, log or document |
| 4 Timeout | 30 s per request; response cap 16 MiB; run ceiling 15 minutes |
| 5 Retry | None. A failed read ends with its outcome class and the run continues with the next row. A failed N0a ends the run (`AUTH_FAILED` / `SESSION_START_FAILED`) |
| 6 Maximum frequency per endpoint | Measurement only: one PO-approved run against the PO-chosen test unit. No schedule. At most 2 requests per second |
| 7 Session reuse | One N0a per run; its `NITRO_AUTH_TOKEN` value is sent as the `Cookie` header on every read and on N0b; requests strictly serial; no second session; N0b is sent after success and after failure whenever a session cookie was issued. The cookie value is never written to disk, log or audit row. No session timeout value is sent. **Note 2026-12-24:** the session value is the `NITRO_AUTH_TOKEN` cookie; if the answer set none, and only for a 2xx answer with error number 0, the top-level string `sessionid` of the body. Either is sent the same way (`Cookie: NITRO_AUTH_TOKEN=<value>`, not decoded or re-encoded) and logged out. A value with control characters, non-ASCII, space, `;` or `,`, or over 4096 characters, is refused |
| Paging | **None proposed.** The 14.1 reference shows `?pagesize=#no;pageno=#no` on the resource pages and `?pagesize=10&pageno=3` in its introduction; the two disagree. Whether an unpaged `GET` returns every object, or truncates, is `UNKNOWN` (M-C4) |
| Partitions | The account's default partition only. Whether other partitions exist is not read (section 5) |
| Literal wire form | Sent byte for byte as written in the row |
| Output handling | In memory only. The answer is walked by a streaming reader that keeps key names, counts and the NITRO error number; **no value is materialized or stored**. Response headers are not logged; only the session cookie value is taken from the login answer's `Set-Cookie`. The raw body is discarded (raw-evidence law) |
| Version range | The reference used is "14.1 NITRO API Reference". The test unit's version is reported by the network team (Q11), never read. Behaviour on other versions is `UNKNOWN` |

## 3. The rows

Columns: why the row is needed; unsupported behaviour; secret-bearing output risk; documented keys checked for
presence; documentation; status. "Secret risk: none documented" means the 14.1 reference lists no password, key or
certificate property in that resource's response; it does not prove the unit returns none. Safe telemetry is the same
for every read row: outcome class, HTTP status, NITRO error number, elapsed ms, size bucket, item count, documented key
names present and absent, other key names (names only, bounded).

### 3.1 Session

| # | Exact literal | Why | Unsupported behaviour | Secret risk | Documented answer | Status |
| --- | --- | --- | --- | --- | --- | --- |
| N0a | `POST /nitro/v1/config/login` with `Content-Type: application/json` and body `{"login":{"username":"<USER>","password":"<SECRET>"}}`, both filled only by code from the credential-store reference | Every read needs the session | 401 -> `AUTH_FAILED`; any other non-2xx, or a 2xx without the cookie -> `SESSION_START_FAILED`; no read is sent, no second attempt. A cookie issued on a failed start is still logged out. **Note 2026-12-24:** the session may also come from the body `sessionid` (section 2, "Session reuse"). An accepted login (2xx, error number 0) with no session of either form -> `LOGIN_ACCEPTED_NO_SESSION`. An error answer's `sessionid` (second-factor challenge) is never used. The projection adds `sessionForm` (`COOKIE` / `BODY` / `NONE`) and, when `NONE`, only the names of the cookies set and of the top-level body keys (at most 16 each, 64 characters) | **High.** The body carries the password; the answer's `Set-Cookie` carries the session token. Body never logged; token in memory only | `201 Created`, `Set-Cookie:NITRO_AUTH_TOKEN=<tokenvalue>; path=/nitro/v1` | PROPOSED |
| N0b | `POST /nitro/v1/config/logout` with `Content-Type: application/json`, the session `Cookie` and body `{"logout":{}}` | Ends the session the run opened | Any outcome is recorded; it does not change the result of the reads | The cookie header carries the token; the answer is not parsed beyond key names | `201 Created` | PROPOSED |

### 3.2 Reads

| # | Exact literal | Why | Documented keys checked | Secret risk | Unsupported behaviour / open | Status |
| --- | --- | --- | --- | --- | --- | --- |
| N15 | `GET /nitro/v1/config/nsmode` | Forwarding modes that change what the unit does with traffic (USIP, USNIP, L2, L3, MBF) | `mode`, `l2`, `usip`, `mbf`, `usnip`, `l3` | none documented | 400 / non-JSON -> that read fails, run continues | PROPOSED |
| N5 | `GET /nitro/v1/config/nsip?attrs=ipaddress,netmask,type,td,state,arp` | The unit's own IPv4 addresses by type (NSIP, SNIP, VIP and the other documented types) | `ipaddress`, `netmask`, `type`, `td`, `state`, `arp` | none documented | Whether `attrs` accepts every listed property is M-C3 | PROPOSED |
| N6 | `GET /nitro/v1/config/vlan_nsip_binding?bulkbindings=yes` | The IPv4 `nsip` answer has no VLAN field; this binding gives subnet to VLAN | `id`, `ipaddress`, `netmask`, `td`, `ownergroup` | none documented | As above | PROPOSED |
| N7 | `GET /nitro/v1/config/route?attrs=network,netmask,gateway,vlan,td,distance,routetype,state,dynamic,Static,permanent,direct` | Routes and next hops per traffic domain | `network`, `netmask`, `gateway`, `vlan`, `td`, `distance`, `routetype`, `state`, `dynamic`, `Static`, `permanent`, `direct` | none documented | Several of these are read-only properties; whether `attrs` accepts them is M-C3. IPv6 routes are not read | PROPOSED |
| N9 | `GET /nitro/v1/config/lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,curstate,backupvserver,listenpolicy,netprofile` | Load-balancing virtual servers: what address and port they listen on, forwarding method, backup, listen policy, net profile | the 14 names of the literal | The full answer also has `authentication*` and `bypassaaaa` keys; they are not requested | As above | PROPOSED |
| N11a | `GET /nitro/v1/config/lbvserver_servicegroup_binding?bulkbindings=yes` | Which service groups each virtual server sends to | `name`, `servicegroupname`, `servicename`, `weight`, `order` | none documented | The reference documents `bulkbindings` for this get-all | PROPOSED |
| N11b | `GET /nitro/v1/config/lbvserver_service_binding?bulkbindings=yes` | Which services each virtual server sends to | `name`, `servicename`, `servicegroupname`, `port`, `ipv46`, `servicetype`, `curstate`, `weight`, `order` | the answer also has cookie-related names (`cookieipport`); no value is stored | As above | PROPOSED |
| N12a | `GET /nitro/v1/config/servicegroup?attrs=servicegroupname,servicetype,usip,td,autoscale,netprofile` | Source-address behaviour and autoscale of each group | the six names | none documented | As N5 | PROPOSED |
| N12b | `GET /nitro/v1/config/servicegroup_servicegroupmember_binding?bulkbindings=yes` | The members behind each group | `servicegroupname`, `ip`, `port`, `servername`, `state` | none documented | As N11a | PROPOSED |
| N12c | `GET /nitro/v1/config/service?attrs=name,ip,ipaddress,servername,port,servicetype,usip,td,netprofile,serviceconftype2` | The back ends bound as single services | the ten names | none documented | The reference lists both `ip` and `ipaddress`; the get answer shows only `ipaddress`. Which one the unit returns is M-C1 | PROPOSED |
| N12d | `GET /nitro/v1/config/server?attrs=name,ipaddress,domain,td` | Server objects (address or domain name) that services and members name | `name`, `ipaddress`, `domain`, `td` | none documented | As N5 | PROPOSED |
| N13a | `GET /nitro/v1/config/csvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,listenpolicy,netprofile` | Content-switching virtual servers are listeners too; their targets are not provable from configuration | the 11 names | none documented | As N5 | PROPOSED |
| N13b | `GET /nitro/v1/config/csvserver_lbvserver_binding?bulkbindings=yes` | Default load-balancing target of a content-switching virtual server | `name`, `lbvserver`, `targetvserver` | the answer also has `cookieipport`; no value is stored | As N11a | PROPOSED |

Issue order within the one run: N0a, N15, N5, N6, N7, N9, N11a, N11b, N12a, N12b, N12c, N12d, N13a, N13b, N0b.
Setting value that allows all of them: `N0a,N15,N5,N6,N7,N9,N11a,N11b,N12a,N12b,N12c,N12d,N13a,N13b,N0b`.

## 4. Sanitized projection and measurement questions

Stored per row: status, row token, gate id, literal, whether it was sent, outcome class, HTTP status, NITRO error
number, elapsed ms, size bucket, item count, documented key names present / absent, other key names (names only; a
name containing `pass`, `secret`, `key`, `cert`, `community` or `token` marks the row `WITHDRAWN`; the one exception is the documented yes/no `lbvserver` setting `bypassaaaa`). No address, object
name, host name, account name, cookie or message text is stored.

| Question | What the run shows |
| --- | --- |
| M-C1 | Whether a service carries its address under `ip`, `ipaddress` or both |
| M-C2 | Whether the resource key is left out when a get-all is empty (the reference does not say) |
| M-C3 | Whether `attrs` is honoured, and whether read-only properties are accepted in it |
| M-C4 | Item counts to compare with the team's object counts: whether an unpaged get-all truncates |
| M-C5 | Whether the built-in `read-only` command policy permits each of these NITRO reads. The policy documentation describes CLI `show` commands; that it governs NITRO `GET` the same way is `UNKNOWN` |

## 5. Not proposed

| Row | Reason |
| --- | --- |
| N1 `nsversion` | Versions are reported by the team (Q11) |
| N2 `nshardware`, N3 `nshostname` | Identity, not topology or load balancing |
| N4 `hanode` | HA and health state are not read (Q6) |
| N8 `nstrafficdomain` | Every address and route row carries `td` |
| N10 `stat/lbvserver` | Health is not read; `stat` requests are never issued |
| N14 `rnat` | Server-initiated translation; routed traffic stays `UNKNOWN` |
| N16 `nsconfig` | Not topology; excluded by the task |
| N6 `vlan`, `vlan_interface_binding` | Subnet to VLAN binding is enough for the reading |
| `csvserver_cspolicy_binding` | A content-switching hop is `UNKNOWN` (programmable logic) whether or not it is read |
| N17 `nspartition`, N18 `nsrunningconfig`, N19 `systembackup` | Outside rows N1-N16; N18 and N19 are never issued |
| IPv6 (`nsip6`, `route6`) | Not in the reading |

PO questions (nothing below is built):

- **CQ-1.** Without `lbvserver_binding?bulkbindings=yes` the reading cannot see whether rewrite, responder or other
  policies are bound to a load-balancing virtual server, so it cannot rule programmable logic out. Add it?
- **CQ-2.** Without a partition count (`nspartition?count=yes`) the reading cannot tell whether partitions other than
  the default exist. Add it?
- **CQ-3.** `PO_DECISION_RECORD_2026_12_23_TOPOLOGY_MEASUREMENT_DRAFT_ADMISSION.md` (FROZEN) TM-1 names exactly three
  capabilities admissible against a `DRAFT` device. The 2026-12-23 task directs that this fourth measurement is
  admitted the same way, and it is built so. Amend TM-1 to four?

## 6. What the documentation does not settle

The paging form (section 2), the empty-answer shape (M-C2), `attrs` behaviour for read-only properties (M-C3), the
`ip` / `ipaddress` service property (M-C1) and the read-only policy over NITRO (M-C5) stay `UNKNOWN`.

## 7. Target scope

One test unit, registered by a security_admin, default partition. No fleet run, no schedule.

## 8. Sources (read 2026-12-23)

- "Citrix ADC 14.1 NITRO API Reference" (PDF),
  `https://developer-docs.netscaler.com/content/dam/ddn/us/en/adc-nitro-api-generated/current-release/Citrix%20ADC%2014.1%20NITRO%20API%20Reference.pdf`:
  login, logout, request headers, `attrs`, pagination, `count`, `bulkbindings`, and the response property lists of
  `nsmode`, `nsip`, `vlan_nsip_binding`, `route`, `lbvserver` and its bindings, `servicegroup` and its member binding,
  `service`, `server`, `csvserver` and `csvserver_lbvserver_binding`.
- "User, user groups, and command policies", NetScaler documentation, current release,
  `https://docs.netscaler.com/us/en/citrix-adc/current-release/system/authentication-and-authorization-for-system-user/user-usergroups-command-policies.html`:
  the built-in `read-only` policy ("Read-only access to all show commands except show ns runningConfig, show ns
  ns.conf, and the show commands for the NetScaler command group").
- Added 2026-12-24 (login answer and session header), "Performing basic NetScaler operations",
  `https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/performing-basic-netscaler-operations.html`:
  `201 Created`, `Set-Cookie:NITRO_AUTH_TOKEN=<tokenvalue>`, the session ID in the request header of later operations as
  `Cookie:NITRO_AUTH_TOKEN=<tokenvalue>`; a body `sessionid` is shown only in the second-factor answer. That the body
  value of a plain login equals the cookie value, and any URL encoding, are not stated (`UNKNOWN`).

## 9. Measured 2026-12-24 (one unit, one run, value-free)

The Product Owner approved the 15 literals of section 3 for one measurement run; they were sent once to one unit. Login,
all 13 reads and logout were answered. Only outcomes and key names are recorded: no value and no object count. **One
unit is one unit**; everything about other units, versions and partitions stays `UNKNOWN`. A documented key that is
absent may only be unset on this unit. "Other keys" are names outside the row's "documented keys checked" list; the
vendor reference may still document them.

| Row | Outcome (HTTP) | Resource in answer | Checked keys present | Checked keys absent | Other keys |
| --- | --- | --- | --- | --- | --- |
| N0a | `OK` (201), session form `BODY` | - | - | - | - |
| N15 | `OK` (200) | yes | `l2`, `l3`, `mbf`, `mode`, `usip`, `usnip` | none | `bridgebpdus`, `cka`, `dradv`, `dradv6`, `edge`, `fr`, `iradv`, `mediaclassification`, `pmtud`, `single_ip`, `sradv`, `sradv6`, `tcpb`, `ulfd` |
| N5 | `OK` (200) | yes | `arp`, `ipaddress`, `netmask`, `state`, `td`, `type` | none | none |
| N6 | `OK` (200) | yes | `id`, `ipaddress`, `netmask` | `td`, `ownergroup` | `stateflag` |
| N7 | `OK` (200) | yes | `Static`, `direct`, `distance`, `dynamic`, `gateway`, `netmask`, `network`, `permanent`, `routetype`, `state`, `td` | `vlan` | none |
| N9 | `OK` (200) | yes | `curstate`, `ipmask`, `ippattern`, `ipv46`, `listenpolicy`, `m`, `name`, `port`, `range`, `servicetype`, `td` | `ipset`, `backupvserver`, `netprofile` | none |
| N11a | `OK` (200) | yes | `name`, `servicegroupname`, `servicename` | `weight`, `order` | `stateflag` |
| N11b | `OK` (200) | **no** | none | all nine checked | none |
| N12a | `OK` (200) | yes | `autoscale`, `servicegroupname`, `servicetype`, `td`, `usip` | `netprofile` | none |
| N12b | `OK` (200) | yes | `ip`, `port`, `servername`, `servicegroupname`, `state` | none | `customserverid`, `dbsttl`, `delay`, `delay1`, `graceful`, `hashid`, `nameserver`, `orderstr`, `serverid`, `statechangetimesec`, `svrstate`, `tickssincelaststatechange`, `trofsdelay`, `weight` |
| N12c | `OK` (200) | yes | `ipaddress`, `name`, `port`, `servername`, `serviceconftype2`, `servicetype`, `td`, `usip` | `ip`, `netprofile` | none |
| N12d | `OK` (200) | yes | `ipaddress`, `name`, `td` | `domain` | none |
| N13a | `OK` (200) | **no** | none | all eleven checked | none |
| N13b | `OK` (200) | **no** | none | all three checked | none |
| N0b | `OK` (201) | - | - | - | - |

What the result answers:

| Question | Answer from this unit |
| --- | --- |
| Session (section 2 note) | The login gave no session cookie; the body `sessionid`, sent as `Cookie: NITRO_AUTH_TOKEN=<value>`, was accepted. Which form other units give is `UNKNOWN` |
| M-C1 | A service carries `ipaddress`, not `ip`. A service-group member binding carries `ip` |
| M-C2 | Three get-all rows (N11b, N13a, N13b) answered without the resource key. That fits "left out when empty", but the team's object counts were not compared, so "there are none" is not proven, and it does not show what other units return |
| M-C3 | The seven `attrs` rows were accepted, read-only properties included (`state`, `routetype`, `curstate`). In the six that returned objects no key outside the requested list came back; a requested key that is absent may be unset |
| M-C4 | **Not answered**: no count was compared, so truncation of an unpaged get-all stays `UNKNOWN` |
| M-C5 | All 13 reads answered the test account. The account's command policy binding was not read; that it was the built-in `read-only` policy rests on the account set-up, not on this run |
| Paging form | **Not answered**: no paged request was sent |

None of the 13 reads returned a serial number, model, software version or high-availability role key. The regular read
contract drafted from this result is `NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md` (DRAFT).
