# Citrix ADC (NetScaler) — onboarding and regular read contract

## Status

**DRAFT -- DO NOT FREEZE, except the parts approved by**
`PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md` (RATIFIED, 2026-12-24):
the literals of 3.1, the frequency of 3.3, the enrolment rule of 4.1, and the answers to D-1, D-3 and D-7 as that record
words them. Everything else stays DRAFT and approves no command, request, gate row, frequency, command context,
credential use, migration or code. Written 2026-12-24, document only; no device was contacted to write it.

"SW contract" below is `SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md` (DRAFT); its shared parts are pointed to,
not copied.

## 0. Inputs

- Measured: `CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md` section 9 ("GP"; one unit, one run, key names and outcomes).
  **One unit is one unit**; what it does not show is `UNKNOWN`.
- Design: `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT, "TS") sections 2, 4.1, 4.3 and 5.
- Ratified or frozen: `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md`,
  `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (Q2: no inventory),
  `PO_DECISION_RECORD_2026_12_23_CITRIX_ADC_CERTIFICATE_PINNING.md`,
  `PO_DECISION_RECORD_2026_12_23_TOPOLOGY_MEASUREMENT_DRAFT_ADMISSION.md`.
- Vendor: "Citrix ADC 14.1 NITRO API Reference" (official PDF, address in GP section 8), read again 2026-12-24 for the
  resources of 4.2 and for `lbvserver` `listenpolicy`. The unit's version is not read; behaviour on it is what was
  measured.

## 1. What the measurement settles for a regular read

| Area | Settled enough to build a parser (this unit) | Still `UNKNOWN` |
| --- | --- | --- |
| Session | login, body `sessionid` as the session value, logout | the cookie form on a real unit; session lifetime |
| Own addresses, VLANs, routes | answered; keys of N5, N6, N7 | value vocabularies; `td` on the VLAN binding (absent); a route's `vlan` (absent); configured against runtime routes |
| Virtual servers | answered; keys of N9 | every value; `ipset`, `backupvserver`, `netprofile` (absent) |
| Backends | group bindings, groups, members (`ip`), services (`ipaddress`), servers | direct service bindings (N11b: no resource); DNS-named servers (`domain` absent) |
| Content switching | N13a and N13b are accepted | every key (no resource); whether the unit has any |
| Completeness | - | paging and truncation (M-C4); meaning of a missing resource key (M-C2) |
| Identity, version, model, HA role | **nothing: no read returns them** | all of it (section 4) |

A key name is not a field contract (AGENTS.md "Vendor semantics law"). Value meanings come from TS 4.3 and the vendor
reference; a value that cannot be established is stored as `unknown` or NULL.

## 2. What becomes visible

NetScaler is a **topology source only** (2026-11-14 section 1; 2026-12-15 Q2). The boundary is TS 2.1 and the split is
the one of SW contract 2.2 (the APIC table).

| Visible | Where |
| --- | --- |
| The registered unit, enrollment state, certificate pin state, last read (time, outcome, per-row state, object counts) | device registry and the topology-source status view |
| Own SNIP and VIP addresses, subnet to VLAN, static routes, forwarding modes, virtual servers, bound groups and services, members, servers | **topology source only**: path topology input; never Inventory, device counts, Reports or alerts about a device |
| Identity, version, model, HA role and state, health, faults, certificates, policies, partitions, IPv6 | not read |

Inventory shows nothing about a NetScaler beyond the first row. The stored data feeds Trace only after the load-balancer
semantics freeze (TS step T1) and the path-design amendment.

**Limit of this read set.** TS 4.1 makes a hop `UNKNOWN` when programmable logic is bound and never assumes it absent. No
measured row shows which responder, rewrite or other policies are bound to a virtual server, and none counts partitions.
So with this set alone **no load-balancer hop can be decided**: Trace could list candidate virtual servers and members,
under `UNKNOWN (LB_PROGRAMMABLE_LOGIC)`. Decision D-4 addresses it.

## 3. The regular read set

Every literal is byte-identical to a measured row. `GET` rows are `CLASS_0_READ`; N0a and N0b are session only. No
paged, `stat`, `?action=` or unmeasured request is in the set.

### 3.1 Literals, in issue order

| Order | Row | Exact literal |
| --- | --- | --- |
| 1 | N0a | `POST /nitro/v1/config/login` (body by credential reference, as gated) |
| 2 | N15 | `GET /nitro/v1/config/nsmode` |
| 3 | N5 | `GET /nitro/v1/config/nsip?attrs=ipaddress,netmask,type,td,state,arp` |
| 4 | N6 | `GET /nitro/v1/config/vlan_nsip_binding?bulkbindings=yes` |
| 5 | N7 | `GET /nitro/v1/config/route?attrs=network,netmask,gateway,vlan,td,distance,routetype,state,dynamic,Static,permanent,direct` |
| 6 | N9 | `GET /nitro/v1/config/lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,curstate,backupvserver,listenpolicy,netprofile` |
| 7 | N11a | `GET /nitro/v1/config/lbvserver_servicegroup_binding?bulkbindings=yes` |
| 8 | N11b | `GET /nitro/v1/config/lbvserver_service_binding?bulkbindings=yes` |
| 9 | N12a | `GET /nitro/v1/config/servicegroup?attrs=servicegroupname,servicetype,usip,td,autoscale,netprofile` |
| 10 | N12b | `GET /nitro/v1/config/servicegroup_servicegroupmember_binding?bulkbindings=yes` |
| 11 | N12c | `GET /nitro/v1/config/service?attrs=name,ip,ipaddress,servername,port,servicetype,usip,td,netprofile,serviceconftype2` |
| 12 | N12d | `GET /nitro/v1/config/server?attrs=name,ipaddress,domain,td` |
| 13 | N13a | `GET /nitro/v1/config/csvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,listenpolicy,netprofile` |
| 14 | N13b | `GET /nitro/v1/config/csvserver_lbvserver_binding?bulkbindings=yes` |
| 15 | N0b | `POST /nitro/v1/config/logout` (in a `finally` path) |

N11b, N13a and N13b stay in the set although this unit returned no resource: the request was accepted, and another unit,
or this one later, may return objects.

### 3.2 Session, limits

As GP section 2: one login per run; the session value from the cookie, else the body `sessionid` of an error-free login;
requests strictly serial; one new connection per request; no redirect; certificate pin checked before anything is sent;
logout whenever a session was issued, except after a changed certificate. No session timeout value is sent. 30 s per
request, 16 MiB per answer, 15 minutes per run, at most 2 requests per second, at most two source runs at once, one
endpoint per run, no retry. The account is a dedicated read-only local account, default partition, no second factor;
the password is a credential reference.

### 3.3 Frequency

SW contract 3.3: manual runs only until the unit kind is `REAL_ENV_VALIDATED`, then one scheduled run per unit per day in
the 06:00 Europe/Istanbul job window, plus manual runs (2026-11-14 Q5). More often scheduled needs a new gate review.

### 3.4 What happens on failure

The APIC column of SW contract 3.4, with these differences:

| Event | Result |
| --- | --- |
| Login refused, rejected or accepted without a session | run `FAILED` (`AUTH_FAILED`, `SESSION_START_FAILED`, `LOGIN_ACCEPTED_NO_SESSION`); no read, no second attempt |
| HTTP error, non-zero `errorcode`, unreadable or timed out row | that class `FAILED`; previous data kept; the next row is read; run `PARTIAL` |
| `errorcode` 0 and no resource key | `NO_OBJECTS_RETURNED`, shown as "not confirmed empty"; previous data of the class is kept with its age. Never "none" until M-C2 is settled (D-5) |
| Session lost | the rest not issued; run `PARTIAL` |

"Not read" is never shown as zero, none or OK. Staleness is TS 2.6 (24 hours after a missed scheduled read).

## 4. Identity gate and enrollment

### 4.1 What is missing

**None of the 13 reads returns a serial number, model, software version or high-availability role.** The `state` keys
that did come back belong to an IP address (N5), a route (N7) and a member binding (N12b); `serverid`, `customserverid`
and `hashid` belong to members. None identifies the unit. A certificate is transport trust, not unit identity.

Until identity is measured (D-3): `DRAFT` → `ENROLLED` by the confirm path of SW contract 4.2 with certificate pinned,
login `OK`, one `OK` N15 and logout; unit identity is recorded and shown as `UNKNOWN`; a changed pin stops the connection
until a `security_admin` accepts it (CP-2, CP-3). The first contact does not prove who answered.

**How the two units of one high-availability pair are told apart is `UNKNOWN` until measured.** TS 2.2 registers a pair
as one source with two endpoints and records only the endpoint ordinal.

### 4.2 Separate measurement proposal — UNMEASURED, not approved

Read from the official reference; no unit has been asked. Each is `GET`, `CLASS_0_READ`, inside one session of 3.2, sent
once per unit on **both** units of one pair, each addressed by its own management address.

| Row | Exact literal | Reference says | Would answer |
| --- | --- | --- | --- |
| I1 | `GET /nitro/v1/config/nshardware` | `serialno` "Serial no.", `encodedserialno`, `netscaleruuid` "Citrix ADC UUID.", `sysid` "System id.", `hostid` and `host` "host id.", `hwdescription` "Hardware and it's ports detail." No `attrs` form is documented | serial and a second opaque id; whether `hwdescription` names the model is `UNKNOWN` |
| I2 | `GET /nitro/v1/config/nsversion` | `version` "Version.", `mode` "Kernel mode (KMPE/ VMPE)." | software version |
| I3 | `GET /nitro/v1/config/hanode?attrs=id,ipaddress,state,hastatus,hasync` | `id`: "For self node, it will always be 0. Peer node values can range from 1-64."; `ipaddress` "The NSIP or NSIP6 address of the node"; `state` "HA Master State. Possible values = Primary, Secondary, UNKNOWN" | whether a peer is configured, and this unit's role |

Projection: GP section 4 (key names and outcomes only), with one addition that needs its own approval: for `serialno` and
`netscaleruuid`, a keyed hash held only to report `MATCH` / `MISMATCH` / `MISSING` between the two units' answers. Without
it the run cannot show that the two differ. No serial, address or version value is shown or logged. Secret risk: no
password or key property is listed for the three resources.

Not proposed: `nshostname` (a host name is never identity), `nsconfig` (much wider than the question; N16 was excluded),
`stat/hanode` (`stat` is never issued).

This proposal contradicts two ratified answers (X-1) and needs a successor record before it is built.

## 5. Reading an answer

The guards of SW contract 5.2 for the APIC parser (strict JSON, bounded depth, secret-shaped names, unknown extra keys
ignored, unknown values `UNKNOWN`) and the output handling of GP section 2 apply. NetScaler specifics:

- One JSON object; `errorcode` is the integer 0; the objects are under the resource name, as an array of objects or one
  object. Duplicate keys, trailing text or an answer over 16 MiB make the class `FAILED`.
- The one secret-name exemption is `bypassaaaa`.
- An absent key is NULL, never a default. Exception only where the reference defines "unset": a service without `usip`
  inherits the global mode (TS C-U1).
- `listenpolicy`: the reference gives the default `"NONE"`. A bound listen policy is a value other than exactly `NONE`;
  the presence of the key proves nothing (X-4).
- `backupvserver`: a non-blank value is a configured backup. Absent is read as "none configured" only after a unit with
  one has been measured; until then `UNKNOWN`.
- `ipaddress` for services and servers, `ip` for member bindings (measured). A service with `ip` and no `ipaddress`, or
  both and different, is `UNKNOWN`.
- N6 returned no `td`: a VLAN is attached to an own address only when exactly one N5 entry has that address and netmask;
  an absent `td` is not read as 0.
- An own address is attached only for type `SNIP` or `VIP` in state `ENABLED`; `NSIP`, `HostIP` and `CLIP` are used to
  exclude and are not stored as addresses (`CLIP` sets `LB_CLUSTER_MODE_NOT_MODELLED`).
- Names (`name`, `servicegroupname`, `servicename`, `servername`) join rows in memory as exact strings; identifiers are
  opaque (no case folding or trimming).
- `curstate` is kept only as "DISABLED or not". Member, service and server health is not read into storage.

## 6. Storage and masking

Raw answers are held in memory and discarded; names are stored only as a keyed hash plus a pseudonym label (2026-11-14
Q7). Tables are TS 2.5; the masking rules are TS 2.7 and SW contract 6. Every new key gets its masking rule in the same
change that first returns it; until then the masked view shows counts only.

| Stored field (rows) | aiview form |
| --- | --- |
| source label and site (registry) | `TSRC-` pseudonym |
| endpoint address, certificate fingerprint | existing address mask and certificate display |
| traffic domain id (`td`), VLAN id (N6 `id`) | as is |
| own address and prefix, role `LB_SNIP` / `LB_VIP`; SNIP set per traffic domain (N5) | subnet-preserving address mask |
| route prefix, next-hop address; next-hop kind `IP` / `DISCARD` / `INTERFACE` / `UNKNOWN`, `CONFIG_DERIVED` (N7) | addresses masked; codes as is; VLAN next hop = VLAN id |
| virtual server: name hash and label (N9, N13a) | `VS-` pseudonym; the hash is never returned |
| virtual server: address, pattern, mask (N9, N13a) | subnet-preserving address mask |
| virtual server: range, port, service type, `td`, redirection mode, kind, enabled | as is; unknown word stored as `UNKNOWN` |
| virtual server: presence flags for listen policy, backup, content switching, net profile; source translation mode | yes / no / unknown; no name or expression is stored |
| group, service and server: name hash and label (N12a-d) | `POOL-` pseudonym for groups and services; a server has no label |
| group and service: service type, `usip`, `td` | as is |
| backend: virtual server key, group or service key, member address, port (N11, N12b-d) | keys never returned; address masked; port as is |
| server: DNS-named flag (N12d `domain`) | yes / no / unknown; the domain name is never stored |
| global `usip`, `usnip`, `l3` (N15) | as is |
| per-row outcome, object count, read time | closed codes and numbers, as is |

Not stored: raw names, NSIP and other management addresses, `state` / `svrstate` of members, `weight`, `order`,
`stateflag`, `hashid`, `serverid`, `customserverid`, `nameserver`, `dbsttl`, delay and timer keys, `metric`-like route
values, the session value, the user name.

Pseudonym kinds to add: `VS`, `POOL` (`TSRC` comes with SW contract lane A5).

## 7. Out of this contract

F5, APIC and the switch; Inventory, backup, configuration, compliance, lifecycle, system log and failover for NetScaler
(none, 2026-11-14 section 1); health and statistics; partitions other than the default; IPv6; RNAT; policy bodies.

## 8. Contradictions (reported, not reconciled)

| # | Between | Finding |
| --- | --- | --- |
| X-1 | 4.2 (lane brief asks for identity reads) vs 2026-11-14 Q6 and Q11 (RATIFIED) | The record says HA state and software versions are not read and the team reports versions. I2 and I3 need a successor record |
| X-2 | TS 2.1, 2.2 (DRAFT) vs the built registration | TS says a source is no row in `devices`; `citrix_adc` is registered as a `devices` row (role gateway), as in SW contract X-2 |
| X-3 | TS 3.2 (DRAFT) vs the measured literals | TS proposes paged forms, narrower `attrs` lists, `lbvserver_binding` and `nspartition`; none was measured, so this draft uses the GP literals only |
| X-4 | TS 3.2 N4 and 4.1 (DRAFT) vs the vendor reference | TS treats the presence of `listenpolicy` as programmable logic; the reference gives it the default `"NONE"` and the key was returned |
| X-5 | TS 2.2, 2.3 (DRAFT) vs the 2026-12-23 Citrix pinning record (RATIFIED) | TS still says bank CA; the record replaces that with a pin on first contact |

## 9. Build plan

Lanes of at most a day. No migration number is reserved. Parser lanes are proven by synthetic samples only; each stays
`AUTOMATED_VALIDATED` until a real run. The read-run and topology-source storage is SW contract lane A1, which covers the
TS 2.5 tables; N4 needs a migration only for what A1 does not build.

| Lane | Content | Migrations |
| --- | --- | --- |
| N1 | NITRO answer reader (section 5); parsers N15, N5, N6, N7 | 0 |
| N2 | Parsers N9, N11a, N11b, N13a, N13b | 0 |
| N3 | Parsers N12a-d; name hash and join | 0 |
| N4 | Storage gaps for virtual servers, backends and address sets | 1 (0 if A1 covers them) |
| N5 | Confirm capability on pin; exclusion of `citrix_adc` from inventory, counts and other schedulers | 1 |
| N6 | Read job and regular gate rows | 1 |
| N7 | Status view, `VS-` / `POOL-` kinds, masking tests, CLI | 0 |
| I1 | Identity measurement rows and projection (only after D-2) | 1 |

Order: decisions D-1 to D-7, then A1, then N1-N7; I1 is independent. The daily schedule is SW contract lane X1. Gate rows
and fixtures are guarded paths, so N5, N6 and I1 are held for release by the existing rules. Trace hops are not in this
plan.

## 10. Decisions for the Product Owner

| # | Question | Recommendation |
| --- | --- | --- |
| D-1 | Approve the fifteen literals of 3.1 and the frequency of 3.3 for regular use? | Yes: all were answered on the test unit and they give addresses, routes, virtual servers and members, although no hop is decided by them alone |
| D-2 | Measure I1-I3 (4.2) once on both units of one pair, with a successor record for 2026-11-14 Q6 and Q11? | Yes: without it neither a unit nor the two halves of a pair can be identified |
| D-3 | Enroll before identity is measured (4.1)? | Yes: enroll on certificate pin, login and one N15 with identity shown `UNKNOWN`, as proposed for the APIC (SW contract D-5) |
| D-4 | Measure `GET /nitro/v1/config/lbvserver_binding?bulkbindings=yes` and `GET /nitro/v1/config/nspartition?count=yes` (TS N5, N11; UNMEASURED, not approved) once? | Yes: without bound-policy and partition facts no load-balancer hop can ever be decided |
| D-5 | Ask the network team for the test unit's object counts (virtual servers, groups, services, servers, content-switching servers)? | Yes: it settles M-C2 and M-C4 for that unit at no device cost |
| D-6 | Amend TM-1 of the 2026-12-23 admission record to name the fourth measurement capability (GP CQ-3)? | Yes: the NetScaler measurement is already admitted that way and the record should say so |
| D-7 | Keep NetScaler a topology source only and exclude its registry row from device inventory and counts (X-2)? | Yes: it follows the ratified 2026-11-14 and 2026-12-15 answers |

## Cross-references

- `CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md` — rows, projection and measured results.
- `SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md` — shared frequency, failure, confirm, parser and masking rules.
- `LOAD_BALANCER_ARCHITECTURE_2026_11_05.md` (DRAFT) — the managed-device integration that is not pursued (2026-11-14).

## Real-environment validation and daily schedule (2026-12-25)

The unit kind is `REAL_ENV_VALIDATED` (one unit, 2026-12-25): the read was `COMPLETE`, 14 reads answered, 5 virtual
servers, 5 of 5 with known backends, 7 seconds. The scheduled frequency of 3.3 therefore applies: one run per enrolled,
not disabled unit per day at 06:00 Europe/Istanbul, under the existing "Inventory collection" scheduled job family, within
the shared limit of two concurrent source runs. A complete read made earlier the same day is that day's read; a missed or
failed run is not repeated that day. The F5 has no approved regular read and is not scheduled. No gate row changed.
