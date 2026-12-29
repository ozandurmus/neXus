# F5 BIG-IP — enrolment and regular read contract (SSH, tmsh)

## Status

**FROZEN -- PO APPROVED 2026-12-25** by `PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md` (RATIFIED), which answers D-1 to
D-5 with the recommendation of section 10. What this text marks `UNKNOWN` stays `UNKNOWN`: freezing settles no vendor
semantic. Written 2026-12-25, document only; no device was contacted to write it.
`PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md` ("MR") approved one measurement only.

Inputs: MR (second run, 2026-12-25); `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT, "TS"); the pattern of
`NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md` (DRAFT); vendor sources of section 11 ([V1]...).

## 1. What the measurement settles

One registered test unit, software 21.1, one run: all ten commands answered, each under 60 ms, no pager prompt, no
secret-shaped property. **One unit is one unit**; what it does not show is `UNKNOWN`. Only names and counts were kept, so
no value or value format is known. A property name is not a field contract.

| Row | Answer on the unit: objects; property names | Parser |
| --- | --- | --- |
| S1 | version table; major.minor 21.1 | version only |
| S2 | 1; `description` | partition count |
| S3 | `id parent partition strict vlans` | one route domain only until `%` is measured |
| S4 | 4; `address allow-service floating traffic-group unit vlan` | buildable |
| S5 | 1; `gw network` | buildable for this shape |
| S6 | 1; `gw id mtu network type` | buildable for this shape; `type` words `UNKNOWN` |
| S7 | 2; `creation-time destination ip-forward last-modified-time mask profiles serverssl-use-sni source translate-address translate-port vlans vlans-enabled vs-index` | buildable for this shape |
| S8, S9, S10 | **EMPTY** | **`UNKNOWN`** |

**Not measured:** the shape of pools and pool members, SNAT pools and SNAT translations, a non-default partition, a `%`
route domain suffix; also `source-address-translation`, `pool`, `rules`, `policies`, route forms other than a gateway,
and a large unit's duration. Those parsers stay `UNKNOWN`.

**Validation unit (proposed):** the first unit that, by the network team's answer, has LTM pools with members, a SNAT
pool, a second partition and a non-zero route domain (two or three units if no single one has all); preferably a member
of a high-availability pair. It is not chosen by reading devices. The measurement's projection records property names
only two levels deep and omits block-opening names at the second level, so a pool member's properties would not show:
extend it first (lane V1, names only, its own approval).

## 2. What becomes visible

F5 is a **topology source only** (2026-11-14 section 1; 2026-12-15 Q2): the unit appears under Generic Devices with
enrolment state and last read (time, outcome, per-row state, counts); addresses, routes, virtual servers and members
feed path topology only. Never Inventory, firewall counts, Reports, backup, configuration, compliance or failover.
Trace uses the data only after the load-balancer semantics freeze (TS step T1) and the path-design amendment.

## 3. Enrolment and identity

- **Transport:** SSH port 22 of the registered address (the registered endpoint itself is HTTPS), the unit's credential
  reference. Proposed account: dedicated, read-only, role Auditor with tmsh terminal access [V9], all partitions. Whether
  that role may run all ten commands is `UNKNOWN` until measured with that account. The login shell must be tmsh.
  **Amended 2026-12-25:** the credential reference already registered on the units is used, no new account
  (`PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md` section 5a).
- **Host key:** recorded on first contact; the first contact does not prove who answered (2026-12-23 record section 6).
  A changed key: X-4, decision D-2.
- **Identity:** none of the ten rows has an established serial or other unit identity. Proposed `DRAFT` → `ENROLLED` by a
  confirm: host key recorded, one login, one `OK` S1, logout. Identity is stored and shown as `UNKNOWN`. Host name,
  address and shell prompt are never identity; the prompt is not read for name, role or sync state.
- **Unit versus pair:** one registry row is one physical or virtual unit with its own management address and is read by
  itself. Pair membership, active or standby role and sync state are read by no row: `UNKNOWN`. Non-floating self
  addresses belong to the unit and are not synchronized [V10]; floating ones are shared by a traffic group [V3]; automatic
  sync is off by default [V11]. So one member's answer is never stored as the other's. The same floating address and
  route domain on two units is a **candidate** pair only: shown, never merged; a hop through it carries
  `LB_PAIR_SYNC_NOT_READ`; differing virtual servers make it `UNKNOWN`. This departs from 2026-11-14 Q6 (X-3, D-4).
- Identity and HA reads would be a separate, unmeasured proposal; this contract proposes no literal for them.

**Amendment 2026-12-29** (path calculation, `LOAD_BALANCER_PATH_HOP_CONTRACT_2026_12_29.md`): a candidate pair may be
answered together under section 1.1 of the load balancer contract. It is still never stored or shown as a proven pair.

## 4. The regular read set

### 4.1 Literals, in issue order

Byte-identical to MR section 2; all `CLASS_0_READ`.

| Order | Row | Exact literal | Timeout |
| --- | --- | --- | --- |
| 1 | S1 | `show sys version` | 30 s |
| 2 | S2 | `list auth partition` | 30 s |
| 3 | S3 | `list net route-domain id parent partition strict vlans` | 30 s |
| 4 | S4 | `list net self` | 60 s |
| 5 | S5 | `list net route` | 60 s |
| 6 | S6 | `show net route static dynamic field-fmt` | 120 s |
| 7 | S7 | `list ltm virtual recursive` | 120 s |
| 8 | S8 | `list ltm pool recursive` | 120 s |
| 9 | S9 | `list ltm snatpool recursive` | 60 s |
| 10 | S10 | `list ltm snat-translation recursive` | 60 s |

No `cd`, `modify`, `create`, `show running-config`, `all-properties` or shell command. S8-S10 are sent although empty
here: another unit may answer with objects.

### 4.2 Session and limits

One SSH session and **one login attempt** per run, the credential sent once, the login ledgered before it is made and
never repeated (also not when a job is claimed again). Rows strictly serial, each sent once, no retry. Pager prompts are
answered as in MR section 3; no device setting is changed. Login 30 s; timeouts as above (sum 690 s); 16 MiB per answer;
15 minutes per run. After a timeout or an over-limit answer the next row gets a new shell on the same session. The
regular gate rows are new signed-off rows under their own platform scope; the measurement rows stay `MEASUREMENT_ONLY`.

### 4.3 153 units: order, concurrency and account lockout

- A local password policy has `max-login-failures` 0 (off) by default and does not govern remotely stored accounts [V8]
  [V12]. Whether this account is local or central, and its lockout threshold, is `UNKNOWN`: ask the network team.
- **Canary:** a scheduled run starts, per credential reference, with **one unit alone** (the latest successful login).
  Refused: nothing else using that reference starts.
- Then at most **two units at once** (TS 2.6). **A second refused unit holds the rest** of that reference. With one
  session in flight, one run makes at most three refused attempts.
- **Hold:** recorded on the credential reference (the existing credential-failure alert, two-device threshold). While it
  is set, no scheduled F5 read logs in. It is cleared by a manual read of one unit that logs in; the screen warns that a
  further refusal counts against the account, and does not refuse the person.
- A unit whose own last login was refused leaves the schedule until a manual read of it succeeds, so one unit with a
  wrong or missing account is not tried every day.
- Only a refused login counts. Unreachable, timeout, changed key and missing tmsh send no further password and do not set
  the hold. The hourly connection check never logs in.
- Held units are recorded `NOT_RUN (CREDENTIAL_HOLD)` and `security_admin` is notified once.

### 4.4 Frequency

Manual runs only (a `security_admin`, existing business-hours acknowledgement) until the unit kind is
`REAL_ENV_VALIDATED`; then one scheduled run per unit per day in the 06:00 Europe/Istanbul job window, plus manual runs.
No unit starts at or after 08:00; it is recorded `NOT_RUN (WINDOW_CLOSED)` (two at once allows about 94 s per unit).
aiview: section 4 of the approving record.

## 5. Reading an answer

- Strict tmsh block reader (`component name { property value }`): unbalanced braces or quotes make the class
  `NOT_COMPLETE`; an error line `REFUSED`; a secret-shaped property name discards the whole answer. Unknown extra
  properties are ignored; unknown words are `UNKNOWN`. No value is logged; the answer is discarded.
- **`list` omits properties by default** (`list-all-properties` is disabled [V13]). An absent property is `UNKNOWN`,
  except where F5 documents the default: enabled, `vlans-disabled`, `pool none`, no iRules [V1].
  `source-address-translation` and `policies` have **no default established** [V1]: absent is `UNKNOWN` until the
  validation unit settles them, although both measured virtual servers lack them, so their hops stay undecided. Absent
  `translate-address` / `translate-port` stay `UNKNOWN` too: the reference says "disabled" [V1], not checked on a unit.
- **Ports may be names:** tmsh displays a service by name by default [V14]. A number is taken as is; a name is mapped only
  through a closed list checked against the IANA registry (`http`, `https`, ...); any other word is `UNKNOWN`. The
  device's own name table and the printed form of "any" are unmeasured.
- Destination: IPv4 `address:port`, IPv6 `address.port` [V1]. An address with `%id` is in that route domain, without one
  in the partition's default domain [V7]; unmeasured, so any `%` or a second route domain makes the dependent item
  `UNKNOWN` until validated.
- **Partitions:** every login shell starts in a current folder (by default `/Common` [V15]); `recursive` covers it and its
  sub-folders [V16], and S4 and S5 are not recursive. Whether other partitions are returned is `UNKNOWN` (the documented
  default read partition "All" [V16] is not measured). Negative answers are trusted only when S2 returns one partition.
- Names join rows in memory as exact strings; identifiers are opaque. `vlan` is a name, not a VLAN number.
- S5 is configured routes; S6 is the device's own static and dynamic table [V5]. Both are kept, each with its grade; a
  disagreement is shown, not resolved. Connected networks come from S4.
- `ip-forward` [V1] makes the virtual server `FORWARDING`. Member and server state is not read into storage.

**Amendment 2026-12-29** (S7 parse scope, `LOAD_BALANCER_PATH_HOP_CONTRACT_2026_12_29.md`,
`PO_DECISION_RECORD_2026_12_29_LOAD_BALANCER_PATH_STOP.md`): the word `any` as address, port, protocol or mask is stored as
"any", distinct from unknown. An absent `source` is every sender. Absent `source-address-translation` is `none` (documented
default; not with the older `snat` / `snatpool` forms) and absent `policies` is "no policy" (omission rule only, no default
is stated); this replaces, for these two, the `UNKNOWN` above and in section 7. A property outside the closed list of modelled
and harmless names is stored as "unmodelled setting: yes", without its name. A type word the answer names sets the kind.
Counts of servers by kind and by absent setting are kept as numbers with the run's S7 request (V483). Command, session,
timeout and frequency are unchanged.

## 6. Storage and masking

The V439 topology tables admit only APIC and NetScaler: F5 needs **one migration** (lane R4). NULL means `UNKNOWN`.
A class is replaced only by a complete read. Names are stored only as keyed hash and pseudonym label. Every new key gets
its masking rule in the change that first returns it.

| Stored for the path engine (row) | aiview form |
| --- | --- |
| route domain id, parent, `strict`, VLAN keys (S3) | numbers as is; keys never returned |
| self address and prefix, route domain, floating yes/no, VLAN key, traffic-group key (S4) | subnet-preserving address mask |
| routes: destination, next hop, kind (`IP` / `DISCARD` / `INTERFACE` / `POOL` / `UNKNOWN`), grade (S5, S6) | addresses masked, codes as is |
| virtual server: destination, mask, port, protocol, source filter, kind, enabled, translate-address / -port (S7) | `VS-` pseudonym, addresses masked |
| virtual server: VLAN mode and keys, pool key, rules / policies present yes/no (S7) | flags as is; keys never returned |
| source translation: `automap` / `snat` + pool key / `none` / `UNKNOWN` (S7; `lsn` is `UNKNOWN`) | codes as is |
| pool and members: address, port, "Allow SNAT" flag (S8) | `POOL-` pseudonym, addresses masked |
| SNAT pool → translation addresses (S9, S10) | addresses masked |
| floating addresses of each unit of a candidate pair (S4) | addresses masked; no pair is stored as fact |
| per-row outcome, object count, read time, version major.minor (S1, X-2) | as is |

Automap's source set is the floating self addresses on the egress VLAN (TS F5-S2); it is derived, not stored.

**Never stored or logged:** raw answers, raw names (objects, partitions, VLANs), descriptions, iRule and policy names or
bodies, profiles, persistence, certificates, member or server health, `creation-time`, `last-modified-time`, `vs-index`,
`allow-service`, `mtu`, `unit`, version build text, host name, shell prompt, management addresses, user name, password.

## 7. The answer for each missing part

| Missing | Stored | What neXus says |
| --- | --- | --- |
| unit never read, or a class never read | nothing | `TOPOLOGY_SOURCE_NOT_READ` |
| row refused, timed out, unreadable, not complete or over limit | earlier data kept with its age | run `PARTIAL`; older than 24 h after a missed scheduled read: `TOPOLOGY_SOURCE_STALE` |
| blank answer | earlier data kept | `NO_OBJECTS_RETURNED`, "not confirmed empty", never "none" |
| objects in S8-S10 before their parser is validated | count only | `PARSER_NOT_VALIDATED`; members and source set `UNKNOWN` |
| virtual server names a pool that S8 does not give | virtual server kept | candidate listed, members `UNKNOWN` |
| SNAT pool or translation address missing; source translation absent | mode `UNKNOWN` | `LB_SOURCE_TRANSLATION_UNKNOWN` |
| rules or policies present | presence flag | `LB_PROGRAMMABLE_LOGIC` |
| more than one partition | what was read | `TOPOLOGY_SOURCE_SCOPE_NOT_READ`; not found is not absent |
| route domain not provable | NULL context | `LB_CONTEXT_UNPROVEN` |
| identity, HA role, sync | nothing | `UNKNOWN`; `LB_PAIR_SYNC_NOT_READ` |
| login refused / changed key refused / no tmsh / unreachable | earlier data kept | run `FAILED`: `AUTH_FAILED`, `HOST_KEY_MISMATCH`, `TMSH_NOT_AVAILABLE`, connect code |
| session lost | rows already read | rest `NOT_SENT`, run `PARTIAL` |

"Not read" is never shown as zero, none or OK.

## 8. Contradictions (reported, not reconciled)

| # | Between | Finding |
| --- | --- | --- |
| X-1 | TS 2.3, 3.3 (DRAFT) and 2026-11-14 Q4 (RATIFIED) vs this contract | They describe HTTPS REST with CA validation; SSH has a host key instead |
| X-2 | 2026-11-14 Q11 (RATIFIED: versions are not read) vs S1 | S1 reads the version; keeping major.minor needs D-1 to say so |
| X-3 | 2026-11-14 Q6 (RATIFIED: one unit per pair is read) vs section 3 | Pairs cannot be told from the reads; D-4 |
| X-4 | MR section 3 (a changed key sends nothing) vs 2026-12-23 SSH record (read jobs follow the stored `WARN` / `STRICT` mode) | The measurement job runs on the read transport, so `WARN` may connect; D-2 |
| X-5 | TS 2.1, 2.2 (DRAFT) vs the built registration | TS says a source is no `devices` row; F5 is one (as NetScaler X-2) |

## 9. Build lanes

Each at most 45 minutes, synthetic samples only; `AUTOMATED_VALIDATED` until a real run. Migration numbers are reserved
by the lane. Gate rows and fixtures are guarded paths (held for release).

| Lane | Content | Migrations |
| --- | --- | --- |
| R1 | tmsh block reader; S1, S2, S3 | 0 |
| R2 | S4, S5, S6 | 0 |
| R3 | S7 virtual servers, port names, absent-property rules | 0 |
| R4 | F5 kinds and columns in the topology tables | 1 |
| R5 | Confirm capability (S1) and exclusion from other schedulers | 1 |
| R6 | Read job and the ten regular gate rows | 1 |
| R7 | Canary, hold and per-unit exclusion | 0, or 1 if the alert table cannot hold it |
| R8 | Status view, `VS-` / `POOL-` masking tests | 0 |
| R9 | CLI parity | 0 |
| V1 | Projection one level deeper; admit one measurement run on the validation unit | 0 or 1 |
| R10 | S8, S9, S10 parsers from V1's names and F5's reference | 0 |
| R11 | Daily 06:00 schedule, after real-environment validation | 0 or 1 |

Order: D-1 to D-5; R1-R4; R5-R9; V1 any time after D-5; R10 after V1; R11 last. Value formats (ports, `%`, partition
prefixes) are confirmed on the first real reads, comparing locally with what the network team sees.

**2026-12-26 -- V1 is done this way.** The SSH measurement (the ten rows of section 4.1, no new command, no parser, no
schedule) records for S8-S10 the path of property words at every level below an object (at most six, for example
`members > <item> > address`), with counts, the blocks per path and a closed value class per property (`address`,
`address%number`, `port word`, `number`, `yes/no word`, `enabled/disabled word`, `none`, `other`). An object, pool, member or
node name is `<item>`, a word that is not a plain tmsh property word is `<other>`, and no value is recorded; past 400 paths a
row says `OVER_LIMIT`. S1-S7 are projected as before. The measurement may run on an enrolled unit: still the one unit the
server setting names, one login, started by hand, with the hold and one-login rules of section 4.3, and a changed host key
refused (D-2). No migration.

**Measured, 2026-12-26** (first regular read of all 143 enrolled units, counts only): S1-S7 read on every unit. Objects in S8
(pools) on 129 units (9,861 pools in all, at most 857 on one unit), in S9 on 93 units, in S10 on 78 units, all
`PARSER_NOT_VALIDATED`. Every unit has exactly one partition and one route domain, so the forms for a second partition or a
non-zero route domain are not needed to validate on this estate; they stay `UNKNOWN`.

## 10. Decisions for the Product Owner (answered 2026-12-25: yes to all five)

| # | Question in plain words | Recommendation |
| --- | --- | --- |
| D-1 | May neXus use the ten commands regularly: first by hand, later once a day at 06:00, keeping only the short version number from the first one? | Yes. Pools and source address pools stay "unknown" until a unit that has them is checked |
| D-2 | May a unit be accepted on its first SSH key, one login and the version answer, shown with identity unknown; and if the key later changes, is the password withheld? | Yes to both: one shared password should not go to a unit that changed its key |
| D-3 | For 153 units: one first, then two at a time, stop on a refused first login or a second refused unit, with a dedicated read-only account? | Yes; also ask the network team how many failures lock that account |
| D-4 | Read every registered unit, not one per pair? | Yes: we cannot tell which two units are a pair; two that look like one are shown, not merged |
| D-5 | Once, run the same ten commands on a unit that has pools, source address pools, a second partition and a route domain, recording names and counts only? | Yes: without it pools stay unknown. Ask the network team which unit |

## 11. Vendor sources

Official F5 pages, loaded 2026-12-25 through a fetch tool unless marked; `D` = `https://docs.f5.com/cli/tmsh-reference/21.1.0/`,
`T` = `https://techdocs.f5.com/`.

- [V1] `D`modules/ltm/ltm_virtual/ · [V3] `D`modules/net/net_self/ · [V5] `D`modules/net/net_route/ (that `show` lists all
  routes is from a 12.1 manual seen as a search excerpt; field meanings in 21.1 `UNKNOWN`)
- [V7] `T`en-us/bigip-14-1-0/big-ip-tmos-routing-administration-14-1-0/route-domains.html
- [V8] `D`modules/auth/auth_password-policy/ · [V9] `T`en-us/bigip-17-0-0/big-ip-systems-user-account-administration/user-roles.html
- [V10] `T`kb/en-us/products/big-ip_ltm/manuals/product/bigip-device-service-clustering-admin-11-5-0/8.html
- [V11] `D`modules/cm/cm_device-group/
- [V12] `T`en-us/bigip-21-1-0/big-ip-systems-user-account-administration/local-user-account-management.html
- [V13] `D`modules/cli/cli_preference/ · [V14] `D`modules/cli/cli_global-settings/
- [V15] `T`kb/en-us/products/big-ip_ltm/manuals/product/tmos-concepts-11-5-0/8.html
- [V16] `D`commands/list/
- TS F5-S2 (SNAT automap, K7820) is as recorded by TS on 2026-11-14, not re-read.
- Not found, so `UNKNOWN`: default of `source-address-translation` and of `policies`; meaning of S6 `type`; the output layout of any row
  for pools, partitions and route domains.
