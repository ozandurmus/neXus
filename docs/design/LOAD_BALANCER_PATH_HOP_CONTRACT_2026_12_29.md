# Load balancer as a hop in the path analysis: rule contract

## Status

**DRAFT - DO NOT FREEZE.** Written 2026-12-29 on the Product Owner's order ("the rule first, no code before I approve").
Only the Product Owner freezes it. It adds no code, device command, gate row, frequency or migration. If frozen it
replaces, for F5 and Citrix hops, the open points of `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT, "TS") 4.2, 4.3, 5.1 to 5.5.

## Summary for the Product Owner

1. The map will show the load balancer (LB) as a stop, so a path no longer ends at "next hop is a device we do not read".
2. This concerns 47 measured paths: 25 through Citrix, 16 through F5, and 6 whose destination is an LB service address.
3. **None of the 47 gets a verdict from today's stored data**; what changes first is that the way and the exact reason are shown.
4. The 16 F5 paths are closest: they need better reading of answers we already collect, and one check of a unit's screen.
5. After that up to 12 of the 16 can get a verdict; the other 4 also need two new read commands.
6. The 25 Citrix paths stay "unknown", because the vendor's own pages disagree on whether the sender address changes on the way.
7. The 6 service-address paths stay "unknown" until server pools (F5) and attached rules (Citrix) are read.
8. The LB never allows or denies by itself: "allowed" always means that the firewalls on the way allow it.
9. It could be wrong if the LB has its own packet filter or a separate address translation, which we do not read; a note will say so.
10. Everything stays behind a switch that is off, and you see the measured result before it is turned on.

## 0. Evidence

Class **D** = the vendor's official page, read 2026-12-29 (section 9). **D16** = official F5 article read 2026-12-16 for
`TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` ("T1", with its claim id); `my.f5.com` did not render on 2026-12-29, so
it was **not re-read**. **M** = repository measurement or code. **U** = UNKNOWN. "Not stored" means that no column holds it.

## 1. The node

| Rule | Evidence |
| --- | --- |
| Enters: a non-draft `f5_bigip` or `citrix_adc` device whose address, route and virtual-server classes (F5 S2, S3, S4, S7 and one of S5, S6; Citrix N5, N6, N7, N9, N13a, N15) each have a complete read. | M: V439, V451 |
| One node per unit and context, kind `LOAD_BALANCER`. Context: F5 route domain, Citrix traffic domain (`td`). F5 needs exactly one partition (S2) and one route domain (S3), as all 143 units had on 2026-12-26. Otherwise, or with a Citrix cluster address: `LB_CONTEXT_UNPROVEN`. | M: F5 contract; Citrix: T1 C-TD1, read 2026-12-16 |
| Holds next hops: F5 self addresses (S4, `LB_SELF`), Citrix subnet addresses (N5, `LB_SNIP`). Their prefixes are its connected networks. A virtual address (`LB_VIP`) holds no next hop and joins no network. | M |
| Joins the map's networks by the existing rule only: a private network joins when a route names an address on it. No new join rule. | M: `TopologyBuilder` |
| Routes: F5 S6 (device table), S5 only when S6 is not complete; Citrix N7 (configuration grade, caveat `CONFIG_DERIVED`). A route with unknown destination could be any: `ROUTE_TABLE_UNPARSEABLE`. | M; PO 2026-11-14 Q10 |
| Older than 24 h (oldest class used): the hop is `UNKNOWN`, `TOPOLOGY_SOURCE_STALE`. | TS 5.4 |
| Masking: the device list's pseudonym for the unit, `VS-` and `POOL-` labels, the existing address mask. No object name, no new raw field. aiview sees the same hop, masked. | M |
| Switch: `ui2.topology.load-balancer-nodes.enabled` (`UI2_TOPOLOGY_LOAD_BALANCER_NODES_ENABLED`), **off by default**. Off: no LB row is read, map and paths unchanged. | as switch and fabric nodes |

### 1.1 A high-availability pair as one node

A floating self address belongs to all devices of a traffic group, and only the active one uses it (D: F5-SELF). Two units
holding it would make every next hop to it `NEXT_HOP_AMBIGUOUS`. No stored row proves a pair, its active unit or its sync state. The frozen F5 contract (section 3)
therefore says "shown, never merged". Proposal, for the path calculation only; nothing is stored or merged:

- Exactly two units of one vendor and context are **answered together** when they have the same non-empty set of shared addresses
  (F5: `floating` yes; Citrix: subnet addresses) and the same connected networks. F5 non-floating addresses stay per unit.
- The hop is calculated on both. Equal result (rule outcome, translation, next hop): that result, naming both units. Any
  difference: `UNKNOWN`, `LB_PAIR_DIFFERS`. Three or more holders, or unequal sets: `NEXT_HOP_AMBIGUOUS` as today.
- Every LB hop, single unit included, carries `LB_PAIR_SYNC_NOT_READ`: a partner that is not registered cannot be noticed.

Not proven: that they are a pair, which one is active. Neither matters while both give the same answer. **Would be wrong if** the
two units are copies at two sites with the same addresses; only the passive-site setting (PO 2026-12-28) can exclude that.

## 2. Stage 1: the LB as a router

The destination is **not** a virtual address of the unit. If it is: `UNKNOWN`, `LB_VIRTUAL_SERVER_NOT_EVALUATED`, and the walk ends.

### 2.1 Common

- Passed on: `ROUTING_ONLY`, like a switch. It never allows; a path with no firewall stays `NO_FIREWALL_ON_PATH`.
- `UNKNOWN`: the walk goes on by the routes, packet unchanged; what follows is `CONDITIONAL` (frozen lattice).
- **Stage 1 never says "blocked".** The documents name three blocking cases (F5 `reject` server, F5 disabled server that still
  wins, Citrix Layer 3 mode off), but an object we do not read (F5 NAT, Citrix policy route) can take the packet first.
- Return way: the LB counts as a unit both directions must cross (TS 5.5). Whether a reply follows the routes or goes back to the
  previous device is U (F5 automatic last hop: default not found; Citrix MAC-based forwarding: replies go to the same device,
  D: NS-MBF, not stored). So the return is accepted only when the LB's own route gives the device the packet came from; else
  `RETURN_PATH_UNPROVEN`.

### 2.2 F5

A virtual server (S7) **covers** the packet when all five hold. A row where one is unknown and none is known not to hold **may
cover**; a row with unknown address always may.

| Condition | Stored | Evidence |
| --- | --- | --- |
| Destination in `address`/`ip_mask`; `0.0.0.0` is every address | yes; the word `any` is stored as NULL | D: F5-VS, F5-TYPES (wildcard) |
| Port equal, or any | a number yes; `any` is NULL. Whether `0` means any: U | D: F5-VS "default value is any:any" |
| Protocol equal, or any | tcp, udp, sctp; `any` and absent are both NULL | D: F5-VS "default value is any" |
| Sender in `source_network`; absent is every sender | absent is NULL | D: F5-TYPES "defaults to 0.0.0.0" |
| Arrival VLAN (that of the self address used as next hop) allowed by `vlan_mode` and `vlan_keys` | yes | D: F5-VS "vlans-disabled ... default setting", list "none" |

**Rule F1, passed on.** S7 is complete, at least one row covers, and **every** row that covers or may cover is `FORWARDING`,
enabled, without iRule, without policy and without an unmodelled setting. No order of precedence is needed, because whichever row
wins gives the same answer. A forwarding server "forwards the packet directly to the destination IP address" (D: F5-VS), "based on
... the BIG-IP system's routing table", with address translation disabled (D: F5-TYPES). The destination stays unchanged.

**Rule F2, sender address.** `source_translation` is `none` on all of these rows: unchanged. `automap`, `snat`, different
values or unknown: `LB_SOURCE_TRANSLATION_UNKNOWN`. A separate SNAT or NAT object can still translate when the server says `none`
(D16: F5-S6, F5-S7) and is not read. Therefore:

- **the LB delivers into its own connected network** (no firewall follows): the sender no longer matters for a firewall verdict;
  passed on, caveat `LB_STANDALONE_SNAT_NOT_READ`;
- **another device follows**: `UNKNOWN`, same code, until those objects are read.

**Rule F3, everything else is `UNKNOWN`:**

| Situation | Reason | Evidence |
| --- | --- | --- |
| No row covers | `LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN`. "Dropped" is found only in a user article of 2008, not in an official page | U |
| A row of another or unknown kind covers or may cover | `LB_VS_MATCH_AMBIGUOUS` (precedence, T1 F5-P1, can narrow this later) | D16 |
| A disabled row covers or may cover | `LB_DISABLED_VS_PRECEDENCE` (it may win and reject) | D16: F5-V7 |
| iRule, policy or unmodelled setting on a covering row, or unknown | `LB_PROGRAMMABLE_LOGIC` | D: F5-VS |
| Best route is a discard, a pool, an interface or an unknown form | `ROUTE_DISCARD`, `NEXT_HOP_KIND_UNKNOWN` (existing) | M |

Always a caveat, `LB_FILTERS_NOT_READ`: packet filter ("By default, packet filtering is disabled", D: F5-PF), firewall module, protection
profiles, limits. Same treatment as `SWITCH_ACL_NOT_READ`. Question 1.

### 2.3 Citrix

| Fact | What the vendor says | Stored |
| --- | --- | --- |
| Layer 3 mode | on: "performs route table lookups and forwards all packets that are not destined for any appliance-owned IP address"; off: "drops these packets" (D: NS-MODES) | yes |
| **Sender address** | **Contradiction.** NS-MODES names no change. NS-COMM: without a virtual server the appliance "translates the source IP addresses of incoming client requests to the SNIP address but does not change the destination IP address" | no document settles it: **U** |
| RNAT | applies to all packets of the named network or ACL; wins over "use source IP" (D: NS-RNAT) | not read |
| `srcnat` | default on: "Perform NAT if only the source is in the private network"; "private network" is not defined (D: NS-L3PARAM) | not read |
| Policy routes | matched by priority before the routing table (D: NS-PBR) | not read |
| ACLs | first simple, then extended; "If no match is found, the packet is allowed" (D: NS-ACL) | not read |
| MAC-based forwarding, Layer 2 mode | see 2.1; Layer 2 mode off drops packets not sent to its own MAC address (D: NS-MODES) | in the N15 answer, not stored |
| Routes | lower distance preferred; null route only when no other works; equal ones share the load (D: NS-ROUTE) | distance and state in the N7 answer, not stored |
| Virtual servers and services | tried first, exact match, then wildcards (D: NS-HOWLB) | yes (N9, N12, N13a), with pattern, range and port `*` = 65535 |

**Rule C1.** Layer 3 mode on, and no virtual server or service covers or may cover the packet: the hop is shown, the walk goes on
by the routes, and the verdict is **`UNKNOWN`, `LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN`**. Any other case: `UNKNOWN` with the reason of its
missing fact. **Citrix has no "passed on" rule in this contract.** It could get one when all of these hold: the sender question
is answered by one observation; RNAT, policy routes, ACLs, `srcnat` and partitions are read and empty or evaluated; distance and
state are stored. If the observation says "it depends", every later firewall would have to give the same verdict for the
original sender and for each subnet address.

### 2.4 Trying to refute rule F1

| Configuration that makes "passed on" false | Stored fact that excludes it |
| --- | --- |
| A more specific ordinary virtual server takes the packet | every S7 row is tested; any other kind that may cover ends `UNKNOWN` |
| A virtual server defined by an address or port list | its address is NULL, so it always may cover |
| A server in a partition the read does not see | S2 = exactly one partition, else `LB_CONTEXT_UNPROVEN` |
| An iRule or policy drops or diverts | `rules_present`, `policies_present` = no; "absent" is not accepted before section 4, check K1 |
| A firewall policy, fixed next hop or other setting on the server | **none today** (ignored by the parser); lane 1 adds "unmodelled setting" |
| The server listens on another VLAN only | `vlan_mode`, `vlan_keys` |
| No route, or a blackhole | route lookup in S6; ends `UNKNOWN` |
| A separate NAT object whose public address is the destination: the packet goes to another host | **none**; caveat, question 1 |
| A separate SNAT object changes the sender | **none**; harmless only when no firewall follows (F2) |
| The packet filter, firewall module or a protection profile drops | **none**; caveat, question 1 |
| The partner unit is active and configured differently | both calculated (1.1); an unregistered partner: **none**, caveat |
| Changed since the last read | age at most 24 h; a change within the day: **none** |

## 3. Stage 2: the destination is a virtual server

Not to be built from this contract: frozen separately once lanes 6 and 7 deliver the data.

| Step | Rule | Evidence |
| --- | --- | --- |
| Match, F5 | Most specific destination, then sender, then port; within a class the narrower mask. Same class and mask: `LB_VS_MATCH_AMBIGUOUS` | D16: F5-P1; F5-P2 (MEDIUM) |
| Match, Citrix | Exact address and port; address and `*`; any address and port; any and `*`. A pattern server against these: U | D: NS-HOWLB |
| Listen policy present or unknown | `LB_PROGRAMMABLE_LOGIC` | T1 C-L1 |
| Disabled | F5: `LB_DISABLED_VS_PRECEDENCE`. Citrix: whether the next match takes over is U | D16: F5-V7 |
| Candidates | All enabled members of the pool, or of the bound services and groups. Backup server or pool, content switching, member found by name: `UNKNOWN` | M |
| Destination | Member address and port, only when translation is stored as on. F5's two references give opposite defaults (tmsh "disabled", REST "enabled"), so absent is `UNKNOWN` | D: F5-VS, F5-REST |
| Sender | F5 `none`: unchanged, with F2's limit; `automap`: a self address, one of several; `snat`: the pool's addresses. Citrix: subnet addresses, or the client's when "use source IP" is on; a net profile replaces them. Several: evaluate all | D: F5-VS, NS-COMM, NS-USIP; D16: F5-S2 |

**Stays unknown for a single flow:** which member is chosen, member health, persistence, which of several sender addresses is used.

**May the path speak when every member gives the same verdict? Recommendation: yes**, worded "whichever member is chosen, the
firewalls allow it" (or deny it), never "the service works". All must hold: every configured member read and none cut off by a
branch limit; every possible sender address evaluated; match and translation decided; no iRule, policy, listen policy, content
switching or backup server; return way decided for each. Otherwise `UNKNOWN`.

**Counter-example.** All members of `POOL-A` are allowed, but an iRule sends requests for one web address to `POOL-B`, behind a
firewall that denies: "allowed" is false for those users. Excluded by `rules_present` = no and `policies_present` = no; on
Citrix by **nothing stored**, because bound responder and rewrite policies are not read. So Citrix gets no such statement before that.

## 4. The three groups

| Group | Decided with today's data? | Missing fact | Brought by |
| --- | --- | --- | --- |
| **25 Citrix, routed through** | **No** | sender address (contradiction) | one observation; no read shows it |
| | | RNAT, policy routes, ACLs, `srcnat`, partitions | **new commands**, question 3 |
| | | Layer 2 mode, MAC-based forwarding; route distance and state | approved N15 and N7, parse scope |
| **16 F5, routed through** | **No** | port, protocol and mask word `any`; server kinds; unmodelled settings | approved S7, parse scope |
| | | meaning of absent `source-address-translation` and `policies` | check K1, no command |
| 12 of them, into a connected network | after lane 1 and K1: **yes, at most 12**, with the caveats of 2.2 | - | - |
| 4 of them, towards another device | still no | separate SNAT and NAT objects | **new commands**, question 1 |
| **6 virtual servers**: 4 F5 | **No** | pool, member and SNAT pool contents (only counted today); the ordinary server kind; K1 | approved S8, S9, S10, parse scope |
| 2 Citrix | **No** | bound policies, partitions | **new commands** (D-4 of the NetScaler contract), not proposed here |

"At most", because each of the 12 also needs a decided return way and firewalls that are themselves decided. How many of the
47 next-hop addresses are held by two units is not measured; lane 3 counts it.

**Check K1.** On one unit, the network team looks at one forwarding server that lacks both settings in our answer, and says whether the screen
shows "Source Address Translation: None" and no policy. Why: `list` leaves out default values (F5 contract, V13); the REST reference
gives `none` as the default (D: F5-REST, an old edition); for `policies` no default was found (U). Until K1 absent stays unknown.

## 5. Implementation lanes

No lane starts before the freeze. Migration numbers come from the orchestrator. S up to 300, M up to 800, L above 800 changed lines.

| # | Lane | Size | Files | Tests |
| --- | --- | --- | --- | --- |
| 1 | F5 S7 parse scope: `any` for port, protocol, address and mask; kinds; "unmodelled setting" yes/no. Counts by kind and by absent setting, for K1 | M | `F5VirtualServerParsers`, `F5TopologyRows`, `TopologyRow`, `JooqTopologySourceRepository`, one migration | `F5VirtualServerParsersTest`, `F5SourceJobExecutorTest`, `TopologySourceStorageTest` |
| 2 | Citrix N15 and N7 parse scope: Layer 2 mode, MAC-based forwarding, distance, state | S | `NitroNetworkParsers`, `NetscalerTopologyRows`, `TopologyRow`, repository, one migration | `NitroParsersTest`, `NetscalerSourceJobExecutorTest`, `TopologySourceStorageTest` |
| 3 | The node, pair handling, switch off by default; count of addresses held by two units | L | new `LoadBalancerTopologySource` and `Stored...`; `TopologyGraph`, `TopologyBuilder`, `TopologyConfiguration`, `TopologyService`, `application.yml` | new `StoredLoadBalancerTopologySourceTest`; `TopologyBuilderTest`, `TopologyServiceTest` |
| 4 | Stage 1 hop (F1-F3, C1) and return way | L | `PathEngine`, `PathReasons`, `PathResult`, new `LoadBalancerForwarding` | new `PathEngineLoadBalancerTest`, one test per row of 2.4; `PathEngineGoldenTest` unchanged |
| 5 | Words and reports. Today every routing-only unit that is not a fabric is called "switch" there | M | `pathWords.ts`, `HopUnit.tsx`, `PathResultView`, `PathComparator`, `PathMiddle`, `SourceReachReportBuilder` | `PathComparatorTest`, `SourceReachReportBuilderTest`, vitest of the changed files, render harness |
| - | **Acceptance**: switch on for a measured run. The 47 paths before and after; no path that had a verdict changes without an explained reason; the PO decides on leaving it on | - | - | real environment |
| 6 | F5 pool, SNAT pool and member parsers (F5 contract lanes V1, R10) | L | `F5ObjectCounts` and new parsers | parser and storage tests |
| 7 | Stage 2, after its own freeze | L | as lane 4 | one test per row of section 3 |

Lanes 1 and 2 can run in parallel; 3, 4 and 5 follow in order. The Citrix reads and the separate F5 SNAT and NAT reads need their own gate
proposal if questions 1 and 3 are answered yes.

## 6. Exact amendment texts

**`PATH_ANALYSIS_DESIGN.md`, at the end of section 3:**

> Amendment (load balancers, `LOAD_BALANCER_PATH_HOP_CONTRACT_2026_12_29.md`): node kind `LOAD_BALANCER`, one per unit and routing
> context, built in memory from the stored topology-source rows and never persisted.

**At the end of section 4:**

> Amendment (load balancers): with `ui2.topology.load-balancer-nodes.enabled` (off by default) F5 self addresses and Citrix subnet
> addresses hold next hops, and their prefixes are connected networks under the existing join rule. Two units with the same shared
> addresses and connected networks are answered together and only when both give the same result; they are not merged, and the hop
> carries `LB_PAIR_SYNC_NOT_READ`.

**At the end of section 5:**

> Amendment (load balancers): a `LOAD_BALANCER` hop never allows and never denies. It is `ROUTING_ONLY` only under rules F1 and F2 of the
> load balancer contract; every other hop is `UNKNOWN` with that contract's reason, tracing continues, and later hops are
> `CONDITIONAL`. A destination that is a virtual address of the unit ends `LB_VIRTUAL_SERVER_NOT_EVALUATED` until stage 2 is frozen. The
> load balancer counts as a unit in the return-path comparison, and its return hop is accepted only when its own route leads to
> the device the forward packet came from (`RETURN_PATH_UNPROVEN` otherwise).

**`F5_REGULAR_READ_CONTRACT_2026_12_25.md` (FROZEN), at the end of section 5:**

> Amendment (S7 parse scope): the word `any` as address, port, protocol or mask is stored as "any", distinct from unknown. An absent
> `source` is every sender. A property outside the closed list of modelled and harmless names is stored as "unmodelled setting: yes",
> without its name. After check K1 has confirmed it, absent `source-address-translation` is `none` and absent `policies` is "no
> policy". Command, session, timeout and frequency are unchanged.

**Same document, at the end of section 3:**

> Amendment (path calculation): a candidate pair may be answered together under section 1.1 of the load balancer contract. It is
> still never stored or shown as a proven pair.

## 7. Open questions for the Product Owner

1. **F5, things we do not read.** May an F5 that only forwards count as "passes" with a visible note that its own packet filter and its separate
   address translations are not read? And may we prepare a proposal for two new read commands (`list ltm snat`, `list ltm nat`)?
   *Recommendation: yes to both; the switches already work with such a note, and the two reads would remove part of it.*
2. **Two units, one address.** When two units hold the same shared addresses, may the path answer for both together, but only if both give the
   same result? Without this every such path stays "next hop ambiguous".
   *Recommendation: yes; we still never claim that they are a proven pair.*
3. **Citrix.** May we ask the network team to observe one routed connection and tell us whether the sender address changes, and prepare a proposal for
   the missing Citrix reads (RNAT, policy routes, ACLs, Layer 3 settings, partitions)? Without both the 25 paths stay unknown.
   *Recommendation: yes, the observation first; the reads are only worth it after that answer.*
4. **Service addresses.** Later, when every server behind a service address gives the same firewall result, may the path say "whichever server is
   chosen, the firewalls allow it"? It would not say that the service itself is up.
   *Recommendation: yes, under the conditions of section 3.*

Not a question but needed: check K1 by the network team.

## 8. Contradictions (reported, not reconciled)

| # | Between | Handling here |
| --- | --- | --- |
| 1 | NS-MODES and NS-COMM on the sender address of routed traffic (T1 CT-4) | `UNKNOWN`, question 3 |
| 2 | F5-VS and F5-REST on the default of address and port translation (T1 CT-1) | absent is `UNKNOWN` |
| 3 | F5-VS says that with `ip-forward` destination, mask and VLANs "are set by the system"; F5-TYPES says the destination "can be either a node address or a network address" | the values the unit reports are used |
| 4 | F5 contract section 5 (FROZEN) ignores unknown extra properties; rule F1 must not | amendment in section 6 |
| 5 | TS 5.4 makes stale reads `UNKNOWN`; switch and fabric nodes only add a caveat | TS followed: a virtual server can change the answer |
| 6 | T1 C-U2 proposes "denied" for Layer 3 mode off | `UNKNOWN`: policy routes are unread (2.1) |

## 9. Vendor sources

Read 2026-12-29 as page text. `F` = `https://docs.f5.com/cli/tmsh-reference/21.1.0/modules/`, `N` =
`https://docs.netscaler.com/us/en/citrix-adc/current-release/`.

- F5-VS `F`ltm/ltm_virtual/ · F5-SELF `F`net/net_self/ · F5-PF `F`net/net_packet-filter/
- F5-TYPES `https://techdocs.f5.com/en-us/bigip-21-0-0/big-ip-local-traffic-management-basics/about-virtual-servers.html`
- F5-REST `https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual.html` (edition of 2016)
- Not official, not used as evidence: `https://community.f5.com/kb/technicalarticles/ltm-configuring-ip-forwarding/277142` (2008)
- NS-MODES `N`getting-started-with-citrix-adc/configure-system-settings/configure-modes-packet-forwarding.html
- NS-COMM `N`getting-started-with-citrix-adc/communicate-with-clients-servers.html
- NS-MBF `N`networking/interfaces/configuring-mac-based-forwarding.html
- NS-RNAT `N`networking/ip-addressing/configuring-network-address-translation/configuring-rnat.html
- NS-PBR `N`networking/ip-routing/configuring-policy-based-routes.html · NS-ROUTE `N`networking/ip-routing/configuring-static-routes.html
- NS-ACL `N`networking/access-control-lists-acls.html · NS-HOWLB `N`load-balancing/load-balancing-how-it-works.html
- NS-USIP `N`networking/ip-addressing/enabling-use-source-ip-mode.html
- NS-L3PARAM `https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/l3param.html`
- D16 articles: listed in T1 section 8 (K7820, K8009, K9039, K14800, K7336 and others).
