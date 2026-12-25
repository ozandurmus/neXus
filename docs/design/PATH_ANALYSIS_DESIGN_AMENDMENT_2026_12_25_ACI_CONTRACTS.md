# Path analysis design amendment: ACI contracts decide what a fabric hop lets through

## Status

**FROZEN for sections 1 to 6, 7 A and 10 (lanes L1 to L5, L7, L8)**, approved 2026-12-25 in
`PO_DECISION_RECORD_2026_12_25_ACI_CONTRACT_EVALUATION.md`. **DRAFT for regular use of the count reads of 7 B and for
the detail reads of 7 C.** It is stage P5b, contract evaluation, which
`PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED, Q12) puts after P5a as its own freeze. It
amends `PATH_ANALYSIS_DESIGN.md` (FROZEN) sections 3 to 5 for a fabric VRF node only, and sections 3 and 4 of
`PATH_ANALYSIS_DESIGN_AMENDMENT_2026_12_24_ACI_NODES.md` (DRAFT).

The only device requests approved are the 14 count requests of 7 B, for one measurement run. Written for the Product
Owner's question of 2026-12-25 ("on the ACI side it all comes down to the contracts, will you look at that too?"). No
device was contacted to write it. P5a is not yet validated against a real environment.

## 0. Sources and grades

Official Cisco documentation only, read 2026-12-25. Quotes from the guides are as the page fetch returned them; class and
property facts are from the model metadata files, read directly.

| Key | Document | Page date |
| --- | --- | --- |
| CG | [Cisco ACI Contract Guide white paper](https://www.cisco.com/c/en/us/solutions/collateral/data-center-virtualization/application-centric-infrastructure/white-paper-c11-743951.html) (covers up to release 6.0) | 2026-12-02 |
| FUND | [Cisco ACI Fundamentals 6.2(x), "ACI Policy Model"](https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/aci-fundamentals/cisco-aci-fundamentals-62x/policy-model-62x.html) | 2026-03-25 |
| ESG | [APIC Security Configuration Guide 6.1(x), "Endpoint Security Groups"](https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/security-configuration/cisco-apic-security-configuration-guide-61x/endpoint-security-groups-61x.html) | 2025-08-13 |
| BASIC | [APIC Basic Configuration Guide 6.0(x), "Basic User Tenant Configuration"](https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/basic-configuration/cisco-apic-basic-configuration-guide-60x/basic-user-tenant-configuration-60x.html) | 2025-06-12 |
| MIM | APIC management information model, `https://pubhub.devnetcloud.com/media/model-doc-latest/docs/doc/jsonmeta/<package>/<Class>.json` | "latest" |

Grades: **HIGH** = stated in so many words; **MEDIUM** = follows from a stated sentence; **UNKNOWN** = not found, and
nothing is assumed. The APIC release of the real fabric is `UNKNOWN`.

"Stored" below names the columns of `V439__topology_source_storage.sql`. "Not read" means no approved read returns it or
the parser drops it (section 7 says which of the two).

## 1. What the hop answers

The question is one new connection: source address, destination address, protocol, destination port. The source port is
not given, so it is any port. ACI zoning rules are stateless (CG, "How a contract works for intra-VRF traffic":
"Zoning-rule entries are used to perform stateless filtering", HIGH), so **both** the first packet and the answer to it
must be permitted.

| Answer | Meaning | Engine verdict |
| --- | --- | --- |
| `PERMITTED` | first packet and reply are proven permitted, and nothing unread could change that | `ALLOWED` |
| `BLOCKED` | the first packet is proven dropped (explicit deny, or no permit), and nothing unread could change that | `DENIED` |
| `PARTLY` | a proven, limited pass: the first packet passes and the reply does not; or it passes only from a particular source port; or the reply passes only to particular client ports | `PARTIAL` |
| `UNKNOWN` | anything else, always with a reason | `UNKNOWN` |

A firewall further on the path still decides for itself. A fabric `PERMITTED` never makes a path allowed by itself
(`NO_FIREWALL_ON_PATH` stays).

## 2. The rule of proof

An unread construct is not an absent one. Each construct the evaluator has not read, and has not proven absent, has one
or more of these effects:

| Unread construct | Could add a permit | Could add a deny or a redirect | Could remove a rule | Could change the group |
| --- | --- | --- | --- | --- |
| taboo contracts | | yes (deny) | | |
| imported contract interfaces, contract inheritance | yes | only if the fabric has a deny filter or a graph contract (a) | | |
| intra-group contracts (same group only) | yes | yes | | |
| contract, subject and group labels; contract and subject exceptions | | | yes | |
| endpoint security groups | | | | yes |
| L2Out external groups (address in a bridge domain subnet) | | | | yes |

(a) Inherited and imported contracts are ordinary contracts, and every `vzBrCP` subject is read (A8). When A8 holds no
deny filter and no service graph at all, they can only add a permit. A term filter counts as a possible deny while its
action is not stored (5.9).

- `PERMITTED` needs: no unread construct that could add a deny or a redirect at or above the deciding rule, remove the
  deciding rule, or change the group.
- `BLOCKED` needs: no unread construct that could add a permit, change the group, or remove the deciding deny.
- **Absent is proven** by a complete count read that returns 0 (section 7, B), or by a recorded team confirmation
  (TS 5.4a of `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md`, DRAFT). A refused, missing or unreadable count is not 0.
- **Age.** Every class used for an answer comes from the same, latest run, and is inside the inventory freshness limit;
  else `UNKNOWN`. Routing from the same node keeps its existing stale caveat; a policy answer does not.
- **Multi-site.** `UNKNOWN` until a team confirmation says the fabric is not stretched.
- The answer is APIC configuration intent, not the rules programmed on a leaf: caveat `FABRIC_CONTRACTS_FROM_APIC_INTENT`.

One exception needs no proof of absence: an **unenforced VRF** (section 5.6).

What the first real read stored (14 contracts: 3 global, 11 VRF scope; 12 provide and 11 consume relations; 15 permit
filter statements in both directions with reversed ports; 2 with a service graph; 23 filter entries; 61 endpoint groups;
every VRF enforced) names no deny filter and no one-direction subject. It does not say whether any construct in the
table above exists. Today, therefore, the honest answer between two groups of an enforced VRF is `UNKNOWN`; the reads of
section 7 B are what can make it definite.

## 3. Finding the source and destination group

### 3.1 What Cisco says

| Statement | Source | Grade |
| --- | --- | --- |
| "An endpoint can belong to one EPG." A regular EPG is classified "based on the leaf interface and VLAN ID, or the leaf interface and VXLAN"; an L3Out EPG "based on the IP subnet (longest prefix match)" | CG, "How contracts work > Contracts overview" | HIGH |
| "Subnets can span multiple EPGs; one or more EPGs can be associated with one bridge domain or subnet." | FUND, "Bridge domains and subnets" | HIGH |
| "Cisco ACI performs the longest-prefix-match per VRF and not “per L3Out” or “per L3Out logical interface.”" | CG, "Contract to an L3Out EPG" | HIGH |
| "A uSeg EPG classifies endpoints of a given BD based on the IP/MAC address or VM attributes." | CG, microsegmentation (uSeg) | HIGH |

So an address can name an external group. **It cannot name a regular EPG**: two EPGs on one bridge domain share the
addresses.

### 3.2 Rule

Each side is classified by where the packet is, not by the address alone:

- the source side by the attachment the packet entered the VRF on: a bridge domain gateway segment, or an L3Out
  interface;
- the destination side by the route the hop forwards on: a connected bridge domain network, or an L3Out next hop;
- when the path cannot tell which, both kinds are candidates.

**Bridge domain side.** Take the longest bridge domain network holding the address (a subnet stored on a bridge domain or
on one of its EPGs identifies the bridge domain). **Every EPG of that bridge domain is a candidate**, whatever subnets
the EPG has of its own: an EPG subnet does not decide which endpoint is in the EPG. Stored: `ts_aci_object` (`EPG`,
`parent_key` = bridge domain), `ts_aci_subnet`.

**External side.** The external EPGs of the VRF whose `import-security` prefix is the longest match, over all L3Outs.
Stored: `ts_aci_subnet.scope_flags`. A flag `UNKNOWN` on a longer or equal prefix makes the side `UNKNOWN`. No matching
prefix: `UNKNOWN (FABRIC_GROUP_NOT_FOUND)`; what an unclassified external address may do was not found. For
`0.0.0.0/0` the class differs by direction (CG: destination class ID 15, source class ID the VRF's), contracts still
apply; together with a preferred group the guide's text is hard to reconcile, so that case is `UNKNOWN`.

**Candidate groups.** Every pair (source candidate, destination candidate) is evaluated. The hop shows each pair with its
answer (first 10, then "+N more"). All pairs agree: that is the hop's answer, with caveat `FABRIC_GROUP_BY_ADDRESS`.
They differ: `UNKNOWN (FABRIC_GROUP_AMBIGUOUS)` (decision 3).

A bridge domain that does not route (its gateway is outside the fabric) makes no fabric hop, so contracts between two
EPGs bridged in it are **not asked**. A VRF whose next hop is in another VRF stays `NEXT_HOP_OTHER_VRF`: contracts
between VRFs are not evaluated by this amendment.

## 4. Deciding one pair

In this order:

1. VRF unenforced: `PERMITTED`.
2. Same group on both sides: section 5.1.
3. Build the rules for the first packet (source group to destination group), and separately for the reply.
   - Contracts where the source group consumes and the destination group provides: the consumer-to-provider filters as
     written.
   - Contracts where the destination group consumes and the source group provides: the provider-to-consumer filters; with
     "reverse filter ports", source and destination ports swapped.
   - The same for the VRF-wide group (`vzAny`) on either side, and the preferred-group rules.
   - A contract whose scope does not cover the pair gives no rule.
4. Match each filter entry against the packet: yes, no, or maybe (section 5.10).
5. The matching rule with the highest priority decides (section 5.11). At equal priority deny wins. A "maybe" rule or a
   possible unread rule at the same or a higher priority with the other action makes the pair `UNKNOWN`. No matching rule:
   the implicit deny.
6. First packet dropped: `BLOCKED`. First packet and reply permitted: `PERMITTED`. Otherwise `PARTLY`.

The contract is asked at **every** routed entry into a fabric VRF (a path that leaves to a firewall and comes back is
classified again, by where it comes back), except the return from a redirect detour, which the service graph carries.

## 5. Point by point

Each point: what Cisco says, what is stored, what the hop answers.

### 5.1 Same group

- Says: "There is no contract required for intra-EPG communication; intra-EPG communication is always implicitly
  allowed." (FUND, "Contracts"; HIGH). An intra-EPG contract moves the EPG "from “allow all within epg” mode to a “deny
  all within epg” mode" (MIM `fvRsIntraEpg`; HIGH).
- Stored: the group's isolation setting (`ts_aci_object.enforcement`). Intra-group contracts: **not read**.
- Answer: isolation `unenforced` and intra-group contracts proven absent: `PERMITTED`. Intra-group contracts not proven
  absent: `UNKNOWN`. Isolation: 5.5. Two endpoints of one external EPG: `UNKNOWN` (CG's two statements on L3Out
  intra-group behaviour conflict, section 8).
- "Same group" holds only when both sides have that one group as their single candidate; otherwise it is one pair among
  the candidates.

### 5.2 No contract between two groups

- Says: "Without a contract between EPGs, no unicast communication is possible between those EPGs" (CG, "How contracts
  work"; HIGH); MIM `vzBrCP` says the same.
- Stored: `ts_contract_relation`, `ts_contract.scope`.
- Answer: `BLOCKED (FABRIC_CONTRACT_NO_PERMIT)` only under the rule of section 2. Two different external EPGs of one VRF
  are treated as two groups (MEDIUM: CG says `vzAny` "represents all EPGs, including the L3Out EPG").
- Contracts apply to unicast only (CG). Broadcast and multicast questions are not answered.

### 5.3 Consumer and provider

- Says: "the endpoints in the consuming EPG may initiate communication with any endpoint in an EPG that is providing that
  contract." (FUND, "Contracts"; HIGH). "Unless otherwise specified, that contract would not allow a server to initiate
  a connection to a client." (BASIC; HIGH).
- Stored: `ts_contract_relation.relation`, `group_key`, `contract_key`.
- Answer: direction is taken per packet as in section 4 step 3. A relation whose contract was not resolved
  (`contract_key` empty) for a candidate group: `UNKNOWN`.

### 5.4 The VRF-wide group, `vzAny`

- Says: `vzAny` "associates all endpoint groups (EPGs) in a context (fvCtx) to one or more contracts" (MIM `vzAny`;
  HIGH). "vzAny can be a consumer for inter-VRF contracts, but vzAny can't be a provider for inter-VRF contract." (CG,
  "vzAny"; HIGH).
- Stored: `ts_aci_object` kind `VZANY`, its `ts_contract_relation` rows. Contract interfaces consumed by `vzAny`
  (`vzRsAnyToConsIf`): **not read**.
- Answer: its contracts give rules for every EPG and external EPG of the VRF, at lower priority than group-to-group rules
  (5.11). `vzAny` with contract scope `application-profile` ("not recommended", CG): `UNKNOWN`.

### 5.5 Preferred group and intra-group isolation

- Says: "EPGs in the preferred group in the same VRF do not need a contract to communicate with each other." "If either
  the consumer or provider EPG is not in the preferred group, a contract is still required"; it is enabled on the VRF,
  which "must be in enforced mode" (CG, "Preferred group"; HIGH). Isolation: "Deny communication between endpoints in
  the EPG", default unenforced (CG, "Intra-EPG isolation"; HIGH).
- Stored: VRF switch = `preferred_group` on the `VZANY` row; membership = `preferred_group` on each EPG and external EPG;
  isolation = `enforcement`.
- Answer: VRF switch on and both groups included: a permit at priority 20, so any matching contract deny above it still
  wins. One group excluded: implicit deny at 18 or 19, contracts decide. VRF switch off: membership has no effect.
  Switch or membership `unknown`: `UNKNOWN` when it would change the answer.
- Isolated group, same group on both sides: `BLOCKED` only when intra-group contracts are proven absent; else `UNKNOWN`.

### 5.6 Unenforced VRF

- Says: "If a VRF instead is in unenforced mode, all EPGs in the VRF can communicate freely." and "regardless of any
  existing contract configuration, Cisco ACI programs an any-to-any permit rule only." (CG, "Unenforced mode"; HIGH).
- Stored: `ts_aci_object.enforcement` of the VRF.
- Answer: `PERMITTED` between different groups, whatever was or was not read, with caveat `FABRIC_VRF_UNENFORCED`; no
  redirect. Isolated groups (same group on both sides) stay `UNKNOWN`: whether isolation survives was not found.
  Enforcement `UNKNOWN`: the hop is `UNKNOWN`.

### 5.7 Contract scope

- Says (CG, "Contract scope"; HIGH): application profile: "only program rules between EPGs that are defined within the
  same application profile"; VRF (default): "within the same VRF"; tenant: "within the same tenant"; global: "across any
  tenant within an ACI fabric".
- Stored: `ts_contract.scope`, `tenant_key`. The application profile of a group is **not stored** (it is in the group's
  `dn`, already read).
- Answer: `context` and `global` cover every pair of one VRF. `tenant`: both groups have the same `tenant_key`; a missing
  one is `UNKNOWN`. `application-profile`: `UNKNOWN` until the profile is stored; for an external EPG it stays
  `UNKNOWN`. Scope `UNKNOWN`: `UNKNOWN`.

### 5.8 Both directions and reversed filter ports

- Says: with "Apply Both Directions" the filters are "deployed exactly as defined for both consumer-to-provider and
  provider-to-consumer directions"; with "Reverse Filter Ports", "with source and destination ports reversed for the
  provider-to-consumer direction" (CG; HIGH). MIM `vzSubj.revFltPorts`, default yes.
- Stored: `ts_contract_clause.direction` = `BOTH`, `reverse_ports`.
- Answer: as section 4 step 3. A permit of destination port N with reversed ports lets the reply (source port N) pass:
  `PERMITTED`. Without reversal the reply does not match: `PARTLY (FABRIC_CONTRACT_RETURN_BLOCKED)`. Asked the other way
  round (the provider opens to the consumer), the reversed rule matches only packets **from** source port N:
  `PARTLY (FABRIC_CONTRACT_SOURCE_PORT_ONLY)`, or `BLOCKED` when the entry is stateful (5.10). `reverse_ports`
  `unknown`: `UNKNOWN` unless both readings agree.

### 5.9 One-direction terms

- Says: with "Apply Both Directions" off, "This allows us to use different filters for each direction." (CG; HIGH). The
  model holds them under `vzInTerm` and `vzOutTerm`. **Which of the two is consumer-to-provider is not stated** by any
  page read: `UNKNOWN`.
- Stored: `direction` = `IN` or `OUT`. The action of a term's filter is **not stored** (returned by A8, dropped).
- Answer: evaluate with `IN` as consumer-to-provider and again with `IN` as the reverse. Same answer: use it. Different:
  `UNKNOWN`. The measured fabric returned no term.

### 5.10 Filter entries

- Says: every match field defaults to `unspecified`, which means any (MIM `vzEntry`; HIGH). `etherT` has `ip`, `ipv4`,
  `ipv6`, `arp` and others. TCP rules are values "to match traffic in addition to EtherType, IP protocol, source port,
  and destination port"; "Established: ACK or RST" (CG, "TCP Flags"). "The Stateful option is to allow TCP packets from
  provider to consumer only if the ACK flag is set." (CG, "Stateful"; HIGH).
- Stored: `ether_type`, `protocol`, `source_from/to`, `destination_from/to`. `tcpRules`, `stateful`, `applyToFrag`,
  `icmpv4T`, `icmpv6T`, `matchDscp`, `arpOpc`: **not stored** (A9 returns them; the parser drops them).
- Match:

| Entry | Result for an IPv4 packet |
| --- | --- |
| ether type `unspecified`, `ip`, `ipv4` | continue; any other known type: no; `UNKNOWN`: maybe |
| protocol `unspecified` or the asked one | continue; another: no; `UNKNOWN`: maybe |
| destination range holds the port (`unspecified` both ends = any) | continue; else no; one end open or not a number: maybe |
| source range restricted | matches from those source ports only (5.8) |
| TCP rules include `syn`, or are `unspecified` | the first packet matches |
| TCP rules without `syn` (`est`, `ack`, `rst`, `fin`) | the first packet does not match (MEDIUM); the reply may |
| stateful, on a provider-to-consumer rule | only packets with ACK: not the first packet |
| fragments only, DSCP match, or an ICMP type when the type is not asked | maybe |
| a flag not stored | maybe, for TCP and ICMP alike, until lane L5 |

- A filter with no entry read, or a filter reference with no key: maybe.

### 5.11 Deny and priority

- Says (CG, "Contract priorities"; HIGH): "The lower the number of the priority, the higher the priority"; "Within the
  same zoning-rule priority, deny wins over redirect or permit action."; "More-specific EPGs win over vzAny and preferred
  groups."; "By default, within same zoning-rule priority, deny wins over permit even if permit has a more specific
  filter." The numbers below are CG Table 8; MIM `actrl:Rule.prio` carries the same ones.

| Priority | Rule |
| --- | --- |
| 1, 2, 3 | intra-group: contract filter; isolation deny; implicit permit |
| 5 | taboo deny |
| 7 | group to group, specific filter |
| 9 | group to group, "any" filter |
| 13, 15 | group to `vzAny`: specific, any |
| 14, 16 | `vzAny` to group: specific, any |
| 17 | `vzAny` to `vzAny`, specific filter |
| 18, 19, 20 | preferred group: deny from an excluded group, deny to it, permit |
| 21 | `vzAny` to `vzAny` any-filter permit; implicit deny |
| 22 | implicit deny for `0.0.0.0/0` (19 with a preferred group) |

  10 to 12 belong to traffic between VRFs and to endpoint security groups and are not used. CG's running text gives 21
  for a preferred-group rule where its table gives 20 (section 8).
- "Any filter" = ether type `unspecified`; everything else is specific (MEDIUM; it matters only between a permit and a
  deny).
- A deny's level: default = the level of a permit of the same pair; CG also names highest (7), medium (13), lowest (17).
  Stored: the action (`ts_contract_clause.action`). The override (`priorityOverride`) is **not stored** (A8 returns it),
  and which of `level1` to `level3` is highest was not found. So a deny whose override is unstored or not `default` is
  evaluated at every level: same answer, use it; else `UNKNOWN (FABRIC_CONTRACT_PRIORITY_UNPROVEN)`.
- Redirect against permit at one level goes by filter priority; "If both permit and redirect have the same filter,
  redirect wins over permit" (CG). Different filters that both match: `UNKNOWN`.

### 5.12 A contract with a service graph

- Stored: `ts_contract_clause.kind` = `GRAPH`, `ts_graph_node`, `ts_device_selection`, `ts_redirect_policy`.
- Answer: the graph subject's filters are permit rules. When the deciding rule belongs to it, the fabric answers
  `PERMITTED` **and hands the next hop to the existing redirect rule** (ACI-nodes amendment section 4). If that rule
  cannot resolve the redirect, the hop is `UNKNOWN` with its reason. A routed graph without redirect: permit, follow the
  routes. The existing redirect limits (`vzAny`, more than one node, one direction) are unchanged.

### 5.13 Taboo contracts

- Says: "The Taboo contract is used to deny and log traffic destined to a specific EPG." "The Taboo contract has priority
  5, which is higher than regular contracts." (CG, "Taboo contract"; HIGH). `fvRsProtBy` ties it to a group (MIM).
- Stored: nothing. **Not read.**
- Answer: until the count of `fvRsProtBy` is 0, no pair in an enforced VRF can be `PERMITTED`.

### 5.14 Imported contract interfaces and contract inheritance

- Says: a contract interface lets groups of another tenant consume a contract (MIM `vzCPIf`); "The consumer EPG can
  consume the imported contract" (CG, "Export contract"). Inheritance: "If EPG1 is a master for EPG2, EPG2 automatically
  uses the same contracts as EPG1."; "Contract inheritance is not applied to vzAny" (CG; HIGH).
- Stored: nothing. `fvRsConsIf`, `vzRsAnyToConsIf`, `fvRsSecInherited`: **not read**. The stored consume relations are
  direct ones only.
- Answer: until their counts are 0, no pair can be `BLOCKED`.

### 5.15 Labels and exceptions

- Says: "Label matching is done first. If the labels do not match, no other contract or filter information is processed."
  (FUND; HIGH). "A consumer with no label will consume from all the providers of the contract regardless of the provider
  label." (MIM `vzProvLbl`). Exceptions deny "a subset of contract providers or consumers" the contract (FUND,
  "Configuring Contract or Subject Exceptions for Contracts"; HIGH).
- Stored: nothing. Labels and `vzException`: **not read**. The match types are parsed, not stored.
- Answer: a rule that a label or an exception could remove is not proven: no `PERMITTED` by a contract (and no `BLOCKED`
  by an explicit contract deny) until their counts are 0. The implicit deny is not affected.

### 5.16 Endpoint security groups

- Says: an ESG selects endpoints of a VRF by tag, EPG or IP subnet selectors (ESG, "ESG Implementation"). With an EPG
  selector "the EPG's policy control tag (pcTag) is replaced by the ESG's pcTag" and the ESG inherits that EPG's
  contracts; "contracts between an EPG and an ESG are not supported" (ESG; HIGH). Taboo contracts "are not supported
  with ESGs".
- Stored: nothing. A15 (`fvESg` count) has no measured result.
- Answer: ESG presence not proven 0: every pair in an enforced VRF is `UNKNOWN`. ESGs present: `UNKNOWN`; evaluating
  them is a later amendment.

### 5.17 Other things that are not read

- L2Out external EPGs (`l2extInstP`): a group of endpoints inside a bridge domain that the candidates of 3.2 miss. Count
  not 0: the bridge domain side is `UNKNOWN`.
- A shut-down EPG (`fvAEPg.shutdown`, returned by A3, dropped): store it; a shut-down candidate makes its pair `UNKNOWN`.
- Policy enforcement direction (`fvCtx.pcEnfDir`, parsed, not stored): where rules are applied, not whether (CG).
  `mixed`: `UNKNOWN`.
- Management VRF and its in-band groups: the fabric's management VRF cannot be told from another, and its `mgmt`
  contracts are not read.

## 6. Reasons, caveats and switch

| Code | When |
| --- | --- |
| `FABRIC_CONTRACT_NO_PERMIT` | `BLOCKED` by the implicit deny |
| `FABRIC_CONTRACT_DENY` | `BLOCKED` by a deny filter |
| `FABRIC_CONTRACT_RETURN_BLOCKED`, `FABRIC_CONTRACT_SOURCE_PORT_ONLY` | `PARTLY`: the reply is dropped or limited; the first packet needs a source port |
| `FABRIC_CONTRACT_NOT_READ` | something of section 2 is not proven absent; the hop lists what, by kind |
| `FABRIC_CONTRACT_NOT_EVALUABLE` | a filter, scope, term or flag cannot be decided |
| `FABRIC_CONTRACT_PRIORITY_UNPROVEN` | existing code; priority not proven |
| `FABRIC_CONTRACT_EVIDENCE_STALE` | old or mixed-run evidence |
| `FABRIC_GROUP_AMBIGUOUS`, `FABRIC_GROUP_NOT_FOUND` | section 3 |
| caveats `FABRIC_CONTRACTS_FROM_APIC_INTENT`, `FABRIC_GROUP_BY_ADDRESS` | every decided answer |

All behind a new setting `ui2.topology.fabric-contracts.enabled`, **off by default**. Off, today's behaviour is unchanged
(`FABRIC_CONTRACTS_NOT_EVALUATED`). On, that caveat and `FABRIC_ESG_MULTISITE_NOT_READ` are dropped only from a decided
answer. Group and contract names are shown as their stored pseudonym labels; the `aiview` view masks addresses as today.

## 7. Missing reads (A needs no request; B: one measurement run approved; C and D not approved)

Sizes are estimates, not measurements (no size was recorded in the measurement run). Every answer stays held in memory,
parsed and discarded, with the existing secret-shaped property guard.

### A. No new request: keep what the approved reads already return

A parse-scope extension, not a command (AGENTS.md "Network action taxonomy"). It needs a migration, no gate row.

| Read | Add | Secret risk |
| --- | --- | --- |
| A8 `vzBrCP` | `priorityOverride`; `action` and `priorityOverride` on term filters (`vzRsFiltAtt`); `consMatchT`, `provMatchT` stored | none: closed words |
| A9 `vzEntry` | `tcpRules`, `stateful`, `applyToFrag`, `icmpv4T`, `icmpv6T`, `matchDscp` | none: closed words |
| A1 `fvCtx` | store `pcEnfDir` | none |
| A2, A3, A5 | application profile (keyed hash, from the `dn`), EPG `shutdown`, `matchT` | none: hashed or closed |

Property names were seen in the measurement. `vzRsFiltAtt` was not seen on that unit.

### B. Count reads: prove a construct absent

One request per class, no paging, in the same session:

```
GET /api/class/fvRsProtBy.json?rsp-subtree-include=count
GET /api/class/fvRsConsIf.json?rsp-subtree-include=count
GET /api/class/vzRsAnyToConsIf.json?rsp-subtree-include=count
GET /api/class/fvRsSecInherited.json?rsp-subtree-include=count
GET /api/class/fvRsIntraEpg.json?rsp-subtree-include=count
GET /api/class/vzProvLbl.json?rsp-subtree-include=count
GET /api/class/vzConsLbl.json?rsp-subtree-include=count
GET /api/class/vzProvSubjLbl.json?rsp-subtree-include=count
GET /api/class/vzConsSubjLbl.json?rsp-subtree-include=count
GET /api/class/vzProvCtrctLbl.json?rsp-subtree-include=count
GET /api/class/vzConsCtrctLbl.json?rsp-subtree-include=count
GET /api/class/vzException.json?rsp-subtree-include=count
GET /api/class/fvESg.json?rsp-subtree-include=count
GET /api/class/l2extInstP.json?rsp-subtree-include=count
```

- Expected size: one object with one number, under 1 KiB each. Secret risk: none expected (no name, no value).
- 14 requests; about 7 s at the gated 2 requests per second.
- The `fvESg` literal is A15, approved for measurement only; regular use needs its own approval.
- **The answer shape is unverified** (the gate proposal notes the count class `moCount`, which the parser's class list does
  not yet allow). One measured run comes first. Any other shape is not 0.
- A count of 0 is trusted only for an account that may read the class (`read-all`, domain all). A role without the
  privilege could answer empty; that was not measured for these classes.
- The count is fabric-wide. A system tenant's own object can make it non-zero; then the detail read of C is needed.

### C. Detail reads, only for a count that is not 0

Each is its own class query beside the existing literals, which stay byte for byte. The property names of these classes
have not been checked against the secret-shaped property guard. A request is proposed for approval only when its count is
not 0.

```
GET /api/class/fvRsProtBy.json?order-by=fvRsProtBy.dn|asc&page=<N>&page-size=500
GET /api/class/fvRsSecInherited.json?order-by=fvRsSecInherited.dn|asc&page=<N>&page-size=500
GET /api/class/fvRsIntraEpg.json?order-by=fvRsIntraEpg.dn|asc&page=<N>&page-size=500
GET /api/class/fvRsConsIf.json?order-by=fvRsConsIf.dn|asc&page=<N>&page-size=500
GET /api/class/vzRsAnyToConsIf.json?order-by=vzRsAnyToConsIf.dn|asc&page=<N>&page-size=500
GET /api/class/vzProvLbl.json?order-by=vzProvLbl.dn|asc&page=<N>&page-size=500
GET /api/class/vzConsLbl.json?order-by=vzConsLbl.dn|asc&page=<N>&page-size=500
GET /api/class/vzProvSubjLbl.json?order-by=vzProvSubjLbl.dn|asc&page=<N>&page-size=500
GET /api/class/vzConsSubjLbl.json?order-by=vzConsSubjLbl.dn|asc&page=<N>&page-size=500
GET /api/class/vzProvCtrctLbl.json?order-by=vzProvCtrctLbl.dn|asc&page=<N>&page-size=500
GET /api/class/vzConsCtrctLbl.json?order-by=vzConsCtrctLbl.dn|asc&page=<N>&page-size=500
GET /api/class/vzException.json?order-by=vzException.dn|asc&page=<N>&page-size=500
GET /api/class/vzTaboo.json?rsp-subtree=full&rsp-subtree-class=vzTSubj,vzRsDenyRule&order-by=vzTaboo.dn|asc&page=<N>&page-size=500
GET /api/class/vzCPIf.json?rsp-subtree=children&rsp-subtree-class=vzRsIf&order-by=vzCPIf.dn|asc&page=<N>&page-size=500
```

| Construct | Requests (above) | Expected size | Secret risk |
| --- | --- | --- | --- |
| taboo | `fvRsProtBy`, `vzTaboo` | one page each, under 1 MiB | names in `dn` only, sealed; `descr` dropped |
| inheritance, intra-group, consumed interfaces | `fvRsSecInherited`, `fvRsIntraEpg`, `fvRsConsIf`, `vzRsAnyToConsIf`, `vzCPIf` | one page each, under 1 MiB | as above |
| labels, exceptions | the six `...Lbl` classes, `vzException` | one page each, under 1 MiB | label names and exception patterns are operator text that can name customers: store presence and the owning object only |
| ESG, L2Out groups | not proposed: they change what a group is and need their own design | - | - |

### D. Not proposed

- Endpoint reads (`fvCEp`, `fvIp`), which would name the group behind an address: not now (2026-12-15 Q13).
- The rules programmed on the leaves (`actrlRule`, with priority and both class tags): a good one-time cross-check during
  validation, size `UNKNOWN` and possibly large. It would be proposed separately, exact request and projection, under the
  ad hoc diagnostic rule.

## 8. UNKNOWN, contradictions and findings

Stays `UNKNOWN`, with the reason:

| Item | Reason |
| --- | --- |
| which term is consumer-to-provider | not stated on a page read |
| the meaning of `level1` to `level3` | the model gives no labels |
| an external address no external EPG matches | not stated |
| traffic within one external EPG | the sources conflict |
| `0.0.0.0/0` with a preferred group | the guide's text is hard to reconcile |
| isolation in an unenforced VRF | not stated |
| whether a fabric rule was really programmed (faults, full tables) | runtime state is not read |
| contracts between VRFs, bridged EPG-to-EPG traffic, ESGs, multi-site | outside this amendment |

Contradictions between Cisco pages, reported and not reconciled:

1. Priority of a preferred-group rule: CG Table 8 says 20 (permit), CG's deny text says 21.
2. L3Out intra-group: CG says intra-EPG contract and isolation "are not supported as of Cisco APIC Release 5.0", and
   elsewhere that intra Ext-EPG isolation arrived in 5.2(1).
3. A consumer with no label: MIM `vzProvLbl` says it consumes from all providers "regardless of the provider label"; MIM
   `vzConsLbl` says from all providers "with no labels".

Findings in the current redirect code (not changed here):

1. `FabricRedirect.classify` picks the longest prefix over bridge domain **and** EPG subnets, so an EPG with a narrower
   subnet of its own drops its siblings on the same bridge domain. By section 3 they stay candidates. Lane L3 fixes it.
2. `FabricRedirect` and the V439 comment take `IN` as consumer-to-provider. No source read states it (5.9). It changes no
   resolved redirect (those need `BOTH`), but it can change which candidate is matched. Lane L3 covers it.
3. The redirect derivation sees direct relations only. A service graph contract reached by inheritance or through a
   contract interface is not seen, so the walk can follow the routes past a firewall the fabric would send the packet to;
   the only mark today is the general caveat `FABRIC_CONTRACTS_NOT_EVALUATED`. The counts of 7 B show whether this can
   happen on the measured fabric; lane L4 marks such a hop `UNKNOWN`.

## 9. Decisions for the Product Owner

| # | Question | Recommendation |
| --- | --- | --- |
| 1 | When something we did not read could change the answer, say "unknown", or show "permitted/blocked" with a footnote? | Say "unknown". A wrong "blocked" or "permitted" is worse than an honest "unknown". Wherever the fabric answers "zero" in decision 2, that unknown goes away. |
| 2 | May we ask the fabric "how many of these do you have?" for the 14 kinds in 7 B: once as a measurement, then with every regular read? | Yes. Each answer is a single number. Details are asked for later, one approval at a time, only where the number is not zero. |
| 3 | When an address could be in several groups and they answer differently: "unknown" with the list, or "partly"? | "Unknown" with the list. "Partly" would suggest the connection half works; in truth we do not know which group the server is in. |
| 4 | Should a fabric "blocked" or "partly" change the verdict of the whole path at once? | Not at first. Show it on the fabric step only, compare about 20 flows you choose with the network team's knowledge, then let it count. |
| 5 | Read the list of servers from the fabric so that an address names its group? | Not yet (your 2026-12-15 answer stands). First count how often "several groups" is the only thing left unknown. |

## 10. Build lanes

Each at most 45 minutes. Test data is synthetic. No lane adds a device request without the approval it names.

| Lane | Content | Test cases |
| --- | --- | --- |
| L1 | Filter entry match (pure) | ether `unspecified`, `ip`, `ipv4`, `arp`, `UNKNOWN`; protocol any, same, other; port at both range ends and outside; one end open is maybe; restricted source port; swapped ports; ICMP entry; filter with no entry is maybe |
| L2 | Rules and decision for one pair (pure), with `vzAny`, preferred group and same group | no contract blocks; permit with reversed ports permits; without reversal is partly; provider-initiated is partly, stateful is blocked; `est` only blocks the first packet; pair deny beats pair permit; pair permit beats `vzAny` deny; unstored priority override: unknown unless all levels agree; preferred both, one, switch off, unknown; isolated same group; terms agree, terms differ |
| L3 | Candidate groups by side; fix of finding 1 | two EPGs on one bridge domain are both candidates; a narrower EPG subnet drops none; external longest prefix across L3Outs; `0.0.0.0/0`; no match is unknown; BD address entering on an L3Out is external; pairs agree, pairs differ; existing redirect tests stay green |
| L4 | Proof rule, scope, age | each row of section 2 blocks exactly its answer; no deny filter lets inheritance leave `PERMITTED`; count 0 lifts it, refused count does not; unenforced permits with nothing read; `tenant` same and different; `application-profile` unknown; mixed-run or stale evidence unknown |
| L5 | Keep the values of 7 A (parser, rows, one migration, number from `reserve-migration.sh`) | each new value; unknown word; missing property; no raw text stored; migration and storage integration test |
| L6 | Count reads of 7 B: gate rows, job, storage. Needs decision 2; guarded paths, so held for release | literal byte match; `moCount` answer read; other shape, refusal, timeout give not-read, never 0; old data keeps its age |
| L7 | Engine integration behind the setting | off: results unchanged; permitted, blocked, partly, unknown hops; redirect hand-over and unresolved redirect; second entry is asked again; return from a detour is not; path verdict per decision 4; `aiview` masking |
| L8 | Trace screen: the fabric step with its answer, reason and group pairs | the four answers; unknown never shown as OK; "+N more"; age of the evidence |
| Later | Detail reads of 7 C, one lane per non-zero construct; validation with the network team | per construct: present, absent, unresolved target |

Order: L1, L2, L4; L3 beside them; L5 and L6; then L7 and L8. Nothing is `DONE` before the validation flows of decision 4.

## Cross-references

- `PATH_ANALYSIS_DESIGN.md`, `PATH_ANALYSIS_DESIGN_AMENDMENT_2026_12_24_ACI_NODES.md`.
- `TOPOLOGY_SOURCES_T1_VENDOR_SEMANTICS_DRAFT_2026_12_16.md` (DRAFT), `ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md`
  (section 8: the properties and classes seen).
- `SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md`.
