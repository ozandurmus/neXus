# Topology sources T1 - vendor semantics for F5 BIG-IP, Citrix ADC and ACI policy-based redirect (documentation pass)

## Status

DRAFT - DO NOT FREEZE - 2026-12-16. Stage P3 part 1 of `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` (step T1
of `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` section 6). Movement: `DOCS`. Documentation only: written from official
vendor documentation read on 2026-12-16, without contacting any device, APIC, load balancer, Tufin server or host. It
authorizes no code, migration, gate row, device command, API request or credential. It is the input to the T1 freeze;
the freeze itself waits for the T3 measurement questions of section 5 and the PO answers of section 7.

## 0. Scope, inputs and rules

Inputs (what this pass is held to):

- `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED): Q2 (F5, Citrix and APIC stay topology
  sources, no inventory), Q12 (ACI contract evaluation is its own later freeze, P5b; out of scope here), Q13 (no ACI
  endpoint reads now).
- `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED): read-only topology sources; roles named in its Q2
  (APIC `read-all`, F5 Auditor, Citrix `read-only`); literal tables approved in principle only.
- `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT): section 3 read sets (F0-F7, N0-N11, A0-A15) and section 4 claims.
  This document re-reads every field those reads keep and every claim section 4 uses, and reports where the official
  sources now say more, less or something else (section 4 here).
- `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` sections 2.2, 2.3 and 4 (P3).
- PO 2026-12-16 (task brief): start P3 from documentation now; read-only F5, APIC and Citrix accounts for measurement
  come later. No account exists yet.

Rules of this pass:

- **Official documentation only.** F5: clouddocs.f5.com (iControl REST API reference, iRules reference),
  docs.f5.com tmsh reference, techdocs.f5.com, my.f5.com K-articles, the F5 iControl REST user guide PDF. NetScaler:
  developer-docs.netscaler.com (NITRO reference), docs.netscaler.com, Citrix support articles. Cisco: the APIC
  management information model reference (pubhub.devnetcloud.com), cisco.com configuration guides and white papers.
  Community or training pages are named as such and never raise a grade above MEDIUM.
- **Never filled from general knowledge.** A field or behaviour not read on an official page is `UNKNOWN`, and
  `UNKNOWN` is a valid answer. An `UNKNOWN` that a path verdict needs becomes, or stays, a named reason code
  (`TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` section 5.4); it is never decided here.
- **Grades** (same scale as `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` section 4 and A0 `PATH_ANALYSIS_VENDOR_SEMANTICS.md`):
  **HIGH** stated directly on an official page loaded on 2026-12-16; **MEDIUM** an official page seen only in a
  search excerpt, only on an older-version page, a direct implication, or a community / training page; **UNKNOWN** not
  found. Field *form* (name, values) and field *meaning* are graded separately where they differ.
- **Version range** is the range the page itself states. Where a page states none (the F5 iControl REST API reference
  carries only its own documentation version, the APIC model reference "latest" its model build), the range is
  `UNSTATED` and the field is re-checked against the bank's version (TS design Q11: the network team reports versions).
- **Masking.** No real hostname, address, serial, username, rule or object name appears here. Examples use
  documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`) and illustrative pseudonyms (`LB-KILO-03`, `TEN-ALPHA`).
- **Reading method notes** (so a reviewer can repeat the pass): my.f5.com K-articles render their "Applies to" box by
  script; the article text was loaded, the box was not, so K-article version ranges come from the article text only.
  The NetScaler per-resource NITRO HTML pages redirected to the portal home page on 2026-12-16; the complete official
  "Citrix ADC 14.1 NITRO API Reference" PDF (generated 2026-10-30) was loaded instead and is cited by resource name.
  The clouddocs tmsh "latest" paths redirect to the docs.f5.com tmsh reference **17.0.0**, which was read.

Column meaning in sections 1-3: **Meaning** is what the official page says (short quotes in double quotes); **Source**
is a key of section 8 plus the section or resource; **Range** is the documented version range; **Path edge cases** are
the documented cases that change a path verdict (which virtual server or redirect catches the packet, destination
translation, source translation, return path, traffic matching nothing); **Grade** as above.

## 1. F5 BIG-IP (reads F0-F7 of TS design section 3.3)

### 1.1 Fields kept by the reads

| Id | Read / field | Meaning | Source | Range | Path edge cases | Grade |
| --- | --- | --- | --- | --- | --- | --- |
| F5-F1a | F1 `net self` `address` | "IP address and netmask", form `[ip address/netmask]` | F5-TMSH `net self`; F5-API `net_self` ("The Self IP's address and netmask") | tmsh 17.0.0; REST UNSTATED | an address in a non-default route domain carries `%<id>` (F5-D2) | HIGH |
| F5-F1b | F1 `vlan` | mandatory; the VLAN the self IP sits on | F5-TMSH `net self`; F5-API `net_self` | as above | attachment segment of the `LB_UNIT` | HIGH |
| F5-F1c | F1 `floating`, `trafficGroup` | floating "depends on the traffic group"; a floating self IP "serves as a shared address by all devices"; default traffic group `traffic-group-local-only` (non-floating) | F5-TMSH `net self`; F5-API `net_self` (`floating` is a string "The traffic-group specified floating IP address ...") | tmsh 17.0.0; REST UNSTATED | decides which address automap picks (F5-S2); the REST value set of `floating` (`enabled` / `disabled`) is not listed | HIGH (meaning); MEDIUM (REST value set) |
| F5-F2a | F2 `net route` `network` | "destination subnet and mask using CIDR notation"; keywords `default`, `default-inet6` | F5-TMSH `net route`; F5-API `net_route` | tmsh 17.0.0; REST UNSTATED | `default` must be parsed as `0.0.0.0/0` only if T3 shows the REST value form (UNKNOWN which form REST returns) | HIGH (tmsh); UNKNOWN (REST form of `default`) |
| F5-F2b | F2 next hop: `gw`, `tmInterface`, `blackhole`, `pool` | `gw` "a gateway address"; interface "the tunnel, VLAN or VLAN group to which the system sends traffic"; `blackhole` "the system drops traffic that is addressed to the specified destination"; `pool` load-balanced gateways; the four are mutually exclusive and "you must specify at least one" | F5-TMSH `net route`; F5-API `net_route` (`blackhole` boolean "Drops traffic addressed to the subnet") | tmsh 17.0.0; REST UNSTATED | **new vs TS F2**: `blackhole` and `pool` are next-hop kinds the F2 `$select` does not list. `blackhole` -> next-hop kind `DISCARD`; `pool` (several gateways) -> next-hop kind `UNKNOWN` until a gateway-pool read is proposed. A route with none of the four is not described (UNKNOWN) | HIGH |
| F5-F2c | F2 scope of the collection | whether `GET /mgmt/tm/net/route` returns configured routes only or the runtime table (connected, dynamic) | not stated on any page read; `show net route` has connected / dynamic / static filters, their relation to the configured objects is not explained | - | rows stay `CONFIG_DERIVED` (TS Q10); connected prefixes come from F1 self IPs, dynamic routes are not read | UNKNOWN |
| F5-F3a | F3 `net route-domain` `id`, `vlans` | `id` "unique numeric identifier", not changeable; `vlans` default none | F5-TMSH `net route-domain`; F5-API `net_route-domain` | tmsh 17.0.0; REST UNSTATED | one routing context per route domain | HIGH |
| F5-F3b | F3 `parent` | "the route domain the system searches when it cannot find a route in the configured domain"; the search continues up the parent chain | F5-TMSH `net route-domain`; F5-API `net_route-domain` | as above | **new vs TS**: a route lookup that misses in route domain N continues in its parent. F3 must keep `parent`; a context with a parent is looked up along the chain, a chain that cannot be read makes the lookup `UNKNOWN (LB_CONTEXT_UNPROVEN)` | HIGH |
| F5-F3c | F3 `strict` | "whether the system allows a connection to span route domains"; default `enabled` (both pages) | F5-TMSH `net route-domain`; F5-API `net_route-domain` | as above | **new vs TS**: with `strict` disabled a connection may cross route domains; how is not described. F3 must keep `strict`; a hop in a route domain with `strict` disabled is `UNKNOWN (LB_CONTEXT_UNPROVEN)` | HIGH (field, default); UNKNOWN (cross-domain forwarding rule) |
| F5-D2 | `%<id>` address suffix | form `A.B.C.D%ID`, for example a pool member `192.0.2.30%2:80`; applies to "self IP addresses, virtual addresses, pool members, and gateway addresses"; default route domain ID 0; objects of a partition without a suffix go to that partition's default route domain | F5-RD-ID (techdocs "About route domain IDs" and the sibling "default route domain for administrative partitions" page) | 14.1.0 - 21.0.0 | the same address in two route domains is two addresses: never join on the bare address. Whether REST returns an address in a partition-default (non-zero) route domain **without** the suffix is not stated -> such an address's context is the partition default, which needs the partition-to-default-route-domain mapping (not in F0-F7) | HIGH (notation); UNKNOWN (REST omission rule) |
| F5-D3 | REST encoding of `%` | an address "in a non-default route domain ... such as <address>%3" (the guide's example address, replaced here by a placeholder) needs `%` encoded as `%25` in a URI | F5-UG161 "About reserved ASCII characters" | user guide 16.1 ("also applicable to later versions") | only matters for by-name GETs, which F0-F7 do not issue | HIGH |
| F5-V0 | F4 `ltm virtual` `destination` | tmsh: IPv4 `a.b.c.d[:port]`, IPv6 `a:b:c:d:e:f:g:h[.port]`, default `any:any`; REST: `<virtual-address>:<port>`; tmsh output shows a partition prefix (`/Common/192.0.2.1:0`) | F5-TMSH `ltm virtual`; F5-API `ltm_virtual`; F5-K7595 (prefixed output) | tmsh 17.0.0; REST UNSTATED | the parser must split partition prefix, `%<id>`, address and port; IPv6 uses `.` before the port. Whether REST returns the partition-prefixed form | HIGH (fields); MEDIUM (REST returns the prefixed form) |
| F5-V1 | F4 `mask` | "for a network virtual server only"; default the IPv4 host mask (all ones, `/32`) | F5-TMSH `ltm virtual`; F5-API `ltm_virtual` | as above | network virtual server = destination prefix, candidate by containment | HIGH |
| F5-V2 | F4 `source` | source match; unset: "the default 0.0.0.0/0 applies"; the source "inherits the route domain ID from the destination" | F5-K13225405; F5-VS21 (techdocs "About Virtual Servers", 21.0) | K-article text; 21.0 | part of the precedence key (F5-P1) | HIGH |
| F5-V3 | F4 `ipProtocol` | default `any` | F5-TMSH `ltm virtual`; F5-API `ltm_virtual` | as above | candidate filter | HIGH |
| F5-V4 | F4 `pool` | default none | F5-TMSH `ltm virtual`; F5-API `ltm_virtual` | as above | a standard virtual server with no pool and no programmable logic: what happens to the packet is not stated -> `UNKNOWN` | HIGH (field); UNKNOWN (no-pool behaviour) |
| F5-S1 | F4 `sourceAddressTranslation` `type`, `pool` | type `automap` ("self IP addresses"), `snat` ("SNAT pool"), `lsn`, `none`; REST default `none`; REST body key `"sourceAddressTranslation":{"type":"automap"}` | F5-TMSH `ltm virtual`; F5-API `ltm_virtual`; F5-K13225405 | tmsh 17.0.0; REST UNSTATED | `lsn` stays `LB_SOURCE_TRANSLATION_UNKNOWN`; a stand-alone SNAT may still apply on egress when the virtual server sets none (F5-S6) | HIGH |
| F5-T1 | F4 `translateAddress`, `translatePort` | tmsh: default **disabled** for both; REST: default **enabled** for both | F5-TMSH `ltm virtual`; F5-API `ltm_virtual` | tmsh 17.0.0; REST UNSTATED | **contradiction between two official sources (CT-1, section 4)**. Not resolved: the field is read per virtual server and a missing field is UNKNOWN (TS section 4.1 "a configured default is never assumed") | HIGH (field); CONTRADICTORY (default) |
| F5-V5 | F4 `vlansEnabled`, `vlansDisabled`, `vlans` | `vlans-disabled` "is the default setting" with `vlans` none = all VLANs; "when no VLANs are given all VLANs and tunnels are enabled by default" | F5-TMSH `ltm virtual`; F5-K13225405 | tmsh 17.0.0; K-article text | ingress-VLAN candidate filter; the TS MEDIUM "empty disabled list = all VLANs" is now HIGH | HIGH |
| F5-V6 | F4 `enabled` / `disabled` | disabled: "no longer accepts new connection requests", current connections finish; REST `enabled` default true | F5-TMSH `ltm virtual`; F5-API `ltm_virtual` | as above | see F5-V7: a disabled virtual server is **not** simply skipped | HIGH |
| F5-V7 | behaviour of a disabled virtual server in matching | with db key `tm.continuematching` false (default) the system "does not allow a lower precedence virtual server to handle a request when a higher precedence virtual server is disabled. The BIG-IP system rejects the packet"; true -> the next match is used | F5-K8009 | K-article text (range not rendered) | **changes TS section 5.3 step 1** ("candidate virtual servers: enabled"): a disabled virtual server that wins precedence rejects the packet by default. The db key is a system setting, not in F0-F7, so a disabled winner makes the hop `UNKNOWN` (proposed reason `LB_DISABLED_VS_PRECEDENCE`), never "skip to the next" and never `DENIED` | HIGH (documented behaviour); UNKNOWN (bank's db key value) |
| F5-V8 | F4 type flags | REST booleans `ipForward`, `l2Forward`, `reject`, `stateless`, `internal`, `dhcpRelay`; tmsh: `ip-forward` "forwards the packet directly to the destination IP address", `reject` "rejects any traffic destined for the virtual server IP address", `internal` "do not receive external connections", `dhcp-relay` with no pool the request "get[s] dropped", `stateless` UDP only, no connection table entries | F5-API `ltm_virtual`; F5-TMSH `ltm virtual`; F5-VS21 | REST UNSTATED; tmsh 17.0.0 | `ipForward` -> `FORWARDING` (route lookup on the original destination); `reject` -> F5-V9; `internal` never catches external traffic (not a candidate); `stateless` is not a stateful unit for the return check -> `UNKNOWN` until modelled. Performance (HTTP), Performance (Layer 4) and Message Routing types have **no** documented JSON flag -> kind `UNKNOWN` if their markers appear in T3 | HIGH (flags listed); UNKNOWN (other types) |
| F5-V9 | `reject` virtual server | "always sends a TCP RST packet in response to a connection attempt"; "rejects any packets which would create a new connection flow"; used to block a host or port inside a wildcard / forwarding range | F5-K9812; F5-K93100324 | K-article text | a reject virtual server that wins precedence ends the branch. Proposed: hop verdict `DENIED` with caveat `LB_REJECT_VS` after the freeze; until frozen `UNKNOWN` (TS F5-V2 rule) | HIGH |
| F5-V10 | F4 `rules` (iRule references) | an attached iRule can, per connection: `snat <addr>` / `snat automap` / `snat none`, `snatpool`, `node <addr> [<port>]` ("used directly, thus bypassing any load-balancing"), `pool <name> [member ...]` (a named member is used "regardless of pool member monitor status"), `virtual <name>` (to another virtual server "without leaving the BIG-IP"), `reject` (TCP RST, ICMP unreachable for UDP), `drop` ("Nothing is sent to the client") | F5-IRULES (`snat`, `snatpool`, `node`, `pool`, `virtual`, `reject`, `drop`) | "Introduced: BIGIP-9.0.0" (`virtual` 9.4.0), no upper bound stated | presence alone -> `UNKNOWN (LB_PROGRAMMABLE_LOGIC)`, confirmed: each of member, destination, source and drop can change | HIGH |
| F5-V11 | F4 `policies` subcollection (LTM policies) | "a set of rules which can be attached to a virtual server"; `forward select` targets include pool, node, snat, snatpool, nexthop, vlan, virtual; `shutdown connection` resets (since 13.1.0); `drop` silently drops; "only published policies can be applied to a virtual server" | F5-TMSH `ltm policy` | tmsh 17.0.0 | presence alone -> `LB_PROGRAMMABLE_LOGIC`, confirmed. Strategy (first / best / all match) semantics: not described (UNKNOWN; not needed while presence alone taints) | HIGH (presence effect); UNKNOWN (strategy) |
| F5-M1 | F5 `ltm pool` members: `name`, `address` | member syntax `[node_name:port]`; REST member `address` | F5-TMSH `ltm pool`; F5-API `ltm_pool_members` | tmsh 17.0.0; REST UNSTATED | the port is taken from the name after the last `:`; IPv6 member port separator is not stated for members (UNKNOWN; TS takes the port from the name) | HIGH (IPv4); UNKNOWN (IPv6 separator) |
| F5-M2 | F5 FQDN members | `fqdn/autopopulate` default disabled: "only one ephemeral node is generated from the first IP address returned by DNS"; `ephemeral` read-only | F5-TMSH `ltm pool`; F5-API `ltm_pool_members` | as above | **new vs TS**: a member defined by FQDN gets its address at runtime. Proposed: such a member is a branch `UNKNOWN (LB_MEMBER_ADDRESS_DYNAMIC)` (the reason Citrix already uses); `fqdn/name` presence must be kept by F5 | HIGH |
| F5-S4 | F5 pool `allowSnat`, `allowNat` | REST strings, default `"yes"` (both); setting Allow SNAT to disabled bypasses a stand-alone SNAT (client source kept) | F5-TMSH `ltm pool`; F5-API `ltm_pool`; F5-K7820 | tmsh 17.0.0; REST UNSTATED | the TS "UNKNOWN name, T3" is now settled: `allowSnat` and `allowNat`. What K7820 states is its effect on **stand-alone** SNAT objects; its effect on a virtual server's own `sourceAddressTranslation` is not stated -> caveat `LB_POOL_SNAT_SETTING_NOT_READ` becomes "read, effect on virtual-server SNAT UNKNOWN" | HIGH (names, default, stand-alone effect); UNKNOWN (virtual-server SNAT effect) |
| F5-S3 | F6 `ltm snatpool` `members` | "A SNAT pool is a pool of translation addresses"; members "Specifies translation IP addresses"; "Translation addresses in a SNAT pool are not self-IP addresses" | F5-TMSH `ltm snatpool`; F5-API `ltm_snatpool` | tmsh 17.0.0 | a member on the egress VLAN "is given higher priority"; members balanced by "least connections" (F5-K7820): the source is still carried as the **set** (TS-7) | HIGH |
| F5-S3b | F7 `ltm snat-translation` `address` | "The translation IP address"; also traffic group, `arp` default enabled | F5-TMSH `ltm snat-translation`; F5-API `ltm_snat-translation` | tmsh 17.0.0 | route-domain addresses carry the suffix (`192.0.2.1%5/32`, F5-K7820) | HIGH |
| F5-S2 | automap address choice | preference: floating self IP on the egress VLAN, then floating on other VLANs, then non-floating on the egress VLAN, then non-floating on other VLANs; several on the egress VLAN chosen "similar to the Least Connections" method; a self IP re-configured from non-floating to floating is not used | F5-K7336 (updated 2026-05-15); F5-K7820 (updated 2026-05-07) | K-article text | **refines TS F5-S2**: when the egress VLAN has no floating self IP the choice falls back down the list, it does not become undefined. The source set = the self IPs of the first non-empty preference class. The re-configured self-IP exception cannot be read -> caveat `LB_AUTOMAP_SELECTION_RUNTIME` | HIGH |
| F5-S6 | stand-alone SNAT objects (`ltm snat`, not read) | "A SNAT can be used by itself to pass traffic that is not destined for a virtual server"; a SNAT also matches traffic that already hit a virtual server on egress to the server side, unless the virtual server has its own source translation ("this address is used instead") | F5-K7820 | K-article text | **changes TS**: when a virtual server's `sourceAddressTranslation` is `none`, an unread stand-alone SNAT may still translate the source on egress. Without the `ltm snat` read, `none` is not proof of "source unchanged" -> proposed caveat `LB_STANDALONE_SNAT_NOT_READ` on every `none` branch, or a new read (PO question Q-3, section 7) | HIGH |
| F5-S7 | NAT versus virtual server | a NAT origin that also matches a virtual server gets the NAT translation address unless the virtual server has a SNAT pool (then the pool address) | F5-K9039 | K-article text | same consequence as F5-S6 for `ltm nat` (not read) | HIGH |

### 1.2 Matching and traffic that matches nothing

| Id | Claim | Source | Range | Path edge cases | Grade |
| --- | --- | --- | --- | --- | --- |
| F5-P1 | precedence: destination address, then source address, then service port; 18 classes (destination host 1-6, network 7-12, `*` 13-18); "Neither the numerical order ... nor the order in which they are listed" affects matching | F5-K14800 (updated 2023-02-21) | "applies to BIG-IP 11.3.0 and later" (article text) | unchanged from TS: candidate ordering | HIGH |
| F5-P2 | two candidates in the same class with different masks | K14800's worked example resolves "closest subnet on Source Match with mask /25" over /24; F5-K93100324: "MyVS3 has a subnet mask narrower than MyVS2"; F5-K9038: "higher precedence on the virtual server listener with a more specific IP address/netmask" | F5-K14800, F5-K93100324, F5-K9038 | K-article text | **upgrades TS F5-P2 (UNKNOWN)**: within a class the narrower mask wins. Stated through examples and K9038 (a listener-order article), not as a numbered rule of K14800 -> MEDIUM; two candidates with the **same** mask in the same class stay `LB_VS_MATCH_AMBIGUOUS` | MEDIUM |
| F5-P3 | known defect: two port-`any` virtual servers on the same destination with different sources can pick "the wrong virtual server" | F5-BUG1070105 | affects 14.1.4 - 17.0.0.2; fixed 17.1.0, 16.1.4, 15.1.9 | on an affected version, that pattern makes the hop `UNKNOWN (LB_VS_MATCH_AMBIGUOUS)`; needs the version from the team (TS Q11) | HIGH |
| F5-P4 | listener order across object kinds | virtual server before NAT unless "the NAT object has a more specific address"; NAT before SNAT; a more specific SNAT before a broader one; on a shared self IP: virtual server, then NAT, then self IP (archived K10388) | F5-K9038; F5-K10388 (archived) | K-article text | NAT and stand-alone SNAT are not read (F5-S6) | HIGH (K9038); MEDIUM (archived K10388) |
| F5-R1 | stand-alone SNAT passes non-virtual-server traffic | as F5-S6 | F5-K7820 | K-article text | unchanged: `LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN` | HIGH |
| F5-R2a | packet to a BIG-IP-owned address and port with no listener or connection | `TM.RejectUnmatched` default true: the system sends RST for "a non-SYN packet that matches a virtual server address and port or self IP address and port, but does not match an established connection", and for an "invalid port"; false -> "silently drops unmatched packets"; the default produces "ICMP Type 3 (Port Unreachable) or TCP RST" | F5-K9812 (updated 2025-10-15); F5-K000160888 (2026-04) | K-article text | a flow addressed to a VIP or self IP on a port no virtual server listens on ends there (refused) -> proposed hop verdict `DENIED` with caveat `LB_NO_LISTENER` after the freeze | HIGH |
| F5-R2b | transit packet (destination not a BIG-IP address) that matches no virtual server, SNAT or NAT | "BIG-IP is a default deny device" appears only in material labelled "Unofficial - F5 Certification Exam Prep Material"; K7595 implies forwarding needs an IP-forwarding virtual server ("to pass infrastructure-related traffic, such as ICMP") | F5-CERT (unofficial); F5-K7595 | - | stays `UNKNOWN (LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN)`: a training page and an implication do not settle a load-bearing semantic | MEDIUM (not used) |

## 2. Citrix ADC / NetScaler (reads N0-N11 of TS design section 3.2)

All NITRO field claims are from the 14.1 reference (NS-NITRO141). No 13.1 NITRO reference was found: **every 13.1
field difference is UNKNOWN**, which matters only if the team reports a 13.1 estate (TS Q11).

### 2.1 Fields kept by the reads

| Id | Read / field | Meaning | Source | Range | Path edge cases | Grade |
| --- | --- | --- | --- | --- | --- | --- |
| C-T1 | N1 `nsip` `type` | "Default value: SNIP"; "Possible values = SNIP, VIP, NSIP, HostIP, GSLBsiteIP, CLIP"; SNIP "used by the Citrix ADC to communicate with the servers ... monitor probes"; cannot be changed after creation; **MIP is not a 14.1 value** (only left-over wording under `restrictaccess`) | NS-NITRO141 `nsip` | 14.1; 13.1 UNKNOWN | a value outside this list (for example `MIP` on an older estate) makes that address `UNKNOWN`, never the nearest value (TS 2.6) | HIGH (14.1) |
| C-T2 | N1 `ipaddress`, `netmask`, `td` | `td` "If you do not specify an ID, the entity becomes part of the default traffic domain, which has an ID of 0. TD id 4095 is used reserved for LSN use." | NS-NITRO141 `nsip` | 14.1 | `td` 4095 is not a routing context for path drawing (`UNKNOWN` if met) | HIGH |
| C-T3 | N1 other path-relevant `nsip` fields | `vserver` (default ENABLED), `state`, `arp`, `icmp`, `mgmtaccess` (default DISABLED), `dynamicrouting`, `hostroute`; cluster fields `ownernode` ("If ownernode is not specified then the IP is treated as Striped IP. Default value: 255"), `arpowner`, `ownerdownresponse` | NS-NITRO141 `nsip` | 14.1 | **new vs TS N1**: `state` (a disabled SNIP is not a usable source or attachment) and `arp` (an address with ARP off does not attract traffic on its segment) are not in the N1 `attrs`. Proposed for the T3 literal: add `state`, `arp`; until read, caveat `LB_ADDRESS_STATE_NOT_READ` | HIGH |
| C-R1 | N2 `route` `network`, `netmask`, `gateway`, `vlan`, `td` | `gateway` "Can be either the IP address of the gateway, or can be null to specify a null interface route"; `vlan` "VLAN as the gateway for this route"; `td` default 0; `distance` default 1; cluster `ownergroup` default `DEFAULT_NG` (striped) | NS-NITRO141 `route`; NS-ROUTES ("Configuring static routes") | 14.1 | null route: "The null route is never the preferred route, because it has a higher administrative distance ... In that case, the appliance drops the packet" -> `DISCARD` only when no other route covers the prefix; ECMP "by using a hashing mechanism based on the source and destination IP addresses". **New vs TS N2**: `distance` decides between overlapping routes of the same prefix and must be kept | HIGH |
| C-R2 | N2 `routetype` and scope of a GET | `routetype` values "CONNECTED, STATIC, DYNAMIC, OSPF, ISIS, RIP, BGP", described as the protocol of routes "that you want to remove" and usable as a GET filter; read-only booleans `dynamic`, `Static`, `permanent`, `direct`, `ospf`, `bgp`, `rip`, `isis`, `dhcp`; `state` UP / DOWN; CLI `show route` lists STATIC, PERMANENT and DIRECT rows | NS-NITRO141 `route`; NS-ROUTES | 14.1 | that an unfiltered GET returns connected and dynamic rows too is a direct implication only. Proposed: keep the read-only kind booleans and `state` so each row is classified; rows whose kind is dynamic are `RUNTIME_SNAPSHOT`, static `CONFIG_DERIVED` | MEDIUM (GET scope); HIGH (fields) |
| C-U2 | N3 `nsmode` `l3` | "With Layer 3 mode enabled (which is the default), the appliance performs route table lookups and forwards all packets that are not destined for any appliance-owned IP address. If you disable Layer 3 mode, the appliance drops these packets." | NS-MODES ("Packet forwarding modes"); NS-NITRO141 `nsmode` | current release; same text on 13.1 | **settles part of TS LB_ROUTED**: `l3` false -> transit traffic is dropped (proposed `DENIED` with caveat `LB_L3_MODE_OFF` after the freeze); `l3` true -> routed, but see C-R3 | HIGH |
| C-U2b | N3 `nsmode` `l2` | "By default, L3 mode (routing) is enabled and L2 mode (bridging) is disabled"; with L2 off "the appliance drops packets that are not destined for one of its MAC address" | NS-MODES | as above | **new vs TS N3**: `l2` is not in the N3 kept fields. With `l2` on, the ADC bridges; bridged traffic is not modelled -> proposed: keep `l2`; `l2` true makes `LB_ROUTED` hops `UNKNOWN (LB_L2_MODE_ON)` | HIGH |
| C-U2c | N3 `nsmode` `mbf` | MAC-based forwarding: replies use the cached source MAC, which "bypasses the route table lookup and ARP lookup" | NS-MODES | as above | **new vs TS N3**: with `mbf` on, the ADC's return traffic follows the client's MAC, not its routing table -> return path through the ADC is `UNKNOWN (LB_MBF_RETURN)` unless the ADC is the only attached unit. Keep `mbf` | HIGH |
| C-U3 | N3 `nsmode` `usnip` | "To configure a SNIP address ... you add the SNIP address and then enable global Use Subnet IP (USNIP) mode"; default not stated on the current page; CTX117360 (undated, MIP era): "By default, the SNIP mode is enabled ... uses the SNIP address as the source IP address for all the outgoing packets" | NS-SNIP; NS-CTX117360 | current release; KB undated | default stays not assumed (read per run) | HIGH (field); MEDIUM (default and meaning detail) |
| C-U1 | N3 `nsmode` `usip`; N6 / N8 `usip` | global "By default, USIP mode is disabled"; "The USIP global setting applies only to services that are created after the USIP global setting is made ... Disabling USIP globally does not disable USIP on the existing services"; service: "if you do not set this parameter, the service inherits the global Use Source IP setting ... you can override this setting"; servicegroup: "With the NO setting, which is the default, a mapped IP (MIP) address or subnet IP (SNIP) address is used" (no inheritance wording) | NS-USIP; NS-NITRO141 `service`, `servicegroup` | 14.1 / current | **changes TS C-U1**: the global flag is copied at creation time, so today's global value does **not** tell the value of an older service without its own `usip`. Proposed: a service or service group whose `usip` is absent in the GET is `UNKNOWN (LB_SOURCE_TRANSLATION_UNKNOWN)`; a present value decides. Whether a GET returns the effective (copied) value is T3 question M-C4 | HIGH (texts); UNKNOWN (GET returns effective value) |
| C-U4 | source address toward the server | "Depending on the subnet in which the physical server is placed, NetScaler selects a specific SNIP address"; worked examples use the SNIP in the same subnet as the server or the next-hop router; several SNIPs in one subnet: "the SNIP with the closest netmask is used. If the netmask is the same then more than one SNIP is pooled" (legacy KB only) | NS-PROXY ("How the NetScaler proxies connections"); NS-SNIP; NS-CTX117360 | current release; KB undated | **refines TS C-U3 (UNKNOWN)**: the source set narrows to the SNIPs of the subnet that holds the server or the next hop toward it; the multiple-SNIP rule is MEDIUM, so a subnet with several SNIPs carries the set (TS-7) | HIGH (subnet rule); MEDIUM (several SNIPs) |
| C-U5 | net profiles (`netprofile` on lbvserver, csvserver, service, servicegroup) | a bound net profile "uses only the IP addresses in the network profile as source IP addresses"; precedence: if USIP is enabled "the appliance uses the IP address of the client and ignores all the net profiles"; profile only on the virtual server -> that profile; on both -> the profile of the service or service group; an IP set source is chosen dynamically (round-robin unless `srcippersistency`) | NS-NETPROFILE ("Use a specified source IP for back-end communication"); NS-NITRO141 `netprofile`, `lbvserver`, `service`, `servicegroup` | current release, same on 13.1 | **gap in the TS read set**: N4, N6, N8 do not keep `netprofile`, so a profile-defined source is invisible and the SNIP rule would be applied wrongly. Proposed for the T3 literals: add `netprofile` (presence and key) to N4, N6, N8, N10 and a `netprofile` read (`srcip`, `td`); until then, caveat-free decisions on source are not possible -> `LB_SOURCE_TRANSLATION_UNKNOWN` whenever the profile presence is not read (section 7 Q-4) | HIGH |
| C-M1 | N4 `lbvserver` `m` | default `IP`; "IP - ... change the destination IP address to the server's IP address"; "MAC - ... change the destination MAC ... The destination IP address is not changed"; `IPTUNNEL` (outer source = SNIP); `TOS` | NS-NITRO141 `lbvserver` | 14.1 | unchanged for `IP` / `MAC`; **new**: `IPTUNNEL` and `TOS` are not modelled -> hop `UNKNOWN (LB_DSR_POSSIBLE)` like `MAC` | HIGH |
| C-M2 | N4 `ipv46`, `ippattern`, `ipmask`, `range`, `ipset` | `ippattern` / `ipmask` "Mutually exclusive with the IP Address parameter"; forward and reverse masks allowed; `range` makes "a network virtual server"; `ipset` adds addresses that "form a part of listening service" | NS-NITRO141 `lbvserver` | 14.1 | **new vs TS N4**: `range` and `ipset` widen the listening addresses and are not kept -> proposed: keep presence of `range` (>1) and `ipset`; present -> `UNKNOWN (LB_VS_ADDRESS_SET_NOT_READ)` | HIGH |
| C-M4 | N4 `port` | "Range 1 - 65535 * in CLI is represented as 65535 in NITRO API" | NS-NITRO141 `lbvserver` | 14.1 | a wildcard port and a literal port 65535 look identical over NITRO: port `65535` is read as `*` (a real 65535 listener is then over-matched; acceptable because over-matching only adds candidates and candidates > 1 is `AMBIGUOUS`) | HIGH |
| C-M5 | N4 `curstate`, `effectivestate` | read-only, values UP / DOWN / UNKNOWN / BUSY / OUT OF SERVICE / ... / DISABLED; `effectivestate` "based on the state of backup vservers" | NS-NITRO141 `lbvserver` | 14.1 | used only as "disabled or not" (TS); behaviour of traffic to a disabled vserver address: not found -> a disabled vserver that would match makes the hop `UNKNOWN`, not skipped | HIGH (values); UNKNOWN (disabled behaviour) |
| C-B1 | N4 `backupvserver` | used "if the primary virtual server goes DOWN or reaches its spillover threshold" | NS-NITRO141 `lbvserver` | 14.1 | unchanged: presence -> `LB_PROGRAMMABLE_LOGIC` | HIGH |
| C-L1 | N4 `listenpolicy`, `listenpriority` | `listenpolicy` default "NONE"; `listenpriority` default 101, lower number wins among listen-policy matches | NS-NITRO141 `lbvserver`; NS-HOWLB | 14.1 | presence -> `LB_PROGRAMMABLE_LOGIC` (unchanged); ranking against non-policy vservers UNKNOWN (C-M3) | HIGH |
| C-L2 | N4 `l2conn` | ON / OFF (connection key includes layer-2 parameters) | NS-NITRO141 `lbvserver` | 14.1 | no path effect documented | HIGH (field); UNKNOWN (path effect) |
| C-B2 | N5 `lbvserver_binding?bulkbindings=yes` | "get (all) method can be used only in conjuction with bulkbindings query parameter"; child arrays: service, servicegroup, servicegroupmember, csvserver, responderpolicy, rewritepolicy, lbpolicy, spilloverpolicy, cmppolicy, cachepolicy, appfwpolicy, appflowpolicy, authorizationpolicy, transformpolicy, feopolicy, botpolicy, tmtrafficpolicy, contentinspectionpolicy, dnspolicy64, appqoepolicy, audit nslog / syslog, videooptimization, analyticsprofile | NS-NITRO141 `lbvserver_binding`, bulk-bindings introduction | 14.1 | responder: "You might want to drop the connection" or "redirect the request", supports TCP, UDP, DNS and HTTP (UDP binding from 14.1-72.x) -> drop or redirect before any server; rewrite: path effect on the destination not documented. Presence of any policy binding kind -> `LB_PROGRAMMABLE_LOGIC` (unchanged; it covers both) | HIGH (list, responder); UNKNOWN (rewrite effect) |
| C-G1 | N6 `servicegroup` `servicegroupname`, `servicetype`, `td`, `autoscale` | `autoscale` "DISABLED, DNS, POLICY, CLOUD, API"; `td` default 0; `useproxyport` "available only when ... USIP ... is set to YES"; **no `usnip` field** on servicegroup or service | NS-NITRO141 `servicegroup` | 14.1 | **new vs TS N6**: `autoscale` other than `DISABLED` means members appear at runtime -> keep `autoscale`; non-`DISABLED` -> branch `UNKNOWN (LB_MEMBER_ADDRESS_DYNAMIC)` | HIGH |
| C-G2 | N7 `servicegroup_servicegroupmember_binding` `ip`, `port`, `servername` | `ip` "IP Address."; `port` (65535 encodes `*`); `servername` "Name of the server to which to bind"; `nameserver`, `dbsttl` (domain-based TTL) | NS-NITRO141 `servicegroup_servicegroupmember_binding` | 14.1 | a member whose server is domain-based resolves at runtime (C-D1) | HIGH |
| C-S1 | N8 `service` `ip`, `servername`, `port`, `servicetype`, `td`, `serviceconftype2` | `serviceconftype2` read-only "Configured, Dynamic, Internal"; wildcard vservers learn services dynamically | NS-NITRO141 `service` | 14.1 | **new vs TS N8**: a `Dynamic` service exists only at runtime; keep `serviceconftype2` and treat `Dynamic` / `Internal` rows as not configured members (`UNKNOWN` if one is bound) | HIGH |
| C-D1 | N9 `server` `ipaddress`, `domain`, `translationip`, `translationmask` | `domain` ("For a domain based configuration, you must create the server first"); `translationip` / `translationmask` "transform the server's DNS-resolved IP address"; `querytype` A / AAAA / SRV default A | NS-NITRO141 `server` | 14.1 | unchanged: DNS-named member -> `LB_MEMBER_ADDRESS_DYNAMIC`; translation fields only exist for domain servers and do not change that verdict | HIGH |
| C-CS1 | N10 `csvserver`, N10b `csvserver_lbvserver_binding` | same `ipv46` / `ippattern` / `port` / `td` / `listenpolicy` / `netprofile` / `ipset` semantics as lbvserver; read-only `lbvserver` "Name of the default lb vserver bound"; `targetvserver` "to which content will be switched"; `stateupdate`: "By default, the Content Switching virtual server is always UP, regardless of the state of the Load Balancing virtual servers bound to it"; no match: "The client receives the 503 response when none of the policies you have configured is evaluated and no default load balancing virtual server is defined and bound" | NS-NITRO141 `csvserver`, `csvserver_lbvserver_binding`, `csvserver_cspolicy_binding`; NS-CSTROUBLE | 14.1 / current | unchanged: CS hop `UNKNOWN (LB_PROGRAMMABLE_LOGIC)`, default LB vserver drawn `CONDITIONAL`; that unmatched requests go to the default vserver is MEDIUM (search excerpt only); a CS vserver with no default can answer by itself (503) | HIGH; MEDIUM (default fallback wording) |
| C-P1 | N11 `nspartition` | `GET (ALL)` and `COUNT` exist; a user switches partition with `POST /nitro/v1/config/nspartition?action=Switch` (payload `partitionname`); users are tied to partitions by `systemuser_nspartition_binding` | NS-NITRO141 `nspartition`, introduction "Switching Partitions" | 14.1 | the switch is a POST action and stays on the never-issued list (TS 3.4); default partition only (unchanged); whether a switch is session-scoped and whether a login-time partition selector exists: UNKNOWN | HIGH (switch action exists) |
| C-TD1 | traffic domains | "The traffic belonging to one traffic domain cannot cross the boundary of another traffic domain"; default TD 0 cannot be removed; isolation follows the VLANs bound to the TD ("the same VLAN cannot be a part of multiple traffic domains"); duplicate addresses allowed across TDs; "NetScaler has resumed support for Traffic Domains starting from NetScaler release 14.1-47.x. Support for Traffic Domains was temporarily unavailable in earlier NetScaler releases." An "Inter Traffic Domain Entity Bindings" exception page exists and was not read | NS-TD | current release | contexts per `td` (unchanged); on an estate older than 14.1-47.x a non-zero `td` is `UNKNOWN (LB_CONTEXT_UNPROVEN)`; the inter-TD exception is UNKNOWN until read | HIGH; UNKNOWN (inter-TD bindings) |
| C-CL1 | cluster mode (CLIP) | CLIP "owned by the cluster coordinator node ... can float"; striped address "available on all nodes", spotted "available only on one node"; entities striped by default; NSIP spotted only | NS-CLUSTER ("IP addressing", "Cluster configuration type") | current release | unchanged: CLIP present -> `LB_CLUSTER_MODE_NOT_MODELLED` | HIGH (presence) |

### 2.2 Matching and traffic that matches nothing

| Id | Claim | Source | Range | Path edge cases | Grade |
| --- | --- | --- | --- | --- | --- |
| C-M3 | precedence: "first attempting an exact match. If none is found, it continues to search for a match based on wildcards, in the following order: Specific IP address and specific port number; Specific IP address and a * (wildcard) port; (wildcard) IP address and a specific port; (wildcard) IP address and a * (wildcard) port"; then by protocol HTTP, TCP, ANY; a `*:*` TCP vserver "receives and processes all TCP traffic that does not match any other service or virtual server" | NS-HOWLB ("How load balancing works", "Use of wildcards instead of IP addresses and ports") | current release, same on 13.1 | **upgrades TS C-M3 (UNKNOWN)** for exact versus wildcard IP / port: HIGH | HIGH |
| C-M3b | IP-pattern vservers | "If a destination IP address matches more than one IP pattern, the pattern with the longest match is selected"; "Ports are also considered if a tie-breaker is required"; "evaluates all forward mask virtual servers before evaluating reverse mask virtual servers" | NS-NITRO141 `lbvserver`; NS-MASK ("Mask a virtual server IP address") | 14.1 / current | among pattern vservers: longest match, forward before reverse. How a pattern vserver ranks against an exact-address or `*` vserver, and against listen-policy vservers: not stated -> `LB_VS_MATCH_AMBIGUOUS` when both kinds match | HIGH (within patterns); UNKNOWN (across kinds) |
| C-R3 | packet not addressed to a vserver with `l3` on | NS-MODES: routed by table lookup (C-U2). A second official page ("How a NetScaler appliance communicates with clients and servers") says: "In the absence of a virtual server ... transparently forwards ... translates the source IP addresses of incoming client requests to the SNIP address but does not change the destination IP address. For this mode to work, L2 or L3 mode has to be configured appropriately" | NS-MODES; NS-COMM | current release | **contradiction (CT-4, section 4)**: whether routed traffic keeps its source or is translated to a SNIP. Not resolved: `LB_ROUTED` stays `UNKNOWN (LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN)` when `l3` is on | HIGH (each text); CONTRADICTORY (combined) |
| C-R4 | RNAT | "replaces the source IP addresses in the packets generated by the servers with public NAT IP addresses. By default ... a SNIP"; "When RNAT and ... USIP are both configured ... RNAT takes precedence" | NS-RNAT; NS-NITRO141 `rnat` | current release | server-initiated traffic only (not read, unchanged); the RNAT-over-USIP precedence applies to server-initiated packets, not to replies of a load-balanced connection (not stated otherwise) | HIGH (presence) |

## 3. Cisco ACI policy-based redirect (reads A0-A15 of TS design section 3.1)

Attribute names, enumerated values and defaults are from the per-class model metadata (APIC-MIM, `model-doc-latest`,
34 classes fetched on 2026-12-16). The model reference states no release; its files for four classes checked
(`vnsSvcRedirectPol`, `fvCtx`, `fvESg`, `l3extInstP`) are byte-identical to the per-release reference `model-doc-611`
(APIC-MIM611), so "latest" is taken to reflect the 6.1(1) model (MEDIUM). Per-release references `model-doc-521` and
`model-doc-601` also exist; the property sets of `vnsSvcRedirectPol` and `fvCtx` are the same in 5.2, 6.0 and 6.1. The
"since" release in a row is the model's own per-attribute introduction release where it gives one. Path meaning comes
from the Cisco guides (APIC-PBR, APIC-L4L7, APIC-CG, APIC-L3WP); the long white papers were read by section, not in
full, so a behaviour not found in the sections read is UNKNOWN, not absent. Contract **evaluation** is out of scope
(P5b, PO Q12 of 2026-12-15); contract objects appear here only where a redirect decision needs them.

### 3.1 Routing and classification objects

| Id | Read / field | Meaning | Source | Range | Path edge cases | Grade |
| --- | --- | --- | --- | --- | --- | --- |
| A-E1 | A1 `fvCtx` `pcEnfPref` | `enforced` / `unenforced`, default `enforced` (since 1.0(1e)); unenforced: "no policy filtering or redirect can be enforced on the VRF at all ... you cannot configure ACI to redirect traffic (PBR ...)" | APIC-MIM `fvCtx`; APIC-CG (VRF section) | model 6.1; CG updated 2026-12-02 | **upgrades TS A-E1 (MEDIUM)**: an unenforced VRF has no redirect, HIGH | HIGH |
| A-E2 | A1 `fvCtx` `pcEnfDir` (not in A1 kept fields) | `ingress` / `egress` / `mixed`, default `ingress` (since 1.2(1i)); "Egress and Ingress directions are wrt L3Out"; VRFs that existed before an upgrade are set to egress; ingress: "the policy is always applied on a non-border leaf"; egress: "applied on the border leaf unless the border leaf can't resolve the EPG class ID"; changing it "is a traffic-impacting operation" | APIC-MIM `fvCtx`; APIC-CG | model 6.1 | where the policy is applied, not whether: whether `pcEnfDir` changes which PBR destination is chosen is not stated; meaning of `mixed` not found. Proposed: keep `pcEnfDir`; `mixed` -> fabric hops of that VRF `UNKNOWN (FABRIC_POLICY_NOT_MODELLED)` | HIGH (values, ingress / egress placement); UNKNOWN (`mixed`, effect on destination choice) |
| A-B1 | A2 `fvBD` `unicastRoute`; `fvRsCtx` | `unicastRoute` default yes; `fvRsCtx` names the VRF | APIC-MIM `fvBD`, `fvRsCtx` | model 6.1 | `unicastRoute` no -> the BD has no fabric gateway: its subnets are not `ACI_BD_GATEWAY` attachments | HIGH |
| A-B2 | A2 `fvSubnet` `ip`, `scope`, `virtual`, `ctrl` | `scope` bitmask `public` / `private` / `shared`, default `private`; `virtual` default false ("Used in case of BD extended to multiple sites"); `ctrl` `unspecified` / `querier` / `nd` / `no-default-gateway`, default `nd`; "Advertised Externally" (= `public`) is used together with associating the BD to an L3Out | APIC-MIM `fvSubnet`; APIC-L3WP | model 6.1; L3WP updated 2025-12-15 | **new vs TS A2**: `ctrl` containing `no-default-gateway` means the fabric is not the gateway of that subnet -> not an `ACI_BD_GATEWAY` attachment. Keep `ctrl`. `virtual` true -> multi-site subnet -> `TOPOLOGY_SOURCE_FEATURE_UNCONFIRMED: multi-site` unless settled. Meanings of `private` / `shared` beyond the labels: UNKNOWN (not load-bearing for the redirect decision) | HIGH (values); UNKNOWN (scope meanings) |
| A-G2 | A3 `fvAEPg` `pcEnfPref` | label "Policy Control Enforcement", **default `unenforced`** (since 1.2(2g)); the contract guide calls this intra-EPG isolation: "Deny communication between endpoints in the EPG" | APIC-MIM `fvAEPg`; APIC-CG | model 6.1 | **corrects TS A-E1**, which treated EPG `pcEnfPref` like the VRF flag with default `enforced`: on an EPG it is intra-EPG isolation and defaults to `unenforced`. It does not lift contract enforcement between EPGs; it only matters for flows between two endpoints of one EPG (intra-EPG PBR is supported, APIC-L4L7) | HIGH |
| A-G3 | A3 `prefGrMemb`; A5 `l3extInstP` `prefGrMemb`; A10 `vzAny` `prefGrMemb` | EPG and external EPG: `include` / `exclude`, default `exclude` (EPG since 2.1(1h)); `vzAny`: `enabled` / `disabled`, default `disabled`; members of the preferred group "do not need a contract"; if either side is outside the group "a contract is still required" | APIC-MIM `fvAEPg`, `l3extInstP`, `vzAny`; APIC-CG | model 6.1 | unchanged 5.4a rule; the two value vocabularies differ by class and both must be parsed; any other value -> `UNKNOWN` | HIGH |
| A-G4 | A3 `isAttrBasedEPg`; `fvRsBd`, `fvRsProv`, `fvRsCons` | `isAttrBasedEPg` default false; `fvRsProv` carries `matchT` (default `AtleastOne`) | APIC-MIM `fvAEPg`, `fvRsProv` | model 6.1 | attribute-based (microsegment) EPGs reclassify endpoints that address-based classification cannot see -> an EPG with `isAttrBasedEPg` true makes selector classification of its BD `AMBIGUOUS` | HIGH (fields); MEDIUM (classification effect, implication) |
| A-L0 | A4 `l3extOut`, `l3extRsEctx` | `l3extRsEctx` "defines which private network ... is associated"; `enforceRtctrl` default `export` | APIC-MIM `l3extOut`, `l3extRsEctx` | model 6.1 | unchanged | HIGH |
| A-L1 | A5 `l3extSubnet` `scope` | bitmask `import-rtctrl`, `export-rtctrl`, `import-security`, `shared-security`, `shared-rtctrl`; default `import-security`; "External Subnets for the External EPG" (= `import-security`) is the only scope that classifies traffic into the external EPG, by longest prefix match; `0.0.0.0/0` "will be the fallback for all traffic in that VRF"; `shared-security` "can be used only when the 'External Subnets for the External EPG' scope is also used"; `export-rtctrl` / `import-rtctrl` only control routing; `shared-rtctrl` leaks the route to another VRF | APIC-MIM `l3extSubnet`; APIC-L3WP | model 6.1; L3WP updated 2025-12-15 | **upgrades TS A-L1 (classification meaning MEDIUM)**: only subnets with `import-security` select the external EPG, by longest prefix; a route-control-only subnet never classifies. `0.0.0.0/0` with `import-security` is a legitimate VRF-wide fallback (TS "never auto-placed" stays a design rule for zone suggestions, not for classification) | HIGH |
| A-L2 | A5 `l3extInstP` `pcEnfPref` | added 5.2(1g), default `unenforced` (intra-external-EPG isolation, same label as A-G2) | APIC-MIM `l3extInstP` | model 6.1 | same correction as A-G2 | HIGH |
| A-L3 | PBR destination in an external EPG | "An L3Out EPG with 0.0.0.0/0 ... cannot be used for PBR destinations"; L3Out PBR (`isL3OutPbr`, 5.2(1g)) is "enabled on the consumer connector in a BD and is not enabled on the provider connector in L3Out"; "PBR node interfaces must be in a bridge domain and not in an L3Out" for releases before 5.2 | APIC-PBR | WP updated 2026-12-07, covers up to 6.0(2) | a redirect destination reached through an L3Out is valid only from 5.2 with `isL3OutPbr`; keep `isL3OutPbr` in A13 | HIGH |
| A-I1 | A6 `l3extRsPathL3OutAtt` `addr`, `ifInstT`; `l3extMember` `side`, `addr`; `l3extIp` | `ifInstT` `unspecified` / `sub-interface` / `l3-port` / `ext-svi`, no default; `l3extMember.side` `A` / `B`, default `A`; `l3extIp` (label "Secondary IP address") contained by `l3extMember` and `l3extRsPathL3OutAtt`; the secondary address is "useful ... when a common IP is required on two border-leaf switches" | APIC-MIM; APIC-L3WP | model 6.1 | **new vs TS A6**: the shared secondary address of a vPC SVI is the usual static-route next hop of a firewall toward the fabric, and A6 does not keep `l3extIp`. Proposed: add `l3extIp` to the A6 `rsp-subtree-class` and attach it as `ACI_L3OUT_IF`. That both vPC sides share it is MEDIUM (search excerpt of a Cisco design guide) | HIGH (structure); MEDIUM (vPC sharing) |
| A-I2 | A7 `ipRouteP` `ip`, `pref`; `ipNexthopP` `nhAddr`, `type`, `pref` | `ipRouteP.pref` default 1 (1-255); `ipNexthopP.type` `prefix` / `none`, default `prefix`; "None is for the NULL interface ... Next Hop IP must be 0.0.0.0/0 for None"; a route with no next hop configured creates a Null-0 route | APIC-MIM; APIC-L3WP | model 6.1 | `type` `none` or no `ipNexthopP` child -> next-hop kind `DISCARD`; keep `pref` on both to rank overlapping routes (lower is preferred is **not** stated on a page read -> several next hops of different `pref` are `UNKNOWN` order) | HIGH (values, null route); UNKNOWN (`pref` order) |
| A-RT1 | leaf runtime routing tables | unchanged from TS (not read; Q10 of 2026-11-14) | - | - | `FABRIC_DYNAMIC_ROUTE_NOT_READ` | HIGH (existence, TS) |

### 3.2 Contract objects a redirect decision needs (evaluation itself is P5b)

| Id | Read / field | Meaning | Source | Range | Path edge cases | Grade |
| --- | --- | --- | --- | --- | --- | --- |
| A-C1 | A8 `vzBrCP` `scope` | `application-profile` / `tenant` / `context` / `global`, default `context`; VRF scope "program rules between EPGs ... within the same VRF" | APIC-MIM `vzBrCP`; APIC-CG | model 6.1 | a redirect statement is valid only between selectors the scope covers | HIGH |
| A-R1 | A8 `vzSubj` `revFltPorts`, `consMatchT`, `provMatchT` | `revFltPorts` default true, "apply on both ingress and egress traffic"; reverse filter ports swaps ports for provider-to-consumer traffic; Apply Both Directions with reverse ports is "the default configuration"; match types `All` / `AtleastOne` / `AtmostOne` / `None`, default `AtleastOne` | APIC-MIM `vzSubj`; APIC-CG | model 6.1 | unchanged for `revFltPorts`. That "Apply Both Directions off" is represented by `vzInTerm` / `vzOutTerm` children is **not** stated on a page read (the containment exists in the model) -> a subject with in / out terms: per-direction redirect `UNKNOWN` until T3 shows the shape | HIGH (fields); UNKNOWN (term mapping) |
| A-C2 | A8 `vzRsSubjFiltAtt` `action`, `directives`, `priorityOverride` | `action` `permit` / `deny`, default `permit` (since 3.2(1l)); `directives` bitmask `none` / `log` / `no_stats`; `priorityOverride` `default` / `level1`-`level3` | APIC-MIM `vzRsSubjFiltAtt` | model 6.1 | a deny filter in a subject that also carries a graph: interaction with the redirect not found -> `UNKNOWN (FABRIC_POLICY_NOT_MODELLED)`; deny and priority semantics belong to P5b | HIGH (values); UNKNOWN (deny with graph) |
| A-C3 | A8 `vzRsSubjGraphAtt`; `vzRsInTermGraphAtt` / `vzRsOutTermGraphAtt` | the graph relation hangs under the subject, or per direction under the terms | APIC-MIM (containment) | model 6.1 | **new vs TS A8**: per-direction graph relations (`vzRsInTermGraphAtt`, `vzRsOutTermGraphAtt`) are not in the A8 `rsp-subtree-class`; a graph attached per direction would be missed. Proposed: add both to A8 | HIGH (structure) |
| A-C4 | A9 `vzEntry` | every match field defaults to `unspecified`; "'Unspecified' means 'any.'"; `etherT` adds `ip`, `ipv4`, `ipv6`, `arp` and others; `stateful` false; `applyToFrag` false; zoning rules are stateless | APIC-MIM `vzEntry`; APIC-CG | model 6.1 | a filter entry matches the flow by protocol and ports with `unspecified` = any (HIGH); `stateful` true (TCP ACK check) is a P5b concern | HIGH |
| A-C5 | A10 `vzAny` and redirect | `vzAny` as provider with PBR supported from 3.2; "vzAny cannot be provider for an inter-VRF contract"; vzAny-to-vzAny: "You should use a one-arm design"; L1 / L2 PBR "with vzAny or intra-EPG contract is not supported" | APIC-PBR | WP up to 6.0(2) | a `vzAny` redirect applies to every selector of the VRF: drawn only for one-arm L3 destinations; other `vzAny` redirect shapes stay `FABRIC_POLICY_NOT_MODELLED` (unchanged) | HIGH |

### 3.3 Service graph, device selection and redirect policy

| Id | Read / field | Meaning | Source | Range | Path edge cases | Grade |
| --- | --- | --- | --- | --- | --- | --- |
| A-N1 | A11 `vnsAbsNode` `funcType`, `routingMode`; `vnsAbsGraph` `filterBetweenNodes` | `funcType` `None` / `GoTo` / `GoThrough` / `L2` / `L1`, **default `GoTo`**; `routingMode` `unspecified` / `Redirect`, **default `unspecified`**; also `isCopy`, `managed` (default true); `filterBetweenNodes` default allow-all (4.2(3j)) | APIC-MIM `vnsAbsNode`, `vnsAbsGraph` | model 6.1 | unchanged rule (only `Redirect` nodes redirect). The Cisco configuration example writes `routingMode="redirect"` in lower case -> parse the value case-insensitively; any other value `UNKNOWN`. `isCopy` true -> copy service -> `FABRIC_POLICY_NOT_MODELLED` (keep `isCopy`) | HIGH (model); MEDIUM (lower-case form) |
| A-R2 | A12 `vnsLDevCtx` `ctrctNameOrLbl`, `graphNameOrLbl`, `nodeNameOrLbl`; `vnsLIfCtx` `connNameOrLbl`; relations | each of the three selectors **defaults to `any`**; `connNameOrLbl` default `any`; each `vnsLIfCtx` has its own `vnsRsLIfCtxToSvcRedirectPol`, `vnsRsLIfCtxToBD`, `vnsRsLIfCtxToInstP`; `l3Dest` default true ("Is this LIF a L3 Destination (VIP)"); "This policy-based redirect policy is for the consumer connector"; "set the redirect policy under the device selection policy connector" | APIC-MIM `vnsLDevCtx`, `vnsLIfCtx`; APIC-L4L7 | model 6.1; L4L7 6.0(x) | **new vs TS A12**: `any` is a wildcard. A specific device-selection policy and an `any` policy can both match a graph node; which wins is not stated -> more than one matching `vnsLDevCtx` = `AMBIGUOUS` (proposed `FABRIC_REDIRECT_BINDING: AMBIGUOUS`). Keep `l3Dest` (false on a connector = not an L3 redirect target). The L4L7 example uses a relation named `vnsRsSvcRedirectPol`, which does not match the model's `vnsRsLIfCtxToSvcRedirectPol` (MEDIUM: likely a legacy name; T3 shows which one appears) | HIGH (model, per-connector policy); UNKNOWN (`any` precedence) |
| A-D1 | A13 `vnsSvcRedirectPol` `destType`, `isL3OutPbr`, `AnycastEnabled`, `srcMacRewriteEnabled`, `programLocalPodOnly`; `vnsRedirectDest` `ip`, `ip2`, `mac`, `podId` | `destType` `L3` / `L2` / `L1`, default `L3` (4.1); `isL3OutPbr` default false (5.2(1g)); `AnycastEnabled` false; `srcMacRewriteEnabled` false (5.0(1k)); `programLocalPodOnly` false; destination `podId` default 1; L1 / L2 destinations are `vnsL1L2RedirectDest` (4.0) | APIC-MIM | model 6.1 | unchanged binding rule (by `ip`); **new**: `AnycastEnabled` true (one address, several devices) -> `FABRIC_REDIRECT_BINDING: AMBIGUOUS`; `programLocalPodOnly` true -> location-dependent (Multi-Pod) -> `FABRIC_POLICY_NOT_MODELLED`; keep both | HIGH |
| A-D2 | redirect destination location | "PBR node interfaces must be in a bridge domain and not in an L3Out" (not mandatory for L3 PBR from 5.2); from 3.1 the destination may share the consumer or provider BD and subnet; "PBR destinations cannot be in a different site" | APIC-PBR; APIC-L4L7 | WP up to 6.0(2) | an explicit rule that the destination address lies inside a service-BD subnet was not found (UNKNOWN); the binding stays by address (TS 5.0) | HIGH (stated rules); UNKNOWN (subnet rule) |
| A-H1 | A13 `hashingAlgorithm`, `resilientHashEnabled` | `sip-dip-prototype` / `sip` / `dip`, default `sip-dip-prototype`; `resilientHashEnabled` default false (3.2); without resilient hashing traffic is rehashed across the remaining nodes | APIC-MIM; APIC-PBR | model 6.1 | unchanged | HIGH |
| A-H2 | symmetric PBR | "The hash tuple is the source IP address, destination IP address, and protocol number by default"; "you need to make sure that incoming and return traffic are redirected to the same PBR node"; "if you use the source IP address only option for incoming traffic, you must use the destination IP address only option for return traffic"; destinations must be "in the same order" with the "same weights"; "Symmetric PBR (more than one PBR destination per PBR policy) requires Cisco Nexus 9300-EX and -FX platform leaf switches onward"; on first-generation leaves the PBR node must not be on the same leaf as the consumer or provider | APIC-PBR ("Symmetric PBR", "Requirements and design considerations") | WP up to 6.0(2) | **adds two conditions to TS A-H2**: symmetric only when both directions' policies list the same destinations **in the same order with the same weights**, besides compatible hashing. Destination order and weight must therefore be kept by A13 (order of `vnsRedirectDest`, and its weight attribute if T3 shows one); not readable -> `PBR_HASH_SYMMETRY_UNVERIFIED` | HIGH |
| A-T1 | A13 `thresholdEnable`, `thresholdDownAction`, `minThresholdPercent`, `maxThresholdPercent`; `vnsRsIPSLAMonitoringPol` | `thresholdEnable` default false; `thresholdDownAction` `deny` / `permit` / `bypass`, default `permit`; percents default 0 (0-100); tracking by IP SLA relation | APIC-MIM | model 6.1 | unchanged caveats | HIGH |
| A-T2 | down behaviour | below the minimum threshold "the traffic is permitted or dropped rather than redirected"; permit: "Traffic directly goes to destination without PBR" (L4L7: "sent directly to the destination, and the rest of the service chain is skipped"); deny: "Traffic is dropped"; bypass (4.1(2)+): "redirected to next PBR node in the service graph", not for one-arm; "If a threshold is not enabled, and all of the PBR destinations ... are down, the traffic is dropped"; "Use the same down action on both the provider and consumer connectors" | APIC-PBR; APIC-L4L7 | WP up to 6.0(2); L4L7 6.0(x) | **new vs TS**: without threshold tracking, all destinations down = drop (not skip). Runtime state is not read, so this adds no caveat by itself (the designed path is still the redirect); different down actions on the two connectors -> proposed caveat `PBR_DOWN_ACTION_MISMATCH` (taint) | HIGH |
| A-LB1 | LB versus firewall insertion | "A load balancer (or a device that perorms [sic] IP address translation) is inserted by using unidirectional PBR"; "A firewall ... is inserted by using PBR for both directions"; without SNAT the return traffic must be redirected | APIC-L4L7 (Guidelines); APIC-PBR | L4L7 6.0(x) | unchanged (now HIGH on two sources) | HIGH |
| A-W1 | where PBR is applied | "PBR policy is programmed on consumer and provider leaf nodes"; enforcement depends "on whether the source and destination class IDs can be determined"; an unlearned destination goes through the spine proxy and the PBR may be applied later on the other leaf; "It does not use location awareness" (location-aware PBR is Multi-Pod only) | APIC-PBR | WP up to 6.0(2) | which leaf applies it does not change the destination set (hash-based, no location awareness), except location-aware PBR in Multi-Pod -> `FABRIC_POLICY_NOT_MODELLED` when `programLocalPodOnly` or location-aware settings appear. An official statement that `pcEnfDir` does not change the chosen destination was not found (UNKNOWN) | HIGH (stated); UNKNOWN (`pcEnfDir` effect) |
| A-G1 | A14 `vnsGraphInst` `configSt`, `configInfo`; `vnsNodeInst` | `configSt` `none` / `applying` / `applied` / `failed-to-apply`, default `none` (read-only); `configInfo` "configuration issues found during graph rendering"; `vnsNodeInst` same enums as A11 | APIC-MIM | model 6.1 | unchanged (drawn only when `applied`) | HIGH |
| A-ES1 | A15 `fvESg` | class from 5.0(1k), contained by `fvAp`, `pcEnfPref` default `unenforced`; "All the Layer 4 to Layer 7 service graph features that are available for the EPGs are supported for the ESGs"; inter-VRF ESG service graphs from 5.2(3); only L3 PBR with the destination in a BD; "Contracts between ESGs and EPGs are not supported"; a matched EPG's "pcTag ... is replaced by the ESG's pcTag" | APIC-MIM `fvESg`; APIC-ESG61 | model 6.1; guide 6.1(x) | **confirms TS 5.4a**: an ESG replaces the EPG's class, so EPG-based redirect statements no longer apply to its endpoints; count above 0 keeps the fabric `UNKNOWN`. ESG introduction "in 5.0(1)" itself is MEDIUM (search excerpt) | HIGH |
| A-MS1 | Multi-Pod / Multi-Site | PBR supported in Multi-Pod, Multi-Site (from 3.2; two-node from 4.0) and Remote Leaf; no Multi-Site for L3Out PBR as of 5.2; backup PBR policy supported with Multi-Pod | APIC-PBR; APIC-L4L7 | WP up to 6.0(2) | existence only; Multi-Site stays a team confirmation (5.4a); backup PBR policy (a second destination set) is not in A13 -> a policy with a backup relation is `FABRIC_POLICY_NOT_MODELLED` once T3 shows the relation name | HIGH (existence) |

### 3.4 Session and query mechanics (affect the read, not the path)

| Id | Claim | Source | Range | Effect | Grade |
| --- | --- | --- | --- | --- | --- |
| A-Q1 | aaaLogin (POST) returns a token / `APIC-cookie`; aaaRefresh "resets the session timer" and "The token changes each time that the session is refreshed"; aaaLogout "closes the session"; "The default session timeout period is 600 seconds" (`refreshTimeoutSeconds`); `pkiWebTokenData.webtokenTimeoutSeconds` default 600 (300-9600), `maximumValidityPeriod` default 24 h | APIC-REST; APIC-MIM `pkiWebTokenData` | REST guide 4.2(x) and later; model 6.1 | **conflicts with TS 2.3 / 2.6**: the run ceiling is 15 minutes and "no token refresh", but the default APIC session ends after 600 s. Either the APIC read fits in 10 minutes, or an `aaaRefresh` literal is added (PO question Q-2) | HIGH |
| A-Q2 | `rsp-subtree` (default no), `rsp-subtree-class`, `rsp-subtree-include=count` ("a count of matching subtrees but not the subtrees themselves"); `order-by` (ascending by default, properties of the same class); `page` from 0, `page-size`; "Every query, whether paged or not, generates a new set of results ... unsent pages are not stored"; from 5.1(1) results over 2000 are "limited to 2000 per page" (lifted for `page=0` from 5.2(3)) (stated in the section "Log Record Query Enhancements"; whether it applies to class queries is UNKNOWN) | APIC-REST ("Applying Query Scoping Filters", "Sorting and Paginating Query Results") | 4.2(x) and later | pages are separate queries: a change between pages is possible, which the TS `INCONSISTENT` rule already covers; `page-size=500` is under the 2000 cap. That `order-by` is required for stable paging is an inference, not stated (UNKNOWN) | HIGH; UNKNOWN (stability) |

## 4. Changes against TS design section 4, and contradictions

### 4.1 Contradictions between official sources (reported, not reconciled)

| # | Contradiction | Effect on path drawing | Handling |
| --- | --- | --- | --- |
| CT-1 | F5 `translateAddress` / `translatePort` default: tmsh 17.0.0 "disabled"; iControl REST reference `enabled` (F5-T1) | a virtual server whose GET omits the field would be read with the wrong default | the default is never used: the field is read per virtual server, missing = `UNKNOWN`; M-F3 counts presence |
| CT-2 | F5 token lifetime: user guide 16.1 "eight hours"; K43590271 and K44237337 "1200" seconds (the guide's own example shows `"timeout":1200`) | none while a run stays under 15 minutes (900 s < 1200 s) | logout (F0b) is still issued; M-F10 records the `timeout` the login answer carries |
| CT-3 | F5 REST access of non-admin roles: user guide 16.1 "As of version 12.0, a user automatically has access to REST resources"; K04326056, K19294264, K22162765: non-admin users can get 401 (permissions missing from the `iControl_REST_API_User` group, Bug 718796); the remedy in those articles changes device state | an Auditor account may be refused | M-F8; the remedy, if needed, is the bank team's action on its own device, never neXus's |
| CT-4 | Citrix routed (no-vserver) traffic: NS-MODES "performs route table lookups and forwards"; NS-COMM "translates the source IP addresses of incoming client requests to the SNIP address but does not change the destination IP address" | source of routed traffic unknown | `LB_ROUTED` stays `UNKNOWN (LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN)` with `l3` on |
| CT-5 | APIC redirect relation name: the model's `vnsRsLIfCtxToSvcRedirectPol`; the L4-L7 guide's configuration example `vnsRsSvcRedirectPol` | a redirect policy bound under the other name would be missed | M-A3 counts both names in the A12 answer |
| CT-6 | APIC privilege names: the 6.2 security guide names granular privileges (`tenant-connectivity-l2`, `-l3`, ...); the model's access lists use older names | only matters for a custom role; `read-all` is unaffected | recommendation in section 6 stays `read-all` |

### 4.2 Corrections to `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) proposed for the T1 freeze

The TS design is a DRAFT; this pass reports where official documentation says something else. Nothing is changed in
the TS design by this document; the T1 freeze applies the accepted corrections (PO question Q-1).

| # | TS text | Official sources say | Proposed correction |
| --- | --- | --- | --- |
| R-1 | 4.4 A-E1: "`pcEnfPref` is `enforced` (default) or `unenforced` on VRFs and EPGs" | on `fvAEPg` (and `l3extInstP`, `fvESg`) the default is `unenforced` and it means intra-group isolation (A-G2, A-L2) | A-E1 is VRF only; EPG `pcEnfPref` is intra-EPG isolation and never lifts inter-EPG enforcement |
| R-2 | 5.3 step 1: "Candidate virtual servers: enabled, ..." | a disabled F5 virtual server that wins precedence rejects the packet by default (`tm.continuematching` false, F5-V7) | disabled virtual servers stay candidates; a disabled winner makes the hop `UNKNOWN (LB_DISABLED_VS_PRECEDENCE)` |
| R-3 | 2.3 "No token refresh"; 2.6 run ceiling 15 minutes | APIC default session timeout 600 s; `aaaRefresh` exists (A-Q1) | PO question Q-2 |
| R-4 | 4.3 C-U1: a service without its own `usip` "inherits the global Use Source IP mode" (read from N3) | the global setting applies only to services created after it was set; changing it later does not change existing services (C-U1) | a missing per-service value is `UNKNOWN`, never today's global value |
| R-5 | 4.2 F5-S2: "none there -> `LB_SOURCE_TRANSLATION_UNKNOWN`" | automap falls back: floating egress, floating other, non-floating egress, non-floating other (F5-S2, K7336) | source set = the self IPs of the first non-empty class, with caveat `LB_AUTOMAP_SELECTION_RUNTIME` |
| R-6 | 3.3 F4 / 4.2: `sourceAddressTranslation` `none` means source unchanged | an unread stand-alone SNAT or NAT can still translate on egress (F5-S6, F5-S7) | caveat or new read: PO question Q-3 |
| R-7 | 3.2 / 4.3: source toward the server from `usip` and SNIP only | a bound net profile overrides the SNIP choice unless USIP is on (C-U5) | read `netprofile`: PO question Q-4 |

### 4.3 Grade changes against TS section 4

| TS id | TS grade | This pass | Note |
| --- | --- | --- | --- |
| F5-P2 | UNKNOWN | MEDIUM | narrower mask wins within a class (examples and K9038); same mask stays `LB_VS_MATCH_AMBIGUOUS` |
| F5-S4 | MEDIUM | HIGH (names `allowSnat`, `allowNat`, default "yes"); UNKNOWN (effect on a virtual server's own SNAT) | |
| F5-V1 | HIGH / MEDIUM | HIGH | empty disabled list = all VLANs, K13225405 |
| F5-V2 | HIGH / UNKNOWN (JSON names) | HIGH (REST flag names, version UNSTATED) | Performance and Message Routing types UNKNOWN |
| F5-R2 | UNKNOWN | split: R2a HIGH (traffic to BIG-IP addresses); R2b UNKNOWN (transit) | |
| F5-D1 | HIGH / UNKNOWN | HIGH (notation, 14.1.0-21.0.0); UNKNOWN (REST omission in partition-default route domains) | |
| F0b | UNKNOWN | MEDIUM (release-note excerpt only) | |
| F5 `$select`, `$top`, `$skip`, `$filter` | MEDIUM | HIGH (user guide 16.1, GET only); MEDIUM (collection spans all partitions) | |
| C-M3 | UNKNOWN | HIGH (exact versus wildcard IP / port); UNKNOWN (pattern versus other kinds) | |
| C-U3 | UNKNOWN | HIGH (SNIP by server subnet); MEDIUM (several SNIPs in one subnet) | |
| C-U1 | HIGH | HIGH, meaning corrected (R-4) | |
| C-R2 | UNKNOWN | MEDIUM (GET includes connected and dynamic rows, by implication) | |
| C-P1 | UNKNOWN | HIGH (switch action exists, POST, never issued); UNKNOWN (session scope) | |
| A-E1 | HIGH / MEDIUM | HIGH (VRF unenforced = no redirect); corrected for EPGs (R-1) | |
| A-L1 | HIGH / MEDIUM | HIGH (only `import-security` classifies, longest prefix) | |
| A-H2 | HIGH | HIGH, two more symmetry conditions (destination order, weights) | |
| A-T2 | HIGH (via ACI design) | HIGH (re-read on APIC-PBR and APIC-L4L7) | adds "no threshold and all destinations down = drop" |
| A-V1 | UNKNOWN | MEDIUM (`model-doc-latest` = 6.1(1) model by file identity) | per-release references 5.2, 6.0, 6.1 exist |

### 4.4 Read-set additions this pass finds necessary (candidates for the T3 literal proposal, not gate rows)

Each item below changes the field list or the subtree classes of a literal that is approved in principle only; the
exact literals still come back to the PO after the T3 measurement (TS design 3.0, PO 2026-11-14 Q13). Nothing here
is a device command, gate row or request.

| Read | Add | Why |
| --- | --- | --- |
| F2 | `blackhole`, `pool` | next-hop kinds (F5-F2b) |
| F3 | `parent`, `strict` | route-domain lookup chain and isolation (F5-F3b, F5-F3c) |
| F5 | `fqdn` (presence), `allowNat` | dynamic members (F5-M2); NAT interaction (F5-S4) |
| N1 | `state`, `arp` | unusable addresses (C-T3) |
| N2 | `distance`, read-only kind flags (`Static`, `dynamic`, `direct`, `permanent`), `state` | route preference and evidence grade (C-R1, C-R2) |
| N3 | `l2`, `mbf` | bridging and MAC-based return (C-U2b, C-U2c) |
| N4, N6, N8, N10 | `netprofile` (presence and key); N4 also `range`, `ipset`; N6 `autoscale`; N8 `serviceconftype2` | source override, address sets, runtime members (C-U5, C-M2, C-G1, C-S1) |
| new | `GET /nitro/v1/config/netprofile?attrs=name,srcip,td` (proposal) | profile source addresses (C-U5) |
| A1 | `pcEnfDir` | `mixed` direction (A-E2) |
| A2 | `fvSubnet` `ctrl` | `no-default-gateway` (A-B2) |
| A6 | subtree class `l3extIp` | vPC SVI shared next hop (A-I1) |
| A7 | `pref` on `ipRouteP` and `ipNexthopP` | overlapping routes (A-I2) |
| A8 | subtree classes `vzRsInTermGraphAtt`, `vzRsOutTermGraphAtt` | per-direction graph attachment (A-C3) |
| A11 | `isCopy` | copy service (A-N1) |
| A12 | `l3Dest`, `vnsRsLIfCtxToInstP` | connector role (A-R2) |
| A13 | `AnycastEnabled`, `programLocalPodOnly`, `isL3OutPbr`, destination order and weight (attribute name from T3) | binding and symmetry (A-D1, A-H2) |
| session | `aaaRefresh` (Q-2); F5 `ltm snat` / `ltm nat` (Q-3) | PO questions |

### 4.5 Reason codes and caveats proposed for the freeze

Taints (hop `UNKNOWN`, branch tainted): `LB_DISABLED_VS_PRECEDENCE` (F5-V7), `LB_ADDRESS_STATE_NOT_READ` (C-T3, until
read), `LB_L2_MODE_ON` (C-U2b), `LB_MBF_RETURN` (C-U2c, return walk only), `LB_VS_ADDRESS_SET_NOT_READ` (C-M2),
`PBR_DOWN_ACTION_MISMATCH` (A-T2). Existing reasons gain triggers: `LB_MEMBER_ADDRESS_DYNAMIC` (F5 FQDN members, Citrix
autoscale and dynamic services), `LB_CONTEXT_UNPROVEN` (F5 `strict` disabled or unreadable parent chain; Citrix
non-zero `td` before 14.1-47.x), `FABRIC_REDIRECT_BINDING: AMBIGUOUS` (`AnycastEnabled`, several matching device
selection policies), `FABRIC_POLICY_NOT_MODELLED` (`pcEnfDir` `mixed`, `isCopy`, `programLocalPodOnly`, backup PBR
policy, deny filter in a redirected subject, per-direction terms until M-A4).

Caveats (verdict never plain, no taint): `LB_AUTOMAP_SELECTION_RUNTIME` (F5-S2), `LB_STANDALONE_SNAT_NOT_READ`
(F5-S6, if Q-3 is answered "caveat").

Decided outcomes proposed only after the freeze (until then `UNKNOWN` as today): F5 `reject` winner and traffic to a
BIG-IP address with no listener -> `DENIED` with caveat `LB_REJECT_VS` / `LB_NO_LISTENER`; Citrix `l3` off and transit
traffic -> `DENIED` with caveat `LB_L3_MODE_OFF`.

## 5. (a) Questions only a real-device measurement can settle (input for T3)

Each question is answered by the one PO-approved T3 measurement run per kind (TS design step T3), which records only
status codes, counts, field-name presence and value-class counts (for example "`floating` values seen: 2 classes"),
never a value, name or address. Questions marked **team** cannot be measured by the approved reads and go to the
network team with the account request (Q-5).

### 5.1 F5 BIG-IP

| # | Question | Settles | Recorded as |
| --- | --- | --- | --- |
| M-F1 | Does an unfiltered collection GET (F1-F7) return objects of every partition for an Auditor token? | F5 cross-partition default (MEDIUM) | per literal: count of distinct partition hashes; `$filter=partition eq` not used |
| M-F2 | Form of `destination`, member `address`, self IP `address`: partition prefix, `%<id>` presence, port separator; do addresses in a partition-default non-zero route domain come back without `%<id>`? | F5-D2, F5-V0 | presence counts per form class |
| M-F3 | Is `translateAddress` / `translatePort` present on every virtual server? | CT-1 | count present / absent |
| M-F4 | Which type flags appear (`ipForward`, `l2Forward`, `reject`, `stateless`, `internal`, `dhcpRelay`) and any other type marker | F5-V8 | field-name presence |
| M-F5 | Value classes of self IP `floating`; route `network` form of the default route; `blackhole` / `pool` presence | F5-F1c, F5-F2a, F5-F2b | value-class counts |
| M-F6 | Does `net route` return connected or dynamic entries? | F5-F2c | count by next-hop field present |
| M-F7 | Do `$select` and `expandSubcollections=true` work on each `ltm` / `net` path? | literal form | status per literal |
| M-F8 | Does the Auditor account get 200 on every literal (CT-3), with `loginProviderName` `tmos` or the remote provider name? | F5 role | status per literal |
| M-F9 | Does `DELETE /mgmt/shared/authz/tokens/<TOKEN>` succeed for the account's own token? | F0b | status only |
| M-F10 | `timeout` carried by the login answer | CT-2 | the number |
| M-F11 | Counts: virtual servers with `rules` or `policies`, FQDN members, pools with `allowSnat` "no", route domains with a parent or `strict` disabled | size of the `UNKNOWN` share | counts |
| M-F12 (team) | Values of the db keys `tm.continuematching` and `TM.RejectUnmatched`; BIG-IP versions per pair (Bug ID1070105 range) | F5-V7, F5-R2a, F5-P3 | team answer |

### 5.2 Citrix ADC

| # | Question | Settles | Recorded as |
| --- | --- | --- | --- |
| M-C1 | Does a user bound to the built-in `read-only` command policy get 200 on every N literal? | NITRO governed by command policy (MEDIUM) | status per literal |
| M-C2 | `nsip` `type` value classes seen (any value outside the 14.1 list, for example `MIP`) | C-T1 on the bank's version | value-class counts |
| M-C3 | Which route kinds an unfiltered `route` GET returns (`Static`, `dynamic`, `direct`, `permanent` flags) | C-R2 | count per kind |
| M-C4 | Is `usip` present on every `service` and `servicegroup` row, including those created without it (effective value), or absent? | R-4 | present / absent counts |
| M-C5 | Counts of vservers with port `65535`, `ippattern`, `listenpolicy` other than NONE, `range` > 1, `ipset`, `netprofile` | C-M3b, C-M4, C-M2, C-U5 | counts |
| M-C6 | Does `pagesize` combine with `bulkbindings=yes`? Response size of N5 and N7 | N5 / N7 literal form | status, bytes |
| M-C7 | `nsmode` `l2`, `mbf`, `l3`, `usnip` | C-U2, C-U2b, C-U2c, C-U3 | booleans (not identity-bearing) |
| M-C8 | `serviceconftype2` and `autoscale` value classes | C-S1, C-G1 | counts |
| M-C9 (team) | Release per pair (traffic-domain support from 14.1-47.x; any 13.1 estate needs a 13.1 pass); admin partitions in use | C-TD1, C-T1, C-P1 | team answer |

### 5.3 Cisco APIC

| # | Question | Settles | Recorded as |
| --- | --- | --- | --- |
| M-A1 | Does the `read-all` read-role user get 200 and a non-empty answer on A1-A15, including `vzAny` (the `ops` privilege alone cannot read it) | role sufficiency | status and count per literal |
| M-A2 | Case of `routingMode` and `funcType` values as returned | A-N1 | value-class counts |
| M-A3 | Which redirect relation name appears under `vnsLIfCtx` | CT-5 | field-name presence |
| M-A4 | Counts of subjects with `vzInTerm` / `vzOutTerm` children, with per-direction graph relations, with a deny filter beside a graph | A-R1, A-C2, A-C3 | counts |
| M-A5 | `refreshTimeoutSeconds` in the login answer, and the wall time of a complete read | A-Q1, Q-2 | numbers |
| M-A6 | Count of device selection policies with `any` in any selector, and of graph nodes matched by more than one | A-R2 | counts |
| M-A7 | Attribute that carries a redirect destination's weight, and whether answers keep destination order | A-H2 | field-name presence |
| M-A8 | Value classes of `pcEnfDir`; counts of `isAttrBasedEPg` true, `fvESg`, `AnycastEnabled`, `programLocalPodOnly`, `isL3OutPbr`, `l3extIp`; name of a backup-policy relation if any | A-E2, A-G4, A-ES1, A-D1, A-I1, A-MS1 | counts and field-name presence |
| M-A9 (team) | APIC release per fabric (the model read is 6.1(1)); multi-site and multi-pod use | A-V1, A-MS1 | team answer |

## 6. (b) Read-only roles per platform (for the PO's account request)

One dedicated account per APIC cluster and per load-balancer pair (PO 2026-11-14 Q2), owned and created by the bank's
network team. neXus needs only the reads of TS design section 3 plus session start and end; no role below is asked
for anything more. Roles are documented names; the measurement run (M-F8, M-C1, M-A1) proves they suffice.

| Platform | Role to request | Documented definition | Why this one (least privilege) | Caveats for the team |
| --- | --- | --- | --- | --- |
| F5 BIG-IP | **Auditor**, partition access "All" (mandatory for this role) | "read-only access to all configuration data on the system", "All partitions (mandatory)" (F5-ROLES 17.0.0-21.0.0); for read-only access across partitions "assign the user with the 'Auditor' role" (F5-K000150237) | **Guest** is read-only but limited to "the user's assigned partitions plus Common", so objects of other partitions would be missed silently; **Operator** can "enable or disable nodes and pool members" (a write); Administrator-class roles are excluded | REST needs token login (`loginProviderName` `tmos` for a local account; the provider name for a remote account comes from the team); non-admin roles cannot use basic authentication (F5-K04326056). Some versions return 401 to non-admin REST users until the `iControl_REST_API_User` permissions are repaired (CT-3); that repair is a team action. Tokens are bound to the client address by default (`httpd.matchclient`, F5-K20752925) and limited to 100 per user from 13.1 (F5-K44237337), so neXus logs out after each run. A local account avoids the remote-provider question |
| Citrix ADC | a system user bound to the built-in **read-only** command policy, in the default partition only | "Read-only access to all show commands except show ns runningConfig, show ns ns.conf, and the show commands for the NetScaler command group" (NS-CMDPOL); NITRO: "The configuration operations that you can perform are limited by the administrative roles assigned to your account" (NS-NITRO141 introduction) | **operator** adds "commands to enable and disable services and servers"; **network**, **sysadmin** and **superuser** are full or near-full; an unbound user is "DENY-ALL" | that the read-only policy authorizes each NITRO GET is MEDIUM until M-C1; whether it allows `stat` commands is UNKNOWN and not needed (no `stat` resource is read). A custom policy (for example the guide's `read_all` example) is a fallback only if M-C1 shows a refused read. NITRO sessions time out after 30 minutes by default (15 with restricted timeout) |
| Cisco APIC | a local or remote user with security domain **all** and role **read-all** assigned with **read** privilege (AV pair form `all//read-all` for remote authentication) | domain "all" "represents the entire Managed Information Tree (MIT)"; "read-all is the role with read privileges"; the read-all role table lists about 45 privileges including `tenant-connectivity-l2`, `tenant-connectivity-l3`, `tenant-ext-connectivity-l3`, `tenant-security`, `nw-svc-policy`, `ops` (APIC-SEC62) | the reads span tenant networking (`fv*`, `l3ext*`), contracts (`vz*`) and L4-L7 services (`vns*`) across all tenants; a narrower custom role risks missing classes: the `ops` privilege alone cannot read `vzAny` or its relations (APIC-MIM access lists), and the guide's privilege names differ from the model's (CT-6). `read-all` with read privilege is the documented read-only route (MEDIUM as a least-privilege recommendation: an implication, not a Cisco statement) | default session timeout 600 s (A-Q1, PO question Q-2) |

Account request text the PO can forward (no names or addresses): "One local read-only account per F5 BIG-IP pair
(role Auditor, all partitions), per Citrix ADC pair (system user bound to the built-in read-only command policy,
default partition), and per APIC cluster (security domain all, role read-all, read privilege). REST / NITRO / API
access over HTTPS with a certificate chain issued by the bank CA. Please also answer the questions in the attached
list (Q-5)."

## 7. (c) PO questions

| # | Question | Recommendation |
| --- | --- | --- |
| Q-1 | Take this draft as the T1 input and apply corrections R-1 to R-7 (section 4.2) and the reason codes of 4.5 in the T1 freeze, or freeze now on documentation alone? | Do not freeze yet. Freeze T1 after the T3 measurement answers the load-bearing questions M-F2, M-F3, M-C4, M-A3 and M-A4; apply R-1, R-2, R-4 and R-5 in the freeze as written; decide R-3, R-6, R-7 through Q-2 to Q-4 |
| Q-2 | APIC sessions end after 600 s by default, while a run may take up to 15 minutes and the design says "no token refresh". Add a session-refresh literal (`GET /api/aaaRefresh.json`, approved with the other exact literals after T3), or cap an APIC run at 9 minutes and fail longer runs? | Add the refresh literal as a session row beside login and logout (it reads nothing and changes nothing on the fabric), refreshing before half the timeout; keep the 15-minute ceiling. Asking the team to raise the fabric-wide timeout would be a configuration change on their side for neXus's convenience |
| Q-3 | F5 stand-alone SNAT and NAT objects can translate a virtual server's traffic when the virtual server's own setting is `none` (F5-S6, F5-S7). Add `ltm snat` and `ltm nat` reads (origins and translation addresses only), or keep them unread and put `LB_STANDALONE_SNAT_NOT_READ` on every `none` branch? | Add both reads to the T3 literal proposal: small configuration objects, and without them every one-arm-without-SNAT case (the exact case the bank's engineers check by hand) carries a caveat that cannot be lifted |
| Q-4 | Citrix net profiles override the SNIP choice (C-U5). Extend N4, N6, N8 and N10 with `netprofile` and add a `netprofile` read? | Yes; without it any service that uses a profile gets a wrong source address, which is worse than `UNKNOWN` |
| Q-5 | Settings and facts the approved reads cannot see: F5 db keys `tm.continuematching` and `TM.RejectUnmatched`; BIG-IP, ADC and APIC releases per pair or fabric; any Citrix 13.1 estate; Citrix admin partitions; APIC multi-site / multi-pod. Ask the network team with the account request, or add reads (a `sys db` read would be a new literal family outside the TS "never `sys`" rule)? | Ask the team with the account request (one questionnaire, M-F12, M-C9, M-A9); record answers as `feature_confirmations` and per-source version notes; do not open `sys` reads |
| Q-6 | Account request: F5 Auditor (all partitions), Citrix built-in read-only command policy (default partition), APIC read-all with read privilege in domain all, as section 6 | Yes, forward the section 6 text now; ask the team to confirm REST access of the F5 Auditor account themselves (CT-3) before the measurement date |
| Q-7 | A disabled F5 virtual server that wins precedence: `UNKNOWN` until the team reports `tm.continuematching`, then `DENIED` with a caveat when it is false? | Yes; a guessed "skip to the next virtual server" would draw a path the device refuses |
| Q-8 | If the team reports a Citrix 13.1 estate, a separate 13.1 documentation pass is needed (no 13.1 NITRO reference was found; MIP may still be a type there). Accept that a 13.1 source stays undecided until then? | Yes; such a source may be registered, but every hop through it is `UNKNOWN (TOPOLOGY_SOURCE_FEATURE_UNCONFIRMED: release)` |

## 8. Sources

All read on 2026-12-16. "Excerpt" = seen only in a search-result summary of an official page. Cisco guide quotes were
taken from the fetched page text section by section; the long white papers were not read end to end.

F5 BIG-IP

- F5-TMSH: tmsh reference 17.0.0, `https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/<module>/<module>_<object>/`
  (read: `net/net_self/`, `net/net_route/`, `net/net_route-domain/`, `ltm/ltm_virtual/`, `ltm/ltm_pool/`,
  `ltm/ltm_snatpool/`, `ltm/ltm_snat-translation/`, `ltm/ltm_snat/`, `ltm/ltm_policy/`); the clouddocs "latest" tmsh
  paths redirect here.
- F5-API: iControl REST API reference, `https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_<module>_<object>.html`
  (read: `net_self`, `net_route`, `net_route-domain`, `ltm_virtual`, `ltm_pool`, `ltm_pool_members`; `ltm_snatpool`
  and `ltm_snat-translation` read, exact URLs not recorded, same pattern). Version shown: documentation 0.9.1 only.
- F5-UG161: "iControl REST API User Guide Version 16.1" (PDF linked from `https://clouddocs.f5.com/api/icontrol-rest/`,
  served from `https://community.f5.com/uploads/short-url/qA72bCiMHfCgvtdcoj110LAYEHq.pdf`); sections "About query
  parameters", "About reserved ASCII characters", "About iControl and authentication for user accounts".
- F5-RD-ID: `https://techdocs.f5.com/en-us/bigip-14-1-0/big-ip-tmos-routing-administration-14-1-0/route-domains/about-route-domain-ids.html`
  and `.../route-domains/about-default-route-domains-for-administrative-partitions.html` (Applies To 14.1.0 - 21.0.0).
- F5-VS21: `https://techdocs.f5.com/en-us/bigip-21-0-0/big-ip-local-traffic-management-basics/about-virtual-servers.html`
- F5-ROLES: `https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-systems-user-account-administration/user-roles.html`
  (Applies To 17.0.0 - 21.0.0).
- F5-IRULES: `https://clouddocs.f5.com/api/irules/<command>.html` (read: `snat`, `snatpool`, `node`, `pool`, `virtual`,
  `reject`, `drop`).
- F5-BUG1070105: `https://cdn.f5.com/product/bugtracker/ID1070105.html`
- F5-CERT (unofficial training, not used for a decision):
  `https://clouddocs.f5.com/training/community/f5cert/html/class7/modules/module1.html`
- K-articles, `https://my.f5.com/manage/s/article/<id>`: F5-K14800 (virtual server precedence, 11.3.0 and later),
  F5-K9038 (listener precedence), F5-K6459 (archived, 9.x - 11.2.1), F5-K93100324 (operations guide virtual server
  chapter), F5-K7820 (SNAT overview), F5-K7336 (automap self IP selection), F5-K9039 (NAT and virtual server),
  F5-K8009 (`tm.continuematching`), F5-K9812 (TCP RST behaviour), F5-K000160888 (`TM.RejectUnmatched`), F5-K10388
  (archived, shared self IP precedence), F5-K7595 (IP forwarding virtual servers), F5-K13225405 (REST examples),
  F5-K04326056 (token authentication), F5-K43590271 and F5-K44237337 (token lifetime and limits), F5-K20752925
  (`httpd.matchclient`), F5-K19294264 and F5-K22162765 (non-admin REST 401), F5-K000150237 (Auditor for read-only
  access), F5-K01444423 (archived, paging large collections). Article text loaded; the "Applies to" box did not render.
- F5 release note excerpt (token DELETE): `https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/relnote-supplement-bigip-17-5-1-8.html`

NetScaler (Citrix ADC)

- NS-NITRO141: "Citrix ADC 14.1 NITRO API Reference" (PDF, generated 2026-10-30),
  `https://developer-docs.netscaler.com/content/dam/ddn/us/en/adc-nitro-api-generated/current-release/Citrix%20ADC%2014.1%20NITRO%20API%20Reference.pdf`
  (resources `nsip`, `route`, `nsmode`, `lbvserver`, `lbvserver_binding`, `servicegroup`,
  `servicegroup_servicegroupmember_binding`, `service`, `server`, `csvserver`, `csvserver_lbvserver_binding`,
  `csvserver_cspolicy_binding`, `nspartition`, `netprofile`, `rnat`; introduction: login, logout, paging,
  bulk bindings, "Switching Partitions").
- Product documentation, `https://docs.netscaler.com/us/en/citrix-adc/current-release/` + path ("Last published
  Dec 11, 2026"):
  - NS-MODES `getting-started-with-citrix-adc/configure-system-settings/configure-modes-packet-forwarding.html`
  - NS-SNIP `networking/ip-addressing/configuring-citrix-adc-owned-ip-addresses/configuring-subnet-ip-addresses-snips.html`
  - NS-USIP `networking/ip-addressing/enabling-use-source-ip-mode.html`
  - NS-HOWLB `load-balancing/load-balancing-how-it-works.html` (section "Use of wildcards instead of IP addresses and ports")
  - NS-MASK `load-balancing/load-balancing-manage-large-scale-deployment/mask-vserver-ip-address.html`
  - NS-NETPROFILE `load-balancing/load-balancing-manage-clienttraffic/use-specified-srcip.html`
  - NS-PROXY `networking/ip-addressing/how-citrix-adc-proxies-connections.html`
  - NS-COMM `getting-started-with-citrix-adc/communicate-with-clients-servers.html`
  - NS-ROUTES `networking/ip-routing/configuring-static-routes.html`
  - NS-RNAT `networking/ip-addressing/configuring-network-address-translation/configuring-rnat.html`
  - NS-TD `networking/traffic-domains.html`
  - NS-CLUSTER `clustering/cluster-overview/ip-addressing.html`, `clustering/cluster-overview/cluster-config-type.html`
  - NS-RESPONDER `appexpert/responder.html`; NS-REWRITE `appexpert/rewrite.html`
  - NS-CSTROUBLE `content-switching/troubleshooting.html`
  - NS-CMDPOL `system/authentication-and-authorization-for-system-user/user-usergroups-command-policies.html`
- NS-CTX117360 (undated support article, MIP era):
  `https://support.citrix.com/external/article/117360/using-the-netscaler-appliance-in-the-use.html`

Cisco ACI

- APIC-MIM: management information model reference `https://pubhub.devnetcloud.com/media/model-doc-latest/docs/app/index.html`,
  per-class metadata `https://pubhub.devnetcloud.com/media/model-doc-latest/docs/doc/jsonmeta/<package>/<Class>.json`
  (34 classes, among them `fv/Ctx`, `fv/BD`, `fv/Subnet`, `fv/AEPg`, `fv/ESg`, `l3ext/Out`, `l3ext/InstP`,
  `l3ext/Subnet`, `l3ext/RsPathL3OutAtt`, `l3ext/Member`, `l3ext/Ip`, `ip/RouteP`, `ip/NexthopP`, `vz/BrCP`, `vz/Subj`,
  `vz/RsSubjFiltAtt`, `vz/Entry`, `vz/Any`, `vns/AbsGraph`, `vns/AbsNode`, `vns/LDevCtx`, `vns/LIfCtx`,
  `vns/SvcRedirectPol`, `vns/RedirectDest`, `vns/GraphInst`, `vns/NodeInst`, `pki/WebTokenData`).
- APIC-MIM611: `https://pubhub.devnetcloud.com/media/model-doc-611/docs/app/index.html` (example
  `.../model-doc-611/docs/doc/jsonmeta/vns/SvcRedirectPol.json`); `model-doc-521` and `model-doc-601` exist.
- APIC-PBR: Cisco ACI Policy-Based Redirect Service Graph Design White Paper (updated 2026-12-07),
  `https://www.cisco.com/c/en/us/solutions/collateral/data-center-virtualization/application-centric-infrastructure/white-paper-c11-739971.html`;
  sections read include "Symmetric PBR" and "Requirements and design considerations"; the section headings of the
  threshold, vzAny, L3Out PBR, policy-placement and multi-site passages were not recorded.
- APIC-L4L7: Cisco APIC Layer 4 to Layer 7 Services Deployment Guide 6.0(x), "Configuring Policy-Based Redirect",
  `https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/l4-l7-configuration/cisco-apic-layer-4-to-layer-7-services-deployment-guide-60x/configuring-policy-based-redirect-60x.html`;
  sections "Guidelines and Limitations for Configuring Policy-Based Redirect", "About Symmetric Policy-Based Redirect",
  "Configuring Policy-Based Redirect Using the GUI", "About the Bypass Action".
- APIC-CG: Cisco ACI Contract Guide (updated 2026-12-02),
  `https://www.cisco.com/c/en/us/products/collateral/networking/cloud-networking/application-centric-infrastructure/contract-guide.html`
  (VRF enforcement, preferred group, intra-EPG isolation and reverse filter ports passages; headings not recorded).
- APIC-L3WP: Cisco ACI Fabric L3Out White Paper (updated 2025-12-15),
  `https://www.cisco.com/c/en/us/solutions/collateral/data-center-virtualization/application-centric-infrastructure/guide-c07-743150.html`
  (external EPG subnet scopes, static route null next hop, secondary IP passages; headings not recorded).
- APIC-REST: Cisco APIC REST API Configuration Guide, 4.2(x) and later, "Using the REST API",
  `https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/all/apic-rest-api-configuration-guide/cisco-apic-rest-api-configuration-guide-42x-and-later/m_using_the_rest_api.html`;
  sections "Authenticating and Maintaining an API Session", "Authentication", "Applying Query Scoping Filters",
  "Sorting and Paginating Query Results", "Log Record Query Enhancements".
- APIC-SEC62: Cisco APIC Security Configuration Guide 6.2(x) (PDF, pages "Updated April 17, 2026"),
  `https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/security-configuration/cisco-apic-security-configuration-guide-62x.pdf`;
  chapter "Access, Authentication, and Accounting": "AAA RBAC Roles and Privileges" (from p. 20), "Role: read-all"
  table (pp. 23-25), local user note on domain "all" (p. 32), RADIUS AV pair (p. 35); AV pair examples (p. 75).
- APIC-ESG61: Cisco APIC Security Configuration Guide 6.1(x), "Endpoint Security Groups",
  `https://www.cisco.com/c/en/us/td/docs/dcn/aci/apic/6x/security-configuration/cisco-apic-security-configuration-guide-61x/endpoint-security-groups-61x.html`

## Cross-references

- `docs/design/TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) - read sets and section 4 this pass re-reads
- `docs/design/PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` (RATIFIED)
- `docs/design/PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED)
- `docs/design/PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` (DRAFT - DO NOT FREEZE)
- `docs/design/PATH_ANALYSIS_DESIGN.md` (FROZEN) - lattice and reason mechanism; node and hop kinds need its amendment
- `docs/design/PATH_ANALYSIS_VENDOR_SEMANTICS.md` (FROZEN) - A0 format this pass follows
- `docs/design/ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md` (DRAFT) - section 6.7 redirect binding rules
