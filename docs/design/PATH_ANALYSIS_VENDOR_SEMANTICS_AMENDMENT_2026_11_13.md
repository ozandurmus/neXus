# Vendor semantics amendment to A0 — shadowing resolution (2026-11-13)

Status: FROZEN — 2026-11-13, PO approval relayed by the PO session (2026-11-13 ~15:20), verbatim: "Onaylıyorum"
("I approve"). Amendment to `PATH_ANALYSIS_VENDOR_SEMANTICS.md` (A0, FROZEN 2026-11-04). Everything the sources below
do not establish stays UNKNOWN.

Scope: the policy shadowing analysis (`PolicyHygiene`, `PolicyNormalization.Resolver.shadowing`) only. Lookup, NAT and
path analysis keep the plain resolver and are unchanged.

Sources read 2026-11-13 (official pages only; community threads and login-only sk articles not used).

| Id | Claim | Source | Quote | Grade | Used as |
|---|---|---|---|---|---|
| A0-N1 | Check Point: a negated Source/Destination cell matches every address except the cell's objects | R80.30 Identity Awareness Admin Guide, "Using Identity Awareness in the Firewall Rule Base" (31 Dec 2020), sc1.checkpoint.com/documents/R80.30/WebAdminGuides/EN/CP_R80.30_IdentityAwareness_AdminGuide/138676.htm | "When you negate a Source or Destination in a rule, it means that a given rule applies to all Sources/Destinations ... except for the specified Source/Destination object." | MEDIUM (older page; R82 pages and the API's `source-negate` say nothing more) | complement of the resolved cell |
| A0-N2 | Palo Alto: Negate on source/destination address applies the rule to every address of the zone except the listed ones | PAN-OS 11.1 Web Interface Help, "Building Blocks in a Security Policy Rule" (updated 25 Jun 2026); same on 10.0-10.2 | "Selecting the Negate option will apply the rule to source addresses from the specified zone except for the addresses specified." | HIGH | complement of the resolved cell; zones are compared separately |
| A0-S1 | Palo Alto service source port: a service with a source port matches only packets whose source port is in it; absent = any | PAN-OS 11.1 Web Interface Help, "Objects > Services" (updated 25 Jun 2026) | "Enter the source port number (0 to 65535) or range of port numbers (port1-port2) used by the service." / "The source port is optional." | MEDIUM (matching implied, not stated) | source-port family, exact two-dimensional containment |
| A0-I1 | Check Point ICMP service: type and code as in RFC 792; `icmp-code` defaults to 0 when not given | Management API v2.2 `add-service-icmp` / `add-service-icmp6` (`icmp-code`: default-value 0, not required); SmartConsole R80.30 help "ICMP" | "ICMP Type and Code, as listed in RFC 792." | HIGH for the default; UNKNOWN how a packet's code is matched beyond equality | resolved only when the stored object carries `icmp-code`; without it UNKNOWN (the stored object does not say which code it has) |
| A0-P1 | Check Point TCP/UDP service port: a single port or a range N-M | Management API v2.2 `add-service-tcp` `port`; SmartConsole R80.30 help "TCP, UDP, and SCTP Services - General" | "To specify a port range, place a hyphen between the lowest and highest port numbers, for example 44-55." | HIGH | unchanged (already implemented) |
| A0-P2 | Check Point comparison port forms `>N` / `<N` | not found on any official page read (API v2.2 field data, SmartConsole help, sc1 search) | - | UNKNOWN | stays unresolved; since 2026-12-26 read by PO decision: `PO_DECISION_RECORD_2026_12_26_CHECK_POINT_PORT_COMPARISON_FORM.md` |

Engine notes (not vendor claims): a negated IPv4 cell also matches every IPv6 address, since the engine resolves no
IPv6 object (A0-N1/N2 say "all ... except"); a negated `any` matches nothing and stays unresolved; a negated service or
application cell stays unresolved (the protocol universe is not modelled).

Unchanged, with a revisit trigger (PO session decision 2026-11-13): the covering rule the engine reports for a Palo
Alto rule stays the earliest *compatible* (same placement key) prior; an earlier zone-superset prior is consulted only
when no compatible prior covers. Strict first match would report the earlier superset prior, which can turn REDUNDANT
into CONFLICT or the reverse. No such case was observed on the 10 largest stored policies (2026-11-13 comparison with
the independent reference analyser). **Revisit trigger:** the first real-data case where the reference analyser (or a
user) shows an earlier zone-superset rule covering a rule whose reported covering rule is a later compatible one.

Verification: `PolicyHygieneExtendedResolutionTest` (brute force over the full packet space, 300 seeded policies:
exact status and earliest covering rule); the 10 largest stored policies compared with the independent reference
analyser (contradictions 0, counts in the branch's commit messages).

## Section G1 (2026-11-14) — Check Point gateway and cluster objects (PO decision D-1)

Status: FROZEN — 2026-11-14, PO decision relayed by the PO session, verbatim: "Kabul" ("Accepted"), recorded in
`PO_DECISION_RECORD_2026_11_14_GATEWAY_BOUND_AND_APPID_PORTS.md`: "a gateway/cluster object matches at most its own
addresses (main, interface, cluster virtual and member addresses)" as an upper bound, used only to pass an earlier rule
over, never to cover. This is a PO risk decision, not a vendor citation: no official page read states what a gateway
object matches in Source or Destination (the 2026-11-05 gateway-object review found none).

| Id | Claim | Basis | Grade | Used as |
|---|---|---|---|---|
| A0-G1 | A gateway-class object (`CpObjectTypes.GATEWAY_TYPES`) in Source or Destination matches at most its management addresses: the main `ipv4-address`, every `interfaces[].ipv4-address`, and for a classic cluster every `cluster-members[]` address and member interface address, as `show-gateways-and-servers details-level full` lists them; any IPv6 address | PO decision D-1 (2026-11-14) | PO DECISION (no vendor statement) | an upper bound in `PolicyNormalization.partial` only: proves that an earlier rule cannot cover a later one; never a full match, never a cover, never the rule's own verdict |

Fail-closed: the bound exists only when the stored inventory of the same domain (or MDS Global), at most 48 h older than
the snapshot, carries the object under the same uid and native type with a complete address set (non-empty interface
list; every address valid; every interface with an address; a classic cluster with its member list).
Data: a parse-scope extension of the read already issued (gate `cp_policy_collect`, object type
`gateways-and-servers`); no new command.

### G1 second source (2026-12-26) — a cluster object's addresses read from its members

Status: FROZEN — 2026-12-26, PO approval relayed in the lane brief. Asked "Dört güvenlik duvarındaki küme nesnelerinin
adreslerini, cihazlardan her gün okuduğumuz veriden tamamlayalım mı?" ("Shall we complete the addresses of the cluster
objects on four firewalls from the data we read from the devices every day?"), the PO answered verbatim: "Evet, tamamla"
("Yes, complete them"). The answer covers any Check Point cluster object that meets the conditions below. It approves no
new device command. Like D-1, this is a PO risk decision, not a vendor citation.

| Id | Claim | Basis | Grade | Used as |
|---|---|---|---|---|
| A0-G2 | A `gateway` object without the completeness marker and without members matches at most its main `ipv4-address` and every IPv4 address (member and cluster virtual) in its members' latest inventory runs | PO approval (2026-12-26) | PO DECISION (no vendor statement) | an upper bound in the readers listed below: passes a rule over; never a match, never a cover, never the rule's own verdict |

Fail-closed: the bound exists only when at least two enrolled Check Point devices report the object's main address as a
cluster virtual address in their latest run; every such run is at most 48 h old and has no not-collected marker; each
holds the address in one context only (a run with several contexts counts through that context alone); and they list the
same virtual addresses. An object with `gateway-addresses: complete` is unchanged. A negated cell takes no bound from this
source. The stored snapshot is not changed. Where Source reach shows a rule passed over this way it says "the cluster's
own addresses, read from its members on <date>" (the oldest of the runs). Data: the stored device inventory; no new
command.

Readers (extended 2026-12-26 by the lane brief G2866-D141, under the same approval; no new source, condition, command or
collection): Source reach; the policy shadowing analysis (`PolicyNormalization` partial priors only); Trace and the
policy lookup for Check Point rules; the zone matrix (rule address cells and the check of the other ordered layers). The
bound never proves a match, a cover, a shadow, a duplicate or an unused object; a port form `>N` stays unresolved; a zone
matrix cell it bounds is never compliant and keeps "gateway object address list not marked complete". Not read by NAT
evaluation, cutover assessment, offline log analysis, rule tightening or the cleanup proposal engine's own runs.

## Section D6 (2026-11-14) — application default ports in the legacy analysis

Status: FROZEN — 2026-11-14, PO approval relayed by the PO session, verbatim: "Onaylıyorum" ("I approve"), for the
Panorama read `type=config&action=get&xpath=/config/predefined/application` (option A) and for using application-default
ports in the legacy engine. Vendor meaning: A0 section 6 (HIGH: application-default allows an application only on its
standard ports); the data that section left UNKNOWN now comes from the predefined catalogue (and a custom
application's own `default/port`).

| Id | Claim | Basis | Grade | Used as |
|---|---|---|---|---|
| A0-D6 | Under `application-default`, application t matches only on the `default/port` entries the catalogue lists for t | A0 §6 (PA-CSR 11.1, PA-AD) + the PO-approved catalogue read | HIGH meaning; data per Panorama content version | legacy analysis only (`PolicyNormalization.defaultPortsHold`): an explicit-port rule holds an application-default rule iff every standard port of every later application lies in its ports, and the reverse; application any, an application identified by IP protocol or ICMP type, or any unparsed port keeps the pair undecided |

Residual (stated): the Panorama's content version may differ from a firewall's; matching before App-ID identifies the
application stays UNKNOWN (A0 §6) and is ignored in the legacy (IP-level) view only.
