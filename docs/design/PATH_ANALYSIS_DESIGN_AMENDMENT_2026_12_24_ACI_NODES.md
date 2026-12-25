# Path analysis design amendment: the ACI fabric routes

## Status

**DRAFT.** Written 2026-12-24 for the Product Owner's direction of that day ("you will be able to do it by following
routes, not from a static address"). It amends `PATH_ANALYSIS_DESIGN.md` (FROZEN) sections 3 and 4 only for a fabric VRF
node, and follows `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` (DRAFT) sections 4.4 and 5.0 to 5.3. It is not implementation
authority until the Product Owner accepts it on a measured result.

The code exists behind the server setting `ui2.topology.fabric-nodes.enabled` (environment
`UI2_TOPOLOGY_FABRIC_NODES_ENABLED`), **off by default**. Off, no APIC row is read and topology and paths are unchanged.
It adds no device command, gate row, frequency, command context or database migration: it reads what the regular APIC
read (G2780, V439 tables) already stores.

## Rules

### 1. Which fabric enters, and as what

- An enrolled, non-draft `cisco_apic` device whose VRF class (A1) was read at least once. Each class comes from its last
  complete read.
- One node per VRF, kind `FABRIC_VRF`, routing table = the VRF's pseudonym label. A VRF with no gateway, no L3Out
  address and no static route does not enter.
- **Bridge domain and EPG gateway addresses** and **L3Out interface addresses** hold next hops; their networks are
  connected routes. A bridge domain with unicast routing off has none; with the setting unknown its network is listed
  as not forwarding (`FABRIC_ROUTES_NOT_READ`). IPv4 only.
- **L3Out static routes** feed the route lookup. Their preference is not stored, so two equal prefixes with different
  next hops are `ROUTE_SELECTION_AMBIGUOUS`.
- Networks the fabric knows of and cannot forward win over shorter prefixes, so that a default route never takes them:
  - an external EPG prefix that classifies or imports (`import-security`, `shared-security`, `import-rtctrl`, or an
    unknown flag) and that no configured route covers ends `FABRIC_DYNAMIC_ROUTE_NOT_READ`: only a learned route of the
    L3Out would explain it, and learned routes are not in the approved reads (TS 4.4 A-RT1);
  - a subnet another VRF flags `shared` (route leaking) ends `NEXT_HOP_OTHER_VRF`.
- When any routing class (A2, A4 to A7) was never read, only connected networks and non-default static routes forward;
  everything else ends `FABRIC_ROUTES_NOT_READ`.

### 2. Duplicate networks

Two VRFs are never joined by an equal or shared network. A VRF joins a device network only when a route corroborates it,
and joins none when the joined network would then hold one address twice. A global prefix held by one fabric VRF follows
the existing rule.

### 3. The hop

- Routing only (`ROUTING_ONLY`): no policy, no packet change, never a stateful unit, never a validation command, cutover
  firewall row or Tufin comparison. A branch crossing no firewall is never allowed (`NO_FIREWALL_ON_PATH`).
- Caveats: `FABRIC_CONFIG_DERIVED_ROUTING` and `FABRIC_CONTRACTS_NOT_EVALUATED` (TS 5.2),
  `FABRIC_ESG_MULTISITE_NOT_READ`, `FABRIC_EVIDENCE_STALE` (older than the inventory freshness limit),
  `FABRIC_EVIDENCE_INCOMPLETE`.

### 4. Redirect to a service device

Derived per packet, before the route lookup, once per VRF per branch; the return walk takes the same detour. Contracts
are read only to find a redirect; nothing is allowed or denied by them.

It resolves only when all of this holds, each from the read:

| Condition | Source |
| --- | --- |
| The VRF is `enforced` (`unenforced`: no redirect, caveat `FABRIC_VRF_UNENFORCED`) | APIC-MIM `fvCtx.pcEnfPref` (A-E1, MEDIUM for "no contracts") |
| Source and destination each fall in one group: EPG by its bridge domain and EPG subnets, else external EPG by longest prefix; several candidates must all give the same answer | inferred by address |
| The source group consumes and the destination group provides the contract, directly (not through `vzAny`) | APIC-MIM `fvRsCons`, `fvRsProv` |
| The subject is both-directions with reversed filter ports, its filter takes protocol and destination port, and no other matching contract exists | APIC-MIM `vzSubj.revFltPorts` (A-R1), `vzEntry` |
| The graph template has exactly one node with `routingMode = Redirect`, and its instance for the contract is `applied` | APIC-MIM `vnsAbsNode` (A-N1), `vnsGraphInst.configSt` (A-G1) |
| A device selection naming this contract and graph gives both connectors a redirect policy of destination type `L3` | APIC-MIM `vnsLDevCtx`, `vnsLIfCtx`, `vnsRsLIfCtxToSvcRedirectPol` (A-R2), `vnsSvcRedirectPol`, `vnsRedirectDest` (A-D1) |
| Every destination address of both connectors is held by one and the same enrolled firewall, on one interface for the consumer side | TS 5.0 |

One match: that firewall is the next hop, entered on the interface holding the consumer address, with the caveat
`FABRIC_REDIRECT_FROM_APIC_INTENT`. Otherwise the walk ends `UNKNOWN`:

| Reason | Trigger |
| --- | --- |
| `FABRIC_REDIRECT_NOT_EVALUABLE` | contracts not read; a graph exists and a class the derivation needs was not read; a filter cannot be decided (source port restriction, unknown word); a relation's contract was not read |
| `FABRIC_POLICY_NOT_MODELLED` | `vzAny`, intra-EPG, preferred group on both sides, more than one graph node, `L1`/`L2`/`GoThrough`, deny, `application-profile` or unknown scope, instance not applied, or a redirect in a VRF whose enforcement mode is unknown. (`FABRIC_REDIRECT_NOT_MODELLED` is not used here: it already marks an ACI cutover segment.) |
| `FABRIC_REDIRECT_SELECTOR_AMBIGUOUS` | the candidate groups answer differently |
| `FABRIC_CONTRACT_PRIORITY_UNPROVEN` | another contract between the two also matches |
| `FABRIC_REDIRECT_DIRECTION_UNPROVEN` | the packet may be the reverse direction, a per-direction filter or graph, ports not reversed, or only one connector redirects |
| `FABRIC_REDIRECT_BINDING_MISSING` | no device selection, policy or address; no enrolled firewall holds an address |
| `FABRIC_REDIRECT_BINDING_AMBIGUOUS` | more than one firewall or interface holds them, or the two sides name different firewalls |

Taints that keep the next hop but leave the verdict `UNKNOWN` (A-H2, A-T1, A-T2): `PBR_HASH_SYMMETRY_UNVERIFIED` (more
than one destination), `PBR_DOWN_ACTION_PERMIT`, `PBR_DOWN_ACTION_BYPASS`, `PBR_DOWN_ACTION_UNKNOWN`.

### 5. Name, masking, age

- The node carries the APIC's device-list name; the response masks it with the device list's pseudonym. VRF, bridge
  domain, L3Out and every other object name is stored sealed, so only its pseudonym label exists (switch and ACI contract
  6.2). Addresses pass the existing address mask.
- The evidence age is the oldest class read used.

## Vendor documents

As listed in `TOPOLOGY_SOURCES_DESIGN_2026_11_14.md` 4.5: APIC-MIM (model reference, "latest" as published 2026-11-14),
APIC-PBR (Policy-Based Redirect Service Graph Design, c11-739971), APIC-REST. Claim ids (`A-...`) and their confidence
grades are those of section 4.4 there; they were not re-read for this amendment.

## Stays UNKNOWN

- The class and attribute set of the APIC version in use (A-V1).
- Endpoint security groups (A15 is not in the regular set) and multi-site: every fabric hop carries
  `FABRIC_ESG_MULTISITE_NOT_READ`.
- Contracts as a permit list: not evaluated.
- Learned routes on an L3Out; inter-VRF route leaking; static route preference.
- Imported contracts (contract interfaces) are not read.
- Which graph node a device selection belongs to (node names are stored sealed and not joined), so multi-node graphs do
  not resolve.
- Wildcard (`any`) device selections: the service cannot recognise the wildcard under the sealed names, so only an exact
  selection binds; a graph bound by wildcard ends `FABRIC_REDIRECT_BINDING_MISSING`.
- One-direction redirects (load balancers), `vzAny` redirects, preferred group, intra-EPG contracts, contract priority.
- Which leaf hashes to which destination, and leaf hardware support for symmetric PBR.
- Which EPG an endpoint really belongs to: membership is inferred from the address.
- A tenant management VRF cannot be told from any other VRF.

## Differences to settle before this is frozen

These are reported, not silently decided:

1. TS 5.4a makes every fabric hop `UNKNOWN` while endpoint security groups or multi-site are unconfirmed, and the switch
   and ACI contract says the same for a missing A15. The task for this build asks for a routing hop with caveats. The
   code routes and carries `FABRIC_ESG_MULTISITE_NOT_READ`.
2. TS 5.4 makes a stale source read `UNKNOWN (TOPOLOGY_SOURCE_STALE)`. The task asks that old routes mark the hop. The
   code adds `FABRIC_EVIDENCE_STALE` and keeps the verdict.
3. The switch and ACI contract 6.2 names a topology source by a `TSRC-` pseudonym. The node shows the device list's
   masked name instead, as switch nodes do.
