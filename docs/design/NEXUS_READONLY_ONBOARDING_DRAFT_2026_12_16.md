# Cisco Nexus (NX-OS) — read-only onboarding: design draft

**Status: DRAFT -- DO NOT FREEZE.** Movement: `ARCHITECTURE` (document only). Authorizes no code, migration, gate
row, device command, frequency, command context or credential use. Every device read named here is a **proposal** in
`NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md` (status `PROPOSED -- awaiting PO approval` on every row); nothing is sent
to any device by this document. Every vendor semantic marked `UNKNOWN` stays `UNKNOWN` until an official source and a
PO-approved measurement settle it (AGENTS.md "Vendor semantics law").

- Date: 2026-12-16. Written without contacting any device, host, Tufin server or HOST-A.
- Direction (PO, 2026-12-16, chat): onboard and poll in this order — network switches (Cisco Nexus) first, then load
  balancers (F5), then APIC; research the commands; follow what Tufin does. The PO stored a Nexus SSH credential in
  Overwatch's credential store (Device registry > Credentials, kind `ssh_password`); it stays unused until each
  command in the gate proposal is approved.
- Authority: `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED) Q3 — Nexus is an enrolled
  read-only network device on the existing SSH transport, inventory reads for VRFs, interfaces, routes, FHRP state plus
  ACL sections, no backup or compliance in the first step. Plan context: `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md`
  (DRAFT) §2.4 and stage P6. AGENTS.md: network-device command gate, vendor semantics law, identity law, raw-evidence
  law, PO amendment 2026-09-26 (ad hoc parser diagnostics).
- Masking: synthetic values only (`SW-SIERRA-02`, `SW-SIERRA-03`, `VPC-SIERRA-01`, `192.0.2.0/24`, `198.51.100.0/24`).
  The `SW-` and `VPC-` prefixes are illustrative; `TopologyNamePseudonymizer` has no such kind yet (open item O-6).

## 0. Order change against the 2026-12-15 plan (reported, not reconciled)

The plan's §2.1 put Nexus third (F5, then ACI, then Nexus) and said the P2 baseline decides the final order. The PO's
2026-12-16 instruction puts Nexus first. The PO instruction is the later and more specific direction; this draft
follows it for the onboarding work. It does not change the ratified Q1-Q16 answers. Two consequences are named, not
resolved here:

- Stage P6 in the plan depends on P2 (baseline). Starting Nexus before P2 means the Nexus stratum has no "before"
  number to compare against. Recommendation in PO question NQ-10.
- `topology_sources_apic_citrix_f5` was raised to P1 by Q15. The new item `path_analysis_phase_b__p6_nexus_onboarding`
  is also P1 (PO order); relative order inside P1 follows the PO's 2026-12-16 sequence.

## 1. Platform scope

| Platform | In scope of this draft | Why |
| --- | --- | --- |
| Nexus 9000 in standalone NX-OS mode | Yes — primary target | Single VDC (Cisco: "The Cisco Nexus 9000 Series switches support a single VDC", S-4) |
| Nexus 7000/7700 with VDCs | Yes, default VDC only in the first step (§4.3) | VDC is a context mechanism with its own command (`switchto vdc`), not proposed |
| Nexus 5000/6000/3000 | `UNKNOWN` — included only if the measurement shows the proposed literals work | No official source read for these families in this pass |
| Nexus 9000 in ACI mode (leaf/spine) | **No** | Managed through APIC; belongs to the APIC topology-source work (T6/T8), not to this read set |
| NX-OS release range | `UNKNOWN` | The installed releases of the 45 Tufin-listed devices are not known in the repository; `show version` (row N1) measures it |

## 2. What Tufin does (reference, not authority)

Source: Tufin knowledge centre "Monitoring Cisco Nexus Switches" (T-1), footer "Version TOS 5", read 2026-12-16. The
page lists commands the monitoring account "has permission to run" in three groups. Recorded as reference only; no
Tufin behaviour authorizes an Overwatch command (Q1/Q5 of the 2026-12-15 record).

| Tufin group | Commands as listed on T-1 | What Tufin uses it for (per T-1) |
| --- | --- | --- |
| Retrieve revision | `terminal width 511`, `terminal length 0`, `show running-config`, `show ip route direct vrf all`, `show ip route static vrf all`, `show clock` | Policy revision (Tufin "monitors Cisco Nexus (and Nexus VDC) devices for policy revision changes"); ACLs are taken from the running configuration — the page lists no ACL-specific `show` command |
| Retrieve dynamic topology | `show ip route vrf all`, `show ip route bgp vrf all`, `show ip interface vrf all`, `show hsrp`, `show vrrp detail`, `show mpls interface detail`, `show ip bgp \| inc ID`; if BGP is used: `show ip bgp neighbors \| inc BGP`, `show bgp vpnv4 unicast labels vrf all`, `show nve vni` (marked "for VXLAN protocol only") | "Enable Topology: Collects routing information for building the network Map"; dynamic topology "if the device uses dynamic addressing ... or dynamic routing protocols" |
| Provisioning | `exit`, `configure terminal`, `end`, `copy running-config startup-config` | Pushing changes. **Out of scope:** class 3 configuration writes are prohibited (AGENTS.md "Network action taxonomy") |

Further facts from T-1: SSH preferred, Telnet possible; no NX-API option; an "Enable password" field; syslog needed
for accountability and real-time monitoring; no VDC-specific steps; no identity read (`show version` is absent from
the Nexus page, present on Tufin's L3-switch page T-2); no vPC read. The page names no role or privilege level.

**Observation that shapes this draft.** Cisco's RBAC chapter states: "The network-operator role does not have access
to the show running-config or show startup-config commands" (S-3). Tufin's revision group therefore needs a role
above network-operator (network-admin or a custom role). Overwatch does not follow Tufin there: it reads targeted
`show` commands that network-operator can run and that print no configuration secrets (raw `show running-config` is
also excluded by the raw-evidence law). The gate proposal's "rejected candidates" table records each Tufin command
not adopted and why.

## 3. Account, transport and session

### 3.1 Least-privilege account

- Recommended role: **network-operator** ("network-operator or vdc-operator—Complete read access to the entire Cisco
  NX-OS device", S-3). On a Nexus 7000 "the network-operator role exists only in the default VDC and allows users to
  display information for all VDCs on the physical device" (S-5).
- Cisco also says "Some show commands may be hidden from network-operator users" (S-3). Which of the proposed
  literals are hidden is `UNKNOWN` until measured; a refused literal is recorded `UNSUPPORTED_FOR_ROLE`, never retried
  with another credential.
- The role of the credential the PO stored is `UNKNOWN` to this document. If it is network-admin, the proposal still
  only issues the gated literals, but least privilege is not met (PO question NQ-3).
- No `enable` step, no `configure` mode, no `switchto vdc`, no `run bash`, no `guestshell`.

### 3.2 Transport

- The existing SSH transport (`ui2/worker-core/.../transport/ssh/SshExecTransport.java`), host key trusted per the
  existing trust resolver (AGENTS.md: production SSH requires trusted host keys). No NX-API (HTTPS) path: Q3 names
  the SSH transport, and a second credential boundary would need its own review (AGENTS.md "Diagnostic-path law").
- One session per device per run, every proposed literal issued in that session, then closed — the 13F one-session
  rule that the Check Point inventory follows.
- Exec channel vs persistent interactive shell: NX-OS behaviour on a non-PTY exec channel is `UNKNOWN` (no official
  source read). Proposed: the existing persistent interactive shell (`InteractiveShellSession`), as for Cisco ASA and
  FortiOS. The measurement of row N1 settles whether this works; it is the first literal issued.

### 3.3 Paging and terminal settings

- NX-OS pages output at the terminal length ("Number of lines of command output displayed before pausing", S-2).
- Tufin sends `terminal length 0` and `terminal width 511`. Whether these are session-only on NX-OS is `UNKNOWN`
  in the official sources read (S-2 does not document the command's scope).
- The pipe `| no-more` ("display all output without stopping") is seen only at summary grade (S-1); `UNKNOWN`.
- Proposal: change **no** terminal setting. The interactive shell answers the NX-OS pager prompt with a space and
  drops the marker, as it does for ASA (PO 2026-11-15: no `terminal pager 0`) and FortiOS. Recognizing the NX-OS
  marker is a later code change, not a command. Whether `| json` output is paged at all is `UNKNOWN` and is part of
  each row's measurement. PO question NQ-4 covers the alternative (`terminal length 0` as its own gated row).

### 3.4 Structured output

- "Most commands in Cisco NX-OS support JSON, JSON Pretty, JSON Native, JSON Native Pretty, and XML output", produced
  "on the NX-OS CLI by 'piping'" (S-1, NX-API CLI chapter, 10.4). "Some, for example, consistency checker commands,
  do not support all formats" (S-1). JSON Native and JSON Pretty Native were "introduced in NX-OS release 9.3(1)"
  (S-1); the first release with plain `| json` is `UNKNOWN`.
- Proposal: every row is issued with `| json` except where the JSON form is known to carry an authentication field
  (row N7, HSRP). A device that answers a `| json` literal with an error or non-JSON text gets that read recorded
  `UNSUPPORTED` for that device; **no text-form fallback is issued** unless a separate text-form row is approved.
- JSON field names are parsed, but a field name is not its contract (AGENTS.md "Vendor semantics law"): each field the
  parser uses is graded in the gate proposal's parse-scope column and confirmed by measurement.

## 4. Identity and operational units

### 4.1 What proves a Nexus device's identity

| Candidate | Role in Overwatch | Rule |
| --- | --- | --- |
| Chassis serial number — the serial of the chassis entry in `show inventory` (row N2) | **Evidence identity** of the physical switch | Opaque string (AGENTS.md identity law): no case folding, no zero stripping, no truncation; whitespace trim only, applied identically on both sides |
| `proc_board_id` from `show version` (row N1; DevNet 9.3 sample shows it as the only serial-like field, S-7) | Second opaque token | Its relation to the chassis serial is `UNKNOWN` (not documented in the sources read). Both are compared locally on every run: `MATCH` / `MISMATCH` / `MISSING`. A `MISMATCH` between runs on the same management endpoint is an identity warning (warn-and-continue, 13F §2), never a silent re-key |
| `host_name` from `show version` | Presentation only | Never a join key, never an identity gate |
| Management address used to connect | Endpoint, not identity | One endpoint may later reach a different chassis (RMA); identity is the serial pair above |
| vPC system MAC, FHRP virtual IP / virtual MAC | Unit corroborators (§4.2, §4.4) | Never the identity of a single switch |

Enrollment: Nexus is enrolled like the other vendors (`DEVICE_IMPORT_AND_ENROLLMENT_CONTRACT.md`, FROZEN, EC-11: the
confirm reads the device's facts, never typed ones). The confirm's identity read for Nexus would be rows N1 + N2; this
needs its own entry in a first-contact gate document once approved (open item O-2). Masking: serials are compared and
stored per the existing inventory rules; never printed in chat, docs, Git metadata or support reports.

### 4.2 vPC pairs as operational units

- Cisco: "vPC peer devices have separate control planes" (S-6). A vPC pair is therefore **not** one routing node: each
  member keeps its own VRFs, routing table and ACLs, and stays its own routing context in path topology. The pair is
  an operational unit for redundancy and attachment (which two switches serve a vPC-attached segment), the same way a
  ClusterXL cluster is a unit while its members stay evidence entities.
- Pair existence is proven only by **both members' own evidence in the same collection pass** (AGENTS.md: a member's
  report about its peer is not independent peer observation). Proposed test, all comparisons local and opaque:
  1. both members report the same vPC domain id (`show vpc`, row N11);
  2. both report the same vPC system MAC (`show vpc role`, row N12; "The vPC peer devices use the vPC domain ID that
     you configure to automatically assign a unique vPC system MAC address", S-6);
  3. member A's reported peer system MAC equals member B's own local system MAC, and the reverse (row N12).
  All three `MATCH` → the pair is `CORROBORATED`. One side only → `ONE_SIDED`. A disagreement →
  `RELATIONSHIP_INCONSISTENT`. A member not collected in that pass → `NOT_EVALUABLE`.
- Never joined by hostname, by `-1`/`-2` ordinals, by management-address adjacency, or by domain id alone (domain ids
  are unique only "throughout a single vPC domain", S-6; two separate pairs elsewhere may reuse one).
- Pair existence ≠ pair health: peer status, keepalive status and consistency status (row N11) are health facts stored
  as tokens, separate from the existence result.
- `show vpc peer-keepalive` is **not** proposed: per the DevNet reference it prints the keepalive destination
  (`vpc-keepalive-dest`, summary grade, S-8), an address the pair test does not need.
- vPC `peer-gateway` (a member forwarding for its peer's MAC) changes which member answers for a gateway MAC; its
  path semantics are `UNKNOWN` and its presence is recorded as a caveat token only.

### 4.3 VDC and VRF context

- **VRF** is the routing context. Key shape follows the existing multi-context structure: (device, context, route
  table), with context = VRF name as an opaque string. Inter-VRF leaking (route-target import/export, static routes
  with a `vrf` next hop) is `UNKNOWN`: a route whose next hop is in another VRF is recorded `NEXT_HOP_OTHER_CONTEXT`
  and not followed until a semantics freeze covers it.
- The NX-OS `management` VRF: whether it carries data-plane traffic is a configuration fact, not a name fact; this
  draft keeps it in inventory and asks the PO whether path topology excludes it (NQ-9). Excluding it by name would be
  a name-based semantic, so the decision is recorded, not assumed.
- **VDC (Nexus 7000):** "When you first log in to a new Cisco NX-OS device, you begin in the default VDC" (S-5);
  non-default VDCs are reached with `switchto vdc` from the default VDC (S-5). `switchto vdc` changes the command
  context and is not proposed. First step: the default VDC only; each non-default VDC that routes traffic is enrolled
  as its own device through its own management address, or stays `NOT_EVALUABLE` (NQ-8). Row N3 (`show vdc`) only
  lists VDCs so the gap is counted, never silent.

### 4.4 First-hop redundancy (HSRP, VRRP)

- A virtual IP is an **attachment corroborator**, never an identity: it tells which segment gateway a host uses; the
  member that answers is the one whose own state read says `Active` (HSRP) / `Master` (VRRP).
- A member's "active router address" / "master address" field describes its peer — one-sided evidence. The active
  member is decided only by that member's own state token. Both members `Active` for one group → `RELATIONSHIP_INCONSISTENT`;
  neither → the gateway's active member is `UNKNOWN`.
- HSRP `show hsrp` / `show hsrp detail` print the authentication type and key-chain name, and without configured
  authentication `show hsrp` displays `Authentication text "cisco"` (S-9, S-10). A configured cleartext string is
  therefore at risk of being printed; whether it is, is `UNKNOWN`. The JSON form of `show hsrp brief` also carries
  `sh_authentication_data` in the DevNet sample (S-10). Proposal: HSRP is read with the **text** `show hsrp brief`,
  whose CLI sample has no authentication column (row N7). Tufin reads `show hsrp`.
- VRRP: the DevNet 9.3 reference documents `show vrrpv3` (fields `state`, `vip`, `priority`, `m_addr`; no
  authentication field in any sample, S-11). VRRPv2 (`show vrrp`) output is `UNKNOWN` in the sources read; Tufin reads
  `show vrrp detail`. Proposal: both, JSON, with a field-name-only first measurement (rows N8, N9).

### 4.5 Filtering, policy routing, translation

- Router ACLs apply to "VLAN interfaces", "Physical Layer 3 interfaces", "Layer 3 Ethernet subinterfaces", "Layer 3
  Ethernet port-channel interfaces" and management interfaces and "filter Layer 3 traffic" (S-12, verbatim).
- "All IPv4 ACLs include the following implicit rule: deny ip any any" (S-12, verbatim).
- Order of application: "Port ACL, Ingress VACL, Ingress router ACL, Ingress VTY ACL, Egress VTY ACL, Egress router
  ACL, Egress VACL"; "If the packet is bridged within the ingress VLAN, the device does not apply router ACLs" (S-12,
  verbatim).
- Statelessness of NX-OS IP ACLs: not stated in the text read; `UNKNOWN` (the plan §2.4 lists it as a semantic to
  freeze). Until frozen, a Nexus hop is never treated as a stateful unit, and the return direction is evaluated
  against the reverse ACL or left `UNKNOWN`.
- ACL vs PBR vs routing order on ingress: `UNKNOWN` (S-12 gives no statement). PBR presence per interface is read
  (row N16); a hop with PBR present carries `PBR_PRESENT_NOT_EVALUATED` and its forwarding result is `UNKNOWN`.
- VLAN access maps (VACLs) and port ACLs: not read in the first step. Their presence is `UNKNOWN`; a Nexus hop's
  bridged-segment filtering is `UNKNOWN` and named as a caveat.
- NAT: presence comes from the `nat` feature state (row N10). Feature enabled → every hop on that device is `UNKNOWN`
  for translation (`NAT_PRESENT_NOT_EVALUATED`); feature not enabled → no NAT on that device. No NAT translation
  table is read.

## 5. What goes where

| Fact (row) | Inventory plane | Path topology | Notes |
| --- | --- | --- | --- |
| Identity: chassis serial, board id, model, NX-OS version (N1, N2) | Yes | Node identity reference only | Serials opaque, masked for aiview |
| Feature states (N10) | Yes (tokens) | Caveat source (NAT, PBR, FHRP, vPC feature on/off) | Distinguishes "feature off" from "command refused" |
| VDC list (N3) | Yes (count + names as opaque) | No | Non-default VDCs counted as not collected |
| VRFs (N4) | Yes | One routing context per VRF | |
| Interface addresses per VRF (N5) | Yes (`device_interface`) | Segments, attachment | Descriptions not parsed |
| Routes per VRF (N6) | Yes (`device_route`) | Next-hop resolution, ECMP | Same `is_active`/`is_ecmp`/`next_hop_kind` shape as V184 |
| HSRP/VRRP state (N7, N8, N9) | Yes (state tokens, VIP per group) | Gateway attachment, active member | One-sided peer fields not used as truth |
| vPC domain, role, health (N11, N12) | Yes | Operational unit for redundancy, not a merged routing node | Pair test §4.2 |
| ACL entries and bindings (N13, N14, N15) | Policy plane (as for ASA access groups) | Hop policy evaluation (stateless, after freeze) | Remarks not parsed |
| PBR presence (N16) | Yes (presence token) | `PBR_PRESENT_NOT_EVALUATED` caveat | Route-map bodies not read |
| Backup, compliance, running configuration | **No** (Q3: not in the first step) | No | |

## 6. Later builds this draft implies (not started, no code here)

Each is its own build, after the gate rows it depends on are approved and measured.

| # | Build | Depends on |
| --- | --- | --- |
| B-1 | Vendor `cisco_nxos` in the device registry and enrollment confirm (identity read N1 + N2; first-contact gate entry) | N1, N2 approved and measured |
| B-2 | NX-OS pager marker in `InteractiveShellSession` (no device setting changed) | N1 measurement shows the marker |
| B-3 | Inventory read plan and JSON parsers for N3-N12, N16 | each row's measurement record |
| B-4 | ACL reader (N13-N15) into the policy plane, stateless semantics freeze | ACL semantics freeze (plan §2.4) |
| B-5 | `router` hop kind in Trace (plan stage P6), vPC / FHRP identity tests | B-3, B-4, semantics freeze |
| B-6 | Pseudonym kind for switches in `TopologyNamePseudonymizer` (aiview) | before any Nexus screen or report |

No migration is named here; whether existing inventory tables carry VRF context and FHRP/vPC tokens without a schema
change is to be checked in B-3's audit.

## 7. Open items

- O-1: NX-OS releases of the target devices — `UNKNOWN` until N1 is measured.
- O-2: First-contact gate entry for Nexus identity (N1 + N2) — needed before enrollment confirm can contact a Nexus.
- O-3: Exec channel vs interactive shell on NX-OS — settled by N1's measurement.
- O-4: Whether `| json` output pages — settled per row by measurement.
- O-5: ACL statelessness, ACL/PBR/routing order — semantics freeze (plan §2.4), official source still to find.
- O-6: Switch pseudonym kind for aiview masking.
- O-7: Nexus 5000/6000/3000 coverage — `UNKNOWN`.

## 8. Questions for the PO

| # | Question | Recommendation |
| --- | --- | --- |
| NQ-1 | Order of approval of the gate rows | One literal at a time (2026-09-26 amendment), in this order: N10 `show feature`, N1 `show version`, N2 `show inventory` (identity, small, no secrets) → N4 `show vrf`, N5 `show ip interface vrf all`, N6 `show ip route vrf all` (routing; most path value) → N7, N8, N9 (FHRP) → N11, N12 (vPC, on both members of one pair) → N13, N14, N15 (ACLs) → N16 (PBR) → N3 only if a Nexus 7000 is in scope |
| NQ-2 | Measurement target | One Nexus the network team names as least critical, plus its vPC peer for N11/N12; not all 45 |
| NQ-3 | Account role | Ask the network team for a dedicated **network-operator** account; Overwatch never needs `show running-config` (S-3) |
| NQ-4 | Paging | Change no terminal setting; answer the pager as for ASA (PO 2026-11-15). Do not adopt Tufin's `terminal length 0` / `terminal width 511` |
| NQ-5 | Output form | `\| json` on every row except HSRP (text `show hsrp brief`); no automatic text fallback |
| NQ-6 | Polling frequency start value | On demand only (one operator- or aiview-started run at a time) until the Nexus stratum is `REAL_ENV_VALIDATED`; then once every 24 h per device, with the worker's existing concurrency; never more often than once per hour without a new gate review |
| NQ-7 | Tufin's `show running-config`, BGP, MPLS and `show nve vni` reads | Not adopted in the first step; ask the network team whether VXLAN EVPN or MPLS runs on these switches; if yes, a separate semantics pass |
| NQ-8 | Nexus 7000 non-default VDCs | Enrol each routing VDC as its own device through its own management address; no `switchto vdc` |
| NQ-9 | The `management` VRF in path topology | Keep it in inventory; exclude it from path topology by an explicit PO decision recorded in the semantics freeze |
| NQ-10 | Nexus before P2 baseline (plan dependency) | Run the P2 baseline sample through Trace once before the first Nexus reader ships, so the Nexus stratum has a "before" number; the Nexus gate approvals and measurements do not wait for it |
| NQ-11 | Are any of the 45 Nexus devices in ACI mode? | Ask the network team; ACI-mode leaves stay with the APIC work |

## Sources

Official sources only; read 2026-12-16. Grade: **read** = the cited sentence was read on the page; **summary** = seen
only in a fetch summary, not used as load-bearing (treated as `UNKNOWN`).

- T-1 Tufin, "Monitoring Cisco Nexus Switches", sections "Overview", "Prerequisites", "Add a device" — https://forum.tufin.com/support/kc/latest/Content/Suite/8992.htm (TOS 5; command list as rendered by the fetch, to be re-checked on the live page before citing as exact).
- T-2 Tufin, "Monitoring Cisco L3 Switches", "Prerequisites" — https://forum.tufin.com/support/kc/latest/Content/Suite/9011.htm
- S-1 Cisco Nexus 9000 NX-OS Programmability Guide 10.4(x), "NX-API CLI", section "JSON and XML Structured Output" (read) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-104x/m-nx-api-cli.html ; Fundamentals 10.4(x) "Understanding the CLI" (summary only for `| no-more`) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/fundamentals/cisco-nexus-9000-series-nx-os-fundamentals-configuration-guide-release-104x/m-understanding-the-cli.html
- S-2 Fundamentals 10.4(x), "Configuring Terminal Settings and Sessions" (read) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/fundamentals/cisco-nexus-9000-series-nx-os-fundamentals-configuration-guide-release-104x/m-configuring-terninal-settings.html
- S-3 Security Configuration Guide 10.4(x), "Configuring User Accounts and RBAC", sections "User roles", "Default accounts and role restrictions" (read) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-104x/m-configuring-user-accounts-and-rbac.html
- S-4 same chapter, note "The Cisco Nexus 9000 Series switches support a single VDC" (read).
- S-5 Nexus 7000 VDC Configuration Guide 8.x, "Overview" (read) — https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus7000/sw/vdc/config/cisco_nexus7000_vdc_config_guide_8x/overview.html
- S-6 Interfaces Configuration Guide 10.4(x), "Configuring vPCs", "Verify the vPC Configuration" (sample outputs read; table descriptions summary) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-104x/m_configuring_vpcs_9x.html
- S-7 DevNet NX-API CLI reference 9.3(x), "Version Commands" (read) — https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/version-commands/
- S-8 DevNet NX-API CLI reference 9.3(x), "vPC Commands" (`show vpc` read; `show vpc role`, `show vpc peer-keepalive` summary) — https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/vpc-commands/
- S-9 Unicast Routing Configuration Guide 9.x, "Configuring HSRP", "Guidelines and Limitations", "Verifying the HSRP Configuration" (read) — https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/9-x/unicast/configuration/guide/l3_cli_nxos/l3_hsrp.html
- S-10 DevNet NX-API CLI reference 9.3(x), "HSRP Commands" (read) — https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/hsrp-commands/
- S-11 DevNet NX-API CLI reference 9.3(x), "VRRPv3 Commands" (read) — https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/vrrpv3-commands/
- S-12 Security Configuration Guide 10.3(x), "Configure IP ACLs", sections "ACL types and applications", "Implicit rules for IP and MAC ACLs", "Order of ACL application" (read) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/security/cisco-nexus-9000-nx-os-security-configuration-guide-103x/m-configuring-ip-acls.html
- S-13 DevNet NX-API CLI reference 9.3(x), "IP Commands" (`show ip int br vrf all`, `show ip policy vrf all` read) — https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/ip-commands/
- S-14 Command Reference (Show Commands) 10.5(x), "I Show Commands" (headings `show ip route`, `show ip interface`, `show ip policy`, `show inventory` present; bodies not read verbatim) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/command-reference/show/b_n9k_show_commands_1051/m_i_showcmds.html
- S-15 Security Configuration Guide 10.4(x), "Configuring Password Encryption" (read: a configured TACACS+ key appears in `show running-config tacacs+` in encrypted form; one example, not a general rule) — https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-104x/m-configuring-password-encryption.html
