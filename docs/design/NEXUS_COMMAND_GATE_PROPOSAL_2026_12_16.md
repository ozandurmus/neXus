# Cisco Nexus (NX-OS) read-only inventory — command gate proposal

## Status

**DRAFT -- DO NOT FREEZE. Every row: PROPOSED -- awaiting PO approval.** This document is a network-device command
gate *proposal* (`docs/AI_DEVELOPMENT_PROTOCOL.md` "Network-device command gate") for the read-only Nexus onboarding
of `NEXUS_READONLY_ONBOARDING_DRAFT_2026_12_16.md` (DRAFT). It approves no command, gate row, frequency, command
context or credential use; no command has been sent to any device. It does not touch the capability gate registry.

Approval path for each row (AGENTS.md, PO amendment 2026-09-26, ad hoc parser diagnostics): the Product Owner reviews
the exact code, the exact literal, the target scope and the sanitized output projection (§3), approves that one
literal, and one measurement run is made against the approved target. "Approval of one command does not approve the
next." Only after the measurement record is committed may the row be proposed for the live inventory read set
(a gate-registry change in a later build, with its own PO approval).

**Build status (2026-12-16, after the PO's "Devam edelim" to the build).** The 16 literals are in the gate registry as
`MEASUREMENT_ONLY` rows `nxos_measure_n1` .. `nxos_measure_n16` (migration V396, fixture `gate_registry_fixture.yaml`).
`GateResolver` resolves that state `UNKNOWN`, so no collection, diagnostic read or capability step can issue them; only the
security_admin-started `nexus_command_measurement` job can, each row only while the server setting
`UI2_NEXUS_MEASURE_ALLOWED` names it (empty by default: nothing runs). The section 3 projection is the only stored output
(`system_log_measurement`, vendor `cisco_nxos`). This is still not the per-command execution approval of the 2026-09-26
amendment: no row has been run. Open: the measurement job needs an `ENROLLED` device and FROZEN EC-J1
(`PO_DECISION_RECORD_2026_09_14B_...`) admits only the enrollment confirm against `DRAFT`; a Nexus is registered `DRAFT` with
no confirm (onboarding draft B-1 / O-2), so the PO decides how the first measurement target is admitted.

Authority: `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED) Q3; AGENTS.md "Network action
taxonomy", "Vendor semantics law", "Raw-evidence law", "Identity law"; shape of `DEVICE_FIRST_CONTACT_COMMAND_GATE_ENTRIES.md`
and `CP_INVENTORY_COMMAND_GATE_ENTRIES.md`. Source ids (T-n, S-n) refer to the Sources list of the onboarding draft.

## 1. Values common to every row

| Gate item | Value |
| --- | --- |
| 2 Class | `CLASS_0_READ` (no row is a write; no `configure`, `enable`, `copy`, `switchto`, `run`, `terminal` setting) |
| 3 Vendor / platform / shell / context | Cisco NX-OS, vendor token `cisco_nxos` (proposed, not yet in the registry); Nexus 9000 standalone, Nexus 7000 default VDC; SSH, existing persistent interactive shell (`InteractiveShellSession`), EXEC mode of the landing context, no enable step; account role network-operator recommended (NQ-3) |
| 5 Retry | None. A failure, timeout or refusal ends that read with its outcome; the session continues with the next read |
| 6 Maximum frequency per endpoint | Measurement: exactly one PO-approved run. After approval: once per device per inventory run; run cadence per NQ-6 (on demand until `REAL_ENV_VALIDATED`, then every 24 h) |
| 7 Session reuse | One session per device per run; every approved row in that session; no second session, no parallel session to the same device |
| Pager | No terminal setting is changed. The pager prompt is answered with a space by the shell, as for ASA (PO 2026-11-15) |
| Output handling | In memory only; parsed to the fields in "parse scope"; raw text discarded (raw-evidence law). Nothing outside parse scope is stored, logged or shown |
| Masking | Serials, MACs, addresses, VRF, ACL and interface names are stored like the existing vendors' inventory values and masked for aiview; never printed in chat, docs, Git metadata or support reports |

## 2. The rows

Columns: 1 why required; 4 timeout; 8 unsupported behaviour; 9 secret-bearing output risk; 10 safe telemetry; parse
scope (fields used; every JSON field name is `UNVERIFIED` until measured unless the source column says it was read);
Tufin cross-reference (T-1 list, reference only); official source; status.

| # | Exact literal | 1 Why | 4 | 8 Unsupported behaviour | 9 Secret risk | 10 Safe telemetry | Parse scope | Tufin | Source | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| N1 | `show version \| json` | Identity read: software version, model, board id (enrollment confirm, every run's identity check) | 30 s | Non-JSON or error → identity `UNKNOWN`, row still created (13F §2); read `UNSUPPORTED` for the device | None expected; host name and board id are sensitive identity, not secrets | NX-OS version string; model token; board-id `MATCH`/`MISMATCH`/`MISSING` vs stored value | `proc_board_id` (opaque), `chassis_id`, `host_name` (presentation only), `kickstart_ver_str` or the release field present | Not on T-1; `show version` on T-2 (L3 switch) | S-7 (fields read in 9.2(2) sample) | PROPOSED -- awaiting PO approval |
| N2 | `show inventory \| json` | Evidence identity: the chassis entry's serial | 30 s | Non-JSON or no chassis entry → chassis serial `MISSING`; identity rests on N1 alone and is flagged | None expected; module and PSU serials are present and are discarded in memory | Count of inventory entries; chassis serial `MATCH`/`MISMATCH`/`MISSING` | Chassis entry only: its serial (opaque) and product id; every other entry discarded | Not on T-1 | S-14 (heading present; body and JSON names not read) | PROPOSED -- awaiting PO approval |
| N3 | `show vdc \| json` | Count the VDCs a Nexus 7000 holds, so non-default VDCs are named as not collected, never silent | 30 s | Command absent or refused (expected on Nexus 9000, S-4) → `VDC_NOT_APPLICABLE` result, not an error | None expected | VDC count; current-VDC flag | VDC id and name (opaque), state token | Not on T-1 ("Nexus VDC" mentioned only) | S-5 (`show vdc membership` named; `show vdc` output not read) | PROPOSED -- awaiting PO approval |
| N4 | `show vrf \| json` | Routing contexts: the VRF list | 30 s | Non-JSON → VRFs `UNKNOWN`; N5/N6 still issued | None expected | VRF count; up/down counts | VRF name (opaque), VRF id, state token | Not on T-1 (Tufin derives VRFs from `vrf all` outputs) | Official reference not read in this pass; measurement only | PROPOSED -- awaiting PO approval |
| N5 | `show ip interface vrf all \| json` | Attachment: interface IPv4 addresses and prefixes per VRF (SVI, routed port, sub-interface, port-channel) | 60 s | Non-JSON → interfaces `UNKNOWN`; an address-less VRF is a result | None expected | Interface count per VRF; address count; up/down counts | Interface name, VRF, primary and secondary address with prefix length, protocol/link/admin state; descriptions not parsed | Same command on T-1 (text form, "dynamic topology") | S-13 (brief form `show ip int br vrf all` JSON read: `TABLE_intf`, `prefix`, `vrf-name-out`); full form body not read | PROPOSED -- awaiting PO approval |
| N6 | `show ip route vrf all \| json` | Forwarding decision: runtime IPv4 route table per VRF incl. ECMP and next-hop kind | 120 s | Non-JSON → routes `UNKNOWN` for the device; an empty VRF table is a result; a truncated answer (timeout) stores nothing for that run | None expected | Route count per VRF; per-source counts (direct, local, static, dynamic, null); ECMP route count | Per VRF: prefix, each path's next-hop address, outgoing interface, route source, preference/metric, best-path count; null next hop → `NULL` kind; next hop in another VRF → `NEXT_HOP_OTHER_CONTEXT` | Same command on T-1; subsumes T-1's `direct`, `static` and `bgp` `vrf all` variants | S-14 (heading present; body not read) | PROPOSED -- awaiting PO approval |
| N7 | `show hsrp brief` | Gateway role: HSRP groups, state, virtual IP | 30 s | Feature off (N10) → `FEATURE_OFF`; refused while feature on → `UNSUPPORTED_FOR_ROLE` | The text brief sample has no authentication column (S-10). The JSON form carries `sh_authentication_data` (S-10) and is **not** proposed. Measurement fails the row if any output line mentions authentication | Group count; Active/Standby/other state counts | Interface, group number, priority, preempt flag, own state token, virtual (group) address; the "active/standby address" columns are kept as one-sided peer claims, never as truth | T-1 reads `show hsrp` (prints authentication, S-9/S-10) | S-9, S-10 (read) | PROPOSED -- awaiting PO approval |
| N8 | `show vrrp \| json` | Gateway role: VRRPv2 groups | 30 s | Feature off → `FEATURE_OFF`; non-JSON → `UNSUPPORTED` | `UNKNOWN` (VRRPv2 output not in the sources read). First measurement projection is field names only; any field name with auth, key or pass withdraws the row | Group count; master/backup counts | Interface, group id, own state, virtual address, priority | T-1 reads `show vrrp detail` | No official sample read; measurement only | PROPOSED -- awaiting PO approval |
| N9 | `show vrrpv3 \| json` | Gateway role: VRRPv3 groups | 30 s | Feature off → `FEATURE_OFF`; non-JSON → `UNSUPPORTED` | None in the DevNet samples (no authentication field, S-11); same field-name check as N8 | Group count; master/backup counts | `intf`, `id`, `af`, `state`, `vip`, `priority`; `m_addr` kept as one-sided peer claim; `desc` not parsed | Not on T-1 | S-11 (read) | PROPOSED -- awaiting PO approval |
| N10 | `show feature \| json` | Tell "feature off" from "command refused"; NAT and PBR presence; HSRP, VRRP, vPC, interface-vlan state | 30 s | Non-JSON → every feature `UNKNOWN`; N7-N9, N11, N12, N16 outcomes then stay `UNKNOWN` when refused | None expected | Count of enabled features | Feature name and enabled/disabled token only | Not on T-1 | S-6 (`show feature` "display whether the vPC is enabled or not", summary grade) | PROPOSED -- awaiting PO approval |
| N11 | `show vpc \| json` | vPC domain, local role and health (pair existence test, onboarding draft §4.2) | 30 s | Feature off → `FEATURE_OFF` (no pair); non-JSON → `UNSUPPORTED` | None in the read sample; keepalive address not in `show vpc` (S-8) | Domain present flag; peer/keepalive/consistency status tokens; vPC count | `vpc-domain-id` (opaque), `vpc-role`, `vpc-peer-status`, `vpc-peer-keepalive-status`, `vpc-peer-consistency`, peer-link id and state, `peer-gateway` flag, `num-of-vpcs` | Not on T-1 | S-8 (read), S-6 (read) | PROPOSED -- awaiting PO approval |
| N12 | `show vpc role \| json` | Bidirectional pair corroboration: local and peer system MAC | 30 s | As N11 | None expected; MACs are identifiers, compared locally | `MATCH`/`MISMATCH`/`MISSING` of the pair test; never the values | vPC system MAC, local system MAC, peer system MAC (all opaque), current role | Not on T-1 | S-6 sample (read); S-8 field names (summary) | PROPOSED -- awaiting PO approval |
| N13 | `show ip access-lists \| json` | Filtering: IPv4 ACL entries for router-ACL evaluation | 120 s | Non-JSON → ACLs `UNKNOWN`, every bound hop `UNKNOWN`; no ACLs is a result | None expected (ACEs carry addresses and ports, not keys); remarks may carry free text and are not parsed | ACL count; entry count; entries with unparsed constructs count | ACL name (opaque), sequence, action, protocol, source/destination (address, prefix, `any`, object-group ref), port operators; statistics and remarks dropped | Not on T-1: Tufin parses ACLs from `show running-config` | S-12 (text sample of `show ip access-lists` read; JSON not documented) | PROPOSED -- awaiting PO approval |
| N14 | `show ip access-lists summary \| json` | Bindings: on which interfaces, in which direction, each ACL is applied | 60 s | Non-JSON → bindings `UNKNOWN`; ACL entries kept but not bound | None expected | Binding count by direction | ACL name, interface, direction token | Not on T-1 | S-12 (summary grade: "lists the interfaces"; JSON support `UNKNOWN`) | PROPOSED -- awaiting PO approval |
| N15 | `show object-group \| json` | Resolve object groups that ACEs reference | 60 s | Non-JSON → referencing ACEs `UNKNOWN`; no groups is a result | None expected | Group count; member count | Group name (opaque), type, member addresses/prefixes/ports | Not on T-1 | Official reference not read in this pass; measurement only | PROPOSED -- awaiting PO approval |
| N16 | `show ip policy vrf all \| json` | PBR presence per interface (hop caveat `PBR_PRESENT_NOT_EVALUATED`) | 30 s | Feature off (N10) → no PBR; non-JSON → PBR presence `UNKNOWN` | None expected | Interfaces-with-PBR count | `interface`, `rmap` (opaque), `status`, `vrf_name`; route-map bodies not read | Not on T-1 | S-13 (read: `TABLE_pbr`, `interface`, `rmap`, `status`, `vrf_name`) | PROPOSED -- awaiting PO approval |

Issue order within one session: N10, N1, N2, N3, N4, N5, N6, N7, N8, N9, N11, N12, N13, N14, N15, N16. N1 is the first
read of a first measurement (it also proves the shell, prompt and pager handling).

## 3. Measurement run and its sanitized projection

For each row, the one PO-approved measurement produces, and the agent reports, only:

- outcome class: `OK` / `NOT_JSON` / `EMPTY` (a JSON row answered with nothing; meaning not proven; added 2026-12-23) / `ERROR_TEXT` / `REFUSED` / `TIMEOUT` / `CHANNEL_FAILED`;
- JSON rows (added 2026-12-23): how the answer was read, as fixed words and counts only (`jsonForm`, `joinedLines`, `fullWidthLines`);
- elapsed milliseconds; output size bucket (< 4 KiB, < 64 KiB, < 1 MiB, larger); line count; pager prompts answered;
- for JSON: the set of field names (keys) and table names, and row counts per table — no values;
- presence booleans: any key or line containing `auth`, `key`, `pass`, `secret` (a `true` withdraws the row);
- for identity rows only: `MATCH` / `MISMATCH` / `MISSING` against a value the PO supplies locally, never the value.

The record is committed as `docs/design/NEXUS_COMMAND_MEASUREMENT_<date>.md` (one section per row) before the row is
proposed for the live read set. The measurement uses the existing controlled application path (AGENTS.md
"Diagnostic-path law"); HOST-A is never a jump host.

## 4. Candidates not proposed (Tufin's list and others)

| Candidate | Source of the idea | Why not proposed |
| --- | --- | --- |
| `show running-config` | T-1 "Retrieve revision" | network-operator cannot run it (S-3); raw configuration is sensitive and may hold keys (S-15 shows a TACACS+ key in the running configuration, in encrypted form); raw-evidence law; backup/compliance excluded in the first step (Q3) |
| `terminal length 0`, `terminal width 511` | T-1 | Changes a terminal setting; session scope `UNKNOWN` (S-2); ASA precedent answers the pager instead (NQ-4) |
| `show ip route direct vrf all`, `show ip route static vrf all`, `show ip route bgp vrf all` | T-1 | Subsumed by N6 (route source is a field of each path) |
| `show clock` | T-1 | Evidence age is Overwatch's own collection time; device clock not used |
| `show mpls interface detail`, `show ip bgp \| inc ID`, `show ip bgp neighbors \| inc BGP`, `show bgp vpnv4 unicast labels vrf all`, `show nve vni` | T-1 | MPLS / BGP / VXLAN semantics not in the first step (NQ-7); runtime routes already carry BGP-learned prefixes |
| `exit`, `configure terminal`, `end`, `copy running-config startup-config` | T-1 "Provisioning" | Configuration writes (class 3), prohibited |
| `show hsrp`, `show hsrp detail`, `show hsrp brief \| json` | T-1 / S-10 | Print authentication type and data (S-9, S-10) |
| `show vpc peer-keepalive` | S-6 | Prints the keepalive destination address (S-8, summary); not needed for the pair test |
| `show route-map` | plan §2.4 | PBR bodies not evaluated in the first step; presence is enough for the caveat |
| `show ip nat translations` | plan §2.4 | Runtime table of flows (volume, flow addresses); NAT presence comes from N10 |
| `switchto vdc <name>` | S-5 | Changes command context; non-default VDCs are enrolled separately (NQ-8) |
| `show vlan access-map`, port ACL reads | S-12 | Bridged-segment filtering not modelled in the first step; stays a named `UNKNOWN` |

## 5. Questions for the PO

The onboarding draft §8 (NQ-1 to NQ-11) holds all questions with a recommendation each. The two this document
depends on directly:

- **NQ-1 order of approval** — recommendation: one literal at a time, N10 → N1 → N2 → N4 → N5 → N6 → N7 → N8 → N9 →
  N11 → N12 (on both vPC members) → N13 → N14 → N15 → N16; N3 only if a Nexus 7000 is in scope.
- **NQ-6 polling frequency start value** — recommendation: on demand only until the Nexus stratum is
  `REAL_ENV_VALIDATED`; then once every 24 h per device with the existing worker concurrency; never more than once
  per hour without a new gate review.

## Cross-references

- `NEXUS_READONLY_ONBOARDING_DRAFT_2026_12_16.md` (DRAFT) — identity, vPC, FHRP, VDC/VRF, sources.
- `PO_DECISION_RECORD_2026_12_15_PATH_ANALYSIS_TUFIN_PARITY.md` (RATIFIED) Q3.
- `PATH_ANALYSIS_TUFIN_PARITY_PLAN_DRAFT_2026_12_15.md` (DRAFT) §2.4, stage P6.
- `DEVICE_FIRST_CONTACT_COMMAND_GATE_ENTRIES.md`, `CP_INVENTORY_COMMAND_GATE_ENTRIES.md` — the shape this follows.
- `docs/AI_DEVELOPMENT_PROTOCOL.md` — the gate's ten items.
