# Cisco routers (IOS XR and IOS) — read command list and regular read contract

## Status

**FROZEN -- PO APPROVED 2026-12-26**, sections 1 to 7, by `PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md`. Section 8
stays `UNKNOWN` until the trial run. This document adds no code, gate row or migration. No router was logged in to while
writing it.

Model: `SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md` and
`PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md`. Purpose is the same: routes for the path
engine, nothing for Inventory, no firewall counts.

## 1. Scope

Seven registered ASR routers (`cisco_iosxr`) and one registered IOS router (`cisco_ios`), all `DRAFT`, all answering the
hourly connection check on SSH on 2026-12-26. Both kinds answer in plain text; no JSON form is used.

## 2. Common to every row

- Class `CLASS_0_READ`: show commands only. No `configure`, `enable`, `admin`, `copy`, `clear`, `debug`, `run`, and no
  terminal setting: the pager is answered with a space, as on the switch.
- One SSH session per router and run, one command at a time, no retry. The registered credential reference is used.
- A refused login stops the run for every router of the kind. A changed host key is refused before the password.
- A refused or unknown command ends that row as `UNSUPPORTED`; no substitute literal is issued.
- Answers are held in memory, parsed and discarded. Descriptions, MAC addresses, uptime and user names are not stored. A
  secret-shaped answer is not read. Names and addresses are masked for aiview.

## 3. IOS XR (ASR), in issue order

| Order | Row | Exact literal | Timeout | Why | Documentation |
| --- | --- | --- | --- | --- | --- |
| 1 | XR1 | `show version` | 30 s | software version, model | X-2 |
| 2 | XR2 | `show inventory` | 30 s | chassis serial (identity) | X-2 |
| 3 | XR3 | `show vrf all` | 30 s | list of routing tables | older XR reference only (X-6); measure |
| 4 | XR4 | `show ipv4 interface` | 60 s | addresses in the default table; the text also names an applied ACL | X-2 |
| 5 | XR5 | `show ipv4 vrf all interface` | 60 s | the same for the other tables | printed syntax names one VRF; `all` to be measured |
| 6 | XR6 | `show route ipv4 unicast summary` | 30 s | size of the default table | X-1 |
| 7 | XR7 | `show route vrf all ipv4 unicast summary` | 30 s | size of the other tables | X-1 |
| 8 | XR8 | `show route ipv4 unicast` | 120 s | routes of the default table | X-1 |
| 9 | XR9 | `show route vrf all ipv4 unicast` | 120 s | routes of the other tables | X-1 |
| 10 | XR10 | `show hsrp brief` | 30 s | gateway address and own state | X-3 |
| 11 | XR11 | `show vrrp brief` | 30 s | the same for VRRP | X-4 |

Whether `vrf all` includes the default table is not stated in X-1. Both forms are therefore read, and an equal table is
stored once.

## 4. IOS, in issue order

| Order | Row | Exact literal | Timeout | Why | Documentation |
| --- | --- | --- | --- | --- | --- |
| 1 | IO1 | `show version` | 30 s | software version, model | I-1 |
| 2 | IO2 | `show inventory` | 30 s | chassis serial (identity) | I-1 |
| 3 | IO3 | `show vrf` | 30 s | list of routing tables | I-2 |
| 4 | IO4 | `show ip interface` | 60 s | addresses, routing table and applied ACL per interface | reference section not readable; measure |
| 5 | IO5 | `show ip route summary` | 30 s | size of the default table | listed in I-3, section not read; measure |
| 6 | IO6 | `show ip route` | 120 s | routes of the default table | listed in I-3, section not read; measure |
| 7 | IO7 | `show ip route vrf *` | 120 s | routes of the other tables | I-3 (search summary) |
| 8 | IO8 | `show standby brief` | 30 s | HSRP address and own state | I-4 |
| 9 | IO9 | `show vrrp brief` | 30 s | the same for VRRP | I-4 |

## 5. Size guard

A router may hold a very large BGP table. The size rows run first. XR8, XR9, IO6 and IO7 are issued only when the
matching size is known and at most 50,000 routes; otherwise the row ends as `TABLE_TOO_LARGE` or `SIZE_UNKNOWN` and
nothing of it is asked. For XR7 the limit is the sum of all tables. No size row exists for IO7, so IO7 needs IO3 to list
at most 20 tables, and its answer is cut off at 16 MB, which stores nothing.

## 6. Steps

1. **Measurement**, once: the one IOS router and one ASR, started by hand. Stored: per row the outcome, duration,
   size and line shapes without values.
2. **Regular read**: only the literals that answered in step 1, first by hand on one ASR, then on the others two at a
   time, then daily at 06:00 with the other generic devices.
3. A literal that step 1 refuses leaves the list. Its replacement needs a new approval.

## 7. Not in the list

ACL contents, policy-based routing rules, BGP neighbours, running configuration, IPv6. A router hop therefore answers
"routing only" and says that its ACLs were not read, like a switch hop.

## 8. Unknown until measured

Column layouts of XR10, XR11 and IO9; how a next hop in another VRF and a discard route are printed; whether an ASR is an
IOS XR 64-bit system; whether the registered account may run every row (IOS XR checks task rights: `rib`, `ipv4`,
`network`, `sysmgr`, `basic-services`, `hsrp`, `vrrp`, all read).

## Sources (cisco.com, read 2026-12-26)

- X-1 Routing Command Reference for ASR 9000, "RIB Commands": `show route`, `show route summary`, task right `rib` read.
- X-2 System Setup Command Reference for ASR 9000, "Show Commands": `show version`, `show inventory`, `show ipv4 interface`.
- X-3 / X-4 IP Addresses and Services Command Reference for ASR 9000, HSRP and VRRP chapters.
- X-6 IP Addresses and Services Command Reference, XR 12000, release 4.3 (search summary): `show vrf`.
- I-1 Configuration Fundamentals Command Reference: `show version`; `show inventory` in summary only.
- I-2 IPv6 Command Reference (search summary): `show vrf`.
- I-3 IP Routing Protocol-Independent Command Reference: `show ip route vrf {vrf-name | *}`.
- I-4 First Hop Redundancy Protocols Command Reference: `show standby`, `show vrrp`.
