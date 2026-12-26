# Path analysis design amendment: switches are routing nodes

## Status

**DRAFT.** Written 2026-12-24 for the Product Owner's direction of that day ("you will be able to do it by following
routes, not from a static address"). It amends `PATH_ANALYSIS_DESIGN.md` (FROZEN) sections 3 and 4 only for the reserved
node kind `router`, and it is not implementation authority until the Product Owner accepts it on a measured result.

The code exists behind the server setting `ui2.topology.switch-nodes.enabled` (environment
`UI2_TOPOLOGY_SWITCH_NODES_ENABLED`), **off by default**. Off, no switch row is read and topology and paths are
unchanged. It adds no device command, gate row, frequency, command context or database migration: it reads what the
regular switch read (G2779, V442) already stores.

## Why

Counted on 2026-12-24 (counts only): 88 percent of the firewall routes with a next hop, and 207 of 253 default routes,
point to an address no known device holds. Ten such addresses take 71 percent of those routes. They are the switches and
routers between the firewalls.

## Rules

### 1. Which switch enters, and as what

- An enrolled, non-draft `cisco_nxos` device whose route table was read at least once. Each class (interfaces, routes,
  HSRP, features) comes from the newest run that read it, as the switch read contract stores them.
- One node per VRF, kind `ROUTER`, routing table = VRF name (exact text). A switch with no route in any VRF does not
  enter.
- Its interface addresses (IPv4, interface not down) hold next hops. Its routes feed the existing route lookup.
  A `direct` route is a connected route. `local` and `hsrp` host routes are the switch's own addresses and are not used.

### 2. Virtual addresses

- The HSRP virtual address takes the prefix of the switch's own address on the same interface (exact interface name).
- Within one segment it belongs to the switch that reports `active`. Claims of the others are not attached. Two
  `active` claimants, or none, leave the address ambiguous: a next hop to it ends the walk as `NEXT_HOP_AMBIGUOUS`.
  Only the switch's own state decides; its report of the peer is never used.
- A switch that only stands by is not offered as the first hop of a source on that segment.
- Two switches reporting the same group and virtual address, exactly one `active` and exactly one `standby`, share that
  network. This is the only join a switch adds. Any third claimant of either state joins nothing. All other joins follow
  the existing rule: a duplicate private network is never joined by itself, only by a route that names an address on it.
- Several next hops are branches, as for firewalls.

### 3. The hop

- Routing only. It asks no policy, changes no packet, and neither allows nor denies: its verdict is `ROUTING_ONLY`.
  It always carries `SWITCH_ACL_NOT_READ`.
- A discard route is `UNKNOWN` with `ROUTE_DISCARD`, never `DENIED`.
- A route that resolves in another VRF is `UNKNOWN` with `NEXT_HOP_OTHER_VRF`. A route path whose shape was not
  understood is `UNKNOWN` with `NEXT_HOP_KIND_UNKNOWN`; it is never taken for a connected route.
- It is not a stateful unit: the return path check compares firewalls only.
- A branch that crosses no firewall is never allowed: `UNKNOWN`, `NO_FIREWALL_ON_PATH`.
- No validation command, cutover firewall row or Tufin comparison is derived from a switch hop.

### 4. What never joins

- The `management` VRF, a VRF whose name was not read, and every interface whose name starts with `mgmt`.

### 5. Name, masking, age

- The name is the one the device list shows (observed host name, else declared name), and the response masks it with the
  same call as the device list. The brief asks for an `SW-` pseudonym; the device list today gives an enrolled switch the
  device pseudonym the pseudonymizer chooses, not a separate `SW-` family. The two screens agree; a separate `SW-`
  family would be its own change to the device list and the masker.
- The age of a switch hop is the oldest read time of the interfaces, routes and HSRP groups used. Older than the
  inventory freshness limit (24 hours) marks the hop `SWITCH_EVIDENCE_STALE`.
- Skipped answer entries, or interfaces never read, mark it `SWITCH_EVIDENCE_INCOMPLETE`. HSRP on (or of unread state)
  without a read of the groups marks `SWITCH_HSRP_NOT_READ`. NAT or PBR enabled marks `SWITCH_NAT_PRESENT` or
  `PBR_PRESENT`.

### 6. Routers (added 2026-12-26, lane G2915)

A Cisco IOS XR or IOS router read by the regular router read (`ROUTER_READ_COMMANDS_CONTRACT_2026_12_26.md`, stored in
the switch read tables) is a routing-only middle hop under rules 1 to 5 and under the same setting. No new setting, no
device command and no migration. Differences, all from what the router read stores:

- It enters only with a complete stored read: interfaces (N5), the default table's routes (N6), the gateway groups (N7)
  and the other tables' routes (N8) each read at least once. With one missing it does not enter at all.
- The default table's routes come from the run that read N6, the other tables' from the run that read N8.
- Gateway groups are HSRP and VRRP. A VRRP `master` holds the virtual address as an HSRP `active` does; `backup` is as
  `standby`.
- The IOS XE built-in management VRFs `Mgmt-vrf` and `Mgmt-intf` never join, beside the rules of section 4.
- The router read reads no features, so no NAT or policy-based routing flag is raised for a router. The hop says that its
  access lists were not read; that says nothing about NAT or policy-based routing, which are not read either.
- The hop's vendor is the router's (`cisco_iosxr`, `cisco_ios`); the node kind stays `ROUTER`.
- On the Network map (drawing only) a read router stands among the middle devices with the router icon, joined, linked and
  listed by the same evidence as a switch. It is never redrawn as a switch. A router only path records name is drawn as
  before.

Still `UNKNOWN` for routers: the group rows of the router briefs were not printed on the measured routers. Cisco's brief
outputs usually abbreviate interface names; names are compared exactly (section "What stays UNKNOWN"), so such a virtual
address stays unheld by the path engine until it is measured.

## Vendor documents behind the rules

Listed in `NEXUS_READONLY_ONBOARDING_DRAFT_2026_12_16.md` (its S-numbers); they were read there, not again for this
amendment:

- S-1, Nexus 9000 NX-OS Programmability Guide 10.4(x), "NX-API CLI": structured output of the routing answers.
- S-9, Unicast Routing Configuration Guide 9.x, "Configuring HSRP", and S-10, NX-API CLI reference 9.3(x),
  "HSRP Commands": group states and the columns of `show hsrp brief`.
- S-12, Security Configuration Guide 10.3(x), "Configure IP ACLs": access lists can drop traffic on an interface, hence
  the caveat on every switch hop.
- S-14, Command Reference (Show Commands) 10.5(x): `show ip route`, `show ip interface` (headings only were read).

The names `management` (VRF) and `mgmt0` (interface) are taken from the Product Owner's brief and vendor convention;
no document in this repository is cited for them.

## What stays UNKNOWN

- Access lists (bindings, direction, order), VLAN access maps, NAT, policy-based routing, and vPC behaviour: not
  evaluated.
- VRRP virtual addresses: the command was refused in the measurement, so none is known. A next hop to a VRRP address
  stays unheld.
- IPv6 addresses, routes and HSRP groups: not used.
- The JSON form of a `Null0` route and of a next hop in another VRF (`address%vrf`) is not yet confirmed against a real
  answer; an unread form ends as `UNKNOWN`.
- A BGP or other recursive next hop that is on no connected segment ends as `NEXT_HOP_UNREACHABLE`; no recursive
  lookup is done.
- Interface names are compared exactly. If a real HSRP answer abbreviates a name (`Vlan10` against `Vl10`), its virtual
  address is not attached and stays unheld; measure this before acceptance.
- Secondary addresses and the meaning of the `attached` route attribute.
- Layer 2 between the devices: VLAN membership, trunks and spanning tree are not read, so a shared network is inferred
  from addresses and routes, as for firewalls.
- Routers and switches that are not enrolled Nexus switches or Cisco IOS XR / IOS routers (section 6).

## Acceptance

Switch the setting on where it can be measured, and count: firewall routes whose next hop a known node now holds, default
routes that no longer leave the known topology, ambiguous virtual addresses, and conflicts added. The Product Owner
accepts or rejects on those numbers and on sample masked paths.
