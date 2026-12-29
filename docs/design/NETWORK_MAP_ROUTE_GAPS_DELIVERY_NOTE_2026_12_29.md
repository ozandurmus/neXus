# Network map: the two largest route gaps — delivery note

**Status:** `DRAFT — delivery note, not implementation authority` (2026-12-29). Movement types: `ROOT_CAUSE`,
`IMPLEMENTATION`. No device command, gate row, migration or path engine rule changed.

## 1. Counts

Live, read on 2026-12-29 18:36 local by the Product Owner seat, 225 units (before this change):

| total | reason | count |
|---|---|---|
| units without routes: 80 | `NO_ROUTE_FOR_CONTEXT` | 78 |
| | `ACTIVE_MEMBER_NOT_PROVEN` | 1 |
| | `ROUTES_ON_OTHER_MEMBER` | 1 |
| unplaced routes: 274 | `INTERFACE_ADDRESS_NOT_READ` (7 units) | 258 |
| | `NEXT_HOP_OUTSIDE_NETWORKS` (1 unit) | 9 |
| | `MEMBER_ADDRESS_NOT_ATTACHED` (5 units) | 7 |

**Unit counts per sub-cause are UNKNOWN.** A lane has no read path to the stored production tables, so no database
count was run. The sub-causes below come from the code and from synthetic tests. The map itself splits them by reason
word after this change: the reason words need the next topology rebuild, the Palo Alto fix needs the next inventory
collection.

Neither total is expected to fall because of the new words. Only the fix in section 2 can turn a gap into routes, and
only when the device's own answer holds them.

## 2. Units without a route for their context

| sub-cause | kind | what it is | now |
|---|---|---|---|
| no IPv4 address read on any interface of the context | typically the Palo Alto `physical` context (hardware ports, unassigned interfaces without an address); a virtual system with layer 2 or virtual wire only | not a join gap: routes are attributed to the virtual systems, and nothing read says there is anything to route here | own word `NO_ADDRESS_IN_CONTEXT`, still counted |
| virtual router whose interfaces are all unassigned (`vsys` 0) | Palo Alto firewall | **join defect, fixed**: the routes were collected, keyed to `"0"` and never stored | stored under `physical` from the next collection |
| virtual system with addresses but no route row | Check Point virtual system whose route read returned none; Palo Alto virtual system whose virtual router has no route in the answer (under the advanced routing engine the answer of `show routing route` is UNKNOWN, A0 G10) | routes were not read for it | stays `NO_ROUTE_FOR_CONTEXT` |

Check Point routes stored on the physical device and not attributed to a virtual system: none found in the code; each
VSID is read in its own `vsenv`.

## 3. Unplaced routes whose interface has no address

| sub-cause | kind | what it is | reason word |
|---|---|---|---|
| the interface is not in the context's interface read | Check Point VSX cluster member (only the interfaces `cphaprob -a if` lists are kept per virtual system); Palo Alto with no interface read | never read, or read and not kept | `INTERFACE_NOT_IN_READ` |
| tunnel interface without an address | any vendor that marks the interface as a tunnel | may have none (unnumbered) | `TUNNEL_WITHOUT_ADDRESS` |
| no address, but the unit's own connected route on the interface covers the next hop | any | the network is stored; attaching it is a path analysis rule change (request 3) | `NETWORK_ONLY_IN_ROUTE_TABLE` |
| listed without an address, none of the above | Palo Alto interfaces taken from the stored configuration whose address is an address object name, DHCP or PPPoE; FortiGate DHCP or PPPoE interfaces (not in `show system interface`) | not in what was parsed | `INTERFACE_ADDRESS_NOT_READ` |
| address stored in another context | any | a next hop in such a network is already reported as `NETWORK_ON_OTHER_CONTEXT`, live 0 | — |

## 4. Requests for the Product Owner

Ask for these only after the new live split shows which of them matters. None is done here.

1. **Check Point VSX cluster, interfaces that are not cluster interfaces** (`INTERFACE_NOT_IN_READ`). The command is
   already issued per virtual system for link state: `vsenv <VSID> && ip -4 addr show`. Its address is discarded,
   because it was measured returning internal VSX addresses on a cluster member (2026-09-21). Request: a measurement of
   whether the address is the real one for interfaces `cphaprob -a if` does not list; if it is, use it for those only.
2. **FortiGate DHCP or PPPoE interfaces** (`INTERFACE_ADDRESS_NOT_READ`). New read on FortiGate:
   `get system interface` (Fortinet, read only, the FortiOS CLI of the FortiGate itself). Today it has a gate row for
   FortiManager only.
3. **Attach a network known only from the connected route** (`NETWORK_ONLY_IN_ROUTE_TABLE`). No command. It changes the
   frozen path analysis rule that attachments come from interface addresses.
4. **Palo Alto address objects on interfaces** (configuration-derived interfaces). No command. Resolve the object name
   from the stored configuration; today the parser records it as UNKNOWN (PO decision 2026-10-24).
5. **Palo Alto advanced routing engine**, only if units stay in `NO_ROUTE_FOR_CONTEXT`: `show advanced-routing route`
   (Palo Alto, read only) is a new command and needs the G10 measurement first.
