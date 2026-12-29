# Path comparison: what to read next -- delivery note (2026-12-29)

Status: delivery note; no contract, no authority.

## Added

The summary of one path comparison (`GET /api/v2/access-path-reports/comparisons/{id}`, and the answer of a new
comparison) has two more lists. They are built from stored data only: no device read, no new command or request, no
migration. Verdicts, the staleness rule, its limit and the reason codes are unchanged.

- `whatToReadNext`: the pairs that stopped before an unread next hop, grouped by last node, context and next hop address,
  most pairs first. Each address carries what is stored of it: one device, several devices (all named), a known network
  without a device, or nothing known. A device says whether its routes are in the path topology, and if not, why as far as
  the stored rows say (`NOT_ENROLLED`, `VENDOR_NOT_IN_PATH_TOPOLOGY`, `NO_INVENTORY_READ`, `NO_ROUTES_IN_PATH_TOPOLOGY`)
  and the reason code of its newest job.
- `oldPolicies`: per bound policy that made pairs stale: unit, policy id, collection time, age at the comparison, limit in
  force, pairs, and the cause (`OLDER_THAN_LIMIT`, `MANAGER_OUT_OF_SYNC`, `COLLECTION_TIME_UNREADABLE`).

There is no web screen for the path comparison, so the result view that exists is the command line: `path-comparison` prints
both lists as two plain tables beside the server's answer.

A new comparison keeps, inside the existing per-pair JSON, a digest of the next hop and the old-policy facts. No address
and no name is stored. The address is named only when the routes held for that unit still contain it.

## The limit

The limit reported is the one the path calculation applies (`PathPolicyBinder.MAX_POLICY_AGE`, 24 hours), kept with each
comparison. The operator setting `snapshot_stale_hours` of the Policy screens is not read by the path calculation, so it is
not shown here as the limit in force.

## What the lists cannot tell

- A pair continued past one unread hop may stop at the next one; the counts are not a promise of decided pairs.
- Comparisons made before this change have neither list; their pairs are counted as not recorded. Run them again.
- If the routes of a unit were read again and no longer hold the next hop, or the topology is not built, the address is
  said to be unknown and nothing is guessed.
- Pairs with an ambiguous start are not in the lists: reading one next hop does not settle which start is right.
- A pair with several old policies on its way is counted once under each, so the rows can add up to more than the pairs.
- "Known network" means a network of the path topology, not an IPAM record. A device is matched by its management address
  and the interface addresses of its newest inventory read; a device never read is found by its management address only.
- A server rolled back to the previous version cannot read comparisons made after this change.

## Why a pair did not start (`startProblems`, added 2026-12-29)

A third list and a third table of `path-comparison`, for the pairs whose reason is `INGRESS_NOT_FOUND` or
`AMBIGUOUS_INGRESS`, grouped by source network and cause, most pairs first. No start is chosen; the start selection,
verdicts and reason codes are unchanged. No device read, no new command, no migration.

A new comparison keeps per such pair, in the same per-pair JSON, a cause, the map's reason words and the length of the
network. No address is stored: the network is the pair's own source address cut to that length. Without a known network the
row is the single source address. The masked view masks both.

| Cause | Meaning | What would resolve it |
| --- | --- | --- |
| `NOT_IN_A_STORED_NETWORK` | No read network holds the source and no unit routes to it into an unread side. | A missing read: the device that holds the source network is not enrolled, not read or not in the path topology. With a map reason, a unit routes to it but the route cannot be placed (a known network map gap, next row). |
| `NETWORK_ON_NO_UNIT` | The reads know the network, but no unit hangs on it. The map reason says why. | A network map gap: `NETWORK_ONLY_IN_ROUTE_TABLE`, `INTERFACE_PREFIX_UNKNOWN` (no address or length read on the interface), `INTERFACE_WITHOUT_VIRTUAL_ROUTER`, `MEMBER_ADDRESS_NOT_ATTACHED` (the cluster address was not read), `NETWORK_ON_OTHER_CONTEXT`, `ONLY_A_CLOUD_ATTACHED` (the device behind it is not read). |
| `SEVERAL_NETWORKS` | Equally specific networks that were never joined hold the source (duplicate private prefix). | A real ambiguity: only a person knows which one the source sits on. |
| `SEVERAL_UNITS_BEHIND` | No attached network holds the source, and several units route to it into an unread side. | Read what stands between them (a missing read). If all are read and both still route there, a person settles it. |
| `CAUSE_NOT_SAID` | The graph does not explain it (for example a source that is not an IPv4 address). | Look at the pair in the path query. |

Candidates are the start units of the group's pairs, each with its context. Limits: the causes are read from the graph of
the comparison, not from a network record; a unit without any route or address cannot be tied to a source address, so the
map's per-unit no-route reasons are not repeated here. Comparisons made before this are counted as not recorded, and a
server rolled back cannot read comparisons made after this change.
