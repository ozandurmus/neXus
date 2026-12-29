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
