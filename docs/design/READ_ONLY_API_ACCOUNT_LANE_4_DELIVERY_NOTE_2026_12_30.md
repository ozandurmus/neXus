# Read-only API account, lane 4: map reads that start no rebuild

Delivery note, 2026-12-30. Contract: `READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md` (FROZEN), sections 3.2 and 10.

## What changed

`GET /api/v2/topology`, `/api/v2/topology/map` and `/api/v2/topology/exits` (`policy/TopologyController.java`) do not call
`requestRefreshCheck()` when the request carries the API account attribute. They answer from the held graph, as before.
People's reads still raise the check; aiview's still do not.

## For the gate lane (G3067)

- **Attribute:** `ui2.gate.apiAccount`, the name of contract section 3, item 5; in code
  `TopologyController.MACHINE_ACCOUNT_ATTRIBUTE`.
- **Set it** with `request.setAttribute` in the server's API filter, on every API request, masked or real. Any non-null value
  counts. The controller never reads it from a header, parameter, cookie or body.
- **Then join** the three routes to the allow-list. This lane does not join them.

## Not in this lane

No migration, device read, gate row or change to another file of the accounts, keys or gate lanes.
