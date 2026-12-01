# PAN inventory storage (PANINV-1..13) - done when shipped with its dry-run

status: automated_validated · target: docs/design/PAN_POLICY_OBJECT_INVENTORY_CONTRACT_2026_11_30.md

2026-11-30: Child A built by a lane (migration V288, per-scope mapping and canonical hash, `PanPolicyInventoryRepository`,
`PanPolicyChunkGarbageCollector`, collector wiring with links in snapshot and checkpoint, one load boundary in the service
that rebuilds the full object map, PAN branch of `inventoryIndex`, AIView keys). PANINV-1..12 are proven by automated tests.
**PANINV-13 is open**: the section 3.6 dry-run on a copy of the preview database (counts and MATCH/MISMATCH by opaque ref
only) is run by a HOST-A session, never by a lane. The item stays `automated_validated` until that record exists.

Recorded choices where the contract text leaves room (none changes a device request):
- R-S1 keeps every `predefined-application` object in the pruned map, not only those of rule-referenced names: the App-ID
  catalogue is not stored per scope, so R-S3 could not derive them and the equality gate (PANINV-4) would fail for an
  unresolved application only an unreferenced group names.
- Two definitions of one family and name in one scope read `UNKNOWN` in the snapshot's object map as well (the mapper and the
  reconstruction share one step), where the mapper used to keep the last one; the contract's S12 fail-closed rule.
- The Insights and hygiene engines still receive no domain index for Palo Alto (I11/I12 stay `NOT_EVALUABLE` rows); the PAN
  index feeds the object, expand and domain views. Child B (PANINV-14..22) takes it over.
- A snapshot whose linked generation is missing or unreadable keeps its rule closure and carries the fixed failure
  `PAN_OBJECT_INVENTORY_UNREADABLE`: never rule-complete, never cached, and the domain view reports `UNKNOWN`.
- The estate name catalogue reads the current generation of every PAN scope, so the names of unreferenced visible objects
  stay in the free-text masking dictionary.
