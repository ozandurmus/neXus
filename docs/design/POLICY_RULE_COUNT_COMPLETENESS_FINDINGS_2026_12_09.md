# Policy rule-count completeness: which rulebases are collected and counted, per vendor

**Status: DRAFT** (investigation record, 2026-12-09; not implementation authority for any new device command). Scope: amendment
section 9 item 4 of `POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md`. Method: code reading and masked fixtures only; no live
access, no device command, no database query was made by this lane. The live numbers below are the orchestrator's counts-only
facts (latest snapshot per policy) and are quoted, not re-measured. Every vendor-semantic statement that source and fixtures
cannot prove is marked `UNKNOWN`.

## 1. Facts given (counts only)

| Vendor | Policies | Rules stored | Split |
|---|---|---|---|
| Check Point (MDS) | 45 packages | 68,481 | access layers 59,654 + inline layers 3,254 + NAT rulebase 5,573 (only 4 inline sections in the estate) |
| Palo Alto (Panorama) | 54 device-group policies | 44,809 | no NAT section; the Shared scope has 108 sections and 0 rules; three device groups have 0 rules; one device group has 162 sections and 108 rules |

The catalog count the screens showed was `rule_count` = the sum of `jsonb_array_length(section.rules)` over **every** section of the
snapshot (`PolicySnapshotRepository.catalogEntries`, before this lane) and the screens summed it again over all policies: one
number mixing access rules, inline-layer rules, NAT rules and default rules, and counting a rule once per snapshot that carries it.

## 2. Check Point

Flow: `show-domains` -> per domain `show-packages` (paged) -> per package: access layers (each `show-access-rulebase`, paged, inline
layers followed to any depth) + `show-nat-rulebase` -> `CheckPointPolicyMapper` -> one snapshot per package -> `policy_snapshot`.

| Rulebase / item | Collected? | Counted where | Evidence |
|---|---|---|---|
| Access layers listed by the package | yes, every layer in `access-layers` | `CheckPointPolicyMapper.layer` -> sections with source `CP access layer`, parent null | `CheckPointPolicyCollector.java:645-700` (`access`); `MgmtCliCommands.java:36-49` (`limit 100`, `details-level full`, `use-object-dictionary true`); mapper `CheckPointPolicyMapper.java:161-171` |
| Global-domain layers inherited into a domain package | read when the package lists them (`scopedLayer`, `domain-type` `domain` / `global domain` / `data domain`) | same as access layers | `CheckPointPolicyCollector.java:1047-1064`. Whether the MDS lists every inherited Global layer in `access-layers` is `UNKNOWN` (not measurable offline) |
| Inline layers, any depth | yes: every inline reference in a fetched page is queued and fetched like a layer, so a layer inside an inline layer is followed (loop, not recursion) | sections with a parent rule (`parentRuleId`), source `CP access layer`; counted as access, and separately as "in inline layers" | collector `:685-691`, `inline()` `:720-733`; mapper `layer()`/`walk()` `:161-199`. A reference whose layer was not fetched is mapped as an empty section named `Inline layer unavailable` (`CheckPointPolicyMapper.java:165`), never dropped silently |
| NAT rulebase (manual and auto-generated rules) | yes, per package: `show-nat-rulebase package ... limit 500 ... details-level standard`; by-UID retry on a name-not-unique answer | sections with source `CP NAT rulebase` | collector `:295-310`; `MgmtCliCommands.java:51-68`; mapper `nat()` `:124-152` |
| Disabled rules | yes, with `enabled=false`; counted like any rule | counted in access / NAT | mapper `walk()` (enabled flag kept), `nat()` |
| Section titles | not rules; kept as `Section` entities | never counted | mapper `flush()`; `ruleCount` in the collector counts leaves only (`:715-721`) |
| Implicit cleanup / implied rules | **no**: `show-access-rulebase` returns explicit rules only; the layer's implicit-cleanup action is a layer property, not a rule | not counted | `UNKNOWN` whether the bank's tool counts it as a rule; see 7 (request C-A) |
| Threat Prevention, HTTPS Inspection, QoS, Desktop rulebases | **no** (no command for them) | not counted | no gate row for `show-threat-rulebase` / `show-https-rulebase`; see 7 (request C-B) |
| Hit counters | access only (`show-hits true`), a join, not a rulebase | not a count | `PolicyHitCounts` |

Truncation checks (no silent loss found):

- Access pages: `limit 100`, loop at most `MAX_PAGES = 200` pages per layer, i.e. 20,000 rules per layer (`CheckPointPolicyCollector.java:22`,
  `:772`); a layer that would exceed it ends in a recorded failure, not a short list. Per page `pageTotal` requires `from == offset+1`,
  `to - offset <= 100`, a stable `total`, and `ruleCount(nested) == to - offset` (`:809-835`, check `NESTED_RULE_COUNT`); a mismatch rejects
  the layer and the snapshot is marked not rule-complete (`PolicySnapshot.ruleComplete`).
- At most 200 layers per package (`:667`); nesting depth limit 32 in `inline()` (`:724`), `ruleCount`, the mapper (`walk` `:175`, `layer` `:163`).
  Beyond a limit the package fails visibly (`SCHEMA_OR_MAPPING`); it is not cut.
- NAT: `limit 500`, same page checks; a failed NAT read leaves the snapshot with a `NAT` collection failure, not zero rules.
- Packages: paged listing, complete-listing check (`PackagePages`, `:464-513`).
- The parallel collection (`CpPolicyParallelCollection.java:323-371`) uses the same limits and the same inline discovery.

Likely explanations of a Check Point difference (to be discriminated with the counts-only queries of section 6):

1. **Sum over packages, not distinct rules.** A layer can be shared by several packages and Global layers are inherited into every
   domain package. Each package snapshot carries its own copy; the screen total adds them. The bank's tool most likely counts a shared
   layer once. (`access()` is called once per package, `CheckPointPolicyCollector.java:286`.)
2. **Mixed rulebases.** 5,573 of the 68,481 are NAT rules; the old screen total added them to access rules. This lane removes the mixing.
3. **Inline layers counted per reference.** An inline layer referenced from two rules is mapped twice (`layer()` is called per reference,
   `CheckPointPolicyMapper.java:208-211`); the 3,254 inline-layer rules can include such repeats. Only 4 inline sections exist, so this is
   bounded by those 4.
4. **Disabled rules included.** If the bank's tool excludes disabled rules the numbers differ by exactly that count.
5. **Rulebases the bank may add that Overwatch does not collect:** HTTPS inspection, threat prevention, the implied cleanup rule.
6. **Snapshot age / incomplete packages.** A package whose layer or NAT read failed is stored with a failure and fewer rules.

## 3. Palo Alto

Flow: `devicegroups` + `dg-hierarchy` (op) -> `/config/shared` (config show) -> per device group the DG subtree (config show) ->
`PanoramaPolicyMapper.map` for the group with Shared and its ancestors as scopes -> one snapshot per device group.

| Rulebase / item | Collected? | Counted where | Evidence |
|---|---|---|---|
| Shared pre / post security rules | yes (in `/config/shared`, copied into every device group's snapshot as the first scope) | sections `Pre rules` / `Post rules`, source `Shared` | `PanoramaPolicyCollector.java:191` (shared read), `PanoramaPolicyMapper.java:49-50`, `:82-84`, `section()` `:181-217` |
| Parent device groups' pre / post rules | yes, from the parent chain (`dg-hierarchy`) | same sections, source = the ancestor's name; **repeated in every descendant's snapshot** | mapper `:49-50`, `:78-84` |
| The device group's own pre / post rules | yes | source = the group's own name | mapper `:181-216` |
| Rules of all 54 groups | yes, in parent-first order, one read each | one snapshot each | collector `:215-300`; group bound `MAX_GROUPS = 200` (`:28`) |
| NAT pre / post | **parsed since 2026-10-18** from the same approved reads (`pre-rulebase/nat/rules/entry`, `post-rulebase/...`) into sections `Pre NAT rules` / `Post NAT rules` | NAT | `PanoramaPolicyMapper.natSection` `:219-286`, called `:87-88`; policy-completeness plan 9.6 (commit `f366c515`). **The live data has no NAT section: cause `UNKNOWN`** (see below) |
| Default rules (`intrazone-default`, `interzone-default`) | only entries the administrator **overrode**; the built-in defaults are not synthesised | sections `Pre/Post default rules`, counted as "other" | mapper `defaultSection` `:293-325`, called `:89-90` |
| Disabled rules | yes (`disabled` leaf; absent = enabled) | counted | mapper `section()` |
| Firewall-local rules and local NAT | the stored effective-running artefact holds them and `PanoramaPolicyMapper.local` maps them, **but they are listed only when no Panorama management server exists** | not counted while a Panorama exists | `LocalFirewallPolicyService.java:272` (`not exists ... role = 'management_server'`), `PanoramaPolicyMapper.local` `:132-179` |
| Rulebase size bounds | security and non-security rules each bounded at 50,000 per device group; larger = `SIZE_LIMIT` failure of that group, not a cut | n/a | `PanoramaPolicyCollector.java:262-276` (the check is at `:273`); response cap `MAX_RESPONSE_BYTES = 128 MiB` (`:30`) |
| Pagination | none: a Panorama config read is one XML answer per scope | n/a | `PanoramaPolicyCollector.request` `:89-100` |

Likely explanations of a Palo Alto difference:

1. **Inherited rules are counted once per descendant device group (strongest).** Each device-group snapshot contains Shared and every
   ancestor's rules, so the sum over 54 snapshots counts a parent's rule up to 54 times. The orchestrator's facts fit this: a scope
   that appears with exactly 108 sections and 0 rules is consistent with Shared's empty pre and post sections in each of 54
   snapshots (54 x 2), and a device group with 162 sections and 108 rules is consistent with an ancestor that appears in all 54
   snapshots with 3 sections and 2 rules each (54 x 3, 54 x 2). **`UNKNOWN` until the section-source counts of section 6 are read**:
   this is an inference from the quoted counts, not a measurement. The bank's tool most likely counts each rule once, in the group
   that owns it (and on a firewall, the effective rules).
2. **NAT is not in the count, and the cause is `UNKNOWN`.** The mapper parses `pre-rulebase/nat/rules/entry`; if no snapshot holds a
   NAT section the candidates are: the deployed build predates the parse (commit `f366c515`, 2026-10-18, so unlikely); the
   `rulebase/nat` elements are absent from the approved DG read (candidate-config vs running-config, or NAT held only in
   firewall-local config); or the NAT rules exist only at firewall level (`UNKNOWN`). The section-name count of section 6
   (`Pre NAT rules`/`Post NAT rules`/`Local NAT rules` present or not) separates the first from the others at no device cost.
3. **Firewall-local rules and NAT are not counted while a Panorama exists** (above). If the bank's tool counts locally configured
   rules on the managed firewalls, they are missing here by design.
4. **Built-in default rules** are not synthesised; Panorama stores only overridden ones. If the bank's tool counts the two
   built-ins per vsys or per device group, the difference is exactly those.
5. **Disabled rules** are included.

## 4. How the screens, CSV and CLI counted (before) and count now (after)

| Surface | Before | After (this lane) |
|---|---|---|
| Catalog `ruleCount` (`/api/v2/policy/devices`, `policies`) | every section, one number | unchanged field kept for code (zone-matrix summary, proposal digest read it); screens no longer show it. New fields `accessRuleCount`, `inlineLayerRuleCount` (part of access), `natRuleCount`, `otherRuleCount` (default, implicit, not evaluated), `inheritedAccessRuleCount`, `inheritedNatRuleCount` (Palo Alto parts taken from Shared or an ancestor) |
| Policy screen headline, container table, tree, picker | "N rules" (sum, mixed) | "N access rules (M in inline layers) · K NAT rules" (+ other, + inherited note); the container table has separate "Access rules" and "NAT rules" columns; a policy without counts by rulebase is `UNKNOWN`, never a mixed number |
| Rule page (`/policies/{id}`) | `total` = matching rules of all rulebases | `total` unchanged (matches); new `ruleCounts` = the whole policy by rulebase |
| Rules CSV | no rulebase marker | new column `Rulebase` (`ACCESS` / `NAT` / `OTHER`) right before the three schedule columns; no earlier column moved |
| Hygiene fleet summary `rules` and its CSV column | all sections, header `Rules` | value unchanged (the summary route's `rules` still sums every rulebase: a seeded-estate sweep pins it); the CSV header now says what it counts, `Rules (all rulebases)` |
| CLI (`policy`, `policy-show`, `policy-rules-csv`, `policy-hygiene-summary`) | prints the server's answer | same answer, therefore the same new fields and column |

Classification is by fixed mapper words only (`PolicySnapshot.rulebaseKind`): source `CP NAT rulebase`, `ASA NAT`, `FGT NAT`; the ASA and
FortiGate implicit and not-evaluated sources; for vendor `PAN` the Palo Alto section names. A Check Point section name is
user-controlled and is never read.

Not changed here (listed so they are not forgotten): the zone-matrix summary `rule_count` and the proposal evidence digest still read
the single total (a change would alter stored digests; the Zone matrix Coverage and Evaluate tabs no longer show `rule_count`: the policy
rows of the summary and policy-list answers carry `access_rule_count`, `nat_rule_count` and `other_rule_count` beside it, null when the
policy was not counted by rulebase, backlog child `zone_matrix_delivery__rule_counts_by_rulebase`); the Palo Alto "inherited" figure is a count of rules carried from another
scope, not a de-duplicated total (a de-duplicated Palo Alto total needs the owning scope of each rule: Shared once plus each group's
own rules).

## 5. What this lane fixed (no new command, no new call)

- (a) Counts are by rulebase on the catalog, rule page, screens, rules CSV and CLI (section 4). Tests:
  `PolicyRuleCountsTest`, `PolicyRuleCountsViewTest`, `PolicyQueryServiceTest` (catalog fields), `PolicyRulesCsvTest` (rulebase column), `PolicySnapshotVersionCacheSchemaTest`
  (per-rulebase SQL counting), `policyRuleCounts.test.ts`, `HeadlinesAndControlLink.test.tsx`.
- (b) Parse-scope gap inside an already-fetched response: **none found.** Check Point inline layers are mapped to any depth; Palo Alto
  NAT and overridden default rules are already parsed. No collector or mapper change was needed or made.

## 6. Counts-only checks for the orchestrator (read-only, no names, no device)

To be run inside `BEGIN; SET TRANSACTION READ ONLY; ... ROLLBACK;` on the latest snapshot per policy, reporting counts only:

1. Per vendor, rules by section kind: `select vendor, source, name, count(*) as sections, sum(jsonb_array_length(s->'rules')) as rules`
   over `policy_snapshot, jsonb_array_elements(snapshot->'sections') s`, grouped by `metadata->>'vendor'`, `s->>'source'` and
   (Palo Alto only) `s->>'name'`. Answers: are any `Pre NAT rules` / `Post NAT rules` / `Local NAT rules` / default sections present.
2. Palo Alto inheritance: the same, split by `s->>'source' = metadata->>'containerName'` (own) against not (inherited): own rules summed
   over 54 snapshots is the count of rules defined once per owning group; the remainder is the repetition.
3. Distinct rules: `count(distinct r->>'uuid')` over all rules of the latest snapshots, per vendor, against the sum. For Check Point
   the gap is the shared-layer repetition; for Palo Alto the gap is the inheritance repetition.
4. Disabled rules: `count(*) filter (where r->>'enabled' = 'false')` per vendor and kind.
5. Check Point: `count(*) filter (where s->>'name' = 'Inline layer unavailable')` (an inline layer referenced but not read).
6. Failures: policies whose `snapshot->'failures'` is non-empty (a package or device group that is not rule-complete).

## 7. Command-gate requests (NOT implemented; each needs a separate Product Owner approval)

None of these is needed to remove the mixed total, and none is requested until the PO says which rulebases the bank's tool counts.

| Id | Vendor | Call | Class | Frequency | Why |
|---|---|---|---|---|---|
| C-A | Check Point | `show-access-layers` (per domain, paged, `details-level full`) to read each layer's implicit-cleanup action | read-only | once per policy collection per domain (6 h cycle) | would let the screen say what the implicit cleanup rule of each layer does; whether the bank counts it as a rule is `UNKNOWN`; low value for a count |
| C-B | Check Point | `show-https-rulebase` and/or `show-threat-rulebase` per package (paged, same page checks as access) | read-only | once per package per collection | only if the bank's tool counts HTTPS-inspection or threat-prevention rules; today neither is collected; whether they are counted is `UNKNOWN` |
| C-C | Palo Alto | none for Panorama NAT: it is already inside the approved shared and device-group reads. If the section-name count (section 6, query 1) shows no NAT section while the Panorama configuration has NAT rules, the next step is a single approved parser measurement (PO amendment 2026-09-26) of whether `rulebase/nat` is present in that response, not a new call | read-only | one-off | find out why no NAT section exists |
| C-D | Palo Alto | none for firewall-local rules: the stored effective-running artefacts of the managed firewalls already hold them. Showing them beside Panorama's rules is a product decision (a new list in the screen), not a device command | none | n/a | the bank's tool may count rules configured locally on the firewalls |

## 8. Open items

- Section 6 counts are needed to turn the Palo Alto inheritance explanation from consistent-with to measured, and to find the NAT cause.
- A de-duplicated total (distinct rules per management server) is not shown anywhere yet; it would need the shared-layer identity on
  Check Point (the layer uid is not stored on the section) and the owning scope on Palo Alto (stored as the section source).
- **Update 2026-12-10 (backlog `policy_insights_p2__distinct_rule_count`):** the de-duplicated count is now shown. The rule's own stored id
  (`uuid` on the snapshot rule: the Check Point rule `uid`, the Palo Alto `uuid` attribute, both copied by the mapper) is compared by exact string
  equality inside one management server, vendor and rulebase kind; a rule without a stored id is counted apart and never merged. It is counted
  off the request path per set of snapshot versions and answered under `distinctRules` of the policy catalog; Check Point and Palo Alto only.
- **Update 2026-12-10 (backlog `policy_insights_p2__fleet_summary_access_nat_counts`):** the fleet summary Policy > Insights opens on now counts
  access and NAT rules apart. Each READY container row and the body carry `accessRules`, `inlineLayerRules`, `natRules`, `otherRules`,
  `inheritedAccessRules` and `inheritedNatRules` (from `PolicySnapshot.ruleCounts()`; a PENDING row carries none), `rules` stays as the
  all-rulebase number for code that needs one. The table shows "Access rules" and "NAT rules" (UNKNOWN for a row from an older service), the
  total row sums the READY rows, and the fleet CSV replaces "Rules (all rulebases)" by "Access rules", "Inline-layer access rules", "NAT rules"
  and "Other rules". The zone-matrix summary `rule_count` still counts every rulebase and is a separate item, not touched here.

## 9. Test record (HOST-A ui2-test, scoped runs; automated validation only)

`:platform-core`, `:cli`, `:architecture-tests`, `:persistence-policy`, `:service` tests, the PostgreSQL integration suite (816 tests,
including the Aiview policy sweep), vitest (5,050), `tsc` and the governance tests passed on the final tree. Nothing here is
`REAL_ENV_VALIDATED`: no device was contacted and no live database was read.
