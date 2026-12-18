# Policy Insights — S2 real-environment run result (2026-12-15)

**Status: RESULT RECORD, PO accepted (2026-12-15).** Records the outcome of step S2 of
`docs/design/POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md` (FROZEN). Run sheet:
`docs/design/POLICY_INSIGHTS_REAL_ENV_REVIEW_CHECKLIST_2026_11_26.md` (DRAFT). Counts only; no names, identifiers or
addresses appear here.

**Acceptance.** The Product Owner (2026-12-15, in chat) accepted an independent cross-check against the customer's
Tufin SecureTrack (read-only API) in place of the firewall team's console review, and closed S2.

## Method

- Check Point rules joined by rule UID (case-insensitive hex per RFC 4122, braces stripped; representation-only
  normalization).
- Palo Alto rules joined by exact rule name (PAN-OS rule names are unique within a rulebase; Tufin exposes no PAN-OS rule
  uuid). Names duplicated inside one Overwatch package were excluded as AMBIGUOUS.
- Hashes were compared; no values left the host. Every Overwatch read used an aiview masked session.
- ASA and FortiGate: not compared (no shared identity).

## Coverage

| Vendor | Packages | Rules |
|---|---|---|
| Check Point | 44 of 45 matched | 63,154 of 68,749 matched |
| Palo Alto | 54 of 54 matched | 42,414 of 44,947 matched |

## Check Point shadow, five largest-gap packages (38,778 rules)

- Proven shadow (I1 + I3 PROVEN): Overwatch 1,842, Tufin 2,702, both 1,840.
- Tufin-only 862. All are Overwatch UNKNOWN with a closed reason: access-role/identity 351, time/content 303, earlier
  rule unsupported 171, service/port/dynamic 29; or I3 budget 258.
- 12 proven-shadowed rules carry hits: 9 stopped when the covering rule changed, 2 plausibly by an object change, 1 not
  traced. The Product Owner ruled that past hits do not affect shadowing.

## Hit counters

- Last-hit dates within 2 days: 383 of 411 (Check Point sample) and 13,584 of 14,738 (Palo Alto).
- 38 Check Point rules with no Overwatch hit in 90 days but a Tufin hit: 8 timing (hit after Overwatch collection), 13
  older Overwatch last hit, 17 zero Overwatch hits. These are source-side counter gaps; I10 stays INDICATED and S7
  counter samples remain the fix.

## Palo Alto single-rule shadow

- Overwatch 2,453, Tufin 3,329, both 2,275.
- 178 Overwatch-only: Tufin silent (two packages without a Tufin shadow list hold 165). Literal containment on Tufin's
  own fields confirms 55; 121 need object expansion; 1 ordering case is open.

## Open follow-ups

1. S7 counter samples (priority).
2. 121 Palo Alto object-expansion checks.
3. 1 Palo Alto ordering case.

## S2 follow-ups 2 and 3 (2026-12-18)

### Measurement (orchestrator, 2026-12-18, counts only)

Of 151 Palo Alto rules that Overwatch grades I1 PROVEN shadowed and Tufin does not, Tufin's own fields with full object
expansion (addresses to IP intervals, service groups to ports, zones, applications, users, URL categories) confirm
containment for 121. 27 are not evaluable on Tufin's side: 16 application-default service, 8 object not served by
Tufin, 3 covering rule absent in Tufin. 3 are NOT contained. All 3 are in one package; Tufin's failing dimensions are
destination and service (case A) and source, destination and service (cases B and C). The Tufin join is by exact
rule-name hash within the best-matching Panorama device (S2 method). The ids below are Overwatch's own opaque record
ids (no device, rule-name or address value); this section is the only place this record carries any.

| Case | Policy / subject rule / covering rule (opaque) | Tufin failing dimensions |
|---|---|---|
| A | e9ad59ee-2ce6-3efd-a82d-8e4f0c9a205a / 8c35c442-eb12-397a-a88b-788e4baa8b0e / 291eeb02-a3a0-3c86-b608-9a46aa16cc97 | dst_network, service |
| B | e9ad59ee-2ce6-3efd-a82d-8e4f0c9a205a / 79d0dba4-9063-3376-bf8b-a8e0a5abb142 / 2afa2198-5722-38e5-bdda-4c3a7c55b40f | src_network, dst_network, service |
| C | e9ad59ee-2ce6-3efd-a82d-8e4f0c9a205a / 0a1d8475-5a32-32b9-91ac-474687455de9 / 2b9981b6-6511-370c-9c82-2720dd0ed5c6 | src_network, dst_network, service |

### Engine path (source and tests, 2026-12-18)

What a PROVEN REDUNDANT verdict on a Palo Alto rule rests on (`PolicyHygiene`, `PolicyNormalization`,
`PanoramaPolicyMapper`):

- **Selectors compared.** Source, destination, service and application, each resolved to merged ranges or opaque
  tokens, plus the from/to zone placement (exact key, or a Palo Alto zone superset). Containment is exact on every
  dimension (`PolicyNormalization.holds`). A rule with a source-user or URL category other than any, a schedule, a
  Panorama target narrower than the whole group, an unknown enabled state, a non-terminal action, or any unresolved,
  dynamic, IPv6, FQDN or ambiguous object is never a full match, so it can neither be proven shadowed nor cover.
  Negated address cells resolve to their complement (IPv4 outside the cell plus all IPv6).
- **Object scope.** A package is one device group: Shared, then each ancestor top-down, then the group itself. A
  sibling's or a descendant's objects are never visible. The precedence setting is not collected, so every object whose
  definitions in that chain disagree is UNKNOWN (`mapUnverifiedPrecedence`; the stored-inventory rebuild in
  `PanSnapshotHydrator` uses the same two-order rule) and the rule naming it is never proven.
- **Order.** Security sections are Shared pre, ancestor pre top-down, group pre, group post, ancestor post bottom-up,
  Shared post; the shadowing scope is only joined across sections whose opaque ids prove that phase order, and the
  covering rule is the earliest enabled full match that contains the subject.

No defect was found on any of these three questions. `PolicyHygienePanHierarchyCoverTest` (new, synthetic) pins them
end to end over a mapped Panorama hierarchy: the inherited cover is the parent's rule and never another device group's rule of the
same name, an object whose chain definitions disagree leaves the subject UNKNOWN, and a parent post-rule follows every
child pre-rule.

### Per-case verdicts

| Case | Verdict | Why |
|---|---|---|
| A | NOT_EVALUABLE | This lane has no read path to the stored snapshot (tests run only in HOST-A's ui2-test namespace, which holds no customer snapshot); the code path shows no engine defect. |
| B | NOT_EVALUABLE | As A. |
| C | NOT_EVALUABLE | As A. |

The leading explanation, unproven: the comparison side. Zones, applications, users and URL categories pass in all
three cases while the address and service dimensions fail, which fits a rule-name join that lands on a rule of the same
name in another device group (Panorama keeps rule names unique within one device-group chain, not across sibling groups)
or on the same rule seen through a Tufin device whose object values differ. The checks that decide each case, all
booleans or counts through an aiview session: (1) whether subject and covering rule sit in the package's own group,
an ancestor or Shared, and pre or post; (2) whether the Tufin device the join chose is the package's own device group;
(3) how many device groups of the same Panorama hold a rule of each name; (4) whether either rule has a negated source or
destination cell (Overwatch reads the complement; a literal expansion of Tufin's fields does not); (5) whether either
service names a source port or the built-in service-http / service-https (Overwatch reads tcp 80,8080 and tcp 443). A
case becomes ENGINE_CORRECT when (2) or (3) shows the join left the package's chain, and ENGINE_WRONG only if, inside the
package's own chain and with no negation, Overwatch's resolved destination or service does not contain the subject's.

### Ordering case (follow-up 3)

This record names the open Palo Alto ordering case by count only ("1 ordering case is open"); no opaque id of it was
recorded here or elsewhere in the repository, so it cannot be re-checked from the repository. It needs its opaque
policy and rule ids from the measurement host before the order check above (1) can be run on it.

### Open follow-ups after 2026-12-18

1. S7 counter samples (priority, unchanged).
2. Run checks (1) to (5) above for cases A to C and for the ordering case, and classify each.
