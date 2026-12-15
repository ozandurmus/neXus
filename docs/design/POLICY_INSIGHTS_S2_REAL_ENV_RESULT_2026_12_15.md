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
