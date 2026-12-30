# Rule writing settings: Panorama like Check Point

## Status

Delivery note, 2026-12-30. Not an authority. It closes the two leftovers reported in
`RULE_WRITING_NUMBERS_WARN_DELIVERY_NOTE_2026_12_29.md` (standing PO decision 2026-12-29: what holds for Check Point
holds for Palo Alto; numbers warn and never refuse).

## What changed

- The rule change settings screen shows "New rules a day" and "Most new rules in one job" for Panorama managers too, with
  the same fields, buttons and roles. Storage, route (`.../daily-rule-limit`), route roles and audit were already the same
  for both vendors; only the screen left Panorama out.
- A value that is not stored stays 200 a day and 3 per job. The job pages, approval, run start and the run log already
  read the stored value for both vendors.
- The ceilings of 10,000 a day and 100 per job are removed on both vendors (screen, controller, table).
- Migration `V497__rule_change_write_numbers_no_ceiling.sql` (number reserved for this lane): V474 and V475 held the
  ceilings as constraints.

## Technical limits that stay

| Limit | Why |
|---|---|
| a number is 1 or more | zero or a negative is not a number of rules |
| at most 2,147,483,647 | the `INTEGER` column |

No request line, gate row or job request changes. The Palo Alto real run stays switched off.
