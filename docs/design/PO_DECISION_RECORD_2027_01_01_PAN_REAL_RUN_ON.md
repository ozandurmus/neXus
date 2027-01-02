# Palo Alto rule writing: the real run is switched on

## Status

`RATIFIED -- PO 2027-01-01`. Amends `RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md` (FROZEN) and answers the open point of
`PO_DECISION_RECORD_2026_12_30_PAN_VALIDATION_WARNING_ASKS.md`. No request line, gate row, vendor switch, permission or
database migration changes.

## Decision

Product Owner, 2027-01-01, to the question whether writing real Palo Alto rules from the product, which was off, may be
opened with the validation of Panorama taken as enough: "hayır abi niye kapalı aç ... denedin ya bunu" ("no, why is it
off, open it ... you have tried it").

## What was measured

- The rehearsal of 2026-12-30 on the live product ended `DONE` / `REHEARSAL_NOT_PUBLISHED`. Every recorded fact is `YES`;
  `T10 VALIDATE_OK` is `WARNED_ACCEPTED`: a person read the warning of the validation job and chose Go on.
- Disable, enable, delete and create jobs over a list of rules ran with real commits on 2026-12-29.
- Not measured: a real run of a write job with its partial commit (P9) of new rules, and its take back. Both are proven
  against the simulated Panorama only. The first real one settles them.

## What changes

1. **The switch.** `PanRuleWriting.REAL_RUN_SWITCHED_ON` is true. The answers that said "not switched on" are gone from the
   screens.
2. **Warned and accepted opens the real run.** A rehearsal whose validation warning a person accepted counts like one with
   a clean validation, for that one fact and no other. The job page keeps saying which of the two it was and who accepted it.
3. **The real run asks again.** A validation warning in the real run waits for a person as the 2026-12-30 record says; an
   acceptance given in the rehearsal does not count for it. An error takes everything back.
4. **From the finished rehearsal.** The page of a finished rehearsal offers "Make the real run". It makes a new job of the
   same order with the partial commit (P9) added to its request lines; the rehearsal stays as it ended. The new job is
   approved like any other.
5. **Take back after the commit.** A committed write job can be taken back by a new approved job as section 5.3 of the
   request list says: P6, P7, then P9 once, and the same proofs. It sends P1, P2, P3, P4, P6 (only when the job wrote a
   description), P7 and P9, and nothing else. The new objects stay and are listed.

## What a take back leaves to a person

Before its first change a stop removes the lock and leaves nothing. After its first change and before its commit there is
no line to write a deleted rule again, so a stop there ends `UNCLEAR`, keeps the lock and waits for a person. A rule or
description that is not what the job wrote is left as it is and named.

## What stays

No push (`commit-all`) in any form. Every job is approved by a person on the screen with a credential reference. The vendor
switch and the permissions per target and account count as before. `ignore-warnings`, `ignore-errors` and `set-if-exists`
are never sent. Nothing is refused by a number.
