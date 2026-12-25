# PO decision record - 2026-12-25: ACI contract evaluation rules and one count measurement

**Status: RATIFIED - PO DECISION (chat, 2026-12-25).** It amends
`PATH_ANALYSIS_DESIGN_AMENDMENT_2026_12_25_ACI_CONTRACTS.md` (its status and sections listed below).

## PO answer (verbatim)

Question: it listed the amendment's rules and the 14 class names. Answer: "yes, go on".

## 1. Approved

- The rules of the amendment's section 9, rows 1, 3, 4 and 5, as recommended: an unread construct that could change the
  answer gives "unknown"; candidate groups that answer differently give "unknown" with the list; a fabric "blocked" or
  "partly" does not change the path verdict at first; no endpoint read now.
- **One** measurement run of the 14 count requests of section 7 B on the one registered APIC cluster. Each literal is
  `GET /api/class/<class>.json?rsp-subtree-include=count`, `<class>` being, in this order:
  `fvRsProtBy`, `fvRsConsIf`, `vzRsAnyToConsIf`, `fvRsSecInherited`, `fvRsIntraEpg`, `vzProvLbl`, `vzConsLbl`,
  `vzProvSubjLbl`, `vzConsSubjLbl`, `vzProvCtrctLbl`, `vzConsCtrctLbl`, `vzException`, `fvESg`, `l2extInstP`.
  They run as `apic_command_measurement` rows: `fvESg` is A15 (V410), the other 13 are C1 to C13 (V448),
  `MEASUREMENT_ONLY`. Run setting: `UI2_APIC_MEASURE_ALLOWED` = `A0a,A15,C1,...,C13,A0b`; empty again after the run.

## 2. Kept per count

Outcome, HTTP status, elapsed time, whether the answer is the count shape, and the number; also the size bucket, total
count, class names and secret-shape booleans of the A15 gate terms. No raw answer. Any other shape is "shape not known",
never 0.

## 3. Not approved

- Count reads as part of the regular APIC read (section 9 row 2, "then with every regular read").
- Any detail read of section 7 C.
- Any endpoint read (section 7 D).
- A second measurement run, or any other device request.

The measurement may be started from the masked session, as already allowed by
`PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS.md`.
