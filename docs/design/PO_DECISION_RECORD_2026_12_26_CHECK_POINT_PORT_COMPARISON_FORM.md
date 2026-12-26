# PO Decision Record — 2026-12-26 — Check Point service ports written `>N` and `<N` are read as ranges

## Status

**RATIFIED -- PO APPROVED 2026-12-26** (chat). It narrows row A0-P2 of
`PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_13.md` and rule R2 / A0-2 of
`POLICY_HYGIENE_MODES_AND_RESOLUTION_DESIGN_2026_11_13.md` for this form only.

## Question and answer

The Product Owner was asked whether the Check Point form ">1023" may be read as "1024 and above", and "<" in the same way,
knowing that no official Check Point page defines it.

Answer (verbatim): "Evet, öyle oku" ("yes, read it so").

## Rule

For a Check Point TCP or UDP destination port, N within 0-65535: `>N` is N+1 to 65535 and `<N` is 0 to N-1. An empty
result (`>65535`, `<0`) is an invalid range. The code has one reading of a port expression (`PortExpression`). Screens and
exports keep showing the port as the manager stores it.

## Basis, not an official vendor definition

Neither source below is Check Point documentation:

- Tufin's document of predefined services gives the stock object `tcp-high-ports` (stored by Check Point as ">1023") as
  TCP 1024-65535: https://forum.tufin.com/support/kc/tos5/Content/ST2/USP/PredefinedServices.htm
- A user test on the Check Point community:
  https://community.checkpoint.com/t5/API-CLI-Discussion/Management-API-service-object-port-value-syntax-not-documented/td-p/109459

## Still unresolved

`>=`, `<=`, `!=`, a space between sign and number, a sign inside a range, a part with two numbers and a sign, SCTP, source
ports, and every other vendor.

## How to undo

Make `PortExpression.readsComparisons` return `false`, and raise the engine versions this change raised
(`PolicyInsightCounts.DEFINITION_VERSION`, `ZoneMatrixEvaluator.ENGINE_VERSION`, `CutoverAssessment.ENGINE_VERSION`).
