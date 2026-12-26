# PO Decision Record — 2026-12-26 — Path start: a fabric without a route to the destination is not a start next to a firewall

## Status

**RATIFIED -- PO APPROVED 2026-12-26** (chat). It amends section 4 of `PATH_ANALYSIS_DESIGN.md` (FROZEN) for the
inferred ingress, for this one rule and no other.

## Question and answer

The Product Owner was asked whether, when the same source network is on a firewall and in an ACI fabric and the fabric
has no route at all to the destination, the path may start at the firewall, with the answer saying so.

Answer (verbatim): "Evet, ekle" ("yes, add it").

## Measured, 2026-12-26 (counts only, switch and fabric nodes switched on for the measurement)

200 of 200 compared pairs of one source network ended `AMBIGUOUS_INGRESS`: the source network is held by a virtual
firewall and by a bridge domain of a fabric whose store holds no route of any kind; all 21 sample walks from the fabric
ended `NO_ROUTE` at the first hop. No pair could be decided, whatever the firewall's own walk said.

## Rule

1. When the path start is inferred from the source network, a fabric VRF is set aside for that query when **all** hold:
   at least one other start candidate is a firewall, and the fabric's own first hop for the destination ends `NO_ROUTE`.
2. `NO_ROUTE` is the only word that counts. A learned route that is not read, routes that are not read, a routing class
   that was not read or placed, stale fabric evidence, a connected destination network, a redirect and any other stop
   keep the fabric as a candidate: unknown is not absence.
3. The remaining candidates follow the existing rules unchanged. When only fabrics hold the network, nothing is set
   aside. Switches are not touched. With a fabric that has a route nothing is chosen and the start stays ambiguous.
4. The answer says the assumption openly: an ingress status of its own, the set-aside fabric named (masked like any
   fabric hop) and a caveat. A decided verdict with the caveat is shown as decided with an assumption, never as plain.
5. The return path uses the same rule.

No setting is turned on and no device command is added or changed. With fabric nodes switched off nothing changes.
