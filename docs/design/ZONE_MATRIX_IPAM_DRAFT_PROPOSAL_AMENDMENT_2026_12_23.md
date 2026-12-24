# Zone matrix amendment (proposed) - a draft proposal of zone blocks from the IPAM network list

## Status

DRAFT - 2026-12-23. Not implementation authority. Nothing of this text is built. It becomes binding only when the Product
Owner approves it and `ZONE_MATRIX_CONTRACT.md` (FROZEN) records it as an amendment.

**Note 2026-12-24 (a later task).** The Product Owner's night task of 2026-12-23 asked for the proposal again and said to
leave out any step the frozen contract forbids. The engineering session of that task read the contract as not forbidding
it: nothing is written until a person with `zone_matrix_edit` adds a proposed zone to the draft through the ordinary zone
route, and four-eyes publishing is unchanged. The "Zones tab: Propose zones from IPAM" action was built on that reading.
The reading differs from the one below, and the difference is for the Product Owner to resolve; if the reading below
holds, the action is removed. The action also differs from the proposed text: it takes the IPAM zone value (a person's
value wins, P.1), it only creates zones that do not exist and never adds blocks to an existing one (P.3), and it compares
with the active version when there is no draft (P.2). This note amends no contract.

## Why an amendment is needed

The task of 2026-12-23 (point 4) asked for a Zone Matrix draft proposal from approved IPAM networks, unless the frozen
contract does not permit it. It does not:

- Section 2 defines a zone as blocks "defined by the bank in neXus"; section 6.2 item 6 asks for blocks "entered in the
  product by an authorized user". The contract has no import of blocks and section 10.1 has no such delivery step.
- The PO decision of 2026-11-13 places addresses by the bank's IP blocks only.
- `PO_DECISION_RECORD_2026_12_23_FIREWALL_AND_POLICY_LABELS.md` states that a label never places an address in a zone
  and that no label sets a zone, a role or a rule of the matrix. A proposal built from network labels would do that.

The IPAM network list (V425) therefore feeds label suggestions only. No zone, block or cell is written from it.

## Proposed amendment text

The following would be added to `ZONE_MATRIX_CONTRACT.md` after its last amendment.

### Amendment (date of approval): proposal of zone blocks from the IPAM network list

**P.1 Source.** A network of the IPAM list is eligible only when a person assigned its zone in Overwatch (the stored
person value, with who and when). The IPAM's own zone attribute alone, a label, an empty value, the unconfirmed value
(the base address of the class A private block), and a network marked disabled or missing from the last import are never eligible. A network nobody assigned
never enters a proposal.

**P.2 Proposal.** On request, Overwatch lists for each assigned zone name: the zone of the draft with the same name
(exact match; no case, punctuation or spelling equivalence) or "no such zone", the blocks collapsed to the smallest
equal set of CIDR blocks, the number of networks and of addresses behind it, and the blocks that already are in the
draft. Collapsing changes representation only: the set of addresses is the same before and after. A block that the draft
already holds in another zone is listed as a conflict and is not applied (section 3.2).

**P.3 Apply.** A person chooses zones of the proposal and applies them to the **draft**. Applying only adds blocks to a
zone, or creates a zone with those blocks and no role, description or statement. It never removes a block, never renames
or deletes a zone, never sets, changes or confirms a matrix cell, and never publishes. All bounds of section 3.1 apply;
a request over a bound is refused, never truncated. Publishing stays the four-eyes step of section 3.4, with its diff
and its loosening rationale.

**P.4 Rights.** Reading the proposal needs `zone_matrix_zones_read` (it shows blocks) and writes an audit row. Applying
needs `zone_matrix_edit`; the person who applied counts as an editor of the draft for four-eyes publishing.
`label_write` alone gives neither.

**P.5 Privacy and audit.** For replay_viewer the proposal is zone pseudonyms and counts only, with no block, and there is
no apply. Audit and log lines carry actor, time, revision ids, hashes and counts, never a zone name or block.

**P.6 Staleness.** The proposal states the date of the last IPAM import and of the oldest person assignment it uses.
A later import or assignment never changes the draft by itself.

**P.7 Acceptance (all `PLANNED`).** An unassigned, IPAM-only, disabled or missing network is absent from the proposal;
two adjacent blocks of one zone collapse to one with the same address set; a block held by another zone is reported and
not applied; apply leaves every cell and the published version unchanged; the applier cannot publish that revision;
replay_viewer receives no block.

## Questions for the Product Owner

1. Is a person's zone assignment (P.1) the right approval, or should the proposal also take the IPAM zone value after an
   explicit "approve the IPAM values" action?
2. Should the proposal create missing zones (P.3), or only add blocks to zones that already exist in the draft?
