# Root cause: PseudonymRegistryExhaustedException in the HOST-A integration run (2026-12-17)

Status: DRAFT (root-cause analysis; no masking semantics changed; options below need a Product Owner decision)

## Symptom

HOST-A integration run `ui2-test-run-f82b29d360ae` on `origin/main` (c27239c9f1) failed 1 of 944 tests with
`PseudonymRegistryExhaustedException`; the summary did not name the class. The same commit then passed three
further full integration runs on HOST-A (944 of 944 each: `ui2-test-run-f8b107aa145f`, `-bd6aa25a3fd2`,
`-97bd5f8b10d9`). The failure is therefore intermittent, not a deterministic ordering or content defect, and the
failing test could not be reproduced or named from a rerun.

## What was established

1. `JooqPseudonymRegistry.claim` (and the in-memory registry) throw only when every offered candidate is held by
   another raw key, or the list is empty. Reading the claim loop, the `taken` cache, the PK/UNIQUE conflict handling
   and the READ COMMITTED behaviour of `ON CONFLICT DO NOTHING` found no path that reports exhaustion while a
   candidate is free. `PseudonymRegistryPostgresOracleTest` keeps 60 raw keys per kind against a 72-name pool and
   a per-key fallback, so exhaustion is impossible there by construction.
2. No integration test mints anywhere near the capacity on its own: the registry is per fixture database, the
   estates seeded by the sweeps hold a handful of devices, and no loop in `integration-tests` creates hundreds of
   device, cluster or domain names.
3. The registry has a hard capacity per prefix and kind: `TopologyNamePseudonymizer.candidates(prefix, ...)` offers
   35 words x 9 digits = **315** names for each of `FW-`, `CLS-`, `DOM-` and `MD-` (V53 comment says the same).
   A 316th distinct raw key of one prefix has no name and the claim fails closed (PO decision 2026-11-30).
4. That capacity is reachable in production, not only in tests. Besides real device, cluster and domain names,
   these callers claim one name per distinct input value:
   - `GenericBodyMasker.maskHostnames` (aiview responses of types not listed in
     `PrivacyMaskingResponseBodyAdvice`): every distinct FQDN-shaped token of any text claims an `FW-` name via
     `maskDeviceName`. `looksLikeHost` also accepts any dotted token with three or more labels and a digit or
     hyphen, so dotted identifiers (event names, class names, metric names, file names) count as hosts.
   - `PrivacyMaskingResponseBodyAdvice` keys `domain`, `qname`, `sni` (Packet Analysis) and `PolicyPrivacy`'s
     `source` fallthrough, `containerName`, `scopeName` claim a `DOM-` name per distinct value.
   - `maskManagedDeviceName` claims an `MD-` name per manager-listed device.
   Capacity is per whole database lifetime, because registry rows are never deleted (V53: SELECT, INSERT only), so
   the count only grows.
5. An intermittent failure at low data volume is consistent with a count that sits near the limit and varies run
   to run (response bodies whose distinct FQDN-shaped tokens depend on random seed data or on how many audit/job
   rows earlier tests produced). This is a hypothesis; no run produced the failing test name, so it is **not
   confirmed** which test crossed the limit.

## What this change does

Only diagnosability, no masking semantics: the refusal message now carries two numbers, the candidates offered and
those held by other raw keys (`PSEUDONYM_REGISTRY_EXHAUSTED: no free pseudonym candidate for kind device
(candidates offered 315, held by other raw keys 315)`). Offered 0..few means a short or empty list (a caller bug);
offered equal to held with 315 means the name space of that prefix is full. The message still holds no raw key and
no candidate value. A unit test pins this. The next occurrence in a run summary tells which of the two it was.

## Options for the capacity limit (not implemented; each changes masking semantics)

A. **Keyed overflow candidate** (as `maskPolicyName` already does): append one keyed candidate such as
   `FW-<16 hex>` after the 315 words, so a 316th name never fails. Smallest change; the overflow names look
   different from the word names. Reverses the fail-closed answer of PO decision 2026-11-30 for the overflow only.
B. **Stop spending device names on free-text tokens**: let `GenericBodyMasker` use a keyed non-registry token
   (like `maskUnknownHost`) for FQDN-shaped tokens, and keep `FW-` names for real devices. Removes the main
   production growth path; changes what an operator sees for a hostname inside free text (no longer the same
   `FW-` name as the device row).
C. **Larger name space**: more dictionary words or digits (for example 35 words x 99). Raises the limit tenfold;
   changes the shape of every future pseudonym and needs a rekey decision for existing rows.
D. **Fail closed at the response, not the request**: catch the refusal in the advice and answer the gap token for
   that one value. Keeps the page working; hides a full registry unless it is also counted and alerted.

Recommendation: B first (it removes the growth that is not an identity), A as the backstop. Both need a Product
Owner decision because they touch the masking law (identity of a hostname inside free text, fail-closed answer).

## Open

- The failing test is not named. If the failure recurs, the new message shows offered/held counts; with
  offered = held = 315 the growth source is in item 4.
- A count of rows per kind and prefix in a long-lived registry (counts only, no values) would show how close
  production is to 315; that read goes through the product path, not an ad hoc query.

## Decision

The Product Owner chose B and A together on 2026-12-17:
[PO_DECISION_RECORD_2026_12_17_PSEUDONYM_CAPACITY.md](PO_DECISION_RECORD_2026_12_17_PSEUDONYM_CAPACITY.md).
