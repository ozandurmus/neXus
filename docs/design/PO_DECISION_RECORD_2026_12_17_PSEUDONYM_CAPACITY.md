# PO decision record - 2026-12-17: pseudonym capacity (free-text hostnames and keyed overflow)

**Status: RATIFIED - PO DECISION (chat poll, 2026-12-17).** Replaces the fail-closed answer of the 2026-11-30 decision
(`PseudonymRegistryExhaustedException`) with a keyed overflow name, for the overflow only. Root cause:
[ROOT_CAUSE_PSEUDONYM_REGISTRY_EXHAUSTED_2026_12_17.md](ROOT_CAUSE_PSEUDONYM_REGISTRY_EXHAUSTED_2026_12_17.md)
(options A and B).

## 1. Why

Live fact (orchestrator, counts only, 2026-12-17): the registry kind `device`, prefix `FW-`, holds 315 rows -- every
word name of the prefix -- and has been full since 2026-11-18. Every new device, and every FQDN-shaped token in a
response body the masking advice does not list, therefore failed closed. The other prefixes held `CLS-` 91,
`DOM-` 124, `MD-` 30. The main growth path was free text: `GenericBodyMasker` claimed one `FW-` name for each
distinct hostname-shaped token, although such a token is not a device.

## 2. Poll

Answer chosen, verbatim label: **"Serbest metne ad verme + yedek ad"** (in English: "no names for free text + a
fallback name"). It selects options B and A of the root-cause document together.

## 3. Decisions

| # | Topic | Decision |
|---|---|---|
| B | Free-text hostnames | A hostname or FQDN found inside free text (`GenericBodyMasker`) keeps the pseudonym of an entity the product holds (a registered device, cluster, domain, virtual system or managed device, or a raw key the registry already holds a name for). Any other token gets a keyed non-registry token of the `maskUnknownHost` kind (`UNKNOWN-HOST-` + 6 hex, keyed by the token, case-insensitive like device names). It never claims a registry row. `FW-`, `CLS-`, `DOM-` and `MD-` names are kept for real entities. |
| A | Overflow | After the 315 word names of a prefix, the candidate list ends with one keyed overflow name, `<PREFIX>-` + 16 lower-case hex (the first 8 bytes of an HMAC of the registry raw key under the pseudonymizer key, built like the keyed fallback of `maskPolicyName`), for each of `FW-`, `CLS-`, `DOM-` and `MD-`. A new real entity never fails for want of a name. A cluster member of an overflow cluster reads `FW-<16 hex>-M<n>`. |
| R | Existing rows | The registry stays SELECT/INSERT only: no row is rekeyed or deleted. The word names keep their order and come first, so every name already handed out stays the same, including a name a free-text token claimed before this decision (it is read, never claimed again). |
| F | Fail closed | The registry still refuses a claim when every offered candidate is held by another raw key (`PSEUDONYM_REGISTRY_EXHAUSTED`, counts only, no raw value). With the overflow that needs a 64-bit HMAC collision. |

## 4. Not changed

- Field-keyed masking (`domain`, `qname`, `sni`, `PolicyPrivacy` containers, manager-listed devices) still claims
  `DOM-` / `MD-` names; with the overflow it can no longer fail. Moving `qname` / `sni` (Packet Analysis DNS names)
  to keyed tokens would be a separate decision.
- Pseudonym-shape recognizers outside the pseudonymizer (`sanitizer` `Patterns` / `EstateDictionary`,
  `DiagnosticText`, `FreeTextIdentityRules`, the frontend log aligner) know the word shape only; an overflow name in
  text they scan may be masked a second time (over-masking, never a leak).
- No migration, no device command, no AGENTS.md change: no test enforced a capacity rule there.

## 5. Enforcement

`ui2/service/src/test/java/com/securityexpert/nexus/ui2/service/privacy/PseudonymCapacityTest.java` (a 316th device,
cluster, domain and managed device get keyed overflow names; word names unchanged and first; an FQDN in free text
never claims a registry name; a registered device, cluster or domain in free text keeps its name; a name handed out
earlier stays) and `PrivacyMaskingUnmappedBodyTest`.
