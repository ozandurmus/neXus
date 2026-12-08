/**
 * Zone matrix Coverage tab: what a coverage item code means, in the operator's words (contract Amendment 2026-11-30,
 * A.2 and A.4; delivery step AFD-4).
 *
 * The stored summary carries the code only; each sentence restates the engine's own description of that code
 * (`ZoneMatrixEvaluator`, counts left out because the summary does not carry them). A coverage item is never a verdict:
 * every sentence says what is NOT evaluated or NOT read, so an item never reads as "fine". A code outside this list is
 * never reworded or replaced: the caller prints it as sent.
 */
export interface CoverageItemWords {
  /** What the item means as one sentence. */
  readonly sentence: string;
  /** The stored code, printed beside the sentence because operators quote it. */
  readonly code: string;
}

/** Cisco ASA, FortiGate and the codes every vendor can carry. Keys are the codes the engine can emit for these vendors. */
const SENTENCES: Readonly<Record<string, string>> = {
  SNAPSHOT_COLLECTION_INCOMPLETE:
    "The stored configuration has collection failures, so the policy is incomplete and never read as clean.",
  POLICY_NOT_COLLECTED:
    "No readable stored configuration exists for this policy, so it is not evaluated and sits outside every count.",
  VENDOR_NOT_EVALUATED_IN_PHASE:
    "Stored by an earlier release that did not read ASA or FortiGate policies; this result is not an evaluation.",
  ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED:
    "Traffic between ASA interfaces that no access list governs (the security-level default) is not evaluated, "
    + "so the policy is never read as having no violations.",
  ASA_ACL_NOT_ANALYSED:
    "Some ASA access lists are control-plane or used by a feature other than a transit access-group; they are not analysed.",
  ASA_ACL_NOT_BOUND:
    "Some ASA access lists are bound to no interface and used by no feature found; they are not analysed.",
  ASA_ACL_USE_UNKNOWN:
    "Some ASA access lists are named by a configuration line that is not read; their use is UNKNOWN, not \"unused\", and they are not analysed.",
  ASA_NAT_UNPARSED: "Some ASA NAT rules are not read; NAT is not analysed.",
  FGT_ZONE_INTRAZONE_ALLOW_NOT_EVALUATED:
    "Traffic between the member interfaces of a FortiGate zone that allows intrazone traffic is not evaluated; "
    + "a zone with no proven intrazone setting is undecided.",
  FGT_POLICY_TABLES_NOT_ANALYSED:
    "FortiGate entries in the other policy tables (local-in, proxy, NGFW policy-based, multicast, DoS and legacy) are not analysed.",
  FGT_NAT_NOT_ANALYSED: "FortiGate central SNAT rules are not analysed.",
  FGT_DEFAULT_SETTING_UNPROVEN:
    "Some FortiGate policies leave a setting absent with no cited default; they stay undecided and the policy stays "
    + "INCOMPLETE, never read as the default.",
};

/** The codes this list explains, in a stable order. */
export const KNOWN_COVERAGE_ITEM_CODES: readonly string[] = Object.keys(SENTENCES);

/** The sentence of a known code, or `null` when the code is outside the list (the caller prints it as sent). */
export function coverageItemWords(code: string): CoverageItemWords | null {
  if (!Object.prototype.hasOwnProperty.call(SENTENCES, code)) return null;
  return { sentence: SENTENCES[code], code };
}

/** The line shown for one coverage item: sentence with the code beside it, or the code as sent. */
export function coverageItemText(code: string): string {
  const words = coverageItemWords(code);
  return words === null ? code : `${words.sentence} (${words.code})`;
}
