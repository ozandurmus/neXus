import type { CutoverCoverageItem, CutoverRule } from "../../../auth/adminApi";
import { PRODUCT_NAME } from "../../../brand/product";
import type { StateRole } from "../../../theme/tokens";
import { ruleLabelText } from "../ruleLabel";

/**
 * The fixed words of the Cutover impact screen (CUTOVER_IMPACT_UI_BRIEF_2026_11_14.md, ACI-1 and ACI-6). The browser
 * computes no verdict: it names the server's codes. No state is green and no label says the cutover is fine; the best
 * verdict is a neutral chip with the coverage list right under it.
 */

/** Words no label, chip or sentence of this screen may carry (ACI-1). Tests scan the rendered text for them. */
export const FORBIDDEN_WORDS = ["safe", "ready", "pass", "passed", "healthy", "symmetric"] as const;
export const FORBIDDEN_PATTERN = new RegExp(`\\b(${FORBIDDEN_WORDS.join("|")})\\b`, "i");

export const READINESS: Readonly<Record<string, { readonly tone: StateRole; readonly word: string }>> = {
  BLOCKERS_FOUND: { tone: "bad", word: "Blockers found" },
  NOT_DECIDED: { tone: "warn", word: "Not decided" },
  // The best verdict is neutral, never "ok": it speaks only of the flows that were evaluated.
  NO_BLOCKERS_IN_EVALUATED_FLOWS: { tone: "neutral", word: "No blockers in evaluated flows" },
  NO_EVIDENCE: { tone: "unknown", word: "No evidence" },
};
export const readinessOf = (code: string | null | undefined) => READINESS[code ?? ""] ?? { tone: "unknown" as StateRole, word: "UNKNOWN" };

export const DECISION: Readonly<Record<string, { readonly tone: StateRole; readonly word: string }>> = {
  WOULD_DROP: { tone: "bad", word: "Would drop" },
  NOT_DECIDED: { tone: "warn", word: "Not decided" },
  NOT_EVALUABLE: { tone: "unknown", word: "Not evaluable" },
  WOULD_ALLOW: { tone: "neutral", word: "Would allow" },
};
export const decisionOf = (code: string | null | undefined) => DECISION[code ?? ""] ?? { tone: "unknown" as StateRole, word: "UNKNOWN" };

export const TARGET_SOURCE: Readonly<Record<string, string>> = {
  PATH: "Target: computed path",
  OPERATOR_OVERRIDE: "Target: OPERATOR OVERRIDE",
};
export const targetSourceLabel = (source: string | null | undefined) => TARGET_SOURCE[source ?? ""] ?? "Target: UNKNOWN";

export const DIRECTION: Readonly<Record<string, string>> = { SEGMENT_TO_PEER: "Segment → peer", PEER_TO_SEGMENT: "Peer → segment" };
export const directionOf = (code: string | null | undefined) => DIRECTION[code ?? ""] ?? (code || "UNKNOWN");

export const STALE_REASON: Readonly<Record<string, string>> = {
  SEGMENT_CHANGED: "the segment was edited after this assessment",
  TARGET_POLICY_CHANGED: "a newer snapshot of the target policy is stored",
  OLD_POLICY_CHANGED: "a newer snapshot of the old-path policy is stored",
  POLICY_NOT_FOUND: "a policy this assessment cites is no longer stored",
  TOPOLOGY_CHANGED: "the topology the paths were computed on is no longer the one held",
};

const count = (item: CutoverCoverageItem) => (typeof item.count === "number" ? item.count.toLocaleString("en-US") : "UNKNOWN");
const stamp = (value: string | undefined) => (value && value.trim() ? value : "UNKNOWN");

/** The log rule column against the old-path policy: the server sends row counts and, when no old-path policy was given, `oldPath: false`. */
function logRuleComparisonText(item: CutoverCoverageItem): string {
  const fields = item as CutoverCoverageItem & { agreeRows?: number; disagreeRows?: number; unknownRows?: number; oldPath?: boolean };
  if (fields.oldPath === false) return "A log rule column was mapped but no old-path policy was given: nothing was compared.";
  const rows = (value: number | undefined) => (typeof value === "number" ? value.toLocaleString("en-US") : "UNKNOWN");
  return `Log rule column compared with the old-path policy: ${rows(fields.agreeRows)} rows agree, ${rows(fields.disagreeRows)} disagree, ${rows(fields.unknownRows)} cannot be compared. This assumes the export comes from the old-path firewall.`;
}

/** One sentence per coverage code; an unknown code is shown as the code itself, never dropped. */
export function coverageText(item: CutoverCoverageItem): string {
  switch (item.code) {
    case "LOG_PERIOD": return `Log period ${stamp(item.periodStart)} – ${stamp(item.periodEnd)}. Only flows logged in this period are assessed.`;
    case "LOGGING_COMPLETENESS_UNKNOWN": return "Whether every flow of the period was logged is unknown.";
    case "UNLOGGED_FLOWS_INVISIBLE": return "A flow that was never logged cannot be assessed and is not counted anywhere.";
    case "INSTALL_STATE_NOT_VERIFIED": return "The stored target policy is taken as the installed one; the install state is not verified.";
    case "NAT_NOT_EVALUATED": return "The target policy holds NAT rules. NAT is not evaluated, so a translated flow may match a different rule.";
    case "TARGET_NOT_EVALUABLE": return "No evaluable policy is stored for the target firewall (policy not collected for its vendor yet): every flow is not evaluable.";
    case "TARGET_SNAPSHOT_INCOMPLETE": return "The stored target policy snapshot is incomplete: some of its parts failed to collect.";
    case "ZONE_PAIR_MISSING": return "Target without both zones or interfaces (Palo Alto, Cisco ASA, FortiGate): every flow stays not decided.";
    case "IPV6_FLOWS_SET_ASIDE": return `${count(item)} IPv6 rows set aside; this step assesses IPv4 only.`;
    case "INVALID_ROWS": return `${count(item)} rows could not be read.`;
    case "OUT_OF_SCOPE_FLOWS": return `${count(item)} rows fall outside this segment's blocks and peers and were not assessed.`;
    case "NON_TCP_UDP_FLOWS": return `${count(item)} flows are neither TCP nor UDP and stay not decided.`;
    case "APPLICATIONS_NOT_EVALUATED": return `${count(item)} flows meet a rule with an application constraint, which is not evaluated.`;
    case "ASSESSMENT_INCOMPLETE": return `The assessment reached its time limit: ${count(item)} flows were not decided.`;
    case "ACTION_VALUES_UNRECOGNISED": return `${count(item)} rows carry an action value not read as a drop (read as a drop: block, blocked, denied, deny, drop, dropped, reject, rejected; read as an allow: accept, allow, allowed, permit).`;
    case "TARGET_FROM_OPERATOR_OVERRIDE": return "The target firewall was named by the operator (override); it was not computed from the path.";
    case "TARGET_FROM_ROUTED_PATH": return "Each flow's target firewall comes from its computed path over the held topology.";
    case "LOG_RULE_COMPARISON": return logRuleComparisonText(item);
    case "FABRIC_REDIRECT_NOT_MODELLED": return "The fabric redirect (contracts, service graph / PBR) is not modelled yet: paths are today's routed paths, not the redirected ones.";
    default: return item.code || "UNKNOWN";
  }
}

/**
 * The decision reasons that are bare codes (CutoverAssessment.java and the FortiGate lookup); every other reason is
 * already an English phrase from the policy lookup. The sentences repeat what the producing code and `coverageText` say.
 */
export const REASON_SENTENCE: Readonly<Record<string, string>> = {
  VENDOR_POLICY_NOT_COLLECTED: "No evaluable policy is stored for the target firewall (policy not collected for its vendor yet), so this flow cannot be assessed",
  VENDOR_POLICY_NOT_EVALUABLE: "A policy is stored for the target firewall, but the lookup does not evaluate policies of its vendor, so this flow cannot be assessed",
  ASSESSMENT_TIME_LIMIT: "The assessment reached its time limit before this flow was decided",
  FGT_VIP_PRIORITY_UNPROVEN: "VIP priority unproven: a later VIP policy may take precedence over an earlier ordinary rule",
  FGT_MATCH_VIP_UNPROVEN: "VIP destination match unproven: a deny rule with match-vip could match the mapped destination",
  FGT_VIP_EXTIP_MAPPED_AGREE: "VIP external and mapped address agree: the policy list gave the same verdict when a VIP destination was read as its external address and as its mapped address",
  INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE: "Decided with an assumption: an ACI fabric holding the source network has no route to the destination, so the path starts at the firewall",
  RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE: "Decided with an assumption: an ACI fabric holding the destination network has no route back to the source, so the reply starts at the firewall",
  FGT_VIP_EXTIP_MAPPED_UNPROVEN: "VIP external and mapped address differ: the policy list gave different verdicts when a VIP destination was read as its external address and as its mapped address, so none is proven",
};

/** A coded reason reads as its sentence with the token kept; any other reason is returned verbatim, an empty one as UNKNOWN. */
export function reasonWords(reason: string | null | undefined): { readonly sentence: string | null; readonly token: string; readonly text: string } {
  const token = reason && reason.trim() ? reason : "UNKNOWN";
  const sentence = Object.prototype.hasOwnProperty.call(REASON_SENTENCE, token) ? REASON_SENTENCE[token] : null;
  return { sentence, token, text: sentence === null ? token : `${sentence} (${token})` };
}

export const ruleText = (rule: CutoverRule | null | undefined) => {
  if (!rule) return "";
  const number = rule.number === null || rule.number === undefined || rule.number === "" ? "" : `#${rule.number}`;
  const text = ruleLabelText(rule.name, rule.comment);
  const label = number && text ? `${number} ${text}` : number || text;
  return `${label}${rule.action ? `${label ? " " : ""}(${rule.action})` : ""}`;
};

/** The flags of one flow, in words. CONDITIONAL_RULE carries its rule and the dropped constraints. */
export function flagText(flag: string, conditional?: CutoverRule | null, constraints?: readonly string[]): string {
  switch (flag) {
    case "ALREADY_DROPPED_TODAY": return "Already dropped today: the log records this flow as dropped on the current path.";
    case "CONDITIONAL_RULE": return `Rule ${ruleText(conditional) || "UNKNOWN"} could match only if ${constraints && constraints.length ? constraints.join(", ") : "its unevaluated constraints"} hold; not decided.`;
    case "OLD_PATH_ALLOWED": return "Old path: allowed.";
    case "OLD_PATH_DROPPED": return "Old path: dropped.";
    case "OLD_PATH_NOT_DECIDED": return "Old path: not decided.";
    // Count-free on purpose: the signature carries no counts, and the flow's own counts are served beside the flag.
    case "LOG_RULE_DISAGREES": return `The log records a different rule than the old-path policy picks for this flow (stale snapshot, NAT or a wrong old-path pick are possible); ${PRODUCT_NAME} does not decide which is right.`;
    default: return flag;
  }
}

/** The five result tabs, in the brief's order; each maps to a server query, never to a browser filter. */
export const RESULT_TABS = [
  { slug: "drop", label: "Would drop", kind: "FLOW", decision: "WOULD_DROP" },
  { slug: "open", label: "Not decided", kind: "FLOW", decision: "NOT_DECIDED" },
  { slug: "missing", label: "Missing rules", kind: "MISSING_RULE", decision: null },
  { slug: "allow", label: "Would allow", kind: "FLOW", decision: "WOULD_ALLOW" },
  { slug: "unevaluable", label: "Not evaluable", kind: "FLOW", decision: "NOT_EVALUABLE" },
] as const;
export type ResultTab = typeof RESULT_TABS[number];
export const resultTabOf = (slug: string | null) => RESULT_TABS.find((t) => t.slug === slug) ?? RESULT_TABS[0];
