/**
 * Policy, changes, rule usage, zone matrix, cutover and trace: this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import { call, csrfToken, fetchWithTimeout, maskingEpoch, noteMasking, type ApiError } from "../../auth/apiClient";
import type { CleanupRunStages } from "../../contracts/cleanupStageRead";

/** Secondary field: the recorded serial of an enrolled Palo Alto firewall shown by its hostname. */
export interface PolicyTarget { deviceId: string; name: string; context: string; syncStatus: string; serial?: string }

/** A Panorama target selector (a firewall serial) resolved against the inventory; `name` is the hostname when enrolled. */
export interface PolicyFirewallRef { serial: string; deviceId: string; name: string; enrolled: boolean }

export interface PolicyMetadata {
  id: string; sourceId: string; sourceName: string; vendor: string; containerId: string;
  containerName: string; name: string; collectedAt: string; artefactRef: string; targets: PolicyTarget[];
  /** How the stored objects were completed from the Check Point object inventory; `tooOld*` only when an inventory too old to use left contents missing. */
  inventoryProvenance?: { resolvedObjects: number; oldestCollectedAt: string | null; tooOldMissing?: number; tooOldCollectedAt?: string | null } | null;
  /** Every rule of every rulebase together: for code only, never shown (rule counts are by rulebase, PO 2026-12-09). */
  ruleCount?: number;
  /** Whether the manager still delivers the stored policy; absent for a firewall's own configuration. The note is set only for NOT_DELIVERED. */
  delivery?: "DELIVERED" | "NOT_DELIVERED" | "NOT_KNOWN"; notDeliveredSince?: string; deliveryNote?: string;
  /** The oldest first hit over every rule of this policy's stored snapshot (ISO): its counters hold nothing older. Absent when no rule carries one. */
  oldestFirstHit?: string;
  /** The rules by rulebase, as stored: access/security (inline layers included), of which in inline layers, NAT, other (default, implicit, not evaluated), and the parts of access and NAT (apart) a Palo Alto device group inherits from Shared or an ancestor. Absent when not counted. */
  accessRuleCount?: number; inlineLayerRuleCount?: number; natRuleCount?: number; otherRuleCount?: number; inheritedAccessRuleCount?: number; inheritedNatRuleCount?: number;
}

/**
 * Distinct rules per management server and rulebase (`distinctRules` of the catalog answer): the rules themselves, where the per-policy
 * counts add a rule once per package. `distinct` counts rules by their own stored id; `withoutRuleId` rules have none and are never merged.
 * `state` is COUNTED, NOT_COUNTED_YET or UNKNOWN (with a closed `reason`); an entry whose counts disagree is UNKNOWN and carries no counts.
 */
export interface PolicyDistinctRuleEntry {
  sourceId: string; vendor: string; rulebase: "ACCESS" | "NAT" | "OTHER"; state: "COUNTED" | "NOT_COUNTED_YET" | "UNKNOWN"; reason: string | null;
  distinct: number | null; stored: number | null; withoutRuleId: number | null;
}
export interface PolicyDistinctRules {
  state: "COUNTED" | "NOT_COUNTED_YET" | "UNKNOWN"; reason: string | null;
  /** When the counting pass ran: the age of the evidence. `stale` = the snapshots changed since; `lastPassFailed` = the latest recount failed. */
  countedAt: string | null; stale: boolean; lastPassFailed: boolean; sources: PolicyDistinctRuleEntry[];
}

export interface PolicySchedule {
  kind: "one-time" | "recurring" | "unknown"; start: string | null; end: string | null;
  windows: { days: number[]; monthDays: number[]; months?: number[]; start: string; end: string }[];
  timezone: string; timezoneKnown: boolean;
}

export interface PolicyRevision {
  revision: number; ruleId: string; identityFallback: boolean; changeType: "added" | "removed" | "modified";
  collectedAt: string; changedOn: string | null; changedBy: string | null;
  changes: { field: string; before: unknown; after: unknown }[];
  targetDevices?: PolicyFirewallRef[];
}

export const getPolicyHistory = (id: string, rule = "", page = 0) => call<{ revisions: PolicyRevision[]; page: number }>(
  `/api/v2/policy/policies/${encodeURIComponent(id)}/history?rule=${encodeURIComponent(rule)}&page=${page}`, "GET");

export interface PolicyObject {
  id: string; name: string; type: string; status: string; members?: string[]; values?: string[]; children?: PolicyObject[]; schedule?: PolicySchedule | null;
}

export interface PolicyCell { refs: string[]; negated: boolean }

export interface PolicyHitCounts {
  hits: number | null; firstHit: string | null; lastHit: string | null; source: "device" | "mds";
  collectedAt: string; level?: string | null;
  firewalls: { deviceId: string; context: string; hits: number | null; firstHit: string | null; lastHit: string | null;
    createdAt: string | null; modifiedAt: string | null; collectedAt: string;
    /** Set when the rule is listed firewall by firewall at read time; `viaGroup` is the child device group it runs through. */
    name?: string | null; viaGroup?: string | null }[];
  /** Palo Alto only: the rule is enabled in Panorama and no firewall that answered the counter read lists it. */
  counterState?: "NOT_ON_FIREWALL" | null;
  /** Device groups that run the rule and have no stored hit counts for it. */
  missingGroups?: string[];
}

export interface PolicyHygieneFinding { findingClass: string; severity: "HIGH" | "MEDIUM" | "LOW"; evidence: string }

export interface PolicyHygieneAssessment {
  shadowStatus: "UNKNOWN" | "NOT_SHADOWED" | "REDUNDANT" | "CONFLICT"; shadowReason: string | null; coveringRuleId: string | null;
  /** For "earlier rule has unsupported constraints": the earliest earlier rule that kept this one from being proven, with its number. Absent from an older service. */
  blockingRuleId?: string | null; blockingRuleNumber?: number | null;
  findings: PolicyHygieneFinding[]; permissiveness: NonNullable<PolicyRule["permissiveness"]>;
  timeStatus: string; expiring: boolean; counterWindow: string; hitSource: string; hitsCollectedAt: string | null;
}

/** Policy-wide analysis coverage, two separate questions: what the shadow analysis decided, and which rules carry hit counters at all. */
export interface PolicyHygieneCoverage { rules: number; shadowProven: number; shadowUnknown: number; hitsCollected: number; hitsMissing: number }

export interface PolicyHygienePage {
  rows: { ruleId: string; number: number; name: string; sectionId: string; findings: PolicyHygieneFinding[]; hygiene: PolicyHygieneAssessment;
    /** Only on a row of class `expired` or whose time status is unknown: the rule's stored schedules and one state per schedule, judged at `schedulesAsOf`. Absent from an older service and from every other row. */
    schedules?: PolicySchedule[]; scheduleStates?: PolicyScheduleState[] }[];
  counts: Record<string, number>; total: number; page: number; pageSize: number; budgetReached: boolean; days: number;
  /** The one instant the rows' `scheduleStates` were evaluated at (ISO); absent from an older service. */
  schedulesAsOf?: string;
  /** The expiring horizon (days) the `expired` class and the `expiring` flags were computed with; absent from an older service (14 then). */
  expiringHorizonDays?: number;
  /** Absent from an older service; the tab then says the coverage is UNKNOWN rather than deriving it from a page. */
  coverage?: PolicyHygieneCoverage;
  /** Every `unknown` evidence string counted over the whole policy (rules carrying it), most frequent first. */
  unknownReasons?: { evidence: string; rules: number }[];
  /** Policy-wide: how many distinct earlier rules keep others from being proven, and the five that block the most (ids, numbers, counts). Absent from an older service. */
  blockers?: { distinct: number; top: { ruleId: string; number: number; blocks: number }[];
    split?: { class: string; cell: string; status: string; type: string; nativeType: string; partialPrior: boolean | "UNKNOWN"; blockers: number; blockedRules: number }[] };
}

/** Policy Insights phase P1 (POLICY_INSIGHTS_DESIGN_2026_11_24.md): the closed vocabularies the service sends. */
export type InsightType = "I1" | "I2" | "I3" | "I4" | "I5" | "I6" | "I7" | "I8" | "I9" | "I10" | "I11" | "I12" | "I13" | "I14";

export type InsightGrade = "PROVEN" | "SUPPORTED" | "INDICATED" | "NOT_ESTABLISHED" | "NOT_EVALUABLE";

export type InsightNeeds = "NONE" | "TRAFFIC_LOGS" | "COUNTER_SAMPLES" | "NEW_COLLECTION" | "VENDOR_REPORT" | "NOT_RESOLVABLE";

export interface InsightRuleRef { ruleId: string; number: number; name: string; insightRole: "subject" | "covering" | "overlapping" | "promoteAbove" | "crossed" | "merged" | "UNKNOWN" }

export type RecertificationState =
  | "CERTIFIED"
  | "DUE"
  | "OVERDUE"
  | "INVALIDATED"
  | "REMOVAL_REQUESTED"
  | "MODIFICATION_REQUESTED"
  | "CHANGED_REVIEW_PENDING"
  | "CHANGE_OVERDUE"
  | "NEVER_REVIEWED"
  | "UNKNOWN";

export interface RecertificationRuleBadge {
  readonly recertificationState: RecertificationState | string;
  readonly recertificationReason?: string | null;
  readonly attributionState?: string | null;
  readonly actorName?: string | null;
  readonly actorReason?: string | null;
}

export interface RecertificationSeamInfo {
  readonly available: boolean;
}

export interface PolicyInsight {
  /** Broad scope rows only (I6, I13, I14): the subject rule's action in the vendor's own word and its class. */
  readonly action?: string;
  readonly actionClass?: "ALLOW" | "DENY" | "OTHER";
  insightId: string; insightType: InsightType; evidenceGrade: InsightGrade; insightScope: "package" | "domain";
  rules: InsightRuleRef[]; objectIds: string[];
  raiseTo: { evidenceGrade: InsightGrade; insightNeeds: InsightNeeds };
  insightCaveats: string[]; evidence: string[];
  recertificationBadge?: RecertificationRuleBadge | null;
  /**
   * I10: the counter evidence (hits, first/last hit, source, collection time, window); I11/I12: counts; I3: coveringRules
   * and coverAction (SAME | DIFFERENT | INLINE_LAYER), or unionReason when the work budget ran out; I4: overlappingRules and
   * moreOverlapping (the overlapping rules listed are capped at 10) and overlapDimensions (per listed rule, a closed per-dimension summary; absent when not computed), or partialReason when the work budget ran out; I7:
   * reorderResult (SAFE | SAFE_INSPECTION_CHANGES), equivalence (EQUIVALENT | CHANGES | NOT_PROVEN), crossedRules,
   * moreCrossed, decidingRules, changedRules, changedBoxes and crossedProof (per rule: ruleId, crossedReason, inspectionChanges),
   * or reorderReason when the work budget ran out.
   */
  /** Scalars and string lists. An I14 also carries per-cell objects (`cells`) and the proposal map (`narrowTo`); read them only through `observedNarrowerCells` / `observedNarrowerEntries`. */
  counter: Record<string, string | number | boolean | string[] | null>;
}
/** I4: how one listed overlapping earlier rule lies against the rule, per cell (source, destination, service, application): the three lists are closed words. */
export interface InsightOverlapDimensions { ruleId: string; overlapWhole: string[]; overlapPart: string[]; overlapUnknown: string[] }

export interface PolicyInsightWaiting {
  blockingRuleId: string | null;
  blockingRuleNumber: number | null;
  shadowReason: string;
  reasonClass: "LOGS" | "COLLECTION" | "NOT_RESOLVABLE";
  rules: number;
}

/** I7: why one rule the promote crosses (or the broad rule itself) is harmless, and whether its profile or log setting differs. */
export interface InsightCrossedProof { ruleId: string; crossedReason: "disjoint" | "same verdict effect" | "UNKNOWN"; inspectionChanges: boolean }

export interface PolicyInsightCounts {
  rules: number; decided: number; upToWithLogs: number; logResolvable: number; collectionResolvable: number; notResolvable: number;
  notReadable?: number; waiting?: number;
  notDecidable: { shadowReason: string; reasonClass: "LOGS" | "COLLECTION" | "NOT_RESOLVABLE"; rules: number }[];
  waitingRules?: PolicyInsightWaiting[];
  hitsCollected: number; hitsMissing: number; disabledRules: number; outsideSecurityRules: number;
}

export interface PolicyInsightNotEvaluable {
  insightType: InsightType; evidenceGrade: "NOT_EVALUABLE"; evidence: string[]; rules: number | null;
  /** Palo Alto I11: the number of objects this reason applies to (a reason that covers some objects, not the whole package). Absent otherwise. */
  objects?: number;
  raiseTo: { evidenceGrade: InsightGrade; insightNeeds: string };
}
/** One chain scope of a Palo Alto package's I11/I12 counts: what it defines and how many of those are referenced, INDICATED, not evaluable or in a duplicate set. */
export interface PolicyPanObjectsScope {
  scopeRef: string; scopeKind: "SHARED" | "DEVICE_GROUP" | "UNKNOWN"; scopeName: string | null; depth: number; collectedAt: string | null;
  objects: number; referenced: number; indicated: number; notEvaluable: number; duplicateSets: number;
}
/** What the Palo Alto object counts count (fixed sentence), per chain scope, and the age of the oldest evidence used. */
export interface PolicyPanObjects { countsNote: string; scopes: PolicyPanObjectsScope[]; oldestCollectedAt: string | null }
export interface PolicyInsightsPage {
  vendor: string;
  /** False for a package whose vendor has no insights (neither Check Point nor Palo Alto): that is not "nothing found". */
  supported: boolean;
  /** Types or passes the service could not evaluate for this package, each with its reason: never a zero (design 3.1). `rules` null means the whole package. Absent from an older service. */
  notEvaluable?: PolicyInsightNotEvaluable[];
  /** Palo Alto only, and only when the chain's object inventory is RESOLVED: what I11 and I12 count, per scope, with the evidence age. Absent otherwise. */
  panObjects?: PolicyPanObjects;
  insights?: PolicyInsight[]; counts?: PolicyInsightCounts;
  /** The expiring horizon (days, 1 to 90) the page was analysed with; absent from an older service. */
  expiringHorizonDays?: number;
  byType?: Record<string, number>; byGrade?: Record<string, number>;
  /** Phase P2a: the I3 union-cover pass in numbers. Absent from an older service. */
  unionCover?: { evaluated: number; covered: number; notProven: number; notEvaluable: { unionReason: string; rules: number }[] };
  /** Phase P2b: the I4 partial-shadow pass in numbers. Absent from an older service. */
  partialShadow?: { evaluated: number; partial: number; differentAction: number; notProven: number; notEvaluable: { partialReason: string; rules: number }[] };
  /** Phase P2c-2a: the I5 adjacent-merge pass in numbers. Absent from an older service. */
  merge?: { evaluated: number; candidates: number; alreadyShadowed: number; differsInSeveralCells: number;
    differentEffect: number; differentInstallOn: number; anchorBlocked: number; notProven: number;
    /** Narrow rules directly above the wide rule that contains them: shown, never merged. Absent from an older service. */
    narrowAboveWide?: number;
    notEvaluable: { mergeReason: string; rules: number }[] };
  /** Phase P2c-1: the I7 safe-reorder pass in numbers (one move per I4 rule). Absent from an older service. */
  safeReorder?: { evaluated: number; safe: number; safeInspectionChanges: number; unsafeDifferentEffect: number; anchorBlocked: number; crossesSection: number;
    notProven: number; notEvaluable: { reorderReason: string; rules: number }[] };
  total?: number; page?: number; pageSize?: number; days?: number; collectedAt?: string; complete?: boolean;
  /** {@link PolicyMetadata.oldestFirstHit} of the package. */
  oldestFirstHit?: string;
  /** The instant the I9 schedule states of this page were evaluated at (ISO, UTC); null or absent when the service does not know it. */
  schedulesAsOf?: string | null;
  recertification?: RecertificationSeamInfo;
  /**
   * Cleanup step 1: enabled timed rules that are neither ended, expiring nor unknown (`scheduleSubKind` BOUNDED or OPEN_ENDED_RECURRING), listed
   * read-only beside the I9 findings. Never findings, never part of `byType`; absent from an older service.
   */
  timedInventory?: PolicyInsight[];
  /** Cleanup Q19: the Unused observation gate in numbers; null when no history store answered, absent from an older service. */
  unusedObservation?: PolicyUnusedObservation | null;
  /** The floor of the Unused window in days (90); absent from an older service. */
  minimumUnusedDays?: number;
}
/** The Unused gate's rule counts: offered (and by what proof), held back as under observation, held back as unproven. */
export interface PolicyUnusedObservation {
  requiredDays: number; packageObservedDays: number | null; packageObservationStart: string | null;
  offered: number; underObservation: number; unproven: number; readable: boolean;
  /** Absent from an older service. */
  offeredByLastHit?: number; offeredByVendorDate?: number; offeredByObservation?: number;
}

/** One involved rule's newest recorded change (Policy Insights S9), or the closed reason there is none. Closed words; no rule text. */
export type InsightChangeTraceRuleState = "CHANGE_RECORDED" | "NO_CHANGE_SINCE_FIRST_COLLECTION" | "NO_HISTORY" | "ID_NOT_COMPARABLE";
export interface InsightChangeTraceRule {
  ruleId: string; ruleTraceState: InsightChangeTraceRuleState;
  changeType?: "added" | "modified" | "removed" | "UNKNOWN"; changedAt?: string | null; changedAtBasis?: ChangedAtBasis; changedFields?: string[];
  actorName?: string | null; attributionState?: AttributionState; actorReason?: string | null;
  /** NO_CHANGE_SINCE_FIRST_COLLECTION: when the rule's history starts. */
  firstCollectionAt?: string | null;
}
/** `traceState` UNKNOWN: the history could not be read; the list is then empty and says nothing. `moreRules`: rules beyond the 20 traced. */
export interface InsightChangeTrace { traceState: "READ" | "UNKNOWN"; rules: InsightChangeTraceRule[]; moreRules: number }

export interface PolicyInsightDetail {
  insight: PolicyInsight; rules: PolicyRuleDetail["rule"][]; objects: { id: string; uid: string; name: string; type: string; values?: string[]; members?: string[]; memberCount?: number; ruleCount?: number; groupCount?: number }[];
  /** The objects the involved rules' cells and reference extras name (id, name, type, status), for the cell-by-cell comparison. Absent from an older service. */
  ruleObjects?: PolicyObject[];
  days: number; collectedAt?: string; complete?: boolean;
  /** {@link PolicyMetadata.oldestFirstHit} of the package. */
  oldestFirstHit?: string;
  /** The instant the I9 schedule state of this insight was evaluated at (ISO, UTC); null or absent when the service does not know it. */
  schedulesAsOf?: string | null;
  recertification?: RecertificationSeamInfo;
  /** The newest recorded change of each involved rule, from the stored rule history. Absent from an older service. */
  changeTrace?: InsightChangeTrace;
}

export const getPolicyInsights = (id: string, page = 0, type = "", grade = "", days = 90) =>
  call<PolicyInsightsPage>(`/api/v2/policy/policies/${encodeURIComponent(id)}/insights?page=${page}&${new URLSearchParams({ type, grade, days: String(days) })}`, "GET");

/** The insight list for the type / grade filter as one CSV file (no paging); the same error shape as `call`, so a 503 POLICY_BUSY reads as a wait. */
export async function downloadPolicyInsights(id: string, type: string, grade: string, days: number) {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/insights.csv?${new URLSearchParams({ type, grade, days: String(days) })}`, { credentials: "include" });
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Insights export failed" })) } satisfies ApiError;
  return response.blob();
}

export type RiskyList = "ANY_SOURCE" | "ANY_DESTINATION" | "ANY_SERVICE" | "ANY_ALL" | "BROAD_ACCESS" | "HIGH_RISK_SERVICE";
export type RiskyState = "MEMBERS" | "NOT_EVALUABLE";
/** One rule of a risky-rules list; `source-user` carries the stored user or group criteria of every vendor. */
export interface RiskyRuleRow {
  ruleId: string; number: number; name: string; sectionName?: string;
  source: PolicyCell; destination: PolicyCell; service: PolicyCell; application: PolicyCell;
  "source-user": string[]; riskMarks: RiskyList[]; riskUnknown: RiskyList[]; riskyPorts: number[];
  hits: number | null; lastHit: string | null; counterState?: "NOT_ON_FIREWALL" | null;
}
export interface RiskyRulesPage {
  vendor: string; supported: boolean; collectedAt?: string; complete?: boolean; assessed?: number; notAssessed?: number;
  lists?: { id: RiskyList; count: number; notEvaluable: number }[];
  riskList?: RiskyList; riskState?: RiskyState; page?: number; pageSize?: number; total?: number;
  rows?: RiskyRuleRow[]; objects?: PolicyObject[];
  /** Present when labels were chosen; a policy that does not match comes with no counts and no rows. */
  labelFilter?: { values: string[]; policyMatches: boolean };
}
/** `&labels=` for a chosen label filter; nothing without one, so the request is the one it was. */
const labelQuery = (labels: string, prefix = "&") => (labels ? `${prefix}${new URLSearchParams({ labels })}` : "");
export const getPolicyRiskyRules = (id: string, list: RiskyList, state: RiskyState, page: number, q: string, days: number, labels = "") =>
  call<RiskyRulesPage>(`/api/v2/policy/policies/${encodeURIComponent(id)}/risky-rules?${new URLSearchParams({ list, state, page: String(page), q, days: String(days) })}${labelQuery(labels)}`, "GET");

/** One whole risky-rules list (every page, the same text filter) as CSV. */
export async function downloadPolicyRiskyRules(id: string, list: RiskyList, state: RiskyState, q: string, days: number, labels = "") {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/risky-rules.csv?${new URLSearchParams({ list, state, q, days: String(days) })}${labelQuery(labels)}`, { credentials: "include" });
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Risky rules export failed" })) } satisfies ApiError;
  return response.blob();
}

/** One rule of the rule decisions of a package. Codes are the server's; a newer server may send one this screen does not know. */
export interface RuleDecisionRow {
  ruleId: string; number: number; name: string; sectionName?: string;
  source: PolicyCell; destination: PolicyCell; service: PolicyCell; application: PolicyCell;
  "source-user": string[]; ruleDecision: string; decisionReasons: string[]; decisionCautions: string[];
  relatedRules: { ruleId: string; number: number }[]; wideFields: string[];
  /** A decimal string: it can exceed the largest safe integer. Null with `openSpaceKnown:false` when not known. */
  openSpace: string | null; openSpaceKnown: boolean;
  hits: number | null; lastHit: string | null; logged: boolean | null;
  /** The manager's own identifier of the rule, opaque; null when none is stored, absent from an older server. */
  ruleUid?: string | null;
}
export interface RuleDecisionsPage {
  vendor: string; supported: boolean; collectedAt?: string; complete?: boolean; assessed?: number; notAssessed?: number;
  unusedDays?: number; recentDays?: number; protectedSites?: "SET" | "NOT_SET" | "UNREADABLE";
  /** `reasons` splits a decision's count by each rule's first reason; absent from an older server. */
  decisions?: { id: string; count: number; reasons?: { id: string; count: number }[] }[];
  decision?: string; page?: number; pageSize?: number; total?: number;
  rows?: RuleDecisionRow[]; objects?: PolicyObject[];
}
/** `order=rule` asks for the policy's own order; an older server ignores it. */
export const getPolicyRuleDecisions = (id: string, decision: string, page: number, q: string, days: number) =>
  call<RuleDecisionsPage>(`/api/v2/policy/policies/${encodeURIComponent(id)}/rule-decisions?${new URLSearchParams({ decision, page: String(page), q, days: String(days), order: "rule" })}`, "GET");

/** One decision's list as CSV; an empty decision exports every assessed rule. */
export async function downloadPolicyRuleDecisions(id: string, decision: string, q: string, days: number) {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/rule-decisions.csv?${new URLSearchParams({ decision, q, days: String(days), order: "rule" })}`, { credentials: "include" });
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Rule decisions export failed" })) } satisfies ApiError;
  return response.blob();
}

export interface ProposalRuleRef { ruleId: string; ruleName: string; ruleNumber: number }

/** A section a step leaves or enters: the opaque section reference and its title (masked for a masked caller). */
export interface ProposalSectionRef { sectionId: string; sectionName: string }

/** Per-rule crossed proof row on an accepted move step (disjoint or same verdict effect). */
export interface ProposalCrossedProof {
  ruleId: string;
  ruleName: string;
  ruleNumber: number;
  crossedReason: string;
  inspectionChanges?: boolean;
}

export interface ProposalStep {
  subject: ProposalRuleRef | null; above: ProposalRuleRef | null; result: string; reason?: string | null; accepted: boolean;
  equivalence?: string | null; crossedRules?: ProposalRuleRef[] | number | null; inspectionChanges?: boolean;
  crossedProof?: ProposalCrossedProof[]; moreCrossed?: number;
  /** Present (true) only on a step the operator's choice let leave a Check Point section (decision record Q9). */
  crossesSection?: boolean; leavesSection?: ProposalSectionRef | null; entersSection?: ProposalSectionRef | null;
}

/** S12 merge shape (design section 8): one new rule, the members disabled, the carried text; or NOT_EVALUABLE with a closed reason word. */
export interface MergeShape {
  shapeStatus: "PROPOSED" | "NOT_EVALUABLE" | string; shapeReason?: string | null; mergeSteps?: string[];
  memberRuleIds?: string[]; memberNumbers?: number[];
  carriedName?: string; carriedComment?: string; carriedDescription?: string;
  carriedNote?: string | null; descriptionNote?: string | null; profileNote?: string | null;
  mergeCells?: { cellName: string; refs: string[] }[]; action?: string | null; log?: string | null;
}

export interface ProposalMerge {
  surviving: ProposalRuleRef | null; merged: ProposalRuleRef | null; differingCell?: string | null; result?: string | null; reason?: string | null;
  accepted: boolean; equivalence?: string | null; shape?: MergeShape | null;
}

/** Cleanup workflows step 4: one consolidation group of k >= 2 rules (read-only preview; no device change). */
export interface ConsolidationShape {
  shapeStatus: string; groupSize: number; groupSentence: string; differingCell: string; mergeSteps: string[];
  memberRuleIds: string[]; memberNumbers: number[];
  carriedName: string; carriedComment: string; carriedDescription: string; carriedTags: string[]; nameCollision: boolean;
  notes: string[]; mergeCells: { cellName: string; refs: string[] }[]; mergedSourceIdentities?: string[]; action?: string | null; log?: string | null;
}
export interface ConsolidationGroup {
  groupId: string; sectionId: string; differingCell: string; identityBased: boolean; status: "OFFERED" | "NOT_EVALUABLE" | string;
  reason?: string | null; memberCount: number; members: ProposalRuleRef[]; membersNote?: string | null; placement?: string | null;
  crossedRules: number; droppedMembers: number; competingGroups: number; shape?: ConsolidationShape | null;
  /** Members left out because each lies inside a wider member below it. Absent from an older service. */
  narrowedMembers?: number;
}
export interface ProposalConsolidation {
  offered: number; notEvaluable: number; evaluatedRules: number; excluded: Record<string, number>; budgetStopped: boolean;
  emptyReason?: string | null; groups: ConsolidationGroup[]; groupsNote?: string | null;
}

export interface ProposalSectionOrder {
  sectionId: string; offset: number; totalRules: number; before: string[]; after: string[]; moreRules: number; more?: string | null;
}

export interface PolicyProposalResponse {
  vendor: string;
  supported: boolean;
  /** The mode the answer was computed in (the operator's choice to include Check Point moves across a section). */
  acrossSections?: boolean;
  days?: number; collectedAt?: string; complete?: boolean;
  packageVerdict?: string; label?: string | null; accepted?: number; refused?: Record<string, number>; inspectionChanges?: number | boolean;
  budgetStopped?: boolean; emptyReason?: string | null; maxSubjects?: number; candidatesTotal?: number; tried?: number; notTried?: number;
  truncated?: boolean; notTriedNote?: string | null;
  steps?: ProposalStep[]; order?: ProposalSectionOrder[]; caveat?: string; insightCaveats?: string[];
  merges?: ProposalMerge[]; mergesAccepted?: number; mergesRefused?: Record<string, number>; mergesBudgetStopped?: boolean; mergesEmptyReason?: string | null; mergesNote?: string | null;
  consolidation?: ProposalConsolidation | null;
}

/** Read-only and can take seconds on a large package: call it only when the user asks. */
export const getPolicyProposal = (id: string, days = 90, acrossSections = false) =>
  call<PolicyProposalResponse>(`/api/v2/policy/policies/${encodeURIComponent(id)}/proposal?${new URLSearchParams(acrossSections ? { days: String(days), acrossSections: "true" } : { days: String(days) })}`, "GET");

export interface PolicyProposalPreviewRequest {
  moveRuleIds: string[];
  mergeSurvivingRuleIds: string[];
  acrossSections?: boolean;
  days?: number;
}

/** Stateless interactive subset reorder and merge preview (Part R, lane R-3): stores nothing and contacts no device. */
export const previewPolicyProposal = (id: string, body: PolicyProposalPreviewRequest) =>
  call<PolicyProposalResponse>(`/api/v2/policy/policies/${encodeURIComponent(id)}/proposals/preview`, "POST", body);

/** The merged rule of one I5 insight as it would be written. `uid` is null when no stored object list holds the object. */
export interface MergeEntry { name: string; type: string; value: string | null; uid: string | null }
export interface MergeCells { source: MergeEntry[]; destination: MergeEntry[]; service: MergeEntry[] }
export interface MergeProof { state: "INSIDE" | "WIDER" | "CANNOT_TELL"; cell: string | null; reason: string }
export interface MergeNotice { code: string; subject: string; text: string }
export interface MergePreview {
  vendor: string; policy: { id: string; name: string }; dataTime: string; insightId: string;
  plan: {
    policyCollectedAt: string; objectsCollectedAt: string | null; state: "PROVEN" | "CANNOT_TELL" | "REFUSED";
    /** Null when the old rules cannot be merged at all; `refusals` says why. */
    rule: (MergeCells & { name: string; comment: string; action: string; track: string[]; installOn: string[] }) | null;
    oldRules: (MergeCells & { uid: string; number: number | null; name: string | null; comment: string | null; after: string })[];
    place: {
      anchorUid: string; number: number | null; name: string | null; layer: string; state: "SAFE" | "UNSAFE" | "CANNOT_TELL"; rulesBetween: number;
      inTheWay: { uid: string; number: number | null; name: string | null; action: string; state: string; reason: string }[];
    } | null;
    notWider: MergeProof | null; nothingLost: MergeProof | null; warnings: MergeNotice[]; refusals: MergeNotice[];
  };
  /** Whether a job can be made of this merge; `reason` is the code word of what is in the way. */
  writing: { available: boolean; reason?: string };
}
/** Read-only: nothing is stored and nothing is sent to a manager. `collectedAt` is the age of the insight on the screen. */
export const previewMerge = (id: string, body: { insightId: string; requestNumber: string; collectedAt?: string }) =>
  call<MergePreview>(`/api/v2/policy/policies/${encodeURIComponent(id)}/merge-preview`, "POST", body);
/** Stores the rehearsal job of that merge, which a person approves on its page. Nothing is sent to a manager. */
export const createMergeJob = (id: string, body: { insightId: string; requestNumber: string; collectedAt?: string }) =>
  call<{ jobId: string }>(`/api/v2/policy/policies/${encodeURIComponent(id)}/merge-job`, "POST", body);

// ---- Pre-change what-if check of a planned rule (cleanup workflows step 5, Flow 10; read-only, zero device contact) ----
export type WhatIfPlacement = "TOP" | "BOTTOM" | "ABOVE" | "BELOW";

export interface PolicyWhatIfRequest {
  placement?: WhatIfPlacement;
  anchorRule?: string;
  action?: "accept" | "drop";
  source?: string[];
  destination?: string[];
  service?: string[];
  application?: string[];
  fromZones?: string[];
  toZones?: string[];
}

export interface WhatIfRuleRow { ruleId: string; number: number | null; name: string; role: string; insightType?: string }

export interface PolicyWhatIfResult {
  vendor: string;
  supported: boolean;
  package?: { name: string };
  collectedAt?: string;
  complete?: boolean;
  candidate?: {
    action: string; placement: string; sectionId: string; sectionName: string; position: number; ruleCountBefore: number;
    cellCounts: Record<string, number>; resolution: { objects: number; literals: number; any: number; unresolved: number }; notes: string[];
  };
  headline?: string;
  notEvaluated?: string[];
  checks?: {
    zoneMatrix: {
      state: string; reason?: string; versionNumber?: number; contentSha256?: string; severity?: string; coveredByEarlierRule?: boolean;
      pairs?: { from: string; to: string; severity: string; notAllowedServiceCount: number }[]; morePairs?: number;
    };
    reachability: { state: string; reason?: string; insightType?: string; rules: WhatIfRuleRow[]; more: number };
    mergeAlternative: { state: string; rules: WhatIfRuleRow[]; differingCell?: string };
    downstream: { state: string; newlyAffected: number; rules: WhatIfRuleRow[]; more: number; notEvaluable: number; evaluatedRules: number };
    breadth: {
      state: string; permissiveness: { level: string; score: number; reasons: string[] } | null;
      highRiskServices: { service: string; label: string }[]; anyService: boolean; unreadableServiceEntries: number;
    };
  };
  limits?: string[];
  digest?: string;
}

/** Stateless: reads the stored snapshot, stores nothing, contacts no device. */
export const runPolicyWhatIf = (id: string, body: PolicyWhatIfRequest) =>
  call<{ whatIf: PolicyWhatIfResult }>(`/api/v2/policy/policies/${encodeURIComponent(id)}/what-if`, "POST", body);

/** The same check as the POL-01 what-if proof (CSV file); the same error shape as `call`. */
export async function downloadPolicyWhatIf(id: string, body: PolicyWhatIfRequest): Promise<Blob> {
  const token = await csrfToken();
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers["X-CSRF-Token"] = token;
  const response = await fetchWithTimeout(`/api/v2/policy/policies/${encodeURIComponent(id)}/what-if`, {
    method: "POST", credentials: "include", headers, body: JSON.stringify({ ...body, format: "csv" }),
  }, 60_000);
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "What-if proof export failed" })) } satisfies ApiError;
  return response.blob();
}

// ---- Policy Insights cleanup step 6 (Flow 12, Q33): read-only rule ordering recommendations ----------------------
export interface RuleOrderingCitation {
  id: string;
  title: string;
  url: string;
}

export interface RuleOrderingRecommendation {
  category: "UNSHADOW_PARTIAL" | "HIGH_HIT_PROMOTE" | "UNKNOWN";
  result: "SAFE" | "SAFE_INSPECTION_CHANGES" | "UNKNOWN";
  equivalence: "EQUIVALENT" | "CHANGES" | "NOT_PROVEN" | "UNKNOWN";
  grade: "PROVEN";
  ruleId: string;
  ruleNumber: number;
  ruleLabel: string;
  targetRuleId: string;
  targetRuleNumber: number;
  targetRuleLabel: string;
  positionsUp: number;
  ruleHits: number | null;
  targetHits: number | null;
  hitDelta: number | null;
  citationIds: string[];
  reason: "SPECIFIC_BEFORE_GENERAL" | "HIGHER_HIT_COUNT_BELOW_LOWER" | "UNKNOWN";
  crossedCount: number;
  changedRules: number;
}

export interface RuleOrderingBlocked {
  category: "UNSHADOW_PARTIAL" | "HIGH_HIT_PROMOTE" | "UNKNOWN";
  blocker: "UNSAFE_DIFFERENT_EFFECT" | "ANCHOR_BLOCKED" | "CROSSES_SECTION" | "NOT_PROVEN" | "UNKNOWN";
  ruleId: string;
  ruleNumber: number;
  ruleLabel: string;
  targetRuleId: string;
  targetRuleNumber: number;
  targetRuleLabel: string;
  ruleHits: number | null;
  targetHits: number | null;
  hitDelta: number | null;
  citationIds: string[];
}

export interface PolicyRuleOrderingCounts {
  recommended: number;
  safe: number;
  safeInspectionChanges: number;
  unshadowPartial: number;
  highHitPromote: number;
  blocked: number;
  excludedDisabled: number;
  excludedScheduled: number;
  excludedNoHits: number;
  excludedZeroHits: number;
  excludedTopOrNoLower: number;
  excludedInherited: number;
}

export interface PolicyRuleOrderingResult {
  flow: string;
  mode: string;
  supported: boolean;
  vendor: string;
  packageId: string | null;
  collectedAt: string | null;
  snapshotComplete: boolean;
  researchRef: string;
  disclaimer: string;
  vendorCitations: RuleOrderingCitation[];
  caveats: string[];
  counts: PolicyRuleOrderingCounts;
  recommendations: RuleOrderingRecommendation[];
  moreRecommendations: number;
  blocked: RuleOrderingBlocked[];
  moreBlocked: number;
  digest: string | null;
}

/** Read-only Flow 12 rule-ordering recommendations; stores nothing, contacts no device. */
export const fetchPolicyRuleOrdering = (id: string) =>
  call<{ ruleOrdering: PolicyRuleOrderingResult }>(`/api/v2/policy/policies/${encodeURIComponent(id)}/rule-ordering`, "GET");

/** POL-01 Report.0 CSV export of Flow 12 rule-ordering recommendations. */
export async function downloadPolicyRuleOrdering(id: string): Promise<Blob> {
  const response = await fetchWithTimeout(`/api/v2/policy/policies/${encodeURIComponent(id)}/rule-ordering?format=csv`, {
    method: "GET", credentials: "include",
  }, 60_000);
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Rule-ordering report export failed" })) } satisfies ApiError;
  return response.blob();
}

// ---- Durable Policy Insights change proposals (Part R, lanes R-4/R-5; zero device contact) -----------------------
export type ProposalState = "DRAFT" | "SUBMITTED" | "APPROVED" | "REJECTED" | "WITHDRAWN" | "UNKNOWN";

export type ProposalObservationState =
  | "NOT_APPLICABLE"
  | "WAITING_COLLECTION"
  | "OBSERVED_PARTIAL"
  | "OBSERVED_COMPLETE"
  | "STALE_SNAPSHOT"
  | "UNKNOWN";

export type ProposalFindingQueue = "expired" | "disabled" | "shadowed" | "unused" | "broad" | "reorder";

export type ProposalOptionKind = "DELETE_RULE" | "DISABLE_RULE" | "REORDER_RULE" | "MERGE_RULES" | "KEEP_WITH_REASON";

export type ProposalChangeEffect =
  | "NO_BEHAVIOUR_CHANGE"
  | "VERDICT_SAFE_INSPECTION_CHANGES"
  | "BEHAVIOUR_MAY_CHANGE"
  | "RETENTION_NOTE";

export type ProposalEquivalence = "EQUIVALENT" | "CHANGES" | "NOT_PROVEN" | "MIXED_NON_EQUIVALENT";

export type ProposalItemObservation =
  | "PENDING"
  | "DISABLE_OBSERVED"
  | "REMOVAL_OBSERVED"
  | "REORDER_OBSERVED"
  | "MERGE_OBSERVED"
  | "CREATED_OBSERVED"
  | "NOT_OBSERVED_YET"
  | "AMBIGUOUS"
  | "DRIFTED"
  | "KEPT_VALID"
  | "KEPT_INVALIDATED"
  | "UNKNOWN";

export type ProposalMergeNewRuleObservation =
  | "CREATED_OBSERVED"
  | "NOT_OBSERVED_YET"
  | "AMBIGUOUS"
  | "DRIFTED"
  | "UNKNOWN";

export type ProposalMergeDriftReason =
  | "POSITION_DIFFERS"
  | "CELL_DIFFERS"
  | "SETTING_DIFFERS"
  | "UNKNOWN";

export interface ProposalMergeMemberObservation {
  readonly ruleKey: string;
  readonly ruleId: string | null;
  readonly number: number;
  readonly memberObservation: ProposalItemObservation | string;
}

export interface ProposalMergeObservation {
  readonly newRuleObservation: ProposalMergeNewRuleObservation | string;
  readonly createdRuleKey: string | null;
  readonly createdRuleId: string | null;
  readonly createdRuleNumber: number | null;
  readonly driftReason: ProposalMergeDriftReason | string | null;
  readonly memberObservations: ProposalMergeMemberObservation[];
}

export interface StoredProposalHeader {
  readonly proposalId: string;
  readonly correlationId: string;
  readonly productModule: string;
  readonly policyId: string;
  readonly sourceId: string;
  readonly containerId: string;
  readonly vendor: string;
  readonly proposalTitle: string;
  readonly changeTicketRef: string | null;
  readonly summaryNote: string | null;
  readonly snapshotCollectedAt: string | null;
  readonly snapshotComplete: boolean;
  readonly snapshotSha256: string | null;
  readonly acrossSections: boolean;
  readonly packageEquivalence: ProposalEquivalence | string;
  readonly proposalState: ProposalState;
  readonly observationState: ProposalObservationState;
  readonly proposalDigest: string | null;
  readonly digestPinned: boolean;
  readonly itemCount: number;
  readonly createdBy: string | null;
  readonly createdAt: string | null;
  readonly submittedBy: string | null;
  readonly submittedAt: string | null;
  readonly approvedBy: string | null;
  readonly approvedAt: string | null;
  readonly rejectedBy: string | null;
  readonly rejectedAt: string | null;
  readonly rejectionReason: string | null;
  readonly withdrawnBy: string | null;
  readonly withdrawnAt: string | null;
  readonly supersedesProposalId: string | null;
  readonly recertification?: RecertificationSeamInfo;
  readonly may_write?: boolean;
  readonly may_approve?: boolean;
}

export interface StoredProposalItem {
  readonly itemId: string;
  readonly stepOrder: number;
  readonly ruleKey: string;
  readonly ruleId: string;
  readonly inlineParentPath: string;
  readonly identityFallback: boolean;
  readonly number: number;
  readonly ruleName: string;
  readonly sectionId: string;
  readonly hashVersion: number;
  readonly ruleHash: string;
  readonly objectsHash: string | null;
  readonly objectsHashUnknown: boolean;
  readonly findingQueue: ProposalFindingQueue | string;
  readonly insightType: InsightType | string;
  readonly evidenceGrade: InsightGrade | string;
  readonly evidenceCodes: string[];
  readonly optionKind: ProposalOptionKind | string;
  readonly targetRuleKey: string | null;
  readonly targetRuleHash: string | null;
  readonly differingCell: string | null;
  readonly changeEffect: ProposalChangeEffect | string;
  readonly policyWarnings: string[];
  readonly decisionReason: string | null;
  readonly itemObservation: ProposalItemObservation | string;
  readonly observedAt: string | null;
  readonly recertificationBadge?: RecertificationRuleBadge | null;
  /** Merge items only: the shape computed on read from the latest stored snapshot (S12). */
  readonly mergeShape?: MergeShape | null;
  /** Approved S12 merge items: new-rule CREATED_OBSERVED and per-member DISABLE_OBSERVED / REMOVAL_OBSERVED detail. */
  readonly mergeObservation?: ProposalMergeObservation | null;
}

export interface StoredProposalEvent {
  readonly eventId: number;
  readonly eventType: string;
  readonly fromState: string | null;
  readonly toState: string | null;
  readonly actor: string;
  readonly occurredAt: string | null;
  readonly proposalDigest: string | null;
  readonly snapshotCollectedAt: string | null;
  readonly itemCount: number;
  readonly correlationId: string;
}

export interface StoredProposalDetail extends StoredProposalHeader {
  readonly items: StoredProposalItem[];
  readonly events?: StoredProposalEvent[];
  readonly droppedItems?: number;
  readonly droppedStepOrders?: number[];
}

export interface StoredProposalListResponse {
  readonly proposals: StoredProposalHeader[];
  readonly proposalsNote?: string;
  readonly recertification?: RecertificationSeamInfo;
  readonly may_write?: boolean;
  readonly may_approve?: boolean;
}

export interface PolicyProposalWriteItem {
  readonly ruleId: string;
  readonly findingQueue: ProposalFindingQueue;
  readonly insightType: Exclude<InsightType, "I11" | "I12">;
  readonly evidenceGrade: InsightGrade;
  readonly evidenceCodes?: string[];
  readonly optionKind: ProposalOptionKind;
  readonly targetRuleId?: string | null;
  readonly differingCell?: "source" | "destination" | "service" | "application" | null;
  readonly changeEffect: ProposalChangeEffect;
  readonly policyWarnings?: string[];
  readonly decisionReason?: string | null;
  readonly expectedRuleHash?: string | null;
  readonly expectedObjectsHash?: string | null;
}

export interface PolicyProposalWriteRequest {
  readonly title: string;
  readonly changeTicketRef?: string | null;
  readonly summaryNote?: string | null;
  readonly acrossSections?: boolean;
  readonly packageEquivalence?: ProposalEquivalence;
  readonly items: PolicyProposalWriteItem[];
}

export interface ProposalDriftedItem {
  readonly stepOrder: number;
  readonly itemId?: string;
  readonly driftReason: string;
}

export const listPolicyProposals = (policyId: string) =>
  call<StoredProposalListResponse>(`/api/v2/policy/policies/${encodeURIComponent(policyId)}/proposals`, "GET");

export const createPolicyProposal = (policyId: string, body: PolicyProposalWriteRequest) =>
  call<StoredProposalDetail>(`/api/v2/policy/policies/${encodeURIComponent(policyId)}/proposals`, "POST", body);

export const proposeAndApprovePolicyProposal = (policyId: string, body: PolicyProposalWriteRequest) =>
  call<StoredProposalDetail>(`/api/v2/policy/policies/${encodeURIComponent(policyId)}/proposals/propose-and-approve`, "POST", body);

export const getStoredPolicyProposal = (proposalId: string) =>
  call<StoredProposalDetail>(`/api/v2/policy/proposals/${encodeURIComponent(proposalId)}`, "GET");

/** A cleanup run as far as the New job form of Rule changes reads it (registered in app-shell/cleanupStageReads.ts). */
export const getPolicyCleanupRunStages = (runId: string) =>
  call<CleanupRunStages>(`/api/v2/policy/cleanup-runs/${encodeURIComponent(runId)}`, "GET");

export const updatePolicyProposal = (proposalId: string, body: PolicyProposalWriteRequest) =>
  call<StoredProposalDetail>(`/api/v2/policy/proposals/${encodeURIComponent(proposalId)}`, "PUT", body);

export const submitPolicyProposal = (proposalId: string) =>
  call<StoredProposalDetail>(`/api/v2/policy/proposals/${encodeURIComponent(proposalId)}/submit`, "POST");

export const approvePolicyProposal = (proposalId: string, expectedProposalDigest: string) =>
  call<StoredProposalDetail>(`/api/v2/policy/proposals/${encodeURIComponent(proposalId)}/approve`, "POST", { expectedProposalDigest });

export const rejectPolicyProposal = (proposalId: string, reason: string) =>
  call<StoredProposalDetail>(`/api/v2/policy/proposals/${encodeURIComponent(proposalId)}/reject`, "POST", { reason });

export const withdrawPolicyProposal = (proposalId: string) =>
  call<StoredProposalDetail>(`/api/v2/policy/proposals/${encodeURIComponent(proposalId)}/withdraw`, "POST");

export const clonePolicyProposal = (proposalId: string) =>
  call<StoredProposalDetail>(`/api/v2/policy/proposals/${encodeURIComponent(proposalId)}/clone`, "POST");

export const getPolicyInsight = (id: string, insightId: string, days = 90) =>
  call<PolicyInsightDetail>(`/api/v2/policy/policies/${encodeURIComponent(id)}/insight?${new URLSearchParams({ insightId, days: String(days) })}`, "GET");

export interface PolicyRuleDetail { metadata: PolicyMetadata; rule: PolicyRule; section: PolicySection; objects: PolicyObject[]; expiringHorizonDays?: number }

const hygieneParams = (findingClass: string, severity: string, days: number) => new URLSearchParams({ findingClass, severity, days: String(days) });

export const getPolicyHygiene = (id: string, page = 0, findingClass = "", severity = "", days = 90) =>
  call<PolicyHygienePage>(`/api/v2/policy/policies/${encodeURIComponent(id)}/hygiene?page=${page}&${hygieneParams(findingClass, severity, days)}`, "GET");

/** The fleet hygiene summary (counts of rules carrying a finding of the class, per stored container); PENDING rows have no counts. */
/**
 * The rules of a READY container (or of the total) by rulebase, never one mixed number (PO 2026-12-09, section 9 item 4):
 * access/security rules (inline layers included), of which in inline layers, NAT, other (default, implicit, not evaluated), and the parts of access
 * and NAT (apart) a Palo Alto device group carries from Shared or an ancestor. All optional: an older service omits them, and a PENDING row carries none (absent is "not analysed", never 0).
 */
export interface PolicyHygieneRuleCounts {
  accessRules?: number; inlineLayerRules?: number; natRules?: number; otherRules?: number; inheritedAccessRules?: number; inheritedNatRules?: number;
}

export interface PolicyHygieneSummaryRow extends PolicyHygieneRuleCounts {
  sourceId: string; sourceName: string; vendor: string; containerId: string; containerName: string;
  snapshotAt: string; state: "READY" | "PENDING"; counts?: Record<string, number>;
  /** Every rulebase added up: for code that needs one number, never shown under a "Rules" header. */
  rules?: number;
  unknownReasons?: Record<string, number>; blockerReasons?: Record<string, number>;
}

/** Counts only: enrolled gateways of one vendor, how many are in the policy list, and why the rest are not (absent coverage is unknown, not zero). */
export interface PolicyLocalGatewayCoverage { enrolled: number; listed: number; noStoredConfiguration: number; notReadable: number }

export interface PolicyHygieneSummary extends PolicyHygieneRuleCounts { containers: PolicyHygieneSummaryRow[]; totals: Record<string, number>; rules: number; pending: number; days: number; expiringHorizonDays?: number; unknownReasons?: Record<string, number>; blockerReasons?: Record<string, number>; localGateways?: { cisco_asa?: PolicyLocalGatewayCoverage; fortinet?: PolicyLocalGatewayCoverage }; labelFilter?: { values: string[]; policyIds: string[] } }

export const getPolicyHygieneSummary = (labels = "") => call<PolicyHygieneSummary>(`/api/v2/policy/hygiene-summary${labelQuery(labels, "?")}`, "GET");

/** One queue card of one package in the fleet overview: a stored count, or null (UNKNOWN) with its closed reason; never a zero for a count nobody made. */
export interface PolicyInsightFleetCard {
  findingQueue: string; count: number | null; notEvaluableCount: number | null;
  /** How many of `notEvaluableCount` are rows the queue lists (the rest are engine totals with no row per rule); an older service sends none. */
  notEvaluableRows?: number | null;
  /** Why `count` is null: NOT_COUNTED_YET, COLLECTION_INCOMPLETE, ENGINE_FAILED, NOT_EVALUABLE_FOR_PACKAGE or NO_COUNTER_RETURNED (a word this build does not know is shown as the word). */
  unknownReason: string | null;
}
/** One package of the fleet overview (Policy Insights S5): opaque ids, the three display names (pseudonyms for the replay viewer), the status word and the evidence times. */
export interface PolicyInsightFleetPackage {
  policyId: string; policyName: string | null; vendor: string | null; sourceId: string | null; sourceName: string | null; containerId: string | null; containerName: string | null;
  /** CURRENT, OLDER_COLLECTION, LAST_COLLECTION_INCOMPLETE, COUNT_FAILED or NOT_COUNTED_YET (a word this build does not know is shown as the word). */
  countStatus: string;
  unknownReason: string | null;
  /** The package's current collection time. */
  collectedAt: string | null;
  /** The collection time the numbers belong to; null when no collection of the package is counted. */
  snapshotCollectedAt: string | null;
  cards: PolicyInsightFleetCard[];
}
/** A vendor the stored counts do not cover: listed with its number of stored packages, never as zeros. */
export interface PolicyInsightFleetNotCovered { vendor: string; packages: number; countStatus: string }
export interface PolicyInsightFleet {
  insightFleetNote: string; findingQueue: string; page: number; pageSize: number; total: number; listed: number; moreCount: number;
  unusedDays?: number; expiringHorizonDays?: number; statusCounts?: Record<string, number>;
  packages: PolicyInsightFleetPackage[]; notCovered: PolicyInsightFleetNotCovered[];
  labelFilter?: { values: string[] };
}
/** The stored insight counts of every Check Point and Palo Alto package, ranked by one queue's count (read-only; no analysis runs on the server). */
export const getPolicyInsightFleet = (queue: string, page = 0, pageSize = 50, labels = "") =>
  call<PolicyInsightFleet>(`/api/v2/policy/insight-fleet?queue=${encodeURIComponent(queue)}&page=${page}&pageSize=${pageSize}${labelQuery(labels)}`, "GET");

/** Outcome of comparing the two members' policy content in one context; a word this build does not know is shown as the word. */
export type PolicyHaOutcome = "SAME" | "HA_POLICY_DIVERGENT" | "UNKNOWN" | (string & {});

/** Why a context was not compared (null for SAME and HA_POLICY_DIVERGENT); a word this build does not know is shown as the word. */
export type PolicyHaReason = "MEMBER_POLICY_MISSING" | "PAIR_IDENTITY_NOT_MATCH" | "SNAPSHOT_HAS_COLLECTION_FAILURES" | "CONTEXT_SET_DIFFERS" | (string & {});

/** One ASA context or FortiGate VDOM of an enrolled HA pair. `pairRef` is opaque (a React key only); neither the content hash nor the rules are returned. */
export interface PolicyHaPairRow {
  pairRef: string; vendor: "ASA" | "FGT" | (string & {}); haContext: string;
  haOutcome: PolicyHaOutcome; haReason: PolicyHaReason | null;
  memberDevices: { deviceId: string; name?: string | null }[];
  newerSnapshotAgeSeconds: number | null; olderSnapshotAgeSeconds: number | null;
}

export interface PolicyHaPairsResponse {
  pairCount: number; contextRowCount: number;
  contextRowsByOutcome: Record<string, number>;
  contextRows: PolicyHaPairRow[];
}

/** Read-only; the Hygiene fleet view calls it only when the operator opens the HA pair details. */
export const getPolicyHaPairs = () => call<PolicyHaPairsResponse>("/api/v2/policy/ha-pairs", "GET");

/** One enrolled gateway that is not in the policy counts: display name (masked for aiview), closed reason word, collection time of the newest stored run (null when none). */
export interface PolicyLocalGatewayCoverageGateway { name: string; reason: "NO_STORED_CONFIGURATION" | "STORED_CONFIGURATION_NOT_READABLE" | (string & {}); lastRunAt: string | null }
export interface PolicyLocalGatewayCoverageVendor {
  state: "READY" | "NOT_READ_YET" | (string & {});
  enrolled?: number; listed?: number; noStoredConfiguration?: number; notReadable?: number;
  gateways?: PolicyLocalGatewayCoverageGateway[]; more?: number;
}
export interface PolicyLocalGatewayCoverageResponse {
  state: "READY" | "NOT_READ_YET" | (string & {});
  vendors: { cisco_asa?: PolicyLocalGatewayCoverageVendor; fortinet?: PolicyLocalGatewayCoverageVendor };
}
/** Read-only; the Hygiene fleet view calls it only when the operator opens "Show which gateways". */
export const getPolicyLocalGatewayCoverage = () => call<PolicyLocalGatewayCoverageResponse>("/api/v2/policy/local-gateways/coverage", "GET");

export const getPolicyRule = (id: string, rule: string, days = 90) =>
  call<PolicyRuleDetail>(`/api/v2/policy/policies/${encodeURIComponent(id)}/rules?ruleId=${encodeURIComponent(rule)}&days=${days}`, "GET");
/** The closed states of one ledger entry (ledger amendment section 13); REMOVED_FROM_RULE is history only. */
export type ObjectLedgerState = "USED" | "NOT_SEEN" | "NOT_AUDITABLE" | "UNKNOWN" | "REMOVED_FROM_RULE";
/** The calendar facts of a not-seen window (ledger amendment 6.8; Policy Insights design 3.3): does it contain a month end, a quarter end, a year end. */
export interface RuleCalendarFacts { monthEnd: boolean; quarterEnd: boolean; yearEnd: boolean; spanDays: number }
/** One object or member of a rule as the ledger judges it. Dates are ledger days (YYYY-MM-DD); every count says what it counts in its name. */
export interface RuleLedgerMember {
  dimension: "source" | "destination" | "service" | (string & {});
  objectId: string; name: string; parentId: string | null; depth: number;
  ledgerState: ObjectLedgerState;
  /** Set for UNKNOWN and NOT_AUDITABLE: a closed phrase. */
  ledgerReason: string | null;
  /** Only for NOT_SEEN: under observation below 90 covered days, a candidate from there on. */
  ledgerObservation: "UNDER_OBSERVATION" | "CANDIDATE" | null;
  /** Covered days since max(last seen day, member since); null unless NOT_SEEN. */
  notSeenCoveredDays: number | null;
  /** The window the not-seen count covers (first day counted, last covered day counted) and its calendar facts; null unless NOT_SEEN, absent from an older server. */
  notSeenWindowFrom?: string | null; notSeenWindowTo?: string | null; calendarFacts?: RuleCalendarFacts | null;
  ledgerFirstSeen: string | null; ledgerLastSeen: string | null;
  /** Days on which the ledger saw traffic for the object. */
  daysSeen: number; flowCount: number;
  ledgerMemberSince: string | null; ledgerRemovedOn: string | null;
}
/** The snapshot a coverage day was attributed against (D11): the one in force, or the nearest earlier one for a backfilled day. */
export type RuleCoverageBasis = "SNAPSHOT_IN_FORCE" | "SNAPSHOT_NEAREST";
/** One listed coverage day of the rule: a ledger day, a closed word, how many gateways were missing and the snapshot basis. */
export interface RuleCoverageDayEntry { day: string; word: string; missingGateways: number; basis: string | null }
/** The closed word -> day count histogram over every stored coverage day of the rule (only words that occur). */
export type RuleCoverageWordCounts = Record<string, number>;
export interface RuleLedgerDetail {
  policyId: string; ruleId: string; ruleName: string; vendor: string;
  ledgerKeyed: boolean; identityFallback: boolean;
  ledgerState: ObjectLedgerState; ledgerReason: string | null; ledgerObservation: "UNDER_OBSERVATION" | "CANDIDATE" | null; notSeenCoveredDays: number | null;
  notSeenWindowFrom?: string | null; notSeenWindowTo?: string | null; calendarFacts?: RuleCalendarFacts | null;
  ledgerFirstSeen: string | null; ledgerLastSeen: string | null; daysSeen: number; flowCount: number;
  /** Days on which every gateway of the rule was uploaded and the rule logs (the counted words are in `countedWords`). */
  coveredDays: number; calendarSpanDays: number; countedWords: string[];
  coverageDays: number; lastCoveredDay: string | null; latestCoverageWord: string | null;
  candidateAfterCoveredDays: number;
  memberCounts: Record<string, number>; candidateMembers: number;
  members: RuleLedgerMember[]; membersNotShown: number; membersNotShownIsLowerBound: boolean;
  removedMembers: RuleLedgerMember[];
  /** The newest coverage days of the rule, newest first (absent in an answer from an older server). */
  coverageDayList?: RuleCoverageDayEntry[];
  /** How many older coverage days exist beyond `coverageDayList`. */
  coverageDayListNotShown?: number;
  coverageWordCounts?: RuleCoverageWordCounts;
  /** Presentation only (amendment 7.4): a removed rule of another ledger key carried this rule's exact name; its history is not carried over. Absent or null: no hint. */
  earlierRemovedRuleSameName?: RuleEarlierRemovedSameName | null;
}
/** A ledger day (the newest removal of a rule with this name) and how many removed rules carried it; the name itself is not sent. */
export interface RuleEarlierRemovedSameName { removedOn: string; count: number }
/** Read-only (policy_read): what the uploaded logs say per object of one rule; never the counter "Last hit". */
export const getRuleLedgerDetail = (policyId: string, ruleId: string) =>
  call<RuleLedgerDetail>(`/api/v2/policy/policies/${encodeURIComponent(policyId)}/rule-usage-ledger/rule-detail?rule=${encodeURIComponent(ruleId)}`, "GET");
/**
 * What the rule object usage ledger holds for one rule of a policy (amendment section 13): log evidence only, never merged
 * with the hit counters of the snapshot. Dates, counts and closed words; the server sends no gateway value, device id or digest.
 */
export type RuleLedgerState = "SEEN" | "NOT_SEEN_IN_COVERED_PERIOD" | "NOT_EVALUABLE" | "NO_LEDGER_DAYS" | "UNKNOWN";
export type RuleLedgerReason = "LEDGER_UNREADABLE" | "SNAPSHOT_UNREADABLE" | "RULE_NOT_IN_SNAPSHOT" | "NO_LEDGER_KEY" | "SHARED_LEDGER_KEY";
export type RuleCoverageWord = "COVERED" | "COUNTER_COVERED" | "PARTIAL_GATEWAYS" | "NOT_LOGGED" | "LOG_UNKNOWN" | "RULE_CHANGED" | "LOG_COUNTER_MISMATCH" | "DEGRADED";
export interface RuleLedgerEntry {
  ruleId: string; state: RuleLedgerState; reason: RuleLedgerReason | null;
  lastSeen: string | null; firstSeen: string | null; flowCount: number; daysSeen: number;
  /** Days with the word COVERED only (section 6.8), and the calendar span they were counted over. */
  coveredDays: number; calendarSpanDays: number;
  latestCoverageWord: RuleCoverageWord | null; latestCoverageDay: string | null; missingGateways: number; identityFallback: boolean;
  /** A logging rule with the D1 window of covered days and no usage row at all (amendment 6.5): check the export query. Never a state. */
  neverInExport: boolean;
}
export interface RuleLedgerAnswer { rules: RuleLedgerEntry[]; countedWords: string[] }
/** The ledger facts of the given rule ids (the snapshot's rule ids; at most 200 per call). */
export const getPolicyRuleLedger = (id: string, ruleIds: string[]) =>
  call<RuleLedgerAnswer>(`/api/v2/policy/policies/${encodeURIComponent(id)}/rule-usage-ledger/rules?${ruleIds.map(rule => `rule=${encodeURIComponent(rule)}`).join("&")}`, "GET");

export async function downloadPolicyHygiene(id: string, findingClass: string, severity: string, days: number) {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/hygiene.csv?${hygieneParams(findingClass, severity, days)}`, { credentials: "include" });
  // The same error shape as `call`, so the bulkhead's 503 POLICY_BUSY reads as a wait on the export too.
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Hygiene export failed" })) } satisfies ApiError;
  return response.blob();
}

export interface PolicyRule {
  id: string; uuid: string; number: number; name: string; enabled: boolean | null;
  source: PolicyCell; destination: PolicyCell; service: PolicyCell; application: PolicyCell;
  action: string; log: string; comment: string; extras: Record<string, string[]>;
  /** The firewalls named by the rule's target selectors, resolved server side. */
  targetDevices?: PolicyFirewallRef[];
  hitCounts?: PolicyHitCounts | null;
  hygiene?: PolicyHygieneAssessment;
  identityFallback?: boolean; timeStatus?: string; schedules?: PolicySchedule[]; expiring?: boolean; expiringHorizonDays?: number;
  /** "TIMEZONE_UNKNOWN" when `timeStatus` is "unknown" only because the device time zone is not stored; absent otherwise. */
  timeStatusReason?: "TIMEZONE_UNKNOWN";
  /** One evaluated state per entry of `schedules`, same order, judged at one instant (`asOf`); absent from an older server. */
  scheduleStates?: PolicyScheduleState[];
  permissiveness?: { level: "Low" | "Medium" | "High" | "Unknown"; reasons: string[]; score?: number };
}

export interface PolicySection { id: string; name: string; source: string; parentRuleId: string | null; rules: PolicyRule[]; total: number;
  /** Check Point access layers only: what the section's layer does with traffic no rule matches. */
  layerEnd?: "ACCEPT" | "DROP" | "NOT_READ" }

export interface PolicyPage { failures?: { layerRef: string; reason: string; layerName?: string; offset?: number }[]; policyKind?: "LOCAL_FIREWALL" | "MANAGEMENT"; metadata: PolicyMetadata; sections: PolicySection[]; objects: PolicyObject[]; page: number; pageSize: number; total: number; expiringHorizonDays?: number;
  /** Present only when `logState` was asked: what the "Seen in logs" filter counted. `unreadable` means no rule could be told apart and none was dropped. */
  logFilter?: PolicyLogFilter }
/** The answer's account of the "Seen in logs" filter: the state asked for, the rules that matched it, the rules looked at, and whether the ledger could be read. */
export interface PolicyLogFilter { state: RuleLedgerState; matched: number; evaluated: number; unreadable: boolean }

export const listPolicies = () => call<{ policies: PolicyMetadata[]; devices: PolicyTarget[]; distinctRules?: PolicyDistinctRules }>("/api/v2/policy/devices", "GET");

const policySortParam = (sort = "", order = "") =>
  sort ? `&sort=${encodeURIComponent(sort)}${order ? `&order=${encodeURIComponent(order)}` : ""}` : "";

const policyLogStateParam = (logState = "") => logState ? `&logState=${encodeURIComponent(logState)}` : "";

export const getPolicy = (id: string, page: number, q: string, hitFilter = "", days = 90, sort = "", order = "", logState = "") =>
  call<PolicyPage>(`/api/v2/policy/policies/${encodeURIComponent(id)}?page=${page}&q=${encodeURIComponent(q)}${hitFilter ? `&hitFilter=${hitFilter}&days=${days}` : ""}${policySortParam(sort, order)}${policyLogStateParam(logState)}`, "GET");

/**
 * The rules the list shows for the same query, usage filter, hit days and sort, as one CSV file (no paging; the server holds at most
 * 20000 rows). `capped` is true when the file holds fewer rules than matched (`X-Rows-Capped`). Read-only, from the stored snapshot.
 * `contents` adds what each rule's source, destination and service objects contain; `cut` is true when a cell left members out (`X-Cells-Cut`).
 */
export async function downloadPolicyRules(id: string, q: string, hitFilter = "", days = 90, sort = "", order = "", logState = "", contents = false): Promise<{ blob: Blob; capped: boolean; cut: boolean }> {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/rules.csv?q=${encodeURIComponent(q)}${hitFilter ? `&hitFilter=${hitFilter}&days=${days}` : ""}${policySortParam(sort, order)}${policyLogStateParam(logState)}${contents ? "&contents=true" : ""}`, { credentials: "include" });
  // The same error shape as `call`, so the bulkhead's 503 POLICY_BUSY reads as a wait on the export too.
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Rules export failed" })) } satisfies ApiError;
  return { blob: await response.blob(), capped: response.headers.get("X-Rows-Capped") === "true", cut: response.headers.get("X-Cells-Cut") === "true" };
}
/**
 * The same rules as `downloadPolicyRules` (same parameters) as an Excel file with a second sheet of the networks behind the policy's
 * firewalls. `fileName` is the server's (`Content-Disposition`), empty when it sent none. Refused (403) for the masked view.
 */
export async function downloadPolicyRulesXlsx(id: string, q: string, hitFilter = "", days = 90, sort = "", order = "", logState = "", contents = false): Promise<{ blob: Blob; capped: boolean; cut: boolean; fileName: string }> {
  const response = await fetch(`/api/v2/policy/policies/${encodeURIComponent(id)}/rules.xlsx?q=${encodeURIComponent(q)}${hitFilter ? `&hitFilter=${hitFilter}&days=${days}` : ""}${policySortParam(sort, order)}${policyLogStateParam(logState)}${contents ? "&contents=true" : ""}`, { credentials: "include" });
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Rules export failed" })) } satisfies ApiError;
  return { blob: await response.blob(), capped: response.headers.get("X-Rows-Capped") === "true", cut: response.headers.get("X-Cells-Cut") === "true",
    fileName: /filename="?([A-Za-z0-9._-]+)"?/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? "" };
}
/**
 * Every stored policy as one CSV each plus `index.csv`, in one ZIP file. One such download runs at a time (503 `POLICY_BUSY` otherwise).
 * `onBytes` is called with the bytes that arrived so far (the size is not known beforehand: the server writes the file as it prepares it).
 * A stream that breaks, or ends without the ZIP's end record, is an error: a half file is never handed back.
 */
export async function downloadAllPolicies(contents: boolean, signal?: AbortSignal, onBytes?: (received: number) => void): Promise<Blob> {
  const response = await fetch(`/api/v2/policy/export.zip${contents ? "?contents=true" : ""}`, { credentials: "include", signal });
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Policy download failed" })) } satisfies ApiError;
  const chunks: Uint8Array[] = [];
  let received = 0, tail = new Uint8Array(0);
  const reader = response.body?.getReader();
  for (let part = await reader?.read(); part && !part.done; part = await reader!.read()) {
    const chunk = part.value;
    chunks.push(chunk);
    received += chunk.length;
    tail = new Uint8Array([...tail, ...chunk.subarray(-ZIP_END_LENGTH)].slice(-ZIP_END_LENGTH));
    onBytes?.(received);
  }
  // The server writes no archive comment, so a whole file ends with the 22-byte end record that starts "PK\5\6".
  if (tail.length < ZIP_END_LENGTH || tail[0] !== 0x50 || tail[1] !== 0x4b || tail[2] !== 0x05 || tail[3] !== 0x06)
    throw new TypeError("Incomplete ZIP"); // the screen reads it like a broken connection
  return new Blob(chunks, { type: "application/zip" });
}
const ZIP_END_LENGTH = 22;
export const getPolicyObject = (id: string, policy: string) => call<{ object: PolicyObject }>(`/api/v2/policy/objects/${encodeURIComponent(id)}?policy=${encodeURIComponent(policy)}`, "GET");

/** The stored schedule evaluated at `asOf` by the server (closed words only); absent for an object without a schedule. */
export interface PolicyScheduleState {
  status: "active" | "upcoming" | "expired" | "always" | "unknown"; expiring: boolean;
  /** "ZONE_UNKNOWN" when the status is unknown only because the device time zone is not stored; otherwise null or absent (older service). */
  statusBasis?: "ZONE_UNKNOWN" | null;
  daysLeft?: number | null; timezoneKnown: boolean; asOf: string;
  /** True for a readable recurring schedule, false for a readable one-time one, null when the kind is unknown or the schedule unreadable; absent from an older service. */
  recurring?: boolean | null;
  /** The expiring horizon (days) this state was evaluated with; absent from an older service (14 then). */
  expiringHorizonDays?: number;
}
export interface PolicyInventoryObject extends Omit<PolicyObject, "status"> {
  scheduleState?: PolicyScheduleState | null;
  uid: string; unused: boolean | null; emptyGroup: boolean; singleMember: boolean;
  duplicateId: string | null; ruleCount: number; groupCount: number;
  /** True only when a zero/total count is proven; otherwise counts are a lower bound and usageReasons explain why. */
  usageComplete?: boolean; managementInUse?: boolean; usageReasons?: string[]; unusedReasons?: string[];
}

export interface PolicyTypeState { type: string; status: string; collectedAt: string; objects: number }

/**
 * What a Palo Alto device group's object list was built from (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.8): one row per chain scope
 * (Shared first) with the age of its evidence and its latest attempt. Present only when the stored snapshot has inventory links.
 */
export interface PolicyPanScope { scopeRef: string; scopeKind: "SHARED" | "DEVICE_GROUP" | "UNKNOWN"; scopeName: string | null; depth: number;
  collectedAt: string | null; attemptedAt: string | null; attemptStatus: string; objectCount: number | null }

export interface PolicyPanInventory { inventoryStatus: string; inventoryReason: string | null; scopes: PolicyPanScope[];
  oldestCollectedAt: string | null; inventoryNote: string }

export interface PolicyObjectPage { objects: PolicyInventoryObject[]; total: number; page: number; pageSize: number; expiringHorizonDays?: number; types: PolicyTypeState[]; usageGaps?: string[]; inventory?: PolicyPanInventory; labelFilter?: { values: string[]; containerMatches: boolean } }

export interface PolicyUsage {
  object: PolicyInventoryObject; rules: { policyId: string; policyName: string; layerRef: string; layerName: string; ruleId: string; number: number }[];
  groups: { id: string; uid: string; name: string; type: string }[]; ruleCount: number; groupCount: number; page: number; pageSize: number;
  usageComplete?: boolean; managementInUse?: boolean; usageReasons?: string[];
}

export interface PolicyInstallation {
  id: string; policyId: string; policyName: string; name: string; deviceId: string;
  targeted: boolean | null; allTargets: boolean; installed: boolean | null;
}

export interface PolicyInstallationPage { installations: PolicyInstallation[]; total: number; page: number; pageSize: number; types: PolicyTypeState[] }

const policyDomainPath = (source: string, domain: string, view: string, page: number, q = "") =>
  `/api/v2/policy/domains/${encodeURIComponent(domain)}/${view}?source=${encodeURIComponent(source)}&page=${page}&q=${encodeURIComponent(q)}`;

export const getPolicyObjects = (source: string, domain: string, page = 0, q = "", type = "", hygiene = "", sort = "", order = "", scheduleState = "", labels = "") =>
  call<PolicyObjectPage>(`${policyDomainPath(source, domain, "objects", page, q)}&type=${encodeURIComponent(type)}&hygiene=${encodeURIComponent(hygiene)}${policySortParam(sort, order)}${scheduleState ? `&scheduleState=${encodeURIComponent(scheduleState)}` : ""}${labels ? `&labels=${encodeURIComponent(labels)}` : ""}`, "GET");

/**
 * The Objects tab's list for the same search, type, hygiene filter, schedule state and sort, as one CSV file (no paging; the server holds
 * at most 20000 rows, each with the object's usage and a time object's evaluated schedule state). `capped` is true when the file holds
 * fewer objects than matched (`X-Rows-Capped`). Read-only, from the stored inventory.
 */
export async function downloadPolicyObjects(source: string, domain: string, q = "", type = "", hygiene = "", sort = "", order = "", scheduleState = ""): Promise<{ blob: Blob; capped: boolean }> {
  const response = await fetch(`/api/v2/policy/domains/${encodeURIComponent(domain)}/objects.csv?source=${encodeURIComponent(source)}&q=${encodeURIComponent(q)}&type=${encodeURIComponent(type)}&hygiene=${encodeURIComponent(hygiene)}${policySortParam(sort, order)}${scheduleState ? `&scheduleState=${encodeURIComponent(scheduleState)}` : ""}`, { credentials: "include" });
  // The same error shape as `call` (and downloadPolicyRules), so the bulkhead's 503 POLICY_BUSY reads as a wait on the export too.
  if (!response.ok) throw { status: response.status, body: await response.json().catch(() => ({ error: "Objects export failed" })) } satisfies ApiError;
  return { blob: await response.blob(), capped: response.headers.get("X-Rows-Capped") === "true" };
}

export const getPolicyUsage = (source: string, domain: string, uid: string, page = 0, sort = "", order = "") =>
  call<PolicyUsage>(`${policyDomainPath(source, domain, "object-usage", page)}&uid=${encodeURIComponent(uid)}${policySortParam(sort, order)}`, "GET");

export const getPolicyInstallations = (source: string, domain: string, page = 0, q = "", policy = "", sort = "", order = "") =>
  call<PolicyInstallationPage>(`${policyDomainPath(source, domain, "installation", page, q)}&policy=${encodeURIComponent(policy)}${policySortParam(sort, order)}`, "GET");

export type PolicyCollectionSource = { sourceId: string; sourceName: string; vendor: string; collection?: PolicyCollectionStatus };

export const listPolicySources = () => call<{ sources: PolicyCollectionSource[]; canCollect: boolean; canCancel?: boolean }>("/api/v2/policy/sources", "GET");

/** The one-time Panorama config-log re-read (server mode CONFIG_LOG_BACKFILL) has no UI: the orchestrator starts it under a one-time authorization. */
/** `OBJECTS` is not a policy read: the object lists of one Check Point domain alone (`domainRef` required). */
export type PolicyCollectionMode = "CHANGED_ONLY" | "FULL" | "OBJECTS";

export const collectPolicies = (sourceId: string, domainRef = "", mode: PolicyCollectionMode = "CHANGED_ONLY") => call<{ jobId: string }>(
  `/api/v2/policy/sources/${encodeURIComponent(sourceId)}/collect`, "POST", { domainRef, mode });

export type PolicyUnknownPart = { part: "NAT" | "UNKNOWN"; reasonCode: "VENDOR_NAME_NOT_UNIQUE" | "UNKNOWN"; units: number };

export type PolicyCollectionStatus = { mode?: "OBJECTS"; typesRead?: number; typesUnread?: number; domainsReused?: number; domainsCollected?: number; rulesReused?: number; domains?: { containerId: string; status: "COLLECTING" | "COLLECTED" | "REUSED"; complete?: boolean; rules: number; publishTime?: string; hitsCollectedAt?: string }[]; unknownParts?: PolicyUnknownPart[]; cancelRequested?: boolean; jobId: string; state: string; outcome?: string; reason: string; step: number; total: number; layer?: number; layers?: number; rulesFetched?: number; packagesDone?: number; packagesTotal?: number; domainsDone?: number; domainsTotal?: number; startedAt?: string; lastActivityAt?: string; readTimeoutSeconds?: number; gapUnits?: number; unitFailureCodes?: string[]; collectedAt?: string; hasTranscript?: boolean };

export const getPolicyCollectionStatus = (id: string) => call<PolicyCollectionStatus>(`/api/v2/policy/collections/${encodeURIComponent(id)}`, "GET");

export interface PolicyLookupQuery {
  source: string; destination: string; service: string; sourceZone?: string; destinationZone?: string; target?: string; context?: string;
}

export interface PolicyLookupRule {
  ruleId: string; number: number; name: string; sectionId: string; sectionName: string; action: string; lookupReason?: string;
  /**
   * The rule's time state at the lookup's own instant (`schedulesAsOf` of the result), the words and the schedule projection of the
   * rules list. Absent for a rule with no time limit (and from an older server); an unreadable state is sent as "unknown".
   */
  timeStatus?: string; expiring?: boolean; timeStatusReason?: "TIMEZONE_UNKNOWN"; schedules?: PolicySchedule[];
  /** One evaluated state per entry of `schedules`, judged at the lookup's instant; absent from an older server. */
  scheduleStates?: PolicyScheduleState[];
}

export interface PolicyLookupDecision {
  verdict: "ALLOWED" | "DENIED" | "PARTIAL" | "UNKNOWN"; lookupReason: string;
  /** The Check Point layer whose end decided, when no rule did. */
  endLayerName?: string;
  decidingRule: PolicyLookupRule | null; undecidableRules: PolicyLookupRule[];
}

/** A rule the lookup left out because every schedule it names is proven expired (skippedExpiredTotal counts all of them; the rows are capped). */
export interface PolicyLookupSkippedRule { ruleId: string; number: number; name: string }
export interface PolicyLookupResult extends PolicyLookupDecision {
  /** As on the policy: the answer is from stored rules; NOT_DELIVERED says the manager no longer delivers them. */
  delivery?: PolicyMetadata["delivery"]; deliveryNote?: string;
  policyId: string; collectedAt: string; limitations: string;
  /** The instant rule schedules were judged at (absent from a result stored before it existed). */
  schedulesAsOf?: string; skippedExpiredRules?: PolicyLookupSkippedRule[]; skippedExpiredTotal?: number;
  query: { querySource: string; queryDestination: string; queryService: string };
  parts: (PolicyLookupDecision & { querySource: string; queryDestination: string })[];
}

export const lookupPolicy = (id: string, query: PolicyLookupQuery) =>
  call<PolicyLookupResult>(`/api/v2/policy/policies/${encodeURIComponent(id)}/lookup`, "POST", query);

export interface OfflineAnalysisSummary {
  id: string; policyId: string; fileName: string; uploader: string; createdAt: string;
  rowCount: number; periodStart: string; periodEnd: string;
  /** Rule object usage (RULE_OBJECT_USAGE_CONTRACT.md): absent from an analysis stored before the modes existed, which is a whole-policy one. */
  mode?: OfflineAnalysisMode; ruleId?: string | null;
}

export type OfflineAnalysisMode = "ONE_RULE" | "WHOLE_POLICY";

export type RuleObjectDimension = "source" | "destination" | "service";

export type RuleObjectState = "USED" | "NOT_SEEN" | "NOT_AUDITABLE" | "UNKNOWN";

/** One object or nested member of a rule cell, in tree order; `parentId` is null for an object the rule names directly. */
export interface RuleObjectUsage {
  dimension: RuleObjectDimension; objectId: string; name: string; parentId: string | null; depth: number;
  state: RuleObjectState; flowCount: number; reason?: string | null;
  /** First and last time the object was seen in the file (ISO-8601 UTC text). Absent from an analysis stored before the field existed and for every state but USED; both or none. */
  firstSeen?: string | null; lastSeen?: string | null;
}

export interface RuleCellStates { dimension: RuleObjectDimension; used: number; notSeen: number; notAuditable: number; unknown: number }

export interface OfflineRule {
  ruleId: string; name: string; number: number; action: string; sectionName: string; flowCount: number;
  firstTime: string; lastTime: string; distinctSources: number; distinctDestinations: number; distinctServices: number;
  topObserved: { observedSource?: string; observedDestination?: string; observedService?: string; count: number }[];
  zeroTraffic: string; severity: string; memberStatus: string; lookupReason?: string;
  unseenMembers: { memberId: string; name: string; dimension: string }[];
  narrowing: { memberStatus?: string; suggestionNote?: string; observedSource?: string[]; observedDestination?: string[];
    observedService?: string[]; coveragePercent?: number; coveredFlows?: number; caution?: string; mayAllowUnobserved?: boolean };
  /** One-rule mode: every object and nested member of the rule's source, destination and service cells. Whole-policy mode: a capped list (NOT_SEEN first), see objectUsageTruncated. */
  objectUsage?: RuleObjectUsage[];
  /** Whole-policy mode only (ROU ledger L7). */
  attributionChangedRows?: number;
  objectStates?: { used: number; notSeen: number; notAuditable: number; unknown: number };
  /** The same counts per rule cell, over every entry (not only the capped list). Absent from an analysis stored before the field existed. */
  objectStatesByCell?: RuleCellStates[];
  objectUsageTruncated?: boolean;
  /** How many objects of this rule are UNKNOWN, per reason, over every entry (not only the capped list). Absent from an analysis stored before the field existed. */
  objectUnknownReasons?: { objectReason: string; count: number }[];
  /** Whole-policy mode with a rule column: flows the log gave to this rule while the lookup engine could not decide, per reason. */
  unknownStats?: { statReason: string; count: number }[];
}

export interface OfflineAnalysisResult extends OfflineAnalysisSummary {
  /** Collection time of the stored policy snapshot the sample was evaluated against; absent from an analysis stored before it was recorded. */
  collectedAt?: string | null;
  flowCount: number; attributedFlows: number; invalidRows: number; agreementCount: number; disagreementCount: number;
  comparisonUnknownCount: number; comparisonEnabled: boolean; comparisonNote: string; attributionNote: string; limitations: string; caution: string;
  parseStats: { statReason: string; count: number }[]; unknownStats: { statReason: string; count: number }[];
  verdictStats: { statReason: string; count: number }[]; rules: OfflineRule[];
  /** One-rule mode: rows that belong to other rules, counted and set aside. */
  otherRuleRows?: number;
  /** One-rule mode: of otherRuleRows, the rows the log gives to another rule while the lookup engine decides this rule (ROU-10); absent when there are none. */
  otherRuleRowsEngineThisRule?: number;
  /** Whole-policy mode with a rule column: reasons every evaluated flow carries, said once; policyLimitedFlows is the number of evaluated flows they apply to. */
  policyLimitations?: { statReason: string }[]; policyLimitedFlows?: number;
  /** Whole-policy mode with a rule column: of attributedFlows, the flows whose rule the log itself named; the rest were attributed by the lookup engine. Absent from an older analysis. */
  attributedByLogRule?: number;
  /** An analysis made by an upload bound by rule identity (D17): where this policy's rows came from. Counters only. */
  binding?: { uploadId?: string; policyRows?: number; policyFlows?: number; totalRows?: number; totalFlows?: number; policiesInUpload?: number };
}

export function listOfflineAnalyses(policy: string, page = 0): Promise<{ analyses: OfflineAnalysisSummary[]; canManage: boolean }> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/offline-analyses?page=${page}`, "GET");
}

export function getOfflineAnalysis(id: string): Promise<OfflineAnalysisResult> {
  return call(`/api/v2/policy/offline-analyses/${encodeURIComponent(id)}`, "GET");
}

async function offlineMutation<T>(path: string, method: "POST" | "DELETE", body?: FormData): Promise<T> {
  const token = await csrfToken();
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(path, { method, credentials: "include", body,
    headers: token ? { "X-CSRF-Token": token } : {} }, 600_000);
  if (epoch === maskingEpoch) noteMasking(response);
  const parsed = await response.json().catch(() => ({}));
  if (!response.ok) throw { status: response.status, body: parsed } satisfies ApiError;
  return parsed as T;
}

/** `mapping` is the column mapping; One-rule mode adds the chosen rule to it as `ruleId` (the server reads both from the one JSON part). */
export function uploadOfflineAnalysis(policy: string, file: File, mapping: Record<string, string>): Promise<{ id: string }> {
  const body = new FormData(); body.append("mapping", JSON.stringify(mapping)); body.append("file", file);
  return offlineMutation(`/api/v2/policy/policies/${encodeURIComponent(policy)}/offline-analyses`, "POST", body);
}

/** One proposed narrower rule: exact entries and what each rests on. */
export interface TighteningRule {
  position: number; source: string[]; destination: string[]; service: string[]; distinctFlows: number; flowCount: number; firstSeen: string; lastSeen: string; daysSeen?: number;
}
/** The same traffic in one rule; `selectable` only when it opens nothing that was not observed. The lists are absent when too long. */
export interface TighteningSingleRule {
  selectable: boolean; combinations: string; unobservedCombinations: string; source?: string[]; destination?: string[]; service?: string[];
}
/** The answer of one rule-tightening upload. It is never stored; combination counts are decimal strings (they can pass 2^53). */
export interface RuleTighteningResult {
  status: string; reasons: string[]; ruleId: string; collectedAt?: string; limitations: string[]; evidenceGaps?: string[];
  distinctFlows?: number; rulesNeeded?: number; proposedRules?: TighteningRule[]; singleRule?: TighteningSingleRule; placement?: string;
  combinationsBefore?: string; combinationsAfter?: string; flowsSeenOnOneDay?: number;
  evidence?: { observedDays: number; periodStart: string; periodEnd: string; ruleRows: number; rowCount: number; leftOutRows?: number;
    /** Only for a rule with a NOT source or destination: the rows left out because the rule excludes one of their addresses. */
    excludedAddressRows?: number };
  afterRemoval?: { outcome: string; laterAllowRules: number; undecidedRules: number; coveredByLaterAllow: boolean };
  /** Names the offered rules; sent back so that the server refuses another result. */
  resultSha256?: string;
  /** True only when the server would accept a choice into a cleanup run from this user. */
  canSendToCleanup?: boolean;
  /** Names the rules of every level; sent back with a write preview. */
  levelsSha256?: string;
  /**
   * What narrowing only some of the cells gives. It may come without `proposedRules`. The option marked `exact` is the result above;
   * in the rules of the others a null cell stays exactly as in the rule today.
   */
  narrowing?: {
    cells: { cell: string; verdict: string; reason: string; observedValues: number; entries: number; growth: string; lateValues: number; dynamicPorts?: number }[];
    options: {
      id: string; cells: string[]; exact: boolean; available: boolean; reason: string; rulesNeeded: number; combinationsAfter?: string;
      rules?: (Omit<TighteningRule, "source" | "destination" | "service"> & { source: string[] | null; destination: string[] | null; service: string[] | null })[];
    }[];
    /** An option id, or empty when none is recommended. */
    recommended: string;
  };
  /**
   * Present only when the reply packets column was mapped. The numbers count destination and port pairs of the whole log, also when
   * the unanswered ones are left out (`leftOut`); the list holds at most 200 of them.
   */
  replies?: {
    leftOut: boolean; answered: number; unanswered: number; oneWay: number; unknown: number;
    unansweredFlows: number; unansweredRows: number; unansweredCount: number;
    unansweredEndpoints: { destination: string; service: string; flowCount: number; sources: number; firstSeen: string; lastSeen: string }[];
    unansweredEndpointsTotal: number;
  };
  /**
   * Present only when `practical` was asked for: a second proposal made of findings the operator can switch off. `replay` is null for a
   * log that is too short or has no times; the `network*` keys belong to the effect NETWORK.
   */
  practical?: {
    findings: {
      id: string; kind: string; applied: boolean; effect: string; values: string[]; valuesTotal: number; network?: string; networkName?: string | null;
      networkAddresses?: number; scanDay?: string; scanDestinations?: number; scanPorts?: number; distinctFlows: number; flowCount: number; daysSeen: number; firstSeen: string; lastSeen: string;
    }[];
    rules: (TighteningRule & { unobservedCombinations: string })[];
    rulesExact: number; rulesPractical: number; coveredFlows: number; coveredCount: number; leftOutFlows: number; leftOutCount: number;
    unobservedCombinations: string;
    replay: { learnedDays: number; replayedDays: number; replayedCount: number; exactCut: number; practicalCut: number } | null;
    reasons: string[];
    /** Two further proposals, `EXACT_CLEAN` and `FEWEST`; absent in an answer of an older server. `rules` is empty when `reasons` is not. */
    levels?: {
      id: string; rules: (TighteningRule & { unobservedCombinations: string })[]; ruleCount: number; unobservedCombinations: string;
      coveredFlows: number; coveredCount: number; leftOutFlows: number; leftOutCount: number;
      replay: { learnedDays: number; replayedDays: number; replayedCount: number; cut: number } | null;
      reasons: string[];
    }[];
  };
}
/** Narrower rules for one broad rule from one log file. `mapping` is the column mapping and must name the rule column. */
export function tightenRule(policy: string, ruleId: string, file: File, mapping: Record<string, string>): Promise<RuleTighteningResult> {
  const body = new FormData(); body.append("mapping", JSON.stringify({ ...mapping, ruleId })); body.append("file", file);
  return offlineMutation(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-tightening`, "POST", body);
}

export type RuleWriteLevel = "EXACT" | "EXACT_CLEAN" | "PRACTICAL" | "FEWEST";
/** One entry of a cell. SAME is the old rule's own cell, `anchorObjects` are its names. */
export interface RuleWriteEntry {
  state: "FOUND" | "NEW" | "SAME" | "CANNOT_TELL"; type?: string | null; value?: string | null; name?: string | null; anchorObjects: string[]; why?: string | null;
}
export interface RuleWriteRule {
  state: "TO_WRITE" | "ALREADY_THERE" | "CANNOT_TELL"; name: string; comment: string;
  source: RuleWriteEntry[]; destination: RuleWriteEntry[]; service: RuleWriteEntry[];
  place?: { number: number | null; name: string | null };
  /** The proof that the rule is not wider than the old one; absent while the server does not check it. */
  notWider?: string | { verdict: string; reason?: string; why?: string } | null; notWiderReason?: string;
}
export interface RuleWriteNotice { code: string; text: string }
/** What writing the chosen rules would do. Read only: nothing is stored or sent to a manager. */
export interface RuleWritePreview {
  vendor: string; policy: { id: string; name: string }; layer: string; dataTime?: string; level: RuleWriteLevel;
  /** Whether this person may make the rule change job; what the plan itself refuses stands in `plan`. */
  /** `rehearsal`: Palo Alto, where only a rehearsal job can be made and this person may make it. */
  writing?: { available: boolean; reason?: string; rehearsal?: boolean };
  /** Check Point only: the policy domain's stored object lists. `readAt` null: not every list the plan uses was read whole. */
  objectLists?: { sourceId: string; domainRef: string; readAt: string | null; canRefresh: boolean };
  anchor: { uid: string; number: number | null; name: string | null };
  plan: {
    /** The oldest stored object list the plan read; shown for Palo Alto, which has no `objectLists`. */
    objectsCollectedAt?: string | null;
    rules: RuleWriteRule[]; labels: { anchorUid: string; comment: string; changed: boolean }[];
    newObjects: { name: string; type: string; value: string }[]; warnings: RuleWriteNotice[]; refusals: RuleWriteNotice[];
  };
}
/** `mapping` is the one of the analysis; the server computes the rules again from the same file and refuses another result. */
export function previewRuleWrite(policy: string, ruleId: string, file: File, mapping: Record<string, string>,
  choice: { level: RuleWriteLevel; positions: readonly number[]; requestNumber: string; resultSha256: string }): Promise<RuleWritePreview> {
  const body = new FormData();
  body.append("mapping", JSON.stringify({ ...mapping, ruleId, level: choice.level, positions: choice.positions.join(","),
    requestNumber: choice.requestNumber, resultSha256: choice.resultSha256 }));
  body.append("file", file);
  return offlineMutation(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-tightening/write-preview`, "POST", body);
}

/**
 * The same upload kept as a rule change job, a rehearsal unless chosen otherwise on the job's page. Nothing is sent to a
 * manager: a person approves the job there.
 */
export function createRuleWriteJob(policy: string, ruleId: string, file: File, mapping: Record<string, string>,
  choice: { level: RuleWriteLevel; positions: readonly number[]; requestNumber: string; resultSha256: string }): Promise<{ jobId: string }> {
  const body = new FormData();
  body.append("mapping", JSON.stringify({ ...mapping, ruleId, level: choice.level, positions: choice.positions.join(","),
    requestNumber: choice.requestNumber, resultSha256: choice.resultSha256 }));
  body.append("file", file);
  return offlineMutation(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-tightening/write-job`, "POST", body);
}

/** What the operator chose from one result; `positions` belong to SEVERAL only, `waitDays` absent means the server's default. */
export interface TighteningChoice {
  choice: "SEVERAL" | "SINGLE"; resultSha256: string; positions?: readonly number[]; reason?: string; waitDays?: number;
}
/** Sends the choice into a NARROWING cleanup run. The server computes the rules again from the same file and columns. */
export function sendTighteningToCleanup(policy: string, ruleId: string, file: File, mapping: Record<string, string>,
  { choice, resultSha256, positions, reason, waitDays }: TighteningChoice): Promise<{ cleanupRun: { runId: string } }> {
  const body = new FormData();
  body.append("mapping", JSON.stringify({ ...mapping, ruleId, choice, resultSha256,
    ...(positions ? { positions: positions.join(",") } : {}), ...(reason ? { reason } : {}),
    ...(waitDays === undefined ? {} : { waitDays: String(waitDays) }) }));
  body.append("file", file);
  return offlineMutation(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-tightening/cleanup-run`, "POST", body);
}

/** What became of the rows of one upload bound by rule identity (ROU ledger amendment D17); counters only, never an identity value. */
export interface OfflineBinding {
  totalRows: number; totalFlows: number; storedPolicies: number; otherRuleRows: number;
  rows: Record<string, number>; flows: Record<string, number>;
}

export interface OfflineBoundAnalysis { id: string; policyId: string; rowCount: number; flowCount: number; attributedFlows: number }

export interface OfflineBoundUpload { id: string; uploadId: string; analyses: OfflineBoundAnalysis[]; binding: OfflineBinding }

/** An upload with no policy: the service gives each row to the stored policy that holds its rule identity. Needs the `rule` column in the mapping. */
export function uploadBoundOfflineAnalysis(file: File, mapping: Record<string, string>): Promise<OfflineBoundUpload> {
  const body = new FormData(); body.append("mapping", JSON.stringify(mapping)); body.append("file", file);
  return offlineMutation("/api/v2/policy/offline-analyses", "POST", body);
}

export function deleteOfflineAnalysis(id: string): Promise<{ deleted: boolean }> {
  return offlineMutation(`/api/v2/policy/offline-analyses/${encodeURIComponent(id)}`, "DELETE");
}

/** includeInitial also lists a policy's initial baseline capture (every rule "added" when no baseline existed). */
export interface PolicyChangeFilters { from: string; to: string; policy: string; device: string; actor: string; changeType: string; field: string; q: string; includeInitial?: boolean }

export interface PolicyChangeRow {
  revision: string; currentSnapshotLabel?: boolean; policyId: string; policyName: string; targets: PolicyTarget[]; ruleId: string;
  number: number | null; name: string; changedOn: string; observedAtCollection: boolean;
  changedBy: string; changeType: string; changedFields: string[]; changes: { field: string; before: unknown; after: unknown }[];
  /** The collection that recorded the revision (UTC ISO); groups the list. */
  collectedAt?: string; initialCapture?: boolean;
  /** Palo Alto: how the administrator was resolved from the Panorama config log. AMBIGUOUS carries the candidate count only. */
  actorState?: "MATCHED" | "AMBIGUOUS"; actorCandidates?: number;
  targetDevices?: PolicyFirewallRef[];
  /** Additive provenance split (design 2026-12-02): who and when kept apart. `actorName` is null when unnamed or ambiguous. */
  actorName?: string | null; attributionState?: AttributionState; actorReason?: string | null;
  changedAt?: string | null; changedAtBasis?: ChangedAtBasis; observedAt?: string | null;
}
export type AttributionState = "VENDOR_STAMPED" | "MATCHED" | "AMBIGUOUS" | "UNKNOWN" | "UNSUPPORTED";
export type ChangedAtBasis = "VENDOR_STAMP" | "OBSERVED_AT_COLLECTION";

export interface PolicyChangesPage {
  rows: PolicyChangeRow[]; summary: { total: number; actors: number; rules: number; counts: Record<string, number>; initialCaptures?: number; initialCapturesIncluded?: boolean };
  nextCursor: string; rangeStart: string; rangeEnd: string;
}

const changeParams = ({ includeInitial, ...filters }: PolicyChangeFilters) => {
  const params = new URLSearchParams({ ...filters });
  if (includeInitial) params.set("includeInitial", "true");
  return params;
};

export const getPolicyChanges = (filters: PolicyChangeFilters, cursor = "") =>
  call<PolicyChangesPage>(`/api/v2/policy/changes?${changeParams(filters)}&cursor=${encodeURIComponent(cursor)}`, "GET");

/** The candidate administrators of an AMBIGUOUS change; authorised roles only (403 for the masked persona). */
export const getPolicyActorCandidates = (revision: string) =>
  call<{ revision: string; candidates: string[] }>(`/api/v2/policy/changes/actor-candidates?revision=${encodeURIComponent(revision)}`, "GET");

export async function downloadPolicyChanges(filters: PolicyChangeFilters) {
  const response = await fetch(`/api/v2/policy/changes.csv?${changeParams(filters)}`, { credentials: "include" });
  if (!response.ok) {
    await response.text().catch(() => {}); // consume the error body: an unread no-store body leaves the request pending in Chrome
    throw new Error("Change export failed");
  }
  return response.blob();
}

// ---- Policy Change Investigation (contract POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16, sections 3, 7, 11, 12, 18) ----
/** The typed run request: only these parameters are ever sent (no command, path or SQL from the browser). `start`/`end` are local date-times in `zone`, optionally with an explicit offset. */
export interface PolicyInvestigationRequest {
  start: string; end: string; zone: string; policies: readonly string[]; actors: readonly string[];
  vendor?: string; changeType?: string; grade?: string; field?: string; timeStatus?: string; includeInitial?: boolean;
}
/**
 * The definition of an object at the change (contract section 10.3): the object type and the closed keys only. In the masked projection an
 * entry the view may not show is the word "Withheld in AIView", and a definition of an object of unknown type is that word as a whole.
 */
export interface InvestigationDefinition { type?: string | null; values?: string[]; members?: string[]; protocol?: string[]; ports?: string[]; negated?: boolean }
/**
 * A reference of a cell: the name recorded at capture, with how it was resolved: NAME_AT_CAPTURE or UNRESOLVED_AT_CAPTURE, and, for a
 * revision that has object rows, DEFINITION_AT_CHANGE with the stored `definition`. `definitionStatus` is present only on such a revision:
 * RECORDED, UNRESOLVED (the snapshot did not carry the definition) or CAP_REACHED (the per-change object cap left it out).
 */
export interface InvestigationRef {
  id?: string | null; name?: string | null; resolution?: string | null; definitionStatus?: string | null; definition?: InvestigationDefinition | string | null;
}
/** Whether every object a changed cell referenced was stored for this revision; present only on a revision that has object rows. */
export interface InvestigationObjectCoverage { status: "RECORDED" | "INCOMPLETE" | string; reason?: string | null; objectsStored?: number; objectsNotStored?: number }
/** `{negated, refs[]}`, a list, a scalar, or null. */
export type InvestigationCellValue = { negated?: boolean; refs?: InvestigationRef[] } | readonly unknown[] | string | number | boolean | null;
export interface InvestigationCell {
  cell: string; before: InvestigationCellValue | undefined; after: InvestigationCellValue | undefined;
  fieldStatus: "CHANGED" | "UNCHANGED" | "UNAVAILABLE" | string;
  contextStatus?: string | null; beforeAlt?: InvestigationCellValue | undefined; afterAlt?: InvestigationCellValue | undefined;
}
export interface InvestigationTarget { deviceId?: string | null; label?: string | null; enrolled?: boolean | "UNKNOWN" | null }
/** One target gateway and virtual context: the P1 monitoring state now (`atChange` is always UNKNOWN) and the disclosure sentence. */
export interface InvestigationInstallation {
  deviceId?: string | null; label?: string | null; context?: string | null; enrolled?: boolean | "UNKNOWN" | null;
  state?: string | null; atChange?: string | null; basis?: string | null; disclosure?: string | null;
}
export interface InvestigationRow {
  revisionId: string; policyId: string; policyName?: string | null; sourceId?: string | null; sourceName?: string | null; containerId?: string | null; containerName?: string | null;
  vendor?: string | null; targets?: InvestigationTarget[]; ruleKey?: string | null; identityFallback?: boolean; ruleId?: string | null; ruleName?: string | null;
  position?: number | null; positionBasis?: string | null; moved?: string | null; sectionName?: string | null; container?: string | null; layerName?: string | null;
  layerId?: string | null; layerIdStatus?: string | null;
  changeType: string; initialCapture?: boolean; indirectDiff?: boolean; netOfEdits?: boolean; beforeState?: string | null; afterState?: string | null;
  changedAt?: string | null; changedAtLocal?: string | null; vendorDate?: string | null; timeBasis?: string | null; timeStatus?: string | null;
  eventWindow?: { after?: string | null; afterLocal?: string | null; notAfter?: string | null; notAfterLocal?: string | null } | null;
  observedAt?: string | null; observedAtLocal?: string | null; lowerBoundBasis?: string | null; fallbackHorizonHours?: number | null; observedAfterRangeEnd?: boolean;
  actor?: string | null; grade?: string | null; actorReason?: string | null; ambiguousCount?: number | null;
  changedFields?: string[]; contextStatus?: string | null; cells?: InvestigationCell[]; comment?: string | null; objectCoverage?: InvestigationObjectCoverage | null;
  configurationStatus?: string | null; installationStatus?: string | null; installationAtChange?: string | null; enforcementStatus?: string | null;
  installation?: InvestigationInstallation[];
  sharedRule?: { shared?: boolean; policies?: number } | null;
}
export interface InvestigationCoveragePolicy {
  policyId: string; policyName?: string | null; vendor?: string | null; status: "READ" | "UNSUPPORTED" | string;
  historyStart?: string | null; historyStartLocal?: string | null; beforeHistoryStart?: string | null; lastSnapshotAt?: string | null; lastSnapshotAtLocal?: string | null;
  snapshotRuleComplete?: boolean | null; failureReasons?: string[]; historyCapture?: string | null; historyNotCapturedSince?: string | null;
  incompleteRunsInRange?: number | null; collection?: string | null; skipsAndAmbiguousKeys?: string | null; vendorLimits?: string[];
}
export interface InvestigationHypothesis {
  kind: "SPLIT" | "MERGE" | "NOT_EVALUABLE" | string; confidence: "HIGH" | "MEDIUM" | null; policyId?: string | null; batchObservedAt?: string | null;
  fromRevisionIds?: (string | number)[]; toRevisionIds?: (string | number)[];
  cells?: { cell: string; state: "EXACT" | "REFS_RETAINED" | "REFS_DROPPED" | "REFS_INTRODUCED" | string }[];
  competingHypotheses?: number; nameDerivedIdentity?: boolean; reason?: string | null;
}
export interface InvestigationHypotheses {
  status: "EVALUATED" | "NOT_EVALUATED_BUDGET" | string; label: string; items: InvestigationHypothesis[];
  counts?: { candidateRows?: number; hypotheses?: number; notEvaluable?: number };
}
export interface PolicyInvestigationResponse {
  contract?: string; projection: "RAW" | "MASKED" | string;
  range: { start: string; end: string; startLocal?: string; endLocal?: string; zone: string; halfOpen?: boolean };
  selection?: { policies?: string[]; actors?: string[]; filters?: Record<string, unknown> };
  summary: { rows: number; rowsCountOnce: number; byChangeType?: Record<string, number>; byGrade?: Record<string, number>; byTimeStatus?: Record<string, number> };
  rows: InvestigationRow[]; rowsNotListed?: number;
  actorPicker?: { values: string[]; more?: number };
  coverageLine?: { selectedActors: number; notAttributedInScope: number; byGrade?: Record<string, number>; unknownByReason?: Record<string, number> };
  coverage: { completeness: string; statement: string; policies: InvestigationCoveragePolicy[]; counts?: Record<string, number>; budget?: Record<string, number> };
  /** Present only when the server evaluated related changes (contract section 12); absence is not an error. */
  hypotheses?: InvestigationHypotheses;
  /** When the installation state of the rows was read (the evaluation time of the run), not when the changes happened. */
  installationAsOf?: string | null;
}

/** The query string of the run and of its CSV twin: `policy` and `actor` repeat, the closed filters are sent only when set. */
export function policyInvestigationQuery(request: PolicyInvestigationRequest): URLSearchParams {
  const params = new URLSearchParams();
  params.set("start", request.start); params.set("end", request.end); params.set("zone", request.zone);
  for (const policy of request.policies) params.append("policy", policy);
  for (const actor of request.actors) params.append("actor", actor);
  for (const key of ["vendor", "changeType", "grade", "field", "timeStatus"] as const) {
    const value = request[key];
    if (value) params.set(key, value);
  }
  if (request.includeInitial) params.set("includeInitial", "true");
  return params;
}

export const getPolicyChangeInvestigation = (request: PolicyInvestigationRequest) =>
  call<PolicyInvestigationResponse>(`/api/v2/policy/change-investigation?${policyInvestigationQuery(request)}`, "GET");

/** The CSV twin (security_admin only); a refusal keeps its status and closed error word, as the JSON routes do. */
export async function downloadPolicyChangeInvestigation(request: PolicyInvestigationRequest): Promise<Blob> {
  const response = await fetch(`/api/v2/policy/change-investigation.csv?${policyInvestigationQuery(request)}`, { credentials: "include" });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw { status: response.status, body } satisfies ApiError;
  }
  return response.blob();
}

/** The candidate administrators of one AMBIGUOUS investigation row; security_admin only (403 WITHHELD_IN_AIVIEW otherwise). */
export const getPolicyInvestigationActorCandidates = (revision: string) =>
  call<{ revision: string; candidates: string[] }>(`/api/v2/policy/change-investigation/actor-candidates?revision=${encodeURIComponent(revision)}`, "GET");

// ---- Change feed (Operations > Change feed; mockup 2026-10-17 screen 3, PO 2026-10-20) -------------------------
export type ChangeKind = "USER" | "NEXUS_JOB" | "DEVICE_EVENT";

export interface ChangeFeedEvent {
  readonly key: string;
  readonly kind: ChangeKind;
  readonly source: string;
  /** The ordering instant (ISO). For a DEVICE_LOCAL event this is the device text read as Europe/Istanbul, for ordering only. */
  readonly time: string;
  readonly time_basis: "UTC" | "DEVICE_LOCAL";
  /** The verbatim device-clock text when `time_basis` is DEVICE_LOCAL; null otherwise. */
  readonly device_time: string | null;
  readonly vendor: string | null;
  readonly device_id: string | null;
  readonly device_name: string | null;
  readonly actor: string | null;
  readonly what: string;
  readonly detail: string | null;
  readonly tone: "OK" | "WARN" | "BAD" | "NEUTRAL" | "UNKNOWN";
  readonly diff: readonly { readonly op: "-" | "+" | " "; readonly text: string }[];
  readonly links: { readonly device: string | null; readonly policy_id: string | null; readonly rule_id: string | null; readonly job_id: string | null; readonly job_type: string | null };
  /** Additive provenance of a stored rule revision (policy_rule_history only): closed state and reason, the time split, the collection batch. */
  readonly actor_state?: AttributionState | null;
  readonly actor_reason?: string | null;
  readonly changed_at?: string | null;
  readonly changed_at_basis?: ChangedAtBasis | null;
  readonly observed_at?: string | null;
  readonly targets?: readonly string[];
  readonly batch?: { readonly key: string; readonly kind: string; readonly policy_id: string; readonly observed_at: string | null } | null;
}

export interface ChangeFeedCoverage { readonly source: string; readonly kind: ChangeKind; readonly state: string; readonly note: string; readonly events: number }
/** One device of the "last successful read per device" block: the newest primary configuration read and whether a read failed after it. */
export interface ChangeFeedReadRow {
  readonly device_id: string;
  readonly device_name: string;
  readonly vendor: string | null;
  readonly state: "READ" | "LAST_READ_FAILED" | "NEVER_READ";
  /** The collection time of the newest successful read (ISO); null when the device was never read. */
  readonly newest_read_at: string | null;
  /** True when the newest read is older than `stale_after_hours`: changes since may be missing. */
  readonly stale: boolean;
  /** Configuration jobs that failed after the newest read (inside the failure look-back). */
  readonly failed_reads_since: number;
}
export interface ChangeFeedReadBlock {
  readonly state: "OK" | "UNAVAILABLE";
  readonly note: string;
  readonly stale_after_hours: number;
  readonly failure_lookback_days: number;
  readonly cap: number;
  /** OK, CAPPED (the job records hit their bound) or UNAVAILABLE (whether a read failed is unknown). */
  readonly failed_reads: "OK" | "CAPPED" | "UNAVAILABLE";
  readonly counts: { readonly read: number; readonly last_read_failed: number; readonly never_read: number; readonly stale: number } | null;
  readonly total: number;
  readonly shown: number;
  readonly more: number;
  readonly rows: readonly ChangeFeedReadRow[];
}

/** The closed state of one scheduled read family's switch; UNKNOWN when the switch could not be read (never ON). */
export type AutomaticReadState = "ON" | "OFF" | "LOCKED" | "UNKNOWN";
/** What the policy read of the next discovery window does (the same rule the worker applies). */
export type AutomaticReadMode = "FULL" | "CHANGED_ONLY";
/** One scheduled read family: the configuration refresh, or the discovery refresh after which Check Point and Palo Alto policy is collected. */
export interface ChangeFeedAutomaticRead {
  readonly family: string;
  readonly label: string;
  readonly feeds: string;
  readonly state: AutomaticReadState;
  /** True or false, or null when the switch state is unknown. */
  readonly will_run: boolean | null;
  /** ISO instant with offset of the family's next window; null when unknown. Not a promise when the family is off or locked. */
  readonly next_window_at: string | null;
  /** Discovery family only: what the next window reads, per vendor; null when unknown. */
  readonly next_window_reads?: { readonly check_point?: AutomaticReadMode; readonly palo_alto?: AutomaticReadMode } | null;
}
export interface ChangeFeedAutomaticReads {
  /** The instant the server computed the windows for (ISO). */
  readonly as_of: string;
  readonly items: readonly ChangeFeedAutomaticRead[];
  readonly note: string;
}

/**
 * The identity-free intake state of the policy-change event trigger (module structure contract 4.5 item 3): the global switch, the
 * kill switch and how many enrolled event sources are healthy. A value the server could not read is null (UNKNOWN), never false or 0.
 */
export interface ChangeFeedEventTriggerSummary {
  readonly enabled: boolean | null;
  readonly halted: boolean | null;
  readonly active_sources_count: number | null;
}

export interface ChangeFeedPage {
  readonly events: readonly ChangeFeedEvent[];
  readonly next_cursor: string;
  readonly range_start: string;
  readonly range_end: string;
  readonly kinds: readonly ChangeKind[];
  readonly vendor: string | null;
  readonly device_id: string | null;
  /** The actor filter the server applied (`unknown`, `known`), null when none; absent from an older service. */
  readonly actor?: string | null;
  /** The sentence that says the list is a filtered view; present only when the actor filter is set. */
  readonly actor_filter?: string;
  readonly masked: boolean;
  readonly ordering_note: string;
  readonly coverage: readonly ChangeFeedCoverage[];
  /** Absent from an older service, and null when the USER kind is not requested; the panel then shows no per-device block. */
  readonly coverage_by_device?: ChangeFeedReadBlock | null;
  /** When each kind of change is next read on a schedule and whether that schedule is on; absent from an older service, null without a schedule service. */
  readonly automatic_reads?: ChangeFeedAutomaticReads | null;
  /** The event-driven pull intake state (three fields, no names or addresses); absent from an older service, null when the server could not read it. */
  readonly event_trigger_summary?: ChangeFeedEventTriggerSummary | null;
}

/** `unknown`: user changes whose actor could not be named; `known`: user changes with a named actor (a server-side filter). */
export type ChangeFeedActor = "unknown" | "known";
export interface ChangeFeedQuery { from?: string; to?: string; kinds?: readonly ChangeKind[]; vendor?: string; device?: string; actor?: ChangeFeedActor; cursor?: string; limit?: number }

export const getChangeFeed = (query: ChangeFeedQuery) => {
  const params = new URLSearchParams();
  if (query.from) params.set("from", query.from);
  if (query.to) params.set("to", query.to);
  if (query.kinds && query.kinds.length > 0) params.set("kinds", query.kinds.join(","));
  if (query.vendor) params.set("vendor", query.vendor);
  if (query.device) params.set("device", query.device);
  if (query.actor) params.set("actor", query.actor);
  if (query.cursor) params.set("cursor", query.cursor);
  if (query.limit) params.set("limit", String(query.limit));
  const text = params.toString();
  return call<ChangeFeedPage>(`/api/v2/changes/feed${text ? `?${text}` : ""}`, "GET");
};

/*
 * Pre-cutover impact analysis (ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md section 4, step 1;
 * CUTOVER_IMPACT_UI_BRIEF_2026_11_14.md). Reads stored policies, the held topology and uploaded traffic-log CSV files;
 * aiview answers arrive masked from the server. The browser computes no verdict.
 */
export type CutoverDecision = "WOULD_DROP" | "NOT_DECIDED" | "NOT_EVALUABLE" | "WOULD_ALLOW";

export type CutoverReadiness = "BLOCKERS_FOUND" | "NOT_DECIDED" | "NO_BLOCKERS_IN_EVALUATED_FLOWS" | "NO_EVIDENCE";

export type CutoverTargetSource = "PATH" | "OPERATOR_OVERRIDE";

export interface CutoverSegment {
  segmentId: string; name: string; revision: number; blocks: string[]; peerBlocks: string[];
  createdBy?: string; createdAt?: string; updatedBy?: string; updatedAt?: string;
  /** The newest assessment head, on the segment list answer only; absent when the segment was never assessed. */
  latestAssessment?: CutoverAssessmentHead;
  /** True when the server could not read the newest assessments: an absent head then means "not read", not "none". */
  latestAssessmentUnavailable?: boolean;
}

export interface CutoverCounts {
  tuples?: number; flows?: number; blockingTuples?: number; openTuples?: number; alreadyDroppedTuples?: number; missingRuleGroups?: number;
  WOULD_DROP?: number; NOT_DECIDED?: number; NOT_EVALUABLE?: number; WOULD_ALLOW?: number;
}

export interface CutoverAssessmentHead {
  assessmentId: string; segmentId: string; segmentRevision: number; createdAt: string; actor?: string;
  targetSource: CutoverTargetSource | string; targetDeviceId?: string | null; topologySnapshotId?: string | null;
  targetPolicyId?: string | null; targetCollectedAt?: string | null; oldPolicyId?: string | null; oldCollectedAt?: string | null;
  engineVersion?: string; status: "COMPLETE" | "INCOMPLETE" | string; readiness: CutoverReadiness | string; headline?: string; counts?: CutoverCounts;
}

export interface CutoverCoverageItem { code: string; count?: number; periodStart?: string; periodEnd?: string }

export interface CutoverUpload { index: number; rowCount: number; invalidRows: number; inScopeFlows: number; periodStart?: string; periodEnd?: string;
  parseStats?: { statReason: string; count: number }[] }

export interface CutoverAssessmentView extends CutoverAssessmentHead {
  coverage?: CutoverCoverageItem[]; uploads?: CutoverUpload[]; targetVendor?: string; segmentZone?: string; peerZone?: string;
  oldDeviceId?: string; stale?: boolean; staleReasons?: string[];
}

export interface CutoverRule { ruleId?: string; number?: number | string | null; name?: string; comment?: string; sectionName?: string; action?: string }

export interface CutoverPathFirewall { deviceId: string; vendor?: string; hopVerdict?: string; decidingRule?: CutoverRule | null }

export interface CutoverFlowItem {
  direction: string; flowSource: string; flowDestination: string; protocol: string; port: number; flowCount: number;
  firstSeen?: string; lastSeen?: string; decision: CutoverDecision | string; decisionReason?: string; targetSource?: string;
  pathFirewalls?: CutoverPathFirewall[]; decidingRule?: CutoverRule | null; flags?: string[];
  conditionalRule?: CutoverRule | null; droppedConstraints?: string[]; oldPathDecision?: string; oldPathReason?: string; oldPathRule?: CutoverRule | null;
}

export interface CutoverMissingRuleItem {
  direction: string; flowDestination: string; protocol: string; port: number; sourceCount: number; flowSources?: string[]; sourceRange?: string;
  flowCount: number; firstSeen?: string; lastSeen?: string; decisionCounts?: { decision: string; count: number }[]; oldPathRule?: CutoverRule | null;
}

/** {@code flowsExpired}: the assessment is past retention (Q7) and its flow rows were removed; the verdict and counts are kept. */
export interface CutoverFlowPage<T> {
  total: number; page: number; items: T[]; flowsExpired?: boolean; retentionDays?: number;
  /** Only the Not decided FLOW answer: every decision reason and its flow count over the whole decision (never the reason filter). */
  reasonCounts?: CutoverReasonCount[];
  /** How many further reasons the capped list left out. */
  reasonCountsMore?: number;
}

export interface CutoverReasonCount { decisionReason: string; count: number }

export interface CutoverTargetOverride { deviceId: string; policyId?: string; context?: string; segmentZone?: string; peerZone?: string }

export interface CutoverSpec {
  targetOverride?: CutoverTargetOverride; oldPolicyId?: string; oldDeviceId?: string; oldContext?: string;
  mappings: Record<string, string>[];
}

export interface CutoverSegmentInput { name: string; blocks: string[]; peerBlocks: string[] }

const CUTOVER = "/api/v2/cutover";

/**
 * The cutover runtime settings (PO 2026-12-02 configurable-not-constant): how long the flow rows of an assessment are
 * kept, and whether the hourly pass removing them runs. {@code source} is DEFAULT until a security_admin stores a value
 * or when the stored row could not be read; {@code deployment_enabled} false means the deployment switch holds the pass
 * off whatever is stored.
 */
export interface CutoverSettings {
  flow_retention_days: number; default_flow_retention_days: number; min_flow_retention_days: number; max_flow_retention_days: number;
  retention_enabled: boolean; deployment_enabled: boolean; source: "STORED" | "DEFAULT"; updated_at: string | null; can_write: boolean;
}

/** Either key may be left out; an equal value is a no-op on the server. */
export interface CutoverSettingsInput { flow_retention_days?: number; retention_enabled?: boolean }

export const getCutoverSettings = () => call<CutoverSettings>(`${CUTOVER}/settings`, "GET");

export const putCutoverSettings = (input: CutoverSettingsInput) => call<CutoverSettings>(`${CUTOVER}/settings`, "PUT", input);

export const listCutoverSegments = () => call<{ segments: CutoverSegment[]; canManage: boolean }>(`${CUTOVER}/segments`, "GET");

export const getCutoverSegment = (id: string) =>
  call<CutoverSegment & { assessments: CutoverAssessmentHead[]; canManage: boolean }>(`${CUTOVER}/segments/${encodeURIComponent(id)}`, "GET");

export const createCutoverSegment = (input: CutoverSegmentInput) => call<{ segmentId: string }>(`${CUTOVER}/segments`, "POST", input);

export const updateCutoverSegment = (id: string, revision: number, input: CutoverSegmentInput) =>
  call<{ segmentId: string; revision: number }>(`${CUTOVER}/segments/${encodeURIComponent(id)}`, "PUT", { ...input, revision });

export const deleteCutoverSegment = (id: string) => offlineMutation<{ deleted: boolean }>(`${CUTOVER}/segments/${encodeURIComponent(id)}`, "DELETE");

/** Multipart in the server's order: the `spec` field first, then one `file` part per mapping, in the same order. */
export function runCutoverAssessment(segmentId: string, spec: CutoverSpec, files: readonly File[]) {
  const body = new FormData(); body.append("spec", JSON.stringify(spec));
  for (const file of files) body.append("file", file);
  return offlineMutation<{ assessmentId: string; readiness: string; status: string }>(`${CUTOVER}/segments/${encodeURIComponent(segmentId)}/assessments`, "POST", body);
}

export const getCutoverAssessment = (id: string) => call<CutoverAssessmentView>(`${CUTOVER}/assessments/${encodeURIComponent(id)}`, "GET");

export function getCutoverFlows(id: string, kind: "FLOW", decision: CutoverDecision | null, page: number, reason?: string | null): Promise<CutoverFlowPage<CutoverFlowItem>>;
export function getCutoverFlows(id: string, kind: "MISSING_RULE", decision: null, page: number): Promise<CutoverFlowPage<CutoverMissingRuleItem>>;
export function getCutoverFlows(id: string, kind: "FLOW" | "MISSING_RULE", decision: CutoverDecision | null, page: number, reason?: string | null) {
  const query = new URLSearchParams({ kind, page: String(page) });
  if (decision) query.set("decision", decision);
  if (reason) query.set("reason", reason);
  return call(`${CUTOVER}/assessments/${encodeURIComponent(id)}/flows?${query}`, "GET");
}

export const deleteCutoverAssessment = (id: string) => offlineMutation<{ deleted: boolean }>(`${CUTOVER}/assessments/${encodeURIComponent(id)}`, "DELETE");

// ---- Operations > Policy installation, Phase 1 (OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md, FROZEN) ----
export type PolicyInstallState =
  | "INSTALLED"
  | "OUT_OF_DATE"
  | "NOT_INSTALLED"
  | "SAVED"
  | "UNSAVED"
  | "NOT_APPLICABLE"
  | "UNKNOWN";

export type PolicyInstallHaParity = "EQUAL" | "DIFFER" | "UNKNOWN";

export interface PolicyInstallStatusRow {
  readonly row_id: string;
  readonly device_id: string | null;
  readonly hostname: string;
  readonly context: string;
  readonly vendor: string;
  readonly container_id: string;
  readonly container_name: string;
  readonly package_id: string;
  readonly package_name: string;
  readonly state: PolicyInstallState;
  readonly ha_parity: PolicyInstallHaParity | null;
  readonly policy_name: string | null;
  readonly installed_at: string | null;
  readonly last_change_at: string | null;
  readonly reason: string;
}

export interface PolicyInstallStatusResponse {
  readonly counts: Readonly<Record<PolicyInstallState, number>>;
  readonly total: number;
  readonly page: number;
  readonly page_size: number;
  readonly masked: boolean;
  readonly contract_ref: string;
  readonly rows: readonly PolicyInstallStatusRow[];
}

export function getPolicyInstallStatus(params: {
  vendor?: string;
  state?: string;
  q?: string;
  page?: number;
} = {}): Promise<PolicyInstallStatusResponse> {
  const qs = new URLSearchParams();
  if (params.vendor) qs.set("vendor", params.vendor);
  if (params.state) qs.set("state", params.state);
  if (params.q) qs.set("q", params.q);
  if (params.page !== undefined && params.page > 0) qs.set("page", String(params.page));
  const suffix = qs.toString();
  return call(`/api/v2/operations/policy-install/status${suffix ? `?${suffix}` : ""}`, "GET");
}

/**
 * The rule object usage ledger's day intake (amendment section 6, step L5). Counts, dates and closed words only: the service never returns a
 * row, a gateway value, a rule value or a digest. `coverage` is UNKNOWN until rule-day coverage words exist for the policy.
 */
export interface RuleUsageLedgerUpload {
  /** An opaque id; the one thing a delete names. */
  uploadId: string; variant: string; status: "LIVE" | "SEALED"; gatewayCount: number; rows: number; uploadedAt: string;
  /** False for a sealed upload, and for a live one already past the correction window. */
  deletable: boolean;
}
export interface RuleUsageLedgerDay {
  day: string; status: "LIVE" | "SEALED"; uploads: number; uploadList?: RuleUsageLedgerUpload[]; rows: number; attributedRows: number; unattributableRows: number;
  notInSnapshotRows: number; gatewayCount: number; invalidByReason: Record<string, number>; uploadedAt: string; coverage: string;
}
/**
 * One rule the ledger saw removed from the policy (amendment 7.4). `label` is null when the rule history kept no revision of it (never guessed by
 * name); `lastSeenInLogs`, `daysSeen`, `flowCount` and `coveredDays` are null when the ledger holds no row for it (unknown, never 0); `keptUntil` is
 * null when the removal retention setting could not be read.
 */
export interface RuleUsageLedgerRemovedRule {
  label: string | null; removedOn: string; addedOn: string | null; lastSeenInLogs: string | null; daysSeen: number | null; flowCount: number | null;
  coveredDays: number | null; keptUntil: string | null; identityFallback: boolean;
}
/** The removed rules of the summary: the list (newest removal first, capped, `notShown` counts the rest), or `unreadable` when it could not be read. */
export type RuleUsageLedgerRemovedRules =
  | { unreadable: true; rules?: undefined; notShown?: undefined; removalRetentionDays?: undefined }
  | { unreadable?: false; rules: RuleUsageLedgerRemovedRule[]; notShown: number; removalRetentionDays: number | null };
export interface RuleUsageLedgerSummary {
  /** Absent from an older service; then the card is not shown. */
  removedRules?: RuleUsageLedgerRemovedRules;
  days: RuleUsageLedgerDay[]; daysHeld: number; moreDays: number; coverage: string; canManage: boolean; canConfirmAliases: boolean; aliasCount: number;
  /** How many observed value sets the policy holds; absent or null when the count could not be read (printed UNKNOWN, never 0). */
  valueSetsHeld?: number | null;
  limits: {
    maxRows: number; maxBytes: number; maxCompressedBytes: number; source?: "DEFAULT" | "SETTING";
    /** The two fixed per-file caps (distinct rule/value combinations, distinct gateway values); absent from an older service. */
    maxAggregates?: number; maxGatewayValues?: number;
  };
}
/** The limit that stopped a LIMIT_EXCEEDED file; any other word is an unknown limit and gets the generic sentence. */
export type RuleUsageLedgerLimitWord = "ROWS" | "BYTES" | "AGGREGATES" | "GATEWAY_VALUES";
/** The word an upload answered with: ACCEPTED, SUPERSEDED, ALREADY_INGESTED, DAY_OVERLAP, DAY_SEALED or a named refusal. */
export type RuleUsageLedgerOutcomeWord = "ACCEPTED" | "SUPERSEDED" | "ALREADY_INGESTED" | "DAY_OVERLAP" | "DAY_SEALED" | "DAY_MISMATCH" | "LIMIT_EXCEEDED"
  | "NO_COVERED_GATEWAY" | "EMPTY_DAY" | "UNREADABLE" | "MAPPING_INCOMPLETE" | "VENDOR_NOT_EVALUABLE" | "POLICY_NOT_FOUND";
export interface RuleUsageLedgerOutcome {
  outcome: RuleUsageLedgerOutcomeWord; uploadId?: string; day?: string; rows: number; attributedRows: number; unattributableRows: number;
  notInSnapshotRows: number; dayMismatchRows: number; invalidByReason: Record<string, number>; coveredGateways: number;
  unresolvedGatewayValues: number; notEnrolledGatewayValues: number; identityFactsRecorded: boolean; coverageRecomputed: boolean; /** False when the pod has no artefact key: the day was stored without its observed value sets. Absent from an older service. */ valueSetsStored?: boolean; error?: string;
  /** Which limit stopped a LIMIT_EXCEEDED file and the number in force when it did; absent from an older service or for another outcome. `limit` may be a word this screen does not know. */
  limit?: RuleUsageLedgerLimitWord | string; limitValue?: number;
}
export interface RuleUsageLedgerAlias { aliasId: string; logValue: string; deviceId: string; confirmedAt: string }
export function getRuleUsageLedger(policy: string): Promise<RuleUsageLedgerSummary> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger`, "GET");
}
/**
 * Posts one day of an S1 export. A refusal (409, 413, 422) still carries the outcome word and counts, so it is returned, not thrown;
 * anything without an outcome word (forbidden, busy, bad multipart) throws as every other upload does.
 */
export async function uploadRuleUsageLedgerDay(policy: string, file: File, mapping: Record<string, string>): Promise<RuleUsageLedgerOutcome> {
  const body = new FormData(); body.append("mapping", JSON.stringify(mapping)); body.append("file", file);
  try {
    return await offlineMutation<RuleUsageLedgerOutcome>(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/uploads`, "POST", body);
  } catch (failure) {
    const refused = (failure as { body?: Partial<RuleUsageLedgerOutcome> }).body;
    if (refused && typeof refused.outcome === "string") return refused as RuleUsageLedgerOutcome;
    throw failure;
  }
}
export function listRuleUsageLedgerAliases(policy: string): Promise<{ aliasCount: number; aliases: RuleUsageLedgerAlias[]; canConfirmAliases: boolean }> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/gateway-aliases`, "GET");
}
export function confirmRuleUsageLedgerAlias(policy: string, logValue: string, deviceId: string): Promise<{ aliasId: string }> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/gateway-aliases`, "POST", { logValue, deviceId });
}
/** Deletes one uploaded day (resolves a DAY_OVERLAP). 409 DAY_SEALED and 404 UPLOAD_NOT_FOUND / POLICY_NOT_FOUND throw with the status. */
export function deleteRuleUsageLedgerUpload(policy: string, uploadId: string): Promise<{ deleted: boolean; coverageRecomputed?: boolean }> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/uploads/remove`, "POST", { uploadId });
}
/** Deletes the observed value sets of one policy on demand (security_admin or policy_engineer); 0 is a normal answer. 403 ADMIN_REQUIRED and 404 POLICY_NOT_FOUND throw with the status. */
export function deleteRuleUsageLedgerValueSets(policy: string): Promise<{ deleted: boolean; valueSetsDeleted: number }> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/value-sets/remove`, "POST");
}
export function removeRuleUsageLedgerAlias(policy: string, aliasId: string): Promise<{ deleted: boolean }> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/gateway-aliases/remove`, "POST", { aliasId });
}

/**
 * The gateway day calendar of the rule object usage ledger (amendment section 13): per ledger day (newest first) and per enrolled gateway one
 * closed word; `gatewayWords` follows the order of `gateways`. Counts, dates and closed words only. `degradedAboveRatio` is null while the
 * installation has no ratio setting: then no day is DEGRADED and the measured ratio is all there is.
 */
export type RuleUsageLedgerGatewayWord = "COVERED" | "UNKNOWN" | "NO_UPLOAD";
export interface RuleUsageLedgerCalendarDay {
  ledgerDay: string; open: boolean; dayState: "UPLOADED" | "NO_UPLOAD"; sealed: boolean; uploads: number; rows: number; unattributableRows: number;
  unattributableRatio: number | null; dayQuality: "MEASURED" | "DEGRADED" | "NOT_MEASURED"; gatewayWords: RuleUsageLedgerGatewayWord[];
}
export interface RuleUsageLedgerCalendar {
  daysRequested: number; daysHeld: number; gatewayCount: number; moreGateways: number; gateways: { deviceId: string; name: string }[];
  ledgerDays: RuleUsageLedgerCalendarDay[]; degradedAboveRatio: number | null; timezone: string;
}
export function getRuleUsageLedgerCalendar(policy: string, days: number): Promise<RuleUsageLedgerCalendar> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/calendar?days=${encodeURIComponent(String(days))}`, "GET");
}

/**
 * The evidence readiness of one policy (amendment D1, 6.4, 13): how many rules reached the covered days that unlock removal proposals, how many are
 * under observation and why the rest cannot count. Counts, one stored date and closed words; an UNKNOWN answer carries its reason and no count.
 * Only the word COVERED counts as a covered day (`countedWords`).
 */
export type RuleUsageLedgerReadinessReason = "SNAPSHOT_UNREADABLE" | "LEDGER_UNREADABLE" | "POLICY_TOO_LARGE";
export type RuleUsageLedgerNotKeyedWord = "NO_STABLE_KEY" | "SHARED_KEY" | "ASA_NOT_KEYED";
export interface RuleUsageLedgerReadinessKnown {
  state: "KNOWN"; rulesInPolicy: number; ready: number; underObservation: number; noCoveredDay: number;
  noCoveredDayByLatestWord: Record<Exclude<RuleCoverageWord, "COVERED">, number>; noLedgerDays: number; notKeyed: number;
  notKeyedReasons: Record<RuleUsageLedgerNotKeyedWord, number>; rulesSeenInLogs: number; coveredDayThreshold: number; newestLedgerDay: string | null; countedWords: string[];
}
export type RuleUsageLedgerReadiness = RuleUsageLedgerReadinessKnown | { state: "UNKNOWN"; reason: RuleUsageLedgerReadinessReason };
export function getRuleUsageLedgerReadiness(policy: string): Promise<RuleUsageLedgerReadiness> {
  return call(`/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-usage-ledger/readiness`, "GET");
}

export interface ZoneMatrixCan {
  readonly view_blocks: boolean;
  readonly edit: boolean;
  readonly publish: boolean;
  readonly confirm_reference?: boolean;
  readonly evaluate?: boolean;
}

export interface ZoneMatrixPolicyItem {
  readonly id: string;
  readonly name: string;
  readonly vendor: string;
  readonly source_id: string | null;
  readonly source_name: string | null;
  readonly container_id: string | null;
  readonly container_name: string | null;
  readonly collected_at: string | null;
  readonly rule_count: number;
  /** Rule counts by rulebase; null (or absent) when the policy was not counted by rulebase: UNKNOWN, never 0. */
  readonly access_rule_count?: number | null;
  readonly nat_rule_count?: number | null;
  readonly other_rule_count?: number | null;
  readonly target_count: number;
}

export interface ZoneMatrixNotEvaluatedItem {
  readonly id: string;
  readonly name: string;
  readonly vendor: string;
  readonly source_id: string | null;
  readonly source_name: string | null;
  readonly reason: string;
}

export interface ZoneMatrixPoliciesResponse {
  readonly policies: readonly ZoneMatrixPolicyItem[];
  readonly not_evaluated: readonly ZoneMatrixNotEvaluatedItem[];
  readonly can: ZoneMatrixCan;
}

export function listZoneMatrixPolicies(): Promise<ZoneMatrixPoliciesResponse> {
  return call("/api/v2/zone-matrix/policies", "GET");
}

// ------------------------------------------------------------------------------------------------- source reach

/** What a rule set decides for one destination; UNKNOWN is never a pass. */
export type SourceReachValue = "PASSES" | "PARTLY" | "BLOCKED" | "UNKNOWN";

/** A row's result: a cell's value, or what the path itself says. */
export type SourceReachResult = SourceReachValue | "NO_OTHER_FIREWALL" | "NOT_THROUGH_ENTRY" | "TO_BE_CHECKED";

export interface SourceReachRule { ruleId: string; ruleNumber: string; ruleName: string; section: string }

export interface SourceReachPort {
  verdict: "PASSES" | "DROPPED" | "UNKNOWN"; ports: string[]; addresses: string; reason: string | null;
  /** The deciding rule of the cell's policy; null: no matching rule, or the policy as a whole. */
  rule: SourceReachRule | null;
}

export interface SourceReachCell {
  policyId: string; value: SourceReachValue; reasons: string[]; ports: SourceReachPort[];
  /** Sent where a later ordered layer is why the answer is not known: what each layer says, in words. */
  layerWords?: string;
}

/** One destination of one entry rule; `entry` and `others` point into `cells`. The rule fields are the entry rule's. */
export interface SourceReachRow extends SourceReachRule {
  group: number; sourceProven: boolean;
  /** The rule also needs a user: the source address alone does not decide it. */
  needsUser: boolean; destination: string; addresses: string; services: string[];
  state: "COMPARED" | "ICMP_ONLY" | "MULTICAST" | "SOURCE_SUBNET";
  /** The entry policy together with the firewall in front of the destination; null for a row that is not compared. */
  result: SourceReachResult | null;
  /** The policy of the firewall the destination sits behind; null where nothing on file or in Tufin names one. */
  behind: string | null;
  /** The policies of the firewalls the path crosses after the entry firewall. */
  crossed: string[];
  /** The server's line on that firewall and who says so; null for a row that is not compared. */
  firewallNote: string | null;
  entry: number | null; others: number[];
}

export interface SourceReachGroup {
  sources: string[]; entryPolicyId: string; entryPolicy: string; entryRules: number;
  destinationAnyRules: number; destinationsNotComputed: number;
  /** The part of the rules above that also needs a user; `destinationsNotComputed` counts the other rules only. */
  userEntryRules: number; userDestinationAnyRules: number; userDestinationsNotComputed: number;
}

export interface SourceReachChoice { policyId: string; label: string }

export interface SourceReachCounts {
  reachable: number; partly: number; blocked: number; undecided: number; notCompared: number;
  /** Sent only when there is such a row. */
  toBeChecked?: number; notThroughEntry?: number;
  /** The two most frequent reasons of the rows that are not known. */
  reasons: { reason: string; rows: number }[];
}

export interface SourceReachAnswer {
  computedAt: string; limitation: string;
  /** The rows of rules that need no user. */
  counts: SourceReachCounts;
  /** The rows of rules that also need a user; `rows` includes the ones not computed. */
  userCounts: SourceReachCounts & { rows: number };
  /** The accesses whose firewall nothing on file names: `requests` are the lists to ask Tufin with (none for a masked view). */
  tufin: { accesses: number; requests: string[]; beyondLimit: number; answered: number; failed: number };
  dataCenterTableUnread: boolean;
  oldestSnapshot: string | null; snapshotsUsed: number; snapshotsOfUnknownAge: number;
  oldestInventory: string | null; firewallsWithoutInventory: number; firewallsInPolicies: number;
  columns: { policyId: string; label: string; destinationsBehind: number; collectedAt: string | null }[];
  groups: SourceReachGroup[]; rows: SourceReachRow[]; cells: SourceReachCell[]; moreRows: number; userMoreRows: number;
  unresolved: { source: string; why: string; message: string; candidates: SourceReachChoice[]; moreCandidates: number }[];
  unreadable: { position: number; text: string | null }[]; sourcesBeyondLimit: number; maxSources: number;
  policiesNotRead: string[];
  /** Firewall policies no interface network is known of, out of {@link firewallPolicies}. */
  policiesWithoutNetworks: string[];
  firewallPolicies: number;
  /** False: each destination is compared with the firewalls on its known path only. */
  allFirewalls: boolean;
  /** Firewall policies not read for this answer. */
  policiesNotEvaluated: string[];
  /** Sent only where the time did not hold every firewall: what the request for the rest carries. */
  evaluatedPolicyIds?: string[];
  resume?: string;
}

/** A read: a POST only so that the addresses stay out of the request line. Nothing is stored. */
export const getSourceReach = (query: {
  sources: string; policyId?: string; tufinRuns?: string; allFirewalls?: boolean; answeredPolicies?: string[]; resume?: string;
}) =>
  call<SourceReachAnswer>("/api/v2/policy/source-reach", "POST", query);
