/**
 * Policy Insights cleanup runs (`/api/v2/policy/.../cleanup-runs`; CLI `policy-cleanup-run*`). A run records approvals and what
 * later collections showed; it never changes a firewall or a management server. Every value shown comes from the server, which
 * masks it for the aiview persona.
 */
import { call } from "../../auth/apiClient";

export type CleanupFlow = "UNUSED" | "LONG_DISABLED" | "TIMED" | "SHADOWED" | "CONSOLIDATION" | "UNUSED_OBJECTS" | "DUPLICATE_OBJECTS"
  | "LOG_FINDINGS" | "NARROWING";
export type CleanupOption = "DISABLE_RULE" | "DELETE_RULE" | "REORDER_RULE" | "KEEP_WITH_REASON" | "REMOVE_OBJECT" | "CONSOLIDATE_OBJECT"
  | "REMOVE_MEMBER" | "NARROW_RULE";

export interface CleanupRunHeader {
  readonly runId: string;
  readonly vendor?: string;
  readonly flow: CleanupFlow;
  readonly runState: string;
  /** Null for a flow without an age threshold (shadowed rules). */
  readonly thresholdDays: number | null;
  /** Null for an object flow: it has no waiting period. */
  readonly waitDays: number | null;
  readonly createdAt: string | null;
  readonly createdBy: string;
  readonly closedAt?: string | null;
}

export interface CleanupCandidate {
  readonly ruleId: string;
  readonly number: number;
  readonly ruleName: string | null;
  readonly options: CleanupOption[];
  readonly defaultOption: CleanupOption;
  readonly preselected: boolean;
  readonly warnings: string[];
  readonly hits?: number | null;
  readonly lastHit?: string | null;
  readonly observedDays?: number | null;
  readonly unusedBasis?: string | null;
  readonly createdAt?: string | null;
  readonly modifiedAt?: string | null;
  readonly logWord?: string | null;
  readonly disabledSinceState?: string | null;
  readonly observedDisabledDays?: number | null;
  readonly scheduleSubKind?: string | null;
  readonly scheduleEnd?: string | null;
  readonly timezoneKnown?: boolean | null;
  readonly usedByRules?: number | null;
  readonly category?: string | null;
  readonly covering?: number[];
  readonly moreCovering?: number;
  readonly moveTargetNumber?: number | null;
}

/** One member of a consolidation group, by object name. */
export interface CleanupGroupMember {
  readonly ruleId: string;
  readonly number: number;
  readonly ruleName: string | null;
  readonly source: string[];
  readonly destination: string[];
  readonly service: string[];
  readonly application: string[];
  readonly users: string[];
  readonly action: string | null;
  readonly comment: string | null;
}

export interface CleanupGroup {
  readonly groupId: string;
  readonly differingCell: string;
  readonly groupSize: number;
  readonly placement: string;
  readonly crossedRules: number;
  readonly mergedRuleName: string | null;
  readonly mergedComment: string | null;
  readonly mergedSource: string[];
  readonly mergedDestination: string[];
  readonly mergedService: string[];
  readonly mergedUsers: string[];
  readonly nameCollision?: boolean;
  readonly members: CleanupGroupMember[];
}

export interface CleanupGateRow {
  readonly itemId: string;
  /** The consolidation group of the rule; a group moves as a whole. */
  readonly group?: number;
  readonly number: number;
  readonly ruleName: string | null;
  /** Set instead of a rule name on the object stage of a log-findings run. */
  readonly objectName?: string;
  readonly result: "PASS" | "HOLD" | "UNKNOWN";
  readonly reason: string | null;
  readonly note: string | null;
  readonly earliestNextStage: string | null;
  readonly overridable: boolean;
  readonly hits?: number | null;
  readonly lastHit?: string | null;
}

/** A rule with cell members the usage ledger did not see; never every member of a cell. */
export interface CleanupLogCandidate {
  readonly ruleId: string;
  readonly number: number;
  readonly ruleName: string | null;
  readonly members: {
    readonly memberId: string; readonly memberName: string; readonly cell: string;
    readonly notSeenCoveredDays: number; readonly coveredDays: number;
  }[];
}

/** An object that would be referenced nowhere after the listed member removals. */
export interface CleanupLogObject {
  readonly objectId: string;
  readonly objectName: string;
  readonly memberIds: string[];
  readonly ruleCount: number;
}

/** A broad rule and the narrower rule the usage ledger supports above it. */
export interface CleanupNarrowCandidate {
  readonly ruleId: string;
  readonly number: number;
  readonly ruleName: string | null;
  readonly observedDays: number | null;
  /** False only when the server proved the narrower rule allows observed combinations alone. */
  readonly mayAllowUnobserved?: boolean;
  readonly cells: { readonly cell: string; readonly currentEntries: number; readonly objectNames: string[]; readonly entries: string[] | string }[];
  /** The rest is set for a run over an uploaded log only; its `cells` are empty. */
  readonly choice?: "SEVERAL" | "SINGLE";
  readonly plannedRules?: CleanupPlannedRule[];
  readonly coveredRelations?: number;
  readonly leftOutRelations?: number;
  readonly warnings?: string[];
  readonly operatorReason?: string;
}

/** One rule to be written by hand; addresses are withheld in a masked view. */
export interface CleanupPlannedRule {
  readonly position: number;
  readonly source: string[];
  readonly destination: string[];
  readonly service: string[];
}

/** An approved run over an uploaded log: what was planned and what a later collection showed of it. */
export interface CleanupUploadedPlan {
  readonly ruleId: string;
  readonly number: number;
  readonly ruleName: string | null;
  readonly plannedRules: CleanupPlannedRule[];
  readonly warnings: string[];
  readonly observedRules: { readonly found: number; readonly planned: number };
  readonly observation: string;
  readonly operatorReason?: string;
  /** Why the reason can no longer be read. */
  readonly operatorReasonState?: string;
}

/** One object a stage of an unused-object run offers. */
export interface CleanupObject {
  readonly objectId: string;
  readonly objectName: string;
  readonly objectType: string;
  readonly grade: "PROVEN" | "INDICATED";
  readonly ruleCount: number;
  readonly groupCount: number;
  readonly preselected: boolean;
  readonly warnings: string[];
}

export interface CleanupCluster {
  readonly clusterId: string;
  readonly objectType: string;
  /** The most referenced member; the operator may choose another. */
  readonly canonicalId: string;
  readonly members: { readonly objectId: string; readonly objectName: string; readonly objectType: string; readonly referenceCount: number }[];
}

export interface CleanupObjectGateRow {
  readonly itemId: string;
  readonly number: number;
  readonly objectName: string;
  readonly canonicalName: string;
  readonly result: "PASS" | "HOLD";
  readonly reason: string | null;
  readonly referenceCount: number;
  readonly overridable: boolean;
}

export interface CleanupObjectItem {
  readonly stage: number;
  readonly itemId: string;
  readonly objectName: string;
  readonly option: CleanupOption;
  readonly observation: string;
  readonly observedAt: string | null;
}

export interface CleanupObjectScope {
  readonly scopeRef: string;
  readonly scopeKind: string;
  readonly scopeName: string;
  readonly vendor: string;
}

export interface CleanupStep {
  readonly seq: number;
  readonly kind: string;
  readonly stage: number | null;
  readonly proposalId: string | null;
  readonly reportRunId: string | null;
  readonly reportSha256: string | null;
  readonly occurredAt: string | null;
  readonly summary?: {
    /** Items of an approved stage per option word. */
    readonly options?: Record<string, number>;
    readonly movePreview?: { readonly packageVerdict: string; readonly moves: number; readonly notProven: number };
  };
}

export interface CleanupRunDetail extends CleanupRunHeader {
  readonly phase: string;
  readonly stageCount: number;
  readonly flowEnabled: boolean;
  readonly statement: string;
  readonly steps: CleanupStep[];
  readonly evidenceCollectedAt?: string | null;
  readonly evidenceComplete?: boolean;
  readonly candidates?: CleanupCandidate[];
  readonly candidatesTotal?: number;
  /** Set on a page read only. The sub-list and schedule counts are over all candidates, not over the page. */
  readonly candidatesFiltered?: number;
  readonly candidatesOffset?: number;
  readonly candidatesFilterScope?: "NUMBER" | "NUMBER_AND_NAME";
  readonly candidatesOldLastHit?: number;
  readonly candidatesNoHit?: number;
  readonly candidatesBySubKind?: Record<string, number>;
  readonly preselectedCandidates?: CleanupCandidate[];
  readonly logCandidates?: CleanupLogCandidate[];
  readonly logObjects?: CleanupLogObject[];
  readonly narrowCandidates?: CleanupNarrowCandidate[];
  readonly narrowingSource?: "UPLOADED_LOG";
  readonly uploadedPlan?: CleanupUploadedPlan;
  readonly excluded?: Record<string, number>;
  readonly gate?: CleanupGateRow[];
  /** The stage the gate stands in front of. */
  readonly gateStage?: number;
  readonly groups?: CleanupGroup[];
  readonly groupsTotal?: number;
  readonly scopeKind?: string;
  readonly scopeName?: string;
  readonly objectCount?: number;
  readonly objectCountBefore?: number;
  readonly objects?: CleanupObject[];
  readonly objectsTotal?: number;
  readonly clusters?: CleanupCluster[];
  readonly clustersTotal?: number;
  readonly objectItems?: CleanupObjectItem[];
  /** Reference places the collection does not read. */
  readonly uncounted?: string[];
}

export interface CleanupRunDefaults {
  readonly unusedThresholdDays: number;
  readonly minimumUnusedDays: number;
  readonly waitDays: number;
  readonly disabledCleanupEnabled: boolean;
  readonly disabledCleanupDays: number;
  readonly expiringHorizonDays: number;
  /** False until the usage ledger is validated in the real environment. */
  readonly narrowingAvailable?: boolean;
}

export interface CleanupRunList {
  readonly cleanupRuns: CleanupRunHeader[];
  readonly cleanupRunDefaults: CleanupRunDefaults;
  readonly cleanupRunsNote: string;
  readonly objectScopes?: CleanupObjectScope[];
  readonly may_write?: boolean;
  readonly may_approve?: boolean;
}

export interface CleanupRunAnswer {
  readonly cleanupRun: CleanupRunDetail;
  readonly report?: { readonly recorded: boolean; readonly errorCode?: string | null; readonly reportRunId?: string };
  readonly may_write?: boolean;
  readonly may_approve?: boolean;
}

const run = (runId: string) => `/api/v2/policy/cleanup-runs/${encodeURIComponent(runId)}`;
const runsOf = (policyId: string) => `/api/v2/policy/policies/${encodeURIComponent(policyId)}/cleanup-runs`;

export const listCleanupRuns = (policyId: string) => call<CleanupRunList>(runsOf(policyId), "GET");
export const startCleanupRun = (policyId: string, body: { flow: CleanupFlow; thresholdDays?: number; waitDays: number; scopeRef?: string }) =>
  call<CleanupRunAnswer>(runsOf(policyId), "POST", body);
export const getCleanupRun = (runId: string) => call<CleanupRunAnswer>(run(runId), "GET");
export interface CleanupPageQuery {
  readonly offset: number;
  readonly limit: number;
  readonly q?: string;
  readonly lastHit?: "old" | "none";
  /** Asks for every pre-selected candidate too, also those on other pages. */
  readonly preselected?: boolean;
}
/** The run with one page of its candidates. */
export const getCleanupRunPage = (runId: string, { offset, limit, q, lastHit, preselected }: CleanupPageQuery) => {
  const query = new URLSearchParams({ offset: String(offset), limit: String(limit) });
  if (q) query.set("q", q);
  if (lastHit) query.set("lastHit", lastHit);
  if (preselected) query.set("preselected", "true");
  return call<CleanupRunAnswer>(`${run(runId)}?${query}`, "GET");
};
export const approveCleanupStage = (runId: string, body: unknown) => call<CleanupRunAnswer>(`${run(runId)}/approve-stage`, "POST", body);
export const generateCleanupReport = (runId: string, stage: number | "final") =>
  call<CleanupRunAnswer>(`${run(runId)}/reports`, "POST", { stage });
/** The script of the latest approved stage; an administrator runs it by hand, Overwatch never does. */
export interface CleanupVendorScript {
  readonly fileName: string;
  readonly script: string;
  readonly sha256: string;
  readonly commandCount: number;
  readonly keptCount: number;
  readonly omitted: { readonly number: number; readonly option: string; readonly reason: string }[];
}
export const getCleanupVendorScript = (runId: string, stage: number) =>
  call<CleanupVendorScript>(`${run(runId)}/vendor-script`, "POST", { stage });
export const closeCleanupRun = (runId: string, reason: string) =>
  call<CleanupRunAnswer>(`${run(runId)}/close`, "POST", reason.trim() ? { reason: reason.trim() } : {});
