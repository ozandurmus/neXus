/**
 * Policy Insights cleanup runs (`/api/v2/policy/.../cleanup-runs`; CLI `policy-cleanup-run*`). A run records approvals and what
 * later collections showed; it never changes a firewall or a management server. Every value shown comes from the server, which
 * masks it for the aiview persona.
 */
import { call } from "../../auth/apiClient";

export type CleanupFlow = "UNUSED" | "LONG_DISABLED" | "TIMED" | "SHADOWED" | "CONSOLIDATION";
export type CleanupOption = "DISABLE_RULE" | "DELETE_RULE" | "REORDER_RULE" | "KEEP_WITH_REASON";

export interface CleanupRunHeader {
  readonly runId: string;
  readonly flow: CleanupFlow;
  readonly runState: string;
  /** Null for a flow without an age threshold (shadowed rules). */
  readonly thresholdDays: number | null;
  readonly waitDays: number;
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
  readonly result: "PASS" | "HOLD" | "UNKNOWN";
  readonly reason: string | null;
  readonly note: string | null;
  readonly earliestNextStage: string | null;
  readonly overridable: boolean;
  readonly hits?: number | null;
  readonly lastHit?: string | null;
}

export interface CleanupStep {
  readonly seq: number;
  readonly kind: string;
  readonly stage: number | null;
  readonly proposalId: string | null;
  readonly reportRunId: string | null;
  readonly reportSha256: string | null;
  readonly occurredAt: string | null;
  readonly summary?: { readonly movePreview?: { readonly packageVerdict: string; readonly moves: number; readonly notProven: number } };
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
  readonly excluded?: Record<string, number>;
  readonly gate?: CleanupGateRow[];
  /** The stage the gate stands in front of. */
  readonly gateStage?: number;
  readonly groups?: CleanupGroup[];
  readonly groupsTotal?: number;
}

export interface CleanupRunDefaults {
  readonly unusedThresholdDays: number;
  readonly minimumUnusedDays: number;
  readonly waitDays: number;
  readonly disabledCleanupEnabled: boolean;
  readonly disabledCleanupDays: number;
  readonly expiringHorizonDays: number;
}

export interface CleanupRunList {
  readonly cleanupRuns: CleanupRunHeader[];
  readonly cleanupRunDefaults: CleanupRunDefaults;
  readonly cleanupRunsNote: string;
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
export const startCleanupRun = (policyId: string, body: { flow: CleanupFlow; thresholdDays?: number; waitDays: number }) =>
  call<CleanupRunAnswer>(runsOf(policyId), "POST", body);
export const getCleanupRun = (runId: string) => call<CleanupRunAnswer>(run(runId), "GET");
export const approveCleanupStage = (runId: string, body: unknown) => call<CleanupRunAnswer>(`${run(runId)}/approve-stage`, "POST", body);
export const generateCleanupReport = (runId: string, stage: number | "final") =>
  call<CleanupRunAnswer>(`${run(runId)}/reports`, "POST", { stage });
export const closeCleanupRun = (runId: string, reason: string) =>
  call<CleanupRunAnswer>(`${run(runId)}/close`, "POST", reason.trim() ? { reason: reason.trim() } : {});
