/**
 * Change: this module's API client (ui2/MODULE_MAP.yaml): a pasted list of rule UIDs or names finds its
 * policy (docs/design/RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 3). Nothing here writes to a manager or a device;
 * adminApi.ts re-exports this file. Then the rule change jobs, up to the check.
 */
import { call } from "../../auth/apiClient";

export type RuleLineKind = "UID" | "NAME" | "NUMBER";
export type RuleLineResult = "FOUND" | "FOUND_IN_SEVERAL" | "NOT_FOUND" | "DUPLICATE_LINE" | "NUMBER_NEEDS_POLICY";

/** A policy that shows a matching rule; `number` is its position in that policy, when the policy's own view is stored. */
export interface RuleListPlace {
  readonly candidateId: string; readonly policyId: string; readonly policy: string; readonly section: string | null;
  readonly number: number | null; readonly collectedAt: string; readonly complete: boolean | null; readonly delivery: string;
}

export interface RuleListMatch {
  readonly vendor: "CP" | "PAN"; readonly managerId: string; readonly manager: string; readonly container: string;
  readonly candidateId: string; readonly policy: string; readonly section: string | null; readonly number: number | null;
  readonly uid: string | null; readonly name: string | null; readonly enabled: boolean | null; readonly action: string | null;
  readonly rulebase: string; readonly collectedAt: string; readonly policies: readonly RuleListPlace[];
}

export interface RuleListLine {
  readonly line: number; readonly kind: RuleLineKind; readonly text: string | null; readonly result: RuleLineResult;
  readonly duplicateOf: number | null; readonly matches: readonly RuleListMatch[];
}

export interface RuleListCandidate {
  readonly candidateId: string; readonly policyId: string | null; readonly vendor: "CP" | "PAN"; readonly managerId: string;
  readonly manager: string; readonly container: string; readonly policy: string; readonly lineCount: number;
  readonly complete: boolean | null; readonly delivery: string;
}

export interface RuleListAnswer {
  readonly counts: Readonly<Record<"lines" | RuleLineResult, number>>;
  readonly proposed: string | null; readonly chosen: string | null;
  readonly candidates: readonly RuleListCandidate[]; readonly lines: readonly RuleListLine[];
  readonly searched: {
    readonly policies: number; readonly rules: number; readonly incompletePolicies: number;
    readonly incomplete: readonly string[]; readonly incompleteMore: number; readonly notDeliveredPolicies: number;
    readonly oldestCollectedAt: string | null; readonly newestCollectedAt: string | null;
  };
}

export const resolveRuleList = (lines: readonly string[], candidateId?: string) =>
  call<RuleListAnswer>("/api/v2/change/rule-lists/resolve", "POST", { lines, candidateId: candidateId ?? null });

// The job records up to the check (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md). The shapes are those of
// service/change/RuleChangeJobApi.java; nothing here writes to a manager or a device.

/** ENABLE and CREATE are only made by a follow-up of a finished job; WRITE only from a narrowing's write preview. */
/** TAKE_BACK: the take back of a write job; it is only made from that job. */
export type RuleJobAction = "DISABLE" | "DELETE" | "ENABLE" | "CREATE" | "WRITE" | "TAKE_BACK";
export type RuleWarningClass =
  | "BLOCKING" | "SHARED" | "OPENS_INLINE_LAYER" | "TRAFFIC_SINCE_LIST" | "STILL_ENABLED" | "STATE_NOT_KNOWN"
  | "PROTECTED_SITE_NETWORK";

/** Why a rule carries PROTECTED_SITE_NETWORK; `location` null: an extra network of the settings. */
export interface RuleProtectedSite {
  readonly cell: "SOURCE" | "DESTINATION"; readonly object: string; readonly network: string; readonly location: string | null;
}

/** Every field may be left out. `description`: left out means the default text, empty means none. */
export interface RuleJobSettingsRequest {
  readonly firstBatch?: number; readonly rulesPerCommit?: number; readonly description?: string;
  readonly afterBatch?: "GO_ON" | "WAIT"; readonly commitWaitMinutes?: number; readonly stopAfterFailures?: number;
  readonly startAt?: string;
}

export interface RuleJobRequest {
  readonly name?: string; readonly action?: RuleJobAction; readonly lines?: readonly string[];
  readonly candidateId?: string; readonly listMadeAt?: string; readonly settings?: RuleJobSettingsRequest;
  /** Only on a change: takes the rules of protected sites out of the job. */
  readonly leaveOutProtected?: boolean;
}

export interface RuleJobSettings {
  readonly firstBatch: number; readonly rulesPerCommit: number; readonly description: string; readonly afterBatch: string;
  readonly commitWaitMinutes: number; readonly stopAfterFailures: number; readonly startAt: string | null;
}

export interface RuleJobSummary {
  readonly jobId: string; readonly name: string; readonly action: RuleJobAction; readonly state: string;
  readonly lineCount: number; readonly selectedRules: number; readonly partCount: number; readonly digest: string;
  readonly createdAt: string; readonly updatedAt: string; readonly checkedAt: string | null;
  /** True for a job that merges rules and for its take back; absent for every other job. */
  readonly merge?: boolean;
}

export interface RuleJobList { readonly jobs: readonly RuleJobSummary[]; readonly more: number }

export interface RuleJobPart {
  readonly partNo: number; readonly policyId: string; readonly vendor: "CP" | "PAN"; readonly managerId: string;
  readonly manager: string; readonly target: string; readonly policy: string; readonly collectedAt: string | null;
  readonly complete: boolean; readonly delivery: string; readonly rules: number; readonly selectedRules: number;
}

/** One rule column: `names` is null when withheld or not known; it holds at most 20 of the `count` objects. */
export interface RuleJobCell { readonly count: number; readonly names: readonly string[] | null; readonly negated: boolean }

export interface RuleJobItem {
  readonly line: number; readonly text: string | null; readonly kind: RuleLineKind; readonly result: string;
  readonly reason: string | null; readonly duplicateOf: number | null; readonly partNo: number | null;
  readonly uid: string | null; readonly name: string | null; readonly layer: string | null;
  readonly rulebase: string | null; readonly position: number | null; readonly enabled: boolean | null;
  readonly action: string | null; readonly source: RuleJobCell | null; readonly destination: RuleJobCell | null;
  readonly service: RuleJobCell | null; readonly hits: number | null; readonly lastHit: string | null;
  readonly hitsCollectedAt: string | null; readonly alsoInPolicies: readonly string[];
  readonly contentDigest: string | null; readonly warnings: readonly RuleWarningClass[]; readonly selected: boolean;
  /** Empty or absent when the answer withholds names. */
  readonly protectedSites?: readonly RuleProtectedSite[];
}

export interface RuleJobCandidate {
  readonly candidateId: string; readonly policyId: string | null; readonly vendor: "CP" | "PAN"; readonly managerId: string;
  readonly manager: string; readonly target: string; readonly policy: string; readonly lineCount: number;
  readonly complete: boolean | null; readonly delivery: string;
}

export interface RuleJobEstimate {
  readonly paloAltoRules: number; readonly paloAltoCommits: number; readonly paloAltoMinSeconds: number;
  readonly paloAltoMaxSeconds: number; readonly checkPointRules: number; readonly checkPoint: string | null;
}

export interface RuleJobView {
  readonly jobId: string; readonly name: string; readonly action: RuleJobAction; readonly state: string;
  readonly digest: string; readonly createdAt: string; readonly updatedAt: string; readonly checkedAt: string | null;
  readonly cancelledAt: string | null; readonly listMadeAt: string | null; readonly chosenCandidateId: string | null;
  readonly settings: RuleJobSettings; readonly tickedClasses: readonly RuleWarningClass[];
  readonly lineCount: number; readonly selectedRules: number; readonly results: Readonly<Record<string, number>>;
  readonly warnings: Readonly<Record<string, number>>; readonly trafficSinceListEvaluated: boolean;
  readonly trafficNotKnown: number; readonly parts: readonly RuleJobPart[]; readonly items: readonly RuleJobItem[];
  readonly candidates: readonly RuleJobCandidate[]; readonly estimate: RuleJobEstimate;
  /** Only for a job that writes new rules, which has no `items`. */
  readonly write?: RuleJobWrite | null;
  /** Only for the take back of such a job, which has no `items` either. */
  readonly takeBack?: RuleJobTakeBack | null;
}

/** What a take back removes, puts back and leaves. `comment` null: none is put back. */
export interface RuleJobTakeBack {
  readonly sourceJobId: string; readonly requestNumber: string; readonly layer: string | null;
  readonly anchorNumber: number | null; readonly anchorName: string | null;
  readonly rules: readonly { readonly name: string | null; readonly state: string; readonly note: string | null }[];
  /** Only for the take back of a merge: `rules` then holds the merged rule alone. */
  readonly merge?: RuleJobMerge | null;
  /** `restored`: the comment before the write; empty when there was none, null when not known. */
  readonly comment: { readonly restored: string | null; readonly state: string; readonly note: string | null } | null;
  readonly objects: RuleJobWrite["objects"];
}

/** One cell of a new rule: `entries` is null when withheld; `exists` false is an object the run creates. */
export interface RuleWriteJobCell { readonly count: number; readonly entries: readonly { readonly name: string; readonly exists: boolean }[] | null }
export interface RuleWriteJobRule {
  readonly name: string | null; readonly comment: string | null; readonly action: string | null;
  readonly source: RuleWriteJobCell; readonly destination: RuleWriteJobCell; readonly service: RuleWriteJobCell;
  readonly state: string; readonly note: string | null;
  /** Of a refused item: what the manager said, withheld in the masked view; also below. */
  readonly managerWords?: string | null;
}
/**
 * The merge part of a write job that merges rules, or of its take back; the one new rule of the order is then the merged
 * rule. `unionCell`: its cell that holds the objects of all old rules.
 */
export interface RuleJobMerge {
  readonly unionCell: "source" | "destination" | "service" | string; readonly rulesBetween: number;
  readonly oldRules: readonly RuleJobMergeOldRule[];
}
/** `comment`: what the job writes with the disable, in a take back what it puts back; null when not known. */
export interface RuleJobMergeOldRule {
  readonly uid: string; readonly number: number | null; readonly name: string | null; readonly comment: string | null;
  readonly source: RuleWriteJobCell | null; readonly destination: RuleWriteJobCell | null; readonly service: RuleWriteJobCell | null;
  readonly state: string; readonly note: string | null; readonly managerWords?: string | null;
}
/** The order of a write job: every new rule goes directly above the narrowed rule. */
export interface RuleJobWrite {
  /** Only for a merge. */
  readonly merge?: RuleJobMerge | null;
  readonly rehearsal: boolean; readonly realRunAllowed: boolean; readonly requestNumber: string; readonly layer: string | null;
  /** While a real run is not allowed: what keeps it shut, one sentence per open fact. */
  readonly realRunBlockedBy?: readonly string[];
  readonly anchorNumber: number | null; readonly anchorName: string | null; readonly changes: number;
  readonly rules: readonly RuleWriteJobRule[];
  readonly objects: readonly { readonly name: string; readonly type: string; readonly value: string; readonly state: string; readonly note: string | null; readonly usedName?: string | null; readonly managerWords?: string | null }[];
  readonly label: { readonly comment: string; readonly changed: boolean; readonly state: string; readonly note: string | null; readonly managerWords?: string | null } | null;
  readonly warnings: readonly { readonly code: string; readonly text: string }[];
  /** Panorama only: what the rehearsal of this order has to show, each line proven or open. */
  readonly rehearsalFacts?: readonly { readonly lines: string; readonly words: string; readonly proven: boolean; readonly acceptedBy?: string | null }[];
  /** Panorama only: what the manager's validation job answered; `text` is withheld in the masked view. */
  readonly validationLines?: readonly { readonly kind: "DETAIL" | "WARNING"; readonly about: string | null; readonly text: string }[];
  /** Panorama only: what a person answered to a validation warning; `by` and `reason` are withheld in the masked view. */
  readonly validationAnswer?: { readonly goOn: boolean; readonly by: string | null; readonly reason: string | null; readonly at: string } | null;
}

const JOBS = "/api/v2/change/rule-jobs";
const job = (jobId: string) => `${JOBS}/${encodeURIComponent(jobId)}`;

export const listRuleJobs = () => call<RuleJobList>(JOBS, "GET");
export const getRuleJob = (jobId: string) => call<RuleJobView>(job(jobId), "GET");
export const createRuleJob = (request: RuleJobRequest) => call<RuleJobView>(JOBS, "POST", request);
export const changeRuleJob = (jobId: string, request: RuleJobRequest) => call<RuleJobView>(job(jobId), "PUT", request);
export const tickRuleJob = (jobId: string, warningClass: RuleWarningClass, ticked: boolean) =>
  call<RuleJobView>(`${job(jobId)}/ticks`, "POST", { warningClass, ticked });
export const cancelRuleJob = (jobId: string) => call<RuleJobView>(`${job(jobId)}/cancel`, "POST");
/** The browser's own download of the selected rules (the masked persona is refused by the server). */
export const ruleJobExportHref = (jobId: string) => `${job(jobId)}/export.xlsx`;

// Approve, watch, decide and finish (RuleChangeJobApi.java). The service writes Overwatch's own tables only.

export interface RuleApprovalPreview {
  readonly jobId: string; readonly state: string; readonly digest: string; readonly ruleCount: number;
  readonly managerId: string | null; readonly businessHoursConfirmRequired: boolean; readonly reasonRequired: boolean;
  readonly reasonCode: string | null; readonly installState: string | null; readonly freeFrom: string | null;
  readonly rulesWithoutDigest: number; readonly blockers: readonly string[];
  /** Of a take back: what the stored policy says of the narrowed rule. Never a refusal. */
  readonly warnings?: readonly { readonly code: string; readonly text: string }[];
}

export interface RuleApproveRequest {
  readonly digest: string; readonly ruleCount: number; readonly credentialReferenceId: string;
  readonly businessHoursConfirmed: boolean; readonly reason?: string;
}

export interface RuleRunBatch { readonly batch: number; readonly target: string; readonly state: string; readonly rules: number }
export interface RuleRunRule {
  readonly batch: number; readonly line: number; readonly uid: string | null; readonly name: string | null;
  readonly state: string; readonly note: string | null;
  /** RULE, or OBJECT or LABEL for those items of a job that writes new rules; absent means RULE. */
  readonly kind?: "RULE" | "OBJECT" | "LABEL" | "OLD_RULE";
  /** The existing object used in place of creating a new one. */
  readonly usedName?: string | null;
  /** Of a CREATE job only: the UID the manager gave the rule it created again; `uid` stays the old one. */
  readonly createdUid?: string | null;
  /** Of a refused item: what the manager said, withheld in the masked view. */
  readonly managerWords?: string | null;
}
export interface RuleRunView {
  readonly jobId: string; readonly state: string; readonly reason: string | null; readonly engineJobId: string | null;
  readonly approval: { readonly approvedAt: string; readonly expiresAt: string; readonly used: boolean; readonly revoked: boolean } | null;
  readonly batches: readonly RuleRunBatch[]; readonly rules: readonly RuleRunRule[];
  readonly ruleStates: Readonly<Record<string, number>>; readonly unansweredRequests: number;
  readonly decisions: readonly RuleDecision[]; readonly runs: readonly RuleEngineRun[]; readonly deleteDay: RuleDeleteDay | null;
  /** An ended Palo Alto job whose ledger holds a lock add with no removal after it. */
  readonly lockMayStand?: boolean;
  /** When the state or its code last changed: since when a running job waits. */
  readonly stateSince?: string | null;
  /** Only while a commit of everything is asked for: rules of the device group not committed before the job. */
  readonly pendingRuleChanges?: number | null;
  /** Only while the run asks about a validation warning: when it takes everything back without an answer. */
  readonly answerUntil?: string | null;
}

/** One engine job of the rule change job, oldest first; `kind` is RUN or the decision word. */
export interface RuleEngineRun {
  readonly engineJobId: string; readonly kind: string; readonly at: string; readonly status: "ACTIVE" | "COMPLETED" | "ENDED";
}
export interface RuleDeleteDay { readonly installState: "INSTALLED" | "NOT_PROVEN"; readonly freeFrom: string | null }

export type RuleDecision = "CONTINUE" | "COMMIT_AGAIN" | "COMMIT_ALL" | "TAKE_BACK" | "COMPARE" | "SETTLE_UNCLEAR" | "RELEASE_LOCK" | "VALIDATION_GO_ON" | "VALIDATION_TAKE_BACK";
/** REHEARSAL and REAL_RUN: a checked write job as a job of the other kind, which replaces it. */
export type RuleFollowUp = "DELETE" | "ENABLE" | "CREATE" | "REHEARSAL" | "REAL_RUN" | "TAKE_BACK";

export interface RuleCopy {
  readonly batch: number; readonly ruleUid: string; readonly name: string; readonly rulebase: string;
  readonly storedAt: string; readonly expiresAt: string;
}
export interface RuleCopyContent {
  readonly batch: number; readonly ruleUid: string; readonly name: string; readonly rulebase: string;
  readonly content: string; readonly oldText: string | null;
}

export const getRuleApproval = (jobId: string, credentialReferenceId?: string) => call<RuleApprovalPreview>(
  `${job(jobId)}/approval${credentialReferenceId ? `?credentialReferenceId=${encodeURIComponent(credentialReferenceId)}` : ""}`, "GET");
export const approveRuleJob = (jobId: string, request: RuleApproveRequest) =>
  call<RuleRunView>(`${job(jobId)}/approve`, "POST", request);
export const getRuleRun = (jobId: string) => call<RuleRunView>(`${job(jobId)}/run`, "GET");
export const decideRuleJob = (jobId: string, decision: RuleDecision, businessHoursConfirmed: boolean, reason?: string) =>
  call<RuleRunView>(`${job(jobId)}/decisions`, "POST", { decision, businessHoursConfirmed, reason });
export const followUpRuleJob = (jobId: string, action: RuleFollowUp, name: string) =>
  call<RuleJobView>(`${job(jobId)}/follow-ups`, "POST", { action, name });
export const listRuleCopies = (jobId: string) => call<{ readonly copies: readonly RuleCopy[] }>(`${job(jobId)}/copies`, "GET");
export const readRuleCopy = (jobId: string, batch: number, ruleUid: string) =>
  call<RuleCopyContent>(`${job(jobId)}/copy?batch=${batch}&ruleUid=${encodeURIComponent(ruleUid)}`, "GET");
