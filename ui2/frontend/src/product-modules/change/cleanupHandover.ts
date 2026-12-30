/**
 * One approved stage of a Policy Insights cleanup run as the New job form takes it: the rule UIDs of the plan for one action,
 * and every other rule of the stage with the reason it is not filled in. Nothing is dropped without being named.
 */
import { cleanupStageReads, type CleanupStagePlan } from "../../contracts/cleanupStageRead";
import type { RuleJobAction } from "../../modules/change/api";

/** The two actions a cleanup stage hands over. Merge, narrowing and creation write new rules and stay out. */
export type CleanupAction = Extract<RuleJobAction, "DISABLE" | "DELETE">;

export interface CleanupLeftRule {
  readonly number: number;
  readonly ruleName: string | null;
  readonly reason: string;
}

export interface CleanupStageHandover {
  readonly stage: number;
  readonly policyId: string;
  /** The state of the stage's saved plan; APPROVED unless someone changed it under saved proposals. */
  readonly planState: string;
  readonly runState: string;
  readonly items: CleanupStagePlan["items"];
}

const OPTION_OF: Readonly<Record<CleanupAction, string>> = { DISABLE: "DISABLE_RULE", DELETE: "DELETE_RULE" };
const UID_PREFIX = "uuid:";

function leftReason(optionKind: string): string {
  switch (optionKind) {
    case "DISABLE_RULE": return "approved to be disabled, not deleted";
    case "DELETE_RULE": return "approved to be deleted, not disabled";
    case "REORDER_RULE": return "approved to be moved, and a rule change job does not move rules";
    case "KEEP_WITH_REASON": return "kept, so no change is approved for it";
    default: return "approved for another kind of change, which this job does not make";
  }
}

/** The rules of the stage for one action. Object items of a stage are not rules and are not counted. */
export function cleanupStageRules(items: CleanupStagePlan["items"], action: CleanupAction) {
  const uids: string[] = [];
  const left: CleanupLeftRule[] = [];
  const rules = items.filter((i) => !i.ruleKey?.startsWith("object:"));
  for (const item of rules) {
    const uid = item.ruleKey?.startsWith(UID_PREFIX) ? item.ruleKey.slice(UID_PREFIX.length) : "";
    const reason = item.optionKind !== OPTION_OF[action] ? leftReason(item.optionKind)
      : uid ? null : "no rule UID is stored for it, so add it by its name or number yourself";
    if (reason) left.push({ number: item.number, ruleName: item.ruleName ?? null, reason });
    else uids.push(uid);
  }
  return { uids, left, total: rules.length };
}

export const planHasAction = (items: CleanupStagePlan["items"], action: CleanupAction) =>
  items.some((i) => i.optionKind === OPTION_OF[action]);

/** Why a stage cannot be filled in; its message is shown as it is. */
export class CleanupStageRefusal extends Error {}

/** Reads the stage through the existing routes; throws a sentence when the run holds no approved plan for that stage. */
export async function readCleanupStage(runId: string, stage: number): Promise<CleanupStageHandover> {
  const reads = cleanupStageReads();
  if (!reads) throw new CleanupStageRefusal("The cleanup run cannot be read here.");
  const { cleanupRun } = await reads.run(runId);
  const proposalId = cleanupRun.steps.find((s) => s.kind === "ACTION" && s.stage === stage)?.proposalId;
  if (!proposalId) throw new CleanupStageRefusal(`Stage ${stage} of this cleanup run is not approved.`);
  const plan = await reads.plan(proposalId);
  if (!planHasAction(plan.items, "DISABLE") && !planHasAction(plan.items, "DELETE")) {
    throw new CleanupStageRefusal(`Stage ${stage} of this cleanup run approves no rule to disable or delete.`);
  }
  return { stage, policyId: cleanupRun.policyId, planState: plan.proposalState, runState: cleanupRun.runState, items: plan.items };
}
