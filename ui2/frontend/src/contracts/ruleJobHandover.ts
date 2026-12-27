/**
 * The picked rules of the policy plan, handed to the New job form of Rule changes. Product modules do not import each
 * other, so the shape lives here. In memory only, never in the address: a reload shows the empty form, and the form
 * drops it as soon as it has read it.
 */

/** The most rules one rule change job holds. */
export const RULE_JOB_MAX_LINES = 2000;

export interface RuleJobHandover {
  /** The policy the plan was made from: a proposal for the form, not a decision. */
  readonly policyId: string;
  /** One rule UID per rule to disable. */
  readonly ruleUids: readonly string[];
  /** How many of these rules carry each caution of the plan. */
  readonly confirmInLogs: number;
  readonly usedNearThreshold: number;
  /** What the plan knew about protected sites; anything but SET, NOT_SET and UNREADABLE is not known. */
  readonly protectedSites: string;
}

let held: RuleJobHandover | null = null;

export function offerRuleJobHandover(handover: RuleJobHandover): void {
  held = handover;
}

export const peekRuleJobHandover = (): RuleJobHandover | null => held;

export function dropRuleJobHandover(): void {
  held = null;
}
