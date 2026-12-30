/**
 * The two reads of an approved cleanup stage that the New job form of Rule changes needs. Product modules do not import
 * each other (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §8.3): the routes belong to the policy module, so the composition
 * root registers them here (app-shell/cleanupStageReads.ts) and the change module asks for them.
 */

/** What a cleanup run says about its steps. */
export interface CleanupRunStages {
  readonly cleanupRun: {
    readonly policyId: string; readonly runState: string;
    readonly steps: readonly { readonly kind: string; readonly stage: number | null; readonly proposalId: string | null }[];
  };
}

/** The saved plan of one approved stage. */
export interface CleanupStagePlan {
  readonly proposalState: string;
  readonly items: readonly {
    readonly number: number; readonly ruleName?: string | null; readonly ruleKey: string | null; readonly optionKind: string;
  }[];
}

export interface CleanupStageReads {
  readonly run: (runId: string) => Promise<CleanupRunStages>;
  readonly plan: (proposalId: string) => Promise<CleanupStagePlan>;
}

let registered: CleanupStageReads | null = null;

export function registerCleanupStageReads(reads: CleanupStageReads): void {
  registered = reads;
}

export const cleanupStageReads = (): CleanupStageReads | null => registered;
