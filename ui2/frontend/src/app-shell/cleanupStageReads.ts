/** Composition root: gives the New job form of Rule changes the policy module's two reads of a cleanup stage. */
import { registerCleanupStageReads } from "../contracts/cleanupStageRead";
import { getPolicyCleanupRunStages, getStoredPolicyProposal } from "../modules/policy/api";

registerCleanupStageReads({ run: getPolicyCleanupRunStages, plan: getStoredPolicyProposal });
