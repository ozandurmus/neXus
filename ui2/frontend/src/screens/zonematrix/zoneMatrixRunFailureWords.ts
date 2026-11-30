/**
 * Zone matrix Coverage tab: why an evaluation run is FAILED, in words (backlog zone_matrix_step_4b2).
 *
 * The seven reasons are the closed CHECK of `zone_matrix_run.failure_reason` (V267, widened by V278); each sentence
 * restates the line of `ZoneMatrixRunService` that sets the reason and ZONE_MATRIX_CONTRACT.md sections 5.1 and 9.
 * No cause and no retry advice is added that the service does not support. A reason outside the seven is never
 * reworded or replaced: the caller prints it verbatim.
 */
export interface RunFailureWords {
  /** The cause as one sentence; it never contains a failure token. */
  readonly sentence: string;
  /** The stored token, printed beside the sentence because operators quote it. */
  readonly token: string;
}

/** Contract 5.1: partial findings never become visible; contract 7.1: findings come from the latest COMPLETE run. */
const NO_FINDINGS_FROM_A_FAILED_RUN = "A failed run shows no findings; the latest complete run, if there is one, stays the run whose findings are shown.";

/** The closed list, in the order of the CHECK constraint's failure paths. */
export const RUN_FAILURE_REASONS = [
  "TIME_LIMIT",
  "HEAP_LIMIT",
  "POOL_SATURATED",
  "INTERRUPTED_AT_STARTUP",
  "ENGINE_ERROR",
  "SNAPSHOT_MISSING",
  "STORE_ERROR",
] as const;

export type RunFailureReason = (typeof RUN_FAILURE_REASONS)[number];

const CAUSES: Readonly<Record<RunFailureReason, string>> = {
  // ZoneMatrixRunService watchdog (about line 1070): the hard time limit of contract section 9 ends the run.
  TIME_LIMIT: "The evaluation ran past the hard time limit and was ended.",
  // About lines 1047, 1118, 1147: the measured heap ceiling of contract section 9, or an out-of-memory error.
  HEAP_LIMIT: "The evaluation passed its memory ceiling and was ended.",
  // About line 510: the engine's bounded queue rejected the run.
  POOL_SATURATED: "The evaluation queue was full, so the evaluation did not start.",
  // About line 958: startup recovery sets a run left RUNNING by a restart to FAILED (contract 5.1).
  INTERRUPTED_AT_STARTUP: "The service restarted while the run was in progress.",
  // About line 1055: anything the evaluation did not handle.
  ENGINE_ERROR: "The evaluation engine failed on this policy.",
  // About line 1105: no stored policy snapshot was found when the run executed.
  SNAPSHOT_MISSING: "The stored policy snapshot could not be read when the run started.",
  // About line 1155: writing the completed result failed.
  STORE_ERROR: "The findings could not be stored.",
};

function isKnownReason(reason: string): reason is RunFailureReason {
  return (RUN_FAILURE_REASONS as readonly string[]).includes(reason);
}

/**
 * The sentence and token of a known failure reason, or `null` for any other value (free text, an empty string):
 * an unknown reason is never replaced by UNKNOWN or by a guess, so the caller prints it as stored.
 */
export function runFailureWords(reason: string | null | undefined): RunFailureWords | null {
  if (reason === null || reason === undefined || !isKnownReason(reason)) return null;
  return { sentence: `${CAUSES[reason]} ${NO_FINDINGS_FROM_A_FAILED_RUN}`, token: reason };
}
