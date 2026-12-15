/**
 * Words for a script run's stored failure reason.
 *
 * The stored string is produced by the runner (`ScriptRunJobExecutor`) and the dispatch service
 * (`ScriptRunDispatchService`, `ScriptRunnerInternalController`) as machine tokens joined by "; ". Each known token gets
 * one sentence restating its producing line; an unrecognised part has no sentence and is printed as stored. Nothing here
 * names a credential reference value: the sentences only say that a declared reference could not be resolved.
 */

export interface ScriptRunFailurePart {
  /** One sentence for a known token; null for a part this file does not recognise. */
  readonly sentence: string | null;
  /** The stored text of the part, verbatim. */
  readonly token: string;
}

/** Refusal codes a start can carry after `START_REFUSED:`; each sentence restates the line that returns the code. */
const START_REFUSAL_SENTENCES: Readonly<Record<string, string>> = {
  // ScriptRunDispatchService.start: a lease at this epoch or a newer one already dispatched the run.
  SCRIPT_RUN_ALREADY_DISPATCHED: "The service refused the start because this run had already been dispatched",
  // leaseRefusal / start: no run or lease record for the job.
  SCRIPT_RUN_NOT_FOUND: "The service refused the start because it has no record of this run",
  // start: the run's run-as identity is not an allowed run-as option.
  SCRIPT_RUN_AS_NOT_ALLOWED: "The service refused the start because the run's run-as identity is not an allowed option",
  // start: the script or the requested version is not in the repository.
  SCRIPT_OR_VERSION_NOT_FOUND: "The service refused the start because the script or the requested version was not found",
  // start: no artefact store is configured, so the script body cannot be fetched.
  STORE_UNAVAILABLE: "The service refused the start because the artefact store is not available",
  // start: reading the stored script body failed.
  SCRIPT_BODY_UNAVAILABLE: "The service refused the start because the stored script body could not be read",
  // start: a credential reference declared by the script version could not be resolved; refused before any pod exists.
  SCRIPT_CREDENTIAL_UNRESOLVED:
    "A credential reference declared by this script version could not be resolved, so the service refused this start attempt before dispatch",
  // start: a scheduled run is held to the script_run rule for the person who set the schedule; refused before any pod exists.
  SCRIPT_RUN_PERMISSION_REVOKED:
    "The service refused this scheduled run because the person who set the schedule no longer holds the Script Executor permission (or it could not be confirmed)",
  // leaseRefusal: the job is not executing under this worker's lease and epoch (or an older epoch tried to close it).
  SCRIPT_RUN_LEASE_MISMATCH: "The service refused the start because the worker's lease on this run did not match the run's current lease",
  // leaseRefusal: the run is neither requested nor running any more.
  SCRIPT_RUN_ALREADY_CLOSED: "The service refused the start because the run had already been closed",
  // ScriptRunnerInternalController: the request carried no valid job id or lease epoch.
  SCRIPT_RUNNER_REQUEST_INVALID: "The service refused the start because the worker's request was not valid",
  // ScriptRunnerInternalController.gate: the worker's token was not accepted.
  SCRIPT_RUNNER_TOKEN_REFUSED: "The service refused the start because the worker's token was not accepted",
};

const START_REFUSED_PREFIX = "START_REFUSED:";
const EXIT_CODE_PATTERN = /^EXIT_CODE_(-?\d+)$/;
const POD_FAILED_PREFIX = "POD_FAILED:";
const EXECUTION_ERROR_PREFIX = "EXECUTION_ERROR:";

function sentenceFor(part: string): string | null {
  if (part === "TIMED_OUT") return "The run went past its timeout and was killed";
  const exit = EXIT_CODE_PATTERN.exec(part);
  if (exit) return `The script ended with exit code ${exit[1]}`;
  if (part === "POD_FAILED") return "The run's pod failed before an exit code was read";
  if (part.startsWith(POD_FAILED_PREFIX) && part.length > POD_FAILED_PREFIX.length) {
    return `The run's pod failed before an exit code was read: ${part.slice(POD_FAILED_PREFIX.length)}`;
  }
  if (part === "START_FAILED") return "The worker's request to start the run failed; whether the run was dispatched is not known";
  if (part === "INTERRUPTED") return "The worker was interrupted while the run was in progress";
  if (part.startsWith(EXECUTION_ERROR_PREFIX) && part.length > EXECUTION_ERROR_PREFIX.length) {
    return `The worker failed while running the script: ${part.slice(EXECUTION_ERROR_PREFIX.length)}`;
  }
  if (part === "OUTPUT_NOT_STORED") {
    return "The full output could not be stored for download; only the inline output tail and the byte counts are kept";
  }
  // ScriptRunDispatchService.finish: a declared credential no longer resolved, so no output was stored.
  if (part === "OUTPUT_WITHHELD_CREDENTIAL_UNRESOLVED") {
    return "The output was withheld because a credential this script declares could not be resolved when the run ended; nothing of it is stored";
  }
  if (part.startsWith(START_REFUSED_PREFIX)) {
    return START_REFUSAL_SENTENCES[part.slice(START_REFUSED_PREFIX.length)] ?? null;
  }
  return null;
}

/** One entry per "; "-separated part of the stored reason, in stored order. A null or empty reason has no parts. */
export function scriptRunFailureParts(reason: string | null | undefined): readonly ScriptRunFailurePart[] {
  if (reason === null || reason === undefined || reason.trim() === "") return [];
  return reason.split("; ").map((token) => ({ sentence: sentenceFor(token), token }));
}

/** Pre-dispatch refusal codes with the reason in words; the service returns each before it dispatches for that attempt. */
const PRE_DISPATCH_ATTEMPT_REFUSALS: Readonly<Record<string, string>> = {
  SCRIPT_RUN_AS_NOT_ALLOWED: "the run's run-as identity is not an allowed option",
  SCRIPT_OR_VERSION_NOT_FOUND: "the script or the requested version was not found",
  STORE_UNAVAILABLE: "the artefact store is not available",
  SCRIPT_BODY_UNAVAILABLE: "the stored script body could not be read",
  SCRIPT_CREDENTIAL_UNRESOLVED: "a declared credential reference could not be resolved",
  SCRIPT_RUN_PERMISSION_REVOKED: "the person who set the schedule no longer holds the Script Executor permission",
};

/**
 * The attempt-scoped sentence for the first part that is a START_REFUSED code the service returns before any dispatch, or
 * null. It speaks of one start attempt only: an earlier lease epoch of the same run may already have dispatched
 * (ScriptRunDispatchService.start), so the refusal never proves the run itself did not start. START_FAILED and the
 * dispatched / lease-mismatch / closed / not-found / invalid-request / token refusals never produce it.
 */
export function startAttemptRefused(reason: string | null | undefined): string | null {
  for (const p of scriptRunFailureParts(reason)) {
    if (!p.token.startsWith(START_REFUSED_PREFIX)) continue;
    const words = PRE_DISPATCH_ATTEMPT_REFUSALS[p.token.slice(START_REFUSED_PREFIX.length)];
    if (words !== undefined) {
      return `This start attempt was refused before dispatch (${words}). An earlier attempt of this run may still have started; check the run's session and output before treating it as not run.`;
    }
  }
  return null;
}

/** The line text for one part: "<sentence> (<TOKEN>)" when known, the stored text alone otherwise. */
export function scriptRunFailureLine(part: ScriptRunFailurePart): string {
  return part.sentence === null ? part.token : `${part.sentence} (${part.token})`;
}
