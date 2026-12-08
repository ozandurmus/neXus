import type { CpFailoverRun } from "../../../auth/adminApi";
import { formatStamp } from "../../../ui-kit/time";
import { runStep } from "./failoverShared";
import { resumeLabels, resumeStep, resumeText } from "./ResumeReturn";

/**
 * The history line of a stopped Check Point run that was resumed (CP_FAILOVER_MEMBER_RECOVERY_CONTRACT.md §4.3): stopped at
 * <step> -> resumed by <actor> -> return verified. Built only from stored facts; a fact that is not stored is left out, never
 * guessed. The run row itself stays STOPPED. A run with no resume shows nothing.
 */
const KNOWN_RUN_STEPS = ["PRECHECK", "FAILING_OVER", "SWITCHED", "POSTCHECK", "RETURNING", "FINAL_POSTCHECK", "POST_RETURN", "final"];
const RESUME_STEPS = ["QUEUED", "READING_STATE", "RETURNING", "POST_RETURN"];
const RUNNING = ["QUEUED", "READING_STATE", "RETURNING", "POST_RETURN"];
type Subject = Pick<CpFailoverRun, "state" | "step" | "kind" | "resume">;

/** The step the run stopped at, in the run view's words (`stepLabels` = the six step names); null when it is not stored. */
function stoppedAt(run: Subject, stepLabels: readonly string[]): string | null {
  if (!run.step || !KNOWN_RUN_STEPS.includes(run.step)) return null;
  return stepLabels[Math.min(runStep(run.state, run.step), stepLabels.length - 1)] ?? null;
}
const verified = (resume: NonNullable<Subject["resume"]>) => resume.state === "DONE" && resume.message === "RETURN_VERIFIED";
const withoutFullStop = (text: string) => text.replace(/\.$/, "");

function applies(run: Subject): run is Subject & { resume: NonNullable<Subject["resume"]> } {
  return run.state === "STOPPED" && run.kind !== "READINESS" && Boolean(run.resume?.state);
}

/** The resume's own step in words, for a resume that is running or that stopped; null when it is not stored. */
function resumeStepLabel(resume: NonNullable<Subject["resume"]>): string | null {
  if (!resume.state) return null;
  if (resume.state === "STOPPED") return resume.step && RESUME_STEPS.includes(resume.step) ? resumeLabels[resumeStep(resume.state, resume.step)] : null;
  return resumeLabels[resumeStep(resume.state, resume.step)];
}

/** One sentence for the run view, or null when the run has no resume (or the resume's state is not one the server defines). */
export function resumeHistoryLine(run: Subject, stepLabels: readonly string[]): string | null {
  if (!applies(run)) return null;
  const resume = run.resume, state = resume.state!;
  const at = stoppedAt(run, stepLabels);
  const parts = [at ? `Stopped at ${at}` : "Stopped"];
  parts.push(`resume requested${resume.initiatedBy ? ` by ${resume.initiatedBy}` : ""}${resume.requestedAt ? ` at ${formatStamp(resume.requestedAt)}` : ""}`);
  if (resume.approvedBy) parts.push(`approved by ${resume.approvedBy}`);
  const stepLabel = resumeStepLabel(resume);
  if (state === "DONE") {
    parts.push(verified(resume) ? `return verified${resume.finishedAt ? ` at ${formatStamp(resume.finishedAt)}` : " (time not recorded)"}`
      : `resume finished${resume.message ? ` (${withoutFullStop(resumeText(resume.message))})` : ""}`);
  } else if (state === "STOPPED") {
    const why = resume.message ?? resume.outcome;
    parts.push(`resume stopped${stepLabel ? ` at ${stepLabel}` : ""}${why ? ` (${withoutFullStop(resumeText(why))})` : ""}; the incident stays open`);
  } else if (state === "EXPIRED") parts.push("resume request expired without approval");
  else if (state === "PENDING_APPROVAL") parts.push("resume waiting for approval");
  else if (RUNNING.includes(state)) parts.push(`resume running (${stepLabel})`);
  else return null;
  return parts.join("; ");
}

/** The short text beside a History row once a resume exists. */
export function resumeHistoryShort(run: Subject): string | null {
  if (!applies(run)) return null;
  const resume = run.resume, state = resume.state!;
  if (state === "DONE") return verified(resume) ? "resume: return verified" : "resume: finished";
  if (state === "STOPPED") return "resume: stopped, incident stays open";
  if (state === "EXPIRED") return "resume: request expired";
  if (state === "PENDING_APPROVAL") return "resume: waiting for approval";
  return RUNNING.includes(state) ? "resume: running" : null;
}
