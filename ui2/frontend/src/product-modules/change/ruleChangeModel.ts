/** Rule changes: the words and the small calculations of the screens (design RULE_CHANGE_JOBS_DESIGN_2026_12_26.md). */
import type { ApiError } from "../../auth/apiClient";
import type { RuleJobCell, RuleJobEstimate, RuleJobItem, RuleWarningClass } from "../../modules/change/api";

export const MAX_LINES = 2000;
export const RULE_JOBS_PATH = "/m/change/rule-jobs";
export const ruleJobPath = (jobId: string) => `${RULE_JOBS_PATH}/${encodeURIComponent(jobId)}`;

export const ACTION_WORDS: Readonly<Record<string, string>> = { DISABLE: "Disable", DELETE: "Delete" };

const STATE_WORDS: Readonly<Record<string, string>> = {
  DRAFT: "Draft: not ready", CHECKED: "Checked", APPROVED: "Approved", RUNNING: "Running",
  WAITING_FOR_PERSON: "Waiting for you", DONE: "Done", STOPPED: "Stopped", UNCLEAR: "Unclear", CANCELLED: "Cancelled",
};
/** A state this screen does not know is shown as it came, never as done. */
export const stateWord = (state: string) => STATE_WORDS[state] ?? state;

export const RESULT_WORDS: Readonly<Record<string, string>> = {
  WILL_CHANGE: "Will be changed", ALREADY_DISABLED: "Already disabled", NEEDS_A_LOOK: "Needs a look",
  NOT_FOUND: "Not found", FOUND_IN_SEVERAL: "Found more than once", NUMBER_NEEDS_POLICY: "Choose a policy for the number",
  DUPLICATE_LINE: "Same as an earlier line", OUT_OF_SCOPE: "Cannot be changed here",
};

const REASON_WORDS: Readonly<Record<string, string>> = {
  NOT_IN_CHOSEN_POLICY: "not in the chosen policy", OWNER_POLICY_NOT_STORED: "the policy that owns it is not stored",
  RULE_NOT_IN_STORED_POLICY: "not in the stored policy", INLINE_LAYER_CALLER_DELETE: "it opens an inline layer",
  PAN_SHARED_RULE: "shared rule", CP_GLOBAL_DOMAIN: "global domain rule", NAT_OR_DEFAULT_RULE: "NAT or default rule",
};

export function resultText(item: RuleJobItem): string {
  const word = RESULT_WORDS[item.result] ?? item.result;
  if (item.result === "DUPLICATE_LINE" && item.duplicateOf !== null) return `Same as line ${item.duplicateOf}`;
  const why = item.reason ? REASON_WORDS[item.reason] ?? item.reason : "";
  const warnings = item.warnings.map((w) => WARNING_WORDS[w]?.title ?? w).join(", ");
  const detail = why || (item.result === "NEEDS_A_LOOK" ? warnings : "");
  const tick = item.result === "NEEDS_A_LOOK" && item.selected ? " (included)" : "";
  return `${word}${detail ? `: ${detail}` : ""}${tick}`;
}

export const WARNING_WORDS: Readonly<Record<RuleWarningClass, { readonly title: string; readonly sentence: string }>> = {
  BLOCKING: { title: "Blocking rule", sentence: "These rules block or reject traffic, so changing them can let that traffic through." },
  SHARED: { title: "Shared rule", sentence: "These rules are used by several policies, so the change reaches every one of them." },
  OPENS_INLINE_LAYER: { title: "Opens an inline layer", sentence: "Turning one of these off turns off every rule inside its inline layer." },
  TRAFFIC_SINCE_LIST: { title: "Traffic since the list", sentence: "Traffic has matched these rules since the list was made, and that traffic may stop." },
  STILL_ENABLED: { title: "Still enabled", sentence: "These rules are still enabled, so deleting them takes effect without having been tried by disabling first." },
  STATE_NOT_KNOWN: { title: "State not known", sentence: "The stored policy does not say whether these rules are enabled; check them on the manager." },
};

/** `count` objects and at most the names that came; a capped or withheld list says so. */
export function cellText(cell: RuleJobCell | null): string {
  if (!cell) return "UNKNOWN";
  const not = cell.negated ? "not " : "";
  if (cell.names === null) return `${not}${cell.count} ${cell.count === 1 ? "object" : "objects"}`;
  const shown = cell.names.slice(0, 3);
  const more = cell.count - shown.length;
  return `${not}${shown.join(", ")}${more > 0 ? ` +${more} more` : ""}` || "none";
}

export function duration(seconds: number): string {
  if (seconds < 90) return `${seconds} seconds`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return `${minutes} minutes`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export const plural = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`;

export function estimateLines(estimate: RuleJobEstimate): string[] {
  const out: string[] = [];
  if (estimate.paloAltoRules > 0) {
    out.push(`Palo Alto: ${plural(estimate.paloAltoRules, "rule")} in ${plural(estimate.paloAltoCommits, "commit")}, about ${duration(estimate.paloAltoMinSeconds)} to ${duration(estimate.paloAltoMaxSeconds)}.`);
  }
  if (estimate.checkPointRules > 0) out.push(`Check Point: ${plural(estimate.checkPointRules, "rule")}. The time has not been measured yet.`);
  if (out.length === 0) out.push("No rule is selected, so there is nothing to estimate.");
  return out;
}

const ERRORS: Readonly<Record<string, string>> = {
  LINES_REQUIRED: "Paste at least one rule.", TOO_MANY_LINES: `A job holds at most ${MAX_LINES} rules. Split the list.`,
  UNKNOWN_CANDIDATE: "The chosen policy is no longer stored. Choose again.", NAME_REQUIRED: "Give the job a name of at most 120 characters.",
  ACTION_NOT_SUPPORTED: "Choose Disable or Delete.", TIME_NOT_READABLE: "That date or time cannot be read.",
  JOB_NOT_FOUND: "This job does not exist.", JOB_CANCELLED: "This job is cancelled.",
  CHANGED_MEANWHILE: "Someone else changed this job. Reload the page.",
};
const SETTING_WORDS: Readonly<Record<string, string>> = {
  firstBatch: "First batch: 0 to 50.", rulesPerCommit: "Rules per commit: 1 to 500.", commitWaitMinutes: "Longest wait for a commit: 15 to 60 minutes.",
  stopAfterFailures: "Stop after failed rules: 1 to 50.", description: "The text holds at most 200 characters.", afterBatch: "Choose what happens after each batch.",
};

export function errorText(error: unknown): string {
  const body = (error as Partial<ApiError> | null)?.body as { error?: string; field?: string } | undefined;
  const status = (error as Partial<ApiError> | null)?.status;
  if (body?.error === "SETTING_OUT_OF_RANGE") return SETTING_WORDS[body.field ?? ""] ?? "A setting is out of range.";
  if (body?.error && ERRORS[body.error]) return ERRORS[body.error];
  if (status === 403) return "Your role does not allow this.";
  return "The server did not answer. Try again.";
}
export const isRefused = (error: unknown) => (error as Partial<ApiError> | null)?.status === 403;
