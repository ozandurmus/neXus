/** Rule changes: the words and the small calculations of the screens (design RULE_CHANGE_JOBS_DESIGN_2026_12_26.md). */
import type { ApiError } from "../../auth/apiClient";
import { RULE_JOB_MAX_LINES, RULE_JOB_WARN_LINES } from "../../contracts/ruleJobHandover";
import type { RuleJobCell, RuleJobEstimate, RuleJobItem, RuleProtectedSite, RuleWarningClass } from "../../modules/change/api";

export const MAX_LINES = RULE_JOB_MAX_LINES;
export const WARN_LINES = RULE_JOB_WARN_LINES;
export const RULE_JOBS_PATH = "/m/change/rule-jobs";
export const ruleJobPath = (jobId: string) => `${RULE_JOBS_PATH}/${encodeURIComponent(jobId)}`;

export const ACTION_WORDS: Readonly<Record<string, string>> = {
  DISABLE: "Disable", DELETE: "Delete", ENABLE: "Enable again", CREATE: "Create again", WRITE: "Write new rules",
  TAKE_BACK: "Take back",
};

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
  CANNOT_BE_COMPARED: "Cannot be compared",
};

const REASON_WORDS: Readonly<Record<string, string>> = {
  NOT_IN_CHOSEN_POLICY: "not in the chosen policy", OWNER_POLICY_NOT_STORED: "the policy that owns it is not stored",
  RULE_NOT_IN_STORED_POLICY: "not in the stored policy", INLINE_LAYER_CALLER_DELETE: "it opens an inline layer",
  CP_INLINE_LAYER_RULE: "it is in an inline layer whose opening rule is not in the stored policy",
  CP_NESTED_INLINE_LAYER_RULE: "it is in an inline layer inside another inline layer",
  PAN_SHARED_RULE: "shared rule", CP_GLOBAL_DOMAIN: "global domain rule", NAT_OR_DEFAULT_RULE: "NAT or default rule",
};

export function resultText(item: RuleJobItem): string {
  const word = RESULT_WORDS[item.result] ?? item.result;
  if (item.result === "DUPLICATE_LINE" && item.duplicateOf !== null) return `Same as line ${item.duplicateOf}`;
  const why = item.reason ? REASON_WORDS[item.reason] ?? item.reason : "";
  const warnings = item.warnings.map((w) => WARNING_WORDS[w]?.title ?? w).join(", ");
  const detail = why || (item.result === "NEEDS_A_LOOK" ? warnings
    : item.result === "CANNOT_BE_COMPARED" ? "what the stored policy holds cannot be compared with the manager, so it is never changed" : "");
  const tick = item.result === "NEEDS_A_LOOK" && item.selected ? " (included)" : "";
  return `${word}${detail ? `: ${detail}` : ""}${tick}`;
}

/** The rules of a job that "Leave out" takes away: those that would be changed or could be ticked. */
export const protectedRules = (items: readonly RuleJobItem[]) => items.filter((i) => i.partNo !== null
  && i.warnings.includes("PROTECTED_SITE_NETWORK") && (i.result === "WILL_CHANGE" || i.result === "NEEDS_A_LOOK"));

export const leaveOutLabel = (count: number) => `Leave out the ${count} ${count === 1 ? "rule" : "rules"} of protected sites`;

/** The approval panel's one line about rules of protected sites; null when the job holds none. */
export function protectedApprovalLine(items: readonly RuleJobItem[]): string | null {
  const rules = protectedRules(items);
  const selected = rules.filter((i) => i.selected).length;
  const left = rules.length - selected;
  const words = (n: number, how: string) => `${n} ${n === 1 ? "rule" : "rules"} of protected sites ${n === 1 ? "is" : "are"} ${how}`;
  const parts = [selected ? words(selected, "selected on purpose") : "", left ? words(left, "not selected") : ""].filter(Boolean);
  return parts.length ? `Warning: ${parts.join("; ")}.` : null;
}

export const protectedSiteText = (site: RuleProtectedSite) =>
  `${site.cell === "SOURCE" ? "source" : "destination"} ${site.object} is in ${site.network} (${site.location ?? "extra network"})`;

export const WARNING_WORDS: Readonly<Record<RuleWarningClass, { readonly title: string; readonly sentence: string }>> = {
  BLOCKING: { title: "Blocking rule", sentence: "These rules block or reject traffic, so changing them can let that traffic through." },
  SHARED: { title: "Shared rule", sentence: "These rules are used by several policies, so the change reaches every one of them." },
  OPENS_INLINE_LAYER: { title: "Opens an inline layer", sentence: "Turning one of these off turns off every rule inside its inline layer." },
  TRAFFIC_SINCE_LIST: { title: "Traffic since the list", sentence: "Traffic has matched these rules since the list was made, and that traffic may stop." },
  STILL_ENABLED: { title: "Still enabled", sentence: "These rules are still enabled, so deleting them takes effect without having been tried by disabling first." },
  STATE_NOT_KNOWN: { title: "State not known", sentence: "The stored policy does not say whether these rules are enabled; check them on the manager." },
  PROTECTED_SITE_NETWORK: { title: "Protected site network", sentence: "These rules hold a network of a protected site. A standby site has no hits while it is passive, and its rules are still needed." },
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

/** What a job of more than {@link WARN_LINES} rules means for the person; the times are those measured on Palo Alto. */
export function largeJobWords(count: number): string[] {
  return [
    `It takes long: Palo Alto measured 1.3 to 1.8 seconds per rule, about ${duration(Math.round(count * 1.3))} to ${duration(Math.round(count * 1.8))} for these, plus the commits. Check Point has not been measured.`,
    "One approval covers all of them.",
    "Taking the change back takes as long again.",
  ];
}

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
  LINES_REQUIRED: "Paste at least one rule.", TOO_MANY_LINES: `A job holds at most ${MAX_LINES} rules, what the server can hold at once. Split the list.`,
  UNKNOWN_CANDIDATE: "The chosen policy is no longer stored. Choose again.", NAME_REQUIRED: "Give the job a name of at most 120 characters.",
  ACTION_NOT_SUPPORTED: "Choose Disable or Delete.", TIME_NOT_READABLE: "That date or time cannot be read.",
  JOB_NOT_FOUND: "This job does not exist.", JOB_CANCELLED: "This job is cancelled.",
  CHANGED_MEANWHILE: "Someone else changed this job. Reload the page.",
  PROTECTED_SITES_NOT_READABLE: "The protected sites could not be read, so the rules were not checked. Try again.",
  ONLY_PROTECTED_RULES: "Every rule of this job is of a protected site, so nothing would be left. Cancel the job instead.",
  NOT_CHECKED: "This job is not waiting for an approval. Reload the page.",
  NO_RULE_SELECTED: "No rule is selected. Tick a kind of rule or prepare a new job.",
  COUNT_DOES_NOT_MATCH: "The typed number is not the number of rules of this job. Reload and type it again.",
  ONE_MANAGER_PER_JOB: "This job holds rules of several managers. Prepare one job per manager.",
  CREDENTIAL_NOT_FOUND: "The chosen account is no longer in the credential store. Choose another.",
  CANNOT_BE_COMPARED: "Some rules cannot be compared with the manager, so they cannot be changed. Collect the policy again and prepare a new job.",
  REASON_REQUIRED: "Write a reason of 5 to 500 characters.", REASON_LENGTH: "A reason holds 5 to 500 characters.",
  BUSINESS_HOURS_CONFIRM_REQUIRED: "It is business hours. Tick the confirmation and press again.",
  START_AFTER_APPROVAL_ENDS: "The start time is more than 24 hours away. An approval lives 24 hours: approve closer to the start.",
  MANAGER_BUSY: "Another rule change job holds this manager. Finish or settle that job first.",
  DECISION_NOT_POSSIBLE: "That is no longer possible for this job. Reload the page.",
  DECISION_PENDING: "A decision is already on its way. Wait for the job to move.",
  DECIDE_FIRST: "This job has an unfinished batch. Choose Commit again or Take back first.",
  SOURCE_NOT_FINISHED: "The earlier job is not finished, so no job can be made from it yet.",
  NO_PROVEN_RULE: "No rule of this job is proven, so there is nothing to continue with.",
  COPIES_UNAVAILABLE: "Rule copies cannot be read on this server.", COPY_NOT_FOUND: "That rule copy is no longer stored.",
  CREDENTIAL_AND_ALLOWED_REQUIRED: "Choose an account.", VALIDATION_FAILED: "The server did not take that value.",
  PENDING_CERTIFICATE_CHANGED: "The waiting certificate changed. Reload and compare it again.",
  NOT_A_MANAGEMENT_SERVER: "That manager is no longer registered.",
  REHEARSAL_REQUIRED: "A rehearsal on this manager has to end Done before a real run.",
  DAY_LIMIT: "The day limit of new rules for this manager would be passed.",
  NO_CREATED_RULE: "No rule this job created is left on the manager to take back.",
  SOURCE_CHANGED: "The write job changed since this take back was made. Make a new take back from the write job.",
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
  if (body?.error && (status ?? 0) < 500) return `The server refused: ${body.error}. Reload the page and try again.`;
  return "The server did not answer. Try again.";
}
export const isRefused = (error: unknown) => (error as Partial<ApiError> | null)?.status === 403;
