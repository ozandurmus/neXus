/**
 * Rule activity (`/api/v2/policy/rule-activity` and `/policies/{id}/rule-activity`): the rules whose comment contains a
 * text or whose UID starts with it, and for one rule the accesses that passed on it since the last install of its policy.
 */
import { apiCall, fetchWithTimeout } from "./apiClient";

export interface RuleActivityGateway {
  readonly hostname: string;
  readonly installedAt: string | null;
  readonly state: string;
  readonly reason: string | null;
}

export interface RuleActivityInstall {
  readonly lastInstall: string | null;
  readonly basis: "POLICY_INSTALL" | "LAST_COMMIT" | null;
  readonly crossChecked: boolean;
  readonly warning: string | null;
  /** The time that counts was typed by a person; `readInstall` is the one read from the firewall. */
  readonly typed: boolean;
  readonly readInstall: string | null;
  readonly gateways: readonly RuleActivityGateway[];
}

export interface RuleActivityPolicy {
  readonly policyId: string;
  readonly name: string;
  readonly vendor: "CP" | "PAN";
  readonly containerName: string | null;
  readonly collectedAt: string;
  readonly install: RuleActivityInstall;
}

export interface RuleActivityRule {
  readonly policyId: string;
  readonly ruleId: string;
  readonly uid: string | null;
  readonly number: number | string | null;
  readonly name: string | null;
  readonly section: string | null;
  readonly action: string | null;
  readonly enabled: boolean | null;
  readonly comment: string | null;
  readonly hits: number | null;
  readonly lastHit: string | null;
  readonly usage: "USED" | "NO_HIT_SEEN" | "UNKNOWN";
  readonly usageReason: string | null;
}

export interface RuleActivityList {
  readonly text: string;
  readonly excluded: number;
  readonly capped: boolean;
  readonly total: number;
  readonly policies: readonly RuleActivityPolicy[];
  readonly rules: readonly RuleActivityRule[];
}

export interface RuleAccessRow {
  readonly src: string;
  readonly dest: string;
  readonly port: string;
  readonly proto: string;
  readonly count: number;
  readonly first: string;
  readonly last: string;
}

export interface RuleActivityRun {
  readonly runId: string;
  readonly state: "RUNNING" | "DONE" | "FAILED" | "CANCELLED";
  readonly elapsedSeconds: number;
  readonly part: number;
  readonly parts: number;
  readonly message: string | null;
  readonly from: string;
  readonly to: string;
  readonly fromSource: "LAST_INSTALL" | "ENTERED";
  readonly shortened: boolean;
  readonly total: number;
  readonly rows: readonly RuleAccessRow[];
  /** The day rows the narrowing analysis can read; null when they are not available, then {@code logNote} says why. */
  readonly logRows?: number | null;
  readonly logNote?: string | null;
}

export interface RuleActivityState {
  readonly availability: "READY" | "NOT_SET_UP" | "UNSUPPORTED";
  readonly ruleKey: "UID" | "NAME";
  readonly run: RuleActivityRun | null;
}

const base = (policy: string) => `/api/v2/policy/policies/${encodeURIComponent(policy)}/rule-activity`;

/** {@code installed}: typed install times, each `<policyId>|<ISO instant>`. */
export const getRuleActivityList = (text: string, installed: readonly string[] = []) =>
  apiCall<RuleActivityList>(`/api/v2/policy/rule-activity?text=${encodeURIComponent(text)}${
    installed.map(value => `&installed=${encodeURIComponent(value)}`).join("")}`, "GET");
export const getRuleActivity = (policy: string, ruleId: string) =>
  apiCall<RuleActivityState>(`${base(policy)}?ruleId=${encodeURIComponent(ruleId)}`, "GET");
export const askRuleActivity = (policy: string, ruleId: string, from?: string) =>
  apiCall<RuleActivityRun>(base(policy), "POST", from ? { ruleId, from } : { ruleId });
export const cancelRuleActivity = (policy: string, runId: string) =>
  apiCall<RuleActivityRun>(`${base(policy)}/cancel`, "POST", { runId });

/** The CSV of a finished question, with {@code log} its day rows for the analysis; a large file may take minutes. */
export async function fetchRuleActivityCsv(policy: string, runId: string, kind?: "log"): Promise<string> {
  const response = await fetchWithTimeout(`${base(policy)}.csv?runId=${encodeURIComponent(runId)}${kind ? `&kind=${kind}` : ""}`,
    { method: "GET", credentials: "include" }, 300_000);
  if (!response.ok) throw { status: response.status };
  return response.text();
}
