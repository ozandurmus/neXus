/**
 * "Ask Splunk for this rule" (`/api/v2/policy/policies/{id}/splunk-log`): the browser names the policy, the rule and the
 * period (a number of days); the server builds the search from the stored policy. The rows are held there until fetched once.
 */
import { apiCall, fetchWithTimeout } from "./apiClient";

export type SplunkRuleAvailability = "READY" | "NOT_SET_UP" | "UNSUPPORTED";

export interface SplunkRuleRun {
  readonly runId: string;
  readonly state: "RUNNING" | "DONE" | "FAILED" | "CANCELLED";
  readonly elapsedSeconds: number;
  readonly part: number;
  readonly parts: number;
  readonly message: string | null;
  readonly rows: number;
  /** null: there is no file, or it is not held any more. */
  readonly fileName: string | null;
}

const base = (policy: string) => `/api/v2/policy/policies/${encodeURIComponent(policy)}/splunk-log`;

export const getSplunkRuleLog = (policy: string, ruleId: string) =>
  apiCall<{ readonly availability?: SplunkRuleAvailability; readonly ruleKey?: "UID" | "NAME"; readonly run?: SplunkRuleRun | null }>(
    `${base(policy)}?ruleId=${encodeURIComponent(ruleId)}`, "GET");
export const askSplunkRuleLog = (policy: string, ruleId: string, days: number) =>
  apiCall<SplunkRuleRun>(base(policy), "POST", { ruleId, days });
export const cancelSplunkRuleLog = (policy: string, runId: string) =>
  apiCall<SplunkRuleRun>(`${base(policy)}/cancel`, "POST", { runId });

/** The CSV of a finished question; a large file may take minutes. */
export async function fetchSplunkRuleFile(policy: string, runId: string): Promise<string> {
  const response = await fetchWithTimeout(`${base(policy)}.csv?runId=${encodeURIComponent(runId)}`,
    { method: "GET", credentials: "include" }, 300_000);
  if (!response.ok) throw { status: response.status };
  return response.text();
}
