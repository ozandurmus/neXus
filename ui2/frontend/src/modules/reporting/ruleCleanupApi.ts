/**
 * Rule cleanup (Reports): the rules disabled, deleted and enabled again in a period, per policy. Read-only; the server
 * judges the net state and the shares, the browser shows what it receives.
 */
import { apiCall } from "../../auth/apiClient";

const BASE = "/api/v2/policy/rule-cleanup";

export type CleanupKind = "DISABLED" | "DELETED" | "ENABLED_AGAIN" | "ALL";
export type CleanupReason = "HISTORY_STARTS_LATER" | "INCOMPLETE_READ" | "NOT_READ_SINCE" | "COUNT_NOT_KNOWN";

export interface CleanupWindow {
  /** ISO instants. */
  readonly from: string;
  readonly to: string;
}

export interface CleanupFigures {
  readonly disabled: number;
  readonly deleted: number;
  readonly enabledAgain: number;
  /** Null: not known, never 0. */
  readonly rulesAtStart: number | null;
  readonly share: number | null;
  readonly disabledShare: number | null;
  readonly deletedShare: number | null;
}

export interface CleanupPolicy extends CleanupFigures {
  readonly policyId: string;
  readonly name: string;
  readonly vendor: string;
  readonly containerName: string | null;
  readonly lastReadAt: string | null;
  readonly reason: CleanupReason | null;
  readonly historyFrom: string | null;
}

export interface CleanupSummary extends CleanupWindow {
  readonly totals: CleanupFigures & {
    readonly differentRules: number;
    readonly policies: number;
    readonly policiesWithChanges: number;
    readonly policiesNotKnown: number;
  };
  readonly policies: readonly CleanupPolicy[];
}

export interface CleanupNames {
  readonly names: readonly string[];
  /** How many names the answer leaves out. */
  readonly more: number;
  readonly negated: boolean;
}

export interface CleanupRule {
  readonly policyId: string;
  readonly policyName: string;
  readonly ruleId: string;
  readonly uid: string;
  readonly number: number | null;
  readonly name: string;
  readonly section: string;
  readonly kind: Exclude<CleanupKind, "ALL">;
  readonly at: string;
  /** CHANGE: the time of the change. READ: the time of the read that found it. */
  readonly atSource: "CHANGE" | "READ";
  readonly previousReadAt: string | null;
  readonly by: string;
  readonly comment: string;
  readonly source: CleanupNames;
  readonly destination: CleanupNames;
  readonly service: CleanupNames;
  readonly disabledBefore: boolean;
  readonly disabledSince: string | null;
  readonly createdInPeriod: boolean;
}

export interface CleanupRules extends CleanupWindow {
  readonly total: number;
  readonly counts: Readonly<Record<Exclude<CleanupKind, "ALL">, number>>;
  readonly page: number;
  readonly pageSize: number;
  readonly rows: readonly CleanupRule[];
}

function query(window: CleanupWindow, policyIds: readonly string[]) {
  const params = new URLSearchParams({ from: window.from, to: window.to });
  policyIds.forEach(id => params.append("policyId", id));
  return params;
}

export const getRuleCleanup = (window: CleanupWindow, policyIds: readonly string[]) =>
  apiCall<CleanupSummary>(`${BASE}?${query(window, policyIds)}`, "GET");

export function getRuleCleanupRules(window: CleanupWindow, policyIds: readonly string[], kind: CleanupKind, page: number) {
  const params = query(window, policyIds);
  params.set("kind", kind);
  params.set("page", String(page));
  return apiCall<CleanupRules>(`${BASE}/rules?${params}`, "GET");
}

export const ruleCleanupXlsxHref = (window: CleanupWindow, policyIds: readonly string[]) =>
  `${BASE}.xlsx?${query(window, policyIds)}`;
