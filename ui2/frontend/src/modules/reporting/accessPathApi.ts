/**
 * The access path report ("Tufin query", PO 2026-12-23): the reporting module's client of `/api/v2/access-path-reports`.
 * Tufin is asked by the worker; the browser only saves queries, starts and cancels runs, and reads their stored results.
 * Every body arrives already projected by the server (MASKED for aiview).
 */
import { call } from "../../auth/apiClient";

export type AccessVerdict = "BLOCKED" | "OPEN_ROUTE" | "NO_ROUTE" | "UNKNOWN";

export type AccessRunState = "QUEUED" | "RUNNING" | "DONE" | "CANCELLED" | "FAILED";

export interface AccessLine {
  readonly sourceIp: string;
  readonly destinationIp: string;
  readonly service: string;
}

export interface AccessRun {
  readonly runId: string;
  readonly queryId: string;
  readonly state: AccessRunState;
  readonly failureCode: string | null;
  readonly service: string;
  readonly requestedAt: string | null;
  readonly finishedAt: string | null;
  readonly firstReadAt: string | null;
  readonly readAt: string | null;
  readonly cancelRequested: boolean;
  readonly pairsTotal: number;
  readonly pairsDone: number;
  readonly pairsFailed: number;
  readonly verdicts: Readonly<Partial<Record<AccessVerdict, number>>>;
  readonly excludedUserRules: number;
  readonly ciscoListsIgnored: number;
}

export interface AccessQuery {
  readonly queryId: string;
  readonly name: string;
  readonly sources: readonly string[];
  readonly destinations: readonly string[];
  readonly service: string;
  /** The accesses of a pasted-lines query; empty for a query of lists. */
  readonly accesses: readonly AccessLine[];
  readonly unreadableLines: readonly number[];
  /** False: a check asked without a name. */
  readonly saved: boolean;
  readonly updatedAt: string | null;
  readonly retired: boolean;
  readonly latestRun?: AccessRun | null;
}

export interface AccessList {
  readonly source: string;
  readonly enabled: boolean;
  readonly canRun: boolean;
  readonly limits: { readonly sources: number; readonly destinations: number; readonly pairs: number };
  readonly queries: readonly AccessQuery[];
}

export interface AccessMember {
  readonly group: string;
  readonly member: string;
  readonly value: string | null;
  readonly path: readonly string[];
}

export interface AccessMembers {
  readonly total: number;
  readonly members: readonly AccessMember[];
}

export type AccessValue = string | { readonly name: string; readonly type?: string | null };

export interface AccessRule {
  readonly order: number;
  readonly firewall: string;
  readonly vendor: string | null;
  readonly role: "BLOCKING" | "NOTE";
  readonly ruleNumber: string | null;
  readonly name: string | null;
  readonly uid: string | null;
  readonly tufinRuleId: string | null;
  readonly detailUnreadable: string | null;
  readonly sourceMembers: AccessMembers | null;
  readonly destinationMembers: AccessMembers | null;
  readonly serviceMembers: AccessMembers | null;
  readonly sources: readonly AccessValue[];
  readonly sourceNegated: boolean;
  readonly destinations: readonly AccessValue[];
  readonly destinationNegated: boolean;
  readonly services: readonly AccessValue[];
  readonly serviceNegated: boolean;
  readonly applications: readonly AccessValue[];
  readonly action: string | null;
  readonly listName: string | null;
  readonly note: string | null;
  readonly sourceTypeNotVerified?: boolean;
}

export interface AccessFirewall {
  readonly name: string;
  readonly vendor: string | null;
  readonly mandatory: boolean;
  readonly verdict: string;
  readonly unknownReason?: string | null;
}

export interface AccessRoute {
  readonly verdict: "BLOCKED" | "OPEN" | "UNKNOWN";
  readonly hops?: readonly { readonly name: string; readonly type?: string | null }[];
  readonly firewalls: readonly AccessFirewall[];
  readonly reason?: string | null;
  readonly commonServices?: readonly string[];
  readonly commonServicesComplete?: boolean;
}

export interface AccessRuleRef {
  readonly firewall: string;
  readonly ruleNumber: string | null;
  readonly name: string | null;
  readonly uid: string | null;
}

export interface AccessPair {
  readonly pairNo: number;
  readonly sourceIp: string;
  readonly destinationIp: string;
  readonly service: string;
  readonly state: "PENDING" | "DONE" | "FAILED";
  readonly failureCode: string | null;
  readonly verdict: AccessVerdict | null;
  readonly readAt: string | null;
  readonly routes: readonly AccessRoute[];
  readonly blockingFirewalls: readonly string[];
  readonly pathIncomplete: boolean;
  readonly routeReasons: readonly string[];
  readonly commonServices: readonly string[];
  readonly commonServicesComplete: boolean;
  readonly excludedUserRules: number;
  readonly unknownReasons: readonly { readonly firewall: string; readonly reason: string }[];
  readonly blockingRules: readonly AccessRuleRef[];
  readonly permittingRules: readonly AccessRuleRef[];
  readonly rules: readonly AccessRule[];
}

export interface AccessQueryInput {
  readonly name: string;
  readonly sources?: readonly string[];
  readonly destinations?: readonly string[];
  readonly service?: string;
  readonly lines?: string;
  /** False: an unnamed check, not listed with the saved queries. */
  readonly save?: boolean;
}

const BASE = "/api/v2/access-path-reports";
const id = encodeURIComponent;

export const getAccessList = () => call<AccessList>(BASE, "GET");

export const createAccessQuery = (input: AccessQueryInput) => call<{ readonly query: AccessQuery }>(BASE, "POST", input);

export const updateAccessQuery = (queryId: string, input: AccessQueryInput) =>
  call<{ readonly query: AccessQuery }>(`${BASE}/queries/${id(queryId)}`, "PUT", input);

export const retireAccessQuery = (queryId: string) => call<{ readonly retired: boolean }>(`${BASE}/queries/${id(queryId)}/retire`, "POST", {});

export const startAccessRun = (queryId: string, resumeRunId?: string) =>
  call<{ readonly run: AccessRun }>(`${BASE}/queries/${id(queryId)}/runs`, "POST", resumeRunId ? { resumeRunId } : {});

export const getAccessRun = (runId: string) => call<{ readonly run: AccessRun }>(`${BASE}/runs/${id(runId)}`, "GET");

export const getAccessPairs = (runId: string, page: number) =>
  call<{ readonly run: AccessRun; readonly pageSize: number; readonly pairs: readonly AccessPair[] }>(
    `${BASE}/runs/${id(runId)}/pairs?page=${page}`, "GET");

export const cancelAccessRun = (runId: string) => call<{ readonly run: AccessRun }>(`${BASE}/runs/${id(runId)}/cancel`, "POST", {});
