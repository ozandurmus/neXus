/**
 * The ready-made Tufin rule queries (PO 2026-12-23): the client of `/api/v2/access-path-reports/rule-queries`. Tufin is
 * asked by the worker; the browser queues, saves and reads stored results. Bodies arrive already projected by the server.
 */
import { call } from "../../auth/apiClient";

export type RuleQueryType = "OPEN_FROM_INTERNET" | "OPEN_TO_INTERNET" | "ANY_ANY" | "BY_ADDRESS";

export interface RuleQueryRequest {
  readonly type: RuleQueryType | "DEVICES";
  readonly targets: readonly string[];
  readonly ports: readonly string[];
  readonly publicNetworks: readonly string[];
  readonly sourceAddresses: readonly string[];
  readonly destinationAddresses: readonly string[];
  readonly sourceAnyOnly: boolean;
  readonly destinationAnyOnly: boolean;
  readonly serviceAnyOnly: boolean;
  readonly leaveOutUserRules: boolean;
  readonly includeInterfaceNetworks: boolean;
}

/** A query as the server keeps it. */
export type RuleQueryStored = Partial<Omit<RuleQueryRequest, "includeInterfaceNetworks">> & {
  readonly leaveOutInterfaceNetworks?: boolean;
};

export interface RuleQueryRun {
  readonly runId: string;
  readonly type: RuleQueryType | "DEVICES";
  readonly input: RuleQueryStored;
  readonly state: "QUEUED" | "RUNNING" | "DONE" | "CANCELLED" | "FAILED";
  readonly failureCode: string | null;
  readonly requestedAt: string | null;
  readonly finishedAt: string | null;
  readonly cancelRequested: boolean;
  readonly firewallsTotal: number;
  readonly firewallsRead: number;
  readonly firewallsNotRead: number;
  readonly firstReadAt: string | null;
  readonly readAt: string | null;
}

export interface SavedRuleQuery {
  readonly queryId: string;
  readonly name: string;
  readonly input: RuleQueryStored;
  readonly updatedAt: string | null;
}

export interface RuleQueryList {
  readonly source: string;
  readonly enabled: boolean;
  readonly canRun: boolean;
  readonly runs: readonly RuleQueryRun[];
  readonly saved: readonly SavedRuleQuery[];
}

export interface RuleQueryCounts {
  readonly rulesRead?: number;
  readonly permitsRead?: number;
  readonly hits?: Readonly<Record<string, number>>;
  readonly nonWeb?: Readonly<Record<string, number>>;
  readonly excludedUserRules?: number;
  readonly leftOut?: Readonly<Record<string, number>>;
  readonly notEvaluated?: number;
  readonly hitsNotKept?: number;
  readonly notEvaluatedNotKept?: number;
}

export interface RuleQueryFirewall {
  readonly firewallNo: number;
  readonly firewall: string;
  readonly vendor: string | null;
  readonly domain: string | null;
  readonly state: "PENDING" | "DONE" | "NOT_READ";
  readonly notReadReason: string | null;
  readonly readAt: string | null;
  readonly rulesFrom?: string | null;
  readonly installedPolicy?: string | null;
  readonly installedPolicyDiffers?: boolean;
  readonly inventoryCollectedAt?: string | null;
  /** Why the firewall's own networks are not known; its rules were judged with the given public networks only. */
  readonly ownNetworksMissing?: string;
  /** The interface networks are those of the virtual system its gateways report under this name. */
  readonly networksByVirtualSystemName?: boolean;
  readonly counts?: RuleQueryCounts;
  /** Set when the rule list bound no access list and the device's interface list did. */
  readonly accessListBindingsFrom?: "TUFIN_INTERFACE_LIST";
  /** The asked names that are not Tufin names and stand for this line. */
  readonly askedAs?: readonly { readonly name: string; readonly via: RuleQueryVia; readonly byAddress?: boolean }[];
  /** A management domain or device group on an internet query: the firewalls its policy is bound to. */
  readonly boundFirewalls?: number;
  readonly ownNetworksUnknown?: number;
  readonly boundToAll?: boolean;
  /** Rules judged here that another line of the same asked policy already lists. */
  readonly sameRulesListedElsewhere?: number;
}

export type RuleQueryVia = "POLICY" | "POLICY_TARGET_NAME" | "DEVICE_NAME" | "CLUSTER_NAME";

export interface RuleQueryDevice {
  readonly name: string;
  readonly vendor: string | null;
  readonly domain: string | null;
}

export interface RuleQueryAddress {
  readonly side: "SOURCE" | "DESTINATION";
  readonly address: string;
  readonly matched: number;
  readonly uncertain: number;
  readonly rules: readonly { readonly firewall: string; readonly ruleNumber: string | null; readonly name: string | null }[];
  readonly notShown: string | null;
  readonly status: "MATCHED" | "NO_MATCH" | "NOT_CERTAIN";
  readonly statement: string;
}

/** A line whose own networks are not all known: a policy holder's bound firewalls, or one firewall judged without them. */
export type RuleQueryOwnNetworkGap = { readonly firewall: string } & (
  | { readonly publicNetworksOnly: true; readonly reason: string }
  | { readonly publicNetworksOnly?: false; readonly bound: number; readonly unknown: number; readonly boundToAll: boolean });

export interface RuleQueryResult {
  readonly run: RuleQueryRun;
  readonly unknownTargets: readonly string[];
  readonly repeatedNames: readonly string[];
  readonly targetsNotTaken: number;
  readonly warnings: readonly string[];
  readonly firewalls: readonly RuleQueryFirewall[];
  readonly addresses?: readonly RuleQueryAddress[];
  readonly devices?: readonly RuleQueryDevice[];
  /** Absent on runs made before names were resolved. */
  readonly totals?: {
    readonly namesAsked: number; readonly namesResolved: number; readonly namesUnknown: number;
    readonly firewallsRead: number; readonly firewallsNotRead: number;
  };
  readonly policyGaps?: readonly {
    readonly name: string; readonly bound: number; readonly notInTufin: number; readonly boundToAll: boolean;
  }[];
  readonly ownNetworkGaps?: readonly RuleQueryOwnNetworkGap[];
  /** Close names of the unknown ones; offered, never used. */
  readonly suggestions?: readonly {
    readonly asked: string;
    readonly close: readonly { readonly name: string; readonly kind: "TUFIN" | "POLICY" | "DEVICE" | "CLUSTER" }[];
  }[];
}

export interface RuleQueryMembers {
  readonly total: number;
  readonly members: readonly {
    readonly group: string | null;
    readonly member: string | null;
    readonly value: string | null;
    readonly path: readonly string[];
  }[];
}

export interface RuleQueryRow {
  readonly group: string;
  readonly notEvaluatedReasons: readonly string[];
  readonly firewall: string;
  readonly vendor: string | null;
  readonly policy: string | null;
  readonly ruleNumber: string | null;
  readonly ruleName: string | null;
  readonly ruleUid: string | null;
  readonly tufinRuleId: string | null;
  readonly action: string | null;
  readonly ruleType: string | null;
  readonly sources: readonly string[];
  readonly sourceNegated: boolean;
  readonly sourceZones: readonly string[];
  readonly destinations: readonly string[];
  readonly destinationNegated: boolean;
  readonly destinationZones: readonly string[];
  readonly sourceZoneType: string | null;
  readonly destinationZoneType: string | null;
  readonly ownNetworks: readonly string[];
  readonly openPorts: readonly string[];
  readonly opensNonWeb: boolean | null;
  readonly services: readonly string[];
  readonly serviceNegated: boolean;
  readonly applications: readonly string[];
  readonly urlCategories: readonly string[];
  readonly sourceMembers: RuleQueryMembers | null;
  readonly destinationMembers: RuleQueryMembers | null;
  readonly serviceMembers: RuleQueryMembers | null;
  readonly coveringDrop: { readonly ruleNumber: string | null; readonly name: string | null; readonly uid: string | null } | null;
  readonly comment: string | null;
  readonly askedSources: readonly string[];
  readonly askedDestinations: readonly string[];
  /** Application-default ports taken from Overwatch's Panorama read: its date. Absent on older runs. */
  readonly defaultPortsReadAt?: string | null;
  /** Applications of an application-default rule whose default ports are not known. */
  readonly unknownPortApplications?: readonly string[];
}

export interface RuleQueryRowsFilter {
  /** 0: every firewall of the run. */
  readonly firewall: number;
  readonly section: "HIT" | "NOT_EVALUATED";
  /** "": every group. */
  readonly group: string;
  readonly nonWeb: boolean;
}

export interface RuleQueryRows {
  readonly rows: readonly RuleQueryRow[];
  readonly more: boolean;
  readonly pageSize: number;
}

const BASE = "/api/v2/access-path-reports/rule-queries";
const id = encodeURIComponent;

export const getRuleQueries = () => call<RuleQueryList>(BASE, "GET");

export const startRuleQuery = (request: RuleQueryRequest) =>
  call<{ readonly run: RuleQueryRun; readonly warnings: readonly string[] }>(BASE, "POST", request);

export const saveRuleQuery = (name: string, query: RuleQueryRequest, queryId?: string) =>
  call<{ readonly query: SavedRuleQuery; readonly warnings: readonly string[] }>(
    queryId ? `${BASE}/saved/${id(queryId)}` : `${BASE}/saved`, queryId ? "PUT" : "POST", { name, query });

export const retireRuleQuery = (queryId: string) => call<{ readonly retired: boolean }>(`${BASE}/saved/${id(queryId)}/retire`, "POST", {});

export const getRuleQueryRun = (runId: string) => call<RuleQueryResult>(`${BASE}/${id(runId)}`, "GET");

export const getRuleQueryRows = (runId: string, filter: RuleQueryRowsFilter, page: number) =>
  call<RuleQueryRows>(`${BASE}/${id(runId)}/rows?firewall=${filter.firewall}&section=${filter.section}`
    + `${filter.group ? `&group=${id(filter.group)}` : ""}&nonWeb=${filter.nonWeb}&page=${page}`, "GET");

export const cancelRuleQuery = (runId: string) => call<{ readonly run: RuleQueryRun }>(`${BASE}/${id(runId)}/cancel`, "POST", {});
