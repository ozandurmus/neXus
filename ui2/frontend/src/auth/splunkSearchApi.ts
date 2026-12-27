/**
 * The free read-only Splunk search of Reports (`/api/v2/splunk-search`, security_admin only). The server reads the search
 * and sends only commands of its closed list; rows are held there for at most 10 minutes.
 */
import { apiCall } from "./apiClient";

export type SplunkRunState = "RUNNING" | "DONE" | "FAILED" | "CANCELLED";
export type SplunkPeriod = "24h" | "7d" | "31d" | "93d" | "range";

export interface SplunkRun {
  readonly id: string;
  readonly state: SplunkRunState;
  readonly elapsedSeconds: number;
  readonly message: string | null;
  readonly search: string;
  readonly columns?: readonly string[];
  /** The first 1,000 rows after the server sorted all of them. */
  readonly rows?: readonly (readonly string[])[];
  readonly totalRows?: number;
  /** false: `notes` say why the result is not provably all of it. */
  readonly whole?: boolean;
  readonly notes?: readonly string[];
}

export interface SplunkSearchStart {
  readonly search: string;
  readonly period: SplunkPeriod;
  /** ISO instants, for `range` only. */
  readonly from?: string;
  readonly to?: string;
}

export interface SplunkSort {
  readonly column: number;
  readonly descending: boolean;
}

const BASE = "/api/v2/splunk-search";
const runPath = (id: string) => `${BASE}/${encodeURIComponent(id)}`;

export const getSplunkSearch = () => apiCall<{ readonly ready: boolean; readonly run: SplunkRun | null }>(BASE, "GET");
export const startSplunkSearch = (start: SplunkSearchStart) => apiCall<SplunkRun>(BASE, "POST", start);
export const getSplunkRun = (id: string, sort: SplunkSort | null) =>
  apiCall<SplunkRun>(sort ? `${runPath(id)}?sort=${sort.column}&dir=${sort.descending ? "desc" : "asc"}` : runPath(id), "GET");
export const cancelSplunkRun = (id: string) => apiCall<SplunkRun>(`${runPath(id)}/cancel`, "POST");
export const splunkCsvHref = (id: string) => `${runPath(id)}/results.csv`;
