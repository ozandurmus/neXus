/**
 * Reporting (reports catalogue, preview, generation and history): this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Moved out of the tools module unchanged (module structure step 2); adminApi.ts re-exports this file, so existing
 * importers keep working.
 */
import { call } from "../../auth/apiClient";

// -------------------------------------------------------------------------------------------------------------------
// Reports R1 (docs/design/REPORTS_R1_CONTRACT.md): catalogue, on-screen preview, generated files and history. Every
// body arrives already projected by the server (MASKED for aiview); the screen only renders it.
// -------------------------------------------------------------------------------------------------------------------

export type ReportFormat = "PDF" | "XLSX" | "CSV";

export type ReportProjection = "MASKED" | "RAW";

export interface ReportTemplateCard {
  readonly template_id: string;
  readonly title: string;
  readonly audience: string;
  readonly question: string;
  readonly formats: readonly ReportFormat[];
  readonly framework_parameter: boolean;
  /** ZM-01 only: the server takes `policy_id`, `outcome` and `include_blocks_appendix` for this template. */
  readonly zone_matrix_parameters: boolean;
  /** ACI-01 only: the template takes one stored cutover assessment id (`assessment_id`) and no date range. */
  readonly assessment_parameter?: boolean;
  /** LIC-01 only: the template takes the closed `license_scope` (EXPIRED by default) and the usual date-free run. */
  readonly license_scope_parameter?: boolean;
  /** POL-01 only: the template takes one `proposal_id`, or `policy_id` with a `finding_queue` and `unused_days`, and no date range. */
  readonly policy_proposal_parameters?: boolean;
  /** ACC-01 and EXP-01: the file export of one stored Tufin run; it is made from the Tufin query tab, not from the run form. */
  readonly access_run_parameter?: boolean;
  /** SRC-01 only: the template takes pasted `source_addresses` and an optional entry `policy_id`, and no date range. */
  readonly source_reach_parameters?: boolean;
  /** Whose approved labels the report takes as `labels`: its rows' firewalls or policies; NONE where no label filter applies. */
  readonly label_parameter?: "NONE" | "DEVICE" | "POLICY";
  /** Underlying domain reads this session lacks; non-empty means the report is refused. */
  readonly missing_reads: readonly string[];
}

export interface ReportPermissions {
  readonly masked: boolean;
  readonly raw_view: boolean;
}

export interface ReportCatalogue {
  readonly templates: readonly ReportTemplateCard[];
  readonly frameworks: readonly string[];
  readonly license_scopes?: readonly string[];
  readonly permissions: ReportPermissions;
  readonly retention_days: number;
}

export interface ReportPlaneAsOf {
  readonly plane: string;
  readonly newest: string | null;
  readonly oldest: string | null;
  readonly covered: number;
  readonly total: number;
  readonly stale: number;
  readonly unit: string;
}

export interface ReportCell {
  readonly text: string;
  readonly kind: string;
}

export interface ReportTableView {
  readonly id: string;
  readonly title: string;
  readonly columns: readonly { readonly key: string; readonly label: string }[];
  readonly rows: readonly (readonly ReportCell[])[];
  readonly empty_text: string | null;
}

export interface ReportSectionView {
  readonly id: string;
  readonly title: string;
  readonly data_as_of: readonly ReportPlaneAsOf[];
  readonly kpis: readonly { readonly label: string; readonly value: string; readonly tone: string }[];
  readonly tables: readonly ReportTableView[];
  readonly notes: readonly string[];
}

export interface ReportDocumentView {
  readonly template_id: string;
  readonly title: string;
  readonly audience: string;
  readonly question: string;
  readonly generated_at: string;
  readonly projection: ReportProjection;
  readonly parameters: Readonly<Record<string, string>>;
  readonly data_as_of: readonly ReportPlaneAsOf[];
  readonly notices: readonly string[];
  readonly sections: readonly ReportSectionView[];
}

export interface ReportRunView {
  readonly run_id: string;
  readonly template_id: string;
  readonly title: string;
  readonly state: "QUEUED" | "RUNNING" | "SUCCEEDED" | "FAILED";
  readonly projection: ReportProjection;
  readonly format: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly data_as_of: { readonly planes?: readonly ReportPlaneAsOf[] };
  readonly plaintext_bytes: number | null;
  readonly error_code: string | null;
  readonly requested_at: string;
  readonly finished_at: string | null;
  readonly expires_at: string;
  readonly downloadable: boolean;
  readonly mine: boolean;
}

export interface ReportRequest {
  readonly template_id: string;
  readonly from?: string;
  readonly to?: string;
  readonly framework?: string;
  /** ZM-01 only (the server refuses these on every other template). `policy_id` is an opaque id. */
  readonly policy_id?: string;
  readonly outcome?: string;
  readonly include_blocks_appendix?: boolean;
  /** ACI-01 only: the opaque id of one stored cutover assessment (the server refuses it on every other template). */
  readonly assessment_id?: string;
  /** LIC-01 only: EXPIRED, EXPIRING_30, EXPIRING_90 or ALL; refused on every other template. */
  readonly license_scope?: string;
  /** POL-01 only (refused on every other template): one stored proposal, or `policy_id` with a queue and the unused window. */
  readonly proposal_id?: string;
  readonly finding_queue?: string;
  /** The Broad queue's rule action filter (ALLOW, DENY or OTHER); omitted for every action. */
  readonly finding_action?: string;
  readonly unused_days?: number;
  /** POL-01 only: several policies (at most 50) make the unused-rule workbook; it takes no `policy_id` and no `unused_days`. */
  readonly policy_ids?: readonly string[];
  /** ACC-01 and EXP-01: the id of one stored Tufin run. */
  readonly access_run_id?: string;
  /** SRC-01 only: one pasted list of source addresses in any layout; `policy_id` names the entry policy, omitted for the inventory's. */
  readonly source_addresses?: string;
  /** SRC-01 only: ids of the stored Tufin runs that asked for the firewalls nothing on file names, comma separated. */
  readonly tufin_runs?: string;
  /** Label ids and `none.<groupId>`, comma separated (refused on a report whose `label_parameter` is NONE). */
  readonly labels?: string;
  readonly projection: ReportProjection;
  readonly format?: ReportFormat;
}

export const getReportCatalogue = () => call<ReportCatalogue>("/api/v2/reports/catalogue", "GET");

export const previewReport = (request: ReportRequest) => call<ReportDocumentView>("/api/v2/reports/preview", "POST", request);

export const generateReport = (request: ReportRequest) => call<ReportRunView>("/api/v2/reports/runs", "POST", request);

/**
 * One page of the report history. `next_cursor` (null at the end) and `total_matching` (the rows matching the filters
 * that this session may see) are always sent by the server; they stay optional here so a caller built before them
 * (the Estate reports screen and its fixtures) keeps compiling.
 */
export interface ReportRunPage {
  readonly runs: readonly ReportRunView[];
  readonly permissions: ReportPermissions;
  readonly next_cursor?: string | null;
  readonly total_matching?: number;
}

export interface ReportRunsParams {
  /** A catalogue template id; the server answers 400 INVALID_TEMPLATE for an unknown one. */
  readonly template?: string;
  readonly state?: ReportRunView["state"];
  /** The `next_cursor` of the previous page. */
  readonly before?: string;
  /** Default 100 on the server; above 200 it is clamped. */
  readonly limit?: number;
}

/** No argument: the unfiltered first page, the same request as before the filters existed. */
export const listReportRuns = (params?: ReportRunsParams) => {
  const query = new URLSearchParams();
  if (params?.template) query.set("template", params.template);
  if (params?.state) query.set("state", params.state);
  if (params?.before) query.set("before", params.before);
  if (params?.limit !== undefined) query.set("limit", String(params.limit));
  const text = query.toString();
  return call<ReportRunPage>(`/api/v2/reports/runs${text ? `?${text}` : ""}`, "GET");
};

export const getReportRun = (runId: string) => call<ReportRunView>(`/api/v2/reports/runs/${encodeURIComponent(runId)}`, "GET");

/** A plain GET with the session cookie: the server audits the download before the first byte. */
export const reportDownloadHref = (runId: string) => `/api/v2/reports/runs/${encodeURIComponent(runId)}/download`;

/** The second step of source reach: Tufin, through the access path report's own requests. */
export { askTufin, type TufinAsked, type TufinProgress } from "./askTufin";
