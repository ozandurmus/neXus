/**
 * Tools (packet analysis, data sanitizer, reports): this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import { call, csrfToken, fetchWithTimeout, maskingEpoch, noteMasking, type ApiError } from "../../auth/apiClient";

// ---- Packet Analysis (PO decision record 2026-10-15) -------------------------------------------------------
/** What the server says this session may do; the screen renders it and decides nothing itself. */
export interface PacketAnalysisPermissions { readonly run: boolean; readonly raw_view: boolean; readonly masked: boolean }

export interface PacketCase {
  readonly case_id: string; readonly title: string; readonly created_by?: string; readonly created_at: string;
  readonly expires_at: string; readonly state: "OPEN" | "QUEUED" | "ANALYZING" | "ANALYZED" | "FAILED";
  readonly total_bytes: number; readonly capture_count: number; readonly payload_zeroing: boolean;
  readonly latest_job_id: string | null;
}

export interface PacketCapture {
  readonly capture_id: string; readonly display_name: string; readonly format: "pcap" | "pcapng";
  readonly size_bytes: number; readonly sha256?: string; readonly uploaded_by?: string; readonly uploaded_at: string;
}

export type PacketTelemetryFormat = "sar" | "vmstat" | "pidstat" | "snapshots" | "syslog" | "unknown";

/**
 * A host telemetry text file attached to a case (server-side sar, vmstat, pidstat, qdisc/softnet snapshots, syslog). The
 * format is detected from the content. A file whose time zone is not confirmed is read as UTC by the expert report,
 * which says so.
 */
export interface PacketTelemetry {
  readonly telemetry_id: string; readonly display_name: string; readonly size_bytes: number;
  readonly detected_format: PacketTelemetryFormat; readonly recognized: boolean; readonly recognition_note: string | null;
  readonly time_zone: string | null; readonly zone_confirmed: boolean; readonly offset_seconds: number;
  readonly anchor_local: string | null; readonly sha256?: string; readonly uploaded_by?: string;
  readonly uploaded_at: string; readonly aligned_at: string | null;
}

/** What the user confirms about a telemetry file's clock; a null zone means "not confirmed" (UTC assumed). */
export interface PacketTelemetryAlignment {
  readonly time_zone: string | null; readonly offset_seconds: number; readonly anchor_local: string | null;
}

export interface PacketStageSummary { readonly stage: string; readonly verdict: string; readonly reason?: string }

/** The window the budget guard chose for a range over budget (numbers and fixed words; absent within budget). */
export interface PacketAnalysisWindow {
  readonly mode?: string; readonly reason?: string; readonly start?: number | null; readonly end?: number | null;
  readonly seconds?: number | null; readonly range_max_packets_per_capture?: number; readonly max_packets_per_capture?: number;
}

export interface PacketRunSummary {
  readonly verdict?: string; readonly reason?: string; readonly stages?: readonly PacketStageSummary[];
  readonly capture_count?: number; readonly total_bytes?: number; readonly finding_count?: number;
  readonly analysis_window?: PacketAnalysisWindow;
}

export interface PacketRun {
  readonly job_id: string; readonly case_id: string; readonly state: "REQUESTED" | "RUNNING" | "COMPLETED" | "FAILED";
  readonly requested_by?: string; readonly requested_at: string; readonly started_at: string | null;
  readonly finished_at: string | null; readonly engine_version: string | null; readonly failure_reason: string | null;
  readonly summary: PacketRunSummary | null;
}

export interface PacketCaseList {
  readonly cases: readonly PacketCase[]; readonly permissions: PacketAnalysisPermissions;
  readonly limits: { readonly max_file_bytes: number; readonly max_store_bytes: number; readonly used_bytes: number; readonly retention_days: number;
    readonly max_telemetry_bytes?: number };
}

export interface PacketCaseDetail extends PacketCase {
  readonly captures: readonly PacketCapture[]; readonly runs: readonly PacketRun[]; readonly permissions: PacketAnalysisPermissions;
  readonly telemetry?: readonly PacketTelemetry[];
}

export interface PacketReport {
  readonly job_id: string; readonly case_id: string; readonly projection: "full" | "masked";
  readonly report?: Record<string, unknown>; readonly summary?: PacketRunSummary | null;
}

const PA = "/api/v2/packet-analysis";

export const listPacketCases = () => call<PacketCaseList>(`${PA}/cases`, "GET");

export const createPacketCase = (title: string, payloadZeroing: boolean) =>
  call<PacketCase>(`${PA}/cases`, "POST", { title, payload_zeroing: payloadZeroing });

export const getPacketCase = (caseId: string) => call<PacketCaseDetail>(`${PA}/cases/${encodeURIComponent(caseId)}`, "GET");

export const analyzePacketCase = (caseId: string) =>
  call<{ job_id: string; state: string }>(`${PA}/cases/${encodeURIComponent(caseId)}/analyze`, "POST", {});

export const getPacketReport = (jobId: string) => call<PacketReport>(`${PA}/runs/${encodeURIComponent(jobId)}/report`, "GET");

export async function deletePacketCase(caseId: string): Promise<{ deleted: boolean }> {
  const token = await csrfToken();
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(`${PA}/cases/${encodeURIComponent(caseId)}`, { method: "DELETE", credentials: "include",
    headers: token ? { "X-CSRF-Token": token } : {} }, 60_000);
  if (epoch === maskingEpoch) noteMasking(response);
  const parsed = await response.json().catch(() => ({}));
  if (!response.ok) throw { status: response.status, body: parsed } satisfies ApiError;
  return parsed as { deleted: boolean };
}

/** The browser's own download (streamed to disk); the server ledgers it before the first byte. */
export const packetCaptureDownloadHref = (captureId: string) => `${PA}/captures/${encodeURIComponent(captureId)}/download`;

/** XMLHttpRequest upload with progress (fetch reports none): the browser streams the file from disk, never into page memory. */
async function uploadPacketFile<T>(path: string, file: File, onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest): Promise<T> {
  const token = await csrfToken();
  const body = new FormData();
  body.append("file", file, file.name);
  return new Promise((resolve, reject) => {
    const xhr = makeRequest();
    xhr.open("POST", path);
    xhr.withCredentials = true;
    if (token) xhr.setRequestHeader("X-CSRF-Token", token);
    xhr.upload.onprogress = event => { if (event.lengthComputable) onProgress(event.loaded, event.total); };
    xhr.onload = () => {
      let parsed: Record<string, unknown> = {};
      try { parsed = JSON.parse(xhr.responseText || "{}"); } catch { parsed = {}; }
      if (xhr.status >= 200 && xhr.status < 300) resolve(parsed as T);
      else reject({ status: xhr.status, body: parsed } satisfies ApiError);
    };
    xhr.onerror = () => reject({ status: 0, body: { error: "NETWORK" } } satisfies ApiError);
    xhr.send(body);
  });
}

/** Upload one capture with progress. */
export function uploadPacketCapture(caseId: string, file: File, onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest = () => new XMLHttpRequest()): Promise<{ capture_id: string; size_bytes: number; format: string }> {
  return uploadPacketFile(`${PA}/cases/${encodeURIComponent(caseId)}/captures`, file, onProgress, makeRequest);
}

/** Attach one host telemetry text file to a case (200 MB at most); the answer says what the content was recognised as. */
export function uploadPacketTelemetry(caseId: string, file: File, onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest = () => new XMLHttpRequest()): Promise<PacketTelemetry> {
  return uploadPacketFile(`${PA}/cases/${encodeURIComponent(caseId)}/telemetry`, file, onProgress, makeRequest);
}

/** Replace the clock alignment of one telemetry file. */
export const alignPacketTelemetry = (telemetryId: string, alignment: PacketTelemetryAlignment) =>
  call<PacketTelemetry>(`${PA}/telemetry/${encodeURIComponent(telemetryId)}`, "PUT", alignment);

export async function deletePacketTelemetry(telemetryId: string): Promise<{ deleted: boolean }> {
  const token = await csrfToken();
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(`${PA}/telemetry/${encodeURIComponent(telemetryId)}`, { method: "DELETE", credentials: "include",
    headers: token ? { "X-CSRF-Token": token } : {} }, 60_000);
  if (epoch === maskingEpoch) noteMasking(response);
  const parsed = await response.json().catch(() => ({}));
  if (!response.ok) throw { status: response.status, body: parsed } satisfies ApiError;
  return parsed as { deleted: boolean };
}

// ---- Data Sanitizer (docs/design/DATA_SANITIZER_CONTRACT.md §3.1) ---------------------------------------------
/** What the server says this session may do; the screen renders it and decides nothing itself. */
export interface SanitizerPermissions { readonly run: boolean; readonly revert: boolean; readonly revert_any_job: boolean }

export interface SanitizerInfo {
  readonly permissions: SanitizerPermissions;
  readonly limits: { readonly max_file_bytes: number; readonly vault_retention_days: number;
    readonly output_ttl_minutes: number; readonly vault_available: boolean };
}

export type SanitizerState = "RUNNING" | "SUCCEEDED" | "FAILED";

export interface SanitizeJob {
  readonly job_id: string; readonly state: SanitizerState; readonly file_type: string | null;
  readonly created_at: string; readonly finished_at: string | null; readonly input_bytes: number | null;
  readonly output_bytes: number | null; readonly counts: Record<string, number>; readonly failure_reason: string | null;
  readonly output_state: string; readonly vault_entries: number; readonly vault_expires_at: string; readonly vault_pruned: boolean;
}

export interface RevertJob {
  readonly revert_id: string; readonly state: SanitizerState; readonly scope: string; readonly source_job_id: string | null;
  readonly file_type: string | null; readonly created_at: string; readonly finished_at: string | null;
  readonly input_bytes: number | null; readonly output_bytes: number | null; readonly counts: Record<string, number>;
  readonly failure_reason: string | null; readonly output_state: string;
}

const SANITIZE = "/api/v2/sanitize";

export const getSanitizerInfo = () => call<SanitizerInfo>(`${SANITIZE}/jobs`, "GET");

export const getSanitizeJob = (jobId: string) => call<SanitizeJob>(`${SANITIZE}/jobs/${encodeURIComponent(jobId)}`, "GET");

export const getRevertJob = (revertId: string) => call<RevertJob>(`${SANITIZE}/reverts/${encodeURIComponent(revertId)}`, "GET");

/** The browser's own download (streamed to disk); the server serves each result once and then deletes it. */
export const sanitizeDownloadHref = (jobId: string) => `${SANITIZE}/jobs/${encodeURIComponent(jobId)}/download`;

export const revertDownloadHref = (revertId: string) => `${SANITIZE}/reverts/${encodeURIComponent(revertId)}/download`;

/**
 * Upload one file with progress (XMLHttpRequest: fetch reports no upload progress); the browser streams it from disk.
 * Form fields go before the file part, as the server reads them.
 */
export async function uploadForSanitizer(route: "sanitize" | "revert", file: File, fields: Record<string, string>,
  onProgress: (sent: number, total: number) => void,
  makeRequest: () => XMLHttpRequest = () => new XMLHttpRequest()): Promise<{ job_id?: string; revert_id?: string; state: string }> {
  const token = await csrfToken();
  const body = new FormData();
  for (const [name, value] of Object.entries(fields)) body.append(name, value);
  body.append("file", file, file.name);
  return new Promise((resolve, reject) => {
    const xhr = makeRequest();
    xhr.open("POST", route === "sanitize" ? SANITIZE : `${SANITIZE}/revert`);
    xhr.withCredentials = true;
    if (token) xhr.setRequestHeader("X-CSRF-Token", token);
    xhr.upload.onprogress = event => { if (event.lengthComputable) onProgress(event.loaded, event.total); };
    xhr.onload = () => {
      let parsed: Record<string, unknown> = {};
      try { parsed = JSON.parse(xhr.responseText || "{}"); } catch { parsed = {}; }
      if (xhr.status >= 200 && xhr.status < 300) resolve(parsed as { job_id?: string; revert_id?: string; state: string });
      else reject({ status: xhr.status, body: parsed } satisfies ApiError);
    };
    xhr.onerror = () => reject({ status: 0, body: { error: "NETWORK" } } satisfies ApiError);
    xhr.send(body);
  });
}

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
