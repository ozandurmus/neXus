/**
 * Tools (packet analysis): this module's API client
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
