import { generateReport, getReportRun, reportDownloadHref, type ReportFormat, type ReportRequest, type ReportRunView } from "../../auth/adminApi";

/**
 * One-click POL-01 report (Policy Insights Part R lane R-6, design section 2.5): the report of one stored proposal, or of one
 * Insights queue of one policy as the latest stored snapshot has it. The run goes through the existing Reports pipeline
 * (`POST /api/v2/reports/runs`: one masking pass, the stored 30-day artefact, the audited run); the server decides what the
 * session may read and which projection it gets, so this module sends MASKED (the default) and never reads a role.
 */

export type PolicyReportFormat = ReportFormat;

/** The three one-click buttons, in the order they are shown; the labels are the design's words. */
export const POLICY_REPORT_BUTTONS: readonly { readonly format: PolicyReportFormat; readonly label: string }[] = [
  { format: "PDF", label: "Report (PDF)" },
  { format: "CSV", label: "Report (CSV)" },
  { format: "XLSX", label: "Report (Excel)" },
];

export const POLICY_REPORT_TEMPLATE = "POL-01";

export type PolicyReportTarget =
  | { readonly kind: "proposal"; readonly proposalId: string; readonly correlationId?: string | null }
  | { readonly kind: "queue"; readonly policyId: string; readonly queue: string; readonly unusedDays?: number; readonly findingAction?: "ALLOW" | "DENY" | "OTHER" };

export interface PolicyReportOutcome {
  readonly runId: string;
  readonly format: PolicyReportFormat;
  /** The `correlation_id` of the proposal when the target is one; it rides on the History link. */
  readonly correlationId: string | null;
  readonly state: ReportRunView["state"];
  /** The closed server code of a failed run. */
  readonly errorCode: string | null;
  readonly downloadable: boolean;
}

/** The `POST /api/v2/reports/runs` body of one target and format. */
export function policyReportRequest(target: PolicyReportTarget, format: PolicyReportFormat): ReportRequest {
  const base = { template_id: POLICY_REPORT_TEMPLATE, projection: "MASKED" as const, format };
  if (target.kind === "proposal") return { ...base, proposal_id: target.proposalId };
  return {
    ...base, policy_id: target.policyId, finding_queue: target.queue,
    ...(target.queue === "broad" && target.findingAction ? { finding_action: target.findingAction } : {}),
    // No explicit number: `unused_days` is omitted so the server applies the installation setting (PO D3, 2026-12-09) and
    // prints the number it used; this helper never invents one.
    ...((target.queue === "unused" || target.queue === "all") && target.unusedDays !== undefined ? { unused_days: target.unusedDays } : {}),
  };
}

/** The in-app link to the run in Reports History (deep link; `from=policy` says where the operator came from). */
export function reportsHistoryHref(runId: string, correlationId?: string | null): string {
  const params = new URLSearchParams({ screen: "reports", run: runId, from: "policy" });
  if (correlationId) params.set("correlation_id", correlationId);
  return `?${params.toString()}`;
}

export interface PolicyReportDeps {
  readonly generate: (request: ReportRequest) => Promise<ReportRunView>;
  readonly getRun: (runId: string) => Promise<ReportRunView>;
  readonly download: (href: string, fileName: string) => void;
  readonly sleep: (ms: number) => Promise<void>;
}

const FILE_EXTENSION: Readonly<Record<PolicyReportFormat, string>> = { PDF: "pdf", CSV: "csv", XLSX: "xlsx" };

/** Starts the browser download of a finished run through the same-origin download route (no blob in page memory). */
export function browserDownload(href: string, fileName: string): void {
  const link = document.createElement("a");
  link.href = href;
  link.download = fileName;
  link.rel = "noopener";
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

const DEFAULT_DEPS: PolicyReportDeps = {
  generate: generateReport,
  getRun: getReportRun,
  download: browserDownload,
  sleep: ms => new Promise(resolve => setTimeout(resolve, ms)),
};

const POLL_MS = 500;
const POLL_ATTEMPTS = 60;

/**
 * Requests the report, follows the run until it ends (the in-process executor normally finishes in a second or two) and, when
 * it SUCCEEDED, starts the download. A refusal of the request (`DOMAIN_READ_REQUIRED`, `PROPOSAL_NOT_FOUND`, ...) throws the
 * server's error for the caller to print; a run that ends FAILED or does not end in time is reported, never hidden.
 */
export async function runPolicyReport(
  target: PolicyReportTarget,
  format: PolicyReportFormat,
  deps: PolicyReportDeps = DEFAULT_DEPS,
): Promise<PolicyReportOutcome> {
  let run = await deps.generate(policyReportRequest(target, format));
  for (let attempt = 0; (run.state === "QUEUED" || run.state === "RUNNING") && attempt < POLL_ATTEMPTS; attempt++) {
    await deps.sleep(POLL_MS);
    run = await deps.getRun(run.run_id);
  }
  const correlationId = target.kind === "proposal" ? target.correlationId ?? null : null;
  const downloadable = run.state === "SUCCEEDED" && run.downloadable !== false;
  if (downloadable) deps.download(reportDownloadHref(run.run_id), `${POLICY_REPORT_TEMPLATE}-${run.run_id.slice(0, 8)}.${FILE_EXTENSION[format]}`);
  return { runId: run.run_id, format, correlationId, state: run.state, errorCode: run.error_code ?? null, downloadable };
}

/** The closed refusal codes of a POL-01 request, in words; any other code is printed as it came ("CODE: reason"). */
const REFUSAL_WORDS: Readonly<Record<string, string>> = {
  DOMAIN_READ_REQUIRED: "This session may not read policies, so it may not report on them.",
  PROPOSAL_NOT_FOUND: "No stored proposal has this id (it may have been removed).",
  POLICY_NOT_FOUND: "No stored policy snapshot has this id.",
  POLICY_UNAVAILABLE: "The policy service is unavailable; try again shortly.",
  STORE_UNAVAILABLE: "The report store is not available; no report file can be made now.",
  REPORTS_BUSY: "The report service is busy; try again in a moment.",
  RAW_VIEW_REFUSED: "This session is not allowed a RAW report; the masked report is the one available.",
};

/** What a failed request or run says to the operator: the closed code stays visible, never the input. */
export function policyReportErrorText(err: unknown): string {
  const e = err as { status?: number; body?: Record<string, unknown> } | undefined;
  const body = e?.body;
  const code = typeof body?.code === "string" ? body.code : typeof body?.error === "string" ? body.error : null;
  const reason = typeof body?.reason === "string" ? body.reason : typeof body?.message === "string" ? body.message : null;
  if (code && /^[A-Z][A-Z0-9_]+$/.test(code)) return `${code}: ${REFUSAL_WORDS[code] ?? reason ?? "the report could not be made."}`;
  if (e?.status === 403) return "This session may not generate reports.";
  return "The report service could not be reached.";
}
