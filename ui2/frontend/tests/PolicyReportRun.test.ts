import { describe, expect, it, vi } from "vitest";
import type { ReportRequest, ReportRunView } from "../src/auth/adminApi";
import {
  POLICY_REPORT_BUTTONS, policyReportErrorText, policyReportRequest, reportsHistoryHref, runPolicyReport,
  type PolicyReportDeps,
} from "../src/product-modules/policy/policyReportRun";

/**
 * Policy Insights Part R lane R-6 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.5): the one-click POL-01 report
 * request, the run that is followed until it ends, the download and the Reports History link. Synthetic ids only.
 */
const RUN = "11111111-2222-4333-8444-555555555555";
const PROPOSAL = "aaaaaaaa-2222-4333-8444-555555555555";
const CORRELATION = "cccccccc-2222-4333-8444-555555555555";

function run(over: Partial<ReportRunView> = {}): ReportRunView {
  return {
    run_id: RUN, template_id: "POL-01", title: "Policy Insights cleanup and change proposal", state: "SUCCEEDED", projection: "MASKED",
    format: "PDF", parameters: {}, data_as_of: {}, plaintext_bytes: 10, error_code: null, requested_at: "2026-12-07T10:00:00Z",
    finished_at: "2026-12-07T10:00:01Z", expires_at: "2027-01-06T10:00:01Z", downloadable: true, mine: true, ...over,
  } as ReportRunView;
}

function deps(states: ReportRunView[]): PolicyReportDeps & { generated: ReportRequest[]; downloads: { href: string; name: string }[] } {
  const generated: ReportRequest[] = [];
  const downloads: { href: string; name: string }[] = [];
  const queue = [...states];
  return {
    generated, downloads,
    generate: vi.fn(async (request: ReportRequest) => { generated.push(request); return queue.shift()!; }),
    getRun: vi.fn(async () => queue.shift()!),
    download: (href, name) => { downloads.push({ href, name }); },
    sleep: async () => undefined,
  };
}

describe("one-click POL-01 report (Policy Insights Part R lane R-6)", () => {
  it("offers Report (PDF), Report (CSV) and Report (Excel), in that order", () => {
    expect(POLICY_REPORT_BUTTONS.map(b => [b.format, b.label])).toEqual([
      ["PDF", "Report (PDF)"], ["CSV", "Report (CSV)"], ["XLSX", "Report (Excel)"],
    ]);
  });

  it("sends a stored proposal as proposal_id alone, MASKED, in the chosen format", () => {
    expect(policyReportRequest({ kind: "proposal", proposalId: PROPOSAL }, "XLSX")).toEqual({
      template_id: "POL-01", projection: "MASKED", format: "XLSX", proposal_id: PROPOSAL,
    });
  });

  it("sends a queue as policy_id and finding_queue, with unused_days only where the window applies and a number is given (none: the server applies the installation setting)", () => {
    expect(policyReportRequest({ kind: "queue", policyId: "pol-1", queue: "expired" }, "CSV")).toEqual({
      template_id: "POL-01", projection: "MASKED", format: "CSV", policy_id: "pol-1", finding_queue: "expired",
    });
    expect(policyReportRequest({ kind: "queue", policyId: "pol-1", queue: "unused" }, "PDF")).not.toHaveProperty("unused_days");
    expect(policyReportRequest({ kind: "queue", policyId: "pol-1", queue: "all" }, "PDF")).not.toHaveProperty("unused_days");
    expect(policyReportRequest({ kind: "queue", policyId: "pol-1", queue: "unused", unusedDays: 365 }, "PDF")).toMatchObject({ unused_days: 365 });
    expect(policyReportRequest({ kind: "queue", policyId: "pol-1", queue: "all", unusedDays: 90 }, "PDF")).toMatchObject({ unused_days: 90 });
    expect(policyReportRequest({ kind: "queue", policyId: "pol-1", queue: "disabled", unusedDays: 90 }, "PDF")).not.toHaveProperty("unused_days");
  });

  it("builds the Reports History deep link with the run, where it came from and the correlation id", () => {
    expect(reportsHistoryHref(RUN)).toBe(`?screen=reports&run=${RUN}&from=policy`);
    expect(reportsHistoryHref(RUN, CORRELATION)).toBe(`?screen=reports&run=${RUN}&from=policy&correlation_id=${CORRELATION}`);
  });

  it("follows a queued run until it ends and then downloads the stored file", async () => {
    const d = deps([run({ state: "QUEUED", downloadable: false }), run({ state: "RUNNING", downloadable: false }), run()]);
    const outcome = await runPolicyReport({ kind: "proposal", proposalId: PROPOSAL, correlationId: CORRELATION }, "PDF", d);
    expect(outcome).toMatchObject({ runId: RUN, state: "SUCCEEDED", downloadable: true, correlationId: CORRELATION, errorCode: null });
    expect(d.getRun).toHaveBeenCalledTimes(2);
    expect(d.downloads).toEqual([{ href: `/api/v2/reports/runs/${RUN}/download`, name: "POL-01-11111111.pdf" }]);
  });

  it("downloads nothing when the run FAILED and reports its closed code", async () => {
    const d = deps([run({ state: "FAILED", error_code: "STORE_QUOTA_EXCEEDED", downloadable: false })]);
    const outcome = await runPolicyReport({ kind: "queue", policyId: "pol-1", queue: "all" }, "XLSX", d);
    expect(outcome).toMatchObject({ state: "FAILED", errorCode: "STORE_QUOTA_EXCEEDED", downloadable: false });
    expect(d.downloads).toEqual([]);
  });

  it("names the closed refusal code in words and never echoes the input", () => {
    expect(policyReportErrorText({ status: 404, body: { code: "PROPOSAL_NOT_FOUND", message: "x" } })).toMatch(/^PROPOSAL_NOT_FOUND: No stored proposal/);
    expect(policyReportErrorText({ status: 403, body: { error: "DOMAIN_READ_REQUIRED", reason: "This report needs read access to: policy_read" } }))
      .toMatch(/^DOMAIN_READ_REQUIRED: This session may not read policies/);
    expect(policyReportErrorText({ status: 400, body: { error: "INVALID_FINDING_QUEUE", reason: "Unknown finding queue" } })).toBe("INVALID_FINDING_QUEUE: Unknown finding queue");
    expect(policyReportErrorText({ status: 403 })).toBe("This session may not generate reports.");
    expect(policyReportErrorText(new Error("network"))).toBe("The report service could not be reached.");
  });
});
