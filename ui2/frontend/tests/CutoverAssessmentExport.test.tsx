import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CutoverAssessmentPage } from "../src/product-modules/policy/cutover/CutoverAssessmentPage";
import { FORBIDDEN_PATTERN } from "../src/product-modules/policy/cutover/cutoverWording";
import {
  generateReport, getCutoverAssessment, getCutoverFlows, getCutoverSegment, getReportCatalogue, listDevices,
  type CutoverAssessmentView, type ReportCatalogue, type ReportRunView,
} from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getCutoverAssessment: vi.fn(), getCutoverFlows: vi.fn(), getCutoverSegment: vi.fn(), deleteCutoverAssessment: vi.fn(), listDevices: vi.fn(),
  getReportCatalogue: vi.fn(), generateReport: vi.fn(),
}));

/** ACI step 1 CSV export (design 4.7): the Export CSV button on the assessment page. Synthetic data only. */
const SEGMENT_ID = "11111111-1111-4111-8111-111111111111";
const ASSESSMENT_ID = "33333333-3333-4333-8333-333333333333";
const RUN_ID = "44444444-4444-4444-8444-444444444444";
const view: CutoverAssessmentView = {
  assessmentId: ASSESSMENT_ID, segmentId: SEGMENT_ID, segmentRevision: 1, createdAt: "2026-08-01T10:00:00Z", actor: "ACTOR-ALPHA",
  targetSource: "PATH", topologySnapshotId: "topo-1", status: "COMPLETE", readiness: "BLOCKERS_FOUND", engineVersion: "cutover-1",
  headline: "2 of 5 evaluated flows would be dropped by the target policy.",
  counts: { tuples: 5, flows: 90, WOULD_DROP: 2, NOT_DECIDED: 1, NOT_EVALUABLE: 0, WOULD_ALLOW: 2, alreadyDroppedTuples: 0, missingRuleGroups: 1 },
  coverage: [{ code: "LOG_PERIOD", periodStart: "2026-07-01T00:00:00Z", periodEnd: "2026-07-08T00:00:00Z" }], uploads: [], stale: false, staleReasons: [],
};

function catalogue(over: { missing?: string[]; raw?: boolean; listed?: boolean } = {}): ReportCatalogue {
  const card = { template_id: "ACI-01", title: "Pre-cutover impact assessment", audience: "Network / Change", question: "What would the target decide?",
    formats: ["CSV"], framework_parameter: false, zone_matrix_parameters: false, assessment_parameter: true, missing_reads: over.missing ?? [] } as const;
  return { templates: over.listed === false ? [] : [card], frameworks: [], permissions: { masked: false, raw_view: over.raw ?? false }, retention_days: 30 };
}

const queued = { run_id: RUN_ID, template_id: "ACI-01", state: "QUEUED", projection: "MASKED", format: "CSV" } as unknown as ReportRunView;

beforeEach(() => {
  vi.mocked(getCutoverAssessment).mockResolvedValue(view);
  vi.mocked(getCutoverSegment).mockResolvedValue({ segmentId: SEGMENT_ID, name: "SEG-ALPHA", revision: 1, blocks: ["192.0.2.0/24"], peerBlocks: ["198.51.100.0/24"], assessments: [], canManage: false } as never);
  vi.mocked(listDevices).mockResolvedValue({ devices: [{ device_id: "d-cp", hostname: "FW-TANGO-04", vendor_hint: "check_point" }] } as never);
  vi.mocked(getCutoverFlows).mockResolvedValue({ total: 0, page: 0, items: [] } as never);
});
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

describe("assessment page: Export CSV", () => {
  it("offers the button, asks the run route for this assessment as a masked CSV, and opens the run in Reports", async () => {
    vi.mocked(getReportCatalogue).mockResolvedValue(catalogue());
    vi.mocked(generateReport).mockResolvedValue(queued);
    render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled());
    fireEvent.click(await screen.findByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(generateReport).toHaveBeenCalledTimes(1));
    expect(generateReport).toHaveBeenCalledWith({ template_id: "ACI-01", assessment_id: ASSESSMENT_ID, projection: "MASKED", format: "CSV" });
    await waitFor(() => {
      expect(window.location.pathname).toBe("/reports");
      expect(window.location.search).toBe(`?run=${RUN_ID}`);
    });
  });

  it("follows the raw view only for a session that holds the raw report right", async () => {
    vi.mocked(getReportCatalogue).mockResolvedValue(catalogue({ raw: true }));
    vi.mocked(generateReport).mockResolvedValue(queued);
    render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    expect(await screen.findByText(/raw \(this session holds report_raw_view\)/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(generateReport).toHaveBeenCalledWith(expect.objectContaining({ projection: "RAW", assessment_id: ASSESSMENT_ID })));
  });

  it("is absent without the report right and says why", async () => {
    vi.mocked(getReportCatalogue).mockRejectedValue({ status: 403, message: "forbidden" });
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(container.querySelector("[data-fact='export-absent']")).not.toBeNull());
    expect(screen.queryByRole("button", { name: "Export CSV" })).toBeNull();
    expect(container.querySelector("[data-fact='export-absent']")!.textContent).toBe("Export CSV is not offered: this session lacks the report right (report_read).");
  });

  it("is absent, naming the read, when the session lacks the assessment read", async () => {
    vi.mocked(getReportCatalogue).mockResolvedValue(catalogue({ missing: ["cutover_assessment_read"] }));
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(container.querySelector("[data-fact='export-absent']")).not.toBeNull());
    expect(screen.queryByRole("button", { name: "Export CSV" })).toBeNull();
    expect(screen.getByText(/lacks read access to cutover_assessment_read/)).toBeInTheDocument();
  });

  it("is absent when the server does not list the export, and shows a refused run as its code and reason", async () => {
    vi.mocked(getReportCatalogue).mockResolvedValueOnce(catalogue({ listed: false }));
    const first = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(first.container.querySelector("[data-fact='export-absent']")).not.toBeNull());
    first.unmount();
    vi.mocked(getReportCatalogue).mockResolvedValue(catalogue());
    vi.mocked(generateReport).mockRejectedValue({ status: 404, body: { error: "ASSESSMENT_NOT_FOUND", reason: "No stored assessment has this id" } });
    render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled());
    fireEvent.click(await screen.findByRole("button", { name: "Export CSV" }));
    expect(await screen.findByText("ASSESSMENT_NOT_FOUND: No stored assessment has this id")).toBeInTheDocument();
    expect(window.location.search).toBe("");
  });

  it("keeps the page free of the words the screen never uses", async () => {
    vi.mocked(getReportCatalogue).mockResolvedValue(catalogue());
    render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await screen.findByRole("button", { name: "Export CSV" });
    expect(document.body.textContent ?? "").not.toMatch(FORBIDDEN_PATTERN);
  });
});
