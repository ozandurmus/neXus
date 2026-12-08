import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ReportsScreen, ZONE_MATRIX_REPORT_OUTCOMES, parameterLabel, reportError } from "../src/app-shell/reports/ReportsScreen";
import type { ReportCatalogue, ReportDocumentView, ReportRunView } from "../src/auth/adminApi";

// ZM-01 parameters on the Reports screen (ZONE_MATRIX_CONTRACT.md 7.3, REPORTS_R1_CONTRACT.md "UI"). Synthetic ids only.
const POLICY_A = "11111111-aaaa-4bbb-8ccc-000000000001";
const POLICY_B = "11111111-aaaa-4bbb-8ccc-000000000002";

const templates = [
  { template_id: "RPT-01", title: "Executive weekly summary", audience: "Executive", question: "How is the estate doing?", formats: ["PDF", "CSV"], framework_parameter: false, zone_matrix_parameters: false, missing_reads: [] },
  { template_id: "ZM-01", title: "Zone matrix segmentation evidence", audience: "Compliance / Auditor", question: "Which rules conflict with the zone matrix?", formats: ["PDF", "CSV"], framework_parameter: false, zone_matrix_parameters: true, missing_reads: [] },
] as const;

function catalogue(rawView: boolean): ReportCatalogue {
  return { templates, frameworks: [], permissions: { masked: !rawView, raw_view: rawView }, retention_days: 30 };
}

const doc: ReportDocumentView = {
  template_id: "ZM-01", title: "Zone matrix segmentation evidence", audience: "Compliance / Auditor", question: "q",
  generated_at: "2026-11-28T06:00:00Z", projection: "MASKED", parameters: { from: "2026-11-22", to: "2026-11-28" },
  data_as_of: [], notices: [], sections: [],
};

function run(over: Partial<ReportRunView> = {}): ReportRunView {
  return { run_id: "11111111-2222-4333-8444-555555555555", template_id: "ZM-01", title: "Zone matrix segmentation evidence", state: "SUCCEEDED",
    projection: "MASKED", format: "PDF", parameters: { from: "2026-11-22", to: "2026-11-28" }, data_as_of: {}, plaintext_bytes: 10,
    error_code: null, requested_at: "2026-11-28T06:00:00Z", finished_at: "2026-11-28T06:00:02Z", expires_at: "2026-12-28T06:00:00Z",
    downloadable: true, mine: true, ...over };
}

interface Call { url: string; method: string; body: Record<string, unknown> | undefined }

function server(opts: {
  rawView?: boolean; policies?: "ok" | "refused" | "failed"; previewRefusal?: { status: number; error: string; reason: string };
  runs?: ReportRunView[];
} = {}) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
    if (url === "/session/status") return json({ csrf_token: "csrf" });
    if (url === "/api/v2/reports/catalogue") return json(catalogue(opts.rawView ?? false));
    if (url === "/api/v2/zone-matrix/policies") {
      if (opts.policies === "refused") return json({ error: "FORBIDDEN", reason: "zone_matrix_read is needed to list policies" }, 403);
      if (opts.policies === "failed") return Promise.reject(new TypeError("network"));
      return json({ policies: [
        { id: POLICY_A, name: "POL-ALPHA-01", vendor: "CHECKPOINT", source_id: null, source_name: null, container_id: null, container_name: null, collected_at: null, rule_count: 3, target_count: 1 },
        { id: POLICY_B, name: "POL-BRAVO-02", vendor: "PALOALTO", source_id: null, source_name: null, container_id: null, container_name: null, collected_at: null, rule_count: 1, target_count: 1 },
      ], not_evaluated: [], can: { view_blocks: false, edit: false, publish: false } });
    }
    if (url === "/api/v2/reports/preview") {
      if (opts.previewRefusal) return json({ error: opts.previewRefusal.error, reason: opts.previewRefusal.reason }, opts.previewRefusal.status);
      return json(doc);
    }
    if (url === "/api/v2/reports/runs" && method === "POST") return json(run(), 202);
    if (url === "/api/v2/reports/runs") return json({ runs: opts.runs ?? [], permissions: { masked: !(opts.rawView ?? false), raw_view: opts.rawView ?? false } });
    return json({}, 404);
  }));
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

async function openCard(id: string) {
  render(<ReportsScreen />);
  await screen.findByText("Executive weekly summary");
  const card = document.querySelector(`[data-report-card='${id}']`) as HTMLElement;
  await waitFor(() => expect(within(card).getByRole("button", { name: "Open report" })).toBeEnabled());
  fireEvent.click(within(card).getByRole("button", { name: "Open report" }));
}

function choose(label: string, option: string) {
  fireEvent.mouseDown(screen.getByLabelText(label));
  fireEvent.click(within(screen.getByRole("listbox")).getByRole("option", { name: option }));
}

const lastPreview = (calls: Call[]) => calls.filter(c => c.url === "/api/v2/reports/preview").at(-1)!.body!;

describe("ZM-01 report parameters", () => {
  it("shows policy, outcome and blocks appendix on the ZM-01 card only", async () => {
    server();
    await openCard("ZM-01");
    expect(await screen.findByLabelText("Policy")).toBeInTheDocument();
    expect(screen.getByLabelText("Outcome")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "Blocks appendix" })).toBeInTheDocument();
  });

  it("does not show the controls on another card and sends none of the keys there", async () => {
    const calls = server({ rawView: true });
    await openCard("RPT-01");
    expect(screen.queryByLabelText("Policy")).toBeNull();
    expect(screen.queryByLabelText("Outcome")).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Blocks appendix" })).toBeNull();
    expect(calls.some(c => c.url === "/api/v2/zone-matrix/policies")).toBe(false);
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    const body = lastPreview(calls);
    for (const k of ["policy_id", "outcome", "include_blocks_appendix"]) expect(body).not.toHaveProperty(k);
  });

  it("offers the outcomes copied from the server's ZoneMatrixSummaryView.OUTCOMES, All first", async () => {
    server();
    await openCard("ZM-01");
    await screen.findByLabelText("Policy");
    expect(ZONE_MATRIX_REPORT_OUTCOMES).toEqual(["VIOLATION", "UNKNOWN", "NOT_EVALUABLE"]);
    fireEvent.mouseDown(screen.getByLabelText("Outcome"));
    expect(within(screen.getByRole("listbox")).getAllByRole("option").map(o => o.textContent))
      .toEqual(["All outcomes", "VIOLATION", "UNKNOWN", "NOT_EVALUABLE"]);
  });

  it("sends no ZM-01 key until one is chosen", async () => {
    const calls = server();
    await openCard("ZM-01");
    await screen.findByLabelText("Policy");
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    const body = lastPreview(calls);
    expect(body).toMatchObject({ template_id: "ZM-01", projection: "MASKED" });
    for (const k of ["policy_id", "outcome", "include_blocks_appendix"]) expect(body).not.toHaveProperty(k);
  });

  it("sends the chosen policy id and outcome on preview and on generate", async () => {
    const calls = server();
    await openCard("ZM-01");
    await screen.findByLabelText("Policy");
    await screen.findByRole("button", { name: "Preview" });
    await waitFor(() => expect(screen.getByLabelText("Policy")).not.toHaveAttribute("aria-disabled", "true"));
    choose("Policy", "POL-BRAVO-02");
    choose("Outcome", "VIOLATION");
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    expect(lastPreview(calls)).toMatchObject({ template_id: "ZM-01", policy_id: POLICY_B, outcome: "VIOLATION" });
    expect(lastPreview(calls)).not.toHaveProperty("include_blocks_appendix");
    fireEvent.click(screen.getByRole("button", { name: "Generate CSV" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/runs" && c.method === "POST")).toBe(true));
    const post = calls.find(c => c.url === "/api/v2/reports/runs" && c.method === "POST")!;
    expect(post.body).toMatchObject({ template_id: "ZM-01", format: "CSV", policy_id: POLICY_B, outcome: "VIOLATION" });
  });

  it("disables the appendix for a session without report_raw_view, with the reason, and never sends it", async () => {
    const calls = server({ rawView: false });
    await openCard("ZM-01");
    await screen.findByLabelText("Policy");
    expect(screen.getByRole("checkbox", { name: "Blocks appendix" })).toBeDisabled();
    expect(screen.getByText(/needs the RAW projection, which this session does not hold/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    expect(lastPreview(calls)).not.toHaveProperty("include_blocks_appendix");
  });

  it("keeps the appendix disabled while the projection is masked, enables it on RAW and sends it only then", async () => {
    const calls = server({ rawView: true });
    await openCard("ZM-01");
    await screen.findByLabelText("Policy");
    const box = screen.getByRole("checkbox", { name: "Blocks appendix" });
    expect(box).toBeDisabled();
    expect(screen.getByText("Choose the RAW projection to include the blocks appendix.")).toBeInTheDocument();
    choose("Projection", "RAW (restricted)");
    expect(box).toBeEnabled();
    fireEvent.click(box);
    expect(box).toBeChecked();
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    expect(lastPreview(calls)).toMatchObject({ projection: "RAW", include_blocks_appendix: true });
    // back to masked: the ticked box is disabled and shown unticked, and the appendix is not sent
    choose("Projection", "Masked (for sharing)");
    expect(box).toBeDisabled();
    expect(box).not.toBeChecked();
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.filter(c => c.url === "/api/v2/reports/preview")).toHaveLength(2));
    expect(lastPreview(calls)).toMatchObject({ projection: "MASKED" });
    expect(lastPreview(calls)).not.toHaveProperty("include_blocks_appendix");
  });

  it("with RAW but the box unticked does not send the appendix", async () => {
    const calls = server({ rawView: true });
    await openCard("ZM-01");
    await screen.findByLabelText("Policy");
    choose("Projection", "RAW (restricted)");
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    expect(lastPreview(calls)).toMatchObject({ projection: "RAW" });
    expect(lastPreview(calls)).not.toHaveProperty("include_blocks_appendix");
  });

  it.each([["refused"], ["failed"]] as const)("falls back to all policies with a reason when the policy list is %s", async mode => {
    const calls = server({ policies: mode });
    await openCard("ZM-01");
    expect(await screen.findByText(/Filtering by policy is unavailable, so the report covers all policies/)).toBeInTheDocument();
    if (mode === "refused") expect(screen.getByText(/FORBIDDEN: zone_matrix_read is needed to list policies/)).toBeInTheDocument();
    expect(screen.getByLabelText("Policy")).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByLabelText("Policy")).toHaveTextContent("All policies");
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    expect(lastPreview(calls)).not.toHaveProperty("policy_id");
  });

  it.each([
    [400, "INVALID_POLICY_ID", "policy_id must not be blank"],
    [400, "INVALID_OUTCOME", "outcome must be one of VIOLATION, UNKNOWN, NOT_EVALUABLE"],
    [403, "BLOCKS_NOT_PERMITTED", "The blocks appendix needs the RAW projection and report_raw_view"],
  ] as const)("shows the server's %s refusal %s with its code and reason", async (status, error, reason) => {
    server({ rawView: true, previewRefusal: { status, error, reason } });
    await openCard("ZM-01");
    await screen.findByLabelText("Policy");
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    expect(await screen.findByText(`${error}: ${reason}`)).toBeInTheDocument();
    expect(screen.queryByText(/requested; it stays available/)).toBeNull();
  });

  it("keeps a refusal without a closed code as its reason alone", () => {
    expect(reportError({ status: 400, body: { reason: "Bad range" } })).toBe("Bad range");
    expect(reportError({ status: 403, body: {} })).toBe("This session may not read reports.");
  });

  it("names the ZM-01 parameters in History and keeps the RPT-02 framework label", async () => {
    server({ runs: [
      run({ parameters: { from: "2026-11-22", to: "2026-11-28", policy_id: POLICY_A, outcome: "VIOLATION", include_blocks_appendix: "true" } }),
      run({ run_id: "22222222-2222-4333-8444-555555555555", template_id: "RPT-02", title: "Framework compliance",
        parameters: { from: "2026-11-22", to: "2026-11-28", framework: "PCI_DSS" } }),
    ] });
    render(<ReportsScreen />);
    await waitFor(() => expect(screen.getByRole("tab", { name: "History" })).toBeEnabled());
    fireEvent.click(screen.getByRole("tab", { name: "History" }));
    const table = await screen.findByRole("table", { name: "Report history" });
    expect(within(table).getByText(new RegExp(`policy ${POLICY_A} · outcome VIOLATION · blocks appendix$`))).toBeInTheDocument();
    expect(within(table).getByText(/framework PCI-DSS v4\.0\.1/)).toBeInTheDocument();
    expect(parameterLabel("outcome", "UNKNOWN")).toBe("outcome UNKNOWN");
  });
});
