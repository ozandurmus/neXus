import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ReportsScreen } from "../src/app-shell/reports/ReportsScreen";
import type { ReportCatalogue, ReportRunView } from "../src/auth/adminApi";

/** ACI-01 on the Reports screen: CSV only, one assessment id instead of a date range, and a run opened from the assessment page. */
const ASSESSMENT_ID = "33333333-3333-4333-8333-333333333333";
const RUN_ID = "44444444-4444-4444-8444-444444444444";
const catalogue: ReportCatalogue = {
  templates: [
    { template_id: "RPT-01", title: "Executive weekly summary", audience: "Executive", question: "How is the estate doing?", formats: ["PDF", "XLSX", "CSV"], framework_parameter: false, zone_matrix_parameters: false, missing_reads: [] },
    { template_id: "ACI-01", title: "Pre-cutover impact assessment", audience: "Network / Change", question: "What would the target decide?", formats: ["CSV"], framework_parameter: false, zone_matrix_parameters: false, assessment_parameter: true, missing_reads: [] },
  ],
  frameworks: [], permissions: { masked: true, raw_view: false }, retention_days: 30,
};
function run(over: Partial<ReportRunView> = {}): ReportRunView {
  return { run_id: RUN_ID, template_id: "ACI-01", title: "Pre-cutover impact assessment", state: "SUCCEEDED", projection: "MASKED", format: "CSV",
    parameters: { assessment_id: ASSESSMENT_ID }, data_as_of: { planes: [] }, plaintext_bytes: 2048, error_code: null, requested_at: "2026-11-30T06:00:00Z",
    finished_at: "2026-11-30T06:00:02Z", expires_at: "2026-12-30T06:00:00Z", downloadable: true, mine: true, ...over };
}
interface Call { url: string; method: string; body: unknown }
function server(runs: ReportRunView[] = []) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
    if (url === "/session/status") return json({ csrf_token: "csrf" });
    if (url === "/api/v2/reports/catalogue") return json(catalogue);
    if (url === "/api/v2/reports/runs" && method === "POST") return json(run({ state: "QUEUED" }), 202);
    if (url === "/api/v2/reports/runs") return json({ runs, permissions: { masked: true, raw_view: false } });
    return json({}, 404);
  }));
  return calls;
}
afterEach(() => { vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

describe("Reports screen: ACI-01", () => {
  it("lists CSV only for the export and offers no PDF", async () => {
    server();
    render(<ReportsScreen />);
    await screen.findByText("Pre-cutover impact assessment");
    const card = document.querySelector("[data-report-card='ACI-01']") as HTMLElement;
    expect(within(card).getByText("On screen · CSV")).toBeInTheDocument();
    await waitFor(() => expect(within(card).getByRole("button", { name: "Open report" })).toBeEnabled());
    fireEvent.click(within(card).getByRole("button", { name: "Open report" }));
    expect(screen.getByRole("button", { name: "Generate CSV" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Generate PDF" })).toBeNull();
    expect(screen.queryByLabelText("From")).toBeNull();
  });

  it("asks for one assessment id, sends it without a date range, and refuses a malformed id before any request", async () => {
    const calls = server();
    render(<ReportsScreen />);
    await screen.findByText("Pre-cutover impact assessment");
    await waitFor(() => expect(within(document.querySelector("[data-report-card='ACI-01']") as HTMLElement).getByRole("button", { name: "Open report" })).toBeEnabled());
    fireEvent.click(within(document.querySelector("[data-report-card='ACI-01']") as HTMLElement).getByRole("button", { name: "Open report" }));
    fireEvent.change(screen.getByLabelText("Assessment id"), { target: { value: "not-an-id" } });
    expect(screen.getByRole("button", { name: "Generate CSV" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Assessment id"), { target: { value: ASSESSMENT_ID } });
    fireEvent.click(screen.getByRole("button", { name: "Generate CSV" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/v2/reports/runs" && c.method === "POST")).toBe(true));
    const post = calls.find((c) => c.url === "/api/v2/reports/runs" && c.method === "POST")!;
    expect(post.body).toEqual({ template_id: "ACI-01", assessment_id: ASSESSMENT_ID, projection: "MASKED", format: "CSV" });
  });

  it("opens History with the run named in the address marked, when it comes from the assessment page", async () => {
    window.history.replaceState(null, "", `/?screen=reports&run=${RUN_ID}`);
    server([run()]);
    render(<ReportsScreen />);
    const row = await waitFor(() => {
      const found = document.querySelector(`[data-history-run='${RUN_ID}']`);
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    expect(row.getAttribute("data-history-focus")).toBe("true");
    expect(within(row).getByText("Download")).toBeInTheDocument();
  });
});
