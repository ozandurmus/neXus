import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ReportsScreen } from "../src/app-shell/reports/ReportsScreen";
import { listReportRuns, type ReportCatalogue, type ReportRunView } from "../src/auth/adminApi";

/** Reports history filters (backlog reports_r1__history_filters): Report and State selects, Show more, the caption. Masked fixtures only. */
const PAGE = 3;
const catalogue: ReportCatalogue = {
  templates: [
    { template_id: "RPT-03", title: "Backup coverage and anomalies", audience: "Operations", question: "Which targets have an archive?", formats: ["PDF", "XLSX", "CSV"], framework_parameter: false, zone_matrix_parameters: false, missing_reads: [] },
    { template_id: "ZM-01", title: "Zone matrix segmentation evidence", audience: "Compliance / Auditor", question: "Which rules conflict?", formats: ["PDF", "CSV"], framework_parameter: false, zone_matrix_parameters: true, missing_reads: [] },
  ],
  frameworks: [], permissions: { masked: true, raw_view: false }, retention_days: 30,
};
const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
function run(n: number, over: Partial<ReportRunView> = {}): ReportRunView {
  const day = String(28 - n).padStart(2, "0");
  return { run_id: id(n), template_id: n % 2 ? "RPT-03" : "ZM-01", title: n % 2 ? "Backup coverage and anomalies" : "Zone matrix segmentation evidence",
    state: n % 3 === 0 ? "FAILED" : "SUCCEEDED", projection: "MASKED", format: "CSV", parameters: {}, data_as_of: { planes: [] },
    plaintext_bytes: 10, error_code: n % 3 === 0 ? "BUILD_FAILED" : null, requested_at: `2026-11-${day}T06:00:00Z`, finished_at: null,
    expires_at: `2026-12-${day}T06:00:00Z`, downloadable: n % 3 !== 0, mine: true, ...over };
}
const ALL = Array.from({ length: 7 }, (_, i) => run(i + 1));

/** A tiny server: filters by template and state, pages by an index cursor, and counts the matching rows. */
function server() {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string) => {
    const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
    if (url === "/session/status") return json({ csrf_token: "csrf" });
    if (url === "/api/v2/reports/catalogue") return json(catalogue);
    if (url.startsWith("/api/v2/reports/runs")) {
      urls.push(url);
      const q = new URL(url, "http://localhost").searchParams;
      const rows = ALL.filter(r => (!q.get("template") || r.template_id === q.get("template")) && (!q.get("state") || r.state === q.get("state")));
      const from = Number(q.get("before") ?? 0);
      const slice = rows.slice(from, from + PAGE);
      return json({ runs: slice, permissions: { masked: true, raw_view: false },
        next_cursor: from + PAGE < rows.length ? String(from + PAGE) : null, total_matching: rows.length });
    }
    return json({}, 404);
  }));
  return urls;
}

async function pick(label: string, option: string) {
  fireEvent.mouseDown(screen.getByLabelText(label));
  fireEvent.click(within(screen.getByRole("listbox")).getByRole("option", { name: option }));
}
const rowIds = () => Array.from(document.querySelectorAll("[data-history-run]")).map(e => e.getAttribute("data-history-run"));

beforeEach(() => window.history.replaceState(null, "", "/?screen=reports"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Reports history filters", () => {
  async function openHistory() {
    render(<ReportsScreen />);
    await waitFor(() => expect(screen.getByRole("tab", { name: "History" })).toBeEnabled());
    fireEvent.click(screen.getByRole("tab", { name: "History" }));
    await screen.findByRole("table", { name: "Report history" });
  }

  it("starts unfiltered with the same request as before, offers every template and state, and says what the list is", async () => {
    const urls = server();
    await openHistory();
    await screen.findByText("Showing 3 of 7 runs");
    expect(urls[0]).toBe("/api/v2/reports/runs");
    fireEvent.mouseDown(screen.getByLabelText("Report"));
    expect(within(screen.getByRole("listbox")).getAllByRole("option").map(o => o.textContent)).toEqual(
      ["All", "RPT-03 · Backup coverage and anomalies", "ZM-01 · Zone matrix segmentation evidence"]);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull());
    fireEvent.mouseDown(screen.getByLabelText("State"));
    expect(within(screen.getByRole("listbox")).getAllByRole("option").map(o => o.textContent)).toEqual(
      ["All", "QUEUED", "RUNNING", "SUCCEEDED", "FAILED"]);
  });

  it("Show more appends the next page and ends when the server has no more", async () => {
    const urls = server();
    await openHistory();
    await screen.findByText("Showing 3 of 7 runs");
    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    await screen.findByText("Showing 6 of 7 runs");
    expect(urls[1]).toBe("/api/v2/reports/runs?before=3");
    expect(rowIds()).toEqual([1, 2, 3, 4, 5, 6].map(id));
    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    await screen.findByText("Showing 7 of 7 runs");
    expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
    expect(rowIds()).toEqual([1, 2, 3, 4, 5, 6, 7].map(id));
  });

  it("a filter change reloads from the first page and keeps the filter on Show more", async () => {
    const urls = server();
    await openHistory();
    await screen.findByText("Showing 3 of 7 runs");
    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    await screen.findByText("Showing 6 of 7 runs");
    await pick("Report", "ZM-01 · Zone matrix segmentation evidence");
    await screen.findByText("Showing 3 of 3 runs");
    expect(urls[urls.length - 1]).toBe("/api/v2/reports/runs?template=ZM-01");
    expect(rowIds()).toEqual([2, 4, 6].map(id));
    expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
    await pick("State", "FAILED");
    await screen.findByText("Showing 1 of 1 runs");
    expect(urls[urls.length - 1]).toBe("/api/v2/reports/runs?template=ZM-01&state=FAILED");
    expect(rowIds()).toEqual([id(6)]);
    await pick("Report", "All");
    await screen.findByText("Showing 2 of 2 runs");
    expect(urls[urls.length - 1]).toBe("/api/v2/reports/runs?state=FAILED");
  });

  it("says so when no run matches the filter, not that none was ever generated", async () => {
    server();
    await openHistory();
    await screen.findByText("Showing 3 of 7 runs");
    await pick("State", "QUEUED");
    await screen.findByText("Showing 0 of 0 runs");
    expect(screen.getByText("No report run matches this filter.")).toBeInTheDocument();
  });

  it("keeps the run opened from elsewhere marked, and offers all runs when a filter hides it", async () => {
    window.history.replaceState(null, "", `/?screen=reports&run=${id(2)}`);
    const urls = server();
    render(<ReportsScreen />);
    const row = await waitFor(() => {
      const found = document.querySelector(`[data-history-run='${id(2)}']`);
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    expect(urls[0]).toBe("/api/v2/reports/runs");
    expect(row.getAttribute("data-history-focus")).toBe("true");
    await pick("State", "FAILED");
    await screen.findByText("The run you opened is not in this filtered list.");
    fireEvent.click(screen.getByRole("button", { name: "Show all runs" }));
    await waitFor(() => expect(document.querySelector(`[data-history-focus='true']`)).not.toBeNull());
    expect(urls[urls.length - 1]).toBe("/api/v2/reports/runs");
    expect(screen.queryByText("The run you opened is not in this filtered list.")).toBeNull();
  });

  it("listReportRuns() with no argument is the unfiltered request the Estate screen has always made", async () => {
    const urls = server();
    await listReportRuns();
    await listReportRuns({});
    await listReportRuns({ template: "RPT-03", state: "FAILED", before: "abc-_1", limit: 50 });
    expect(urls).toEqual(["/api/v2/reports/runs", "/api/v2/reports/runs",
      "/api/v2/reports/runs?template=RPT-03&state=FAILED&before=abc-_1&limit=50"]);
  });
});
