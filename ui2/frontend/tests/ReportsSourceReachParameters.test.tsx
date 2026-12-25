import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ReportsScreen, parameterLabel } from "../src/app-shell/reports/ReportsScreen";
import type { ReportCatalogue, ReportDocumentView } from "../src/auth/adminApi";

// SRC-01 on the Reports screen: paste, press one button. Synthetic ids and documentation addresses only.
const POLICY_A = "11111111-aaaa-4bbb-8ccc-000000000001";

const catalogue: ReportCatalogue = {
  templates: [
    { template_id: "RPT-01", title: "Executive weekly summary", audience: "Executive", question: "How is the estate doing?", formats: ["PDF", "CSV"], framework_parameter: false, zone_matrix_parameters: false, missing_reads: [] },
    { template_id: "SRC-01", title: "Source reach across firewalls", audience: "Network / Security / Change", question: "What can these sources reach?", formats: ["PDF", "XLSX", "CSV"], framework_parameter: false, zone_matrix_parameters: false, source_reach_parameters: true, missing_reads: [] },
  ],
  frameworks: [], permissions: { masked: true, raw_view: false }, retention_days: 30,
};

const doc: ReportDocumentView = {
  template_id: "SRC-01", title: "Source reach across firewalls", audience: "Network / Security / Change", question: "q",
  generated_at: "2026-12-25T06:00:00Z", projection: "MASKED", parameters: { source_addresses: "192.0.2.10" },
  data_as_of: [], notices: [], sections: [],
};

function server(policiesRefused = false) {
  const previews: Record<string, unknown>[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
    if (url === "/session/status") return json({ csrf_token: "csrf" });
    if (url === "/api/v2/reports/catalogue") return json(catalogue);
    if (url === "/api/v2/policy/devices") {
      if (policiesRefused) return json({ error: "FORBIDDEN", reason: "policy_read is needed" }, 403);
      return json({ policies: [
        { id: POLICY_A, name: "POL-ALPHA-01", containerName: "", targets: [{ deviceId: "d1", name: "FW-TANGO-04", context: "", syncStatus: "UNKNOWN" }] },
      ], devices: [] });
    }
    if (url === "/api/v2/reports/preview") {
      previews.push(JSON.parse(String(init?.body)));
      return json(doc);
    }
    return json({}, 404);
  }));
  return previews;
}

afterEach(() => vi.unstubAllGlobals());

async function openSourceReach() {
  render(<ReportsScreen />);
  await screen.findByText("Executive weekly summary");
  const card = document.querySelector("[data-report-card='SRC-01']") as HTMLElement;
  await waitFor(() => expect(within(card).getByRole("button", { name: "Open report" })).toBeEnabled());
  fireEvent.click(within(card).getByRole("button", { name: "Open report" }));
}

const paste = (text: string) => fireEvent.change(screen.getByLabelText("Source addresses"), { target: { value: text } });

describe("SRC-01 report parameters", () => {
  it("sends the pasted list and no dates; the entry policy is optional", async () => {
    const previews = server();
    await openSourceReach();
    expect(screen.queryByLabelText("From")).toBeNull();
    expect(screen.getByRole("button", { name: "Preview" })).toBeDisabled();
    paste(" 192.0.2.10, 192.0.2.11\n198.51.100.0/24 ");
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(previews).toHaveLength(1));
    expect(previews[0]).toEqual({ template_id: "SRC-01", source_addresses: "192.0.2.10, 192.0.2.11\n198.51.100.0/24", projection: "MASKED" });
  });

  it("sends a picked entry policy as policy_id", async () => {
    const previews = server();
    await openSourceReach();
    paste("192.0.2.10");
    fireEvent.mouseDown(screen.getByLabelText("Entry policy"));
    fireEvent.click(await within(screen.getByRole("listbox")).findByRole("option", { name: "POL-ALPHA-01" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(previews).toHaveLength(1));
    expect(previews[0]).toMatchObject({ policy_id: POLICY_A });
  });

  it("keeps the report usable when the policy list is refused", async () => {
    server(true);
    await openSourceReach();
    expect(await screen.findByLabelText("Entry policy id")).toBeInTheDocument();
    paste("192.0.2.10");
    expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled();
  });

  it("asks Tufin after the rules preview and previews again with its run", async () => {
    const previews = server();
    const base = globalThis.fetch as unknown as (url: string, init?: RequestInit) => Promise<Response>;
    const run = "22222222-aaaa-4bbb-8ccc-000000000002";
    const json = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
    vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
      if (url === "/api/v2/policy/source-reach") {
        return json({ tufin: { accesses: 1, requests: ["192.0.2.10 198.51.100.7 tcp 443"], beyondLimit: 0, answered: 0, failed: 0 } });
      }
      if (url === "/api/v2/access-path-reports") {
        return json(init?.method === "POST" ? { query: { queryId: "query-1" } } : { enabled: true, canRun: true, queries: [] });
      }
      if (url.endsWith("/queries/query-1/runs")) return json({ run: { runId: run, state: "DONE", pairsDone: 1, failureCode: null } });
      return base(url, init);
    }));
    await openSourceReach();
    paste("192.0.2.10");
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(previews).toHaveLength(2));
    expect(previews[0]).not.toHaveProperty("tufin_runs");
    expect(previews[1]).toMatchObject({ source_addresses: "192.0.2.10", tufin_runs: run });
  });

  it("names the stored parameters", () => {
    expect(parameterLabel("source_addresses", "192.0.2.10")).toBe("sources 192.0.2.10");
    expect(parameterLabel("entries_not_run", "2")).toBe("2 entries not run");
  });
});
