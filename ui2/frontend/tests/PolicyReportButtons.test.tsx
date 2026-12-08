import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyReportButtons } from "../src/product-modules/policy/PolicyReportButtons";
import type { PolicyReportTarget } from "../src/product-modules/policy/policyReportRun";

/**
 * The one-click POL-01 report buttons (Policy Insights Part R lane R-6): three formats, the run request, the download, the
 * Reports History link and a refusal in words. The network is a stubbed fetch; the file download is a stubbed anchor click.
 */
const RUN = "11111111-2222-4333-8444-555555555555";
const PROPOSAL = "aaaaaaaa-2222-4333-8444-555555555555";

function runBody(over: Record<string, unknown> = {}) {
  return {
    run_id: RUN, template_id: "POL-01", title: "t", state: "SUCCEEDED", projection: "MASKED", format: "PDF", parameters: {},
    data_as_of: {}, plaintext_bytes: 10, error_code: null, requested_at: "2026-12-07T10:00:00Z", finished_at: null,
    expires_at: null, downloadable: true, mine: true, ...over,
  };
}

function mount(props: { target?: PolicyReportTarget | null; prepare?: () => Promise<PolicyReportTarget | null> }, answer: () => Response) {
  const calls: { url: string; body: Record<string, unknown> }[] = [];
  const fetchMock = vi.fn(async (rawUrl: string, init?: RequestInit) => {
    const url = new URL(String(rawUrl), "http://localhost");
    if (url.pathname === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth" }), { status: 200 });
    calls.push({ url: url.pathname, body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown> });
    return answer();
  });
  vi.stubGlobal("fetch", fetchMock);
  const clicks = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  render(<ThemeProvider theme={m3Theme}><PolicyReportButtons scope="test" {...props} /></ThemeProvider>);
  return { calls, clicks };
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("PolicyReportButtons", () => {
  it("shows Report (PDF), Report (CSV) and Report (Excel) and requests the clicked format", async () => {
    const { calls, clicks } = mount({ target: { kind: "queue", policyId: "pol-1", queue: "unused", unusedDays: 365 } },
      () => new Response(JSON.stringify(runBody({ format: "XLSX" })), { status: 202 }));
    expect(screen.getAllByRole("button").map(b => b.textContent)).toEqual(["Report (PDF)", "Report (CSV)", "Report (Excel)"]);
    fireEvent.click(screen.getByRole("button", { name: "Report (Excel)" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].url).toBe("/api/v2/reports/runs");
    expect(calls[0].body).toEqual({
      template_id: "POL-01", projection: "MASKED", format: "XLSX", policy_id: "pol-1", finding_queue: "unused", unused_days: 365,
    });
    await waitFor(() => expect(clicks).toHaveBeenCalledTimes(1));
    const link = await screen.findByRole("link", { name: /Open in Reports History/ });
    expect(link).toHaveAttribute("href", `?screen=reports&run=${RUN}&from=policy`);
  });

  it("reports a stored proposal by id, with its correlation id on the History link", async () => {
    const { calls } = mount({ target: { kind: "proposal", proposalId: PROPOSAL, correlationId: "cccccccc-2222-4333-8444-555555555555" } },
      () => new Response(JSON.stringify(runBody({ format: "CSV" })), { status: 202 }));
    fireEvent.click(screen.getByRole("button", { name: "Report (CSV)" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].body).toEqual({ template_id: "POL-01", projection: "MASKED", format: "CSV", proposal_id: PROPOSAL });
    const link = await screen.findByRole("link", { name: /Open in Reports History/ });
    expect(link.getAttribute("href")).toContain("correlation_id=cccccccc-2222-4333-8444-555555555555");
  });

  it("saves the basket first (prepare) and reports the proposal it returns", async () => {
    const prepare = vi.fn(async () => ({ kind: "proposal", proposalId: PROPOSAL } as PolicyReportTarget));
    const { calls } = mount({ prepare }, () => new Response(JSON.stringify(runBody()), { status: 202 }));
    fireEvent.click(screen.getByRole("button", { name: "Report (PDF)" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(prepare).toHaveBeenCalledTimes(1);
    expect(calls[0].body).toMatchObject({ proposal_id: PROPOSAL, format: "PDF" });
  });

  it("requests nothing when the basket could not be saved", async () => {
    const prepare = vi.fn(async () => null);
    const { calls } = mount({ prepare }, () => new Response("{}", { status: 202 }));
    fireEvent.click(screen.getByRole("button", { name: "Report (PDF)" }));
    await waitFor(() => expect(prepare).toHaveBeenCalled());
    expect(calls).toEqual([]);
    expect(screen.queryByRole("link", { name: /Reports History/ })).toBeNull();
  });

  it("prints a refusal in words with its closed code and offers no History link", async () => {
    mount({ target: { kind: "proposal", proposalId: PROPOSAL } }, () => new Response(JSON.stringify({
      error: "DOMAIN_READ_REQUIRED", reason: "This report needs read access to: policy_read" }), { status: 403 }));
    fireEvent.click(screen.getByRole("button", { name: "Report (PDF)" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/^DOMAIN_READ_REQUIRED: This session may not read policies/);
    expect(screen.queryByRole("link", { name: /Reports History/ })).toBeNull();
  });

  it("does not hide a run that FAILED: no download, the code is printed, the run stays reachable in History", async () => {
    const { clicks } = mount({ target: { kind: "queue", policyId: "pol-1", queue: "all" } },
      () => new Response(JSON.stringify(runBody({ state: "FAILED", error_code: "BUILD_FAILED", downloadable: false })), { status: 202 }));
    fireEvent.click(screen.getByRole("button", { name: "Report (PDF)" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("BUILD_FAILED");
    expect(clicks).not.toHaveBeenCalled();
    expect(screen.getByRole("link", { name: /Open in Reports History/ })).toBeInTheDocument();
  });

  it("is disabled without a target to report", () => {
    mount({ target: null }, () => new Response("{}", { status: 202 }));
    for (const b of screen.getAllByRole("button")) expect(b).toBeDisabled();
  });
});
