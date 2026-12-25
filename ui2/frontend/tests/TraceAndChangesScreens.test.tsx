import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { TraceScreen, traceModeFromUrl } from "../src/product-modules/policy/TraceScreen";
import { ChangesScreen, changesViewFromUrl } from "../src/product-modules/policy/ChangesScreen";
import { DiagnosticsScreen } from "../src/product-modules/operations/DiagnosticsScreen";
import { RuleUsageScreen } from "../src/product-modules/policy/RuleUsageScreen";
import type { PolicyMetadata } from "../src/auth/adminApi";

const policy: PolicyMetadata = { id: "p1", sourceId: "s1", sourceName: "MGR-ALPHA-01", vendor: "PAN", containerId: "c1", containerName: "DG-ALPHA-01", name: "POL-ALPHA-01",
  collectedAt: "2026-10-09T12:00:00Z", artefactRef: "a1", targets: [] };
const lookupResult = { policyId: "p1", collectedAt: policy.collectedAt, verdict: "DENIED", lookupReason: "implicit default deny", decidingRule: null, undecidableRules: [], parts: [],
  query: { querySource: "192.0.2.8", queryDestination: "198.51.100.8", queryService: "tcp/443" }, limitations: "Policy intent only." };

function stub(overrides: Record<string, unknown> = {}) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    const path = url.split("?")[0];
    const body = path in overrides ? overrides[path]
      : url.endsWith("/api/v2/policy/devices") ? { policies: [policy], devices: [] }
      : url.endsWith("/lookup") ? lookupResult
      : url.includes("/api/v2/policy/changes") ? { rows: [], summary: { total: 0, actors: 0, rules: 0, counts: {} }, nextCursor: "", rangeStart: "", rangeEnd: "" }
      : url.includes("/api/v2/changes/feed") ? { events: [], coverage: [], page: 1, page_size: 50, total: 0 }
      : {};
    return new Response(JSON.stringify(body), { status: 200 });
  }));
  return calls;
}
const themed = (node: React.ReactElement) => <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
afterEach(() => { vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

describe("Trace (C3): one screen, its modes", () => {
  it("opens on the topology path, with the advanced fields collapsed behind one disclosure", () => {
    stub();
    render(themed(<TraceScreen />));
    expect(screen.getByRole("heading", { name: "Trace" })).toBeInTheDocument();
    const tabs = screen.getByRole("tablist", { name: "Trace modes" });
    expect(within(tabs).getAllByRole("tab").map(t => t.textContent)).toEqual(["Topology path", "Policy rule lookup", "Source reach", "Network map"]);
    expect(within(tabs).getByRole("tab", { name: "Topology path" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText(/^Source\s*\*?$/)).toBeInTheDocument();
    const advanced = screen.getByTestId("path-advanced");
    expect(advanced).not.toHaveAttribute("open");
    expect(within(advanced).getByLabelText("Ingress unit")).toBeInTheDocument();
    expect(screen.getByText("No path evaluated yet")).toBeInTheDocument();
  });

  it("switches to the policy rule lookup, writes the mode into the address, collapses the optional lookup fields, and keeps a lookup result when switching back and forth", async () => {
    stub();
    render(themed(<TraceScreen />));
    fireEvent.click(screen.getByRole("tab", { name: "Policy rule lookup" }));
    expect(new URLSearchParams(window.location.search).get("mode")).toBe("lookup");
    fireEvent.mouseDown(await screen.findByLabelText(/Lookup policy/));
    fireEvent.click(await screen.findByRole("option", { name: policy.name }));
    expect(screen.getByTestId("lookup-advanced")).not.toHaveAttribute("open");
    // One visible mode panel at a time: the path form is hidden, not shown beside the lookup.
    expect(document.querySelector('[role="tabpanel"] [role="tabpanel"]')).toBeNull();
    const panel = within(screen.getByRole("tabpanel", { name: "Policy rule lookup" }));
    fireEvent.change(panel.getByLabelText(/^Source\s*\*?$/), { target: { value: "192.0.2.8" } });
    fireEvent.change(panel.getByLabelText(/^Destination\s*\*?$/), { target: { value: "198.51.100.8" } });
    fireEvent.click(panel.getByRole("button", { name: "Look up policy intent" }));
    expect(await screen.findByLabelText("Lookup result 1")).toHaveTextContent("Denied");
    fireEvent.click(screen.getByRole("tab", { name: "Topology path" }));
    expect(new URLSearchParams(window.location.search).get("mode")).toBe("path");
    expect(screen.getByLabelText("Lookup result 1")).not.toBeVisible();
    fireEvent.click(screen.getByRole("tab", { name: "Policy rule lookup" }));
    expect(screen.getByLabelText("Lookup result 1")).toBeVisible();
  });

  it("opens in lookup mode, scoped to the policy, from the Search in this policy link", async () => {
    window.history.replaceState(null, "", "/?screen=trace&mode=lookup&policy_id=p1");
    stub();
    render(themed(<TraceScreen />));
    expect(screen.getByRole("tab", { name: "Policy rule lookup" })).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(screen.getByLabelText(/Lookup policy/)).toHaveTextContent(policy.name));
  });

  it("states a restricted catalog read as Restricted, not as an error", async () => {
    window.history.replaceState(null, "", "/?screen=trace&mode=lookup");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "ACTION_REFUSED" }), { status: 403 })));
    render(themed(<TraceScreen />));
    expect(await screen.findByText(/This account cannot view or change it/)).toBeInTheDocument();
  });

  it("reads the mode from the address, defaulting to the path", () => {
    expect(traceModeFromUrl("lookup")).toBe("lookup");
    expect(traceModeFromUrl("reach")).toBe("reach");
    expect(traceModeFromUrl("path")).toBe("path");
    expect(traceModeFromUrl("map")).toBe("map");
    expect(traceModeFromUrl(null)).toBe("path");
    expect(traceModeFromUrl("junk")).toBe("path");
  });
});

describe("Changes and install (C3, module step 8b): one entry for the timeline, the policy rule revisions and the install status", () => {
  it("opens on the timeline and offers the policy rule revisions and the install status as the other views", async () => {
    const calls = stub();
    render(themed(<ChangesScreen />));
    expect(screen.getByRole("heading", { name: "Changes" })).toBeInTheDocument();
    const tabs = screen.getByRole("tablist", { name: "Changes views" });
    expect(within(tabs).getAllByRole("tab").map(t => t.textContent)).toEqual(["Timeline", "Policy rule revisions", "Policy installation status", "Policy change investigation"]);
    await waitFor(() => expect(calls.some(c => c.includes("/api/v2/changes/feed"))).toBe(true));
    expect(calls.some(c => c.includes("/api/v2/policy/changes"))).toBe(false);
    fireEvent.click(within(tabs).getByRole("tab", { name: "Policy rule revisions" }));
    expect(new URLSearchParams(window.location.search).get("view")).toBe("policy");
    expect(await screen.findByText("No rule changes match these filters.")).toBeInTheDocument();
  });

  it("opens the policy installation status as its own view, read-only, and writes the view to the address", async () => {
    const calls = stub({ "/api/v2/operations/policy-install/status": { counts: { INSTALLED: 1, OUT_OF_DATE: 0, NOT_INSTALLED: 0, SAVED: 0, UNSAVED: 0, NOT_APPLICABLE: 0, UNKNOWN: 0 },
      total: 3, page: 0, page_size: 1, masked: true, contract_ref: "c", rows: [{ row_id: "r1", device_id: "dev-1", hostname: "FW-TANGO-04", context: "", vendor: "check_point", container_id: "c1", package_id: "pk1", package_name: "PKG-ALPHA-01",
        container_name: "DG-ALPHA-01", state: "INSTALLED", policy_name: "PKG-ALPHA-01", installed_at: "2026-10-09T12:00:00Z", last_change_at: null, reason: "Reported installed.", ha_parity: null }] } });
    render(themed(<ChangesScreen />));
    const tabs = screen.getByRole("tablist", { name: "Changes views" });
    fireEvent.click(within(tabs).getByRole("tab", { name: "Policy installation status" }));
    expect(new URLSearchParams(window.location.search).get("view")).toBe("install");
    const table = await screen.findByRole("table", { name: "Policy installation status table" });
    expect(calls.some(c => c.startsWith("/api/v2/operations/policy-install/status"))).toBe(true);
    expect(within(table).getByText("FW-TANGO-04")).toBeInTheDocument();
    // A capped list says what it did not show, and every control is a filter or a link: no write control on this view.
    expect(screen.getByTestId("policy-install-scope")).toHaveTextContent("Showing 1 of 3 targets. +2 more not shown");
    expect(screen.queryByRole("button", { name: /^(install|verify|schedule|push|apply|deploy)\b/i })).toBeNull();
  });

  it("has one tab panel per view, named by its tab, and none inside another", async () => {
    stub();
    render(themed(<ChangesScreen />));
    const tabs = screen.getByRole("tablist", { name: "Changes views" });
    for (const [name, ready] of [["Policy rule revisions", "No rule changes match these filters."], ["Policy change investigation", "Investigation request"]] as const) {
      fireEvent.click(within(tabs).getByRole("tab", { name }));
      if (name === "Policy change investigation") await screen.findByRole("form", { name: ready });
      else await screen.findByText(ready);
      expect(screen.getAllByRole("tabpanel")).toHaveLength(1);
      expect(screen.getByRole("tabpanel", { name })).toBeInTheDocument();
    }
  });

  it("opens the policy view scoped to the policy of ?policy_id (the old Policy screen Changes tab)", async () => {
    window.history.replaceState(null, "", "/?screen=changes&view=policy&policy_id=p1");
    const calls = stub();
    render(themed(<ChangesScreen />));
    await waitFor(() => expect(calls.some(c => c.includes("/api/v2/policy/changes?") && c.includes("policy=p1"))).toBe(true));
  });

  it("reads the sources once and names the last collection outcome of each policy's source when it did not complete", async () => {
    window.history.replaceState(null, "", "/?screen=changes&view=policy");
    const fresh = { ...policy, collectedAt: new Date(Date.now() - 3_600_000).toISOString() };
    const calls = stub({ "/api/v2/policy/devices": { policies: [fresh], devices: [] },
      "/api/v2/policy/sources": { sources: [{ sourceId: "s1", sourceName: "MGR-ALPHA-01", vendor: "PAN", collection: { jobId: "j1", state: "FAILED", reason: "TIMEOUT", step: 1, total: 2 } }], canCollect: false } });
    render(themed(<ChangesScreen />));
    const block = await screen.findByRole("region", { name: "Collections in scope" });
    expect(within(block).getByText(/last collection FAILED — the time limit was reached/)).toBeInTheDocument();
    expect(within(block).getByText(/1 of 1 policy in scope has a last collection that is not known to have completed/)).toBeInTheDocument();
    expect(calls.filter(c => c.includes("/api/v2/policy/sources"))).toHaveLength(1);
    // The source name is never printed by this view.
    expect(block.textContent).not.toContain("MGR-ALPHA-01");
  });

  it("a failed sources read leaves every outcome UNKNOWN and says it could not be read; it is never shown as completed", async () => {
    window.history.replaceState(null, "", "/?screen=changes&view=policy");
    const fresh = { ...policy, collectedAt: new Date(Date.now() - 3_600_000).toISOString() };
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/v2/policy/sources")) return new Response(JSON.stringify({ error: "BOOM" }), { status: 500 });
      const body = url.endsWith("/api/v2/policy/devices") ? { policies: [fresh], devices: [] }
        : url.includes("/api/v2/policy/changes") ? { rows: [], summary: { total: 0, actors: 0, rules: 0, counts: {} }, nextCursor: "", rangeStart: "", rangeEnd: "" }
        : url.includes("/api/v2/changes/feed") ? { events: [], coverage: [], page: 1, page_size: 50, total: 0 } : {};
      return new Response(JSON.stringify(body), { status: 200 });
    }));
    render(themed(<ChangesScreen />));
    const block = await screen.findByRole("region", { name: "Collections in scope" });
    expect(within(block).getByText("The last collection outcome could not be read, so it is UNKNOWN for every policy here.")).toBeInTheDocument();
    expect(within(block).getByText(/last collection outcome UNKNOWN/)).toBeInTheDocument();
  });

  it("opens the policy view from ?view=policy and hands a device filter to the timeline", () => {
    expect(changesViewFromUrl("policy")).toBe("policy");
    expect(changesViewFromUrl("install")).toBe("install");
    expect(changesViewFromUrl("investigation")).toBe("investigation");
    expect(changesViewFromUrl("bogus")).toBe("feed");
    expect(changesViewFromUrl("feed")).toBe("feed");
    expect(changesViewFromUrl(null)).toBe("feed");
    window.history.replaceState(null, "", "/?screen=changes&view=policy");
    stub();
    render(themed(<ChangesScreen />));
    expect(screen.getByRole("tab", { name: "Policy rule revisions" })).toHaveAttribute("aria-selected", "true");
  });
});

describe("Diagnostics and Rule object usage are screens of their own", () => {
  it("renders Diagnostics with its own panel, as the first tab of Diagnostics and support", async () => {
    stub();
    render(themed(<DiagnosticsScreen />));
    expect(screen.getByRole("heading", { name: "Diagnostics and support" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Diagnostics" })).toHaveAttribute("aria-selected", "true");
    // The panel is the unchanged Diagnostics panel: with no readable target list it states that, in its own words.
    expect(await screen.findByText("Diagnostics could not be loaded or access is unavailable.")).toBeInTheDocument();
  });

  it("renders Rule object usage with the policy it is checked against named on the screen, not borrowed from Policy", async () => {
    stub({ "/api/v2/policy/policies/p1/offline-analyses": { analyses: [], canManage: true } });
    render(themed(<RuleUsageScreen />));
    expect(screen.getByRole("heading", { name: "Rule object usage" })).toBeInTheDocument();
    expect(await screen.findByLabelText("Policy snapshot")).toBeInTheDocument();
  });

  it("says plainly when there is no stored policy to analyse against", async () => {
    stub({ "/api/v2/policy/devices": { policies: [], devices: [] } });
    render(themed(<RuleUsageScreen />));
    expect(await screen.findByText("No stored policy to analyse against")).toBeInTheDocument();
  });
});
