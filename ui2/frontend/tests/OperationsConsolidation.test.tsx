import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { OperationsScreen } from "../src/product-modules/operations/OperationsScreen";
import { DiagnosticsScreen, ForensicToolsScreen } from "../src/product-modules/operations/manifest";
import { SessionContext } from "../src/auth/SessionContext";
import { tabIndexFromSearch } from "../src/product-modules/operations/ModuleTabsPage";
import { subContextItemsFor } from "../src/app-shell/navModel";

/**
 * Module structure step 8d (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 9, row 8): each rail entry of Operations is one
 * page whose sections are the tabs of one strip. Synthetic data only; the network answers are stubs.
 */
function themed(node: React.ReactElement) {
  return render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>);
}

function stubFetch(over: Record<string, { readonly status: number; readonly body: unknown }> = {}) {
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
    const url = String(input);
    const hit = Object.entries(over).find(([prefix]) => url.startsWith(prefix));
    const answer = hit ? hit[1] : { status: 503, body: { code: "STUB_NOT_ANSWERED", message: "Not answered in this test." } };
    return Promise.resolve(new Response(JSON.stringify(answer.body), { status: answer.status }));
  }));
}
const calledUrls = () => (fetch as unknown as { mock: { calls: unknown[][] } }).mock.calls.map(([url]) => String(url));
const here = () => `${window.location.pathname}${window.location.search}`;
const strip = (name: string) => screen.getByRole("tablist", { name });
const tabNames = (name: string) => within(strip(name)).getAllByRole("tab").map((t) => t.textContent);

beforeEach(() => stubFetch());
afterEach(() => { vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

describe("tabIndexFromSearch", () => {
  const tabs = [{ slug: "a" }, { slug: "b", aliases: ["old-b"] }];
  it("opens the named slug or alias, and the first tab for an absent or unknown word", () => {
    expect(tabIndexFromSearch(tabs, "?tab=b")).toBe(1);
    expect(tabIndexFromSearch(tabs, "?tab=old-b&x=1")).toBe(1);
    expect(tabIndexFromSearch(tabs, "")).toBe(0);
    expect(tabIndexFromSearch(tabs, "?tab=nonsense")).toBe(0);
  });
});

describe("Device health (/m/operations/health)", () => {
  it("is one page titled Device health with Health metrics, Fleet log findings, Rare log events and Generic Devices, and nothing from the other Operations sections", async () => {
    stubFetch({ "/api/v2/system-logs/health": { status: 503, body: { code: "SYSTEM_HEALTH_READ_FAILED", message: "The device health read failed." } } });
    window.history.replaceState(null, "", "/m/operations/health");
    themed(<OperationsScreen />);
    expect(screen.getByRole("heading", { name: "Device health" })).toBeInTheDocument();
    expect(tabNames("Device health sections")).toEqual(["Health metrics", "Fleet log findings", "Rare log events", "Generic Devices"]);
    expect(screen.getByRole("tab", { name: "Health metrics" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("Device health could not be read")).toBeInTheDocument();
    expect(screen.queryByRole("tablist", { name: "Operations sections" })).toBeNull();
    // The HA, jobs and incidents reads belong to other rail entries and are not made here.
    expect(calledUrls().some((u) => u.startsWith("/api/v2/cp-failover") || u.startsWith("/api/v2/jobs"))).toBe(false);
  });

  it("opens the Fleet log findings tab from its address and reads the fleet findings there", async () => {
    stubFetch({ "/api/v2/log-templates/fleet-findings": { status: 403, body: { code: "ACTION_REFUSED", message: "Not permitted." } } });
    window.history.replaceState(null, "", "/m/operations/health?tab=log-fleet-findings");
    themed(<OperationsScreen />);
    expect(screen.getByRole("tab", { name: "Fleet log findings" })).toHaveAttribute("aria-selected", "true");
    // A refusal is the shared Restricted state: the page never decides who may read, the server answers.
    expect(await screen.findByText(/This account cannot view or change it\./)).toBeInTheDocument();
    expect(calledUrls().some((u) => u.startsWith("/api/v2/log-templates/fleet-findings"))).toBe(true);
    expect(calledUrls().some((u) => u.startsWith("/api/v2/system-logs/health"))).toBe(false);
  });

  it("opens the Rare log events tab from its address", async () => {
    stubFetch({ "/api/v2/log-templates": { status: 403, body: { code: "ACTION_REFUSED", message: "Not permitted." } } });
    window.history.replaceState(null, "", "/m/operations/health?tab=log-rare-events");
    themed(<OperationsScreen />);
    expect(screen.getByRole("tab", { name: "Rare log events" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText(/This account cannot view or change it\./)).toBeInTheDocument();
    expect(calledUrls().some((u) => u.startsWith("/api/v2/log-templates?rare=true"))).toBe(true);
  });

  it("writes the tab into the address without adding history, and the first tab leaves no tab parameter", async () => {
    stubFetch({ "/api/v2/log-templates": { status: 403, body: {} }, "/api/v2/system-logs/health": { status: 503, body: {} } });
    window.history.replaceState(null, "", "/m/operations/health");
    const length = window.history.length;
    themed(<OperationsScreen />);
    fireEvent.click(screen.getByRole("tab", { name: "Rare log events" }));
    await waitFor(() => expect(here()).toBe("/m/operations/health?tab=log-rare-events"));
    expect(screen.getByRole("tab", { name: "Rare log events" })).toHaveAttribute("aria-selected", "true");
    fireEvent.click(screen.getByRole("tab", { name: "Health metrics" }));
    await waitFor(() => expect(here()).toBe("/m/operations/health"));
    expect(window.history.length).toBe(length);
  });

  it("follows Back and Forward: the tab is read from the address on every change", async () => {
    stubFetch({ "/api/v2/log-templates": { status: 403, body: {} }, "/api/v2/system-logs/health": { status: 503, body: {} } });
    window.history.replaceState(null, "", "/m/operations/health");
    themed(<OperationsScreen />);
    act(() => { window.history.replaceState(null, "", "/m/operations/health?tab=log-fleet-findings"); window.dispatchEvent(new PopStateEvent("popstate")); });
    await waitFor(() => expect(screen.getByRole("tab", { name: "Fleet log findings" })).toHaveAttribute("aria-selected", "true"));
  });

  it("the old tab=health word still opens Health metrics", () => {
    stubFetch({ "/api/v2/system-logs/health": { status: 503, body: {} } });
    window.history.replaceState(null, "", "/m/operations/health?tab=health");
    themed(<OperationsScreen />);
    expect(screen.getByRole("tab", { name: "Health metrics" })).toHaveAttribute("aria-selected", "true");
  });
});

describe("Automation and routes (/m/operations/automation)", () => {
  it("is one page with Static routes first and Script execution second", async () => {
    window.history.replaceState(null, "", "/m/operations/automation");
    themed(<OperationsScreen />);
    expect(screen.getByRole("heading", { name: "Automation and routes" })).toBeInTheDocument();
    expect(tabNames("Automation and routes sections")).toEqual(["Static routes", "Script execution"]);
    expect(screen.getByRole("tab", { name: "Static routes" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("tablist", { name: "Operations sections" })).toBeNull();
  });

  it.each(["scripts", "script-execution"])("opens Script execution for ?tab=%s and keeps an opaque script_id in the address", async (word) => {
    stubFetch({ "/api/v2/scripts": { status: 200, body: { scripts: [] } } });
    window.history.replaceState(null, "", `/m/operations/automation?tab=${word}&script_id=opaque-1`);
    themed(<OperationsScreen />);
    expect(screen.getByRole("tab", { name: "Script execution" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("No scripts registered yet")).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("script_id")).toBe("opaque-1");
  });
});

describe("Diagnostics and support (/m/operations/diagnostics)", () => {
  it("is one page; Diagnostics opens first and Support bundles is its second tab, without a second heading or sub-context bar", async () => {
    window.history.replaceState(null, "", "/m/operations/diagnostics");
    themed(<DiagnosticsScreen />);
    expect(screen.getByRole("heading", { name: "Diagnostics and support" })).toBeInTheDocument();
    expect(tabNames("Diagnostics and support sections")).toEqual(["Diagnostics", "Support bundles"]);
    expect(screen.getByRole("tab", { name: "Diagnostics" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getAllByText(/Run an approved read-only diagnostic/)).toHaveLength(1);
    expect(screen.queryByRole("heading", { name: "Diagnostics" })).toBeNull();
    expect(screen.queryByTestId("sub-context-bar")).toBeNull();
  });

  it("opens Support bundles from ?tab=support-bundles and switches back by writing the address", async () => {
    window.history.replaceState(null, "", "/m/operations/diagnostics?tab=support-bundles");
    themed(<DiagnosticsScreen />);
    expect(screen.getByRole("tab", { name: "Support bundles" })).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(calledUrls().some((u) => u.includes("support-bundles"))).toBe(true));
    fireEvent.click(screen.getByRole("tab", { name: "Diagnostics" }));
    await waitFor(() => expect(here()).toBe("/m/operations/diagnostics"));
  });
});

describe("Forensic tools (/m/operations/forensics)", () => {
  const session = (permissions: readonly string[]) => ({ permissions }) as never;

  it("lists Packet analysis and Data sanitizer when both planes are granted", async () => {
    window.history.replaceState(null, "", "/m/operations/forensics");
    themed(<SessionContext.Provider value={session(["PacketAnalysis", "Sanitizer"])}><ForensicToolsScreen /></SessionContext.Provider>);
    expect(screen.getByRole("heading", { name: "Forensic tools" })).toBeInTheDocument();
    expect(tabNames("Forensic tools sections")).toEqual(["Packet analysis", "Data sanitizer"]);
    expect(screen.getByRole("tab", { name: "Packet analysis" })).toHaveAttribute("aria-selected", "true");
  });

  it("leaves out the Data sanitizer tab for a session without the Sanitizer plane, and keeps it reachable by a deep link", () => {
    window.history.replaceState(null, "", "/m/operations/forensics");
    const first = themed(<SessionContext.Provider value={session(["PacketAnalysis"])}><ForensicToolsScreen /></SessionContext.Provider>);
    expect(tabNames("Forensic tools sections")).toEqual(["Packet analysis"]);
    first.unmount();
    window.history.replaceState(null, "", "/m/operations/forensics?tab=sanitizer");
    themed(<SessionContext.Provider value={session(["PacketAnalysis"])}><ForensicToolsScreen /></SessionContext.Provider>);
    expect(tabNames("Forensic tools sections")).toEqual(["Packet analysis", "Data sanitizer"]);
    expect(screen.getByRole("tab", { name: "Data sanitizer" })).toHaveAttribute("aria-selected", "true");
  });

  it("carries the sanitizer mode as ?view=revert and clears it when the viewer moves to the other tool", async () => {
    window.history.replaceState(null, "", "/m/operations/forensics?tab=sanitizer&view=revert");
    stubFetch({ "/api/v2/sanitize/jobs": { status: 200, body: { permissions: { run: true, revert: true, revert_any_job: false }, limits: { max_file_bytes: 1024, vault_retention_days: 90, output_ttl_minutes: 60, vault_available: true } } } });
    themed(<SessionContext.Provider value={session(["PacketAnalysis", "Sanitizer"])}><ForensicToolsScreen /></SessionContext.Provider>);
    expect(await screen.findByRole("button", { name: "Revert" })).toHaveAttribute("aria-pressed", "true");
    const sanitize = screen.getByRole("button", { name: "Sanitize" });
    await waitFor(() => expect(sanitize).toBeEnabled());
    fireEvent.click(sanitize);
    await waitFor(() => expect(here()).toBe("/m/operations/forensics?tab=sanitizer"));
    const revert = screen.getByRole("button", { name: "Revert" });
    await waitFor(() => expect(revert).toBeEnabled());
    fireEvent.click(revert);
    await waitFor(() => expect(here()).toBe("/m/operations/forensics?tab=sanitizer&view=revert"));
    fireEvent.click(screen.getByRole("tab", { name: "Packet analysis" }));
    await waitFor(() => expect(here()).toBe("/m/operations/forensics"));
  });
});

describe("the rail entries no longer carry a second strip of links", () => {
  it("Diagnostics and support and Forensic tools have no sub-context items; their tools are tabs of the page", () => {
    const all = { permissions: ["PacketAnalysis", "Sanitizer"] };
    expect(subContextItemsFor("operations-diagnostics", all)).toEqual([]);
    expect(subContextItemsFor("operations-forensics", all)).toEqual([]);
  });
});
