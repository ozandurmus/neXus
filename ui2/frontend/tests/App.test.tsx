import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { LAST_USED_MODULE_KEY } from "../src/app-shell/lastModule";
import { MODULE_RAILS } from "../src/app-shell/navModel";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

const PRODUCT_MARKERS: Record<string, string> = {
  overview: "Reading the fleet…",
  reports: "The report catalogue could not be read: The report service could not be reached.",
  inventory: "No device to show",
  configuration: "No device to show",
  compliance: "Firewall coverage UNKNOWN · last check UNKNOWN",
  operations: "No HA pair or cluster enrolled",
  administration:
    "Enrollment is the one place a device enters the product: the registry, what is excluded from collection, the credentials collection uses, and per-device SSH trust.",
  trace: "No path evaluated yet",
};

const PREVIEW_MARKERS: Record<string, string> = {
  overview: "1 HA cluster not ready for failover",
  reports: "Never inventoried (192.0.2.15)",
  inventory: "FW-MIKE-08",
  configuration: "CLS-ROMEO-01",
  compliance: "CIS Benchmarks",
  backups: "FW-TANGO-04 (PA-5410)",
  operations: "Recent jobs",
  administration: "FW-JULIET-06-M2",
  trace: "Traffic is PARTIAL: 2 branch(es) disagree",
};

function narrow() {
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }));
}

function makeSession(overrides: Partial<SessionInfo> = {}): SessionInfo {
  return {
    displayName: "aiview",
    roleTokens: [],
    entitledModules: ["inventory", "policy", "operations", "recovery"],
    canReadReports: true,
    canReadAdministration: false,
    canViewEngineeringSurfaces: false,
    permissions: ["Devices", "Config", "Compliance", "Policy", "PacketAnalysis"],
    onSignOut: () => {},
    ...overrides,
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.removeItem(LAST_USED_MODULE_KEY);
  window.history.replaceState(null, "", "/");
});

describe("the UI 2.0 shell navigation", () => {
  it.each(["", "/devices/synthetic-device"])("exposes exactly one content landmark at %s", (pathname) => {
    render(<App pathname={pathname} />);
    expect(screen.getAllByRole("main")).toHaveLength(1);
    expect(within(screen.getByRole("main")).queryByRole("navigation", { name: "Primary" })).toBeNull();
  });

  it("shows the logo exactly once, in the sidebar header, and no SX badge anywhere (brand area 2026-11-13)", () => {
    const { container } = render(<App />);
    const logos = screen.getAllByRole("img", { name: "Overwatch" });
    expect(logos).toHaveLength(1);
    expect(logos[0]).toHaveAttribute("data-brand", "wordmark");
    expect(document.querySelector("[data-shell-rail]")).toContainElement(logos[0]);
    expect(container.querySelectorAll("[data-brand]")).toHaveLength(1);
    expect(screen.queryByText("SX")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
  });

  it("shows the wordmark once in the wall display's own bar, which has no sidebar", () => {
    const { container } = render(<App search="?screen=overview&wall=1" />);
    expect(screen.queryByRole("navigation", { name: "Primary" })).toBeNull();
    const marks = container.querySelectorAll("[data-brand]");
    expect(marks).toHaveLength(1);
    expect(marks[0]).toHaveAttribute("data-brand", "wordmark");
    expect(screen.queryByText("SX")).toBeNull();
  });

  it("has no top bar in the standard view: the shell is the rail alone", () => {
    const { container } = render(<App />);
    expect(container.querySelector("header")).toBeNull();
    expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
  });

  it("does not present non-interactive search text in the app bar", () => {
    render(<App />);
    expect(screen.queryByText(/Search devices, settings, evidence/)).toBeNull();
  });

  it("renders ModuleSwitcher in the rail header, flat active-module rail, Home, Reports, and two-section Administration last", () => {
    render(<App search="?screen=policy" />);
    const rail = screen.getByRole("navigation", { name: "Primary" });
    expect(screen.getByTestId("module-switcher")).toHaveTextContent("Policy Manager");
    expect(within(rail).getByRole("link", { name: "Home" })).toBeInTheDocument();
    for (const entry of MODULE_RAILS.policy) {
      expect(within(rail).getByRole("link", { name: entry.label })).toBeInTheDocument();
    }
    expect(within(rail).getByRole("link", { name: "Reports" })).toBeInTheDocument();
    fireEvent.click(within(rail).getByRole("button", { name: "Administration" }));
    expect(within(rail).getByText("Fleet setup")).toBeInTheDocument();
    expect(within(rail).getByText("Platform and access")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open navigation" })).toBeNull();
  });

  it("opens the drawer only below the width rule, with ModuleSwitcher and no disabled placeholders", () => {
    narrow();
    render(<App />);
    const rail = document.querySelector<HTMLElement>("[data-shell-rail]")!;
    expect(within(rail).getByRole("img", { name: "Overwatch" })).toHaveAttribute("data-brand", "mark");
    fireEvent.click(within(rail).getByRole("button", { name: "Open navigation" }));

    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    expect(drawer.querySelector("[aria-disabled]")).toBeNull();
    expect(within(drawer).queryByText("Discovery")).toBeNull();
    expect(within(drawer).getByRole("link", { name: "Home" })).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole("button", { name: "Close navigation" }));
    expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
  });
});

describe("sign-in entry, last-used module, unentitled 403 shell fence, and &from= return links (Step 6)", () => {
  it("lands on Home on first sign-in (no stored last-used module)", async () => {
    render(
      <SessionContext.Provider value={makeSession()}>
        <App />
      </SessionContext.Provider>,
    );
    expect(await screen.findByText("Reading the fleet…")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Home" })).toBeInTheDocument();
  });

  it("lands directly in the last-used module on subsequent sign-in when still entitled, and persists module visits", async () => {
    window.localStorage.setItem(LAST_USED_MODULE_KEY, "operations");
    render(
      <SessionContext.Provider value={makeSession({ entitledModules: ["inventory", "operations"] })}>
        <App />
      </SessionContext.Provider>,
    );
    expect(await screen.findByText("No HA pair or cluster enrolled")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/m/operations/ha");
    expect(window.location.search).toBe("");
    expect(screen.queryByText("Reading the fleet…")).toBeNull();
    fireEvent.click(screen.getByTestId("module-switcher"));
    fireEvent.click(screen.getByTestId("module-switcher-option-inventory"));
    expect(await screen.findByText("No device to show")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/m/inventory/devices");
    expect(window.localStorage.getItem(LAST_USED_MODULE_KEY)).toBe("inventory");
  });

  it("falls back fail-closed to Home and clears stale last-used module preference when the role is no longer entitled", async () => {
    window.localStorage.setItem(LAST_USED_MODULE_KEY, "policy");
    render(
      <SessionContext.Provider value={makeSession({ entitledModules: ["recovery"] })}>
        <App />
      </SessionContext.Provider>,
    );
    expect(await screen.findByText("Reading the fleet…")).toBeInTheDocument();
    expect(window.localStorage.getItem(LAST_USED_MODULE_KEY)).toBeNull();
  });

  it("always honors an explicit URL or bookmark over the stored last-used module", async () => {
    window.localStorage.setItem(LAST_USED_MODULE_KEY, "policy");
    window.history.replaceState(null, "", "/?screen=overview");
    render(
      <SessionContext.Provider value={makeSession()}>
        <App />
      </SessionContext.Provider>,
    );
    expect(await screen.findByText("Reading the fleet…")).toBeInTheDocument();
    expect(window.location.pathname).toBe("/home");
    expect(window.location.search).toBe("");
  });

  it("renders fail-closed Restricted view without module API calls when navigating directly to an unentitled module URL (§3.3)", async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL) => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    window.history.replaceState(null, "", "/?screen=policy");
    render(
      <SessionContext.Provider value={makeSession({ entitledModules: ["recovery"] })}>
        <App />
      </SessionContext.Provider>,
    );
    expect(await screen.findByRole("heading", { name: "Overwatch Policy Manager" })).toBeInTheDocument();
    expect(screen.getByText(/This account cannot view or change it/)).toBeInTheDocument();
    const policyCalls = fetchMock.mock.calls.map(([u]) => String(u)).filter((u) => u.includes("/policy"));
    expect(policyCalls).toEqual([]);
  });

  it("renders presentation-only ← Back to <Module> for valid &from= deep links and ignores invalid or reserved values (§6.2)", async () => {
    const valid = render(
      <SessionContext.Provider value={makeSession()}>
        <App search="?screen=inventory&device_id=dev-1&from=recovery" />
      </SessionContext.Provider>,
    );
    const bar = await screen.findByTestId("cross-module-return");
    const link = within(bar).getByRole("link", { name: "← Back to Recovery" });
    expect(link).toHaveAttribute("href", "/m/recovery/fleet");
    valid.unmount();

    const invalid = render(
      <SessionContext.Provider value={makeSession()}>
        <App search="?screen=inventory&from=evil_module" />
      </SessionContext.Provider>,
    );
    expect(screen.queryByTestId("cross-module-return")).toBeNull();
    invalid.unmount();

    render(
      <SessionContext.Provider value={makeSession({ entitledModules: ["inventory"] })}>
        <App search="?screen=inventory&from=recovery" />
      </SessionContext.Provider>,
    );
    // Unentitled source module is omitted fail-closed
    expect(screen.queryByTestId("cross-module-return")).toBeNull();
  });

  it("Forensic tools is one page with a tab per tool, and omits the Data sanitizer tab when Sanitizer is not granted (aiview)", async () => {
    const ops = render(
      <SessionContext.Provider value={makeSession({ permissions: ["PacketAnalysis", "Sanitizer"] })}>
        <App search="?screen=packet_analysis" />
      </SessionContext.Provider>,
    );
    const strip = await screen.findByRole("tablist", { name: "Forensic tools sections" });
    expect(within(strip).getAllByRole("tab").map((t) => t.textContent)).toEqual(["Packet analysis", "Data sanitizer"]);
    expect(screen.queryByTestId("sub-context-bar")).toBeNull();
    ops.unmount();

    // aiview lacks Sanitizer: no Data sanitizer tab is rendered
    render(
      <SessionContext.Provider value={makeSession({ permissions: ["PacketAnalysis"] })}>
        <App search="?screen=packet_analysis" />
      </SessionContext.Provider>,
    );
    const aiviewStrip = await screen.findByRole("tablist", { name: "Forensic tools sections" });
    expect(within(aiviewStrip).getAllByRole("tab").map((t) => t.textContent)).toEqual(["Packet analysis"]);
    expect(screen.queryByTestId("sub-context-bar")).toBeNull();
  });
});

describe("the product screens and previews", () => {
  it("each renders its own empty state, with no evidence invented", async () => {
    for (const [id, marker] of Object.entries(PRODUCT_MARKERS)) {
      const { unmount } = render(<App search={`?screen=${id}`} />);
      expect(await screen.findByText(marker)).toBeInTheDocument();
      unmount();
    }
  });

  it("writes UNKNOWN on a metric card whose figure was not read, never 0 or a placeholder dash", async () => {
    for (const id of ["compliance"]) {
      const { unmount } = render(<App search={`?screen=${id}`} />);
      expect((await screen.findAllByText("UNKNOWN")).length).toBeGreaterThan(0);
      expect(screen.queryByText("0%")).toBeNull();
      unmount();
    }
  });

  it.each([
    ["?screen=path_analysis", "/m/policy/trace", "?mode=path", "No path evaluated yet"],
    ["?screen=operations&tab=changes", "/m/policy/changes", "?view=feed", "Who changed what, and when"],
    ["?screen=operations&tab=diagnostics", "/m/operations/diagnostics", "", "Run an approved read-only diagnostic"],
    ["?screen=administration&tab=job-logs", "/m/operations/jobs", "", "All jobs"],
    ["?screen=administration&tab=platform&section=scheduled-jobs", "/admin/collection", "", "The scheduled jobs list is unavailable"],
    ["?screen=operations&tab=schedules", "/admin/collection", "", "The scheduled jobs list is unavailable"],
    ["?screen=operations&tab=platform-status", "/admin/platform-status", "", "Overwatch itself: what the evidence takes"],
    ["?screen=administration&tab=system", "/admin/platform-status", "", "Overwatch itself: what the evidence takes"],
  ])("lands %s on its canonical path %s%s", async (search, expectedPath, expectedSearch, marker) => {
    const { unmount } = render(<App search={search} />);
    expect(await screen.findByText(new RegExp(marker))).toBeInTheDocument();
    expect(window.location.pathname).toBe(expectedPath);
    expect(window.location.search).toBe(expectedSearch);
    unmount();
    window.history.replaceState(null, "", "/");
  });

  it("defaults to the Home screen when no screen is named", async () => {
    render(<App search="" />);
    expect(await screen.findByText("Reading the fleet…")).toBeInTheDocument();
  });

  it("renders the populated target screen only behind an explicit preview flag, always labelled synthetic", async () => {
    for (const [id, marker] of Object.entries(PREVIEW_MARKERS)) {
      const { unmount } = render(<App search={`?preview=${id}`} />);
      expect(await screen.findByText(marker)).toBeInTheDocument();
      expect(screen.getByText("DESIGN PREVIEW")).toBeInTheDocument();
      expect(screen.getByText(/No device has been contacted/)).toBeInTheDocument();
      unmount();
    }
  });

  it("keeps the old ?preview=path_analysis address: it previews Trace", () => {
    const { unmount } = render(<App search="?preview=path_analysis" />);
    expect(screen.getByText(PREVIEW_MARKERS.trace)).toBeInTheDocument();
    unmount();
    window.history.replaceState(null, "", "/");
  });

  it("never leaks preview data into any product screen", () => {
    for (const id of Object.keys(PRODUCT_MARKERS)) {
      const { unmount } = render(<App search={`?screen=${id}`} />);
      expect(screen.queryByText("DESIGN PREVIEW")).toBeNull();
      for (const marker of Object.values(PREVIEW_MARKERS)) {
        expect(screen.queryByText(marker)).toBeNull();
      }
      unmount();
    }
  });
});
