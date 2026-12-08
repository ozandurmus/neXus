import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { NAV_ENTRIES, NAV_LEAVES } from "../src/app-shell/navModel";

// Deliberately distinct from any navigation-rail label ("Compliance" and
// "Operations" both also name a collapsed rail item, so the screen's own
// subtitle/panel text is used instead of its heading to keep each query
// unambiguous.
const PRODUCT_MARKERS: Record<string, string> = {
  overview: "Reading the fleet…",
  // Without a server the catalogue read fails and the screen says so; it never shows a seeded report.
  reports: "The report catalogue could not be read: The report service could not be reached.",
  inventory: "No device to show",
  // One device screen (PO 2026-09-25): ?screen=configuration lands on Devices.
  configuration: "No device to show",
  // Without a store the overview read fails: the header line writes UNKNOWN for coverage and last check, never a claim (review 4.3).
  compliance: "Firewall coverage UNKNOWN · last check UNKNOWN",
  operations: "No HA pair or cluster enrolled",
  // ?screen=administration alone opens the Device registry page (navigation redesign 2026-11-12); its own blurb is the marker.
  administration: "Enrollment is the one place a device enters the product: the registry, what is excluded from collection, the credentials collection uses, and per-device SSH trust.",
  // Trace (C3) opens on the topology path mode, the old Path analysis (A5b): nothing is evaluated until a query is sent; the
  // screen never shows a seeded verdict.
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

/** jsdom has no matchMedia; this one says the viewport is narrower than the rail's drawer rule. */
function narrow() {
  vi.stubGlobal("matchMedia", (query: string) => ({ matches: false, media: query, onchange: null, addListener: () => {}, removeListener: () => {},
    addEventListener: () => {}, removeEventListener: () => {}, dispatchEvent: () => false }));
}
afterEach(() => vi.unstubAllGlobals());

describe("the UI 2.0 shell navigation", () => {
  it.each(["", "/devices/synthetic-device"])("exposes exactly one content landmark at %s", pathname => {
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

  it("renders the nine entries of the one navigation model in order, Administration last", () => {
    render(<App />);
    const rail = screen.getByRole("navigation", { name: "Primary" });
    // PO 2026-11-13 amendment: Reports moved below Operations; Policy and changes before Compliance and security.
    expect(NAV_ENTRIES.map((e) => e.label)).toEqual(["Overview", "Devices", "Policy and changes", "Compliance and security", "Backups", "Operations", "Reports", "Tools", "Administration"]);
    for (const entry of NAV_ENTRIES) expect(within(rail).getByText(entry.label)).toBeInTheDocument();
    // The groups are an accordion (PO 2026-11-14): a group's pages are listed in place once its header opens it. The wide sidebar has no drawer.
    fireEvent.click(within(rail).getByRole("button", { name: "Tools" }));
    for (const label of ["Packet analysis", "Data sanitizer", "Diagnostics"]) expect(within(rail).getByRole("link", { name: label })).toBeInTheDocument();
    fireEvent.click(within(rail).getByRole("button", { name: "Policy and changes" }));
    expect(within(rail).getByRole("link", { name: "Rule object usage" })).toBeInTheDocument();
    expect(within(rail).queryByRole("link", { name: "Diagnostics" })).toBeNull();
    expect(within(rail).queryByText("Device registry")).toBeNull();
    expect(screen.queryByRole("button", { name: "Open navigation" })).toBeNull();
  });

  it("opens the drawer only below the width rule, with every entry of the same model, and closes it again", () => {
    narrow();
    render(<App />);
    const rail = document.querySelector<HTMLElement>("[data-shell-rail]")!;
    expect(within(rail).getByRole("img", { name: "Overwatch" })).toHaveAttribute("data-brand", "mark");
    fireEvent.click(within(rail).getByRole("button", { name: "Open navigation" }));

    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    // One group open at a time: open each in turn and collect the links the drawer shows.
    const seen = new Map<string, string | null>();
    const collect = () => within(drawer).getAllByRole("link").forEach((a) => seen.set(a.textContent ?? "", a.getAttribute("href")));
    collect();
    for (const entry of NAV_ENTRIES.filter((e) => e.kind === "group")) {
      fireEvent.click(within(drawer).getByRole("button", { name: entry.label }));
      collect();
    }
    // The Delivery plan is an engineering surface: a session without the Engineering plane does not list it.
    const listed = NAV_LEAVES.filter((l) => !l.engineeringOnly);
    expect(listed.map((l) => [l.label, seen.get(l.label)])).toEqual(listed.map((l) => [l.label, l.href]));
    fireEvent.click(within(drawer).getByRole("button", { name: "Close navigation" }));
    expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
  });

  it("lists no entry the shell cannot serve: nothing in the drawer is disabled or a placeholder (D-NAV6b)", () => {
    narrow();
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    expect(drawer.querySelector("[aria-disabled]")).toBeNull();
    expect(within(drawer).queryByText("Discovery")).toBeNull();
  });
});

describe("the six product screens", () => {
  it("each renders its own empty state, with no evidence invented", async () => {
    // Every screen's own subtitle or panel text says the state is empty
    // (a zero count or an explicit "nothing yet"/"no device" statement);
    // none of them ever shows a plausible-looking populated card. Screens are
    // lazy chunks, so each is awaited.
    for (const [id, marker] of Object.entries(PRODUCT_MARKERS)) {
      const { unmount } = render(<App search={`?screen=${id}`} />);
      expect(await screen.findByText(marker)).toBeInTheDocument();
      unmount();
    }
  });

  // Overview and Operations count from the store since 2026-09-22 (PO: "0 devices enrolled" was a constant
  // over a fleet of 103); without a store they say the read failed, never 0. Compliance still renders zeros.
  it("writes UNKNOWN on a metric card whose figure was not read, never 0 or a placeholder dash", async () => {
    for (const id of ["compliance"]) {
      const { unmount } = render(<App search={`?screen=${id}`} />);
      expect((await screen.findAllByText("UNKNOWN")).length).toBeGreaterThan(0);
      expect(screen.queryByText("0%")).toBeNull();
      unmount();
    }
  });

  // Old addresses keep working (UI review 2026-11-05): each lands on its new home, its own parameters kept.
  it.each([
    ["?screen=path_analysis", "trace", "No path evaluated yet"],
    ["?screen=operations&tab=changes", "changes", "Who changed what, and when"],
    ["?screen=operations&tab=diagnostics", "diagnostics", "Run an approved read-only diagnostic"],
    ["?screen=administration&tab=job-logs", "operations", "All jobs"],
    // PO 2026-11-13 amendment: Scheduled jobs and Platform status are Administration pages, from every address they had.
    ["?screen=administration&tab=platform&section=scheduled-jobs", "administration", "The scheduled jobs list is unavailable"],
    ["?screen=operations&tab=schedules", "administration", "The scheduled jobs list is unavailable"],
    ["?screen=operations&tab=platform-status", "administration", "Overwatch itself: what the evidence takes"],
    ["?screen=administration&tab=system", "administration", "Overwatch itself: what the evidence takes"],
  ])("lands %s on its new screen", async (search, screenId, marker) => {
    const { unmount } = render(<App search={search} />);
    expect(await screen.findByText(new RegExp(marker))).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("screen")).toBe(screenId);
    unmount();
    window.history.replaceState(null, "", "/");
  });

  it("defaults to the Overview screen when no screen is named", async () => {
    render(<App search="" />);
    expect(await screen.findByText("Reading the fleet…")).toBeInTheDocument();
  });
});

describe("the design preview", () => {
  it("renders the populated target screen only behind an explicit flag, for every screen", async () => {
    for (const [id, marker] of Object.entries(PREVIEW_MARKERS)) {
      const { unmount } = render(<App search={`?preview=${id}`} />);
      expect(await screen.findByText(marker)).toBeInTheDocument();
      unmount();
    }
  });

  it("keeps the old ?preview=path_analysis address: it previews Trace", () => {
    const { unmount } = render(<App search="?preview=path_analysis" />);
    expect(screen.getByText(PREVIEW_MARKERS.trace)).toBeInTheDocument();
    unmount();
    window.history.replaceState(null, "", "/");
  });

  it("always says a preview is synthetic", () => {
    for (const id of Object.keys(PREVIEW_MARKERS)) {
      const { unmount } = render(<App search={`?preview=${id}`} />);
      expect(screen.getByText("DESIGN PREVIEW")).toBeInTheDocument();
      expect(screen.getByText(/No device has been contacted/)).toBeInTheDocument();
      unmount();
    }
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
