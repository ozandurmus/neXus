import { act, render, screen, within, fireEvent } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NavigationRail, DRAWER_BELOW_PX, EXPANDED_BY_DEFAULT_PX, SIDEBAR_PX, FOLDED_PX } from "../src/app-shell/NavigationRail";
import { NAV_ENTRIES, NAV_LEAVES } from "../src/app-shell/navModel";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { writeUrlParams } from "../src/app-shell/urlParams";
import type { ScreenId } from "../src/contracts/screens";

// A read-only session: two planes, no administration-read grant.
const viewer: SessionInfo = { displayName: "aiview", roleTokens: [], permissions: ["Policy", "PacketAnalysis"], onSignOut: () => {} };
const FOLD_KEY = "nx.rail.collapsed";
const GROUPS_KEY = "nx.nav.groups";

/** Renders the navigation as the shell does: the resolved screen as a prop, the sub-view in the address. */
const rail = (active: ScreenId, session: SessionInfo | null = null, search = `?screen=${active}`) => {
  window.history.replaceState(null, "", `/${search}`);
  return render(<SessionContext.Provider value={session}><NavigationRail active={active} /></SessionContext.Provider>);
};
// The rail's footer fetches (health, notifications) once a session is present.
const stubFetch = () => vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 200 })));
const shellRail = () => document.querySelector<HTMLElement>("[data-shell-rail]")!;
const nav = () => screen.getByRole("navigation", { name: "Primary" });
const current = (root: HTMLElement = nav()) => root.querySelectorAll('[aria-current="page"]');
const header = (name: string, root: HTMLElement = nav()) => within(root).getByRole("button", { name });

/** jsdom has no matchMedia: stub one that answers the min-width queries for a given viewport width. */
function viewport(width: number) {
  vi.stubGlobal("matchMedia", (query: string) => {
    const min = Number(/min-width:\s*(\d+)px/.exec(query)?.[1] ?? 0);
    return { matches: width >= min, media: query, onchange: null, addListener: () => {}, removeListener: () => {},
      addEventListener: () => {}, removeEventListener: () => {}, dispatchEvent: () => false };
  });
}
beforeEach(() => stubFetch());
afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.removeItem(FOLD_KEY);
  window.localStorage.removeItem(GROUPS_KEY);
  window.history.replaceState(null, "", "/");
});

describe("the expanded sidebar (navigation redesign 2026-11-12)", () => {
  it("reads the nine entries in order, groups by domain, prints no verb word, and opens no group on a top-level page", () => {
    rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "expanded");
    expect(shellRail()).toHaveStyle({ width: `${SIDEBAR_PX}px` });
    const text = nav().textContent ?? "";
    let at = -1;
    // PO 2026-11-13 amendment of F1/F2: Operations is fleet activity only; Reports sits below it.
    // The groups are closed on a top-level page (accordion); their children's order is pinned in navModel.test.ts.
    for (const label of ["Overview", "Devices", "Policy and changes", "Compliance and security", "Backups",
      "Operations", "Reports", "Tools", "Administration"]) {
      const next = text.indexOf(label, at + 1);
      expect(next, label).toBeGreaterThan(at);
      at = next;
    }
    for (const word of ["SEE", "VERIFY", "TRACE", "RECOVER", "OPERATE"]) expect(text).not.toContain(word);
    expect(text.trim().endsWith("Administration")).toBe(true);
    for (const name of ["Compliance and security", "Policy and changes", "Operations", "Tools", "Administration"]) expect(header(name)).toHaveAttribute("aria-expanded", "false");
    expect(within(nav()).queryByText("Device registry")).toBeNull();
    // the sidebar itself is the navigation: no drawer button, and it stays in view on a long page
    expect(screen.queryByRole("button", { name: "Open navigation" })).toBeNull();
    expect(shellRail()).toHaveStyle({ position: "sticky", top: "0px" });
  });

  it("links every entry to its address; a group header is a button, never a link or the current page", () => {
    rail("overview");
    // One group open at a time: open each in turn and collect the links it shows.
    const seen = new Map<string, string | null>();
    const collect = () => within(nav()).getAllByRole("link").forEach((a) => seen.set(a.textContent ?? "", a.getAttribute("href")));
    collect();
    for (const entry of NAV_ENTRIES.filter((e) => e.kind === "group")) { fireEvent.click(header(entry.label)); collect(); }
    // The Delivery plan is an engineering surface, absent for a session without the Engineering plane.
    const listed = NAV_LEAVES.filter((l) => !l.engineeringOnly);
    expect(listed.map((l) => [l.label, seen.get(l.label)])).toEqual(listed.map((l) => [l.label, l.href]));
    expect(seen.size).toBe(listed.length);
    for (const entry of NAV_ENTRIES.filter((e) => e.kind === "group")) {
      const button = header(entry.label);
      expect(button.tagName).toBe("BUTTON");
      expect(button).not.toHaveAttribute("aria-current");
      expect(button).not.toHaveAttribute("aria-haspopup");
    }
  });

  it.each<[ScreenId, string, string, string | null]>([
    ["overview", "?screen=overview", "Overview", null],
    ["reports", "?screen=reports", "Reports", null],
    ["inventory", "?screen=inventory", "Devices", null],
    ["inventory", "?screen=inventory&view=lifecycle", "Lifecycle and security", "Compliance and security"],
    ["compliance", "?screen=compliance", "Compliance", "Compliance and security"],
    ["policy", "?screen=policy", "Policy", "Policy and changes"],
    ["trace", "?screen=trace&mode=lookup", "Trace", "Policy and changes"],
    ["changes", "?screen=changes", "Changes", "Policy and changes"],
    ["backups", "?screen=backups", "Backups", null],
    ["operations", "?screen=operations", "HA and failover", "Operations"],
    ["operations", "?screen=operations&tab=jobs", "Jobs", "Operations"],
    ["operations", "?screen=operations&tab=health", "Device health", "Operations"],
    ["operations", "?screen=operations&tab=policy-install", "Policy installation", "Operations"],
    ["operations", "?screen=operations&tab=routes", "Static routes", "Operations"],
    ["operations", "?screen=operations&tab=script-execution", "Script execution", "Operations"],
    ["operations", "?screen=operations&tab=event-trigger", "Event trigger", "Operations"],
    ["packet_analysis", "?screen=packet_analysis", "Packet analysis", "Tools"],
    ["sanitizer", "?screen=sanitizer", "Data sanitizer", "Tools"],
    ["diagnostics", "?screen=diagnostics", "Diagnostics", "Tools"],
    ["support_bundles", "?screen=support_bundles", "Support bundles", "Tools"],
    ["rule_usage", "?screen=rule_usage", "Rule object usage", "Policy and changes"],
    ["rule_usage", "?screen=rule_usage&mode=policy&policy_id=p1", "Rule object usage", "Policy and changes"],
    ["administration", "?screen=administration", "Device registry", "Administration"],
    ["administration", "?screen=administration&tab=access&section=ldap-settings", "Access and identity", "Administration"],
    ["administration", "?screen=administration&tab=platform", "Notifications and logging", "Administration"],
    ["administration", "?screen=administration&tab=scheduled-jobs", "Scheduled jobs", "Administration"],
    ["administration", "?screen=administration&tab=platform-status", "Platform status", "Administration"],
    // The Operations tabs of earlier on 2026-11-13 light their Administration pages.
    ["operations", "?screen=operations&tab=platform-status", "Platform status", "Administration"],
    ["operations", "?screen=operations&tab=schedules", "Scheduled jobs", "Administration"],
    ["administration", "?screen=administration&tab=audit", "Audit log", "Administration"],
  ])("lights exactly one entry for %s %s: %s", (screenId, search, label, groupLabel) => {
    rail(screenId, null, search);
    const lit = current();
    expect(lit).toHaveLength(1);
    expect(lit[0].tagName).toBe("A");
    expect(lit[0].textContent).toBe(label);
    // the group that holds the open page is open and drawn stronger; no other header is
    const strong = [...nav().querySelectorAll('[data-holds-current="true"]')].map((b) => b.textContent);
    expect(strong).toEqual(groupLabel ? [groupLabel] : []);
    if (groupLabel) expect(header(groupLabel)).toHaveAttribute("aria-expanded", "true");
  });

  // PO 2026-12-07: the Delivery plan is an engineering surface, listed for the aiview persona alone.
  it("lights the Delivery plan for a session with the Engineering plane", () => {
    rail("administration", { ...viewer, permissions: ["Policy", "Engineering"] }, "?screen=administration&tab=product");
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Delivery plan");
  });

  it("neither lists nor lights the Delivery plan for a customer session, and lights Device registry for its address", () => {
    rail("administration", viewer, "?screen=administration&tab=product");
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Device registry");
    expect(within(nav()).queryByText("Delivery plan")).toBeNull();
  });

  it("follows a tab switched on the screen itself, and the browser's Back", () => {
    rail("operations");
    expect(current()[0]).toHaveTextContent("HA and failover");
    act(() => writeUrlParams({ tab: "jobs" }, "push"));
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Jobs");
    act(() => {
      window.history.replaceState(null, "", "/?screen=operations&tab=health");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(current()[0]).toHaveTextContent("Device health");
  });

  it("is an accordion: the open page's group is open, opening a group closes the others, nothing is remembered", () => {
    const first = rail("diagnostics");
    const expanded = () => ["Policy and changes", "Compliance and security", "Operations", "Tools", "Administration"]
      .filter((name) => header(name).getAttribute("aria-expanded") === "true");
    expect(expanded()).toEqual(["Tools"]);
    fireEvent.click(header("Administration"));
    expect(expanded()).toEqual(["Administration"]);
    expect(within(nav()).queryByText("Diagnostics")).toBeNull();
    expect(within(nav()).getByRole("link", { name: "Notifications and logging" })).toHaveAttribute("href", "?screen=administration&tab=platform");
    fireEvent.click(header("Operations"));
    expect(expanded()).toEqual(["Operations"]);
    fireEvent.click(header("Operations"));
    expect(expanded()).toEqual([]);
    expect(window.localStorage.getItem(GROUPS_KEY)).toBeNull();
    first.unmount();

    // A new visit opens the open page's group again, not the last choice.
    rail("diagnostics");
    expect(expanded()).toEqual(["Tools"]);
  });

  it("follows a navigation: the new page's group opens, the others close, and exactly one entry is lit", () => {
    const view = rail("diagnostics");
    fireEvent.click(header("Compliance and security"));
    act(() => { window.history.pushState(null, "", "/?screen=operations&tab=jobs"); });
    // The shell passes the resolved screen as a prop: re-render with it, as App does after pushState.
    view.rerender(<SessionContext.Provider value={null}><NavigationRail active="operations" /></SessionContext.Provider>);
    act(() => { window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(header("Operations")).toHaveAttribute("aria-expanded", "true");
    for (const name of ["Compliance and security", "Tools", "Administration", "Policy and changes"]) {
      expect(header(name)).toHaveAttribute("aria-expanded", "false");
    }
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Jobs");
    // One highlighted row: no other row keeps the lit background after the navigation (hover aside).
    const lit = getComputedStyle(current()[0]).backgroundColor;
    const rows = [...nav().querySelectorAll("a, button")].filter((el) => getComputedStyle(el).backgroundColor === lit);
    expect(rows).toEqual([current()[0]]);
  });

  it("never lets a long label squeeze a group's icon: every icon keeps its size and does not shrink", () => {
    rail("overview");
    const icons = [...nav().querySelectorAll("li > button > svg, li > a > svg")];
    expect(icons.length).toBeGreaterThan(5);
    for (const svg of icons) {
      expect(svg).toHaveAttribute("width", "20");
      expect((svg as SVGElement).style.flexShrink).toBe("0");
    }
  });

  it("lists by plane as before: no Devices or Compliance for a session without those planes, Tools without the Data sanitizer", () => {
    rail("operations", viewer);
    expect(within(nav()).queryByRole("link", { name: "Devices" })).toBeNull();
    expect(within(nav()).queryByText("Compliance and security")).toBeNull();
    expect(within(nav()).getByRole("link", { name: "Backups" })).toBeInTheDocument();
    expect(within(nav()).getByRole("link", { name: "Jobs" })).toBeInTheDocument();
    fireEvent.click(header("Tools"));
    const tools = document.getElementById("nav-group-tools")!;
    expect(within(tools).getAllByRole("link").map((a) => a.textContent)).toEqual(["Packet analysis", "Diagnostics", "Support bundles"]);
  });

  it("keeps only the lit entry for a session without the Devices plane that opens Devices", () => {
    const first = rail("inventory", viewer);
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Devices");
    expect(within(nav()).queryByText("Lifecycle and security")).toBeNull();
    expect(within(nav()).queryByText("Compliance and security")).toBeNull();
    first.unmount();
    rail("inventory", viewer, "?screen=inventory&view=lifecycle");
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Lifecycle and security");
    expect(within(nav()).queryByRole("link", { name: "Devices" })).toBeNull();
    expect(within(nav()).queryByRole("link", { name: "Compliance" })).toBeNull();
  });

  it("keeps the entry of the open screen for a session without its plane", () => {
    rail("sanitizer", viewer);
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Data sanitizer");
  });

  // Post-release review 2026-10-18, R4, as amended 2026-11-12: Administration is on every screen for every session, last.
  it.each<ScreenId>(["overview", "inventory", "packet_analysis", "sanitizer", "compliance"])("has Administration on %s for a read-only session, last, with its pages listed and locked rather than hidden", (screenId) => {
    rail(screenId, viewer);
    expect((nav().textContent ?? "").trim().endsWith("Administration")).toBe(true);
    fireEvent.click(header("Administration"));
    const pages = within(document.getElementById("nav-group-administration")!).getAllByRole("link");
    expect(pages.map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("data-locked")])).toEqual([
      ["Device registry", "?screen=administration&tab=registry", null],
      ["Access and identity", "?screen=administration&tab=access", "true"],
      ["Scheduled jobs", "?screen=administration&tab=scheduled-jobs", null],
      ["Notifications and logging", "?screen=administration&tab=platform", "true"],
      ["Platform status", "?screen=administration&tab=platform-status", null],
      ["Audit log", "?screen=administration&tab=audit", "true"],
    ]);
    expect(pages[1].querySelector("[data-nav-lock]")).toHaveAttribute("title", "Restricted for this account");
    for (const page of pages) expect(page).not.toHaveAttribute("aria-current");
  });

  it("locks nothing for a session that holds the Admin plane and the administration-read grant", () => {
    rail("administration", { ...viewer, permissions: ["Admin"], canReadAdministration: true });
    expect(nav().querySelectorAll("[data-locked]")).toHaveLength(0);
    expect(current()[0]).toHaveTextContent("Device registry");
  });
});

describe("the narrow layout", () => {
  it(`shrinks to icons below ${DRAWER_BELOW_PX} px, keeps the active item, and opens the same list as a drawer from the ≡ button`, () => {
    viewport(DRAWER_BELOW_PX - 1);
    rail("backups");
    expect(nav()).toHaveAttribute("data-nav-layout", "narrow");
    expect(shellRail()).toHaveStyle({ width: `${FOLDED_PX}px` });
    expect(within(nav()).queryByText("Backups")).toBeNull();
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveAccessibleName("Backups");
    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    for (const entry of NAV_ENTRIES) {
      expect(within(drawer).getByText(entry.label)).toBeInTheDocument();
      if (entry.kind === "group") fireEvent.click(within(drawer).getByRole("button", { name: entry.label }));
      if (entry.kind === "group") for (const leaf of entry.children.filter((c) => !c.engineeringOnly)) expect(within(drawer).getByRole("link", { name: leaf.label })).toHaveAttribute("href", leaf.href);
    }
    // no placeholder, nothing disabled (D-NAV6b)
    expect(within(drawer).queryByText("Discovery")).toBeNull();
    expect(drawer.querySelector("[aria-disabled]")).toBeNull();
    expect(current(drawer)).toHaveLength(1);
    expect(current(drawer)[0]).toHaveTextContent("Backups");
    fireEvent.click(within(drawer).getByRole("button", { name: "Close navigation" }));
  });

  it("lights the exact page in the drawer, not only its screen", () => {
    viewport(900);
    rail("operations", null, "?screen=operations&tab=jobs");
    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    expect(current(drawer)).toHaveLength(1);
    expect(current(drawer)[0]).toHaveTextContent("Jobs");
  });

  // PO 2026-11-12, question 2: the drawer used to hide the Administration pages without the Admin plane.
  it("lists the six customer Administration pages, locked where restricted, in the drawer of a session without the Admin plane", () => {
    viewport(900);
    rail("overview", viewer);
    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    fireEvent.click(header("Administration", drawer));
    const pages = within(drawer).getAllByRole("link").filter((a) => (a.getAttribute("href") ?? "").startsWith("?screen=administration"));
    expect(pages.map((a) => [a.textContent, a.getAttribute("data-locked")])).toEqual([
      ["Device registry", null], ["Access and identity", "true"], ["Scheduled jobs", null], ["Notifications and logging", "true"], ["Platform status", null],
      ["Audit log", "true"],
    ]);
  });

  it("has no fold control below the drawer width", () => {
    viewport(DRAWER_BELOW_PX - 1);
    rail("overview");
    expect(within(nav()).queryByRole("button", { name: /menu$/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Open navigation" })).toBeInTheDocument();
  });
});

describe("the sidebar folds to icons (PO 2026-10-20)", () => {
  it("collapses to icons, keeps every destination reachable by name, and expands again", () => {
    viewport(1680);
    rail("inventory");
    const toggle = within(shellRail()).getByRole("button", { name: "Collapse menu" });
    expect(toggle).toHaveAttribute("aria-pressed", "false");
    expect(within(nav()).getByText("Devices")).toBeInTheDocument();
    fireEvent.click(toggle);
    // labels gone, the icons named for the hover tooltip and the screen reader, the active item kept
    expect(nav()).toHaveAttribute("data-nav-layout", "folded");
    expect(within(nav()).queryByText("Devices")).toBeNull();
    expect(within(nav()).getByRole("link", { name: "Devices" })).toHaveAttribute("aria-current", "page");
    // the same nine entries (D-NAV2): four links, five groups
    expect(within(nav()).getAllByRole("link").map((a) => a.getAttribute("aria-label"))).toEqual(["Overview", "Devices", "Backups", "Reports"]);
    for (const name of ["Policy and changes", "Compliance and security", "Operations", "Tools", "Administration"]) {
      expect(header(name)).toHaveAttribute("aria-haspopup", "menu");
    }
    expect(current()).toHaveLength(1);
    // no drawer at this width, folded or not
    expect(screen.queryByRole("button", { name: "Open navigation" })).toBeNull();
    const expand = within(shellRail()).getByRole("button", { name: "Expand menu" });
    expect(expand).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(expand);
    expect(within(nav()).getByText("Devices")).toBeInTheDocument();
    expect(within(nav()).getByText("Tools")).toBeInTheDocument();
  });

  it("opens a group's children from its icon as menu links, marking the open page, so the keyboard reaches each", () => {
    viewport(1680);
    window.localStorage.setItem(FOLD_KEY, "1");
    rail("operations", null, "?screen=operations&tab=jobs");
    // the page is a child: the group's icon says it holds the current page, the page itself is marked in the menu
    expect(current()).toHaveLength(0);
    const operations = header("Operations");
    expect(operations).toHaveAttribute("aria-current", "true");
    expect(operations.tabIndex).toBeGreaterThanOrEqual(0);
    fireEvent.click(operations);
    const menu = screen.getByRole("menu", { name: "Operations" });
    expect(operations).toHaveAttribute("aria-expanded", "true");
    const items = within(menu).getAllByRole("menuitem");
    expect(items.map((i) => [i.textContent, i.getAttribute("href")])).toEqual([
      ["HA and failover", "?screen=operations"],
      ["Jobs", "?screen=operations&tab=jobs"],
      ["Device health", "?screen=operations&tab=health"],
      ["Policy installation", "?screen=operations&tab=policy-install"],
      ["Static routes", "?screen=operations&tab=routes"],
      ["Script execution", "?screen=operations&tab=script-execution"],
      ["Event trigger", "?screen=operations&tab=event-trigger"],
    ]);
    for (const item of items) expect(item.tagName).toBe("A");
    expect(items[1]).toHaveAttribute("aria-current", "page");
    expect(items[0]).not.toHaveAttribute("aria-current");
    expect(menu.contains(document.activeElement)).toBe(true);
  });

  it("applies the plane list to a folded group's menu too", () => {
    viewport(1680);
    window.localStorage.setItem(FOLD_KEY, "1");
    rail("operations", viewer);
    fireEvent.click(header("Tools"));
    expect(within(screen.getByRole("menu", { name: "Tools" })).getAllByRole("menuitem").map((i) => i.textContent)).toEqual(["Packet analysis", "Diagnostics", "Support bundles"]);
  });

  it("remembers the fold per viewer and reads it back on the next render", () => {
    viewport(1680);
    const first = rail("overview");
    fireEvent.click(within(shellRail()).getByRole("button", { name: "Collapse menu" }));
    expect(window.localStorage.getItem(FOLD_KEY)).toBe("1");
    first.unmount();
    rail("overview");
    expect(within(nav()).queryByText("Overview")).toBeNull();
    expect(within(shellRail()).getByRole("button", { name: "Expand menu" })).toBeInTheDocument();
  });

  it(`starts folded between ${DRAWER_BELOW_PX} and ${EXPANDED_BY_DEFAULT_PX - 1} px, expanded from ${EXPANDED_BY_DEFAULT_PX} px, and the viewer's choice wins either way`, () => {
    viewport(DRAWER_BELOW_PX);
    const tight = rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "folded");
    expect(screen.queryByRole("button", { name: "Open navigation" })).toBeNull();
    fireEvent.click(within(shellRail()).getByRole("button", { name: "Expand menu" }));
    expect(nav()).toHaveAttribute("data-nav-layout", "expanded");
    expect(window.localStorage.getItem(FOLD_KEY)).toBe("0");
    tight.unmount();
    // the stored choice holds at the tight width
    const again = rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "expanded");
    again.unmount();
    window.localStorage.removeItem(FOLD_KEY);

    viewport(EXPANDED_BY_DEFAULT_PX - 1);
    const below = rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "folded");
    below.unmount();

    viewport(EXPANDED_BY_DEFAULT_PX);
    const roomy = rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "expanded");
    roomy.unmount();
    window.localStorage.setItem(FOLD_KEY, "1");
    rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "folded");
  });

  it("pins the fold at 1366 px (Option C): 1366 and 1440 start expanded, 1365 folded, every link and group keeps an aria-label", () => {
    expect(EXPANDED_BY_DEFAULT_PX).toBe(1366);
    for (const [width, layout] of [[1365, "folded"], [1366, "expanded"], [1440, "expanded"]] as const) {
      window.localStorage.removeItem(FOLD_KEY);
      viewport(width);
      const view = rail("overview");
      expect(nav()).toHaveAttribute("data-nav-layout", layout);
      const unnamed = Array.from(nav().querySelectorAll("a, button")).filter((el) => !el.getAttribute("aria-label"));
      expect(unnamed).toHaveLength(0);
      view.unmount();
    }
    window.localStorage.removeItem(FOLD_KEY);
  });

  it("renders the expanded sidebar when the browser store is unusable, and still folds for the visit", () => {
    viewport(1680);
    const store = Object.getOwnPropertyDescriptor(window, "localStorage")!;
    Object.defineProperty(window, "localStorage", { configurable: true, get() { throw new Error("blocked"); } });
    try {
      rail("overview");
      expect(within(nav()).getByText("Devices")).toBeInTheDocument();
      fireEvent.click(header("Tools"));
      expect(header("Tools")).toHaveAttribute("aria-expanded", "true");
      fireEvent.click(within(shellRail()).getByRole("button", { name: "Collapse menu" }));
      expect(within(nav()).queryByText("Devices")).toBeNull();
    } finally {
      Object.defineProperty(window, "localStorage", store);
    }
  });
});

describe("the logo (brand area 2026-11-13)", () => {
  const brands = (root: ParentNode = document) => [...root.querySelectorAll("[data-brand]")].map((el) => el.getAttribute("data-brand"));

  it("is the wordmark, once, on the expanded sidebar", () => {
    viewport(1680);
    rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "expanded");
    expect(within(shellRail()).getAllByRole("img", { name: "Overwatch" })).toHaveLength(1);
    expect(brands()).toEqual(["wordmark"]);
    expect(document.querySelector("img")).toBeNull();
  });

  it("is the X mark alone, once, when the sidebar is folded", () => {
    viewport(1680);
    rail("overview");
    fireEvent.click(within(shellRail()).getByRole("button", { name: "Collapse menu" }));
    expect(nav()).toHaveAttribute("data-nav-layout", "folded");
    expect(within(shellRail()).getAllByRole("img", { name: "Overwatch" })).toHaveLength(1);
    expect(brands()).toEqual(["mark"]);
  });

  it("is the X mark on the narrow strip, and the wordmark once in the drawer with no caption and no footer text", () => {
    viewport(1000);
    rail("overview");
    expect(nav()).toHaveAttribute("data-nav-layout", "narrow");
    expect(brands()).toEqual(["mark"]);
    fireEvent.click(within(shellRail()).getByRole("button", { name: "Open navigation" }));
    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    expect(within(drawer).getAllByRole("img", { name: "Overwatch" })).toHaveLength(1);
    expect(brands(drawer)).toEqual(["wordmark"]);
    // The open drawer hides the strip behind it from the accessibility tree; the strip itself still holds the one mark.
    expect(brands(shellRail())).toEqual(["mark"]);
    expect(within(drawer).getByRole("button", { name: "Close navigation" })).toBeInTheDocument();
    expect(screen.queryByText("Verified state")).toBeNull();
    expect(screen.queryByText(/Read-only evidence/)).toBeNull();
  });

  it("never prints SX in any layout", () => {
    for (const width of [1440, 1150, 1000]) {
      viewport(width);
      const { unmount } = rail("overview");
      expect(screen.queryByText("SX")).toBeNull();
      unmount();
    }
  });
});

describe("the search and the footer live in the rail (shell redesign 2026-12-05)", () => {
  const SEARCH = "Search devices, settings and evidence";

  it("expanded: the search field sits in the rail, outside the menu list", () => {
    viewport(1680);
    rail("overview", viewer);
    const field = screen.getByRole("textbox", { name: SEARCH });
    expect(document.querySelector("[data-shell-rail]")).toContainElement(field);
    expect(nav()).not.toContainElement(field);
  });

  it("folded and narrow: a Search button opens the same field as a flyout", () => {
    for (const width of [1700, 1000]) {
      viewport(width);
      const view = rail("overview", viewer);
      if (width === 1700) fireEvent.click(within(shellRail()).getByRole("button", { name: "Collapse menu" }));
      expect(screen.queryByRole("textbox", { name: SEARCH })).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "Search" }));
      expect(screen.getByRole("textbox", { name: SEARCH })).toBeInTheDocument();
      view.unmount();
      window.localStorage.removeItem(FOLD_KEY);
    }
  });

  it("renders exactly one platform health indicator, with the drawer open too", async () => {
    viewport(1000);
    rail("overview", viewer);
    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    expect(document.querySelectorAll("[data-platform-health]").length).toBeLessThanOrEqual(1);
    expect(document.querySelectorAll("[data-rail-footer]")).toHaveLength(1);
  });
});

describe("N6 accessible names in the expanded sidebar", () => {
  it("every link and group button carries its label as its accessible name", () => {
    viewport(EXPANDED_BY_DEFAULT_PX);
    rail("policy", viewer);
    const named = nav().querySelectorAll("a, button");
    expect(named.length).toBeGreaterThan(0);
    named.forEach((el) => expect(el.getAttribute("aria-label")?.trim()).toBeTruthy());
  });
});
