import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DRAWER_BELOW_PX,
  EXPANDED_BY_DEFAULT_PX,
  FOLDED_PX,
  NavigationRail,
  SIDEBAR_PX,
} from "../src/app-shell/NavigationRail";
import { LAST_USED_MODULE_KEY } from "../src/app-shell/lastModule";
import { MODULE_RAILS } from "../src/app-shell/navModel";
import { writeUrlParams } from "../src/app-shell/urlParams";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import type { ScreenId } from "../src/contracts/screens";

const FOLD_KEY = "nx.rail.collapsed";

const aiviewSession: SessionInfo = {
  displayName: "aiview",
  roleTokens: [],
  entitledModules: ["inventory", "policy", "operations", "recovery"],
  canReadReports: true,
  canReadAdministration: false,
  canViewEngineeringSurfaces: true,
  permissions: ["Devices", "Config", "Compliance", "Policy", "PacketAnalysis", "Engineering"],
  onSignOut: () => {},
};

const policySession: SessionInfo = {
  displayName: "Synthetic policy user",
  roleTokens: [],
  entitledModules: ["policy"],
  canReadReports: true,
  canReadAdministration: false,
  canViewEngineeringSurfaces: false,
  permissions: ["Policy"],
  onSignOut: () => {},
};

const rail = (active: ScreenId, session: SessionInfo | null = null, search = `?screen=${active}`) => {
  window.history.replaceState(null, "", `/${search}`);
  return render(
    <SessionContext.Provider value={session}>
      <NavigationRail active={active} />
    </SessionContext.Provider>,
  );
};

const stubFetch = () => vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 200 })));
const shellRail = () => document.querySelector<HTMLElement>("[data-shell-rail]")!;
const nav = () => screen.getByRole("navigation", { name: "Primary" });
const current = (root: HTMLElement = nav()) => root.querySelectorAll('[aria-current="page"]');

function viewport(width: number) {
  vi.stubGlobal("matchMedia", (query: string) => {
    const min = Number(/min-width:\s*(\d+)px/.exec(query)?.[1] ?? 0);
    return {
      matches: width >= min,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    };
  });
}

beforeEach(() => stubFetch());
afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.removeItem(FOLD_KEY);
  window.localStorage.removeItem(LAST_USED_MODULE_KEY);
  window.history.replaceState(null, "", "/");
});

describe("the 232 px modular sidebar (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §3.2 & UI_DESIGN_LANGUAGE_V2.md §3)", () => {
  it("renders a 232 px expanded rail with ModuleSwitcher in the header, Home, flat active-module rail, Reports, and Administration last", () => {
    expect(SIDEBAR_PX).toBe(232);
    expect(FOLDED_PX).toBe(56);
    expect(EXPANDED_BY_DEFAULT_PX).toBe(1366);
    expect(DRAWER_BELOW_PX).toBe(1100);

    rail("policy", aiviewSession);
    expect(nav()).toHaveAttribute("data-nav-layout", "expanded");
    expect(shellRail()).toHaveStyle({ width: "232px", position: "sticky", top: "0px" });

    // Module switcher sits in the rail header outside the primary nav list
    const switcher = screen.getByTestId("module-switcher");
    expect(shellRail()).toContainElement(switcher);
    expect(nav()).not.toContainElement(switcher);
    expect(switcher).toHaveTextContent("Policy Manager");

    // Flat 6-item Policy Manager rail with zero nested accordions
    const moduleList = within(nav()).getByRole("list", { name: "Policy Manager navigation" });
    expect(within(moduleList).queryAllByRole("button")).toHaveLength(0);
    expect(within(moduleList).getAllByRole("link").map((a) => a.textContent)).toEqual(
      MODULE_RAILS.policy.map((i) => i.label),
    );

    const text = nav().textContent ?? "";
    for (const word of ["SEE", "VERIFY", "TRACE", "RECOVER", "OPERATE"]) {
      expect(text).not.toContain(word);
    }
    expect(text.trim().endsWith("Administration")).toBe(true);
    expect(screen.queryByRole("button", { name: "Open navigation" })).toBeNull();
  });

  it("lists strictly the session's entitled_modules in ModuleSwitcher, omitting unentitled modules and reserved Change, and persists nx.module.last on switch", () => {
    const twoModules: SessionInfo = {
      ...policySession,
      entitledModules: ["recovery", "inventory"],
    };
    rail("overview", twoModules);

    const switcher = screen.getByTestId("module-switcher");
    fireEvent.click(switcher);
    const menu = screen.getByRole("menu", { name: "Overwatch modules" });
    const items = within(menu).getAllByRole("menuitem");
    expect(items.map((i) => i.textContent)).toEqual(["Inventory", "Recovery"]);
    expect(within(menu).queryByText(/Policy Manager|Operations|Change/)).toBeNull();

    fireEvent.click(within(menu).getByRole("menuitem", { name: "Recovery" }));
    expect(window.localStorage.getItem(LAST_USED_MODULE_KEY)).toBe("recovery");
    expect(window.location.pathname).toBe("/m/recovery/fleet");
    expect(window.location.search).toBe("");
  });

  it("hides ModuleSwitcher and business module rails when entitled_modules is empty, and hides Reports when canReadReports is false", () => {
    const shellOnly: SessionInfo = {
      displayName: "Shell only",
      roleTokens: [],
      entitledModules: [],
      canReadReports: false,
      canReadAdministration: false,
      canViewEngineeringSurfaces: false,
      permissions: [],
      onSignOut: () => {},
    };
    rail("overview", shellOnly);
    expect(screen.queryByTestId("module-switcher")).toBeNull();
    expect(within(nav()).queryByRole("link", { name: "Reports" })).toBeNull();
    expect(within(nav()).getByRole("link", { name: "Home" })).toHaveAttribute("aria-current", "page");
    expect(within(nav()).getByRole("button", { name: "Administration" })).toBeInTheDocument();
  });

  it.each<[ScreenId, string, string]>([
    ["overview", "?screen=overview", "Home"],
    ["reports", "?screen=reports", "Reports"],
    ["inventory", "?screen=inventory", "Devices"],
    ["inventory", "?screen=inventory&view=lifecycle", "Lifecycle and security"],
    ["inventory", "?screen=inventory&view=labels", "Labels"],
    ["compliance", "?screen=compliance", "Compliance"],
    ["policy", "?screen=policy", "Policy"],
    ["trace", "?screen=trace&mode=lookup", "Trace"],
    ["changes", "?screen=changes", "Changes and install"],
    ["operations", "?screen=operations&tab=policy-install", "Changes and install"],
    ["rule_usage", "?screen=rule_usage", "Rule object usage"],
    ["rule_activity", "?screen=rule_activity", "Rule activity"],
    ["zone_matrix", "?screen=zone_matrix", "Zone matrix"],
    ["cutover", "?screen=cutover", "Cutover impact"],
    ["backups", "?screen=backups", "Backup fleet"],
    ["backups", "?screen=backups&section=deviations", "Deviations and anomalies"],
    ["backups", "?screen=backups&section=retention", "Retention and quotas"],
    ["backups", "?screen=backups&section=jobs", "Recovery and jobs"],
    ["operations", "?screen=operations", "HA and failover"],
    ["operations", "?screen=operations&tab=jobs", "Jobs"],
    ["operations", "?screen=operations&tab=health", "Device health"],
    ["operations", "?screen=operations&tab=routes", "Automation and routes"],
    ["operations", "?screen=operations&tab=script-execution", "Automation and routes"],
    ["diagnostics", "?screen=diagnostics", "Diagnostics and support"],
    ["support_bundles", "?screen=support_bundles", "Diagnostics and support"],
    ["packet_analysis", "?screen=packet_analysis", "Forensic tools"],
    ["sanitizer", "?screen=sanitizer", "Forensic tools"],
    ["administration", "?screen=administration", "Device registry"],
    ["administration", "?screen=administration&tab=scheduled-jobs", "Collection and intake"],
    ["operations", "?screen=operations&tab=event-trigger", "Collection and intake"],
    ["administration", "?screen=administration&tab=access&section=ldap-settings", "Access and identity"],
    ["administration", "?screen=administration&tab=platform", "Notifications and logging"],
    ["administration", "?screen=administration&tab=platform-status", "Platform status"],
    ["administration", "?screen=administration&tab=audit", "Audit log"],
  ])("lights exactly one rail entry for %s %s: %s", (screenId, search, label) => {
    rail(screenId, null, search);
    const lit = current();
    expect(lit).toHaveLength(1);
    expect(lit[0].tagName).toBe("A");
    expect(lit[0]).toHaveTextContent(label);
  });

  it("splits Administration into Fleet setup and Platform and access, locking restricted pages and omitting Delivery plan without canViewEngineeringSurfaces", () => {
    const view = rail("administration", policySession, "?screen=administration&tab=product");
    // Delivery plan omitted for customer session; falls back to lighting Device registry
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Device registry");
    expect(within(nav()).queryByText("Delivery plan")).toBeNull();

    const fleetSetup = within(nav()).getByRole("list", { name: "Fleet setup" });
    expect(within(fleetSetup).getAllByRole("link").map((a) => [a.textContent, a.getAttribute("data-locked")])).toEqual([
      ["Device registry", null],
      ["Collection and intake", null],
    ]);

    const platformAccess = within(nav()).getByRole("list", { name: "Platform and access" });
    expect(within(platformAccess).getAllByRole("link").map((a) => [a.textContent, a.getAttribute("data-locked")])).toEqual([
      ["Access and identity", "true"],
      ["Notifications and logging", "true"],
      ["Platform status", null],
      ["Audit log", "true"],
    ]);
    expect(within(platformAccess).getAllByRole("link")[0].querySelector("[data-nav-lock]")).toHaveAttribute(
      "title",
      "Restricted for this account",
    );
    view.unmount();

    // With canViewEngineeringSurfaces: true (aiview), Delivery plan is rendered and lit
    rail("administration", aiviewSession, "?screen=administration&tab=product");
    expect(current()).toHaveLength(1);
    expect(current()[0]).toHaveTextContent("Delivery plan");
  });

  it("locks nothing in Administration when canReadAdministration is true", () => {
    rail("administration", { ...policySession, canReadAdministration: true });
    expect(nav().querySelectorAll("[data-locked]")).toHaveLength(0);
    expect(current()[0]).toHaveTextContent("Device registry");
  });

  it("follows in-page tab switches and browser popstate", () => {
    rail("operations", aiviewSession);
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

  it("never lets a long label squeeze an icon: every icon keeps 20 px width and flexShrink 0", () => {
    rail("policy", aiviewSession);
    const icons = [...nav().querySelectorAll("li > a > svg, button > svg")].filter(
      (svg) => svg.getAttribute("width") === "20",
    );
    expect(icons.length).toBeGreaterThanOrEqual(7);
    for (const svg of icons) {
      expect((svg as SVGElement).style.flexShrink).toBe("0");
    }
  });
});

describe("the folded 56 px rail (< 1366 px Option C) and < 1100 px drawer", () => {
  it("collapses to 56 px icons, keeps ModuleSwitcher and flat module links reachable by aria-label, and opens two-section Administration flyout", () => {
    viewport(1680);
    rail("inventory", aiviewSession);
    const toggle = within(shellRail()).getByRole("button", { name: "Collapse menu" });
    fireEvent.click(toggle);

    expect(nav()).toHaveAttribute("data-nav-layout", "folded");
    expect(shellRail()).toHaveStyle({ width: "56px" });
    expect(within(nav()).queryByText("Devices")).toBeNull();
    expect(within(nav()).getByRole("link", { name: "Devices" })).toHaveAttribute("aria-current", "page");
    expect(within(nav()).getAllByRole("link").map((a) => a.getAttribute("aria-label"))).toEqual([
      "Home",
      "Devices",
      "Lifecycle and security",
      "Compliance",
      "Labels",
      "Reports",
    ]);

    // Folded ModuleSwitcher opens the entitled modules menu
    fireEvent.click(screen.getByTestId("module-switcher"));
    expect(
      within(screen.getByRole("menu", { name: "Overwatch modules" })).getAllByRole("menuitem").map((i) => i.textContent),
    ).toEqual(["Inventory", "Policy Manager", "Operations", "Recovery"]);
    fireEvent.keyDown(screen.getByRole("menu", { name: "Overwatch modules" }), { key: "Escape" });

    // Folded Administration icon opens the two-section menu
    fireEvent.click(within(nav()).getByRole("button", { name: "Administration" }));
    const adminMenu = screen.getByRole("menu", { name: "Administration" });
    expect(within(adminMenu).getByText("Fleet setup")).toBeInTheDocument();
    expect(within(adminMenu).getByText("Platform and access")).toBeInTheDocument();
    expect(within(adminMenu).getByRole("menuitem", { name: "Delivery plan" })).toBeInTheDocument();
  });

  it("pins the fold at 1366 px (Option C): 1366 and 1440 start expanded, 1365 folded, remembered choice overrides, and every link/button keeps an aria-label", () => {
    expect(EXPANDED_BY_DEFAULT_PX).toBe(1366);
    for (const [width, layout] of [[1365, "folded"], [1366, "expanded"], [1440, "expanded"]] as const) {
      window.localStorage.removeItem(FOLD_KEY);
      viewport(width);
      const view = rail("policy", aiviewSession);
      expect(nav()).toHaveAttribute("data-nav-layout", layout);
      const unnamed = Array.from(nav().querySelectorAll("a, button")).filter((el) => !el.getAttribute("aria-label")?.trim());
      expect(unnamed).toHaveLength(0);
      view.unmount();
    }

    // Remembered viewer fold choice overrides default
    viewport(1440);
    const first = rail("overview", aiviewSession);
    fireEvent.click(within(shellRail()).getByRole("button", { name: "Collapse menu" }));
    expect(window.localStorage.getItem(FOLD_KEY)).toBe("1");
    first.unmount();
    rail("overview", aiviewSession);
    expect(nav()).toHaveAttribute("data-nav-layout", "folded");
  });

  it(`shrinks to 56 px strip below ${DRAWER_BELOW_PX} px and opens the 300 px drawer with ModuleSwitcher and two-section Administration`, () => {
    viewport(DRAWER_BELOW_PX - 1);
    rail("backups", aiviewSession);
    expect(nav()).toHaveAttribute("data-nav-layout", "narrow");
    expect(shellRail()).toHaveStyle({ width: "56px" });
    expect(within(nav()).queryByRole("button", { name: /menu$/ })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    const drawer = screen.getByRole("navigation", { name: "Primary navigation drawer" });
    expect(current(drawer)).toHaveLength(1);
    expect(current(drawer)[0]).toHaveTextContent("Backup fleet");
    fireEvent.click(within(drawer).getByRole("button", { name: "Administration" }));
    expect(within(drawer).getByText("Fleet setup")).toBeInTheDocument();
    expect(within(drawer).getByText("Platform and access")).toBeInTheDocument();
  });
});

describe("brand, search, and footer invariants", () => {
  const SEARCH = "Search devices, settings and evidence";
  const brands = (root: ParentNode = document) =>
    [...root.querySelectorAll("[data-brand]")].map((el) => el.getAttribute("data-brand"));

  it("shows wordmark when expanded, mark when folded, and never prints SX", () => {
    viewport(1440);
    rail("overview", aiviewSession);
    expect(brands()).toEqual(["wordmark"]);
    expect(screen.queryByText("SX")).toBeNull();
    fireEvent.click(within(shellRail()).getByRole("button", { name: "Collapse menu" }));
    expect(brands()).toEqual(["mark"]);
  });

  it("keeps GlobalSearch inline when expanded and in a flyout popover when folded, with a single health indicator", () => {
    viewport(1440);
    const expanded = rail("overview", aiviewSession);
    expect(shellRail()).toContainElement(screen.getByRole("textbox", { name: SEARCH }));
    expanded.unmount();

    viewport(1000);
    rail("overview", aiviewSession);
    expect(screen.queryByRole("textbox", { name: SEARCH })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(screen.getByRole("textbox", { name: SEARCH })).toBeInTheDocument();
    expect(document.querySelectorAll("[data-rail-footer]")).toHaveLength(1);
  });
});
