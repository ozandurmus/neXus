import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { GlobalSearch } from "../src/app-shell/GlobalSearch";
import { NAV_LEAVES } from "../src/app-shell/navModel";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

afterEach(() => vi.unstubAllGlobals());

const response = {
  devices: [{ device_id: "opaque-001", name: "FW-TANGO-04", serial: "SN-ABC123",
    model: "Model A", software_version: "1", cluster: "CLS-ROMEO-01", management_address: "192.0.2.10",
    vendor: "check_point", href: "?screen=inventory&device_id=opaque-001" }],
  settings: [{ device: "FW-TANGO-04", cluster: "CLS-ROMEO-01", section: "DNS", setting: "Primary DNS",
    value_excerpt: "192.0.2.53", href: "?screen=configuration&device_id=opaque-001" }],
  evidence: [{ kind: "job", label: "job-123", detail: "collection failed", href: "?screen=operations&tab=jobs&q=job-123" }],
};

function api(status = 200) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input);
    calls.push(path);
    if (path === "/devices") return new Response(JSON.stringify({ devices: [{ device_id: "opaque-001", hostname: "FW-TANGO-04" }] }));
    return new Response(JSON.stringify(status === 200 ? response : { error: "ACTION_REFUSED" }), { status });
  }));
  return calls;
}

it("debounces and groups devices, settings, and evidence with their target links", async () => {
  const calls = api();
  render(<GlobalSearch />);
  const input = screen.getByRole("textbox", { name: "Search devices, settings and evidence" });
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: "FW" } });
  expect(calls.some(c => c.startsWith("/api/v2/search"))).toBe(false);
  await waitFor(() => expect(calls).toContain("/api/v2/search?q=FW&limit=20"));
  await waitFor(() => expect(screen.getByText("Settings")).toBeInTheDocument());
  expect(screen.getByText("Evidence")).toBeInTheDocument();
  expect(screen.getByText("Devices")).toBeInTheDocument();
  expect(screen.getByRole("option", { name: /Primary DNS/ })).toHaveAttribute("href", "?screen=configuration&device_id=opaque-001");
  expect(screen.getByRole("option", { name: /job-123/ })).toHaveAttribute("href", "?screen=operations&tab=jobs&q=job-123");
  fireEvent.keyDown(input, { key: "ArrowDown" });
  expect(within(screen.getByRole("listbox")).getAllByRole("option").some(option => option.getAttribute("aria-selected") === "true")).toBe(true);
});

it("shows Restricted without Retry on a 403", async () => {
  api(403);
  render(<GlobalSearch />);
  const input = screen.getByRole("textbox", { name: "Search devices, settings and evidence" });
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: "FW" } });
  await waitFor(() => expect(screen.getByText("Routes, addresses and policy are not searchable for the Viewer role")).toBeInTheDocument());
  expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
});

it("offers Retry after a server error", async () => {
  const calls = api(500);
  render(<GlobalSearch />);
  const input = screen.getByRole("textbox", { name: "Search devices, settings and evidence" });
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: "FW" } });
  await waitFor(() => expect(screen.getByText("Search failed")).toBeInTheDocument());
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  await waitFor(() => expect(calls.filter(c => c.startsWith("/api/v2/search"))).toHaveLength(2));
});

it("groups IP matches with counts, route details and policy usage, then pages only Routes", async () => {
  const calls: string[] = [];
  const route = { device_id: "opaque-001", device: "FW-TANGO-04", context: "VS-ROMEO-01",
    interface: "eth0", destination: "192.0.2.0/24", next_hop: "192.0.2.1", protocol: "static",
    route_table: "VRF-ROMEO-01", default_fallback: false, href: "?screen=inventory&device_id=opaque-001&tab=routes" };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input); calls.push(path);
    if (path === "/devices") return new Response(JSON.stringify({ devices: [] }));
    return new Response(JSON.stringify(path.includes("group=routes") ? {
      devices: [], settings: [], evidence: [], counts: { routes: 2 },
      routes: [{ ...route, destination: "0.0.0.0/0", default_fallback: true }],
    } : {
      devices: [], settings: [], evidence: [], counts: { interfaces: 1, routes: 2, policy_objects: 1 },
      interfaces: [{ ...route, address: "192.0.2.10/24" }], routes: [route],
      policy_objects: [{ id: "object-1", name: "ADDR-ROMEO-01", type: "host", rule_count: 3,
        href: "?screen=policy&tab=objects&policy_id=policy-1" }],
    }));
  }));
  render(<GlobalSearch />);
  const input = screen.getByRole("textbox", { name: "Search devices, settings and evidence" });
  fireEvent.focus(input); fireEvent.change(input, { target: { value: "192.0.2.10" } });
  await waitFor(() => expect(screen.getByText("Interfaces (1)")).toBeInTheDocument());
  expect(screen.getByText("Routes (2)")).toBeInTheDocument();
  expect(screen.getByText("Policy objects (1)")).toBeInTheDocument();
  expect(screen.getByRole("option", { name: /used in 3 rules/ })).toHaveAttribute("href", "?screen=policy&tab=objects&policy_id=policy-1");
  expect(screen.getByRole("option", { name: /192.0.2.0\/24/ })).toHaveTextContent("VS-ROMEO-01 · VRF-ROMEO-01 · 192.0.2.1 · eth0 · static");
  fireEvent.click(screen.getByRole("button", { name: "Show more routes" }));
  await waitFor(() => expect(calls).toContain("/api/v2/search?q=192.0.2.10&limit=20&group=routes&offset=1"));
  await waitFor(() => expect(screen.getByRole("option", { name: /Default route fallback/ })).toBeInTheDocument());
  expect(screen.queryByRole("button", { name: "Show more routes" })).toBeNull();
  expect(screen.getByText("Interfaces (1)")).toBeInTheDocument();
});

// ---- Screens from the nav model (FABLE_SHELL_REDESIGN_2026_12_05 finding 9) ----
const SEARCH_LABEL = "Search devices, settings and evidence";
const grants = (over: Partial<SessionInfo> = {}): SessionInfo =>
  ({ displayName: "aiview", roleTokens: [], permissions: [], canReadAdministration: true, onSignOut: () => {}, ...over });

function searchFor(term: string, session: SessionInfo | null = null) {
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    if (String(input) === "/devices") return new Response(JSON.stringify({ devices: [
      { device_id: "opaque-001", hostname: "FW-TANGO-04" }, { device_id: "opaque-002", hostname: "FW-JULIET-06" }] }));
    return new Response(JSON.stringify({ devices: [], settings: [], evidence: [] }));
  }));
  render(<SessionContext.Provider value={session}><GlobalSearch /></SessionContext.Provider>);
  const input = screen.getByRole("textbox", { name: SEARCH_LABEL });
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: term } });
  return input;
}
const option = (name: string | RegExp) => screen.queryByRole("option", { name });

it("finds a menu page by name and opens its nav address", async () => {
  for (const [term, label, href, sub] of [
    ["zone", "Zone matrix", "?screen=zone_matrix", "Policy Manager"],
    ["event", "Event trigger", "?screen=operations&tab=event-trigger", "Administration"],
    ["audit", "Audit log", "?screen=administration&tab=audit", "Administration"],
  ]) {
    searchFor(term);
    const row = await screen.findByRole("option", { name: new RegExp(label) });
    expect(row).toHaveAttribute("href", href);
    expect(row).toHaveTextContent(sub);
    expect(screen.getByText("Screens")).toBeInTheDocument();
    cleanup(); vi.unstubAllGlobals();
  }
});

it("lists a top-level link with the sub 'Screen'", async () => {
  searchFor("home");
  expect(await screen.findByRole("option", { name: /Home/ })).toHaveTextContent("Screen");
});

it("hides a page whose plane the session lacks, keeps pages without a plane, and lists everything without a plane list", async () => {
  const restricted = grants({ permissions: ["Devices"] });
  for (const [term, shown, hidden] of [
    ["policy", ["Policy installation"], [/^Policy(?! installation)/]],
    ["zone", [], [/Zone matrix/]],
    ["rule object", [], [/Rule object usage/]],
    ["cutover", [], [/Cutover impact/]],
    ["trace", ["Trace"], []],
    ["changes", ["Changes"], []],
  ] as const) {
    searchFor(term, restricted);
    await screen.findByRole("listbox");
    await screen.findByText(/FW-|No matches|Screens|Devices/);
    for (const l of shown) expect(option(new RegExp(l)), l).not.toBeNull();
    for (const h of hidden) expect(option(h), String(h)).toBeNull();
    cleanup(); vi.unstubAllGlobals();
  }
  for (const session of [null, grants({ permissions: [] })]) {
    for (const [term, label, href] of [["zone", /Zone matrix/, "?screen=zone_matrix"], ["rule object", /Rule object usage/, "?screen=rule_usage"],
      ["cutover", /Cutover impact/, "?screen=cutover"], ["policy", /^Policy(?! installation)/, "?screen=policy"]] as const) {
      searchFor(term, session);
      expect(await screen.findByRole("option", { name: label })).toHaveAttribute("href", href);
      cleanup(); vi.unstubAllGlobals();
    }
  }
});

it("marks a locked page, never hides it, and drops the mark with the grant", async () => {
  searchFor("audit", grants({ canReadAdministration: false }));
  const locked = await screen.findByRole("option", { name: /Audit log/ });
  expect(locked).toHaveTextContent("Administration · locked");
  expect(locked).toHaveAttribute("href", "?screen=administration&tab=audit");
  cleanup(); vi.unstubAllGlobals();
  searchFor("audit", grants({ canReadAdministration: true }));
  const open = await screen.findByRole("option", { name: /Audit log/ });
  expect(open).toHaveTextContent("Administration");
  expect(open).not.toHaveTextContent("locked");
});

it("caps screens at five, says what it hides, and still lists the devices", async () => {
  const total = NAV_LEAVES.filter(l => l.label.toLowerCase().includes("o")).length;
  expect(total).toBeGreaterThan(5);
  searchFor("o");
  await screen.findByText("Devices");
  const options = within(screen.getByRole("listbox")).getAllByRole("option");
  const screens = options.filter(o => (o.getAttribute("href") ?? "").startsWith("?screen=") && !(o.getAttribute("href") ?? "").includes("device_id"));
  expect(screens).toHaveLength(5);
  expect(screens.map(o => o.getAttribute("href"))).toEqual(NAV_LEAVES.filter(l => l.label.toLowerCase().includes("o")).slice(0, 5).map(l => l.href));
  const caption = screen.getByText(`+${total - 5} more screens, refine the search`);
  expect(caption.closest("[role=option]")).toBeNull();
  expect(caption.closest("a")).toBeNull();
  expect(options.some(o => o.getAttribute("href") === "?screen=inventory&device_id=opaque-001")).toBe(true);
});

it("never offers the Delivery plan to a session without the engineering-visibility flag", async () => {
  searchFor("Delivery plan", grants({ canViewEngineeringSurfaces: false }));
  await screen.findByRole("listbox");
  expect(within(screen.getByRole("listbox")).queryByRole("option", { name: /Delivery plan/ })).toBeNull();
  cleanup(); vi.unstubAllGlobals();
  searchFor("Delivery plan", grants({ canViewEngineeringSurfaces: true }));
  expect(await screen.findByRole("option", { name: /Delivery plan/ })).toHaveAttribute("href", "?screen=administration&tab=product");
});

it("filters screen hits strictly by entitled_modules and canReadReports when present", async () => {
  const recoveryOnly = grants({ entitledModules: ["recovery"], canReadReports: false, canViewEngineeringSurfaces: false });
  searchFor("Backups", recoveryOnly);
  expect(await screen.findByRole("option", { name: /Backups/ })).toHaveAttribute("href", "?screen=backups");
  cleanup(); vi.unstubAllGlobals();

  searchFor("Zone matrix", recoveryOnly);
  await screen.findByRole("listbox");
  expect(option(/Zone matrix/)).toBeNull();
  cleanup(); vi.unstubAllGlobals();

  searchFor("Reports", recoveryOnly);
  await screen.findByRole("listbox");
  expect(option(/^Reports/)).toBeNull();
});

it("reaches every menu page by its exact label, first among the screens", async () => {
  expect(new Set(NAV_LEAVES.map(l => l.href)).size).toBe(NAV_LEAVES.length);
  // The Delivery plan is an engineering surface: search lists it for a session with the Engineering plane only.
  for (const leaf of NAV_LEAVES.filter(l => !l.engineeringOnly)) {
    searchFor(leaf.label, grants());
    await screen.findByRole("listbox");
    const first = within(screen.getByRole("listbox")).getAllByRole("option")
      .find(o => (o.getAttribute("href") ?? "").startsWith("?screen=") && !(o.getAttribute("href") ?? "").includes("device_id"));
    expect(first?.getAttribute("href"), leaf.label).toBe(leaf.href);
    cleanup(); vi.unstubAllGlobals();
  }
});

it("a role refused the device list (403) still searches, without a device-list error (module structure step 2)", async () => {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input); calls.push(path);
    if (path === "/devices") return new Response(JSON.stringify({ error: "ACTION_REFUSED" }), { status: 403 });
    return new Response(JSON.stringify({ ...response, devices: [] }));
  }));
  render(<GlobalSearch />);
  const input = screen.getByRole("textbox", { name: "Search devices, settings and evidence" });
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: "FW" } });
  await waitFor(() => expect(calls).toContain("/api/v2/search?q=FW&limit=20"));
  await waitFor(() => expect(screen.getByText("Settings")).toBeInTheDocument());
  expect(screen.queryByText("The device list could not be read")).toBeNull();
});
