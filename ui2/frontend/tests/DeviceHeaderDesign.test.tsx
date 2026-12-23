import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme, m3 } from "../src/theme/m3Theme";
import { DeviceInventoryPanels, ClusterDetailPanels, ClusterLogsPanel, HeaderReadAges, headerConfigRead, configurationNotApplicable, identityBadge, IDENTITY_VERIFIED_BASIS, oldestRead, platformPillLabel, policyLink } from "../src/product-modules/inventory/InventoryPanels";
import { DeviceConfigurationDetail, identityTiles } from "../src/product-modules/inventory/ConfigurationDetail";
import { identitySummaryLine } from "../src/product-modules/inventory/PlatformIdentity";
import type { DeviceSummary, IdentityCheckView } from "../src/auth/adminApi";
import { registerClusterFailoverPanel } from "../src/shared-domain/moduleSlots";
import { CpFailoverPanel as RegisteredCpFailoverPanel } from "../src/product-modules/operations/CpFailoverPanel";
registerClusterFailoverPanel(RegisteredCpFailoverPanel);

/**
 * The device header (UI review 2026-10-18, F-9) and the identity badge (PO decision 2026-10-18). Synthetic ids and
 * documentation addresses only.
 */
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
const H = 3_600_000;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
afterEach(() => {
  vi.unstubAllGlobals();
  try { window.localStorage.clear(); } catch { /* a blocked store is fine */ }
});

const device = (over: Partial<DeviceSummary> = {}): DeviceSummary => ({
  device_id: "dev-1", hostname: "FW-TANGO-01", vendor_hint: "check_point", role: "gateway", enrollment_state: "ENROLLED", model: "Quantum",
  software_version: "R81.20", ha_role: null, cluster_member_ref: null, ip_addresses: "192.0.2.10", ...over,
});
const check = (state: IdentityCheckView["state"], over: Partial<IdentityCheckView> = {}): IdentityCheckView => ({
  state, basis: state === "NOT_VERIFIED" ? "NONE" : "SSH_HOST_KEY", first_use: false, checked_at: state === "NOT_VERIFIED" ? null : "2026-10-18T03:00:00Z", ...over,
});
const configuration = (collectedAt: string | null) => ({ device_id: "dev-1", collected_at: collectedAt, vendor: "check_point", read_kind: "cp_show_configuration",
  canonical_hash: null, change_state: null, withheld_line_count: 0, sanitized_text_available: false, text_readable: false, index: [], overrides: [], supplementary_runs: [] });

function stub(routes: Record<string, () => Promise<Response>>) {
  const fetchMock = vi.fn((url: string) => (routes[url] ?? (() => json({ error: "NOT_FOUND" }, 404)))());
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
const base = (d: DeviceSummary = device()): Record<string, () => Promise<Response>> => ({
  [`/devices/${d.device_id}/inventory`]: () => json({ device_id: d.device_id, collected_at: ago(2 * H), contexts: [] }),
  [`/devices/${d.device_id}/https-certificate`]: () => json({ available: false }),
  [`/devices/${d.device_id}/lifecycle`]: () => json({ device_id: d.device_id, risk: "LOW", status: "MATCHED", hardware: { catalog: { end_of_support: "2031-01-01" } }, software: {} }),
});
const mount = (node: React.ReactElement) => render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>);
const withGrid = (d: DeviceSummary) => <DeviceInventoryPanels device={d} policyHref="?screen=policy&device_id=dev-1"
  configuration={<DeviceConfigurationDetail device={d} embedded />} />;
/** PO 2026-11-06: the grid is the header's collapsible Platform identity panel; this opens it the way a viewer does. */
const openIdentity = async () => fireEvent.click(await screen.findByRole("button", { name: "Show the Platform identity grid" }));

describe("read ages in the header", () => {
  it("says how long ago the platform and the configuration were read, with the exact times on hover", async () => {
    const d = device({ platform_facts_observed_at: ago(4 * H) });
    stub({ ...base(d), "/devices/dev-1/configuration": () => json(configuration(ago(22 * H))) });
    mount(withGrid(d));
    const ages = await screen.findByTestId("header-read-ages");
    await waitFor(() => expect(ages).toHaveTextContent("Platform read 4 h ago·Config read 22 h ago"));
    // 18 hours behind the platform read is not flagged: the configuration is read less often than the platform facts
    expect(within(ages).queryByText(/Config read/)?.closest("[data-pill]")).toBeNull();
    // R15: the hover carries the product's one stamp, `YYYY-MM-DD HH:MM GMT+3`
    fireEvent.mouseOver(within(ages).getByText(/^Platform read/));
    expect(await screen.findByText(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2} GMT\+3 \(exact times are in the Platform identity grid\)$/)).toBeInTheDocument();
  });

  it("gives a cluster the oldest member's read ages, each member on hover (R13)", async () => {
    const m1 = device({ device_id: "m-1", hostname: "FW-ROMEO-01-M1", cluster_member_ref: "CLS-ROMEO-01", ha_role: "ACTIVE", platform_facts_observed_at: ago(2 * H) });
    const m2 = device({ device_id: "m-2", hostname: "FW-ROMEO-01-M2", cluster_member_ref: "CLS-ROMEO-01", ha_role: "STANDBY", platform_facts_observed_at: ago(9 * H) });
    stub({
      "/clusters/CLS-ROMEO-01/inventory": () => json({ cluster_member_ref: "CLS-ROMEO-01", members: [m1, m2], virtual_systems: [], contexts: [] }),
      "/devices/m-1/configuration": () => json({ ...configuration(ago(5 * H)), device_id: "m-1" }),
      "/devices/m-2/configuration": () => json({ ...configuration(ago(30 * H)), device_id: "m-2" }),
      "/devices/m-1/backups": () => json({ backups: [] }), "/devices/m-2/backups": () => json({ backups: [] }),
      "/devices/m-1/compliance": () => json({ items: [] }), "/devices/m-2/compliance": () => json({ items: [] }),
    });
    mount(<ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={[m1, m2]} configuration={<p>side by side</p>} />);
    const ages = await screen.findByTestId("header-read-ages");
    await waitFor(() => expect(ages).toHaveTextContent("Platform read 9 h ago·Config read 30 h ago"));
    fireEvent.mouseOver(within(ages).getByText(/^Platform read/));
    const tip = await screen.findByText(/\(oldest member\)/);
    expect(tip.textContent).toMatch(/M1 \d{4}-\d{2}-\d{2} \d{2}:\d{2} GMT\+3 · M2 \d{4}-\d{2}-\d{2} \d{2}:\d{2} GMT\+3/);
    // the header has no `Members:` line any more: the member cards below carry the names
    expect(screen.queryByText(/^Members:/)).toBeNull();
  });

  it("takes the oldest read and makes no claim while a member is unread", () => {
    expect(oldestRead(["2026-10-18T06:00:00Z", "2026-10-17T06:00:00Z"])).toBe("2026-10-17T06:00:00Z");
    expect(oldestRead(["2026-10-18T06:00:00Z", null])).toBeNull();
    expect(oldestRead([])).toBeNull();
  });

  it("flags a configuration read more than a day behind the platform read with an amber pill that still says the age", async () => {
    const d = device({ platform_facts_observed_at: ago(4 * H) });
    stub({ ...base(d), "/devices/dev-1/configuration": () => json(configuration(ago(23 * 24 * H))) });
    mount(withGrid(d));
    const pill = await screen.findByText("Config read 23 d ago");
    expect(pill.closest("[data-pill]")).toHaveStyle({ backgroundColor: m3.warningContainer });
  });

  it("makes no claim about the configuration when its read is refused, and says never read for a null time", async () => {
    const d = device({ platform_facts_observed_at: ago(H) });
    stub({ ...base(d), "/devices/dev-1/configuration": () => json({ error: "ACTION_REFUSED" }, 403) });
    mount(withGrid(d));
    const ages = await screen.findByTestId("header-read-ages");
    await waitFor(() => expect(screen.getByText("Platform read 1 h ago")).toBeInTheDocument());
    expect(ages).not.toHaveTextContent("Config");
  });

  it("words a platform that was never read and a configuration that was never read", () => {
    mount(<HeaderReadAges platformAt={null} config={{ at: null }} />);
    expect(screen.getByTestId("header-read-ages")).toHaveTextContent("Platform not read yet·Config not read yet");
  });

  // Post-release review 2026-10-20: a manager's read ages come from the reads it really has.
  it("heads a management server with its inventory read when it has no platform-facts read, and Not applicable for a configuration plane it has not got", async () => {
    const d = device({ device_id: "fmg-1", hostname: "MGR-ECHO-01", vendor_hint: "fortinet", role: "management_server", model: "FMG-VM64", inventory_collected_at: ago(22 * H), platform_facts_observed_at: null });
    stub({ ...base(d), [`/devices/${d.device_id}/inventory`]: () => json({ device_id: d.device_id, collected_at: ago(22 * H), contexts: [] }),
      "/devices/fmg-1/configuration": () => json({ ...configuration(null), device_id: "fmg-1", vendor: "fortinet" }) });
    mount(<DeviceInventoryPanels device={d} configuration={<p>configuration tab</p>} />);
    const ages = await screen.findByTestId("header-read-ages");
    await waitFor(() => expect(ages).toHaveTextContent("Inventory read 22 h ago·Config · Not applicable"));
    expect(ages).not.toHaveTextContent("not read yet");
    fireEvent.mouseOver(within(ages).getByText("Config · Not applicable"));
    expect(await screen.findByText(/no gated configuration read for a Fortinet management server/)).toBeInTheDocument();
  });

  it("keeps Not read yet for a gateway whose configuration plane exists but was never read, and the platform words when nothing was read at all", () => {
    const { unmount } = mount(<HeaderReadAges platformAt={null} inventoryAt={ago(3 * H)} config={{ at: null }} />);
    expect(screen.getByTestId("header-read-ages")).toHaveTextContent("Inventory read 3 h ago·Config not read yet");
    unmount();
    mount(<HeaderReadAges platformAt={ago(H)} inventoryAt={ago(3 * H)} config={{ at: null, notApplicable: "reason" }} />);
    // a platform-facts read outranks the inventory read; Not applicable only where the caller named why
    expect(screen.getByTestId("header-read-ages")).toHaveTextContent("Platform read 1 h ago·Config · Not applicable");
  });

  it("heads a Radware manager with its inventory read and Not applicable although the screen offers it no configuration tab", async () => {
    const d = device({ device_id: "rdw-1", hostname: "MGR-SIERRA-01", vendor_hint: "radware", role: "management_server", model: "Cyber Controller", platform_facts_observed_at: null });
    const fetchMock = stub({ ...base(d), "/devices/rdw-1/inventory": () => json({ device_id: "rdw-1", collected_at: ago(5 * H), contexts: [] }) });
    mount(<DeviceInventoryPanels device={d} />);
    const ages = await screen.findByTestId("header-read-ages");
    await waitFor(() => expect(ages).toHaveTextContent("Inventory read 5 h ago·Config · Not applicable"));
    expect(ages).not.toHaveTextContent("not read yet");
    // no configuration route was asked for it: the words come from the inventory route and the vendor fact alone
    expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith("/configuration"))).toBe(false);
  });

  it("keeps a Check Point management server on its own configuration read (it runs Gaia and has the gated read)", async () => {
    const d = device({ device_id: "mds-1", hostname: "MGR-BRAVO-01", role: "management_server", platform_facts_observed_at: ago(2 * H) });
    expect(configurationNotApplicable(d)).toBeUndefined();
    stub({ ...base(d), "/devices/mds-1/configuration": () => json({ ...configuration(null), device_id: "mds-1" }) });
    mount(withGrid(d));
    const ages = await screen.findByTestId("header-read-ages");
    await waitFor(() => expect(ages).toHaveTextContent("Platform read 2 h ago·Config not read yet"));
  });

  it("derives the configuration half from the read it has: a stored time wins, then Not applicable, then no claim", () => {
    expect(headerConfigRead({ collected_at: "2026-10-20T03:00:00Z" }, "reason")).toEqual({ at: "2026-10-20T03:00:00Z" });
    expect(headerConfigRead({ collected_at: null }, "reason")).toEqual({ at: null, notApplicable: "reason" });
    expect(headerConfigRead(null, "reason")).toEqual({ at: null, notApplicable: "reason" });
    expect(headerConfigRead({ collected_at: null }, undefined)).toEqual({ at: null });
    expect(headerConfigRead(null, undefined)).toBeUndefined();
    expect(configurationNotApplicable({ role: "management_server", vendor_hint: "palo_alto" })).toMatch(/Palo Alto management server/);
    expect(configurationNotApplicable({ role: "gateway", vendor_hint: "palo_alto" })).toBeUndefined();
  });

  it("shows no configuration age for a vendor with no configuration read", async () => {
    const d = device({ vendor_hint: "infoblox", role: "appliance", platform_facts_observed_at: ago(3 * H) });
    const fetchMock = stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    expect(await screen.findByText("Platform read 3 h ago")).toBeInTheDocument();
    expect(screen.getByTestId("header-read-ages")).not.toHaveTextContent("Config");
    expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith("/configuration"))).toBe(false);
  });
});

describe("the identity badge follows the real match", () => {
  it.each([
    ["VERIFIED", "✓ Identity verified", m3.successContainer],
    ["MISMATCH", "Identity mismatch", m3.errorContainer],
    ["NOT_VERIFIED", "Not verified yet", m3.scHigh],
  ] as const)("shows %s as a word with its colour", async (state, label, background) => {
    const d = device({ identity_check: check(state) });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    const chip = (await screen.findByText(label)).closest("[data-pill]");
    expect(chip).toHaveStyle({ backgroundColor: background });
    // exactly one of the three, never the enrollment-only claim
    for (const other of ["✓ Identity verified", "Identity mismatch", "Not verified yet"].filter((x) => x !== label)) expect(screen.queryByText(other)).toBeNull();
  });

  it("is grey, not green, for an enrolled device that has no comparison on record (an older service sends none)", async () => {
    const d = device();
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    expect(await screen.findByText("Not verified yet")).toBeInTheDocument();
    expect(screen.queryByText("✓ Identity verified")).toBeNull();
  });

  it("explains each state on hover, and why a pinned-on-first-use or Palo Alto device is not verified", () => {
    expect(identityBadge({ identity_check: check("VERIFIED") }).title).toMatch(/presented the pinned SSH host key/);
    expect(identityBadge({ identity_check: check("VERIFIED", { basis: "HTTPS_CERTIFICATE" }) }).title).toMatch(/pinned HTTPS certificate fingerprint/);
    expect(identityBadge({ identity_check: check("MISMATCH") }).title).toMatch(/did not match the pinned one/);
    expect(identityBadge({ identity_check: check("MISMATCH", { basis: "RECORDED_IDENTITY" }) }).title).toMatch(/differs from the identity recorded at enrollment/);
    expect(identityBadge({ identity_check: check("NOT_VERIFIED", { first_use: true }) }).title).toMatch(/pinned the fingerprint itself/);
    expect(identityBadge({ vendor_hint: "palo_alto", identity_check: check("NOT_VERIFIED") }).title).toMatch(/no pinned fingerprint/);
    expect(identityBadge({}).label).toBe("Not verified yet");
  });

  it("states in the header's Platform identity panel what the badge is based on, and keeps expiry out of it", async () => {
    const d = device({ identity_check: check("MISMATCH") });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    await openIdentity();
    expect(await screen.findByText(IDENTITY_VERIFIED_BASIS)).toBeInTheDocument();
    expect(IDENTITY_VERIFIED_BASIS).toMatch(/Certificate expiry is not part of the check/);
  });
});

describe("the header card", () => {
  it("holds the Open assigned policy pill, with the read ages beside it", async () => {
    const d = device({ platform_facts_observed_at: ago(H) });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} policyHref="?screen=policy&device_id=dev-1" />);
    const header = await screen.findByTestId("entity-header");
    const link = within(header).getByRole("link", { name: "Open assigned policy" });
    expect(link).toHaveAttribute("href", "?screen=policy&device_id=dev-1");
    expect(within(header).getByTestId("header-read-ages")).toBeInTheDocument();
  });

  // Post-release review 2026-10-18, R10: the policy link is for devices whose policy neXus collects.
  it("words the policy link for a management server and hides it on an appliance or a vendor without a policy source", async () => {
    const href = "?screen=policy&device_id=dev-1";
    expect(policyLink(device({ role: "management_server" }), href)).toEqual({ href, label: "Open policies this server manages →" });
    expect(policyLink(device({ vendor_hint: "palo_alto" }), href)).toEqual({ href, label: "Open assigned policy" });
    expect(policyLink(device({ role: "appliance", vendor_hint: "infoblox" }), href)).toBeNull();
    expect(policyLink(device({ vendor_hint: "radware", role: "appliance" }), href)).toBeNull();
    expect(policyLink(device({ vendor_hint: "fortinet" }), href)).toBeNull();
    expect(policyLink(device(), undefined)).toBeNull();
    const d = device({ vendor_hint: "infoblox", role: "appliance", platform_facts_observed_at: ago(H) });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} policyHref={href} />);
    const header = await screen.findByTestId("entity-header");
    expect(within(header).queryByRole("link", { name: /policy/i })).toBeNull();
  });

  it("says Fortinet without Standalone beside the HA sentence (R16) and merges model and version into one pill", async () => {
    const d = device({ vendor_hint: "fortinet", model: "FortiGate 100F", software_version: "7.4.3", ha_role: "PRIMARY", ha_peer_unconfirmed: true, platform_facts_observed_at: ago(H) });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    const header = await screen.findByTestId("entity-header");
    expect(within(header).getByText("Fortinet")).toBeInTheDocument();
    expect(within(header).queryByText(/Standalone/)).toBeNull();
    expect(within(header).getAllByText(/^HA: peer named, not confirmed · observed role PRIMARY$/)).toHaveLength(1);
    expect(within(header).getByText("FortiGate 100F · 7.4.3")).toBeInTheDocument();
    expect(platformPillLabel({ vendor_hint: "check_point", model: null, platform_family: "Quantum", software_version: "R81.20" })).toBe("Quantum · R81.20 · Gaia");
    expect(platformPillLabel({ vendor_hint: "palo_alto", model: null, platform_family: null, software_version: null })).toBeNull();
  });

  it("calls a gateway outside a cluster Standalone once when its collector wrote UNKNOWN, and keeps the MDS free of an HA token (R9)", async () => {
    const d = device({ vendor_hint: "palo_alto", ha_role: "UNKNOWN", platform_facts_observed_at: ago(H) });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    const header = await screen.findByTestId("entity-header");
    expect(within(header).getByText("Palo Alto · Standalone")).toBeInTheDocument();
    expect(header.querySelector("[data-role]")).toBeNull();
    expect(identitySummaryLine(device({ role: "management_server", ha_role: "UNKNOWN", serial_number: "SN-00000001" }))).toBe("Check Point · Quantum · R81.20 · serial read");
    expect(identitySummaryLine(device({ ha_role: "active" }))).toBe("Check Point · Quantum · R81.20 · ACTIVE");
    const mdsTiles = identityTiles(device({ role: "management_server", ha_role: "UNKNOWN" }), null);
    const ha = mdsTiles.find((t) => t.label === "HA role");
    expect(ha?.value).toBeNull();
    expect(ha?.absentWord).toBe("Not read yet");
  });

  it("says Not read yet, not NOT EVALUATED, for a configuration that was never read (R9)", async () => {
    const d = device({ vendor_hint: "fortinet", role: "management_server", platform_facts_observed_at: ago(H) });
    stub({ ...base(d), "/devices/dev-1/configuration": () => json({ error: "NOT_FOUND" }, 404) });
    mount(withGrid(d));
    fireEvent.click(await screen.findByRole("tab", { name: "Configuration" }));
    const line = await screen.findByText(/^Last configuration read/);
    expect(line).toHaveTextContent("Last configuration read Not read yet");
    expect(screen.queryByText("NOT EVALUATED")).toBeNull();
  });

  it("fits a cluster member's header in two pill rows of at most ten pills, without the Members line or a job tick (R13)", async () => {
    const d = device({ cluster_member_ref: "CLS-ROMEO-01", ha_role: "ACTIVE", platform_facts_observed_at: ago(4 * H), model: "Quantum 29200",
      latest_job_state: "COMPLETED", latest_job_type: "cp_inventory_collect" });
    stub({ ...base(d),
      "/clusters/CLS-ROMEO-01/inventory": () => json({ cluster_member_ref: "CLS-ROMEO-01", members: [{ device_id: "dev-1", hostname: "FW-TANGO-01" }, { device_id: "dev-2", hostname: "FW-TANGO-02" }], contexts: [], virtual_systems: [] }),
      "/devices/dev-1/configuration": () => json({ ...configuration(ago(16 * H)), change_state: "unchanged" }),
      "/devices/dev-1/backups": () => json({ backups: [{ artefact_id: "a-1", collected_at: ago(14 * H), validation_level: "V1", size_bytes: 1 }] }),
      "/devices/dev-1/compliance": () => json({ items: [{ displayStatus: "FAIL", severity: "CRITICAL" }] }),
      "/api/v2/cp-failover/summary": () => json([{ cluster_member_ref: "CLS-ROMEO-01", unitId: "CLS-ROMEO-01", clusterId: "CLS-ROMEO-01", readiness: { status: "READY", observedAt: ago(3 * H) } }]),
    });
    mount(withGrid(d));
    const header = await screen.findByTestId("entity-header");
    await waitFor(() => expect(within(header).getByText(/^Readiness Ready/)).toBeInTheDocument());
    // the identity row: Live · badge · cluster link · role · one platform pill · counts; the state row: four facts
    const identityRow = within(header).getByRole("heading", { name: "FW-TANGO-01" }).parentElement as HTMLElement;
    const identityPills = Array.from(identityRow.querySelectorAll("[data-pill], [data-role], a, button")).map((p) => p.textContent);
    expect(identityPills).toEqual(["Live", "Not verified yet", "Check Point ClusterXL · CLS-ROMEO-01", "ACTIVE", "Quantum 29200 · R81.20 · Gaia", "0 interfaces · 0 routes"]);
    const statePills = Array.from(within(header).getByTestId("header-state-row").querySelectorAll("[data-fact]")).map((p) => p.textContent);
    expect(statePills).toEqual(["Compliance 1 critical failing · 1 checked", "Config unchanged", "Backup 14 h ago · Checked", "Readiness Ready · 3 h ago"]);
    expect(identityPills.length + statePills.length).toBeLessThanOrEqual(10);
    expect(header.querySelectorAll("[data-pill]").length).toBeLessThanOrEqual(10);
    // no Members: line, no separate model and version pills, no completed-job tick
    expect(within(header).queryByText(/^Members:/)).toBeNull();
    expect(within(header).queryByText("R81.20 · Gaia")).toBeNull();
    expect(within(header).queryByText("✓")).toBeNull();
    // the latest job and what Live rests on are on the Live chip's hover, with no word of identity verification
    const live = within(header).getByText("Live").closest("[title]") as HTMLElement;
    expect(live.title).toMatch(/^Live means Overwatch confirmed this device and has read evidence from it/);
    expect(live.title).toContain("Latest job: Check Point inventory read completed.");
    expect(live.title).not.toMatch(/verified/i);
  });

  it("has no loose Lifecycle line on any device: the cell is in the header panel's grid, for a device without a configuration read too", async () => {
    const withConfig = device();
    stub({ ...base(withConfig), "/devices/dev-1/configuration": () => json(configuration(ago(H))) });
    const first = mount(withGrid(withConfig));
    await screen.findByTestId("entity-header");
    expect(screen.queryByText(/^Lifecycle:/)).toBeNull();
    first.unmount();
    const appliance = device({ vendor_hint: "infoblox", role: "appliance" });
    stub(base(appliance));
    mount(<DeviceInventoryPanels device={appliance} />);
    await screen.findByTestId("entity-header");
    expect(screen.queryByText(/^Lifecycle:/)).toBeNull();
    await openIdentity();
    const lifecycle = (await screen.findByText("LIFECYCLE")).parentElement as HTMLElement;
    await waitFor(() => expect(lifecycle).toHaveTextContent("LOW · Hardware support: 2031-01-01"));
    // a vendor with no configuration read has no "Last configuration read" tile: absent, not "never"
    expect(screen.queryByText("LAST CONFIGURATION READ")).toBeNull();
  });
});

describe("the header's Platform identity panel holds the grid (roadmap 2.6; PO 2026-11-06)", () => {
  it("has a Lifecycle cell and a Reference cell with Copy, after the certificate and the badge's basis come", async () => {
    const d = device();
    stub({ ...base(d), "/devices/dev-1/configuration": () => json(configuration(ago(H))) });
    mount(withGrid(d));
    await openIdentity();
    const lifecycle = (await screen.findByText("LIFECYCLE")).parentElement as HTMLElement;
    await waitFor(() => expect(lifecycle).toHaveTextContent("LOW · Hardware support: 2031-01-01"));
    const reference = screen.getByText("REFERENCE").parentElement as HTMLElement;
    expect(within(reference).getByText("dev-1")).toBeInTheDocument();
    expect(within(reference).getByRole("button", { name: "Copy" })).toBeInTheDocument();
    expect(identityTiles(d, null).map((t) => t.label).slice(-2)).toEqual(["Lifecycle", "Reference"]);
    // the two columns only the old identity table carried are grid cells now
    expect(screen.getByText("LAST INVENTORY READ")).toBeInTheDocument();
    expect(screen.getByText("EVIDENCE SOURCE")).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Device identity" })).toBeNull();
    const basis = screen.getByText(IDENTITY_VERIFIED_BASIS);
    expect(reference.compareDocumentPosition(basis) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // the badge word appears twice: in the header's title row, and beside its explanation in the open panel
    expect(screen.getAllByText("Not verified yet")).toHaveLength(2);
  });

  it("uses three words: Not applicable, Not read yet, and UNKNOWN only where a read was attempted", () => {
    const tiles = identityTiles(device({ role: "management_server", software_version: null }), null);
    const word = (label: string) => tiles.find((t) => t.label === label);
    expect(word("Policy installed")?.absentWord).toBe("Not applicable");
    expect(word("Serial number")?.absentWord).toBe("Not read yet");
    expect(word("Platform facts read")?.absentWord).toBe("Not read yet");
    expect(word("Software version")?.absentWord).toBeUndefined();
    expect(identityTiles(device(), null, { configurationRead: false }).some((t) => t.label === "Last configuration read")).toBe(false);
    expect(identityTiles(device(), null).some((t) => t.label === "Last configuration read")).toBe(true);
  });

  it("shows the NIOS version only when the grid reported it", () => {
    const label = "NIOS version";
    expect(identityTiles(device({ content_versions: { nios_version: "9.0.4" } }), null).find((t) => t.label === label)?.value).toBe("9.0.4");
    expect(identityTiles(device({ content_versions: {} }), null).some((t) => t.label === label)).toBe(false);
    expect(identityTiles(device({ content_versions: null }), null).some((t) => t.label === label)).toBe(false);
  });

  it("shows the Live Patch package take only when the device reported it", () => {
    const label = "Live Patch package take";
    const withTake = identityTiles(device({ content_versions: { live_patch_package_take: "118" } }), null);
    expect(withTake.find((t) => t.label === label)?.value).toBe("118");
    expect(identityTiles(device({ content_versions: null }), null).some((t) => t.label === label)).toBe(false);
    expect(identityTiles(device({ content_versions: {} }), null).some((t) => t.label === label)).toBe(false);
  });

  it("shows those words in the grid, and UNKNOWN for a value that was attempted and is unknown", async () => {
    const d = device({ software_version: null });
    stub({ ...base(d), "/devices/dev-1/configuration": () => json(configuration(null)) });
    mount(withGrid(d));
    await openIdentity();
    const serial = (await screen.findByText("SERIAL NUMBER")).parentElement as HTMLElement;
    expect(within(serial).getByText("Not read yet")).toBeInTheDocument();
    const software = screen.getByText("SOFTWARE VERSION").parentElement as HTMLElement;
    expect(within(software).getByText("UNKNOWN")).toBeInTheDocument();
  });

  it("collapses the grid to one line on the Configuration tab, whose link opens the header panel on the grid", async () => {
    const scroll = vi.fn();
    window.HTMLElement.prototype.scrollIntoView = scroll;
    const d = device({ identity_check: check("VERIFIED"), serial_number: "SN-00000001" });
    stub({ ...base(d), "/devices/dev-1/configuration": () => json(configuration(ago(H))) });
    mount(withGrid(d));
    fireEvent.click(await screen.findByRole("tab", { name: "Configuration" }));
    const line = await screen.findByTestId("platform-identity-summary");
    expect(line).toHaveTextContent("Check Point · Quantum · R81.20 · serial read");
    expect(screen.queryByText("LIFECYCLE")).toBeNull();
    // no Identity tab any more (PO 2026-11-06): the link opens the header panel in place, the Configuration tab stays selected
    expect(screen.queryByRole("tab", { name: "Identity" })).toBeNull();
    fireEvent.click(within(line).getByRole("button", { name: /Full grid in the header/ }));
    expect(await screen.findByRole("button", { name: "Hide the Platform identity grid" })).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("tab", { name: "Configuration", selected: true })).toBeInTheDocument();
    await waitFor(() => expect(scroll).toHaveBeenCalled());
    expect((scroll.mock.contexts[0] as HTMLElement).id).toBe("platform-identity-grid");
    expect(screen.getByText("LIFECYCLE")).toBeInTheDocument();
    expect(screen.getByText(IDENTITY_VERIFIED_BASIS)).toBeInTheDocument();
  });

  it("keeps the full grid on the standalone configuration view, which has no header panel to lead to", async () => {
    const d = device();
    stub({ ...base(d), "/devices/dev-1/configuration": () => json(configuration(ago(H))) });
    mount(<DeviceConfigurationDetail device={d} />);
    expect(await screen.findByText("LIFECYCLE")).toBeInTheDocument();
    expect(screen.queryByTestId("platform-identity-summary")).toBeNull();
  });
});

describe("the header's collapsible Platform identity panel (PO 2026-11-06)", () => {
  const fact = (label: string) => screen.getByTestId("platform-identity-headline").querySelector(`[data-fact="${label}"]`) as HTMLElement;

  it("is collapsed by default, under the state row, with the most-asked facts on one line and no Identity tab", async () => {
    const d = device({ serial_number: "SN-00000001", hotfix_level: "Take 41", ha_role: "ACTIVE", inventory_collected_at: ago(14 * H), platform_facts_observed_at: ago(14 * H) });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    const header = await screen.findByTestId("entity-header");
    const panel = within(header).getByTestId("platform-identity-panel");
    expect(panel.id).toBe("platform-identity-grid");
    expect(panel).toHaveAttribute("data-open", "0");
    // the state row comes first, the panel after it
    expect(within(header).getByTestId("object-state-row").compareDocumentPosition(panel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const toggle = within(panel).getByRole("button", { name: "Show the Platform identity grid" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(fact("Model")).toHaveTextContent("ModelQuantum");
    expect(fact("Software version")).toHaveTextContent("Software versionR81.20");
    expect(fact("Hotfix / Jumbo take")).toHaveTextContent("Take 41");
    expect(fact("Serial number")).toHaveTextContent("SN-00000001");
    expect(fact("Last inventory read")).toHaveTextContent("14 h ago");
    // R16, one HA statement per device: the title row shows the role chip, so the collapsed line does not repeat it
    expect(within(within(header).getByTestId("object-title-row")).getByText("ACTIVE")).toHaveAttribute("data-role", "ACTIVE");
    expect(fact("HA role")).toBeNull();
    expect(document.querySelectorAll('[data-role="ACTIVE"]')).toHaveLength(1);
    // the full grid is not rendered while collapsed, and the tab is gone
    expect(screen.queryByText("LIFECYCLE")).toBeNull();
    expect(screen.queryByText("What an audit asks for first")).toBeNull();
    expect(screen.queryByRole("tab", { name: "Identity" })).toBeNull();
    expect(within(screen.getByRole("tablist", { name: "Device detail" })).getAllByRole("tab").map((t) => t.textContent)).not.toContain("Identity");
  });

  it("opens the panel for an old link into the Identity tab (initialTab identity) and scrolls to it", async () => {
    const scroll = vi.fn();
    window.HTMLElement.prototype.scrollIntoView = scroll;
    const d = device();
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} initialTab="identity" />);
    expect(await screen.findByRole("button", { name: "Hide the Platform identity grid" })).toHaveAttribute("aria-expanded", "true");
    await waitFor(() => expect(scroll).toHaveBeenCalled());
    expect((scroll.mock.contexts[0] as HTMLElement).id).toBe("platform-identity-grid");
    // the tab strip keeps its first tab (no interfaces were read here, so Backup leads)
    expect(await screen.findByRole("tab", { name: "Backup", selected: true })).toBeInTheDocument();
  });

  it("says Standalone on the collapsed line when the title row has no HA statement to repeat", async () => {
    const d = device({ ha_role: null });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    await screen.findByTestId("platform-identity-headline");
    expect(fact("HA role")).toHaveTextContent("HA roleStandalone");
  });

  it("opens to the full grid with its note and closes again on the chevron", async () => {
    const d = device();
    stub({ ...base(d), "/devices/dev-1/configuration": () => json(configuration(ago(H))) });
    mount(withGrid(d));
    await openIdentity();
    const toggle = screen.getByRole("button", { name: "Hide the Platform identity grid" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByTestId("platform-identity-panel")).toHaveAttribute("data-open", "1");
    expect(screen.getByText("What an audit asks for first")).toBeInTheDocument();
    for (const label of ["VENDOR", "MODEL", "SERIAL NUMBER", "SOFTWARE VERSION", "HOTFIX / JUMBO TAKE", "UPTIME", "HA ROLE", "VIRTUAL SYSTEMS (VSX)",
      "MANAGEMENT ADDRESS", "ENROLLMENT", "POLICY INSTALLED", "PLATFORM FACTS READ", "LAST CONFIGURATION READ", "LAST INVENTORY READ", "EVIDENCE SOURCE", "LIFECYCLE", "REFERENCE"]) {
      expect(screen.getByText(label), label).toBeInTheDocument();
    }
    // the one grid: only the header's own card carries the anchor id
    expect(document.querySelectorAll("#platform-identity-grid")).toHaveLength(1);
    expect(screen.queryByTestId("platform-identity-headline")).toBeNull();
    fireEvent.click(toggle);
    expect(screen.getByRole("button", { name: "Show the Platform identity grid" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("LIFECYCLE")).toBeNull();
    expect(screen.getByTestId("platform-identity-headline")).toBeInTheDocument();
  });

  it("remembers open and closed per viewer in the browser", async () => {
    const d = device();
    stub(base(d));
    const first = mount(<DeviceInventoryPanels device={d} />);
    await openIdentity();
    expect(window.localStorage.getItem("nexus.device.platform-identity.open")).toBe("1");
    first.unmount();
    mount(<DeviceInventoryPanels device={d} />);
    expect(await screen.findByRole("button", { name: "Hide the Platform identity grid" })).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(screen.getByRole("button", { name: "Hide the Platform identity grid" }));
    expect(window.localStorage.getItem("nexus.device.platform-identity.open")).toBe("0");
  });

  it("stays collapsed and still toggles when the browser store throws", async () => {
    const broken = { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); } };
    const descriptor = Object.getOwnPropertyDescriptor(window, "localStorage");
    Object.defineProperty(window, "localStorage", { configurable: true, get: () => broken });
    try {
      const d = device();
      stub(base(d));
      mount(<DeviceInventoryPanels device={d} />);
      const toggle = await screen.findByRole("button", { name: "Show the Platform identity grid" });
      expect(toggle).toHaveAttribute("aria-expanded", "false");
      fireEvent.click(toggle);
      expect(screen.getByRole("button", { name: "Hide the Platform identity grid" })).toHaveAttribute("aria-expanded", "true");
      expect(screen.getByText("What an audit asks for first")).toBeInTheDocument();
    } finally {
      if (descriptor) Object.defineProperty(window, "localStorage", descriptor);
    }
  });

  it("says not read yet on the collapsed line for a Check Point management server without a hotfix, as the grid does", async () => {
    const d = device({ hostname: "MGR-BRAVO-01", role: "management_server", hotfix_level: null, serial_number: null, software_version: "R81.20", inventory_collected_at: null });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    await screen.findByTestId("platform-identity-headline");
    const hotfix = fact("Hotfix / Jumbo take");
    expect(hotfix).toHaveTextContent("Not read yet");
    expect(within(hotfix).getByText("Not read yet")).toHaveAttribute("title", "not collected -- needs its own gated read");
    expect(within(fact("Serial number")).getByText("Not read yet")).toHaveAttribute("title", "not collected -- needs its own gated read");
    // R9: a management server's HA is not a role; the tile's own wording, verbatim
    expect(within(fact("HA role")).getByText("Not read yet")).toHaveAttribute("title", "not read -- MDS high availability needs its own read");
    expect(within(fact("Last inventory read")).getByText("Not read yet")).toHaveAttribute("title", "never");
    // the grid itself says the same words once opened
    await openIdentity();
    const tile = (await screen.findByText("HOTFIX / JUMBO TAKE")).parentElement as HTMLElement;
    expect(within(tile).getByText("Not read yet")).toBeInTheDocument();
    expect(within(tile).getByText("not collected -- needs its own gated read")).toBeInTheDocument();
  });

  it("keeps the vendor branches: a Palo Alto firewall has no hotfix fact and says not collected words from its own tiles", async () => {
    const d = device({ vendor_hint: "palo_alto", model: null, software_version: null, serial_number: null, platform_facts_not_collected_reason: "retired", platform_facts_source: "pan_type_version" });
    stub(base(d));
    mount(<DeviceInventoryPanels device={d} />);
    await screen.findByTestId("platform-identity-headline");
    expect(fact("Hotfix / Jumbo take")).toBeNull();
    expect(within(fact("Model")).getByText("UNKNOWN")).toBeInTheDocument();
    expect(within(fact("Software version")).getByText("UNKNOWN")).toBeInTheDocument();
    await openIdentity();
    expect(screen.getByTestId("platform-facts-note")).toBeInTheDocument();
    expect(screen.getByText("CONTENT VERSIONS")).toBeInTheDocument();
  });
});

describe("the HA role line", () => {
  it("is gone where the badge already shows the role, leaving only the cluster mode", async () => {
    const d = device({ ha_role: "ACTIVE" });
    stub({ ...base(d), "/devices/dev-1/inventory": () => json({ device_id: "dev-1", collected_at: ago(H), contexts: [
      { context: "physical", vs_name: null, ha: { role: "ACTIVE", cluster_mode: "High Availability" }, interfaces: [{ name: "eth0", parent: null, kind: "physical", state: "up", addresses: [] }], routes: [] }] }) });
    mount(<DeviceInventoryPanels device={d} />);
    expect(await screen.findByText("Cluster mode: High Availability")).toBeInTheDocument();
    expect(screen.queryByText("HA role:")).toBeNull();
  });
});

describe("the cluster Logs tab (F-21)", () => {
  const members: DeviceSummary[] = [
    device({ device_id: "m-1", hostname: "FW-ROMEO-01-M1", cluster_member_ref: "CLS-ROMEO-01", ha_role: "ACTIVE" }),
    device({ device_id: "m-2", hostname: "FW-ROMEO-01-M2", cluster_member_ref: "CLS-ROMEO-01", ha_role: "STANDBY" }),
  ];
  const sources = (id: string) => ({ device_id: id, collection_state: "NO_COLLECTION_YET", can_view_unmasked: false, default_page_bytes: 65536, max_page_bytes: 262144, last_job: null, sources: [] });

  it("picks the member with M1 / M2 pills and reuses the member Logs panel for that member", async () => {
    const fetchMock = stub({
      "/api/v2/system-logs/m-1/sources": () => json(sources("m-1")),
      "/api/v2/system-logs/m-2/sources": () => json(sources("m-2")),
    });
    mount(<ClusterLogsPanel members={members} allMembers={members} vendorHint="check_point" />);
    const pills = screen.getByRole("group", { name: "Cluster member" });
    const [m1, m2] = within(pills).getAllByRole("button");
    expect([m1.textContent, m2.textContent]).toEqual(["M1", "M2"]);
    expect(m1).toHaveAttribute("aria-pressed", "true");
    expect(pills).toHaveTextContent("FW-ROMEO-01-M1 · ACTIVE");
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => u === "/api/v2/system-logs/m-1/sources")).toBe(true));
    fireEvent.click(m2);
    expect(m2).toHaveAttribute("aria-pressed", "true");
    expect(pills).toHaveTextContent("FW-ROMEO-01-M2 · STANDBY");
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => u === "/api/v2/system-logs/m-2/sources")).toBe(true));
  });

  it("is a tab of the cluster pane for Check Point and Palo Alto only", async () => {
    stub({ "/clusters/CLS-ROMEO-01/inventory": () => json({ cluster_member_ref: "CLS-ROMEO-01", members, virtual_systems: [], contexts: [] }) });
    const cp = mount(<ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} />);
    expect(await screen.findByRole("tab", { name: "Logs" })).toBeInTheDocument();
    cp.unmount();
    const fortinet = members.map((m) => ({ ...m, vendor_hint: "fortinet" }));
    mount(<ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={fortinet} />);
    await screen.findByRole("tablist", { name: "Cluster detail" });
    expect(screen.queryByRole("tab", { name: "Logs" })).toBeNull();
  });

  it("titles the cluster without a CLS > prefix and shows Backups and Readiness as header pills", async () => {
    stub({ "/clusters/CLS-ROMEO-01/inventory": () => json({ cluster_member_ref: "CLS-ROMEO-01", members, virtual_systems: [], contexts: [] }) });
    mount(<ClusterDetailPanels clusterRef="CLS-ROMEO-01" members={members} />);
    const header = await screen.findByTestId("entity-header");
    expect(within(header).getByRole("heading", { name: "CLS-ROMEO-01" })).toBeInTheDocument();
    expect(within(header).getByRole("link", { name: "Backups" })).toHaveAttribute("href", "/m/recovery/fleet?cluster_ref=CLS-ROMEO-01");
    expect(within(header).getByRole("link", { name: "Readiness" })).toHaveAttribute("href", "/m/operations/ha?cluster_ref=CLS-ROMEO-01");
    expect(screen.queryByText("This cluster in:")).toBeNull();
  });
});

describe("the cluster Logs tab shows the selected member's log findings", () => {
  // Masked synthetic state only; fixed date strings, and the clock is pinned (no test reads the real one).
  const M1 = "a".repeat(32);
  const M2 = "b".repeat(32);
  const members: DeviceSummary[] = [
    device({ device_id: "m-1", hostname: "FW-TANGO-04", cluster_member_ref: "CLS-ROMEO-01", ha_role: "ACTIVE" }),
    device({ device_id: "m-2", hostname: "FW-TANGO-05", cluster_member_ref: "CLS-ROMEO-01", ha_role: "STANDBY" }),
  ];
  const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL" };
  const summary = { windows_total: 4, windows_evaluated: 4, by_state: { EVALUATED: 4 }, counts: "recorded windows" };
  const finding = (id: string, deviceId: string, marker: string) => ({
    finding_id: id, device_id: deviceId, source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
    marker_id: marker, key_token: "", window_day: "2026-11-24", window_start: "2026-11-24T00:30:00",
    window_end: "2026-11-24T04:54:00", time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
    score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
    counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
    chronic: false, fleet_background: false, labels: [], incident_group: "0123456789abcdef", coverage_state: "EVALUATED",
    evidence_pointers: [], versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p1-config-1", catalog: null },
    review_state: "OPEN", review_at: null, first_raised_at: null, updated_at: null,
  });
  const sources = (id: string) => ({ device_id: id, collection_state: "NO_COLLECTION_YET", can_view_unmasked: false, default_page_bytes: 65536, max_page_bytes: 262144, last_job: null, sources: [] });

  /** One stub for both members: `failing` lists the device ids whose findings read answers 500. */
  function stubFindings(failing: readonly string[] = []) {
    const fetchMock = vi.fn((url: string) => {
      const q = new URL(url, "http://localhost");
      const id = q.searchParams.get("device_id") ?? "";
      if (url.includes("csrf") || url.includes("/session")) return json({ token: "t", csrf_token: "t" });
      if (url.startsWith("/api/v2/system-logs/")) return json(sources(url.split("/")[4]));
      if (url.startsWith("/api/v2/log-findings/coverage")) {
        return json({ ...envelope, device_id: id, window_days: 7, summary, sources: [{ source_key: "cp_messages", ...summary }], windows: [] });
      }
      if (url.startsWith("/api/v2/log-findings?")) {
        if (failing.includes(id)) return json({ error: "X" }, 500);
        return json({ ...envelope, device_id: id, days: 7, truncated: false, findings: [id === "m-1" ? finding(M1, "m-1", "hw.edac.ce") : finding(M2, "m-2", "hw.mce")] });
      }
      if (url === `/api/v2/log-findings/${M1}`) {
        return json({ ...envelope, finding: { ...finding(M1, "m-1", "hw.edac.ce"), peer: { device_ref: "peer-ref", label: "FW-TANGO-05", source: "cp_messages", marker_id: "hw.edac.ce", day: "2026-11-24", state: "COUNT", lines: 12, note: "n" } } });
      }
      return json({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }
  /** The member device ids the findings list was asked for, in call order. */
  const findingsRequestedFor = (m: ReturnType<typeof stubFindings>) => m.mock.calls
    .map(([u]) => String(u)).filter((u) => u.startsWith("/api/v2/log-findings?")).map((u) => new URL(u, "http://localhost").searchParams.get("device_id"));

  afterEach(() => vi.useRealTimers());
  const pin = () => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-11-25T12:00:00Z")); };

  it("renders the findings panel for member 1 and, after the M2 pill, requests the findings of member 2", async () => {
    pin();
    const m = stubFindings();
    mount(<ClusterLogsPanel members={members} allMembers={members} vendorHint="check_point" />);
    expect((await screen.findAllByText("hw.edac.ce")).length).toBeGreaterThan(0);
    expect(screen.getByTestId("log-findings-panel")).toBeInTheDocument();
    expect(new Set(findingsRequestedFor(m))).toEqual(new Set(["m-1"]));
    // the findings panel stands above the member's log viewer
    const panel = screen.getByTestId("log-findings-panel");
    expect(screen.getByRole("group", { name: "Cluster member" }).compareDocumentPosition(panel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    fireEvent.click(within(screen.getByRole("group", { name: "Cluster member" })).getAllByRole("button")[1]);
    expect((await screen.findAllByText("hw.mce")).length).toBeGreaterThan(0);
    expect(new Set(findingsRequestedFor(m))).toEqual(new Set(["m-1", "m-2"]));
    expect(screen.queryByText("hw.edac.ce")).toBeNull();
    expect(m.mock.calls.some(([u]) => String(u).startsWith("/api/v2/log-findings/coverage?device_id=m-2"))).toBe(true);
  });

  it("offers the peer member line on a finding of a cluster member and reads that finding's detail", async () => {
    pin();
    const m = stubFindings();
    mount(<ClusterLogsPanel members={members} allMembers={members} vendorHint="check_point" />);
    await screen.findAllByText("hw.edac.ce");
    fireEvent.click(screen.getByTestId("log-finding-what"));
    fireEvent.click(screen.getByRole("button", { name: "Peer member" }));
    const line = await screen.findByTestId("finding-peer-line");
    expect(line.textContent).toContain("peer member FW-TANGO-05: 12 lines");
    expect(m.mock.calls.some(([u]) => u === `/api/v2/log-findings/${M1}`)).toBe(true);
  });

  it("shows the panel's UNKNOWN state, not an empty list, for a member whose findings read fails", async () => {
    pin();
    stubFindings(["m-2"]);
    mount(<ClusterLogsPanel members={members} allMembers={members} vendorHint="check_point" />);
    await screen.findAllByText("hw.edac.ce");
    expect(screen.queryByText("Log findings: UNKNOWN")).toBeNull();
    fireEvent.click(within(screen.getByRole("group", { name: "Cluster member" })).getAllByRole("button")[1]);
    expect(await screen.findByText("Log findings: UNKNOWN")).toBeInTheDocument();
    expect(screen.getByTestId("log-findings-panel")).toHaveTextContent("could not be read");
    expect(screen.queryByText("hw.mce")).toBeNull();
    expect(screen.queryByText(/No findings/)).toBeNull();
  });
});
