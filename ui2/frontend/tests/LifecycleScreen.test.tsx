import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { LIFECYCLE_PAGE, LifecycleScreen, DeviceLifecycleLine, lifecycleCells, lifecycleSentence, lifecycleCsv, livePatchCell, licenseLine, LifecycleDetail } from "../src/product-modules/inventory/LifecycleScreen";
import { LifecycleCatalogPanel } from "../src/product-modules/inventory/LifecycleCatalogPanel";
import * as api from "../src/auth/adminApi";
import type { LifecycleDevice } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async importOriginal => ({
  ...await importOriginal<typeof import("../src/auth/adminApi")>(),
  getLifecycle: vi.fn(), getDeviceLifecycle: vi.fn(), getLifecycleCatalog: vi.fn(),
  saveLifecycleCatalog: vi.fn(), importLifecycleCatalog: vi.fn(), deleteLifecycleCatalog: vi.fn(),
  getLifecycleCatalogSources: vi.fn(), uploadLifecycleVendorPage: vi.fn(),
}));
const sourcesBody = (o: Partial<api.LifecycleCatalogSources> = {}): api.LifecycleCatalogSources => ({
  feeds: [{ source: "cisco_eol", origin: "FEED", last_run_outcome: null, last_run_reason: null, last_run_at: null, last_good_at: null,
    age_days: null, age_state: "RED", fresh_days: 30, entries: 0, entries_needing_review: 0 }],
  page_forms: [{ page_form: "checkpoint_lifecycle", vendor: "CHECKPOINT", label: "Check Point Support Life Cycle Policy (appliances and versions)",
    page_url: "https://www.checkpoint.com/support-services/support-life-cycle-policy/", online: false }],
  uploads: [], needs_review: [], vendor_entries: 0, hand_loaded_fresh_days: 180, ...o });
const noMatch = { status: "NO_LIFECYCLE_DATA" as const, reason: "No catalog match", basis: null, catalog: null };
const row = (id: string, risk: LifecycleDevice["risk"] = "UNKNOWN"): LifecycleDevice => ({
  device_id: id, hostname: id === "dev-1" ? "FW-TANGO-04" : "FW-JULIET-06", cluster_member_ref: "CLS-ROMEO-01",
  vendor: "CHECKPOINT", model: "Example Appliance", software_version: "R81.20 Jumbo Hotfix Take 99",
  hardware: noMatch, software: noMatch, status: "NO_LIFECYCLE_DATA", risk, support_days: null, next_milestone: null,
  nearest_license: null, licenses: [], license_status: "NOT_COLLECTED", support_contract_status: "NOT_COLLECTED",
});
const entry: api.LifecycleCatalogEntry = { catalog_id: "row-1", vendor: "CHECKPOINT", kind: "HARDWARE", product: "Example Appliance",
  end_of_sale: null, end_of_support: "2030-01-01", end_of_engineering: null, note: "Synthetic source", source: "MANUAL", imported_by: "synthetic-actor", imported_at: "2026-10-09T00:00:00Z" };
function themed(node: React.ReactNode) { return render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>); }

beforeEach(() => {
  vi.clearAllMocks();
  window.history.replaceState(null, "", "/");
  vi.mocked(api.getLifecycle).mockResolvedValue({ as_of: "2026-10-09", devices: [row("dev-1"), row("dev-2", "HIGH")],
    summary: { devices: 2, no_lifecycle_data: 2, past_end_of_support: 0, within_180_days: 0, within_365_days: 0, licenses_within_60_days: 0, license_problems: 1, licenses_collected: 0, live_patch_not_active: 2 } });
  vi.mocked(api.getLifecycleCatalog).mockResolvedValue({ can_manage: false, entries: [] });
  vi.mocked(api.getLifecycleCatalogSources).mockResolvedValue(sourcesBody());
});

function applySearch(value: string) {
  const box = screen.getByLabelText("Search lifecycle");
  fireEvent.change(box, { target: { value } });
  fireEvent.keyDown(box, { key: "Enter" });
}

describe("fleet lifecycle", () => {
  it("offers an Expired licenses report shortcut that opens Reports with LIC-01 selected", async () => {
    themed(<LifecycleScreen />);
    await screen.findByText("FW-TANGO-04");
    fireEvent.click(screen.getByRole("button", { name: "Expired licenses report" }));
    expect(window.location.pathname).toBe("/reports");
    expect(window.location.search).toContain("template=LIC-01");
  });
  it("shows separate masked members, consolidated summary tiles, one device link opening the drawer, and GMT+3 as-of", async () => {
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(screen.getByTestId("lifecycle-fleet-table")).toHaveAttribute("data-fit-columns", "true");
    expect(document.querySelector("[data-lifecycle-as-of]")).toHaveTextContent("as of 2026-10-09 GMT+3");
    expect(document.querySelector("[data-lifecycle-as-of]")?.textContent).not.toContain("(UTC)");
    // Consolidated to 4 headline KPIs + 6 compact summary tiles
    expect(screen.getByRole("group", { name: "Vulnerability summary" }).querySelectorAll("[data-vulnerability-card]")).toHaveLength(4);
    expect(screen.getByRole("group", { name: "Lifecycle summary" }).querySelectorAll("[data-lifecycle-tile]")).toHaveLength(6);
    expect(within(table).getByText("FW-TANGO-04")).toBeInTheDocument();
    expect(within(table).getByText("FW-JULIET-06")).toBeInTheDocument();
    expect(within(table).getAllByText("CLS-ROMEO-01")).toHaveLength(2);
    expect(within(table).getAllByText("NO_LIFECYCLE_DATA")).toHaveLength(2);
    expect(within(table).getAllByText("Not collected")).toHaveLength(2);
    // One link per device, no separate Details button
    expect(within(table).getAllByRole("link").map(a => a.textContent)).toEqual(["FW-TANGO-04", "FW-JULIET-06"]);
    expect(within(table).queryByRole("button", { name: "Details" })).toBeNull();
    fireEvent.click(within(table).getByRole("link", { name: "FW-TANGO-04" }));
    const dialog = await screen.findByRole("dialog", { name: "FW-TANGO-04 · CLS-ROMEO-01" });
    expect(dialog).toHaveAttribute("data-drawer-width", "720");
    expect(window.location.search).toContain("lifecycle_device=dev-1");
    expect(within(dialog).getByText("Support contract not collected for this device")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Open in Devices" })).toBeInTheDocument();
    expect(screen.getByText("No lifecycle data")).toBeInTheDocument();
    expect(within(table).getAllByText("No catalog match · No catalog match")).toHaveLength(2);
    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(window.location.search).not.toContain("lifecycle_device");
  });
  it("filters rows through FilterToolbar (including More filters) and exports the same projected identities with CSV formula protection", async () => {
    themed(<LifecycleScreen />);
    await screen.findByText("FW-TANGO-04");
    const toolbar = screen.getByRole("search", { name: "Fleet lifecycle filters" });
    expect(within(toolbar).queryByRole("button", { name: /apply/i })).toBeNull();
    applySearch("JULIET");
    expect(screen.queryByText("FW-TANGO-04")).not.toBeInTheDocument();
    expect(screen.getByText("FW-JULIET-06")).toBeInTheDocument();
    applySearch("");
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Risk" }));
    fireEvent.click(screen.getByRole("option", { name: "High (within 180 days)" }));
    expect(screen.queryByText("FW-TANGO-04")).not.toBeInTheDocument();
    expect(screen.getByText("FW-JULIET-06")).toBeInTheDocument();
    const csv = lifecycleCsv([{ ...row("dev-1"), hostname: "=synthetic_formula" }]);
    expect(csv).toContain("'=synthetic_formula");
    expect(csv).toContain("CLS-ROMEO-01");
    expect(csv).toContain("UNKNOWN");
  });
  it("preserves unknown stored license labels and shows dated license evidence in the drawer", async () => {
    const device = { ...row("dev-1"), vendor: "INFOBLOX", license_status: "COLLECTED", licenses: [
      { name: "DNS", member: "FW-BRAVO-02", label: "Never", expiry: null, status: "UNKNOWN" },
      { name: "DHCP", member: "FW-BRAVO-02", label: "2026-10-20", expiry: "2026-10-20", status: "DATED" },
    ], nearest_license: { label: "2026-10-20", expiry: "2026-10-20", status: "DATED" } };
    vi.mocked(api.getLifecycle).mockResolvedValue({ as_of: "2026-10-09", summary: {}, devices: [device] });
    themed(<LifecycleScreen />);
    fireEvent.click(await screen.findByRole("link", { name: "FW-TANGO-04" }));
    const detail = await screen.findByRole("group", { name: /Details of FW-TANGO-04/ });
    expect(within(detail).getByText(/^DNS · FW-BRAVO-02 · Never · UNKNOWN$/)).toBeInTheDocument();
    expect(within(detail).getByText(/^DHCP · FW-BRAVO-02 · 2026-10-20$/)).toBeInTheDocument();
    expect(within(detail).getByText("Licenses")).toBeInTheDocument();
    expect(lifecycleCsv([device])).toContain("DNS · FW-BRAVO-02 · Never · UNKNOWN");
  });
  it("moves end-of-sale and end-of-engineering sub-dates out of table cells into the detail drawer while keeping them in CSV", async () => {
    const device = { ...row("dev-1"), hardware: { status: "MATCHED" as const, reason: null, basis: "model exact",
      catalog: { ...entry, end_of_sale: "2025-01-01", end_of_engineering: "2029-01-01" } } };
    vi.mocked(api.getLifecycle).mockResolvedValue({ as_of: "2026-10-09", summary: {}, devices: [device] });
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(within(table).getByText("2030-01-01")).toBeInTheDocument();
    expect(within(table).queryByText(/End of sale: 2025-01-01/)).toBeNull();
    fireEvent.click(within(table).getByRole("link", { name: "FW-TANGO-04" }));
    const dialog = await screen.findByRole("dialog", { name: /FW-TANGO-04/ });
    expect(within(dialog).getByText(/End of sale: 2025-01-01 · End of engineering: 2029-01-01/)).toBeInTheDocument();
    expect(lifecycleCsv([device])).toContain("Hardware end of engineering");
    expect(lifecycleCsv([device])).toContain("2025-01-01,2029-01-01");
  });
  it("pages the fleet with the standard PaginationFooter and keeps Export lifecycle CSV in the footer bar", async () => {
    const many = Array.from({ length: LIFECYCLE_PAGE + 12 }, (_, i) => ({ ...row(`member-${i}`), hostname: `FW-TANGO-${String(i + 1).padStart(3, "0")}` }));
    vi.mocked(api.getLifecycle).mockResolvedValue({ as_of: "2026-10-09", summary: {}, devices: many });
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    const footer = screen.getByTestId("table-footer");
    expect(within(table).getAllByRole("row")).toHaveLength(LIFECYCLE_PAGE + 1);
    expect(within(footer).getByText(`1–${LIFECYCLE_PAGE} of ${LIFECYCLE_PAGE + 12} devices`)).toBeInTheDocument();
    expect(within(footer).getByRole("button", { name: "Export lifecycle CSV" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: /^Show next/ })).toBeNull();
    const nextPage = within(footer).getByRole("button", { name: "Go to next page" });
    await waitFor(() => expect(nextPage).toBeEnabled());
    fireEvent.click(nextPage);
    expect(within(table).getAllByRole("row")).toHaveLength(13);
    expect(within(footer).getByText(`${LIFECYCLE_PAGE + 1}–${LIFECYCLE_PAGE + 12} of ${LIFECYCLE_PAGE + 12} devices`)).toBeInTheDocument();
    // a new filter resets to the first page
    applySearch("FW-TANGO-0");
    expect(within(table).getAllByRole("row")).toHaveLength(LIFECYCLE_PAGE + 1);
    expect(within(footer).getByText(`1–${LIFECYCLE_PAGE} of ${LIFECYCLE_PAGE + 12} devices`)).toBeInTheDocument();
  });
  it("turns consolidated lifecycle counts into filters under More filters and supports compact tile toggles", async () => {
    const expiredDev = { ...row("dev-exp", "EXPIRED"), hostname: "FW-ALPHA-01", status: "MATCHED" };
    const medDev = { ...row("dev-med", "MEDIUM"), hostname: "FW-BRAVO-02", status: "MATCHED" };
    const needsReviewDev = { ...row("dev-rev", "UNKNOWN"), hostname: "FW-CHARLIE-03", status: "NEEDS_REVIEW" };
    const licSoonDev = { ...row("dev-lic", "LOW"), hostname: "FW-DELTA-04", status: "MATCHED", nearest_license: { label: "2026-11-15", expiry: "2026-11-15", status: "DATED", days_remaining: 30 } };
    const noPatchDev = { ...row("dev-lp", "LOW"), hostname: "FW-ECHO-05", status: "MATCHED", live_patch: { package_take: null, jumbo: null, read_outcome: "EMPTY", observed_at: null, armed: 0, ready: 0, jumbofix: 0, other: 0, missing: true, items: [] } };
    vi.mocked(api.getLifecycle).mockResolvedValue({
      as_of: "2026-12-07T09:00:00Z",
      devices: [expiredDev, medDev, needsReviewDev, licSoonDev, noPatchDev],
      summary: { devices: 5, past_end_of_support: 1, within_180_days: 0, within_365_days: 1, no_lifecycle_data: 0, lifecycle_needs_review: 1, licenses_within_60_days: 1, license_problems: 0, live_patch_not_active: 0, live_patch_missing: 1 },
    });
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(document.querySelector("[data-lifecycle-as-of]")).toHaveTextContent("2026-12-07 12:00 GMT+3");
    const names = () => within(table).getAllByRole("link").map(a => a.textContent);

    // Compact tile toggles Risk = EXPIRED
    fireEvent.click(screen.getByRole("button", { name: /Past end of support/ }));
    expect(names()).toEqual(["FW-ALPHA-01"]);
    fireEvent.click(screen.getByRole("button", { name: /Past end of support/ }));
    expect(names()).toHaveLength(5);

    // Within 365 days via Risk = Medium
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Risk" }));
    fireEvent.click(screen.getByRole("option", { name: "Medium (within 365 days)" }));
    expect(names()).toEqual(["FW-BRAVO-02"]);
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Risk: Medium (within 365 days)" }));

    // Lifecycle needs review, Licenses within 60 days, and No Live Patch package via More filters
    fireEvent.click(screen.getByRole("button", { name: /More filters/ }));
    fireEvent.mouseDown(await screen.findByRole("combobox", { name: "Lifecycle data" }));
    fireEvent.click(screen.getByRole("option", { name: "Lifecycle needs review" }));
    fireEvent.keyDown(screen.getByRole("group", { name: "More filters" }), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("group", { name: "More filters" })).toBeNull());
    expect(names()).toEqual(["FW-CHARLIE-03"]);
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Lifecycle data: Lifecycle needs review" }));

    fireEvent.click(screen.getByRole("button", { name: /More filters/ }));
    fireEvent.mouseDown(await screen.findByRole("combobox", { name: "Licenses" }));
    fireEvent.click(screen.getByRole("option", { name: "Licenses within 60 days" }));
    fireEvent.keyDown(screen.getByRole("group", { name: "More filters" }), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("group", { name: "More filters" })).toBeNull());
    expect(names()).toEqual(["FW-DELTA-04"]);
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Licenses: Licenses within 60 days" }));

    fireEvent.click(screen.getByRole("button", { name: /More filters/ }));
    fireEvent.mouseDown(await screen.findByRole("combobox", { name: "Live Patch" }));
    fireEvent.click(screen.getByRole("option", { name: "No Live Patch package" }));
    fireEvent.keyDown(screen.getByRole("group", { name: "More filters" }), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("group", { name: "More filters" })).toBeNull());
    expect(names()).toEqual(["FW-ECHO-05"]);
  });
  it("hides priority-3 columns at wide width and priority-2 columns at compact width via fitColumns", async () => {
    const rectSpy = vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({
      width: 1280, height: 600, top: 0, left: 0, bottom: 600, right: 1280, x: 0, y: 0, toJSON: () => ({}),
    });
    const wideRender = themed(<LifecycleScreen />);
    const wideTable = await screen.findByRole("table", { name: "Fleet lifecycle" });
    const wideHeaders = within(wideTable).getAllByRole("columnheader").map(h => h.textContent || h.getAttribute("aria-label"));
    expect(wideHeaders).toEqual(["Device / cluster", "Vendor", "Version", "Vulnerabilities", "Vuln score", "HW support", "SW support", "Risk", "Licenses", "Details"]);
    wideRender.unmount();

    rectSpy.mockReturnValue({
      width: 960, height: 600, top: 0, left: 0, bottom: 600, right: 960, x: 0, y: 0, toJSON: () => ({}),
    });
    themed(<LifecycleScreen />);
    const compactTable = await screen.findByRole("table", { name: "Fleet lifecycle" });
    const compactHeaders = within(compactTable).getAllByRole("columnheader").map(h => h.textContent || h.getAttribute("aria-label"));
    expect(compactHeaders).toEqual(["Device / cluster", "Vendor", "Version", "Vulnerabilities", "Vuln score", "Risk", "Details"]);
    rectSpy.mockRestore();
  });
  it("shows empty and failed reads without fabricating data", async () => {
    vi.mocked(api.getLifecycle).mockRejectedValue({ status: 503, body: { error: "UNAVAILABLE" } });
    themed(<LifecycleScreen />);
    expect(await screen.findByText("UNAVAILABLE")).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Fleet lifecycle" })).not.toBeInTheDocument();
  });
  it("shows a compact device lifecycle line", async () => {
    vi.mocked(api.getDeviceLifecycle).mockResolvedValue({ ...row("dev-1"), hardware: { status: "MATCHED", reason: null, basis: "model exact", catalog: entry } });
    themed(<DeviceLifecycleLine deviceId="dev-1" />);
    expect(await screen.findByText(/Hardware support: 2030-01-01/)).toBeInTheDocument();
    expect(api.getDeviceLifecycle).toHaveBeenCalledWith("dev-1");
  });
});

const lic = (o: Partial<api.LifecycleLicense>): api.LifecycleLicense => ({ name: "CPSB-FW", kind: "LICENSE", category: "LICENSE", label: "Permanent", expiry: null, status: "PERMANENT", days_remaining: null, evidence: "DIRECT_DEVICE", ...o });
const patchBlock = (o: Partial<api.LifecycleLivePatch> = {}): api.LifecycleLivePatch => ({ package_take: "42", jumbo: "Jumbo Hotfix Take 99", read_outcome: "COLLECTED", observed_at: "2026-10-09T01:00:00Z",
  armed: 3, ready: 1, jumbofix: 1, other: 0, items: [
    { patch: "PATCH-SYNTH-01", status: "armed", mode: "auto", running: 2, total: 2, installed_at: "2026-09-01T08:30", refs: ["sk000000"] },
    { patch: "PATCH-SYNTH-02", status: "ready", mode: "auto", running: 0, total: 2, installed_at: null, refs: ["CVE-2026-0001", "sk000001"] }], ...o });

describe("license and Live Patch view", () => {
  const problemDevice: LifecycleDevice = { ...row("dev-1"), license_status: "COLLECTED", support_contract_status: "COLLECTED", license_problem: true,
    license_problems: [{ label: "CPSB-IPS", status: "EXPIRED" }], nearest_license: lic({ expiry: "2026-10-06", status: "EXPIRED" }),
    licenses: [lic({}), lic({ name: "CPSB-IPS", expiry: "2026-10-06", label: "2026-10-06", status: "EXPIRED", days_remaining: -3 }),
      lic({ name: "AV", category: "SUBSCRIPTION", kind: "SUBSCRIPTION", expiry: "2026-11-01", label: "2026-11-01", status: "DATED", days_remaining: 23 }),
      lic({ name: "CPAP-SYNTH", category: "SUPPORT_CONTRACT", kind: "SUPPORT_CONTRACT", expiry: "2027-01-01", label: "2027-01-01", status: "DATED", days_remaining: 84 }),
      lic({ name: "Smart Licensing", category: "SMART_LICENSING", kind: "SMART_LICENSING", label: "UNREGISTERED", status: "UNREGISTERED" }),
      lic({ name: "Web Filter", member: "FW-BRAVO-02", evidence: "MANAGER_REPORTED", expiry: "2026-10-20", label: "2026-10-20", status: "DATED", days_remaining: 11 })],
    live_patch: patchBlock() };
  const cleanDevice: LifecycleDevice = { ...row("dev-2"), license_status: "COLLECTED", nearest_license: lic({ expiry: "2027-02-02", status: "DATED" }), live_patch: patchBlock({ ready: 0, items: [] }) };
  const plainDevice: LifecycleDevice = { ...row("device-3"), hostname: "FW-PAPA-03", vendor: "PALOALTO", license_status: "COLLECTED", live_patch: null };
  const unknownDevice: LifecycleDevice = { ...row("device-4"), hostname: "FW-OSCAR-05", vendor: "FORTINET", license_status: "UNKNOWN", live_patch: null,
    license_reads: [{ kind: "fgt_update_info_contract", outcome: "FAILED", reason: "TIMEOUT", item_count: 0, observed_at: null }] };
  const load = (devices: LifecycleDevice[]) => vi.mocked(api.getLifecycle).mockResolvedValue({ as_of: "2026-10-09", devices,
    summary: { devices: devices.length, license_problems: 1, live_patch_not_active: 1, licenses_collected: 3 } });

  it("shows the renamed cards and the compact Licenses and Live Patch columns", async () => {
    load([problemDevice, cleanDevice, plainDevice, unknownDevice]);
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(screen.getByText("License problems")).toBeInTheDocument();
    expect(screen.getByText("Live Patch not active")).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Licenses" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Live Patch" })).toBeInTheDocument();
    expect(within(table).getByText("Problem")).toBeInTheDocument();
    expect(within(table).getAllByText("2027-02-02")).toHaveLength(2);
    expect(within(table).getByText("Collected")).toBeInTheDocument();
    expect(within(table).getByText("Unknown")).toBeInTheDocument();
    expect(within(table).getAllByText("take 42 · 3 armed")).toHaveLength(2);
    expect(within(table).getByText("· 1 not active")).toBeInTheDocument();
    expect(within(table).getAllByText("—").length).toBeGreaterThanOrEqual(2);
    expect(within(table).queryAllByText(/not active/)).toHaveLength(1);
  });

  it("groups the detail by category with the manager note, permanent and state words", async () => {
    load([problemDevice]);
    themed(<LifecycleScreen />);
    fireEvent.click(await screen.findByRole("link", { name: "FW-TANGO-04" }));
    const detail = await screen.findByRole("group", { name: /Details of FW-TANGO-04/ });
    for (const title of ["Subscriptions", "Support contracts"]) expect(within(detail).getByText(title)).toBeInTheDocument();
    expect(within(detail).getByText("CPSB-FW · Permanent")).toBeInTheDocument();
    expect(within(detail).getByText("CPSB-IPS · 2026-10-06 · EXPIRED · expired 3 days ago")).toBeInTheDocument();
    expect(within(detail).getByText("AV · 2026-11-01 · 23 days remaining")).toBeInTheDocument();
    expect(within(detail).getByText(/^Smart Licensing · UNREGISTERED$/)).toBeInTheDocument();
    expect(within(detail).getByText(/Web Filter · FW-BRAVO-02 · 2026-10-20 · 11 days remaining/)).toBeInTheDocument();
    expect(within(detail).getAllByText(/reported by manager/)).toHaveLength(1);
    expect(within(detail).getByText("License problems: CPSB-IPS (EXPIRED)")).toBeInTheDocument();
  });

  it("lists the Live Patch rows with ready shown as installed, not active, GMT+3 timestamp, and references as text", async () => {
    load([problemDevice]);
    themed(<LifecycleScreen />);
    fireEvent.click(await screen.findByRole("link", { name: "FW-TANGO-04" }));
    const list = await screen.findByRole("table", { name: "Live Patch patches" });
    expect(within(list).getByText("PATCH-SYNTH-02")).toBeInTheDocument();
    expect(within(list).getByText("installed, not active")).toBeInTheDocument();
    expect(within(list).queryByText("ready")).toBeNull();
    expect(within(list).getByText("CVE-2026-0001, sk000001")).toBeInTheDocument();
    expect(within(list).getByText("0 of 2")).toBeInTheDocument();
    expect(screen.getByText(/Package take 42 · Jumbo Jumbo Hotfix Take 99 · read COLLECTED · 2026-10-09 04:00 GMT\+3/)).toBeInTheDocument();
  });

  it("shows the read outcomes when collection is UNKNOWN", async () => {
    load([unknownDevice]);
    themed(<LifecycleScreen />);
    fireEvent.click(await screen.findByRole("link", { name: "FW-OSCAR-05" }));
    expect(await screen.findByText(/Read fgt_update_info_contract: FAILED \(TIMEOUT\)/)).toBeInTheDocument();
  });

  it("exports the license problem, the collection per kind and the Live Patch columns", () => {
    const csv = lifecycleCsv([{ ...problemDevice, license_reads: [{ kind: "cp_cplic_print", outcome: "COLLECTED", reason: "OK", item_count: 5, observed_at: null }] }, plainDevice]);
    const [head, first, second] = csv.trim().split("\r\n");
    for (const h of ["License problem", "License collection by kind", "Live Patch package take", "Live Patch armed", "Live Patch ready", "Live Patch jumbofix"]) expect(head).toContain(h);
    expect(first.endsWith(`yes,cp_cplic_print: COLLECTED,42,3,1,1`)).toBe(true);
    expect(second.endsWith(`no,,,,,`)).toBe(true);
  });
});

describe("catalog administration", () => {
  it("masked read-only users see no mutation controls", async () => {
    themed(<LifecycleCatalogPanel onChanged={vi.fn()} />);
    expect(await screen.findByText("Catalog is read-only for this session.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Import lifecycle CSV")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add row" })).not.toBeInTheDocument();
  });
  it("admins can add, edit and delete rows through the existing authenticated API", async () => {
    vi.mocked(api.getLifecycleCatalog).mockResolvedValue({ can_manage: true, entries: [entry] });
    vi.mocked(api.saveLifecycleCatalog).mockResolvedValue({});
    vi.mocked(api.deleteLifecycleCatalog).mockResolvedValue({});
    const changed = vi.fn();
    themed(<LifecycleCatalogPanel onChanged={changed} />);
    fireEvent.change(await screen.findByLabelText(/^Product/), { target: { value: "Example New Appliance" } });
    fireEvent.click(screen.getByRole("button", { name: "Add row" }));
    await waitFor(() => expect(api.saveLifecycleCatalog).toHaveBeenCalledWith(expect.objectContaining({ product: "Example New Appliance" }), undefined));
    await waitFor(() => expect(screen.getByRole("button", { name: "Edit" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    fireEvent.change(screen.getByLabelText("end of support"), { target: { value: "2031-01-01" } });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(api.saveLifecycleCatalog).toHaveBeenCalledWith(expect.objectContaining({ end_of_support: "2031-01-01" }), "row-1"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Delete" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(api.deleteLifecycleCatalog).toHaveBeenCalledWith("row-1"));
    await waitFor(() => expect(changed).toHaveBeenCalledTimes(3));
  });
  it("reports CSV row errors and keeps the catalog visible", async () => {
    vi.mocked(api.getLifecycleCatalog).mockResolvedValue({ can_manage: true, entries: [entry] });
    vi.mocked(api.importLifecycleCatalog).mockRejectedValue({ status: 400, body: { error: "INVALID_CSV", errors: [{ row: 3, reason: "Bad date" }] } });
    const changed = vi.fn();
    themed(<LifecycleCatalogPanel onChanged={changed} />);
    const file = new File(["synthetic csv"], "catalog.csv", { type: "text/csv" });
    Object.defineProperty(file, "text", { value: async () => "synthetic csv" });
    fireEvent.change(await screen.findByLabelText("Import lifecycle CSV"), { target: { files: [file] } });
    expect(await screen.findByText("Row 3: Bad date")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Lifecycle catalog" })).toBeInTheDocument();
    expect(changed).not.toHaveBeenCalled();
  });
});

describe("livePatchCell", () => {
  const patch = (over: Record<string, unknown>) => ({ live_patch: { package_take: "30", jumbo: null, read_outcome: null, observed_at: null,
    armed: 0, ready: 0, jumbofix: 0, other: 0, items: [], ...over } }) as unknown as LifecycleDevice;
  it("says the armed count only when the patch list was read", () => {
    expect(livePatchCell(patch({ read_outcome: "COLLECTED", armed: 3, ready: 1 }))).toBe("take 30 · 3 armed · 1 not active");
    expect(livePatchCell(patch({}))).toBe("take 30 · patches not read");
    expect(livePatchCell(patch({ read_outcome: "FAILED" }))).toBe("take 30 · patches not read");
    expect(livePatchCell(patch({ package_take: null }))).toBe("Not collected");
    expect(livePatchCell({ live_patch: null } as unknown as LifecycleDevice)).toBe("—");
  });
});

describe("first fleet data (2026-11-10)", () => {
  const cp = (over: Record<string, unknown>) => ({ hostname: "FW-TANGO-04", licenses: [], license_status: "COLLECTED", support_contract_status: "COLLECTED",
    license_problem: false, license_problems: [], license_reads: [],
    live_patch: { package_take: "30", jumbo: "R81.20 Jumbo Take 119", read_outcome: "COLLECTED", observed_at: null, armed: 6, ready: 0, idle: 3,
      jumbofix: 0, other: 0, missing: false, items: [], ...over } }) as unknown as LifecycleDevice;

  it("does not call a patch whose process is not running 'not active'", () => {
    expect(livePatchCell(cp({}))).toBe("take 30 · 6 armed");
    themed(<LifecycleDetail d={cp({ items: [
      { patch: "PATCH-I", status: "ready", idle: true, mode: null, running: 0, total: 2, installed_at: null, refs: [] },
      { patch: "PATCH-P", status: "ready", idle: false, mode: null, running: 1, total: 2, installed_at: null, refs: ["CVE-2026-0001"] }] })} />);
    expect(screen.getByText("installed, process not running")).toBeInTheDocument();
    expect(screen.getByText("installed, not active")).toBeInTheDocument();
    expect(screen.getByText(/6 armed · 0 installed, not active · 3 installed, process not running/)).toBeInTheDocument();
  });

  it("names a Gaia device without any Live Patch package", () => {
    const missing = cp({ package_take: null, read_outcome: "EMPTY", armed: 0, idle: 0, missing: true });
    expect(livePatchCell(missing)).toBe("No Live Patch package");
    themed(<LifecycleDetail d={missing} />);
    expect(screen.getByText(/names no Live Patch package/)).toBeInTheDocument();
  });

  it("says how many earlier entries a license row stands for", () => {
    expect(licenseLine({ name: "CPES-SS-PREMIUM", label: "2027-11-13", status: "DATED", expiry: "2027-11-13", days_remaining: 400, earlier_entries: 2 }))
      .toBe("CPES-SS-PREMIUM · 2027-11-13 · 400 days remaining · 2 earlier entries");
    expect(licenseLine({ name: "CPSB-FW", label: "Permanent", status: "PERMANENT", earlier_entries: 0 })).toBe("CPSB-FW · Permanent");
    expect(licenseLine({ name: "Logging Service", label: "2026-06-02", status: "EXPIRED", expiry: "2026-06-02", days_remaining: -129, earlier_entries: 1 }))
      .toBe("Logging Service · 2026-06-02 · EXPIRED · expired 129 days ago · 1 earlier entry");
  });
});

describe("lifecycle vendor sources", () => {
  it("shows a never-loaded online source as unknown age, and no upload control to a read-only session", async () => {
    themed(<LifecycleCatalogPanel onChanged={vi.fn()} />);
    const table = await screen.findByRole("table", { name: "Online lifecycle sources" });
    expect(within(table).getByText("Cisco end-of-life bulletins (online)")).toBeInTheDocument();
    expect(within(table).getByText("Never loaded")).toBeInTheDocument();
    expect(within(table).getByText("UNKNOWN")).toBeInTheDocument();
    expect(screen.queryByLabelText("Upload vendor lifecycle page")).not.toBeInTheDocument();
    expect(screen.getByText(/FortiCloud support portal/)).toBeInTheDocument();
  });

  it("uploads a saved page for the chosen form and reports the counts", async () => {
    vi.mocked(api.getLifecycleCatalog).mockResolvedValue({ can_manage: true, entries: [] });
    vi.mocked(api.uploadLifecycleVendorPage).mockResolvedValue({ upload_id: "up-1", parsed: 40, needs_review: 2, skipped: 5 });
    const changed = vi.fn();
    themed(<LifecycleCatalogPanel onChanged={changed} />);
    const input = await screen.findByLabelText("Upload vendor lifecycle page");
    expect(input).toBeDisabled();
    fireEvent.mouseDown(screen.getByLabelText("Vendor page"));
    fireEvent.click(await screen.findByRole("option", { name: /Check Point Support Life Cycle Policy/ }));
    const file = new File(["<html><table></table></html>"], "page.html", { type: "text/html" });
    Object.defineProperty(file, "text", { value: async () => "<html><table></table></html>" });
    fireEvent.change(screen.getByLabelText("Upload vendor lifecycle page"), { target: { files: [file] } });
    await waitFor(() => expect(api.uploadLifecycleVendorPage).toHaveBeenCalledWith("checkpoint_lifecycle", "<html><table></table></html>"));
    expect(await screen.findByText("Read 40 entries, 2 need review, 5 rows not used")).toBeInTheDocument();
    expect(changed).toHaveBeenCalled();
  });

  it("lists entries that need review with their reason and source", async () => {
    vi.mocked(api.getLifecycleCatalogSources).mockResolvedValue(sourcesBody({ needs_review: [{ entry_id: "e1", vendor: "CHECKPOINT", kind: "SOFTWARE",
      product: "Check Point R81.10.xx", key: "R81.10.XX", source: "checkpoint_lifecycle", origin: "OPERATOR_PAGE", parse_note: "DATE_UNREADABLE",
      source_url: "https://www.checkpoint.com/support-services/support-life-cycle-policy/" }] }));
    themed(<LifecycleCatalogPanel onChanged={vi.fn()} />);
    const table = await screen.findByRole("table", { name: "Lifecycle entries that need review" });
    expect(within(table).getByText("DATE_UNREADABLE")).toBeInTheDocument();
    expect(within(table).getByText("Check Point life cycle page (uploaded page)")).toBeInTheDocument();
  });

  it("shows NOT_EVALUATED parts and a month-only vendor date as the month", async () => {
    const vendorEntry = { ...entry, end_of_support: "2032-02-01", month_only: ["end_of_support"], origin: "OPERATOR_PAGE" as const, source: "checkpoint_lifecycle" };
    vi.mocked(api.getLifecycle).mockResolvedValue({ as_of: "2026-11-13", summary: { devices: 1, lifecycle_not_evaluated: 1 }, devices: [{ ...row("fw-lc-1"),
      status: "NOT_EVALUATED", risk: "NOT_EVALUATED",
      hardware: { status: "MATCHED", reason: null, basis: "model key · Check Point life cycle page (uploaded page)", catalog: vendorEntry },
      software: { status: "NOT_EVALUATED", reason: "Vendor source checkpoint_lifecycle last confirmed this entry 200 days ago (limit 180)", basis: null, catalog: null } }] });
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(within(table).getByText("2032-02")).toBeInTheDocument();
    expect(within(table).getAllByText("Not evaluated").length).toBeGreaterThanOrEqual(2);
    expect(within(table).getByText("NOT_EVALUATED")).toBeInTheDocument();
  });
});

describe("lifecycle reason", () => {
  it("shows the read-only reason of an unmatched device in the basis column and the sentence, not a blank", () => {
    const hw = { status: "NO_LIFECYCLE_DATA" as const, reason_code: "MODEL_MISSING", reason: "Model/version missing", basis: null, catalog: null };
    const sw = { status: "MATCHED" as const, reason: null, basis: "version train · operator entry", catalog: null };
    const d: LifecycleDevice = { ...row("dev-1"), hardware: hw, software: sw, reason: "Hardware: Model/version missing", reason_code: "MODEL_MISSING" };
    expect(lifecycleCells(d)[11]).toBe("version train · operator entry · Hardware: Model/version missing");
    expect(lifecycleSentence(d, null)).toContain("Reason: Hardware: Model/version missing");
    const old = { ...d, reason: undefined, reason_code: undefined };
    expect(lifecycleCells(old)[11]).toBe("Model/version missing · version train · operator entry");
  });
});

describe("lifecycle tabs are part of the address", () => {
  it("opens the tab the address names and writes the tab on a click, leaving the fleet bare", async () => {
    window.history.replaceState(null, "", "/m/inventory/lifecycle?tab=catalog");
    themed(<LifecycleScreen />);
    expect(await screen.findByRole("tab", { name: "Catalog", selected: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Recent upgrades" }));
    expect(window.location.pathname).toBe("/m/inventory/lifecycle");
    expect(new URLSearchParams(window.location.search).get("tab")).toBe("upgrades");
    expect(screen.getByRole("tab", { name: "Recent upgrades", selected: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Fleet" }));
    expect(new URLSearchParams(window.location.search).has("tab")).toBe(false);
    expect(await screen.findByRole("table", { name: "Fleet lifecycle" })).toBeInTheDocument();
  });
  it("follows Back to the tab before", async () => {
    window.history.replaceState(null, "", "/m/inventory/lifecycle");
    themed(<LifecycleScreen />);
    await screen.findByRole("table", { name: "Fleet lifecycle" });
    fireEvent.click(screen.getByRole("tab", { name: "Vulnerabilities" }));
    expect(screen.getByRole("tab", { name: "Vulnerabilities", selected: true })).toBeInTheDocument();
    window.history.back();
    await waitFor(() => expect(screen.getByRole("tab", { name: "Fleet", selected: true })).toBeInTheDocument());
  });
  it("opens the fleet for an unknown tab value, as the address did before tabs had one", async () => {
    window.history.replaceState(null, "", "/?screen=inventory&view=lifecycle&tab=bogus");
    themed(<LifecycleScreen />);
    expect(await screen.findByRole("tab", { name: "Fleet", selected: true })).toBeInTheDocument();
  });
});
