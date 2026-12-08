import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { LifecycleScreen, lifecycleCsv } from "../src/product-modules/inventory/LifecycleScreen";
import {
  ADVISORY_PAGE, AFFECTED_BY_VERSION, CHECKPOINT_COVERAGE, LifecycleVulnerabilitiesPanel, VULN_SCORE_FORMULA,
  VulnerabilityDetail, basisSentence, vendorLink, vulnerabilityBasis, vulnerabilitySummary,
} from "../src/product-modules/inventory/LifecycleVulnerabilitiesPanel";
import * as api from "../src/auth/adminApi";
import type { LifecycleAdvisory, LifecycleAdvisoryDevice, LifecycleFixRule, LifecycleAdvisorySource, LifecycleDevice, LifecycleVulnerabilities } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async importOriginal => ({
  ...await importOriginal<typeof import("../src/auth/adminApi")>(),
  getLifecycle: vi.fn(), getDeviceLifecycle: vi.fn(), getLifecycleCatalog: vi.fn(), getLifecycleCatalogSources: vi.fn(),
  getLifecycleAdvisories: vi.fn(), getLifecycleAdvisory: vi.fn(), getLifecycleAdvisorySources: vi.fn(), decideLifecycleFixRule: vi.fn(),
}));

function themed(node: React.ReactNode) { return render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>); }
const noMatch = { status: "NO_LIFECYCLE_DATA" as const, reason: "No catalog match", basis: null, catalog: null };
const device = (id: string, hostname: string, vulnerabilities?: LifecycleVulnerabilities | null, over: Partial<LifecycleDevice> = {}): LifecycleDevice => ({
  device_id: id, hostname, cluster_member_ref: null, vendor: "PALOALTO", model: "Example Appliance", software_version: "11.1.4-h7",
  hardware: noMatch, software: noMatch, status: "NO_LIFECYCLE_DATA", risk: "UNKNOWN", support_days: null, next_milestone: null,
  nearest_license: null, licenses: [], license_status: "COLLECTED", support_contract_status: "COLLECTED", live_patch: null,
  ...(vulnerabilities === undefined ? {} : { vulnerabilities }), ...over,
});
const compared = { source: "paloalto", advisories: 359, oldest: "2019-01-09", newest: "2026-11-08", loaded_at: "2026-11-09T03:00:00Z", age_days: 1 };
const evaluated = (over: Partial<LifecycleVulnerabilities> = {}): LifecycleVulnerabilities => ({ state: "EVALUATED", reason: null, product_key: "paloalto:pan-os",
  affected: 0, affected_exploited: 0, affected_critical_high: 0, not_evaluable: 0, fixed: 0, worst_severity: null, compared, ...over });
const unjudged = (state: LifecycleVulnerabilities["state"], reason: LifecycleVulnerabilities["reason"]): LifecycleVulnerabilities => ({ state, reason, product_key: null,
  affected: 0, affected_exploited: 0, affected_critical_high: 0, not_evaluable: 0, fixed: 0, worst_severity: null, compared: null });

const exploitedDevice = device("d-exploited", "FW-TANGO-04", evaluated({ affected: 3, affected_exploited: 2, affected_critical_high: 2, not_evaluable: 1, fixed: 4, worst_severity: "CRITICAL" }));
const affectedDevice = device("d-affected", "FW-JULIET-06", evaluated({ affected: 1, affected_critical_high: 0, worst_severity: "MEDIUM" }));
const cleanDevice = device("d-clean", "FW-BRAVO-02", evaluated({ fixed: 12 }));
const partlyJudgedDevice = device("d-partly", "FW-PAPA-03", evaluated({ not_evaluable: 2 }));
const neverLoadedDevice = device("d-never", "FW-OSCAR-05", unjudged("NOT_EVALUATED", "SOURCE_NEVER_LOADED"), { vendor: "FORTINET", software_version: "v7.4.3 build2573" });
const staleDevice = device("d-stale", "FW-SIERRA-07", unjudged("NOT_EVALUATED", "SOURCE_STALE"), { vendor: "CISCO_ASA", software_version: "9.18(4)22" });
const notCoveredDevice = device("d-uncovered", "CLS-ROMEO-01", unjudged("NOT_COVERED", "NO_COMPARATOR"), { vendor: "CHECKPOINT", software_version: "R81.20 Jumbo Hotfix Take 99" });
const versionUnknownDevice = device("d-noversion", "FW-KILO-08", unjudged("VERSION_UNKNOWN", "VERSION_MISSING"), { software_version: null });
const legacyDevice = device("d-legacy", "FW-LIMA-09");
// Server order on purpose: the device under an exploited advisory is last.
const fleet = [cleanDevice, notCoveredDevice, neverLoadedDevice, staleDevice, versionUnknownDevice, partlyJudgedDevice, legacyDevice, affectedDevice, exploitedDevice];
const loadFleet = (devices: LifecycleDevice[], summary: Record<string, number | null> = {}) =>
  vi.mocked(api.getLifecycle).mockResolvedValue({ as_of: "2026-11-10", devices, summary: { devices: devices.length, ...summary } });
const rowOf = (table: HTMLElement, hostname: string) => within(table).getByText(hostname).closest("tr") as HTMLElement;

const advisory = (id: string, over: Partial<LifecycleAdvisory> = {}): LifecycleAdvisory => ({ advisory_id: id, source: "paloalto", title: `Synthetic advisory ${id}`,
  severity: "HIGH", cvss_score: 8.1, cve_ids: [], exploited: false, exploited_since: null, published_on: "2026-10-01", updated_on: "2026-10-01",
  source_url: "https://vendor.example/advisories/one", parse_state: "PARSED", parse_note: null, devices: { affected: 0, fixed: 1, not_affected: 0, not_evaluable: 0 }, ...over });
const exploitedAdvisory = advisory("paloalto:CVE-2026-0001", { title: "Synthetic command injection in the management interface", severity: "CRITICAL", cvss_score: 9.8,
  cve_ids: ["CVE-2026-0001"], exploited: true, exploited_since: "2026-10-20", updated_on: "2026-10-22", devices: { affected: 2, fixed: 3, not_affected: 1, not_evaluable: 1 } });
const mediumAdvisory = advisory("fortinet:FG-IR-26-150", { source: "fortinet", title: "Synthetic buffer overflow in the web portal", severity: "MEDIUM", cvss_score: 5.4,
  cve_ids: ["CVE-2026-0002", "CVE-2026-0003"], devices: { affected: 1, fixed: 0, not_affected: 0, not_evaluable: 0 } });
const reviewAdvisory = advisory("paloalto:CVE-2026-0004", { title: "Synthetic advisory in an unrecognised form", severity: "UNKNOWN", cvss_score: null, cve_ids: ["CVE-2026-0004"],
  parse_state: "NEEDS_REVIEW", parse_note: "SELF_CHECK_FAILED", devices: { affected: 0, fixed: 0, not_affected: 0, not_evaluable: 5 } });
const fixedOnlyAdvisory = advisory("cisco:cisco-sa-synthetic-0005", { source: "cisco", title: "Synthetic denial of service", severity: "HIGH", exploited: true, exploited_since: "2026-09-01",
  cve_ids: ["CVE-2026-0005"], devices: { affected: 0, fixed: 6, not_affected: 0, not_evaluable: 0 } });
const advisories = [exploitedAdvisory, mediumAdvisory, reviewAdvisory, fixedOnlyAdvisory];
const source = (key: string, over: Partial<LifecycleAdvisorySource> = {}): LifecycleAdvisorySource => ({ source: key, last_run_at: "2026-11-09T03:00:00Z", outcome: "OK", reason: null,
  advisories: 359, needs_review: 0, oldest: "2019-01-09", newest: "2026-11-08", age_days: 1, age_state: "OK", ...over });
const never = (key: string): LifecycleAdvisorySource => source(key, { last_run_at: null, outcome: null, advisories: 0, oldest: null, newest: null, age_days: null, age_state: "NEVER" });
const sources = [source("paloalto", { needs_review: 4 }), source("fortinet", { advisories: 50, age_days: 9, age_state: "AMBER", outcome: "PARTIAL", reason: "DOCUMENT_TOO_LARGE" }),
  source("cisco", { advisories: 20, age_days: 41, age_state: "RED", outcome: "FAILED", reason: "TLS_VALIDATION" }), source("cisa_kev", { advisories: 1200 })];
const loadTab = (list: LifecycleAdvisory[] = advisories, sourceRows: LifecycleAdvisorySource[] = sources) => {
  vi.mocked(api.getLifecycleAdvisories).mockResolvedValue({ as_of: "2026-11-10T05:00:00Z", advisories: list });
  vi.mocked(api.getLifecycleAdvisorySources).mockResolvedValue({ sources: sourceRows });
};
const detailRow = (hostname: string, verdict: LifecycleAdvisoryDevice["verdict"], basis: string, over: Partial<LifecycleAdvisoryDevice> = {}): LifecycleAdvisoryDevice =>
  ({ advisory_id: "paloalto:CVE-2026-0001", device_id: `id-${hostname}`, hostname, vendor: "PALOALTO", version: "11.1.4-h7", verdict, basis, fixed_text: null, ...over });

beforeEach(() => {
  vi.clearAllMocks();
  window.history.replaceState(null, "", "/");
  loadFleet(fleet, { vuln_devices_exploited: 1, vuln_devices_affected: 2, vuln_devices_not_evaluated: 3, vuln_oldest_source_age_days: 9 });
  vi.mocked(api.getLifecycleCatalog).mockResolvedValue({ can_manage: false, entries: [] });
  vi.mocked(api.getLifecycleCatalogSources).mockResolvedValue({ feeds: [], page_forms: [], uploads: [], needs_review: [], vendor_entries: 0, hand_loaded_fresh_days: 180 });
  loadTab();
});

describe("Fleet tab: the Vulnerabilities cell", () => {
  it("words every device state and keeps the exploited marker the loudest thing on the row", async () => {
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(within(table).getByRole("columnheader", { name: "Vulnerabilities" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Vuln score" })).toBeInTheDocument();
    expect(within(table).getAllByRole("columnheader").map(h => h.textContent).slice(3, 6)).toEqual(["Version", "Vulnerabilities", "Vuln score"]);

    const exploited = rowOf(table, "FW-TANGO-04");
    expect(within(exploited).getByText("3 affected").closest("[data-pill]")).toHaveAttribute("data-pill", "neutral");
    expect(within(exploited).getByText("2 exploited").closest("[data-pill]")).toHaveAttribute("data-pill", "neutral");
    expect(within(exploited).getByText("2 critical or high · 1 could not be judged")).toBeInTheDocument();
    expect(exploited.querySelector("[data-vuln-score-value]")).toHaveTextContent("97");
    expect(exploited.querySelector("[data-vuln-level]")).toHaveAttribute("data-vuln-level", "CRITICAL");
    expect(exploited.querySelector("[data-vuln-level]")).toHaveAttribute("data-emphasis", "filled");
    expect(exploited.querySelector("[data-vuln-level]")).toHaveAttribute("data-pill", "bad");
    expect(table.querySelectorAll('[data-pill="bad"]')).toHaveLength(1);

    const affected = rowOf(table, "FW-JULIET-06");
    expect(within(affected).getByText("1 affected")).toBeInTheDocument();
    expect(within(affected).queryByText(/exploited/)).toBeNull();
    expect(affected.querySelector("[data-vuln-score-value]")).toHaveTextContent("12");
    expect(affected.querySelector("[data-vuln-level]")).toHaveAttribute("data-vuln-level", "LOW");

    const clean = rowOf(table, "FW-BRAVO-02");
    expect(within(clean.querySelector("[data-vulnerability]") as HTMLElement).getByText("None affected")).toBeInTheDocument();
    expect(within(clean).getByText("of 359 advisories, loaded 1 d ago")).toBeInTheDocument();
    expect(clean.querySelector("[data-vuln-score-value]")).toHaveTextContent("0");
    expect(clean.querySelector("[data-vuln-level]")).toHaveAttribute("data-vuln-level", "None affected");

    const partly = rowOf(table, "FW-PAPA-03");
    expect(within(partly).getByText("None affected")).toBeInTheDocument();
    expect(within(partly).getByText("2 could not be judged")).toBeInTheDocument();
    expect(partly.querySelector("[data-vuln-score-value]")).toBeNull();
    expect(partly.querySelector("[data-vuln-level]")).toHaveAttribute("data-vuln-level", "Not evaluated");

    const oscar = rowOf(table, "FW-OSCAR-05");
    expect(within(oscar.querySelector("[data-vulnerability]") as HTMLElement).getByText("Not evaluated").closest("[data-pill]")).toHaveAttribute("data-pill", "unknown");
    expect(oscar.querySelector("[data-vuln-score-value]")).toBeNull();
    expect(oscar.querySelector("[data-vuln-level]")).toHaveAttribute("data-vuln-level", "Not evaluated");
    expect(within(oscar).getByText("advisory source never loaded")).toBeInTheDocument();
    expect(within(rowOf(table, "FW-SIERRA-07")).getByText("advisory source older than 30 days")).toBeInTheDocument();
    expect(within(rowOf(table, "CLS-ROMEO-01")).getByText("No advisory source for this product")).toBeInTheDocument();
    expect(within(rowOf(table, "FW-KILO-08")).getByText("Version not known")).toBeInTheDocument();
    expect(within(rowOf(table, "FW-KILO-08")).getByText("no software version stored")).toBeInTheDocument();
  });

  it("never green: a device that was not judged shows no positive wording and no positive colour", async () => {
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    for (const hostname of ["FW-OSCAR-05", "FW-SIERRA-07", "CLS-ROMEO-01", "FW-KILO-08", "FW-LIMA-09"]) {
      const row = rowOf(table, hostname);
      expect(row.textContent).not.toMatch(/none affected|no findings|not affected|up to date|secure|safe|clean|\bok\b|✓|✔/i);
      expect(row.querySelector('[data-pill="ok"]')).toBeNull();
    }
    // Nothing on the whole table is green, a clean device included: it is plain text with what it was compared against.
    expect(table.querySelector('[data-pill="ok"]')).toBeNull();
    expect(vulnerabilitySummary(evaluated({ compared: null }))).toBe("None affected");
    expect(vulnerabilityBasis(evaluated({ compared: null }))).toBe("comparison basis not reported");
    expect(vulnerabilitySummary(null)).toBe("No vulnerability data");
    expect(vulnerabilitySummary({ state: "SOMETHING_NEW" } as unknown as LifecycleVulnerabilities)).toBe("Not evaluated · SOMETHING_NEW");
  });

  it("puts devices under an exploited advisory first, then the other affected devices, and filters by state", async () => {
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    const names = () => within(table).getAllByRole("link").map(a => a.textContent);
    expect(names().slice(0, 3)).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02"]);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Vulnerability state" }));
    fireEvent.click(screen.getByRole("option", { name: "Not evaluated" }));
    expect(names()).toEqual(["FW-OSCAR-05", "FW-SIERRA-07", "FW-KILO-08"]);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Vulnerability state" }));
    fireEvent.click(screen.getByRole("option", { name: "Exploited advisory" }));
    expect(names()).toEqual(["FW-TANGO-04"]);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Vulnerability state" }));
    fireEvent.click(screen.getByRole("option", { name: "Any vulnerability state" }));
    const searchBox = screen.getByLabelText("Search lifecycle");
    fireEvent.change(searchBox, { target: { value: "exploited" } });
    fireEvent.keyDown(searchBox, { key: "Enter" });
    expect(names()).toEqual(["FW-TANGO-04"]);
  });

  it("shows the four KpiCards with numeric age (0 for today), neutral figures, and UNKNOWN when the backend sent no counter", async () => {
    themed(<LifecycleScreen />);
    await screen.findByRole("table", { name: "Fleet lifecycle" });
    const cards = screen.getByRole("group", { name: "Vulnerability summary" });
    const card = (key: string) => cards.querySelector(`[data-vulnerability-card="${key}"]`) as HTMLElement;
    expect(card("vuln_devices_exploited").querySelector("[data-kpi-figure]")).toHaveTextContent("1");
    expect(card("vuln_devices_exploited")).toHaveTextContent("Devices with an exploited advisory");
    expect(card("vuln_devices_affected").querySelector("[data-kpi-figure]")).toHaveTextContent("2");
    expect(card("vuln_devices_affected")).toHaveTextContent("Devices affected by an advisory");
    expect(card("vuln_devices_not_evaluated").querySelector("[data-kpi-figure]")).toHaveTextContent("3");
    expect(card("vuln_devices_not_evaluated")).toHaveTextContent("Devices not evaluated");
    expect(card("vuln_oldest_source_age_days").querySelector("[data-kpi-figure]")).toHaveTextContent("9");
    expect(card("vuln_oldest_source_age_days")).toHaveTextContent("days");
    expect(card("vuln_oldest_source_age_days").querySelector('[data-fact="advisory:source-age"]')).toHaveAttribute("data-pill", "warn");
    // a count is said with what it was counted over, and the devices outside the check are not left out of sight
    expect(card("vuln_devices_exploited")).toHaveTextContent("of 4 evaluated");
    expect(card("vuln_devices_not_evaluated")).toHaveTextContent("1 more without an advisory source");
    // the vulnerability cards come before the lifecycle cards
    expect(cards.compareDocumentPosition(screen.getByText("Past end of support")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getAllByText(/Exploited: the advisory is listed in the CISA Known Exploited Vulnerabilities catalog/)).toHaveLength(1);
    // the consolidated compact tiles are present
    expect(screen.getByText("Past end of support")).toBeInTheDocument();
    expect(screen.getByText("Live Patch not active")).toBeInTheDocument();
  });

  it("renders 0 days as a numeric KPI figure with 'Loaded today' rather than using 'today' as the figure", async () => {
    loadFleet(fleet, { vuln_devices_exploited: 0, vuln_devices_affected: 0, vuln_devices_not_evaluated: 0, vuln_oldest_source_age_days: 0 });
    themed(<LifecycleScreen />);
    await screen.findByRole("table", { name: "Fleet lifecycle" });
    const ageCard = screen.getByRole("group", { name: "Vulnerability summary" }).querySelector('[data-vulnerability-card="vuln_oldest_source_age_days"]') as HTMLElement;
    expect(ageCard.querySelector("[data-kpi-figure]")).toHaveTextContent("0");
    expect(ageCard).toHaveTextContent("days");
    expect(ageCard).toHaveTextContent("Loaded today");
    expect(ageCard.querySelector('[data-fact="advisory:source-age"]')).toBeNull();
  });

  it("still renders a payload without vulnerabilities (older backend)", async () => {
    loadFleet([legacyDevice, device("d-null", "FW-MIKE-10", null)]);
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(within(table).getAllByText("No vulnerability data")).toHaveLength(2);
    const cards = screen.getByRole("group", { name: "Vulnerability summary" });
    expect(within(cards).getAllByText("UNKNOWN")).toHaveLength(4);
    expect(within(cards).queryByText("0")).toBeNull();
    fireEvent.click(within(table).getByRole("link", { name: "FW-LIMA-09" }));
    expect(within(await screen.findByRole("group", { name: /Details of FW-LIMA-09/ })).queryByText("Vulnerabilities")).toBeNull();
  });

  it("carries the counts and the comparison basis in the detail drawer", async () => {
    loadFleet([exploitedDevice, neverLoadedDevice]);
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    fireEvent.click(within(rowOf(table, "FW-TANGO-04")).getByRole("link", { name: "FW-TANGO-04" }));
    const detail = await screen.findByRole("group", { name: /Details of FW-TANGO-04/ });
    expect(within(detail).getByText("3 advisories name this version as affected · 2 exploited · 2 critical or high · worst severity Critical · 4 fixed in this version · 1 could not be judged")).toBeInTheDocument();
    expect(within(detail).getByText(/^Compared against Palo Alto Networks: 359 advisories from 2019-01-09 to 2026-11-08, loaded 1 d ago \(2026-11-09 06:00 GMT\+3\)$/)).toBeInTheDocument();
    expect(within(detail).getByText(/Affected by version; exposure depends on configuration\./)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(within(rowOf(table, "FW-OSCAR-05")).getByRole("link", { name: "FW-OSCAR-05" }));
    expect(within(await screen.findByRole("group", { name: /Details of FW-OSCAR-05/ }))
      .getByText("Not evaluated · advisory source never loaded. This device is not known to be unaffected.")).toBeInTheDocument();
  });

  it("exports the vulnerability columns: numbers for a judged device, blanks for one that was not", () => {
    const [head, first, second, third] = lifecycleCsv([exploitedDevice, neverLoadedDevice, legacyDevice]).trim().split("\r\n");
    const columns = head.split(",");
    expect(columns.slice(3, 5)).toEqual(["Version", "Vulnerabilities"]);
    for (const h of ["Vulnerability state", "Vulnerability reason", "Advisories affecting", "Affecting and exploited", "Affecting and critical or high", "Advisories not judged",
      "Advisories fixed", "Worst severity", "Advisory source", "Advisories compared", "Oldest advisory", "Newest advisory", "Advisory source age (days)"]) expect(columns).toContain(h);
    expect(columns.slice(-6)).toEqual(["License problem", "License collection by kind", "Live Patch package take", "Live Patch armed", "Live Patch ready", "Live Patch jumbofix"]);
    expect(first).toContain("3 affected · 2 exploited · 1 could not be judged");
    expect(first).toContain("EVALUATED,,3,2,2,1,4,Critical,Palo Alto Networks,359,2019-01-09,2026-11-08,1");
    expect(second).toContain("Not evaluated · advisory source never loaded");
    expect(second).toContain("NOT_EVALUATED,SOURCE_NEVER_LOADED,,,,,,,,,,,");
    expect(third).toContain("No vulnerability data");
    expect(third.split(",")).toHaveLength(columns.length);
  });

  it("shows the score formula tooltip on the Vuln score column header and sorts without altering the default order", async () => {
    const scoredFleet = [
      device("d-clean", "FW-BRAVO-02", evaluated({ fixed: 10 })),
      device("d-uneval", "FW-OSCAR-05", unjudged("NOT_EVALUATED", "SOURCE_NEVER_LOADED")),
      device("d-low", "FW-JULIET-06", evaluated({ affected: 1, affected_low: 1, worst_severity: "LOW" })),
      device("d-elevated", "FW-PAPA-03", evaluated({ affected: 1, affected_high: 1, affected_critical_high: 1, worst_severity: "HIGH" })),
      device("d-highrisk", "FW-SIERRA-07", evaluated({ affected: 2, affected_critical: 2, affected_critical_high: 2, worst_severity: "CRITICAL" })),
      device("d-exploited", "FW-TANGO-04", evaluated({ affected: 1, affected_exploited: 1, affected_critical: 1, affected_critical_high: 1, worst_severity: "CRITICAL" })),
    ];
    loadFleet(scoredFleet);
    themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    const names = () => within(table).getAllByRole("link").map(a => a.textContent);
    const defaultOrder = ["FW-TANGO-04", "FW-PAPA-03", "FW-SIERRA-07", "FW-JULIET-06", "FW-BRAVO-02", "FW-OSCAR-05"];
    // Default order is unchanged: exploited first, critical/high in server order (PAPA before SIERRA), other affected, then rest in server order.
    expect(names()).toEqual(defaultOrder);

    const header = within(table).getByRole("columnheader", { name: "Vuln score" });
    const sortButton = within(header).getByRole("button", { name: "Vuln score" });
    fireEvent.mouseOver(within(header).getByText("Vuln score"));
    const tooltip = await screen.findByRole("tooltip");
    expect(tooltip).toHaveTextContent(VULN_SCORE_FORMULA);

    // First click: descending by score (92, 75, 40, 10, 0), with Not evaluated last.
    fireEvent.click(sortButton);
    expect(header).toHaveAttribute("aria-sort", "descending");
    expect(names()).toEqual(["FW-TANGO-04", "FW-SIERRA-07", "FW-PAPA-03", "FW-JULIET-06", "FW-BRAVO-02", "FW-OSCAR-05"]);

    // Second click: ascending by score (0, 10, 40, 75, 92), with Not evaluated still last (never treated as 0).
    fireEvent.click(sortButton);
    expect(header).toHaveAttribute("aria-sort", "ascending");
    expect(names()).toEqual(["FW-BRAVO-02", "FW-JULIET-06", "FW-PAPA-03", "FW-SIERRA-07", "FW-TANGO-04", "FW-OSCAR-05"]);

    // Third click: back to the unchanged default order.
    fireEvent.click(sortButton);
    expect(header).not.toHaveAttribute("aria-sort");
    expect(names()).toEqual(defaultOrder);
  });

  it("filters rows and CSV export by multi-select Vulnerability severity and persists the selection in the URL query", async () => {
    const richFleet = [
      device("d-exp", "FW-TANGO-04", evaluated({ affected: 2, affected_exploited: 1, affected_critical: 1, affected_low: 1, affected_critical_high: 1, worst_severity: "CRITICAL" })),
      device("d-crit", "FW-SIERRA-07", evaluated({ affected: 1, affected_critical: 1, affected_critical_high: 1, worst_severity: "CRITICAL" })),
      device("d-high", "FW-PAPA-03", evaluated({ affected: 1, affected_high: 1, affected_critical_high: 1, worst_severity: "HIGH" })),
      device("d-med", "FW-JULIET-06", evaluated({ affected: 1, affected_medium: 1, worst_severity: "MEDIUM" })),
      device("d-none", "FW-BRAVO-02", evaluated({ fixed: 8 })),
      device("d-unjudged", "FW-KILO-08", evaluated({ not_evaluable: 2 })),
      device("d-never", "FW-OSCAR-05", unjudged("NOT_EVALUATED", "SOURCE_NEVER_LOADED")),
    ];
    loadFleet(richFleet);
    window.history.replaceState(null, "", "/?screen=inventory&view=lifecycle&vuln_severity=high,exploited");
    const firstRender = themed(<LifecycleScreen />);
    const table = await screen.findByRole("table", { name: "Fleet lifecycle" });
    const names = () => within(table).getAllByRole("link").map(a => a.textContent);
    // Restored from initial URL query (?vuln_severity=high,exploited)
    expect(names()).toEqual(["FW-TANGO-04", "FW-PAPA-03"]);

    const combo = screen.getByRole("combobox", { name: "Vulnerability severity" });
    expect(combo).toHaveTextContent("High, Exploited (CISA KEV)");
    fireEvent.mouseDown(combo);
    // Deselect High and Exploited, select Critical and None affected
    fireEvent.click(screen.getByRole("option", { name: "High" }));
    fireEvent.click(screen.getByRole("option", { name: "Exploited (CISA KEV)" }));
    fireEvent.click(screen.getByRole("option", { name: "Critical" }));
    fireEvent.click(screen.getByRole("option", { name: "None affected" }));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    expect(names()).toEqual(["FW-TANGO-04", "FW-SIERRA-07", "FW-BRAVO-02"]);
    expect(new URLSearchParams(window.location.search).get("vuln_severity")).toBe("critical,none");
    expect(new URLSearchParams(window.location.search).get("screen")).toBe("inventory");

    // Verify CSV export receives only the filtered rows
    const createUrl = vi.fn(() => "blob:synthetic");
    const revokeUrl = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { configurable: true, writable: true, value: createUrl });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, writable: true, value: revokeUrl });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await waitFor(() => expect(screen.getByRole("button", { name: "Export lifecycle CSV" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export lifecycle CSV" }));
    expect(createUrl).toHaveBeenCalledTimes(1);
    const exportedBlob = (createUrl.mock.calls[0] as unknown as [Blob])[0];
    const csvText = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error);
      reader.readAsText(exportedBlob);
    });
    expect(csvText).toContain("FW-TANGO-04");
    expect(csvText).toContain("FW-SIERRA-07");
    expect(csvText).toContain("FW-BRAVO-02");
    expect(csvText).not.toContain("FW-PAPA-03");
    expect(csvText).not.toContain("FW-JULIET-06");
    expect(csvText).not.toContain("FW-KILO-08");
    expect(csvText).not.toContain("FW-OSCAR-05");
    clickSpy.mockRestore();

    // Deselecting all options clears vuln_severity from the URL query
    fireEvent.mouseDown(combo);
    fireEvent.click(screen.getByRole("option", { name: "Critical" }));
    fireEvent.click(screen.getByRole("option", { name: "None affected" }));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    expect(new URLSearchParams(window.location.search).get("vuln_severity")).toBeNull();
    expect(names()).toHaveLength(richFleet.length);
    firstRender.unmount();
  });
});

describe("Vulnerabilities tab", () => {
  it("is the third tab and lists sources and advisories with the counts line", async () => {
    themed(<LifecycleScreen />);
    await screen.findByRole("table", { name: "Fleet lifecycle" });
    expect(screen.getAllByRole("tab").map(t => t.textContent)).toEqual(["Fleet", "Catalog", "Vulnerabilities", "Recent upgrades"]);
    fireEvent.click(screen.getByRole("tab", { name: "Vulnerabilities" }));
    const list = await screen.findByRole("table", { name: "Security advisories" });
    expect(within(list).getAllByRole("columnheader").map(h => h.textContent)).toEqual(["Severity", "Advisory", "Exploited", "Devices", "Published", "Vendor page"]);
    expect(document.querySelector("[data-advisory-counts]")).toHaveTextContent(
      "4 advisories concern this fleet · 2 affect at least one device · 1 of those exploited · 1 not read in full · as of 2026-11-10 08:00 GMT+3.");
    expect(screen.getAllByText(/Exploited: listed in the CISA Known Exploited Vulnerabilities catalog/)).toHaveLength(1);

    const first = list.querySelector('[data-advisory="paloalto:CVE-2026-0001"]') as HTMLElement;
    expect(within(first).getByText("Critical")).toBeInTheDocument();
    expect(within(first).getByText("CVSS 9.8")).toBeInTheDocument();
    expect(within(first).getByText("Synthetic command injection in the management interface")).toBeInTheDocument();
    expect(within(first).getByText("Palo Alto Networks · paloalto:CVE-2026-0001")).toBeInTheDocument();
    expect(first.querySelector('[data-fact="advisory:exploited"]')).toHaveTextContent("Exploited · since 2026-10-20");
    expect(first.querySelector('[data-fact="advisory:exploited"]')).toHaveAttribute("data-pill", "bad");
    expect(first.querySelector('[data-fact="advisory:affected"]')).toHaveTextContent("2 affected");
    expect(within(first).getByText("3 fixed · 1 not affected · 1 could not be judged")).toBeInTheDocument();
    expect(within(first).getByText("2026-10-01")).toBeInTheDocument();
    expect(within(first).getByText("updated 2026-10-22")).toBeInTheDocument();

    const second = list.querySelector('[data-advisory="fortinet:FG-IR-26-150"]') as HTMLElement;
    expect(within(second).getByText("CVE-2026-0002, CVE-2026-0003")).toBeInTheDocument();
    expect(within(second).getByText("—")).toBeInTheDocument();
    // exploited in the wild but no device of this fleet is affected: said, not red, and never green
    const fixedOnly = list.querySelector('[data-advisory="cisco:cisco-sa-synthetic-0005"]') as HTMLElement;
    expect(fixedOnly.querySelector('[data-fact="advisory:exploited"]')).toHaveAttribute("data-pill", "neutral");
    expect(within(fixedOnly).getByText("None affected")).toBeInTheDocument();
    expect(within(fixedOnly).getByText("6 fixed")).toBeInTheDocument();
    expect(list.querySelector('[data-pill="ok"]')).toBeNull();
  });

  it("filters by text, by 'exploited only' and by severity", async () => {
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    const ids = () => [...list.querySelectorAll("[data-advisory]")].map(r => r.getAttribute("data-advisory"));
    expect(ids()).toEqual(advisories.map(a => a.advisory_id));
    fireEvent.change(screen.getByLabelText("Search advisories"), { target: { value: "cve-2026-0003" } });
    expect(ids()).toEqual(["fortinet:FG-IR-26-150"]);
    fireEvent.change(screen.getByLabelText("Search advisories"), { target: { value: "no such advisory" } });
    expect(within(list).getByText("No advisories match these filters")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search advisories"), { target: { value: "" } });
    fireEvent.click(screen.getByLabelText("Exploited only"));
    expect(ids()).toEqual(["paloalto:CVE-2026-0001", "cisco:cisco-sa-synthetic-0005"]);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Severity" }));
    fireEvent.click(screen.getByRole("option", { name: "Critical" }));
    expect(ids()).toEqual(["paloalto:CVE-2026-0001"]);
    fireEvent.click(screen.getByLabelText("Exploited only"));
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Severity" }));
    fireEvent.click(screen.getByRole("option", { name: "Medium" }));
    expect(ids()).toEqual(["fortinet:FG-IR-26-150"]);
  });

  it("opens a row: verdict, version compared, the basis in plain words, the fix statement, and the version sentence once", async () => {
    vi.mocked(api.getLifecycleAdvisory).mockResolvedValue({ advisory: exploitedAdvisory, devices: [
      detailRow("FW-BRAVO-02", "FIXED", "AT_OR_ABOVE_FIX", { version: "11.1.6-h1", fixed_text: "11.1.4-h9, 11.1.6" }),
      detailRow("FW-TANGO-04", "AFFECTED", "IN_RANGE", { fixed_text: "11.1.4-h9, 11.1.6" }),
      detailRow("FW-JULIET-06", "AFFECTED", "BELOW_HOTFIX", { version: "11.1.4-h2" }),
      detailRow("FW-PAPA-03", "NOT_AFFECTED", "TRAIN_UNAFFECTED", { version: "10.2.9" }),
      detailRow("FW-KILO-08", "NOT_EVALUABLE", "VERSION_UNPARSED", { version: null }),
      detailRow("FW-LIMA-09", "NOT_AFFECTED", "BRAND_NEW_CODE_WORD", { version: "10.2.9" }),
    ] });
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    expect(api.getLifecycleAdvisory).not.toHaveBeenCalled();
    const row = list.querySelector('[data-advisory="paloalto:CVE-2026-0001"]') as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Show 7 devices" }));
    const devices = await screen.findByRole("table", { name: "Devices judged against paloalto:CVE-2026-0001" });
    expect(api.getLifecycleAdvisory).toHaveBeenCalledWith("paloalto:CVE-2026-0001");
    expect(within(devices).getAllByRole("columnheader").map(h => h.textContent)).toEqual(["Device", "Vendor", "Version compared", "Verdict", "Basis", "Vendor fix statement"]);
    // affected devices first, then the ones that were not judged
    expect(within(devices).getAllByRole("link").map(a => a.textContent)).toEqual(["FW-TANGO-04", "FW-JULIET-06", "FW-KILO-08", "FW-BRAVO-02", "FW-PAPA-03", "FW-LIMA-09"]);
    const tango = rowOf(devices, "FW-TANGO-04");
    expect(within(tango).getByText("Affected").closest("[data-pill]")).toHaveAttribute("data-pill", "bad");
    expect(within(tango).getByText("11.1.4-h7")).toBeInTheDocument();
    expect(within(tango).getByText("The version lies inside the affected range.")).toBeInTheDocument();
    expect(within(tango).getByText("11.1.4-h9, 11.1.6")).toBeInTheDocument();
    expect(within(rowOf(devices, "FW-JULIET-06")).getByText("The version is below the hotfix the vendor names as fixed.")).toBeInTheDocument();
    expect(within(rowOf(devices, "FW-BRAVO-02")).getByText("Fixed")).toBeInTheDocument();
    expect(within(rowOf(devices, "FW-BRAVO-02")).getByText("The version is at or above the vendor's fixed version.")).toBeInTheDocument();
    expect(within(rowOf(devices, "FW-PAPA-03")).getByText("The vendor names this release line as unaffected.")).toBeInTheDocument();
    const kilo = rowOf(devices, "FW-KILO-08");
    expect(within(kilo).getByText("Could not be judged").closest("[data-pill]")).toHaveAttribute("data-pill", "unknown");
    expect(within(kilo).getByText("The device's version text was not recognised.")).toBeInTheDocument();
    expect(within(kilo).getByText("UNKNOWN")).toBeInTheDocument();
    expect(within(rowOf(devices, "FW-LIMA-09")).getByText("BRAND_NEW_CODE_WORD")).toBeInTheDocument();
    expect(devices.querySelector('[data-pill="ok"]')).toBeNull();
    expect(screen.getAllByText(AFFECTED_BY_VERSION)).toHaveLength(1);
    fireEvent.click(within(row).getByRole("button", { name: "Hide devices" }));
    expect(screen.queryByRole("table", { name: "Devices judged against paloalto:CVE-2026-0001" })).toBeNull();
  });

  it("Check Point: a pending verdict says so, and a Live Patch is a label that never changes the verdict", async () => {
    const cp = advisory("checkpoint:CVE-2026-90001", { source: "checkpoint", title: "Synthetic gateway overflow", cve_ids: ["CVE-2026-90001"],
      source_url: "https://support.checkpoint.com/results/sk/sk9000001", parse_note: "THIRD_PARTY_CVE",
      devices: { affected: 0, fixed: 2, not_affected: 0, not_evaluable: 0, pending: 3 } });
    loadTab([cp], [...sources, source("checkpoint", { advisories: 61, trains: [
      { train: "R81.20", loaded_at: "2026-11-14T03:00:00Z", age_days: 0, age_state: "OK", cves: 45, cves_without_advisory: 0, usable: true },
      { train: "R82", loaded_at: null, age_days: null, age_state: "NEVER", cves: 0, cves_without_advisory: 0, usable: false },
      { train: "R82.10", loaded_at: "2026-11-14T03:00:00Z", age_days: 0, age_state: "OK", cves: 31, cves_without_advisory: 2, usable: false }] })]);
    vi.mocked(api.getLifecycleAdvisory).mockResolvedValue({ advisory: cp, devices: [
      detailRow("FW-TANGO-04", "NOT_EVALUABLE", "FIX_RULE_UNCONFIRMED", { advisory_id: cp.advisory_id, vendor: "CHECKPOINT", version: "R81.20 Jumbo Take 64",
        fixed_text: "R81.20 Jumbo Take 65: UPDATE: Resolved CVE-2026-90001. Refer to sk9000001.", live_patch: { patch: "PATCH:fwd", status: "armed", used_in_verdict: false } }),
      detailRow("FW-BRAVO-02", "FIXED", "JUMBO_FIX_INCLUDED", { advisory_id: cp.advisory_id, vendor: "CHECKPOINT", version: "R81.20 Jumbo Take 170", live_patch: null }),
    ] });
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    const row = list.querySelector('[data-advisory="checkpoint:CVE-2026-90001"]') as HTMLElement;
    expect(within(row).getByText("Check Point · checkpoint:CVE-2026-90001")).toBeInTheDocument();
    const sourceTable = screen.getByRole("table", { name: "Advisory sources" });
    expect(within(rowOf(sourceTable, "Check Point")).getByText(CHECKPOINT_COVERAGE)).toBeInTheDocument();
    expect(within(rowOf(sourceTable, "Palo Alto Networks")).queryByText(CHECKPOINT_COVERAGE)).toBeNull();
    const cpRow = rowOf(sourceTable, "Check Point");
    expect(within(cpRow).getByText("R81.20: read today, 45 CVEs")).toBeInTheDocument();
    expect(within(cpRow).getByText("R82: never read in full; its devices are not judged")).toBeInTheDocument();
    expect(within(cpRow).getByText("R82.10: read today; 2 of 31 CVE records not loaded; its devices are not judged")).toBeInTheDocument();
    expect(within(row).getByText("3 pending confirmation").closest("[data-pill]")).toHaveAttribute("data-pill", "unknown");
    fireEvent.click(within(row).getByRole("button", { name: "Show 5 devices" }));
    const devices = await screen.findByRole("table", { name: "Devices judged against checkpoint:CVE-2026-90001" });
    const tango = rowOf(devices, "FW-TANGO-04");
    expect(within(tango).getByText("Pending confirmation").closest("[data-pill]")).toHaveAttribute("data-pill", "unknown");
    expect(within(tango).getByText("R81.20 Jumbo Take 64")).toBeInTheDocument();
    expect(within(tango).getByText("Live Patch PATCH:fwd: armed (shown only; not used in the verdict)")).toBeInTheDocument();
    expect(within(rowOf(devices, "FW-BRAVO-02")).queryByText(/Live Patch/)).toBeNull();
    expect(screen.queryByText(AFFECTED_BY_VERSION)).toBeNull();
  });

  it("Check Point: the cell words pending verdicts and the reason a device has no source", () => {
    expect(vulnerabilitySummary({ state: "EVALUATED", reason: null, affected: 1, not_evaluable: 0, pending: 2, compared: null })).toBe("1 affected · 2 pending confirmation");
    expect(vulnerabilitySummary({ state: "NOT_COVERED", reason: "SPARK_NOT_COVERED" })).toBe("No advisory source for this product · Quantum Spark firmware has no advisory source yet");
    expect(vulnerabilitySummary({ state: "NOT_COVERED", reason: "NO_COMPARATOR" })).toBe("No advisory source for this product");
    expect(vulnerabilitySummary({ state: "VERSION_UNKNOWN", reason: "JUMBO_TAKE_MISSING" })).toBe("Version not known · no Jumbo Hotfix take stored");
    themed(<VulnerabilityDetail v={evaluated({ product_key: "checkpoint:gaia-gateway", pending: 1, compared: { ...compared, source: "checkpoint", advisories: 61 } })} />);
    expect(screen.getByText(CHECKPOINT_COVERAGE)).toBeInTheDocument();
    expect(screen.getByText(/1 pending confirmation of a proposed fix rule/)).toBeInTheDocument();
  });

  it("maps every basis code word to a sentence and shows an unknown one as it is", () => {
    for (const code of ["IN_RANGE", "BELOW_HOTFIX", "EXACT_VERSION_LISTED", "AT_OR_ABOVE_FIX", "TRAIN_UNAFFECTED", "VERSION_NOT_LISTED_IN_TRAIN", "BELOW_AFFECTED_RANGE",
      "VERSION_UNPARSED", "ADVISORY_NEEDS_REVIEW", "NO_RULE_COVERS_VERSION", "NO_COMPARATOR", "TRAIN_AFFECTED", "CHANGE_POINT_AFFECTED", "IN_UNAFFECTED_RANGE",
      "EXACT_VERSION_UNAFFECTED", "BELOW_HOTFIX_UNAFFECTED", "PRODUCT_NOT_NAMED", "TRAIN_NOT_NAMED", "EVALUATION_ERROR",
      "JUMBO_FIX_INCLUDED", "ABOVE_AFFECTED_TAKE", "FIX_RULE_UNCONFIRMED", "MULTIPLE_FIX_TAKES", "FIX_STATEMENT_UNCLEAR", "NO_FIX_TAKE_PUBLISHED",
      "PRODUCT_SUBSET_UNKNOWN", "VERSION_MISSING", "JUMBO_TAKE_MISSING", "JUMBO_TRAIN_MISMATCH"]) {
      expect(basisSentence(code)).toMatch(/^[A-Zn][^_]+\.$/);
    }
    expect(basisSentence("SOMETHING_ELSE")).toBe("SOMETHING_ELSE");
    // a code word is never looked up on an object: these stay words
    expect(basisSentence("constructor")).toBe("constructor");
    expect(basisSentence("__proto__")).toBe("__proto__");
    expect(basisSentence(null)).toBe("UNKNOWN");
  });

  it("does not say the version sentence when no device is affected, and reports a failed device read", async () => {
    vi.mocked(api.getLifecycleAdvisory).mockResolvedValueOnce({ advisory: fixedOnlyAdvisory, devices: [detailRow("CLS-ROMEO-01", "FIXED", "AT_OR_ABOVE_FIX", { version: "9.18(4)22", vendor: "CISCO_ASA" })] });
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    fireEvent.click(within(list.querySelector('[data-advisory="cisco:cisco-sa-synthetic-0005"]') as HTMLElement).getByRole("button", { name: "Show 6 devices" }));
    await screen.findByRole("table", { name: "Devices judged against cisco:cisco-sa-synthetic-0005" });
    expect(screen.queryByText(AFFECTED_BY_VERSION)).toBeNull();
    vi.mocked(api.getLifecycleAdvisory).mockRejectedValueOnce({ status: 503, body: { error: "UNAVAILABLE" } });
    fireEvent.click(within(list.querySelector('[data-advisory="fortinet:FG-IR-26-150"]') as HTMLElement).getByRole("button", { name: "Show 1 device" }));
    expect(await screen.findByText("UNAVAILABLE")).toBeInTheDocument();
  });

  it("marks an advisory that was not read in full, with its code word as secondary text", async () => {
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    const row = list.querySelector('[data-advisory="paloalto:CVE-2026-0004"]') as HTMLElement;
    expect(row.querySelector('[data-fact="advisory:needs-review"]')).toHaveTextContent("Not read in full");
    expect(row.querySelector('[data-fact="advisory:needs-review"]')).toHaveAttribute("data-pill", "warn");
    expect(within(row).getByText(/Devices of this product cannot be judged against it\./)).toBeInTheDocument();
    expect(within(row).getByText(/SELF_CHECK_FAILED/)).toBeInTheDocument();
    expect(within(row).getByText("5 could not be judged").closest("[data-pill]")).toHaveAttribute("data-pill", "unknown");
    expect(within(row).queryByText("None affected")).toBeNull();
    expect(list.querySelectorAll('[data-fact="advisory:needs-review"]')).toHaveLength(1);
    // the deploy end-to-end run treats these phrases as an unhandled load error; the marking must not trip it
    expect(document.body.textContent).not.toMatch(/could not be (?:read|loaded)|(?:api|request|read|load) (?:failed|error)/i);
  });

  it("links the vendor page only for an https address; anything else is text", async () => {
    loadTab([
      advisory("paloalto:CVE-2026-0011", { source_url: "https://vendor.example/advisories/CVE-2026-0011" }),
      advisory("paloalto:CVE-2026-0012", { source_url: "javascript:alert(1)" }),
      advisory("paloalto:CVE-2026-0013", { source_url: "http://vendor.example/advisories/CVE-2026-0013" }),
      advisory("paloalto:CVE-2026-0014", { source_url: null }),
      advisory("paloalto:CVE-2026-0015", { source_url: "https://" }),
    ]);
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    const links = within(list).getAllByRole("link");
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", "https://vendor.example/advisories/CVE-2026-0011");
    expect(links[0]).toHaveAttribute("target", "_blank");
    expect(links[0]).toHaveAttribute("rel", "noopener noreferrer");
    expect(links[0]).toHaveTextContent("vendor.example");
    expect(within(list).getByText("Not linked: javascript:alert(1)")).toBeInTheDocument();
    expect(within(list).getByText("Not linked: http://vendor.example/advisories/CVE-2026-0013")).toBeInTheDocument();
    expect(list.querySelector('a[href^="javascript"], a[href^="http:"]')).toBeNull();
    expect(within(list.querySelector('[data-advisory="paloalto:CVE-2026-0014"]') as HTMLElement).queryByRole("link")).toBeNull();
    expect(vendorLink("https://vendor.example/a")?.hostname).toBe("vendor.example");
    for (const bad of ["javascript:alert(1)", "http://vendor.example", " https://vendor.example", "HTTPS://vendor.example", "//vendor.example", "https://", "", null, undefined]) expect(vendorLink(bad)).toBeNull();
  });

  it("renders advisory text as plain text, never as markup", async () => {
    loadTab([advisory("paloalto:CVE-2026-0021", { title: '<img src=x onerror="alert(1)"> **bold** [link](https://vendor.example)', parse_state: "NEEDS_REVIEW", parse_note: "<b>NOTE</b>",
      devices: { affected: 1, fixed: 0, not_affected: 0, not_evaluable: 0 } })]);
    vi.mocked(api.getLifecycleAdvisory).mockResolvedValue({ advisory: advisory("paloalto:CVE-2026-0021"), devices: [detailRow("FW-TANGO-04", "AFFECTED", "<i>IN_RANGE</i>", { fixed_text: "<script>alert(1)</script>" })] });
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    expect(within(list).getByText('<img src=x onerror="alert(1)"> **bold** [link](https://vendor.example)')).toBeInTheDocument();
    fireEvent.click(within(list).getByRole("button", { name: "Show 1 device" }));
    const devices = await screen.findByRole("table", { name: "Devices judged against paloalto:CVE-2026-0021" });
    expect(within(devices).getByText("<i>IN_RANGE</i>")).toBeInTheDocument();
    expect(within(devices).getByText("<script>alert(1)</script>")).toBeInTheDocument();
    expect(document.querySelector("img, script, b, i, strong")).toBeNull();
  });

  it("shows the sources: name in plain words, last run, outcome, counts, coverage and age", async () => {
    themed(<LifecycleVulnerabilitiesPanel />);
    const table = await screen.findByRole("table", { name: "Advisory sources" });
    expect(within(table).getAllByRole("columnheader").map(h => h.textContent)).toEqual(["Source", "Last run", "Outcome", "Advisories", "Not read in full", "Coverage", "Age of last load"]);
    const pan = rowOf(table, "Palo Alto Networks");
    expect(within(pan).getByText(/2026-11-09 06:00 GMT\+3/)).toBeInTheDocument();
    expect(within(pan).getByText("Complete")).toBeInTheDocument();
    expect(within(pan).getByText("359")).toBeInTheDocument();
    expect(within(pan).getByText("4")).toBeInTheDocument();
    expect(within(pan).getByText("from 2019-01-09 to 2026-11-08")).toBeInTheDocument();
    expect(pan.querySelector("[data-pill]")).toHaveTextContent("Current · 1 d");
    expect(pan.querySelector("[data-pill]")).toHaveAttribute("data-pill", "neutral");
    const fortinet = rowOf(table, "Fortinet");
    expect(within(fortinet).getByText("Partial").closest("[data-pill]")).toHaveAttribute("data-pill", "warn");
    expect(within(fortinet).getByText("DOCUMENT_TOO_LARGE")).toBeInTheDocument();
    expect(within(fortinet).getByText(/Older than 7 days/).closest("[data-pill]")).toHaveAttribute("data-pill", "warn");
    const cisco = rowOf(table, "Cisco");
    expect(within(cisco).getByText("Failed").closest("[data-pill]")).toHaveAttribute("data-pill", "bad");
    expect(within(cisco).getByText(/Older than 30 days/).closest("[data-pill]")).toHaveTextContent("Older than 30 days · 41 d");
    expect(within(cisco).getByText(/Older than 30 days/).closest("[data-pill]")).toHaveAttribute("data-pill", "warn");
    expect(within(table).getByText("CISA Known Exploited Vulnerabilities")).toBeInTheDocument();
    expect(screen.queryByText(/No advisory source has been loaded yet/)).toBeNull();
  });

  it("says plainly when no source has ever loaded, instead of an empty table", async () => {
    loadTab([], ["paloalto", "fortinet", "cisco", "cisa_kev"].map(never));
    themed(<LifecycleVulnerabilitiesPanel />);
    const notice = await screen.findByText("No advisory source has been loaded yet. Devices are not evaluated.");
    // a statement, not a failure: the deploy end-to-end run fails on an error or warning alert
    expect(notice.closest('[role="alert"]')?.className).toMatch(/MuiAlert-standardInfo/);
    await waitFor(() => expect(screen.queryByText("Loading advisories…")).toBeNull());
    expect(screen.queryByRole("table")).toBeNull();
    expect(document.body.textContent).not.toMatch(/none affected|no advisory in the loaded sources/i);
  });

  it("keeps the sources table when every load failed, so the reason is visible", async () => {
    loadTab([], [{ ...never("paloalto"), last_run_at: "2026-11-10T03:00:00Z", outcome: "FAILED", reason: "TLS_VALIDATION" }, never("cisa_kev")]);
    themed(<LifecycleVulnerabilitiesPanel />);
    expect(await screen.findByText("No advisory source has been loaded yet. Devices are not evaluated.")).toBeInTheDocument();
    const table = screen.getByRole("table", { name: "Advisory sources" });
    expect(within(table).getByText("TLS_VALIDATION")).toBeInTheDocument();
    expect(within(table).getAllByText("Never loaded")).toHaveLength(2);
    expect(screen.queryByRole("table", { name: "Security advisories" })).toBeNull();
  });

  it("does not let an unflagged advisory read as 'not exploited' while the known-exploited catalog is not loaded", async () => {
    loadTab([mediumAdvisory], [source("fortinet"), never("cisa_kev")]);
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    expect(await within(list).findByText("Not known")).toBeInTheDocument();
    expect(screen.getByText("The known-exploited catalog has not been loaded: no advisory can be marked exploited.")).toBeInTheDocument();
  });

  it("says when the loaded sources name nothing in this fleet, next to the sources it was compared against", async () => {
    loadTab([], sources);
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    expect(within(list).getByText("No advisory in the loaded sources names a product and version of this fleet.")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Advisory sources" })).toBeInTheDocument();
  });

  it("pages the advisories at 50 with '+N more'", async () => {
    loadTab(Array.from({ length: ADVISORY_PAGE + 7 }, (_, i) => advisory(`paloalto:CVE-2026-${String(1000 + i)}`)));
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    expect(list.querySelectorAll("[data-advisory]")).toHaveLength(ADVISORY_PAGE);
    expect(document.querySelector("[data-advisory-page]")).toHaveTextContent(`1–${ADVISORY_PAGE} of ${ADVISORY_PAGE + 7} · +7 more`);
    fireEvent.click(screen.getByRole("button", { name: "Show next 7" }));
    expect(list.querySelectorAll("[data-advisory]")).toHaveLength(ADVISORY_PAGE + 7);
    expect(screen.queryByRole("button", { name: /^Show next/ })).toBeNull();
  });

  it("reports a failed read of either list without fabricating data", async () => {
    vi.mocked(api.getLifecycleAdvisories).mockRejectedValue({ status: 503, body: { error: "ADVISORIES_UNAVAILABLE" } });
    vi.mocked(api.getLifecycleAdvisorySources).mockRejectedValue({ status: 503, body: { error: "SOURCES_UNAVAILABLE" } });
    themed(<LifecycleVulnerabilitiesPanel />);
    expect(await screen.findByText("ADVISORIES_UNAVAILABLE")).toBeInTheDocument();
    expect(await screen.findByText("SOURCES_UNAVAILABLE")).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.queryByText(/No advisory source has been loaded yet/)).toBeNull();
  });
});

describe("proposed Check Point fix rules (contract A.9)", () => {
  const HASH = "a".repeat(64);
  const cp = advisory("checkpoint:CVE-2026-90002", { source: "checkpoint", title: "Synthetic third-party component fix", cve_ids: ["CVE-2026-90002"],
    parse_note: "THIRD_PARTY_CVE", devices: { affected: 0, fixed: 0, not_affected: 0, not_evaluable: 0, pending: 1 } });
  const rule = (over: Partial<LifecycleFixRule> = {}): LifecycleFixRule => ({ advisory_id: cp.advisory_id, product_key: "checkpoint:gaia-gateway", train: "R81.20",
    take: 166, proposed_take: "R81.20 Jumbo Take 166", line: "UPDATE: A component was updated to fix CVE-2026-90002.", line_sha256: HASH, decidable: true,
    state: "PENDING", decided_by: null, decided_at: null, ...over });
  const open = async (rules: LifecycleFixRule[], canDecide: boolean | undefined) => {
    loadTab([cp], sources);
    vi.mocked(api.getLifecycleAdvisory).mockResolvedValue({ advisory: cp, fix_rules: rules, can_decide_fix_rules: canDecide, devices: [
      detailRow("FW-TANGO-04", "NOT_EVALUABLE", "FIX_RULE_UNCONFIRMED", { advisory_id: cp.advisory_id, vendor: "CHECKPOINT", version: "R81.20 Jumbo Take 119" })] });
    themed(<LifecycleVulnerabilitiesPanel />);
    const list = await screen.findByRole("table", { name: "Security advisories" });
    fireEvent.click(within(list.querySelector('[data-advisory="checkpoint:CVE-2026-90002"]') as HTMLElement).getByRole("button", { name: "Show 1 device" }));
    return await screen.findByRole("group", { name: "Proposed fix rules" });
  };

  it("shows the proposed take and its vendor line to everyone, and the buttons only to a session that may decide", async () => {
    const readOnly = await open([rule()], false);
    expect(within(readOnly).getByText("Gateways · R81.20: proposed fix at R81.20 Jumbo Take 166")).toBeInTheDocument();
    expect(within(readOnly).getByText("Vendor line: UPDATE: A component was updated to fix CVE-2026-90002.")).toBeInTheDocument();
    expect(within(readOnly).getByText("Pending confirmation").closest("[data-pill]")).toHaveAttribute("data-pill", "unknown");
    expect(screen.queryByRole("button", { name: "Confirm rule" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Reject rule" })).toBeNull();
  });

  it("a flag the server leaves out is no permission", async () => {
    await open([rule()], undefined);
    expect(screen.queryByRole("button", { name: "Confirm rule" })).toBeNull();
  });

  it("offers no button for a rule whose vendor line is not stored", async () => {
    const group = await open([rule({ line: null, line_sha256: null, decidable: false })], true);
    expect(within(group).getByText(/No vendor line is stored for this take/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm rule" })).toBeNull();
  });

  it("asks before it confirms, sends the identifying values and re-reads", async () => {
    await open([rule()], true);
    vi.mocked(api.decideLifecycleFixRule).mockResolvedValue({ advisory_id: cp.advisory_id, product_key: "checkpoint:gaia-gateway", train: "R81.20", take: 166, state: "CONFIRMED" });
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Confirm rule" }));
    expect(api.decideLifecycleFixRule).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("Devices of R81.20 below this take will be judged affected");
    const callsBefore = vi.mocked(api.getLifecycleAdvisory).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Yes, confirm rule" }));
    await waitFor(() => expect(api.decideLifecycleFixRule).toHaveBeenCalledWith(expect.objectContaining({ product_key: "checkpoint:gaia-gateway", train: "R81.20", take: 166, line_sha256: HASH }), "CONFIRMED"));
    await waitFor(() => expect(vi.mocked(api.getLifecycleAdvisory).mock.calls.length).toBeGreaterThan(callsBefore));
  });

  it("cancel sends nothing; reject asks too", async () => {
    await open([rule()], true);
    await waitFor(() => expect(screen.getByRole("button", { name: "Reject rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Reject rule" }));
    expect(screen.getByRole("alert")).toHaveTextContent("will then be shown as could not be judged");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(api.decideLifecycleFixRule).not.toHaveBeenCalled();
  });

  it("says a stale refusal in words and re-reads", async () => {
    await open([rule()], true);
    vi.mocked(api.decideLifecycleFixRule).mockRejectedValue({ status: 409, body: { code: "FIX_RULE_STALE", error: "FIX_RULE_STALE" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Reject rule" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Reject rule" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, reject rule" }));
    expect(await screen.findByText(/changed since this list was read/)).toBeInTheDocument();
  });

  it("shows who decided and when, and offers only the opposite decision", async () => {
    const group = await open([rule({ state: "CONFIRMED", decided_by: "USR-0001", decided_at: "2026-11-29T10:00:00Z" })], true);
    expect(within(group).getByText("Confirmed").closest("[data-pill]")).toHaveAttribute("data-pill", "warn");
    expect(within(group).getByText(/Confirmed by USR-0001/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm rule" })).toBeNull();
    expect(screen.getByRole("button", { name: "Reject rule" })).toBeInTheDocument();
  });

  it("states that several takes or an unclear statement cannot be confirmed here", () => {
    expect(basisSentence("MULTIPLE_FIX_TAKES")).toContain("Not confirmable here");
    expect(basisSentence("FIX_STATEMENT_UNCLEAR")).toContain("Not confirmable here");
    expect(basisSentence("CONFIRMED_FIX_RULE")).toContain("confirmed");
    expect(basisSentence("FIX_RULE_REJECTED")).toContain("rejected");
  });
});

describe("advisory reads", () => {
  afterEach(() => { vi.unstubAllGlobals(); });
  it("asks the three addresses and encodes the colon of an advisory id", async () => {
    const actual = await vi.importActual<typeof import("../src/auth/adminApi")>("../src/auth/adminApi");
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ advisories: [], sources: [], devices: [] }), { status: 200, headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    await actual.getLifecycleAdvisories();
    await actual.getLifecycleAdvisory("paloalto:CVE-2026-0001/../x");
    await actual.getLifecycleAdvisorySources();
    expect(fetchMock.mock.calls.map(c => (c as unknown[])[0])).toEqual(["/api/v2/lifecycle/advisories", "/api/v2/lifecycle/advisories/paloalto%3ACVE-2026-0001%2F..%2Fx", "/api/v2/lifecycle/advisory-sources"]);
    for (const c of fetchMock.mock.calls) expect(((c as unknown[])[1] as RequestInit).method).toBe("GET");
  });
  it("posts one decision with the five identifying values to the encoded advisory address", async () => {
    const actual = await vi.importActual<typeof import("../src/auth/adminApi")>("../src/auth/adminApi");
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ state: "CONFIRMED" }), { status: 200, headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    await actual.decideLifecycleFixRule({ advisory_id: "checkpoint:CVE-2026-90002", product_key: "checkpoint:gaia-gateway", train: "R81.20", take: 166,
      proposed_take: "R81.20 Jumbo Take 166", line: "x", line_sha256: "b".repeat(64), decidable: true, state: "PENDING", decided_by: null, decided_at: null }, "CONFIRMED");
    const [url, init] = (fetchMock.mock.calls as unknown as [string, RequestInit][]).find(c => c[1]?.method === "POST")!;
    expect(url).toBe("/api/v2/lifecycle/advisories/checkpoint%3ACVE-2026-90002/fix-rule-decision");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ product_key: "checkpoint:gaia-gateway", train: "R81.20", take: 166, line_sha256: "b".repeat(64), decision: "CONFIRMED" });
  });
});
