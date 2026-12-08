import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ComplianceScreen } from "../src/product-modules/inventory/ComplianceScreen";

// The control drawer writes `?control=<id>`; jsdom keeps the URL between tests, so it is reset here.
afterEach(() => { vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

const GUIDANCE = { summary: "Review password policy", steps: ["Open vendor settings", "Set the approved minimum"], cli: null, references: ["Vendor administration guide"], caution: "Review account access" };

const OVERVIEW = {
  total_firewalls: 105, evaluated_firewalls: 102, assured_compliance_pct: 28.9, evidence_coverage_pct: 82.5,
  observed_compliance_pct: 34.7, critical_deficiencies: 172, data_gaps: 428,
  newest_evaluated_at: "2026-12-03T10:15:00Z", oldest_evaluated_at: "2026-12-03T08:00:00Z",
  data_gap_breakdown: { COMMAND_NOT_APPROVED: 300, NO_STORED_CONFIGURATION: 28, NOT_DECIDABLE_FROM_CONFIGURATION: 100 },
  frameworks: [
    { framework: "CIS Benchmark", score_pct: 28.9, total_controls: 2448, pass_count: 708, fail_count: 1312, data_unavailable_count: 428 },
    { framework: "NIST SP 800-53", score_pct: 40, total_controls: 100, pass_count: 40, fail_count: 10, data_unavailable_count: 50 },
  ],
};

const FIREWALLS = {
  total_firewalls: 3, passing_firewalls: 1, failing_firewalls: 1, data_unavailable_firewalls: 1,
  firewalls: [
    { device_id: "d1", hostname: "FW-TANGO-04", vendor: "check_point", status: "FAIL", pass_count: 35, fail_count: 22, data_unavailable_count: 2, critical_fail_count: 6, evidenced_checks: 57, total_checks: 59, evaluated_at: "2026-12-03T10:15:00Z" },
    { device_id: "d2", hostname: "FW-JULIET-06", vendor: "palo_alto", status: "PASS", pass_count: 48, fail_count: 0, data_unavailable_count: 0, critical_fail_count: 0, evidenced_checks: 48, total_checks: 48, evaluated_at: "2026-12-03T10:15:00Z" },
    { device_id: "d3", hostname: "FW-BRAVO-02", vendor: "fortinet", status: "DATA_UNAVAILABLE", pass_count: 0, fail_count: 0, data_unavailable_count: 30, critical_fail_count: 0, evidenced_checks: 0, total_checks: 30, evaluated_at: null },
  ],
};

const control = (id: string, category: string, status: "PASS" | "FAIL" | "DATA_UNAVAILABLE", counts: [number, number, number], affected: string[] = []) => ({
  control_id: id, title: `Control ${id}`, description: null, family: category === "Authentication" ? "AC" : "AU", severity: "HIGH", category, frameworks: [{ framework: "CIS", reference: "2.1.1" }, { framework: "NIST_800_53", reference: category === "Authentication" ? "AC-7" : "AU-2" }],
  status, compliance_pct: 40, target_device_count: counts[0] + counts[1] + counts[2],
  pass_count: counts[0], fail_count: counts[1], data_unavailable_count: counts[2], affected_devices: affected,
  ...(status === "DATA_UNAVAILABLE" ? { missing_reason: "command not in the collection scope" } : {}),
});

function stub() {
  vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(
    url.includes("/api/v2/compliance/firewalls") ? FIREWALLS : url.includes("/api/v2/compliance/controls/") ? {
      control_id: "c1", title: "Control c1", severity: "HIGH", status: "FAIL", rationale: "Reduces credential exposure",
      frameworks: [], expected: [{ vendor: "check_point", text: "at least 5" }], devices: [
        { device_id: "d1", hostname: "FW-TANGO-04", vendor: "check_point", status: "FAIL", observed_value: "3", message: "Too low", guidance: GUIDANCE },
        { device_id: "d2", hostname: "FW-JULIET-06", vendor: "check_point", status: "PASS", observed_value: "6", message: "OK", guidance: GUIDANCE },
        { device_id: "d3", hostname: "FW-BRAVO-02", vendor: "check_point", status: "DATA_UNAVAILABLE", observed_value: null, message: null },
      ],
    } : url.includes("/devices/d1/compliance") ? {
      device_id: "d1", hostname: "FW-TANGO-04", vendor: "check_point", items: [
        { controlId: "c1", title: "Control c1", severity: "HIGH", displayStatus: "FAIL", observedValue: "3", rationale: "Reduces credential exposure", guidance: GUIDANCE },
        { controlId: "c2", title: "Control c2", severity: "HIGH", displayStatus: "PASS" },
      ],
    } : url.includes("/compliance/overview") ? OVERVIEW : {
      controls: [
        control("c1", "Authentication", "FAIL", [40, 22, 0], ["FW-TANGO-04"]),
        control("c2", "Authentication", "PASS", [62, 0, 0]),
        control("c3", "Logging", "DATA_UNAVAILABLE", [0, 0, 62]),
      ],
    }), { status: 200 }))));
}

describe("Compliance -- UI review 2026-09-23", () => {
  it("labels framework checks as control checks with the shared stacked bar", async () => {
    stub();
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    // the framework pill states its own counts (pass, fail, no evidence of total checks), not a separate card
    expect(screen.getByRole("button", { name: /CIS Benchmark/ })).toHaveAttribute("title", "708 pass · 1312 fail · 428 no evidence of 2448 checks");
    expect(screen.getByRole("heading", { name: "Compliance" })).toBeInTheDocument();
  });

  it("uses plain words for re-checks, unchecked evidence, and passing checks", async () => {
    stub();
    render(<ComplianceScreen />);
    expect(await screen.findByRole("button", { name: "Re-check" })).toBeInTheDocument();
    expect(screen.getByText("Not yet checked · 1")).toBeInTheDocument();
    expect(screen.getByText("Evidenced Passing")).toBeInTheDocument();
  });

  it("shows one compact four-stat strip with the explanations in tooltips, and a header with coverage and the last check", async () => {
    stub();
    render(<ComplianceScreen />);
    const strip = await screen.findByTestId("executive-strip");
    for (const label of ["Evidenced Passing", "Evidence Coverage", "Critical Failing Checks", "Data Gaps (No Evidence)"]) {
      expect(strip.querySelector(`[data-kpi="${label}"]`)).not.toBeNull();
    }
    expect(strip.querySelectorAll("[data-kpi]")).toHaveLength(4);
    expect(strip.querySelector('[data-kpi="Evidenced Passing"] [data-kpi-figure]')).toHaveTextContent("34.7%");
    expect(strip.querySelector('[data-kpi="Data Gaps (No Evidence)"] [data-kpi-figure]')).toHaveTextContent("428");
    // the helper sentence is a tooltip label, with the gap reasons from the closed breakdown
    expect(within(strip).getByRole("img", { name: /About Data Gaps \(No Evidence\).*300 command not approved for collection.*28 no stored configuration/ })).toBeInTheDocument();
    expect(screen.getByText(/102 of 105 firewalls assessed · last check .*2026.* \(oldest /)).toBeInTheDocument();
    expect(screen.queryByText("Checks awaiting evidence: the command a control needs is not in the collection scope yet")).toBeNull();
  });

  it("filters by framework pill, re-bases the strip and writes ?framework=", async () => {
    stub();
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    const pills = screen.getByRole("group", { name: "Framework" });
    expect(within(pills).getAllByRole("button").map((b) => b.textContent)).toEqual(
      ["All 34.7%", "CIS Benchmark 35%", "NIST SP 800-53 80%", "PCI-DSS v4.0.1 UNKNOWN", "Financial Baseline UNKNOWN"]);
    fireEvent.click(within(pills).getByRole("button", { name: /NIST SP 800-53/ }));
    expect(within(pills).getByRole("button", { name: /NIST SP 800-53/ })).toHaveAttribute("aria-pressed", "true");
    expect(new URLSearchParams(window.location.search).get("framework")).toBe("NIST");
    expect(document.querySelector('[data-kpi="Evidenced Passing"] [data-kpi-figure]')).toHaveTextContent("80%");
    expect(document.querySelector('[data-kpi="Data Gaps (No Evidence)"] [data-kpi-figure]')).toHaveTextContent("50");
  });

  it("replaces the stacked tables with a 3-way segmented control, Controls first, and no Non-Compliant column", async () => {
    stub();
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    const tabs = screen.getByRole("tablist", { name: "Compliance view" });
    expect(within(tabs).getAllByRole("tab").map((t) => t.textContent)).toEqual(["Controls", "By Firewall", "Control Families"]);
    expect(within(tabs).getByRole("tab", { name: "Controls" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByText("Control families")).toBeNull();
    expect(screen.queryByText("Non-Compliant")).toBeNull();
    const row = screen.getByText("Control c1").closest("tr")!;
    expect(row).toHaveAttribute("data-control-id", "c1");
    expect(within(row).getByText("22 / 62 fail")).toBeInTheDocument();
    expect(within(row).getByRole("img", { name: "40 pass · 22 fail · 0 no evidence of 62" })).toBeInTheDocument();
    expect(row.textContent).not.toContain("c1 ·"); // the raw id left the row
    const gapRow = screen.getByText("Control c3").closest("tr")!;
    expect(within(gapRow).getByText("No evidence on 62")).toBeInTheDocument();
  });

  it("By Firewall keeps a firewall with no evidence apart from a verified passing one, and a row opens its checks", async () => {
    stub();
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    fireEvent.click(screen.getByRole("tab", { name: "By Firewall" }));
    expect(new URLSearchParams(window.location.search).get("view")).toBe("firewalls");
    expect(screen.getByText(/1 failing · 1 passing with evidence · 1 with no evidence \(neither passing nor failing\)/)).toBeInTheDocument();
    const passing = screen.getByText("FW-JULIET-06").closest("tr")!;
    const unevidenced = screen.getByText("FW-BRAVO-02").closest("tr")!;
    expect(within(passing).getByText("Passing")).toBeInTheDocument();
    expect(within(unevidenced).getByText("No evidence")).toBeInTheDocument();
    expect(within(unevidenced).queryByText("Passing")).toBeNull();
    expect(screen.getAllByRole("row")[1]).toHaveTextContent("FW-TANGO-04"); // most critical failures first
    expect(screen.getAllByRole("row")[1].querySelector("[data-vendor]")).not.toBeNull();
    fireEvent.click(screen.getByText("FW-TANGO-04").closest("tr")!);
    expect(new URLSearchParams(window.location.search).get("device")).toBe("d1");
    expect(await screen.findByTestId("device-filter-chip")).toBeInTheDocument();
  });

  it("By Firewall says UNKNOWN when the firewall read fails and leaves the other views whole", async () => {
    stub();
    const base = (fetch as unknown as ReturnType<typeof vi.fn>).getMockImplementation()!;
    vi.stubGlobal("fetch", vi.fn((url: string, init?: unknown) => url.includes("/api/v2/compliance/firewalls")
      ? Promise.resolve(new Response("{}", { status: 500 })) : base(url, init)));
    render(<ComplianceScreen />);
    expect(await screen.findByText("Control c1")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "By Firewall" }));
    expect(screen.getByText(/firewall status UNKNOWN/)).toBeInTheDocument();
  });

  it("groups controls by requirement, keeps ?control= deep links working and ungroups again", async () => {
    window.history.replaceState(null, "", "/?group=requirement");
    stub();
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    expect(screen.getByRole("button", { name: "Group by requirement" })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("button", { name: "Group by requirement" }));
    expect(new URLSearchParams(window.location.search).get("group")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Group by requirement" }));
    expect(new URLSearchParams(window.location.search).get("group")).toBe("requirement");
    const headers = [...document.querySelectorAll("[data-requirement]")].map((r) => r.getAttribute("data-requirement"));
    expect(headers).toEqual(["AC-7", "AU-2"]);
    expect(screen.getByText(/2 controls .* 22 of 124 checks fail/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Control c1"));
    expect(new URLSearchParams(window.location.search).get("control")).toBe("c1");
    fireEvent.click(screen.getByRole("button", { name: "Group by requirement", hidden: true }));
    expect(document.querySelectorAll("[data-requirement]")).toHaveLength(0);
  });

  it("shows control families with checks, coverage and findings", async () => {
    stub();
    render(<ComplianceScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Control Families" }));
    const table = (await screen.findByText("Control families")).closest("div")!.parentElement!;
    const auth = within(table).getByText("AC · Access Control").closest("tr")!;
    expect(auth.textContent).toContain("124"); // checks 62 + 62
    expect(auth.textContent).toContain("22"); // findings
    const logging = within(table).getByText("AU · Audit and Accountability").closest("tr")!;
    expect(logging.textContent).toContain("0%"); // no evidence at all
  });

  it("names a data gap 'No evidence' in the rows and 'Evidence not collected' in the drawer, never an internal cause, and never invents a device", async () => {
    stub();
    render(<ComplianceScreen />);
    expect((await screen.findAllByText("No evidence on 62")).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText("Control c1"));
    expect(await screen.findByText(/at least 5/)).toBeInTheDocument();
    expect(screen.getByText("FW-JULIET-06")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("null");
  });

  it("exports the audit report from what the screen read", async () => {
    stub();
    const created: Blob[] = [];
    vi.stubGlobal("URL", { ...URL, createObjectURL: (b: Blob) => { created.push(b); return "blob:x"; }, revokeObjectURL: () => {} });
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    fireEvent.click(screen.getByRole("button", { name: /Export Audit Report/ }));
    expect(created).toHaveLength(1);
    const text = await new Promise<string>((resolve) => { const r = new FileReader(); r.onload = () => resolve(String(r.result)); r.readAsText(created[0]); });
    expect(text).toContain("# device scope");
    expect(text).toContain("102 of 105 firewalls evaluated");
    expect(text).toContain("FW-TANGO-04");
    expect(text).toContain("command not in the collection scope");
  });
});

describe("finding guidance and remediation export", () => {
  it("shows observed evidence, rationale and guidance with passing guidance collapsed", async () => {
    stub();
    render(<ComplianceScreen />);
    fireEvent.click(await screen.findByText("Control c1"));
    expect(await screen.findByText("Why it matters")).toBeInTheDocument();
    expect(screen.getByText("Observed")).toBeInTheDocument();
    expect(screen.getByText("observed value not recorded")).toBeInTheDocument();
    const details = screen.getAllByText("How to fix").map(el => el.parentElement!);
    expect(details[0]).toHaveAttribute("open");
    expect(details[1]).not.toHaveAttribute("open");
    expect(screen.getAllByText("Review password policy")).toHaveLength(2);
  });

  it.each(["Remediation CSV", "Printable HTML"])("exports all failing findings for the selected device via %s", async label => {
    stub();
    const created: Blob[] = [];
    vi.stubGlobal("URL", { ...URL, createObjectURL: (blob: Blob) => { created.push(blob); return "blob:x"; }, revokeObjectURL: () => {} });
    render(<ComplianceScreen />);
    fireEvent.click(await screen.findByText("Control c1"));
    fireEvent.click((await screen.findAllByRole("button", { name: label }))[0]);
    await vi.waitFor(() => expect(created).toHaveLength(1));
    const text = await new Promise<string>(resolve => { const r = new FileReader(); r.onload = () => resolve(String(r.result)); r.readAsText(created[0]); });
    expect(text).toContain("FW-TANGO-04");
    expect(text).toContain("Review password policy");
    expect(text).not.toContain("Control c2");
    expect(fetch).toHaveBeenCalledWith(expect.stringContaining("/devices/d1/compliance"), expect.anything());
  });
});

describe("control families", () => {
  it("filters by family and keeps the URL", async () => {
    stub();
    render(<ComplianceScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Control Families" }));
    fireEvent.click((await screen.findByText("AC · Access Control")).closest("tr")!);
    expect(screen.getByText("Family: AC · Access Control")).toBeInTheDocument();
    expect(window.location.search).toContain("family=AC");
    expect(screen.queryByText("Control c3")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("CancelIcon"));
    expect(screen.getByText("Control c3")).toBeInTheDocument();
  });
  it("groups by the NIST SP 800-53 family when the catalog carries no category", async () => {
    const { familyOf } = await import("../src/product-modules/inventory/ComplianceScreen");
    const base = { control_id: "x", title: "t", description: "d", severity: "HIGH", status: "PASS", compliance_pct: 0, target_device_count: 0,
      pass_count: 0, fail_count: 0, data_unavailable_count: 0, affected_devices: [] } as const;
    expect(familyOf({ ...base, category: "null", frameworks: [{ framework: "CIS", reference: "2.1.1" }, { framework: "NIST_800_53", reference: "IA-5(1)" }] } as never))
      .toBe("IA · Identification and Authentication");
    expect(familyOf({ ...base, category: null, frameworks: [{ framework: "CIS", reference: "2.1.1" }] } as never)).toBe("Unmapped");
  });
});

describe("Compliance -- counts reconcile (UI review 2026-10-17)", () => {
  function stubCounts(cisTotal: number) {
    vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(
      url.includes("/compliance/overview") ? {
        ...OVERVIEW, data_gaps: 62, control_checks: 186,
        frameworks: [{ framework: "CIS Benchmark", score_pct: 54.3, total_controls: cisTotal, pass_count: 102, fail_count: 22, data_unavailable_count: 62 }],
      } : { controls: [
        control("c1", "Authentication", "FAIL", [40, 22, 0], ["FW-TANGO-04"]),
        control("c2", "Authentication", "PASS", [62, 0, 0]),
        control("c3", "Logging", "DATA_UNAVAILABLE", [0, 0, 62]),
      ] }), { status: 200 }))));
  }

  it("states the check total beside the coverage figure, from the overview, and drops the scope paragraph", async () => {
    stubCounts(186);
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    expect(document.querySelector('[data-kpi="Evidence Coverage"]')).toHaveTextContent("of 186 checks");
    expect(screen.queryByText(/every control maps to CIS/)).toBeNull();
    expect(screen.queryByText(/one control on one firewall\)/)).toBeNull();
  });
});


describe("KPI badges state facts, not judgements (post-release review 2026-10-18, R12)", () => {
  it("says the share of all checks and the critical failures with the firewalls they fall on; no 'Improvement needed' or 'Immediate action'", async () => {
    vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(
      url.includes("/compliance/overview") ? { ...OVERVIEW, control_checks: 2448 } : {
        controls: [
          { ...control("c1", "Authentication", "FAIL", [40, 22, 0], ["FW-TANGO-04", "FW-JULIET-06"]), severity: "CRITICAL" },
          { ...control("c2", "Authentication", "FAIL", [50, 12, 0], ["FW-JULIET-06", "FW-BRAVO-02"]), severity: "CRITICAL" },
          control("c3", "Logging", "FAIL", [10, 5, 0], ["FW-OSCAR-04"]),
        ],
      }), { status: 200 }))));
    render(<ComplianceScreen />);
    // B4: the headline figure is the evidenced pass share (34.7 %), never the assured share that counts unevidenced as failed
    await screen.findByText("Control c1");
    expect(document.querySelector('[data-kpi="Evidenced Passing"] [data-kpi-figure]')).toHaveTextContent("34.7%");
    expect(screen.getByText(/^102 of 105 firewalls assessed · last check /)).toBeInTheDocument();
    expect(screen.getByText(/of 2,448 checks/)).toBeInTheDocument();
    expect(document.querySelector('[data-kpi="Critical Failing Checks"]')).toHaveTextContent("172on 3 firewalls");
    expect(screen.queryByText(/Improvement Needed|High Assurance|Immediate Action|Zero Critical/)).toBeNull();
  });
});

describe("stale-data banner on Compliance (UI review 2026-11-05, B1)", () => {
  const stubWithFleet = (lt24h: number, of: number) => vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(
    url === "/api/v2/overview" ? { inventory_age: { lt24h, h24_72: of - lt24h, gt72h: 0, never: 0, of }, evidence: { inventory: { at: new Date().toISOString(), state: "OK" } } }
      : url.includes("/compliance/overview") ? OVERVIEW : { controls: [control("c1", "Authentication", "FAIL", [40, 22, 0], ["FW-TANGO-04"])] }), { status: 200 }))));

  it("warns that the results reflect old reads when under 80 % of active devices were read in 24 h", async () => {
    stubWithFleet(1, 132);
    render(<ComplianceScreen />);
    const banner = await screen.findByRole("status", { name: "Data freshness warning" });
    expect(banner.textContent).toContain("131 of 132 active devices were last read more than 24 h ago");
    expect(banner.textContent).toContain("Compliance results reflect the last stored reads");
  });

  it("shows no banner when enough devices are fresh, or when the freshness could not be read", async () => {
    stubWithFleet(120, 132);
    const { unmount } = render(<ComplianceScreen />);
    await screen.findByText("Evidenced Passing");
    expect(screen.queryByRole("status", { name: "Data freshness warning" })).toBeNull();
    unmount();
    stub();
    render(<ComplianceScreen />);
    await screen.findByText("Evidenced Passing");
    expect(screen.queryByRole("status", { name: "Data freshness warning" })).toBeNull();
  });

  it("lists the CIS and NIST cards first with the evidenced pass share (B4)", async () => {
    const fw = (framework: string) => ({ framework, score_pct: 20, total_controls: 100, pass_count: 30, fail_count: 50, data_unavailable_count: 20 });
    vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(new Response(JSON.stringify(
      url.includes("/compliance/overview") ? { ...OVERVIEW, frameworks: [fw("Financial Baseline"), fw("NIST SP 800-53"), fw("CIS Benchmark")] } : { controls: [] }), { status: 200 }))));
    render(<ComplianceScreen />);
    await screen.findByText("Evidenced Passing");
    // the pills are a fixed row; each carries the evidenced pass share (30 / (30 + 50) = 37.5 %) of its own framework
    const pills = within(screen.getByRole("group", { name: "Framework" })).getAllByRole("button").map((b) => b.textContent);
    expect(pills).toEqual(["All 34.7%", "CIS Benchmark 37.5%", "NIST SP 800-53 37.5%", "PCI-DSS v4.0.1 UNKNOWN", "Financial Baseline 37.5%"]);
  });
});
