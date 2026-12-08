import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ComplianceScreen } from "../src/product-modules/inventory/ComplianceScreen";
import { gapReasons, splitFirewalls, WORKSPACE_ROW_CAP } from "../src/product-modules/inventory/ComplianceWorkspace";

afterEach(() => { vi.unstubAllGlobals(); window.localStorage.clear(); window.history.replaceState(null, "", "/"); });

const OVERVIEW = {
  total_firewalls: 105, evaluated_firewalls: 3, assured_compliance_pct: 28.9, evidence_coverage_pct: 82.5,
  observed_compliance_pct: 34.7, critical_deficiencies: 172, data_gaps: 428, control_checks: 2448,
  newest_evaluated_at: "2026-12-03T10:15:00Z", oldest_evaluated_at: "2026-12-03T08:00:00Z",
  data_gap_breakdown: { COMMAND_NOT_APPROVED: 300, NO_STORED_CONFIGURATION: 28, NOT_DECIDABLE_FROM_CONFIGURATION: 50 },
  frameworks: [
    { framework: "CIS Benchmark", score_pct: 28.9, total_controls: 2448, pass_count: 708, fail_count: 1312, data_unavailable_count: 428 },
    { framework: "NIST SP 800-53", score_pct: 40, total_controls: 100, pass_count: 40, fail_count: 10, data_unavailable_count: 50 },
  ],
};
const row = (id: string, name: string, status: "PASS" | "FAIL" | "DATA_UNAVAILABLE", counts: [number, number, number], total: number) => ({
  device_id: id, hostname: name, vendor: "check_point", status, pass_count: counts[0], fail_count: counts[1], data_unavailable_count: counts[2],
  critical_fail_count: counts[1] > 0 ? 2 : 0, evidenced_checks: counts[0] + counts[1], total_checks: total, evaluated_at: total > 0 ? "2026-12-03T10:15:00Z" : null,
});
const FIREWALLS = {
  total_firewalls: 4, passing_firewalls: 1, failing_firewalls: 1, data_unavailable_firewalls: 2,
  firewalls: [
    row("d1", "FW-TANGO-04", "FAIL", [35, 22, 2], 59), row("d2", "FW-JULIET-06", "PASS", [48, 0, 0], 48),
    row("d3", "FW-BRAVO-02", "DATA_UNAVAILABLE", [0, 0, 30], 30), row("d4", "FW-ROMEO-09", "DATA_UNAVAILABLE", [0, 0, 0], 0),
  ],
};
const control = (id: string, status: "PASS" | "FAIL" | "DATA_UNAVAILABLE", counts: [number, number, number]) => ({
  control_id: id, title: `Control ${id}`, description: null, severity: "HIGH", category: "Authentication",
  frameworks: [{ framework: "CIS", reference: "2.1.1" }], status, compliance_pct: 40, target_device_count: counts[0] + counts[1] + counts[2],
  pass_count: counts[0], fail_count: counts[1], data_unavailable_count: counts[2], affected_devices: [],
  ...(status === "DATA_UNAVAILABLE" ? { missing_reason: "command not in the collection scope" } : {}),
});

function stub(opts: { controls?: unknown[]; firewallsFail?: boolean; overview?: unknown } = {}) {
  const controls = opts.controls ?? [control("c1", "FAIL", [40, 22, 0]), control("c2", "PASS", [62, 0, 0]), control("c3", "DATA_UNAVAILABLE", [0, 0, 62])];
  vi.stubGlobal("fetch", vi.fn((url: string) => {
    if (url.includes("/api/v2/compliance/firewalls")) {
      return Promise.resolve(opts.firewallsFail ? new Response("{}", { status: 500 }) : new Response(JSON.stringify(FIREWALLS), { status: 200 }));
    }
    const body = url.includes("/api/v2/compliance/controls/") ? { control_id: "c1", title: "Control c1", severity: "HIGH", status: "FAIL", rationale: null, frameworks: [], expected: [], devices: [] }
      : url.includes("/compliance/overview") ? (opts.overview ?? OVERVIEW)
      : url.includes("/compliance/controls") ? { total_controls: controls.length, controls } : {};
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
  }));
}

describe("Compliance workspace (alternative layout)", () => {
  it("opens in the Classic layout and offers the switch", async () => {
    stub();
    render(<ComplianceScreen />);
    const toggle = await screen.findByTestId("compliance-layout-toggle");
    expect(within(toggle).getByRole("button", { name: "Classic" })).toHaveAttribute("aria-pressed", "true");
    expect(within(toggle).getByRole("button", { name: "New view" })).toHaveAttribute("aria-pressed", "false");
    expect(screen.queryByTestId("workspace-strip")).toBeNull();
    expect(await screen.findByTestId("executive-strip")).toBeInTheDocument();
  });

  it("switches to the workspace, writes ?view=workspace, remembers the choice and switches back", async () => {
    stub();
    const first = render(<ComplianceScreen />);
    fireEvent.click(await screen.findByRole("button", { name: "New view" }));
    expect(await screen.findByTestId("workspace-strip")).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("view")).toBe("workspace");
    expect(window.localStorage.getItem("compliance.layout")).toBe("workspace");
    first.unmount();

    // A later visit with no address parameter opens the remembered layout.
    window.history.replaceState(null, "", "/");
    render(<ComplianceScreen />);
    expect(await screen.findByTestId("workspace-strip")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Classic" }));
    expect(await screen.findByTestId("executive-strip")).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("view")).toBeNull();
    expect(window.localStorage.getItem("compliance.layout")).toBe("classic");
  });

  it("opens from the address, and Classic's own view values stay Classic", async () => {
    stub();
    window.localStorage.setItem("compliance.layout", "workspace");
    window.history.replaceState(null, "", "/?view=firewalls");
    const classic = render(<ComplianceScreen />);
    expect(await screen.findByTestId("executive-strip")).toBeInTheDocument();
    classic.unmount();
    window.history.replaceState(null, "", "/?view=workspace");
    render(<ComplianceScreen />);
    expect(await screen.findByTestId("workspace-strip")).toBeInTheDocument();
  });

  it("shows three views and no assured percentage, with each figure naming its denominator", async () => {
    stub();
    window.history.replaceState(null, "", "/?view=workspace");
    render(<ComplianceScreen />);
    await screen.findByText("Control c1");
    const tabs = screen.getAllByRole("tab").map((t) => t.textContent);
    expect(tabs).toEqual(["Controls", "Firewalls", "Evidence gaps"]);
    const strip = screen.getByTestId("workspace-strip");
    expect(strip.textContent).not.toMatch(/assured/i);
    expect(within(strip).getByText("34.7%")).toBeInTheDocument();
    expect(within(strip).getByText("of checks with evidence")).toBeInTheDocument();
    expect(within(strip).getByText("of 2,448 checks")).toBeInTheDocument();
  });

  it("counts a firewall with no result and the never-assessed ones outside the totals, on screen", async () => {
    stub();
    window.history.replaceState(null, "", "/?view=workspace");
    render(<ComplianceScreen />);
    const note = await screen.findByTestId("outside-totals-note");
    expect(note).toHaveTextContent("3 of 105 firewalls are in these totals; 1 returned no evaluation result and 101 were never assessed.");
    expect(within(screen.getByTestId("workspace-strip")).getByText("102")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Firewalls" }));
    expect(new URLSearchParams(window.location.search).get("section")).toBe("firewalls");
    const inTotals = await screen.findByTestId("workspace-firewalls");
    // The firewall with no result is listed only under "Outside the totals", the never-assessed ones as a count.
    const outside = within(inTotals).getByTestId("outside-totals");
    expect(within(outside).getByText("FW-ROMEO-09")).toBeInTheDocument();
    expect(within(outside).getByText(/no evaluation result/)).toBeInTheDocument();
    expect(within(outside).getByTestId("not-assessed-line")).toHaveTextContent("101 firewalls were never assessed");
    expect(inTotals.querySelectorAll("[data-device-id]")).toHaveLength(3);
    // A firewall whose checks all lack evidence is "No evidence", never a pass.
    expect(within(inTotals.querySelector('[data-device-id="d3"]') as HTMLElement).getByText("No evidence")).toBeInTheDocument();
    expect(within(inTotals.querySelector('[data-device-id="d2"]') as HTMLElement).getByText("Pass")).toBeInTheDocument();
  });

  it("says UNKNOWN, not zero, when the firewall roll-up cannot be read", async () => {
    stub({ firewallsFail: true });
    window.history.replaceState(null, "", "/?view=workspace&section=firewalls");
    render(<ComplianceScreen />);
    expect(await screen.findByText("Firewalls UNKNOWN")).toBeInTheDocument();
    expect(screen.getByText(/no firewall is shown as compliant/)).toBeInTheDocument();
    expect(within(screen.getByTestId("workspace-strip")).getAllByText("UNKNOWN").length).toBeGreaterThan(0);
    expect(screen.queryByTestId("outside-totals-note")).toBeNull();
  });

  it("explains the checks without evidence by closed reason, summing to the figure", async () => {
    stub();
    window.history.replaceState(null, "", "/?view=workspace&section=gaps");
    render(<ComplianceScreen />);
    const reasons = await screen.findByTestId("gap-reasons");
    const items = within(reasons).getAllByRole("listitem").map((li) => li.textContent);
    // 300 + 28 + 50 = 378 of 428: the 50 left over are said, not dropped.
    expect(items).toEqual(["300 · Command not approved for collection", "50 · The configuration does not decide it", "28 · No stored configuration", "50 · Reason not classified"]);
    expect(screen.getByText(/428 checks across all frameworks could not be judged/)).toBeInTheDocument();
    expect(screen.getByText("Control c3")).toBeInTheDocument();
    expect(screen.queryByText("Control c2")).toBeNull();
  });

  it("caps a long control list with a +N more line", async () => {
    const many = Array.from({ length: WORKSPACE_ROW_CAP + 12 }, (_, i) => control(`c${String(i).padStart(3, "0")}`, "FAIL", [1, 1, 0]));
    stub({ controls: many });
    window.history.replaceState(null, "", "/?view=workspace");
    render(<ComplianceScreen />);
    expect(await screen.findByTestId("more-line")).toHaveTextContent("+12 more controls");
    expect(document.querySelectorAll("[data-control-id]")).toHaveLength(WORKSPACE_ROW_CAP);
    fireEvent.click(screen.getByRole("button", { name: "Show all" }));
    expect(document.querySelectorAll("[data-control-id]")).toHaveLength(WORKSPACE_ROW_CAP + 12);
    expect(screen.queryByTestId("more-line")).toBeNull();
  });

  it("opens a control in the Classic layout, which holds the drawer", async () => {
    stub();
    window.history.replaceState(null, "", "/?view=workspace");
    render(<ComplianceScreen />);
    fireEvent.click(await screen.findByRole("button", { name: "Open Control c1 in the Classic layout" }));
    expect(await screen.findByTestId("executive-strip")).toBeInTheDocument();
    expect(new URLSearchParams(window.location.search).get("control")).toBe("c1");
    expect(new URLSearchParams(window.location.search).get("view")).toBeNull();
  });
});

describe("workspace figures", () => {
  it("splits the firewalls by what the totals may count, and is null when a read is missing", () => {
    const split = splitFirewalls({ total_firewalls: 10 }, FIREWALLS);
    expect(split?.inTotals.map((r) => r.device_id)).toEqual(["d1", "d2", "d3"]);
    expect(split?.noResult.map((r) => r.device_id)).toEqual(["d4"]);
    expect(split?.notAssessed).toBe(6);
    expect(splitFirewalls(null, FIREWALLS)).toBeNull();
    expect(splitFirewalls({ total_firewalls: 10 }, null)).toBeNull();
  });

  it("lists the gap reasons largest first and keeps the unexplained remainder", () => {
    expect(gapReasons({ data_gaps: 10, data_gap_breakdown: { A: 2, B: 6, C: 0 } })).toEqual({ reasons: [["B", 6], ["A", 2]], unclassified: 2 });
    expect(gapReasons({ data_gaps: 10 })).toBeNull();
  });
});
