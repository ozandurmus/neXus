import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { InventoryScreen, inventoryCsv } from "../src/product-modules/inventory/InventoryScreen";
import { SessionContext } from "../src/auth/SessionContext";
import type { DeviceSummary, LogFindingChipData, LogFindingChipsAnswer } from "../src/auth/adminApi";

/** The Devices list's "Log detection" filter and the log columns of its CSV (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9). Synthetic data only. */

const OLD_HEADER = "hostname,device_id,vendor,enrollment_state,live,model,software_version,ha_role,cluster_ref,management_ip,serial_number,hotfix_level,content_versions,uptime,platform_facts_observed_at,inventory_collected_at,latest_job_state,latest_job_terminal_reason";
const LOG_HEADER_TAIL = "log_state,log_severity,log_open_findings,log_windows_evaluated,log_windows_total,log_chip_text";

const dev = (id: string, name: string, extra: Partial<DeviceSummary> = {}): DeviceSummary => ({
  device_id: id, vendor_hint: "check_point", enrollment_state: "ENROLLED", hostname: name, model: "Quantum 6600",
  software_version: "R81.20", ha_role: null, cluster_member_ref: null, ip_addresses: "192.0.2.1", management_ip: "192.0.2.10", ...extra,
});
const D_CRIT = dev("d-crit", "FW-TANGO-01", { ha_role: "ACTIVE", cluster_member_ref: "CLS-ROMEO-01" });
const D_ATTN = dev("d-attn", "FW-TANGO-02", { ha_role: "STANDBY", cluster_member_ref: "CLS-ROMEO-01" });
const D_INFO = dev("d-info", "FW-BRAVO-03");
const D_NONE = dev("d-none", "FW-JULIET-04");
const D_UNK = dev("d-unk", "FW-KILO-05", { vendor_hint: "palo_alto" });
const D_ASA = dev("d-asa", "FW-LIMA-06", { vendor_hint: "cisco_asa" });
const FLEET = [D_CRIT, D_ATTN, D_INFO, D_NONE, D_UNK, D_ASA];

const cov = (evaluated: number, total: number) => ({ windows_evaluated: evaluated, windows_total: total, by_state: {}, counts: "recorded windows" });
const chip = (id: string, over: Partial<LogFindingChipData>): LogFindingChipData => ({
  device_id: id, state: "FINDINGS", severity: "ATTENTION", count: 1, text: `chip text of ${id}`, coverage: cov(4, 4), ...over,
});
const CHIPS: LogFindingChipData[] = [
  chip("d-crit", { severity: "CRITICAL", count: 3, text: "CRITICAL 3 on FW-TANGO-01" }),
  chip("d-attn", { severity: "ATTENTION", count: 2 }),
  chip("d-info", { severity: "INFO", count: 1 }),
  chip("d-none", { state: "NO_FINDINGS", severity: null, count: 0, text: "No findings; 4 of 4 windows evaluated" }),
  chip("d-unk", { state: "UNKNOWN", severity: null, count: 0, text: "UNKNOWN: window not collected", coverage: cov(0, 4) }),
];
const answer = (over: Partial<LogFindingChipsAnswer> = {}): LogFindingChipsAnswer => ({
  enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL", window_days: 7,
  counts: "open findings", truncated: false, chips: CHIPS, ...over,
} as LogFindingChipsAnswer);

function stub(chipsReply: () => Response) {
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/devices") return Promise.resolve(new Response(JSON.stringify({ devices: FLEET }), { status: 200 }));
    if (url === "/api/v2/log-findings/chips") return Promise.resolve(chipsReply());
    return Promise.resolve(new Response(JSON.stringify({ error: "NOT_FOUND" }), { status: 404 }));
  }));
}
const ok = (ans: LogFindingChipsAnswer) => () => new Response(JSON.stringify(ans), { status: 200 });

function mount(permissions?: string[]) {
  const tree = <ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>;
  return render(permissions
    ? <SessionContext.Provider value={{ displayName: "Synthetic viewer", roleTokens: [], permissions, onSignOut: () => {} }}>{tree}</SessionContext.Provider>
    : tree);
}
const ready = () => waitFor(() => expect(screen.getByText("FW-BRAVO-03")).toBeInTheDocument());
const row = () => screen.getByTestId("log-filter-row");
const logChipButton = (name: RegExp) => within(row()).getByRole("button", { name });

/** A zero-count chip is greyed and inert: MUI drops its button role, so it is found by its text. */
const greyedChip = (text: string) => within(row()).getByText(text).closest("[aria-pressed]")!;

/** Press Export and return the CSV text the page handed to the download. */
async function exportedCsv(): Promise<string> {
  let blob: Blob | null = null;
  const createObjectURL = vi.fn().mockImplementation((b: Blob) => { blob = b; return "blob:x"; });
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }));
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  fireEvent.click(screen.getByRole("button", { name: /Export inventory/ }));
  click.mockRestore();
  expect(blob).not.toBeNull();
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob as unknown as Blob);
  });
}

describe("Devices list: the log chip prints its coverage on the row", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState({}, "", "/");
  });

  it("shows the coverage caption inside the device row, not only in the tooltip", async () => {
    stub(ok(answer({
      chips: [
        chip("d-none", { state: "NO_FINDINGS", severity: null, count: 0, text: "No findings; 3 of 4 windows evaluated", coverage: { ...cov(3, 4), by_state: { EVALUATED: 3, GAP: 1 } } }),
        chip("d-unk", { state: "UNKNOWN", severity: null, count: 0, text: "UNKNOWN: window not collected", coverage: { ...cov(0, 4), by_state: { NOT_COLLECTED: 4 } } }),
      ],
    })));
    mount();
    await ready();
    await waitFor(() => expect(screen.getAllByTestId("log-finding-chip-caption").length).toBe(2));
    const captions = screen.getAllByTestId("log-finding-chip-caption").map((el) => el.textContent);
    expect(captions).toContain("3 of 4 windows evaluated, 1 UNKNOWN (gap)");
    expect(captions).toContain("0 of 4 windows evaluated, 4 UNKNOWN (not collected)");
    for (const el of screen.getAllByTestId("log-finding-chip")) {
      expect(within(el).getByTestId("log-finding-chip-caption")).toBeInTheDocument();
    }
  });
});

describe("Devices list: Log detection filter", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState({}, "", "/");
  });

  it("offers nothing new during the shadow period: no row, no log columns, and ?log= changes nothing", async () => {
    window.history.replaceState({}, "", "/?screen=inventory&log=critical");
    stub(ok(answer({ shadow: true })));
    mount();
    await ready();
    expect(screen.queryByTestId("log-filter-row")).toBeNull();
    expect(screen.getByText("FW-LIMA-06")).toBeInTheDocument();
    expect((await exportedCsv()).split("\r\n")[0]).toBe(OLD_HEADER);
  });

  it("offers nothing to a session without the PacketAnalysis plane", async () => {
    stub(ok(answer()));
    mount(["Devices"]);
    await ready();
    expect(screen.queryByTestId("log-filter-row")).toBeNull();
    expect((fetch as unknown as { mock: { calls: unknown[][] } }).mock.calls.some((c) => String(c[0]).includes("log-findings"))).toBe(false);
    expect((await exportedCsv()).split("\r\n")[0]).toBe(OLD_HEADER);
  });

  it("shows four labelled chips with device counts; Critical narrows the list and pressing again restores it", async () => {
    stub(ok(answer()));
    mount();
    await ready();
    await waitFor(() => expect(screen.getByTestId("log-filter-row")).toBeInTheDocument());
    expect(within(row()).getByText("Log detection")).toBeInTheDocument();
    const critical = logChipButton(/^Critical · 1$/);
    expect(logChipButton(/^Attention · 1$/)).toBeInTheDocument();
    expect(logChipButton(/^UNKNOWN · 1$/)).toBeInTheDocument();
    expect(logChipButton(/^Any finding · 3$/)).toBeInTheDocument();
    expect(critical).toHaveAttribute("title", expect.stringContaining("newest open log finding is CRITICAL"));
    expect(critical).toHaveAttribute("aria-pressed", "false");

    fireEvent.click(critical);
    expect(logChipButton(/^Critical · 1$/)).toHaveAttribute("aria-pressed", "true");
    // The cluster is listed because a member passes; the other devices are gone.
    await waitFor(() => expect(screen.queryByText("FW-BRAVO-03")).toBeNull());
    expect(screen.queryByText("FW-JULIET-04")).toBeNull();
    expect(screen.queryByText("FW-KILO-05")).toBeNull();
    expect(screen.queryByText("FW-LIMA-06")).toBeNull();
    expect(screen.getByText(/CLS-ROMEO-01|FW-TANGO-01/)).toBeInTheDocument();

    fireEvent.click(logChipButton(/^Critical · 1$/));
    await waitFor(() => expect(screen.getByText("FW-BRAVO-03")).toBeInTheDocument());
    expect(screen.getByText("FW-LIMA-06")).toBeInTheDocument();
  });

  it("UNKNOWN lists only the device whose log state could not be judged; NO_FINDINGS and an unanalysed vendor never match", async () => {
    stub(ok(answer()));
    mount();
    await ready();
    await waitFor(() => expect(screen.getByTestId("log-filter-row")).toBeInTheDocument());
    fireEvent.click(logChipButton(/^UNKNOWN · 1$/));
    await waitFor(() => expect(screen.queryByText("FW-BRAVO-03")).toBeNull());
    expect(screen.getByText("FW-KILO-05")).toBeInTheDocument();
    expect(screen.queryByText("FW-JULIET-04")).toBeNull();
    expect(screen.queryByText("FW-LIMA-06")).toBeNull();
  });

  it("?log=attention preselects the chip", async () => {
    window.history.replaceState({}, "", "/?screen=inventory&log=attention");
    stub(ok(answer()));
    mount();
    await waitFor(() => expect(screen.getByTestId("log-filter-row")).toBeInTheDocument());
    expect(logChipButton(/^Attention · 1$/)).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByText("FW-BRAVO-03")).toBeNull();
    expect(screen.queryByText("FW-KILO-05")).toBeNull();
    // A local change drops the stale address parameter.
    fireEvent.click(logChipButton(/^Attention · 1$/));
    expect(new URLSearchParams(window.location.search).get("log")).toBeNull();
  });

  it("an erroring chips call keeps the UNKNOWN chip enabled with its message; devices of analysed vendors are UNKNOWN, never clean", async () => {
    stub(() => new Response(JSON.stringify({ error: "BOOM" }), { status: 500 }));
    mount();
    await ready();
    await waitFor(() => expect(screen.getByTestId("log-filter-row")).toBeInTheDocument());
    expect(screen.getByTestId("log-chips-error")).toBeInTheDocument();
    expect(greyedChip("Critical · 0")).toHaveClass("Mui-disabled");
    expect(greyedChip("Attention · 0")).toHaveClass("Mui-disabled");
    expect(greyedChip("Any finding · 0")).toHaveClass("Mui-disabled");
    // Five Check Point / Palo Alto devices have no readable log state; the ASA is not analysed.
    const unknown = logChipButton(/^UNKNOWN · 5$/);
    expect(unknown).toBeEnabled();
    fireEvent.click(unknown);
    await waitFor(() => expect(screen.queryByText("FW-LIMA-06")).toBeNull());
    expect(screen.getByText("FW-JULIET-04")).toBeInTheDocument();
    expect((await exportedCsv()).split("\r\n")[0]).toBe(`${OLD_HEADER},${LOG_HEADER_TAIL}`);
  });

  it("prints the truncation note next to the row and counts a device without a chip as UNKNOWN", async () => {
    stub(ok(answer({ truncated: true, truncated_note: "Open findings read limit reached (synthetic)", chips: CHIPS.filter((c) => c.device_id !== "d-unk") })));
    mount();
    await waitFor(() => expect(screen.getByTestId("log-filter-row")).toBeInTheDocument());
    expect(within(row()).getByText("Open findings read limit reached (synthetic)")).toBeInTheDocument();
    // d-none turns UNKNOWN (truncated), d-unk has no chip: both UNKNOWN.
    expect(logChipButton(/^UNKNOWN · 2$/)).toBeInTheDocument();
  });

  it("adds the six log columns to the CSV outside the shadow period, as the server sent them", async () => {
    stub(ok(answer()));
    mount();
    await ready();
    await waitFor(() => expect(screen.getByTestId("log-filter-row")).toBeInTheDocument());
    const lines = (await exportedCsv()).trim().split("\r\n");
    expect(lines[0]).toBe(`${OLD_HEADER},${LOG_HEADER_TAIL}`);
    const byName = (name: string) => lines.find((l) => l.startsWith(`${name},`))!;
    expect(byName("FW-TANGO-01")).toMatch(/,FINDINGS,CRITICAL,3,4,4,CRITICAL 3 on FW-TANGO-01$/);
    expect(byName("FW-JULIET-04")).toMatch(/,NO_FINDINGS,,0,4,4,No findings; 4 of 4 windows evaluated$|,NO_FINDINGS,,0,4,4,"No findings; 4 of 4 windows evaluated"$/);
    expect(byName("FW-KILO-05")).toMatch(/,UNKNOWN,,UNKNOWN,0,4,UNKNOWN: window not collected$/);
    // A device of a vendor the engine does not analyse: six empty cells.
    expect(byName("FW-LIMA-06")).toMatch(/,,,,,,$/);
  });
});

describe("inventoryCsv log columns", () => {
  it("is byte-identical without chips, and writes UNKNOWN for an analysed device without a chip", () => {
    const plain = inventoryCsv([D_CRIT, D_ASA]);
    expect(plain.split("\r\n")[0]).toBe(OLD_HEADER);
    const withEmpty = inventoryCsv([D_CRIT, D_ASA], new Map());
    expect(withEmpty.startsWith(plain.split("\r\n")[0])).toBe(true);
    const lines = withEmpty.trim().split("\r\n");
    expect(lines[1]).toMatch(/,UNKNOWN,,UNKNOWN,UNKNOWN,UNKNOWN,$/);
    expect(lines[2]).toMatch(/,,,,,,$/);
  });
});
