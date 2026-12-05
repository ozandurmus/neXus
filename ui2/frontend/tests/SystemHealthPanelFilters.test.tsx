import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { SystemHealthPanel } from "../src/screens/SystemHealthPanel";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import type { LogFindingChipData, SystemHealth, SystemHealthDevice } from "../src/auth/adminApi";

// Synthetic data only. The clock is pinned: the fixtures carry dates and the panel reads "now".
const NOW = new Date("2026-10-20T06:30:00Z");
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(NOW); });
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

const withLogs: SessionInfo = { displayName: "aiview", roleTokens: [], permissions: ["Operations", "PacketAnalysis"], onSignOut: () => {} };
const withoutLogs: SessionInfo = { ...withLogs, permissions: ["Operations"] };

function renderPanel(session: SessionInfo) {
  return render(<ThemeProvider theme={m3Theme}><SessionContext.Provider value={session}><SystemHealthPanel now={NOW} /></SessionContext.Provider></ThemeProvider>);
}

function device(id: string, hostname: string, over: { vendor?: string; state?: SystemHealthDevice["state"]; collection?: string }): SystemHealthDevice {
  return {
    device_id: id, hostname, vendor_hint: over.vendor ?? "check_point", role: "gateway", cluster_member_ref: null, monitored: true, state: over.state ?? "NORMAL", state_reason: null,
    cpu: { level: "NORMAL", reason: null, threshold_percent: 85, newest_p95_percent: 41, days_over_threshold: 0, longest_run_over_threshold: 0, days: [], day_basis: "x" },
    memory: { level: "EVIDENCED", reason: null, newest_used_p95_percent: 55 },
    restarts: { level: "NORMAL", reason: null, count: 0, max_in_one_hour: 0, termination_lines: 0, busiest_hour: null, rule: "cpwd-restart-v1" },
    crash: { level: "NORMAL", reason: null, new_alerts: 0, newest_alert_at: null },
    collection: { state: over.collection ?? "OK", reason: null, last_job_at: "2026-10-20T03:05:00Z", last_job_id: "job-1", outcomes: {} },
    logs_day: "2026-10-19",
  } as unknown as SystemHealthDevice;
}

const DEVICES = [
  device("d-hot", "FW-TANGO-04", { state: "CRITICAL" }),
  device("d-new", "FW-JULIET-06", { state: "UNKNOWN", collection: "NEVER" }),
  device("d-pan", "FW-BRAVO-02", { vendor: "palo_alto", state: "UNKNOWN", collection: "FAILED" }),
];

function health(): SystemHealth {
  return {
    computation: { state: "READY", computed_at: "2026-10-20T06:20:00Z", duration_ms: 1, snapshot_ttl_seconds: 600, store_available: true },
    window_days: 7, cpu_p95_threshold_percent: 85, time_basis: "x",
    rules: { critical: ["a"], attention: ["b"], normal: "n", unknown: "u", state_order: ["CRITICAL", "ATTENTION", "UNKNOWN", "NORMAL"], p95: "nearest rank",
      restart_rule: { id: "cpwd-restart-v1", status: "PROVISIONAL", text: "t" } },
    kpis: { monitored: { devices: 3, by_vendor: { check_point: 2, palo_alto: 1 }, not_collected_listed: 0 },
      crash_alerts: { devices: 0, alerts: 0, truncated: false }, cpu_over_threshold: { devices: 0, evidenced: 1, unknown: 1, not_applicable: 0, basis: "x" },
      collection_not_ok: { devices: 2, by_state: { FAILED: 1, NEVER: 1 } } },
    devices: DEVICES,
  } as unknown as SystemHealth;
}

function chip(id: string, state: LogFindingChipData["state"]): LogFindingChipData {
  return { device_id: id, state, severity: state === "FINDINGS" ? "CRITICAL" : null, count: state === "FINDINGS" ? 3 : 0, text: `chip ${state}`,
    coverage: { windows_total: 2, windows_evaluated: 2, by_state: {}, counts: "" } };
}

function chipsAnswer(over: Record<string, unknown> = {}) {
  return { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], window_days: 7, counts: "", truncated: false,
    chips: [chip("d-hot", "FINDINGS"), chip("d-new", "NO_FINDINGS")], ...over };
}

/** Routes the health body and the chips answer (or a failure) by URL; returns the requested URLs. */
function stub(chips: { status: number; body: unknown }) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    const a = url.includes("/api/v2/log-findings/chips") ? chips : { status: 200, body: health() };
    return Promise.resolve(new Response(JSON.stringify(a.body), { status: a.status }));
  }));
  return calls;
}

const bodyRows = () => within(screen.getByRole("table", { name: "Device health table" })).getAllByRole("row").slice(1)
  .map((r) => within(r).getAllByRole("cell")[0].textContent);

describe("SystemHealthPanel filters", () => {
  it("prints Showing N of M and narrows the table while typing in the search box", async () => {
    stub({ status: 200, body: chipsAnswer() });
    renderPanel(withLogs);
    await screen.findByRole("table", { name: "Device health table" });
    expect(screen.getByText("Showing 3 of 3 monitored devices")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Clear filters" })).toBeNull();

    fireEvent.change(screen.getByLabelText("Search devices"), { target: { value: "bravo" } });
    expect(bodyRows()).toEqual(["FW-BRAVO-02"]);
    expect(screen.getByText("Showing 1 of 3 monitored devices")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Clear filters" })).toBeInTheDocument();
  });

  it("filters by vendor from the vendors present only, and by state chip with its count", async () => {
    stub({ status: 200, body: chipsAnswer() });
    renderPanel(withLogs);
    await screen.findByRole("table", { name: "Device health table" });
    const vendor = screen.getByLabelText("Vendor") as HTMLSelectElement;
    expect([...vendor.options].map((o) => o.textContent)).toEqual(["All vendors", "Check Point", "Palo Alto"]);

    const unknown = screen.getByRole("button", { name: /^Unknown/ });
    expect(unknown).toHaveTextContent("2");
    fireEvent.click(unknown);
    expect(unknown).toHaveAttribute("aria-pressed", "true");
    expect(bodyRows()).toEqual(["FW-JULIET-06", "FW-BRAVO-02"]);
    expect(screen.getByText("Showing 2 of 3 monitored devices")).toBeInTheDocument();

    fireEvent.change(vendor, { target: { value: "palo_alto" } });
    expect(bodyRows()).toEqual(["FW-BRAVO-02"]);
    // the chips count the vendor selection: the Critical chip now says 0
    expect(screen.getByRole("button", { name: /^Critical/ })).toHaveTextContent("0");
  });

  it("toggles Collection not OK and With log findings", async () => {
    stub({ status: 200, body: chipsAnswer() });
    renderPanel(withLogs);
    await screen.findByRole("table", { name: "Device health table" });
    fireEvent.click(screen.getByRole("button", { name: "Collection not OK" }));
    expect(bodyRows()).toEqual(["FW-JULIET-06", "FW-BRAVO-02"]);
    fireEvent.click(screen.getByRole("button", { name: "Collection not OK" }));
    await waitFor(() => expect(screen.getAllByTestId("log-finding-chip")).toHaveLength(2));
    fireEvent.click(screen.getByRole("button", { name: "With log findings" }));
    expect(bodyRows()).toEqual(["FW-TANGO-04"]);
  });

  it("an empty result names the filter and offers Clear filters, not the no-gateway text", async () => {
    stub({ status: 200, body: chipsAnswer() });
    renderPanel(withLogs);
    await screen.findByRole("table", { name: "Device health table" });
    fireEvent.change(screen.getByLabelText("Search devices"), { target: { value: "zzz" } });
    const table = screen.getByRole("table", { name: "Device health table" });
    expect(within(table).getByText('No device matches the filter (name or member containing "zzz")')).toBeInTheDocument();
    expect(screen.queryByText(/No Check Point or Palo Alto gateway/)).toBeNull();
    expect(screen.getByText("Showing 0 of 3 monitored devices")).toBeInTheDocument();
    fireEvent.click(within(table).getByRole("button", { name: "Clear filters" }));
    expect(bodyRows()).toHaveLength(3);
  });
});

describe("SystemHealthPanel log findings column", () => {
  it("shows the chip of each device from one chips read and UNKNOWN for a device the answer does not list", async () => {
    const calls = stub({ status: 200, body: chipsAnswer() });
    renderPanel(withLogs);
    await waitFor(() => expect(screen.getAllByTestId("log-finding-chip")).toHaveLength(2));
    const cells = screen.getAllByTestId("log-finding-chip").map((c) => [c.getAttribute("data-state"), c.textContent]);
    expect(cells).toEqual([["FINDINGS", "CRITICAL 3"], ["NO_FINDINGS", "NO FINDINGS"]]);
    const rows = within(screen.getByRole("table", { name: "Device health table" })).getAllByRole("row").slice(1);
    expect(within(rows[2]).getAllByRole("cell").at(-1)).toHaveTextContent("UNKNOWN");
    expect(screen.getByText("log chip unknown for 1 device")).toBeInTheDocument();
    expect(calls.filter((u) => u.includes("/api/v2/log-findings/chips"))).toHaveLength(1);
  });

  it("prints the server's truncated note", async () => {
    stub({ status: 200, body: chipsAnswer({ truncated: true, truncated_note: "read limit reached; counts are partial" }) });
    renderPanel(withLogs);
    expect(await screen.findByText("read limit reached; counts are partial")).toBeInTheDocument();
    // a truncated NO_FINDINGS chip is downgraded to UNKNOWN by the shared normaliser
    await waitFor(() => expect(screen.queryByText("NO FINDINGS")).toBeNull());
  });

  it("a failed chips read gives one error line and UNKNOWN cells, never No findings", async () => {
    stub({ status: 500, body: { error: "chips unavailable" } });
    renderPanel(withLogs);
    expect(await screen.findByText("Log detection chips could not be read (chips unavailable)")).toBeInTheDocument();
    const rows = within(screen.getByRole("table", { name: "Device health table" })).getAllByRole("row").slice(1);
    for (const r of rows) expect(within(r).getAllByRole("cell").at(-1)).toHaveTextContent("UNKNOWN");
    expect(screen.queryByTestId("log-finding-chip")).toBeNull();
    expect(screen.queryByText("NO FINDINGS")).toBeNull();
  });

  it("has no log column, no chips read and no With log findings toggle for a role without the capability", async () => {
    const calls = stub({ status: 200, body: chipsAnswer() });
    renderPanel(withoutLogs);
    await screen.findByRole("table", { name: "Device health table" });
    expect(screen.queryByRole("columnheader", { name: "Log findings" })).toBeNull();
    expect(screen.queryByRole("button", { name: "With log findings" })).toBeNull();
    expect(calls.some((u) => u.includes("/api/v2/log-findings/chips"))).toBe(false);
  });
});
