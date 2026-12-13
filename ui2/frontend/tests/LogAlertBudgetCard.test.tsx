import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { LogAlertBudgetCard } from "../src/app-shell/admin/settings/LogAlertBudgetCard";
import type { LogAlertBudgetAnswer } from "../src/app-shell/admin/settings/logBudgetApi";
import { m3Theme } from "../src/theme/m3Theme";

/** The alert-budget card (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.2). Synthetic counts only. */
const api = vi.hoisted(() => ({ read: vi.fn() }));

vi.mock("../src/app-shell/admin/settings/logBudgetApi", () => ({ getLogAlertBudget: api.read }));

function answer(over: Partial<LogAlertBudgetAnswer> = {}): LogAlertBudgetAnswer {
  return {
    enabled: true,
    shadow: false,
    shadow_until: null,
    phase: "P1",
    layers: ["A"],
    p2_enabled: false,
    time_basis: "DEVICE_LOCAL",
    window_days: 28,
    counts: "findings of ATTENTION or higher (not suppressed) per device-week and fleet-day, over devices with coverage",
    devices_with_coverage: 4,
    median_device_week: 0,
    p95_device_week: 2,
    max_fleet_day: 3,
    critical_total: 1,
    budget: { median_device_week: 1, p95_device_week: 5, fleet_day: 20, status: "PROVISIONAL" },
    within_budget: true,
    evaluable: true,
    ...over,
  };
}

/** The breakdown keys of a server that has them: two vendors, one unmapped device, a layer B kind, one day over the budget. */
function withBreakdown(windowDays: number, over: Partial<LogAlertBudgetAnswer> = {}): LogAlertBudgetAnswer {
  const days = Array.from({ length: windowDays }, (_v, i) => {
    const day = `2026-11-${String(24 - (windowDays - 1 - i)).padStart(2, "0")}`;
    const findings = i === windowDays - 2 ? 23 : i % 3;
    return { day, findings, over_budget: findings > 20 };
  });
  return answer({
    breakdown_window_days: windowDays,
    breakdown_since: days[0]?.day,
    breakdown_until: days[days.length - 1]?.day,
    breakdown_findings: 30,
    by_vendor: [
      { vendor: "check_point", label: "Check Point", state: "EVALUABLE", devices_with_coverage: 2, findings: 20, share_percent: 66.7,
        per_device_day: { median: 0, p90: 1, max: 3 }, per_device_week: { median: 1, p90: 4, max: 5 } },
      { vendor: "palo_alto", label: "Palo Alto", state: "NOT_EVALUABLE", devices_with_coverage: 0, findings: 0, share_percent: 0,
        per_device_day: { median: null, p90: null, max: null }, per_device_week: { median: null, p90: null, max: null } },
      { vendor: "UNKNOWN", label: "UNKNOWN", state: "EVALUABLE", devices_with_coverage: 1, findings: 10, share_percent: 33.3,
        per_device_day: { median: 0, p90: 2, max: 4 }, per_device_week: { median: 2, p90: 6, max: 6 } },
    ],
    by_vendor_counts: "findings of ATTENTION or higher (not suppressed) per device-day and per device-week over devices with coverage, per vendor",
    by_layer: [
      { layer: "A", state: "COUNTED", findings: 25 },
      { layer: "B", state: "COUNTED", findings: 5 },
      { layer: "C", state: "COUNTED", findings: 4 },
    ],
    by_card: [
      { card_id: "card.disk", name: "Disk I/O errors or read-only filesystem", severity: "ATTENTION", cards: 1 },
      { card_id: "card.memory.dimm", name: "DIMM memory errors", severity: "ATTENTION", cards: 3 },
      { card_id: "card.memory.dimm", name: "DIMM memory errors", severity: "CRITICAL", cards: 1 },
    ],
    by_severity: [{ severity: "CRITICAL", findings: 2 }, { severity: "ATTENTION", findings: 28 }],
    by_kind: [
      { kind: "MARKER", layer: "A", findings: 24 },
      { kind: "NEW_ON_DEVICE", layer: "B", findings: 5 },
      { kind: "VENDOR_SEVERITY", layer: "A", findings: 1 },
    ],
    kinds_total: 5,
    other_kinds: { label: "other kinds (2)", kinds: 2, findings: 3 },
    by_kind_counts: "findings per kind; a layer B finding with several kinds is counted once under each of its kinds here and once in every other total",
    fleet_per_day: days,
    fleet_per_day_counts: "findings per device-local day over the whole fleet, oldest day first",
    days_over_budget: days.filter((d) => d.over_budget).map((d) => d.day),
    ...over,
  });
}

function renderCard() {
  return render(
    <ThemeProvider theme={m3Theme}>
      <LogAlertBudgetCard />
    </ThemeProvider>,
  );
}

describe("LogAlertBudgetCard", () => {
  beforeEach(() => {
    api.read.mockReset().mockResolvedValue(answer());
  });

  it("renders four rows with observed and budget numbers and the within verdict, without an OK or healthy word", async () => {
    renderCard();
    expect(await screen.findByText("Alert budget (provisional)")).toBeTruthy();
    const counts = await screen.findByTestId("log-alert-budget-counts");
    expect(counts.textContent).toContain("Findings of ATTENTION or higher (not suppressed)");
    expect(counts.textContent).toContain("over the last 28 days and 4 devices with log coverage");
    expect(counts.textContent).toContain("Time basis: device local");

    const median = screen.getByTestId("log-alert-budget-row-median");
    expect(median.textContent).toContain("Median per device-week");
    expect(median.textContent).toContain("budget: at most 1");
    expect(within(median).getByText("0")).toBeTruthy();
    const p95 = screen.getByTestId("log-alert-budget-row-p95");
    expect(p95.textContent).toContain("95th percentile per device-week");
    expect(p95.textContent).toContain("budget: at most 5");
    const day = screen.getByTestId("log-alert-budget-row-fleet-day");
    expect(day.textContent).toContain("Busiest fleet day");
    expect(day.textContent).toContain("budget: at most 20");
    for (const row of [median, p95, day]) expect(within(row).getByText("within budget")).toBeTruthy();
    expect(screen.queryByText("over budget")).toBeNull();
    expect(screen.getByTestId("log-alert-budget-verdict").textContent).toBe("The three counters are within the provisional budget");
    expect(screen.getByText("Budget status: PROVISIONAL")).toBeTruthy();
    expect(screen.getByText(/nothing is dropped to meet it/)).toBeTruthy();
    const text = screen.getByTestId("log-alert-budget-card").textContent ?? "";
    expect(text).not.toMatch(/\bOK\b/);
    expect(text.toLowerCase()).not.toContain("healthy");
  });

  it("shows the stored budget numbers and says an operator set them", async () => {
    api.read.mockResolvedValue(answer({ budget: { median_device_week: 2, p95_device_week: 9, fleet_day: 40, status: "PROVISIONAL", source: "OPERATOR" } }));
    renderCard();
    const p95 = await screen.findByTestId("log-alert-budget-row-p95");
    expect(p95.textContent).toContain("budget: at most 9");
    expect(screen.getByTestId("log-alert-budget-row-fleet-day").textContent).toContain("budget: at most 40");
    expect(screen.getByText("Budget status: PROVISIONAL; set by an operator")).toBeTruthy();
  });

  it("marks only the p95 row over budget and names that counter in the verdict", async () => {
    api.read.mockResolvedValue(answer({ p95_device_week: 6, within_budget: false }));
    renderCard();
    const p95 = await screen.findByTestId("log-alert-budget-row-p95");
    expect(within(p95).getByText("over budget")).toBeTruthy();
    expect(within(screen.getByTestId("log-alert-budget-row-median")).getByText("within budget")).toBeTruthy();
    expect(within(screen.getByTestId("log-alert-budget-row-fleet-day")).getByText("within budget")).toBeTruthy();
    expect(screen.getAllByText("over budget")).toHaveLength(1);
    expect(screen.getByTestId("log-alert-budget-verdict").textContent).toBe("Over the provisional budget: 95th percentile per device-week");
  });

  it("reads not evaluable when no device has coverage, even if within_budget is true in the payload", async () => {
    api.read.mockResolvedValue(answer({ evaluable: false, within_budget: true, devices_with_coverage: 0 }));
    renderCard();
    const verdict = await screen.findByTestId("log-alert-budget-verdict");
    expect(verdict.textContent).toBe("Not evaluable: no device has log coverage in the window");
    expect(screen.queryByText(/within the provisional budget/)).toBeNull();
    expect(screen.queryByText("within budget")).toBeNull();
  });

  it("shows the CRITICAL count with the not-judged sentence and does not let it change the verdict", async () => {
    api.read.mockResolvedValue(answer({ critical_total: 7 }));
    renderCard();
    const row = await screen.findByTestId("log-alert-budget-row-critical");
    expect(row.textContent).toContain("CRITICAL findings in the window");
    expect(within(row).getByText("7")).toBeTruthy();
    expect(row.textContent).toContain("budget: at most 3 a fleet-week outside real incidents; this count does not separate real incidents, so it is shown and not judged");
    expect(within(row).queryByText("over budget")).toBeNull();
    expect(screen.getByTestId("log-alert-budget-verdict").textContent).toBe("The three counters are within the provisional budget");
  });

  it("prints the shadow sentence with the date only while shadow is true", async () => {
    api.read.mockResolvedValue(answer({ shadow: true, shadow_until: "2026-12-10T08:00:00Z" }));
    const first = renderCard();
    expect((await screen.findByTestId("log-alert-budget-shadow")).textContent)
      .toBe("Shadow period until 2026-12-10: findings are stored and shown here only");
    first.unmount();

    api.read.mockResolvedValue(answer({ shadow: false, shadow_until: "2026-11-01T08:00:00Z" }));
    renderCard();
    await screen.findByTestId("log-alert-budget-verdict");
    expect(screen.queryByTestId("log-alert-budget-shadow")).toBeNull();
    expect(screen.queryByText(/Shadow period until/)).toBeNull();
  });

  it("shows the error panel with the server code and re-reads on Refresh", async () => {
    api.read.mockRejectedValueOnce({ status: 500, body: { code: "LOG_BUDGET_UNAVAILABLE", message: "budget read failed" } });
    renderCard();
    expect(await screen.findByText("Alert budget counters could not be read")).toBeTruthy();
    expect(screen.getByText(/LOG_BUDGET_UNAVAILABLE/)).toBeTruthy();
    expect(api.read).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(api.read).toHaveBeenCalledTimes(2));
    expect(await screen.findByTestId("log-alert-budget-verdict")).toBeTruthy();
    expect(screen.queryByText("Alert budget counters could not be read")).toBeNull();
  });

  it("shows the restricted panel on a 403", async () => {
    api.read.mockRejectedValue({ status: 403, body: { code: "ACTION_REFUSED" } });
    renderCard();
    expect(await screen.findByText("Alert budget (provisional)")).toBeTruthy();
    expect(await screen.findByText(/This account cannot view or change it/)).toBeTruthy();
    expect(screen.queryByText("Alert budget counters could not be read")).toBeNull();
  });

  it("reads once on mount and once more per Refresh, with no polling", async () => {
    renderCard();
    await screen.findByTestId("log-alert-budget-verdict");
    expect(api.read).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(api.read).toHaveBeenCalledTimes(2));
  });

  describe("breakdown", () => {
    it("shows the window selector with 28 days picked and reads the 28-day answer first", async () => {
      api.read.mockResolvedValue(withBreakdown(28));
      renderCard();
      await screen.findByTestId("log-alert-budget-breakdown");
      expect(api.read).toHaveBeenLastCalledWith(28);
      const group = screen.getByTestId("log-alert-budget-window");
      expect(within(group).getByRole("button", { name: "28 days" }).getAttribute("aria-pressed")).toBe("true");
      expect(within(group).getByRole("button", { name: "7 days" }).getAttribute("aria-pressed")).toBe("false");
      expect(screen.getByText(/Where the findings come from: last 28 days/)).toBeTruthy();
    });

    it("re-reads with the window switched and shows that many days", async () => {
      api.read.mockImplementation((w?: number) => Promise.resolve(withBreakdown(w ?? 28)));
      renderCard();
      await screen.findByTestId("log-alert-budget-breakdown");
      expect(Array.from(document.querySelectorAll("[data-testid^='log-alert-budget-day-2026']"))).toHaveLength(28);
      fireEvent.click(within(screen.getByTestId("log-alert-budget-window")).getByRole("button", { name: "7 days" }));
      await waitFor(() => expect(api.read).toHaveBeenLastCalledWith(7));
      await waitFor(() => expect(screen.getByText(/Where the findings come from: last 7 days/)).toBeTruthy());
      expect(Array.from(document.querySelectorAll("[data-testid^='log-alert-budget-day-2026']"))).toHaveLength(7);
      fireEvent.click(within(screen.getByTestId("log-alert-budget-window")).getByRole("button", { name: "14 days" }));
      await waitFor(() => expect(api.read).toHaveBeenLastCalledWith(14));
      await waitFor(() => expect(Array.from(document.querySelectorAll("[data-testid^='log-alert-budget-day-2026']"))).toHaveLength(14));
      // the three counters keep their own window
      expect(screen.getByTestId("log-alert-budget-counts").textContent).toContain("over the last 28 days");
    });

    it("lists each vendor with median, p90, max and share, and says UNKNOWN and NOT_EVALUABLE as words", async () => {
      api.read.mockResolvedValue(withBreakdown(28));
      renderCard();
      const cp = await screen.findByTestId("log-alert-budget-vendor-check_point");
      const cells = within(cp).getAllByRole("cell").map((c) => c.textContent);
      expect(cells).toEqual(["Check Point", "2", "20", "66.7 %", "0", "1", "3", "1", "4", "5"]);
      const pa = screen.getByTestId("log-alert-budget-vendor-palo_alto");
      expect(pa.getAttribute("data-state")).toBe("NOT_EVALUABLE");
      const paCells = within(pa).getAllByRole("cell").map((c) => c.textContent);
      expect(paCells[0]).toBe("Palo AltoNOT_EVALUABLE");
      expect(paCells.slice(4)).toEqual(Array(6).fill("NOT_EVALUABLE"));
      expect(paCells).not.toContain("0 %");
      const unknown = screen.getByTestId("log-alert-budget-vendor-UNKNOWN");
      expect(within(unknown).getAllByRole("cell")[0]?.textContent).toBe("UNKNOWN");
    });

    it("shows the layer line with layer C as a count of cards and the severity split", async () => {
      api.read.mockResolvedValue(withBreakdown(28));
      renderCard();
      const line = await screen.findByTestId("log-alert-budget-layers");
      expect(line.textContent).toBe("Layer A: 25 · Layer B: 5 · Layer C: 4 cards · CRITICAL: 2 · ATTENTION: 28");
      const lines = screen.getAllByTestId("log-alert-budget-card-line").map((l) => l.textContent);
      expect(lines).toEqual(["card.disk: 1 ATTENTION", "card.memory.dimm: 3 ATTENTION, 1 CRITICAL"]);
      expect(screen.queryByTestId("log-alert-budget-cards-more")).toBeNull();
    });

    it("says one card in the singular", async () => {
      api.read.mockResolvedValue(withBreakdown(28, {
        by_layer: [{ layer: "A", state: "COUNTED", findings: 25 }, { layer: "C", state: "COUNTED", findings: 1 }],
        by_card: [{ card_id: "card.disk", name: null, severity: "ATTENTION", cards: 1 }],
      }));
      renderCard();
      expect((await screen.findByTestId("log-alert-budget-layers")).textContent).toContain("Layer C: 1 card ·");
    });

    it("words a PARTIAL layer C as at least, with the read limit, and never as a plain count", async () => {
      api.read.mockResolvedValue(withBreakdown(28, {
        by_layer: [{ layer: "A", state: "COUNTED", findings: 25 }, { layer: "C", state: "PARTIAL", findings: 4 }],
        by_card: [{ card_id: "card.memory.dimm", name: "DIMM memory errors", severity: "ATTENTION", cards: 4 }],
      }));
      renderCard();
      const line = await screen.findByTestId("log-alert-budget-layers");
      expect(line.textContent).toContain("Layer C: at least 4 cards (read limit reached)");
      expect(screen.getByTestId("log-alert-budget-card-line").textContent).toBe("card.memory.dimm: at least 4 ATTENTION");
    });

    it("says UNKNOWN for a layer C that could not be counted, never 0, and lists no card", async () => {
      api.read.mockResolvedValue(withBreakdown(28, {
        by_layer: [{ layer: "A", state: "COUNTED", findings: 25 }, { layer: "C", state: "UNKNOWN", findings: null }],
        by_card: undefined,
      }));
      renderCard();
      const line = await screen.findByTestId("log-alert-budget-layers");
      expect(line.textContent).toContain("Layer C: UNKNOWN");
      expect(line.textContent).not.toContain("Layer C: 0");
      expect(screen.queryByTestId("log-alert-budget-cards")).toBeNull();
    });

    it("keeps NOT_BUILT for an older server and prints a COUNTED zero as 0 cards with no card line", async () => {
      api.read.mockResolvedValue(withBreakdown(28, {
        by_layer: [{ layer: "A", state: "COUNTED", findings: 25 }, { layer: "C", state: "NOT_BUILT", findings: null }],
        by_card: undefined,
      }));
      const older = renderCard();
      expect((await screen.findByTestId("log-alert-budget-layers")).textContent).toContain("Layer C: NOT_BUILT");
      older.unmount();
      api.read.mockResolvedValue(withBreakdown(28, {
        by_layer: [{ layer: "A", state: "COUNTED", findings: 25 }, { layer: "C", state: "COUNTED", findings: 0 }],
        by_card: [],
      }));
      renderCard();
      await waitFor(() => expect(screen.getByTestId("log-alert-budget-layers").textContent).toContain("Layer C: 0 cards"));
      expect(screen.queryByTestId("log-alert-budget-cards")).toBeNull();
    });

    it("caps the card lines at 10 card ids and prints +N more", async () => {
      const ids = Array.from({ length: 13 }, (_, i) => `card.synthetic.${String(i).padStart(2, "0")}`);
      api.read.mockResolvedValue(withBreakdown(28, {
        by_layer: [{ layer: "A", state: "COUNTED", findings: 25 }, { layer: "C", state: "COUNTED", findings: 13 }],
        by_card: ids.map((card_id) => ({ card_id, name: null, severity: "ATTENTION", cards: 1 })),
      }));
      renderCard();
      await screen.findByTestId("log-alert-budget-cards");
      expect(screen.getAllByTestId("log-alert-budget-card-line")).toHaveLength(10);
      expect(screen.getByTestId("log-alert-budget-cards-more").textContent).toBe("+3 more");
    });

    it("lists the top kinds with +N more and the sentence that a multi-kind finding counts once per kind", async () => {
      api.read.mockResolvedValue(withBreakdown(28));
      renderCard();
      const list = await screen.findByTestId("log-alert-budget-kinds");
      expect(within(list).getByTestId("log-alert-budget-kind-NEW_ON_DEVICE").textContent).toBe("NEW_ON_DEVICE: 5 (layer B)");
      expect(screen.getByTestId("log-alert-budget-kinds-more").textContent).toBe("+2 more: other kinds (2), 3 findings");
      expect(screen.getByTestId("log-alert-budget-kind-counts").textContent).toContain("counted once under each of its kinds");
    });

    it("draws one bar per day with the budget line and marks the over-budget day in words", async () => {
      api.read.mockResolvedValue(withBreakdown(14));
      renderCard();
      await screen.findByTestId("log-alert-budget-days");
      const bars = Array.from(document.querySelectorAll("[data-testid^='log-alert-budget-day-2026']"));
      expect(bars).toHaveLength(14);
      const over = bars.filter((b) => b.getAttribute("data-over") === "true");
      expect(over).toHaveLength(1);
      expect(over[0]?.getAttribute("title")).toContain("over the fleet-day budget of 20");
      expect(screen.getByTestId("log-alert-budget-day-limit")).toBeTruthy();
      expect(screen.getByTestId("log-alert-budget-over-days").textContent).toBe(`Days over the fleet-day budget of 20: ${over[0]?.getAttribute("data-testid")?.replace("log-alert-budget-day-", "")}`);
    });

    it("says no day is over the budget when the list is empty", async () => {
      api.read.mockResolvedValue(withBreakdown(7, { days_over_budget: [], fleet_per_day: [] }));
      renderCard();
      expect((await screen.findByTestId("log-alert-budget-over-days")).textContent).toBe("No day in the window is over the fleet-day budget of 20");
      expect(screen.queryByTestId("log-alert-budget-days")).toBeNull();
    });

    it("renders an older server's answer without the breakdown keys: the counters stay and one sentence says so", async () => {
      api.read.mockResolvedValue(answer());
      renderCard();
      expect(await screen.findByTestId("log-alert-budget-verdict")).toBeTruthy();
      expect(screen.getByTestId("log-alert-budget-no-breakdown").textContent).toBe("This server does not report the breakdown by vendor, layer and kind");
      expect(screen.queryByTestId("log-alert-budget-breakdown")).toBeNull();
      expect(screen.getByTestId("log-alert-budget-row-median")).toBeTruthy();
    });
  });
});
