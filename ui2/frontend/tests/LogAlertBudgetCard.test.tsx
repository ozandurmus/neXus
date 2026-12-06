import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { LogAlertBudgetCard } from "../src/components/settings/LogAlertBudgetCard";
import type { LogAlertBudgetAnswer } from "../src/components/settings/logBudgetApi";
import { m3Theme } from "../src/theme/m3Theme";

/** The alert-budget card (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.2). Synthetic counts only. */
const api = vi.hoisted(() => ({ read: vi.fn() }));

vi.mock("../src/components/settings/logBudgetApi", () => ({ getLogAlertBudget: api.read }));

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
});
