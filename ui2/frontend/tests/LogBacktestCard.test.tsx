import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { LogBacktestCard } from "../src/app-shell/admin/settings/LogBacktestCard";
import type { BacktestDist, BacktestLayerC, BacktestVendor, LogBacktestAnswer } from "../src/app-shell/admin/settings/logBacktestApi";
import { capped, distText, layerCLine, parseDays } from "../src/app-shell/admin/settings/logBacktestModel";
import { m3Theme } from "../src/theme/m3Theme";

/** The Replay check card (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.2 and 6.3). Synthetic counts only. */
const api = vi.hoisted(() => ({ run: vi.fn() }));

vi.mock("../src/app-shell/admin/settings/logBacktestApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/app-shell/admin/settings/logBacktestApi")>();
  return { ...actual, getLogBacktest: api.run };
});

const dist = (n: number, median: number | null, p90: number | null, max: number | null): BacktestDist => ({ n, median, p90, p95: p90, max });
const EMPTY: BacktestDist = dist(0, null, null, null);

function vendor(over: Partial<BacktestVendor> = {}): BacktestVendor {
  return {
    vendor: "CHECK_POINT",
    device_days_evaluated: 70,
    device_days_failed: 0,
    device_weeks_evaluated: 10,
    layer_b: {
      label: "layer B, replayed",
      per_device_day_all_severities: dist(70, 6, 10, 11),
      per_device_day_attention_or_higher: dist(70, 5, 9, 10),
      per_device_week_all_severities: dist(10, 42, 70, 77),
      per_device_week_attention_or_higher: dist(10, 35, 63, 70),
      by_kind: { NEW_ON_DEVICE: 455 },
      by_severity: { ATTENTION: 385, INFO: 70 },
    },
    layer_a: {
      label: "layer A, stored, not replayed",
      device_days_counted: 70,
      device_days_unknown: 0,
      per_device_day_all_severities: dist(70, 0, 0, 1),
      per_device_day_attention_or_higher: dist(70, 0, 0, 1),
      per_device_week_all_severities: dist(10, 0, 0, 7),
      per_device_week_attention_or_higher: dist(10, 0, 0, 7),
      by_kind: {},
      by_severity: { ATTENTION: 7 },
    },
    comparison: {
      counts: "layer B findings by finding id",
      SAME: 455, REPLAY_ONLY: 0, STORED_ONLY: 0, SEVERITY_DIFFERS: 0,
      device_days_identical: 70, device_days_differing: 0, device_days_not_compared: 0, stored_only_without_evidence: 0,
    },
    catalog_training_overlap_device_days: 0,
    ...over,
  };
}

function layerC(over: Partial<BacktestLayerC> = {}): BacktestLayerC {
  return {
    label: "layer C, derived from stored layer A rows, not replayed",
    state: "COUNTED",
    device_days_counted: 70,
    device_days_unknown: 0,
    per_device_day: dist(70, 0, 1, 2),
    per_device_week: dist(10, 0, 3, 4),
    by_card: [
      { card_id: "card.disk", name: "Disk I/O errors or read-only filesystem", severity: "ATTENTION", cards: 2 },
      { card_id: "card.memory.dimm", name: "DIMM memory errors", severity: "CRITICAL", cards: 5 },
    ],
    ...over,
  };
}

function answer(over: Partial<LogBacktestAnswer> = {}): LogBacktestAnswer {
  const days = Array.from({ length: 12 }, (_, i) => ({
    day: new Date(Date.UTC(2026, 10, 24 + i)).toISOString().slice(0, 10),
    complete: true, layer_b_replayed: 67, layer_a_stored: 1, attention_or_higher: 58, over_budget: true as boolean | null,
  }));
  return {
    status: "OK",
    days_requested: 7,
    window_from: "2026-11-29",
    window_to: "2026-12-05",
    counts: "device-days with stored evidence counts in the window",
    layer_b: "replayed",
    layer_a: "stored, not replayed",
    layer_c: "not replayed (out of scope)",
    catalog_version: "cat-1",
    truncated: false,
    truncated_reason: null,
    device_days_total: 77,
    device_days_evaluated: 77,
    device_days_failed: 0,
    devices_in_window: 11,
    devices_skipped_by_cap: 0,
    days_complete: 7,
    days_incomplete: 0,
    weeks: { counts: "7-day weeks", weeks_in_window: 1, days_left_out: 0, weeks_evaluated: 1 },
    vendors: [vendor(), vendor({
      vendor: "PALO_ALTO", device_days_evaluated: 7, device_weeks_evaluated: 1,
      layer_b: { ...vendor().layer_b!, per_device_day_all_severities: dist(7, 2, 2, 2) },
    })],
    fleet_days: days,
    budget: {
      status: "PROVISIONAL",
      counts: "findings of ATTENTION or higher: layer B replayed plus layer A stored",
      median_device_week: 1, p95_device_week: 5, fleet_day: 20,
      device_week_observed: dist(11, 35, 70, 77),
      max_fleet_day_observed: 58,
      fleet_days_over_budget: ["2026-11-29", "2026-11-30"],
      weeks_over_budget: [{ from: "2026-11-29", to: "2026-12-05", median_device_week: 35, p95_device_week: 77 }],
      within_budget: false,
      basis_complete: true,
    },
    ...over,
  };
}

function renderCard() {
  return render(
    <ThemeProvider theme={m3Theme}>
      <LogBacktestCard />
    </ThemeProvider>,
  );
}

async function runIt() {
  fireEvent.click(screen.getByRole("button", { name: "Run replay" }));
  await waitFor(() => expect(api.run).toHaveBeenCalled());
}

describe("LogBacktestCard", () => {
  beforeEach(() => {
    api.run.mockReset().mockResolvedValue(answer());
  });

  it("runs nothing until the button is pressed, then asks for the typed number of days", async () => {
    renderCard();
    expect(api.run).not.toHaveBeenCalled();
    expect((screen.getByTestId("backtest-days") as HTMLInputElement).value).toBe("30");
    fireEvent.change(screen.getByTestId("backtest-days"), { target: { value: "7" } });
    await runIt();
    expect(api.run).toHaveBeenCalledWith(7);
    expect(await screen.findByTestId("backtest-result")).toBeTruthy();
  });

  it("refuses a number of days outside 1 to 30 on the screen and sends nothing", () => {
    renderCard();
    for (const bad of ["0", "31", "seven", "", "7.5"]) {
      fireEvent.change(screen.getByTestId("backtest-days"), { target: { value: bad } });
      expect((screen.getByRole("button", { name: "Run replay" }) as HTMLButtonElement).disabled).toBe(true);
    }
    expect(api.run).not.toHaveBeenCalled();
    expect(parseDays("30")).toBe(30);
    expect(parseDays("1")).toBe(1);
    expect(parseDays("31")).toBeNull();
  });

  it("shows per vendor the distribution of both layers and says what each figure counts", async () => {
    renderCard();
    await runIt();
    const cpB = await screen.findByTestId("backtest-row-CHECK_POINT-b");
    expect(cpB.textContent).toContain("Check Point: layer B, replayed (70 device-days)");
    expect(cpB.textContent).toContain("median 6 · p90 10 · max 11 (of 70 device-days)");
    expect(cpB.textContent).toContain("median 35 · p90 63 · max 70 (of 10 device-weeks)");
    const cpA = screen.getByTestId("backtest-row-CHECK_POINT-a");
    expect(cpA.textContent).toContain("layer A, stored, not replayed");
    expect(screen.getByTestId("backtest-row-PALO_ALTO-b").textContent).toContain("median 2 · p90 2 · max 2 (of 7 device-days)");
    expect(screen.getByTestId("backtest-counts").textContent).toContain("77 of 77 device-days replayed");
  });

  it("prints the layer C card line per vendor, derived from stored layer A rows, with the by-card counts", async () => {
    api.run.mockResolvedValue(answer({
      layer_c: "derived from the stored layer A input findings; cards are not findings and are not part of the alert budget counters",
      layer_c_state: "COUNTED",
      vendors: [vendor({ layer_c: layerC() }), vendor({ vendor: "PALO_ALTO", layer_c: null })],
    }));
    renderCard();
    await runIt();
    const line = (await screen.findByTestId("backtest-layer-c-CHECK_POINT")).textContent ?? "";
    expect(line).toContain("Check Point: Layer C cards (derived from stored layer A rows): median 0, p90 1, maximum 2 per device-day");
    expect(line).toContain("per device-week: median 0, p90 3, maximum 4");
    expect(line).toContain("by card: card.disk ATTENTION 2, card.memory.dimm CRITICAL 5");
    expect(line).not.toContain("at least");
    expect(screen.queryByTestId("backtest-layer-c-PALO_ALTO")).toBeNull();
  });

  it("words a PARTIAL layer C read as at least and an UNKNOWN one as UNKNOWN with no figure", async () => {
    api.run.mockResolvedValue(answer({ vendors: [vendor({ layer_c: layerC({ state: "PARTIAL" }) }),
      vendor({ vendor: "PALO_ALTO", layer_c: layerC({ state: "UNKNOWN", device_days_counted: null, device_days_unknown: null, per_device_day: null, per_device_week: null, by_card: null }) })] }));
    renderCard();
    await runIt();
    const partial = (await screen.findByTestId("backtest-layer-c-CHECK_POINT")).textContent ?? "";
    expect(partial).toContain("median at least 0, p90 at least 1, maximum at least 2 per device-day");
    expect(partial).toContain("card.memory.dimm CRITICAL at least 5");
    const unknown = screen.getByTestId("backtest-layer-c-PALO_ALTO").textContent ?? "";
    expect(unknown).toContain("UNKNOWN");
    expect(unknown).not.toMatch(/median|maximum|\b0\b/);
  });

  it("shows UNKNOWN, not 0, when no device-day has a known coverage, and caps a long by-card list with +N more", () => {
    expect(layerCLine(layerC({ per_device_day: EMPTY, device_days_counted: 0 }))).toContain("UNKNOWN (no device-day with a known layer A coverage counted)");
    const many = Array.from({ length: 8 }, (_, i) => ({ card_id: `card.x${i}`, name: null, severity: "ATTENTION", cards: 1 }));
    expect(layerCLine(layerC({ by_card: many }))).toContain("+2 more");
    expect(layerCLine(layerC({ by_card: [] }))).toContain("by card: none raised");
    expect(layerCLine(layerC({ device_days_unknown: 3 }))).toContain("3 device-days UNKNOWN: layer A coverage not evaluated");
  });

  it("prints nothing about layer C for a server without the block, and shows the fleet-day layer C column only when the server sends it", async () => {
    renderCard();
    await runIt();
    await screen.findByTestId("backtest-result");
    expect(screen.queryByTestId("backtest-layer-c-CHECK_POINT")).toBeNull();
    expect(layerCLine(undefined)).toBeNull();
    expect(screen.queryByText(/Layer C cards \(derived, not in the budget\)/)).toBeNull();
    const days = Array.from({ length: 2 }, (_, i) => ({
      day: `2026-12-0${4 + i}`, complete: i === 1, layer_b_replayed: 1, layer_a_stored: 1, attention_or_higher: 1, over_budget: false as boolean | null,
      layer_c_cards: i === 1 ? 3 : null,
    }));
    api.run.mockResolvedValue(answer({ fleet_days: days }));
    await runIt();
    expect(await screen.findByText("Layer C cards (derived, not in the budget)")).toBeTruthy();
    expect(screen.getByTestId("backtest-day-c-2026-12-05").textContent).toBe("3");
    expect(screen.getByTestId("backtest-day-c-2026-12-04").textContent).toBe("UNKNOWN");
  });

  it("shows the SAME, REPLAY_ONLY, STORED_ONLY and SEVERITY_DIFFERS counts and no different-evidence sentence when nothing differs", async () => {
    renderCard();
    await runIt();
    const row = await screen.findByTestId("backtest-comparison-CHECK_POINT");
    expect(row.textContent).toContain("455");
    expect(row.textContent).toContain("70 identical, 0 differing");
    expect(screen.queryByTestId("backtest-different-evidence")).toBeNull();
  });

  it("words a non-zero REPLAY_ONLY or STORED_ONLY as different evidence, never as an error", async () => {
    api.run.mockResolvedValue(answer({
      vendors: [vendor({ comparison: { ...vendor().comparison!, SAME: 400, REPLAY_ONLY: 3, STORED_ONLY: 2, device_days_identical: 60, device_days_differing: 10 } })],
    }));
    renderCard();
    await runIt();
    const sentence = await screen.findByTestId("backtest-different-evidence");
    expect(sentence.textContent).toContain("The stored findings were computed on different evidence than the stored counts now give");
    expect(sentence.textContent).toContain("not an error");
    const card = screen.getByTestId("log-backtest-card").textContent ?? "";
    expect(card).not.toMatch(/\bfailed\b|\bbroken\b|\bbug\b/i);
  });

  it("lists the budget, the days over it by date and the weeks over it, and caps the daily table with a +N more", async () => {
    renderCard();
    await runIt();
    const budget = await screen.findByTestId("backtest-budget");
    expect(within(budget).getByText("Alert budget (PROVISIONAL)")).toBeTruthy();
    expect(screen.getByTestId("backtest-budget-numbers").textContent).toContain("median at most 1 and 95th percentile at most 5 per device-week; at most 20 per fleet day");
    expect(screen.getByTestId("backtest-budget-verdict").textContent).toContain("over the provisional budget");
    expect(screen.getByTestId("backtest-days-over").textContent).toContain("Fleet days over the budget (2): 2026-11-29, 2026-11-30");
    expect(screen.getByTestId("backtest-weeks-over").textContent).toContain("2026-11-29 to 2026-12-05 (median 35, p95 77)");
    expect(screen.getByTestId("backtest-budget-observed").textContent).toContain("busiest fleet day 58");
    expect(within(screen.getByTestId("backtest-fleet-days")).getAllByRole("row")).toHaveLength(11); // header + 10 days
    expect(budget.textContent).toContain("+2 more days");
  });

  it("shows UNKNOWN, never 0, for an unfinished day, an empty distribution and an undecided budget", async () => {
    api.run.mockResolvedValue(answer({
      truncated: true,
      truncated_reason: "DEADLINE",
      device_days_evaluated: 12,
      days_complete: 0,
      fleet_days: [{ day: "2026-12-05", complete: false, layer_b_replayed: null, layer_a_stored: null, attention_or_higher: null, over_budget: null }],
      vendors: [vendor({
        device_days_evaluated: 12, device_weeks_evaluated: 0,
        layer_b: { ...vendor().layer_b!, per_device_week_all_severities: EMPTY, per_device_week_attention_or_higher: EMPTY },
        layer_a: { ...vendor().layer_a!, device_days_unknown: 5, per_device_week_all_severities: EMPTY, per_device_week_attention_or_higher: EMPTY },
      })],
      budget: { ...answer().budget!, device_week_observed: EMPTY, max_fleet_day_observed: null, fleet_days_over_budget: [], weeks_over_budget: [], within_budget: null, basis_complete: false },
    }));
    renderCard();
    await runIt();
    const row = await screen.findByTestId("backtest-row-CHECK_POINT-b");
    expect(row.textContent).toContain("UNKNOWN (no device-week counted)");
    expect(screen.getByTestId("backtest-row-CHECK_POINT-a").textContent).toContain("5 device-days UNKNOWN: coverage not evaluated");
    const day = screen.getByTestId("backtest-day-2026-12-05");
    expect(within(day).getAllByText("UNKNOWN")).toHaveLength(3);
    expect(screen.getByTestId("backtest-budget-verdict").textContent).toContain("UNKNOWN");
    expect(screen.getByTestId("backtest-budget-observed").textContent).toContain("busiest fleet day UNKNOWN");
    expect(screen.getByTestId("backtest-days-over").textContent).toContain("No fully replayed fleet day is over the budget");
  });

  it("says when the replay is truncated and how much of it ran", async () => {
    api.run.mockResolvedValue(answer({ truncated: true, truncated_reason: "DEADLINE", device_days_evaluated: 12, days_complete: 1 }));
    renderCard();
    await runIt();
    expect(await screen.findByText("The replay is truncated")).toBeTruthy();
    expect(screen.getByText(/Truncated: the time budget ran out\. 12 of 77 device-days were replayed/)).toBeTruthy();
    api.run.mockResolvedValue(answer({ truncated: true, truncated_reason: "DEVICE_CAP", devices_skipped_by_cap: 8, device_days_evaluated: 21 }));
    await runIt();
    expect(await screen.findByText(/the device cap was reached \(8 devices were not replayed\)/)).toBeTruthy();
  });

  it("names the reason when the replay has nothing to run on, and shows no distribution", async () => {
    api.run.mockResolvedValue({
      status: "NOT_EVALUABLE", reason: "NO_FROZEN_CATALOG", reason_text: "No template catalog is frozen, so layer B has nothing to replay under.",
      days_requested: 30, window_from: "2026-11-06", window_to: "2026-12-05", counts: "", layer_b: "", layer_a: "", layer_c: "", truncated: false,
    });
    renderCard();
    await runIt();
    const text = (await screen.findByTestId("backtest-not-evaluable")).textContent ?? "";
    expect(text).toContain("NO_FROZEN_CATALOG");
    expect(text).toContain("No template catalog is frozen");
    expect(screen.queryByTestId("backtest-distribution")).toBeNull();
  });

  it("shows a refusal as restricted and a failure as an error with its code", async () => {
    api.run.mockRejectedValueOnce({ status: 403, body: { error: "ACTION_REFUSED" } });
    renderCard();
    await runIt();
    expect(await screen.findByText("Replay check")).toBeTruthy();
    expect(screen.getByText(/needs the Operation Admin role/)).toBeTruthy();
  });

  it("shows a server failure with its message", async () => {
    api.run.mockRejectedValueOnce({ status: 500, body: { message: "boom", code: "X" } });
    renderCard();
    await runIt();
    expect(await screen.findByText("boom")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Run replay" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("formats a distribution with UNKNOWN for no values and a capped list with +N more", () => {
    expect(distText(EMPTY, "device-day")).toBe("UNKNOWN (no device-day counted)");
    expect(distText(dist(1, 4, 4, 4), "device-day")).toBe("median 4 · p90 4 · max 4 (of 1 device-day)");
    expect(capped(["a", "b", "c"], 2)).toBe("a, b +1 more");
    expect(capped(["a"], 2)).toBe("a");
  });
});
