import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogDetectionSettings } from "../src/auth/adminApi";
import { LogRetentionSettingsBlock } from "../src/app-shell/admin/settings/LogRetentionSettingsBlock";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * The retention ages of the log detection engine (design 8.5, V356): the block shows the stored values, saves only changed keys,
 * refuses out-of-range input client-side, gates a lowering behind a ticked confirmation and is plain text without write.
 * Synthetic numbers only.
 */
const api = vi.hoisted(() => ({ save: vi.fn() }));

vi.mock("../src/auth/adminApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/auth/adminApi")>();
  return { ...actual, saveLogDetectionSettings: api.save };
});

const settings = (over: Partial<LogDetectionSettings> = {}): LogDetectionSettings => ({
  enabled: true, shadow_until: null, shadow: false, p2_enabled: false, p2_runs: false, notify_critical: false,
  fleet_finding_min_devices: 3, budget_median_device_week: 1, budget_p95_device_week: 5, budget_fleet_day: 20, fleet_finding_spread_days: 1, unparsed_share_bp: 500, card_ce_threshold: 10, card_io_error_threshold: 3, incident_gap_minutes: 10, expected_window_minutes: 30,
  tuning_limits: {
    fleet_finding_min_devices: { default: 3, min: 2, max: 50 },
    budget_median_device_week: { default: 1, min: 1, max: 20 },
    budget_p95_device_week: { default: 5, min: 1, max: 50 },
    budget_fleet_day: { default: 20, min: 1, max: 500 },
    fleet_finding_spread_days: { default: 1, min: 1, max: 7 },
    unparsed_share_bp: { default: 500, min: 100, max: 5000 },
    card_ce_threshold: { default: 10, min: 2, max: 1000 },
    card_io_error_threshold: { default: 3, min: 1, max: 100 },
    incident_gap_minutes: { default: 10, min: 1, max: 240 },
    expected_window_minutes: { default: 30, min: 1, max: 240 },
  },
  retention_event_count_days: 30,
  retention_keep_days: 180,
  retention_limits: {
    retention_event_count_days: { default: 30, min: 14, max: 90 },
    retention_keep_days: { default: 180, min: 90, max: 730 },
  },
  updated_at: "2026-12-05T10:00:00Z", updated_by: "recorded", ...over,
});

function view(s: LogDetectionSettings, canWrite = true, onSaved = vi.fn()) {
  render(<ThemeProvider theme={m3Theme}><LogRetentionSettingsBlock settings={s} canWrite={canWrite} onSaved={onSaved} /></ThemeProvider>);
  return onSaved;
}
const input = (key: string) => screen.getByTestId(`log-retention-${key}`).querySelector("input") as HTMLInputElement;
const saveButton = () => screen.getByRole("button", { name: "Save retention" }) as HTMLButtonElement;

afterEach(() => { api.save.mockReset(); });

describe("LogRetentionSettingsBlock", () => {
  it("shows the stored values with the one-sentence notes and the bounds from the server", () => {
    view(settings({ retention_event_count_days: 45, retention_keep_days: 365 }));
    expect(input("retention_event_count_days").value).toBe("45");
    expect(input("retention_keep_days").value).toBe("365");
    expect(screen.getByText("Event counts older than this are rolled up to one row per day.")).toBeTruthy();
    expect(screen.getByText("Findings, daily roll-ups, coverage and finding actions older than this are removed; an open finding is kept.")).toBeTruthy();
    expect(screen.getByText("days; now 45; default 30; range 14 to 90")).toBeTruthy();
    expect(screen.getByText("days; now 365; default 180; range 90 to 730")).toBeTruthy();
    expect(saveButton().disabled).toBe(true);
  });

  it("saves only the changed key; raising needs no confirmation", async () => {
    const next = settings({ retention_keep_days: 365 });
    api.save.mockResolvedValue(next);
    const onSaved = view(settings());
    fireEvent.change(input("retention_keep_days"), { target: { value: "365" } });
    expect(screen.queryByTestId("log-retention-confirm")).toBeNull();
    fireEvent.click(saveButton());
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ retention_keep_days: 365 }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(next));
    expect(screen.getByRole("status").textContent).toContain("Retention ages saved");
  });

  it("refuses out-of-range and non-numeric input client-side and sends nothing", () => {
    view(settings());
    for (const [key, bad] of [["retention_event_count_days", "13"], ["retention_event_count_days", "91"], ["retention_keep_days", "89"],
      ["retention_keep_days", "731"], ["retention_keep_days", "abc"]] as const) {
      fireEvent.change(input(key), { target: { value: bad } });
      expect(saveButton().disabled).toBe(true);
      expect(screen.getAllByText(/Whole number of days from/).length).toBeGreaterThan(0);
      fireEvent.click(saveButton());
      fireEvent.change(input(key), { target: { value: key === "retention_keep_days" ? "180" : "30" } });
    }
    expect(api.save).not.toHaveBeenCalled();
  });

  it("gates a lowering behind a ticked confirmation that says the next pass removes rows and it cannot be undone", async () => {
    api.save.mockResolvedValue(settings({ retention_keep_days: 120 }));
    view(settings());
    fireEvent.change(input("retention_keep_days"), { target: { value: "120" } });
    const confirm = screen.getByTestId("log-retention-confirm");
    expect(confirm.textContent).toContain("next daily pass will remove or roll up the rows");
    expect(confirm.textContent).toContain("cannot be undone");
    expect(saveButton().disabled).toBe(true);
    fireEvent.click(confirm.querySelector("input") as HTMLInputElement);
    expect(saveButton().disabled).toBe(false);
    fireEvent.click(saveButton());
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ retention_keep_days: 120 }));
  });

  it("un-ticks the confirmation when the draft changes again", () => {
    view(settings());
    fireEvent.change(input("retention_keep_days"), { target: { value: "120" } });
    fireEvent.click(screen.getByTestId("log-retention-confirm").querySelector("input") as HTMLInputElement);
    expect(saveButton().disabled).toBe(false);
    fireEvent.change(input("retention_keep_days"), { target: { value: "110" } });
    expect(saveButton().disabled).toBe(true);
  });

  it("'Use the defaults' fills 30 / 180 and, from a lower stored age, saves them without confirmation", async () => {
    api.save.mockResolvedValue(settings());
    view(settings({ retention_event_count_days: 20, retention_keep_days: 100 }));
    const defaultsButton = screen.getByRole("button", { name: "Use the defaults (30 / 180)" });
    await waitFor(() => expect(defaultsButton).toBeEnabled());
    fireEvent.click(defaultsButton);
    expect(input("retention_event_count_days").value).toBe("30");
    expect(input("retention_keep_days").value).toBe("180");
    fireEvent.click(saveButton());
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ retention_event_count_days: 30, retention_keep_days: 180 }));
  });

  it("shows the server's refusal and keeps the draft", async () => {
    api.save.mockRejectedValue({ status: 400, body: { code: "LOG_DETECTION_SETTINGS_INVALID", message: "retention_event_count_days (60): must not be above retention_keep_days (180)" } });
    view(settings());
    fireEvent.change(input("retention_keep_days"), { target: { value: "200" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(screen.getByText(/must not be above retention_keep_days/)).toBeTruthy());
    expect(input("retention_keep_days").value).toBe("200");
  });

  it("is plain text, with no inputs, for a role without write", () => {
    view(settings({ retention_event_count_days: 45, retention_keep_days: 365 }), false);
    expect(screen.queryByRole("button", { name: "Save retention" })).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.getByTestId("log-retention-readonly").textContent).toContain("after 45 days");
    expect(screen.getByTestId("log-retention-readonly").textContent).toContain("kept 365 days");
  });
});
