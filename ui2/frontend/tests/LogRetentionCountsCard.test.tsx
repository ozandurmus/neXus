import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { LogRetentionCountsCard } from "../src/app-shell/admin/settings/LogRetentionCountsCard";
import type { LogRetentionAnswer, LogRetentionTable } from "../src/app-shell/admin/settings/logRetentionApi";
import { m3Theme } from "../src/theme/m3Theme";

/** The retention counts card (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 8.5 and 9). Synthetic counts only. */
const api = vi.hoisted(() => ({ read: vi.fn() }));

vi.mock("../src/app-shell/admin/settings/logRetentionApi", () => ({ getLogRetention: api.read }));

function table(store: string, over: Partial<LogRetentionTable> = {}): LogRetentionTable {
  return {
    store,
    retention: `${store} retention words`,
    rows: 120,
    oldest_day: "2026-10-20",
    last_pass_at: "2026-12-05T03:10:00Z",
    rows_removed_last_pass: 7,
    rows_rolled_last_pass: 3,
    last_pass_outcome: "COMPLETE",
    ...over,
  };
}

function answer(over: Partial<LogRetentionAnswer> = {}): LogRetentionAnswer {
  return {
    time_basis: "DEVICE_LOCAL",
    kept: "Kept: findings 365 days, event counts 45 days then daily",
    pass_runs: true,
    counts: "rows per table now, and what the last daily pass removed and rolled up",
    state: "READ",
    tables: [
      table("log_event_count", { retention: "per-run counts: 45 days, then daily roll-ups", rows: 1500, rows_removed_last_pass: 410, rows_rolled_last_pass: 410 }),
      table("log_event_count_daily", { retention: "daily roll-ups: kept", rows: 900, oldest_day: "2026-06-01", rows_removed_last_pass: 0, rows_rolled_last_pass: 0 }),
      table("log_finding", { retention: "findings: 365 days, an OPEN finding is kept", rows: 40 }),
      table("log_finding_action", { retention: "actions: 365 days", rows: 12 }),
      table("log_coverage", { retention: "coverage: 365 days", rows: 300 }),
    ],
    ...over,
  };
}

function renderCard() {
  return render(
    <ThemeProvider theme={m3Theme}>
      <LogRetentionCountsCard />
    </ThemeProvider>,
  );
}

describe("LogRetentionCountsCard", () => {
  beforeEach(() => {
    api.read.mockReset().mockResolvedValue(answer());
  });

  it("renders five rows with the store words, the server retention words, numbers, the day label and the outcome chips", async () => {
    renderCard();
    expect(await screen.findByText("What log detection keeps")).toBeTruthy();
    const first = await screen.findByTestId("log-retention-row-log_event_count");
    expect(first.textContent).toContain("Event counts (per run)");
    expect(first.textContent).toContain("per-run counts: 45 days, then daily roll-ups");
    expect(within(first).getByText("1500")).toBeTruthy();
    expect(within(first).getByText("410", { selector: "td:nth-child(6)" })).toBeTruthy();
    expect(within(first).getByText("410", { selector: "td:nth-child(7)" })).toBeTruthy();
    expect(first.textContent).toContain("2026-10-20 (device-local day)");
    expect(within(first).getByText("COMPLETE")).toBeTruthy();
    expect(screen.getByTestId("log-retention-row-log_event_count_daily").textContent).toContain("Event counts (daily roll-ups)");
    expect(screen.getByTestId("log-retention-row-log_finding").textContent).toContain("Findings");
    expect(screen.getByTestId("log-retention-row-log_finding_action").textContent).toContain("Finding actions");
    expect(screen.getByTestId("log-retention-row-log_coverage").textContent).toContain("Coverage");
    expect(document.querySelectorAll("[data-testid^='log-retention-row-']")).toHaveLength(5);
    expect(screen.getByTestId("log-retention-counts").textContent).toBe("rows per table now, and what the last daily pass removed and rolled up");
    expect(screen.getAllByText("2026-12-05 06:10 GMT+3", { exact: false })).toHaveLength(5);
    expect(screen.queryByTestId("log-retention-not-running")).toBeNull();
    expect(screen.queryByTestId("log-retention-unfinished")).toBeNull();
  });

  it("shows an unknown store key as its key and tones PARTIAL and FAILED differently from COMPLETE", async () => {
    api.read.mockResolvedValue(answer({
      tables: [table("log_future_store", { last_pass_outcome: "PARTIAL" }), table("log_finding", { last_pass_outcome: "FAILED" })],
    }));
    renderCard();
    const row = await screen.findByTestId("log-retention-row-log_future_store");
    expect(within(row).getByText("log_future_store")).toBeTruthy();
    expect(within(row).getByText("PARTIAL")).toBeTruthy();
    expect(within(screen.getByTestId("log-retention-row-log_finding")).getByText("FAILED")).toBeTruthy();
  });

  it("says never ran and shows - (not 0) for removed and rolled up when no pass has run", async () => {
    api.read.mockResolvedValue(answer({
      tables: [table("log_coverage", { last_pass_at: null, rows_removed_last_pass: 0, rows_rolled_last_pass: 0, last_pass_outcome: null })],
    }));
    renderCard();
    const row = await screen.findByTestId("log-retention-row-log_coverage");
    expect(within(row).getByText("never ran")).toBeTruthy();
    const dashes = within(row).getAllByTitle("no pass has run");
    expect(dashes).toHaveLength(2);
    for (const d of dashes) expect(d.textContent).toBe("-");
    expect(within(row).queryByText("0")).toBeNull();
    expect(within(row).queryByTestId("log-retention-unfinished")).toBeNull();
  });

  it("reads none for no oldest day with zero rows and UNKNOWN for no oldest day with rows", async () => {
    api.read.mockResolvedValue(answer({
      tables: [
        table("log_finding", { rows: 0, oldest_day: null }),
        table("log_coverage", { rows: 9, oldest_day: null }),
      ],
    }));
    renderCard();
    const empty = await screen.findByTestId("log-retention-row-log_finding");
    expect(within(empty).getByText("none")).toBeTruthy();
    const rows = screen.getByTestId("log-retention-row-log_coverage");
    expect(within(rows).getByText("UNKNOWN")).toBeTruthy();
    expect(within(rows).queryByText("none")).toBeNull();
  });

  it("reads UNKNOWN with the reason and no table rows when the store is unreadable", async () => {
    api.read.mockResolvedValue(answer({ state: "UNKNOWN", reason: "RETENTION_STORE_UNREADABLE", tables: [] }));
    renderCard();
    expect(await screen.findByText("Retention could not be read")).toBeTruthy();
    expect(screen.getAllByText(/RETENTION_STORE_UNREADABLE/).length).toBeGreaterThan(0);
    expect(document.querySelectorAll("[data-testid^='log-retention-row-']")).toHaveLength(0);
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("shows the restricted panel on a 403", async () => {
    api.read.mockRejectedValue({ status: 403, body: { code: "ACTION_REFUSED" } });
    renderCard();
    expect(await screen.findByText("What log detection keeps")).toBeTruthy();
    expect(await screen.findByText(/This account cannot view or change it/)).toBeTruthy();
    expect(screen.queryByText("Retention counts could not be read")).toBeNull();
  });

  it("shows the error panel with the server message on a 500 and Retry re-reads once", async () => {
    api.read.mockRejectedValueOnce({ status: 500, body: { code: "LOG_RETENTION_UNAVAILABLE", message: "retention read failed" } });
    renderCard();
    expect(await screen.findByText("Retention counts could not be read")).toBeTruthy();
    expect(screen.getByText("retention read failed")).toBeTruthy();
    expect(api.read).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(api.read).toHaveBeenCalledTimes(2));
    expect(await screen.findByTestId("log-retention-row-log_finding")).toBeTruthy();
    expect(screen.queryByText("Retention counts could not be read")).toBeNull();
  });

  it("prints the not-running line when the daily pass does not run", async () => {
    api.read.mockResolvedValue(answer({ pass_runs: false }));
    renderCard();
    expect((await screen.findByTestId("log-retention-not-running")).textContent)
      .toBe("The daily retention pass is not running while log detection is off; rows stay as they are.");
  });

  it("prints the unfinished-pass line on the row of a FAILED or PARTIAL pass only", async () => {
    api.read.mockResolvedValue(answer({
      tables: [table("log_finding", { last_pass_outcome: "FAILED" }), table("log_coverage")],
    }));
    renderCard();
    const failed = await screen.findByTestId("log-retention-row-log_finding");
    expect(within(failed).getByTestId("log-retention-unfinished").textContent).toBe("The last pass did not finish; the next daily pass continues.");
    expect(within(screen.getByTestId("log-retention-row-log_coverage")).queryByTestId("log-retention-unfinished")).toBeNull();
  });

  it("prints the kept sentence exactly as the server sent it and carries no retention number of its own", async () => {
    api.read.mockResolvedValue(answer({
      tables: [table("log_finding", { retention: "findings: 365 days", rows: 5, rows_removed_last_pass: 2, rows_rolled_last_pass: 1 })],
    }));
    renderCard();
    const kept = await screen.findByTestId("log-retention-kept");
    expect(kept.textContent).toBe("Kept: findings 365 days, event counts 45 days then daily");
    const text = screen.getByTestId("log-retention-card").textContent ?? "";
    expect(text).not.toMatch(/\b30\b/);
    expect(text).not.toMatch(/\b180\b/);
    // Every "N days" in the card text comes from the server sentence or the server retention words.
    const fromServer = ["365 days", "45 days"];
    for (const m of text.match(/\d+ days?/g) ?? []) expect(fromServer).toContain(m);
  });

  it("reads once on mount and again only on Refresh", async () => {
    renderCard();
    await screen.findByTestId("log-retention-row-log_finding");
    expect(api.read).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(api.read).toHaveBeenCalledTimes(2));
  });
});
