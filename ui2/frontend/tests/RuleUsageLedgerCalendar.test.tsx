import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CALENDAR_MAX_GATEWAYS, RuleUsageLedgerCalendar, ratioLine } from "../src/product-modules/policy/RuleUsageLedgerCalendar";
import { downloadText } from "../src/ui-kit/csv";
import { getRuleUsageLedgerCalendar, type RuleUsageLedgerCalendar as Calendar, type RuleUsageLedgerCalendarDay } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getRuleUsageLedgerCalendar: vi.fn(),
}));

/** The gateway day calendar under the Daily uploads panel (ledger amendment section 13). Synthetic values only; days are relative to a fixed anchor. */
const addDays = (n: number) => new Date(Date.UTC(2026, 10, 25 - n)).toISOString().slice(0, 10);
const day = (n: number, over: Partial<RuleUsageLedgerCalendarDay> = {}): RuleUsageLedgerCalendarDay => ({ ledgerDay: addDays(n), open: n === 0, dayState: "UPLOADED", sealed: false,
  uploads: 1, rows: 200, unattributableRows: 5, unattributableRatio: 0.025, dayQuality: "MEASURED", gatewayWords: ["COVERED", "UNKNOWN"], ...over });
const noUpload = (n: number) => day(n, { dayState: "NO_UPLOAD", uploads: 0, rows: 0, unattributableRows: 0, unattributableRatio: null, dayQuality: "NOT_MEASURED", gatewayWords: ["NO_UPLOAD", "NO_UPLOAD"] });
const calendar = (over: Partial<Calendar> = {}): Calendar => ({ daysRequested: 35, daysHeld: 1, gatewayCount: 2, moreGateways: 0,
  gateways: [{ deviceId: "device-1", name: "FW-TANGO-04" }, { deviceId: "device-2", name: "FW-TANGO-05" }],
  ledgerDays: [noUpload(0), day(1), day(2, { rows: 0, unattributableRows: 0, unattributableRatio: null, dayQuality: "NOT_MEASURED" })], degradedAboveRatio: null, timezone: "UTC", ...over });

vi.mock("../src/ui-kit/csv", async importOriginal => ({ ...(await importOriginal<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

beforeEach(() => { vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar()); });
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); vi.useRealTimers(); });

describe("Gateway day calendar", () => {
  it("draws one cell per gateway and day, each a closed word as text, and UNKNOWN apart from COVERED and NO_UPLOAD", async () => {
    render(<RuleUsageLedgerCalendar policy="p1" />);
    const region = await screen.findByRole("region", { name: "Gateway day calendar" });
    await within(region).findByRole("table", { name: "Gateway coverage by day" });
    const cell = (device: string, n: number) => region.querySelectorAll(`[data-calendar-gateway="${device}"] [data-calendar-cell]`)[n] as HTMLElement;
    // Column order is newest first: 0 = today (no upload), 1 = yesterday, 2 = the day before.
    expect(cell("device-1", 0).dataset.calendarCell).toBe("NO_UPLOAD"); expect(cell("device-1", 0).textContent).toContain("No upload");
    expect(cell("device-1", 1).dataset.calendarCell).toBe("COVERED"); expect(cell("device-1", 1).textContent).toContain("Covered");
    expect(cell("device-2", 1).dataset.calendarCell).toBe("UNKNOWN"); expect(cell("device-2", 1).textContent).toContain("Unknown");
    // UNKNOWN has its own mark: it is never drawn like covered or like no upload.
    expect(cell("device-2", 1).textContent).not.toBe(cell("device-1", 1).textContent);
    expect(cell("device-2", 1).textContent).not.toBe(cell("device-1", 0).textContent);
    expect(within(region).getByText("FW-TANGO-04")).toBeTruthy();
    expect(region.querySelector("[data-calendar-day]")?.getAttribute("data-calendar-day")).toBe(addDays(0));
  });

  it("says what UNKNOWN means in a legend and that it is neither covered nor no traffic", async () => {
    render(<RuleUsageLedgerCalendar policy="p1" />);
    const legend = await screen.findByLabelText("Legend");
    expect(legend.textContent).toMatch(/Unknown.*no row of it names this gateway/);
    expect(legend.textContent).toMatch(/not "covered" and not "no traffic"/);
    expect(legend.textContent).toMatch(/Covered.*names this gateway/);
    expect(legend.textContent).toMatch(/No upload.*no log was uploaded/);
  });

  it("prints the ratio under each day header as counts and a share, none for a day with no rows or no upload, and no degraded mark without a setting", async () => {
    render(<RuleUsageLedgerCalendar policy="p1" />);
    const region = await screen.findByRole("region", { name: "Gateway day calendar" });
    await screen.findByRole("table");
    const lines = Array.from(region.querySelectorAll("[data-calendar-ratio]")).map(n => n.textContent);
    expect(lines).toEqual(["no upload", "5 of 200 rows unattributable · 2.5 %", "no rows read"]);
    expect(region.querySelector("[data-calendar-degraded]")).toBeNull();
    expect(region.querySelector("[data-calendar-ratio-note]")?.textContent).toMatch(/No limit is set for this share, so no day is marked degraded/);
    expect(region.textContent).toContain("day not ended");
  });

  it("marks a day DEGRADED only when the service says so and names the limit", async () => {
    vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar({ degradedAboveRatio: 0.02, ledgerDays: [day(1, { dayQuality: "DEGRADED" }), day(2)] }));
    render(<RuleUsageLedgerCalendar policy="p1" />);
    const region = await screen.findByRole("region", { name: "Gateway day calendar" });
    await screen.findByRole("table");
    expect(region.querySelectorAll("[data-calendar-degraded]").length).toBe(1);
    expect(region.querySelector("[data-calendar-ratio-note]")?.textContent).toContain("above 2 % is marked DEGRADED");
  });

  it("reads again for the days chosen: 35, 60 or 90", async () => {
    render(<RuleUsageLedgerCalendar policy="p1" />);
    await screen.findByRole("table");
    expect(getRuleUsageLedgerCalendar).toHaveBeenLastCalledWith("p1", 35);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Days shown" }));
    expect(screen.getAllByRole("option").map(o => o.textContent)).toEqual(["35 days", "60 days", "90 days"]);
    fireEvent.click(screen.getByRole("option", { name: "90 days" }));
    await waitFor(() => expect(getRuleUsageLedgerCalendar).toHaveBeenLastCalledWith("p1", 90));
  });

  it("draws at most 50 gateways and says +N more for the rest", async () => {
    const gateways = Array.from({ length: 53 }, (_, i) => ({ deviceId: `device-${String(i).padStart(3, "0")}`, name: `FW-${String(i).padStart(3, "0")}` }));
    vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar({ gateways, gatewayCount: 53, moreGateways: 0, ledgerDays: [day(1, { gatewayWords: gateways.map(() => "COVERED" as const) })] }));
    render(<RuleUsageLedgerCalendar policy="p1" />);
    const region = await screen.findByRole("region", { name: "Gateway day calendar" });
    await screen.findByRole("table");
    expect(CALENDAR_MAX_GATEWAYS).toBe(50);
    expect(region.querySelectorAll("[data-calendar-gateway]").length).toBe(50);
    expect(region.querySelector("[data-calendar-more]")?.textContent).toBe("+3 more gateways not shown.");
  });

  it("counts the gateways the service already left out", async () => {
    vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar({ gatewayCount: 3, moreGateways: 1 }));
    render(<RuleUsageLedgerCalendar policy="p1" />);
    const region = await screen.findByRole("region", { name: "Gateway day calendar" });
    await screen.findByRole("table");
    expect(region.querySelector("[data-calendar-more]")?.textContent).toBe("+1 more gateway not shown.");
  });

  it("says plainly that no day is held, and draws no grid", async () => {
    vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar({ daysHeld: 0, ledgerDays: [noUpload(0), noUpload(1)] }));
    render(<RuleUsageLedgerCalendar policy="p1" />);
    expect(await screen.findByText("No day is held for this policy yet.")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("shows a word it does not know as UNKNOWN, never as covered", async () => {
    vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar({ ledgerDays: [day(1, { gatewayWords: ["SOMETHING_NEW" as never, "COVERED"] })] }));
    render(<RuleUsageLedgerCalendar policy="p1" />);
    const region = await screen.findByRole("region", { name: "Gateway day calendar" });
    await screen.findByRole("table");
    expect(region.querySelector('[data-calendar-gateway="device-1"] [data-calendar-cell]')?.getAttribute("data-calendar-cell")).toBe("UNKNOWN");
  });

  it("names a failed read and draws no grid", async () => {
    vi.mocked(getRuleUsageLedgerCalendar).mockRejectedValue(new Error("boom"));
    render(<RuleUsageLedgerCalendar policy="p1" />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("states the ratio line of a day as counts and a share", () => {
    expect(ratioLine(day(1, { rows: 1, unattributableRows: 1, unattributableRatio: 1 }))).toBe("1 of 1 row unattributable · 100 %");
  });

  describe("Export CSV", () => {
    const EXPORT = { name: "Export the gateway day calendar as CSV" };
    it("is absent while loading, on error and with no day held, and present when a day is held", async () => {
      vi.mocked(getRuleUsageLedgerCalendar).mockReturnValue(new Promise(() => {}));
      const loading = render(<RuleUsageLedgerCalendar policy="p1" />);
      expect(screen.queryByRole("button", EXPORT)).toBeNull();
      loading.unmount();
      vi.mocked(getRuleUsageLedgerCalendar).mockRejectedValue(new Error("boom"));
      const failed = render(<RuleUsageLedgerCalendar policy="p1" />);
      await screen.findByRole("alert");
      expect(screen.queryByRole("button", EXPORT)).toBeNull();
      failed.unmount();
      vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar({ daysHeld: 0, ledgerDays: [noUpload(0), noUpload(1)] }));
      const empty = render(<RuleUsageLedgerCalendar policy="p1" />);
      await screen.findByText("No day is held for this policy yet.");
      expect(screen.queryByRole("button", EXPORT)).toBeNull();
      empty.unmount();
      vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar());
      render(<RuleUsageLedgerCalendar policy="p1" />);
      expect(await screen.findByRole("button", EXPORT)).toHaveTextContent("Export CSV");
      expect(downloadText).not.toHaveBeenCalled();
    });

    it("hands downloadText the file name of the click instant and the rows of the answer on screen, without reading again", async () => {
      render(<RuleUsageLedgerCalendar policy="p1" />);
      const button = await screen.findByRole("button", EXPORT);
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-12-13T23:30:00Z"));
      fireEvent.click(button);
      expect(downloadText).toHaveBeenCalledTimes(1);
      const [fileName, body] = vi.mocked(downloadText).mock.calls[0] as [string, string];
      expect(fileName).toBe("rule-usage-calendar-p1-2026-12-13.csv");
      const lines = body.split("\r\n").filter(Boolean);
      expect(lines[0]).toBe("Policy id,Gateway,Ledger day,Coverage word,Coverage meaning,Day state,Day open,Day sealed,Uploads,Rows read,Unattributable rows,Unattributable share,Day quality,Ledger time zone");
      expect(lines).toContain(`p1,FW-TANGO-05,${addDays(1)},UNKNOWN,Unknown,UPLOADED,no,no,1,200,5,2.5 %,MEASURED,UTC`);
      expect(body).toContain("no limit is set for the unattributable share, so no day is marked DEGRADED");
      expect(getRuleUsageLedgerCalendar).toHaveBeenCalledTimes(1);
    });

    it("lists every gateway the server sent while the grid still draws 50 and +N more", async () => {
      const gateways = Array.from({ length: 53 }, (_, i) => ({ deviceId: `device-${String(i).padStart(3, "0")}`, name: `FW-${String(i).padStart(3, "0")}` }));
      vi.mocked(getRuleUsageLedgerCalendar).mockResolvedValue(calendar({ gateways, gatewayCount: 55, moreGateways: 2, ledgerDays: [day(1, { gatewayWords: gateways.map(() => "COVERED" as const) })] }));
      render(<RuleUsageLedgerCalendar policy="p1" />);
      const region = await screen.findByRole("region", { name: "Gateway day calendar" });
      fireEvent.click(await screen.findByRole("button", EXPORT));
      expect(region.querySelectorAll("[data-calendar-gateway]").length).toBe(CALENDAR_MAX_GATEWAYS);
      expect(region.querySelector("[data-calendar-more]")?.textContent).toBe("+5 more gateways not shown.");
      const body = vi.mocked(downloadText).mock.calls[0][1] as string;
      for (const gateway of gateways) expect(body).toContain(`p1,${gateway.name},${addDays(1)},COVERED`);
      expect(body).toContain("2 more enrolled gateways are not in this answer");
    });
  });
});
