import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { RuleUsageLedgerLimitsControl, parseLimit } from "../src/product-modules/policy/RuleUsageLedgerLimitsControl";
import { RuleUsageLedgerPanel } from "../src/product-modules/policy/RuleUsageLedgerPanel";
import { getRuleUsageLedger, listRuleUsageLedgerAliases, type RuleUsageLedgerSummary } from "../src/auth/adminApi";
import { getLedgerSettings, putLedgerSettings, type LedgerSettings } from "../src/modules/policy/ledgerSettingsApi";

vi.mock("../src/modules/policy/ledgerSettingsApi", async (original) => ({
  ...(await original<typeof import("../src/modules/policy/ledgerSettingsApi")>()),
  getLedgerSettings: vi.fn(), putLedgerSettings: vi.fn(),
}));
vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getRuleUsageLedger: vi.fn(), listRuleUsageLedgerAliases: vi.fn(),
}));

/** The "Upload limits" control of the Daily uploads panel (PO rule 2026-12-02 configurable-not-constant). Synthetic values only; no clock is read. */
const DEFAULTS = { max_rows: 10_000_000, max_bytes: 1_000_000_000, max_compressed_bytes: 250_000_000, value_set_retention_days: 90, removal_retention_days: 400 };
const BOUNDS = {
  min_rows: 100_000, max_rows: 20_000_000, min_bytes: 10_000_000, max_bytes: 1_000_000_000,
  min_value_set_retention_days: 1, max_value_set_retention_days: 90, min_removal_retention_days: 100, max_removal_retention_days: 800,
};
const WARNING = "A limit above 10 million rows is stored as set, but at about 108 seconds per million rows with about 1 000 rules an upload above about 11 million rows may exceed the 20-minute wall-time budget the default was derived from.";
const settings = (over: Partial<LedgerSettings> = {}): LedgerSettings => ({ ...DEFAULTS, source: "DEFAULT", retention_source: "DEFAULT", defaults: DEFAULTS, bounds: BOUNDS, updated_at: "2026-12-05T10:00:00Z", can_set: true, ...over });
const stored = (rows: number, bytes: number, over: Partial<LedgerSettings> = {}) => settings({ max_rows: rows, max_bytes: bytes, max_compressed_bytes: Math.floor(bytes / 4), source: "SETTING", ...over });
const rowsInput = () => document.querySelector("[data-ledger-limit-rows]") as HTMLInputElement;
const bytesInput = () => document.querySelector("[data-ledger-limit-bytes]") as HTMLInputElement;

beforeEach(() => { vi.mocked(getLedgerSettings).mockResolvedValue(settings()); });
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); });

describe("parseLimit", () => {
  it("takes a whole number inside the bounds and nothing else", () => {
    expect(parseLimit("100000", 100_000, 20_000_000)).toBe(100_000);
    expect(parseLimit("20000000", 100_000, 20_000_000)).toBe(20_000_000);
    for (const bad of ["99999", "20000001", "abc", "1.5", "-5", "", "1e7", " "]) expect(parseLimit(bad, 100_000, 20_000_000)).toBeNull();
  });
});

describe("Upload limits control", () => {
  it("shows the stored values, the derived compressed limit, the defaults and the source word", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(2_000_000, 50_000_000));
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    const text = (await screen.findByRole("group", { name: "Upload limits" })).textContent ?? "";
    expect(text).toContain("2,000,000 rows and 50,000,000 bytes after decompression (12,500,000 bytes compressed)");
    expect(text).toContain("source SETTING"); expect(text).toContain("Defaults: 10,000,000 rows and 1,000,000,000 bytes");
    expect(rowsInput().value).toBe("2000000"); expect(bytesInput().value).toBe("50000000");
  });

  it("says DEFAULT while the stored limits equal the defaults, and disables Use the defaults", async () => {
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    expect((await screen.findByRole("group", { name: "Upload limits" })).textContent).toContain("source DEFAULT");
    expect((screen.getByRole("button", { name: "Use the defaults" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("saves both numbers and hands the stored limits to the caption", async () => {
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(3_000_000, 80_000_000, { changed: true }));
    const onChanged = vi.fn();
    render(<RuleUsageLedgerLimitsControl onChanged={onChanged} />);
    await screen.findByRole("group", { name: "Upload limits" });
    fireEvent.change(rowsInput(), { target: { value: "3000000" } }); fireEvent.change(bytesInput(), { target: { value: "80000000" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save limits" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ max_rows: 3_000_000, max_bytes: 80_000_000 }));
    expect((await screen.findByRole("status")).textContent).toContain("Saved. The next upload uses these limits.");
    expect(onChanged).toHaveBeenCalledWith(expect.objectContaining({ max_rows: 3_000_000, max_bytes: 80_000_000, source: "SETTING" }));
    expect(screen.getByRole("group", { name: "Upload limits" }).textContent).toContain("source SETTING");
  });

  it("returns to the defaults with Use the defaults", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(2_000_000, 50_000_000));
    vi.mocked(putLedgerSettings).mockResolvedValue(settings({ changed: true }));
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    await screen.findByRole("group", { name: "Upload limits" });
    await waitFor(() => expect(screen.getByRole("button", { name: "Use the defaults" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Use the defaults" }));
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ max_rows: 10_000_000, max_bytes: 1_000_000_000 }));
    await waitFor(() => expect(screen.getByRole("group", { name: "Upload limits" }).textContent).toContain("source DEFAULT"));
    expect(rowsInput().value).toBe("10000000");
  });

  it("refuses a value outside the measured bounds before any request and names the bound", async () => {
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    await screen.findByRole("group", { name: "Upload limits" });
    const save = screen.getByRole("button", { name: "Save limits" }) as HTMLButtonElement;
    fireEvent.change(rowsInput(), { target: { value: "20000001" } });
    expect(save.disabled).toBe(true);
    expect(document.body.textContent).toContain("a whole number of rows from 100,000 to 20,000,000");
    fireEvent.change(rowsInput(), { target: { value: "99999" } }); expect(save.disabled).toBe(true);
    fireEvent.change(rowsInput(), { target: { value: "5000000" } });
    fireEvent.change(bytesInput(), { target: { value: "1000000001" } });
    expect(save.disabled).toBe(true);
    expect(document.body.textContent).toContain("a whole number of bytes from 10,000,000 to 1,000,000,000");
    fireEvent.change(bytesInput(), { target: { value: "9999999" } }); expect(save.disabled).toBe(true);
    fireEvent.change(bytesInput(), { target: { value: "500000000" } }); expect(save.disabled).toBe(false);
    expect(vi.mocked(putLedgerSettings)).not.toHaveBeenCalled();
  });

  it("prints the server's time warning sentence for a row limit above the default and still stores it", async () => {
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(15_000_000, 1_000_000_000, { changed: true, warning: WARNING }));
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    await screen.findByRole("group", { name: "Upload limits" });
    expect(document.querySelector("[data-ledger-limits-warning]")).toBeNull();
    fireEvent.change(rowsInput(), { target: { value: "15000000" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save limits" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
    const warning = await waitFor(() => { const node = document.querySelector("[data-ledger-limits-warning]"); expect(node).not.toBeNull(); return node!; });
    expect(warning.textContent).toBe(WARNING);
    expect(screen.getByRole("group", { name: "Upload limits" }).textContent).toContain("15,000,000 rows");
  });

  it("shows the server's refusal words when the write is refused", async () => {
    vi.mocked(putLedgerSettings).mockRejectedValue({ status: 400, body: { error: "INVALID_MAX_ROWS: max_rows must be a whole number from 100000 to 20000000 rows: values above 20000000 are not measured" } });
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    await screen.findByRole("group", { name: "Upload limits" });
    fireEvent.change(rowsInput(), { target: { value: "5000000" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save limits" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
    expect((await screen.findByRole("alert")).textContent).toContain("max_rows must be a whole number from 100000 to 20000000 rows");
  });

  it("is read-only text for a caller who may not set the limits", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(2_000_000, 50_000_000, { can_set: false }));
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    await screen.findByRole("group", { name: "Upload limits" });
    expect(document.querySelector("[data-ledger-limits-readonly]")?.textContent).toContain("Only a security_admin can change these limits");
    expect(rowsInput()).toBeNull(); expect(screen.queryByRole("button", { name: "Save limits" })).toBeNull(); expect(screen.queryByRole("button", { name: "Use the defaults" })).toBeNull();
    expect(screen.getByRole("group", { name: "Upload limits" }).textContent).toContain("2,000,000 rows");
  });

  it("lists the two fixed caps as read-only text next to the settable limits, with no input for them", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(settings({ max_aggregates: 500_000, max_gateway_values: 1_000, fixed: { max_aggregates: true, max_gateway_values: true } }));
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    await screen.findByRole("group", { name: "Upload limits" });
    expect(document.querySelector("[data-ledger-limits-fixed]")?.textContent).toContain("Fixed per file, not settings: 500,000 distinct rule/value combinations and 1,000 distinct gateway values.");
    expect(document.querySelectorAll("input")).toHaveLength(2);
  });

  it("says nothing of the fixed caps when an older server does not send them", async () => {
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    await screen.findByRole("group", { name: "Upload limits" });
    expect(document.querySelector("[data-ledger-limits-fixed]")).toBeNull();
  });

  it("says UNKNOWN, never a value, when the setting cannot be read", async () => {
    vi.mocked(getLedgerSettings).mockRejectedValue({ status: 503, body: { error: "SETTINGS_UNAVAILABLE: the ledger limits could not be read" } });
    render(<RuleUsageLedgerLimitsControl onChanged={vi.fn()} />);
    expect((await screen.findByText(/Upload limits setting: UNKNOWN/)).textContent).toContain("could not be read");
    expect(screen.queryByRole("group", { name: "Upload limits" })).toBeNull();
  });
});

describe("the caption of the Daily uploads panel", () => {
  const summary = (limits: RuleUsageLedgerSummary["limits"]): RuleUsageLedgerSummary => ({ days: [], daysHeld: 0, moreDays: 0, coverage: "UNKNOWN", canManage: true, canConfirmAliases: true, aliasCount: 0, limits });
  it("prints the stored limits and takes the saved ones at once without reading the summary again", async () => {
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ maxRows: 2_000_000, maxBytes: 50_000_000, maxCompressedBytes: 12_500_000, maxAggregates: 500_000, maxGatewayValues: 1_000, source: "SETTING" }));
    vi.mocked(listRuleUsageLedgerAliases).mockResolvedValue({ aliasCount: 0, aliases: [], canConfirmAliases: true });
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(2_000_000, 50_000_000));
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(3_000_000, 100_000_000, { changed: true }));
    render(<RuleUsageLedgerPanel policy="p1" targets={[]} />);
    expect(await screen.findByText(/rows 2,000,000, bytes 50,000,000 after decompression \(12,500,000 compressed\), distinct rule\/value combinations 500,000 \(fixed\), distinct gateway values 1,000 \(fixed\)/)).toBeTruthy();
    await screen.findByRole("group", { name: "Upload limits" });
    fireEvent.change(rowsInput(), { target: { value: "3000000" } }); fireEvent.change(bytesInput(), { target: { value: "100000000" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save limits" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
    expect(await screen.findByText(/rows 3,000,000, bytes 100,000,000 after decompression \(25,000,000 compressed\), distinct rule\/value combinations 500,000 \(fixed\), distinct gateway values 1,000 \(fixed\)/)).toBeTruthy();
    expect(vi.mocked(getRuleUsageLedger)).toHaveBeenCalledTimes(1);
  });
});
