import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { RuleUsageLedgerPanel } from "../src/product-modules/policy/RuleUsageLedgerPanel";
import { RuleUsageLedgerRetentionControl } from "../src/product-modules/policy/RuleUsageLedgerRetentionControl";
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

/** The "Retention" control of the Daily uploads panel (PO rule 2026-12-02 configurable-not-constant). Synthetic values only; no clock is read. */
const DEFAULTS = { max_rows: 10_000_000, max_bytes: 1_000_000_000, max_compressed_bytes: 250_000_000, value_set_retention_days: 90, removal_retention_days: 400 };
const BOUNDS = {
  min_rows: 100_000, max_rows: 20_000_000, min_bytes: 10_000_000, max_bytes: 1_000_000_000,
  min_value_set_retention_days: 1, max_value_set_retention_days: 90, min_removal_retention_days: 100, max_removal_retention_days: 800,
};
const settings = (over: Partial<LedgerSettings> = {}): LedgerSettings => ({
  ...DEFAULTS, source: "DEFAULT", retention_source: "DEFAULT", defaults: DEFAULTS, bounds: BOUNDS, updated_at: "2026-12-05T10:00:00Z", can_set: true, ...over,
});
const stored = (valueSetDays: number, removalDays: number, over: Partial<LedgerSettings> = {}) =>
  settings({ value_set_retention_days: valueSetDays, removal_retention_days: removalDays, retention_source: "SETTING", ...over });
const valueSetInput = () => document.querySelector("[data-ledger-retention-valueset]") as HTMLInputElement;
const removalInput = () => document.querySelector("[data-ledger-retention-removal]") as HTMLInputElement;
const group = () => screen.findByRole("group", { name: "Retention" });
const saveButton = () => screen.getByRole("button", { name: "Save retention" }) as HTMLButtonElement;

beforeEach(() => { vi.mocked(getLedgerSettings).mockResolvedValue(settings()); });
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); });

describe("Retention control", () => {
  it("shows the stored windows, the defaults, the bounds and the source word", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(30, 150));
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    const text = (await group()).textContent ?? "";
    expect(text).toContain("Observed value sets are kept 30 days");
    expect(text).toContain("removed rule or member are kept 150 days after removal");
    expect(text).toContain("source SETTING"); expect(text).toContain("Defaults: 90 and 400 days");
    expect(text).toContain("kept at most 90 days; a shorter window can only reduce them");
    expect(text).toContain("below 100 days the 90-day evidence of a removed rule would not survive");
    expect(valueSetInput().value).toBe("30"); expect(removalInput().value).toBe("150");
    expect(valueSetInput().min).toBe("1"); expect(valueSetInput().max).toBe("90");
    expect(removalInput().min).toBe("100"); expect(removalInput().max).toBe("800");
  });

  it("prints the stored values, not constants: a ceiling of 60 from the server reads 60", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(settings({ bounds: { ...BOUNDS, max_value_set_retention_days: 60, min_removal_retention_days: 120 } }));
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    const text = (await group()).textContent ?? "";
    expect(text).toContain("kept at most 60 days"); expect(text).toContain("below 120 days");
  });

  it("says DEFAULT for the default windows and disables the default button", async () => {
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    expect((await group()).textContent).toContain("source DEFAULT");
    expect((screen.getByRole("button", { name: "Use the default windows" }) as HTMLButtonElement).disabled).toBe(true);
    expect(saveButton().disabled).toBe(true);
  });

  it("saves only the key that changed, shows the saved windows and tells the panel to read its summary again", async () => {
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(90, 150, { changed: true }));
    const onChanged = vi.fn();
    render(<RuleUsageLedgerRetentionControl onChanged={onChanged} />);
    await group();
    fireEvent.change(removalInput(), { target: { value: "150" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ removal_retention_days: 150 }));
    expect((await screen.findByRole("status")).textContent).toContain("Saved. The next hourly pass uses these windows.");
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect((await group()).textContent).toContain("source SETTING");
    expect(document.querySelector("[data-ledger-retention-warning]")).toBeNull();
  });

  it("sends both keys when both changed", async () => {
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(7, 100, { changed: true, retention_warning: "x" }));
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    await group();
    fireEvent.change(valueSetInput(), { target: { value: "7" } }); fireEvent.change(removalInput(), { target: { value: "100" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ value_set_retention_days: 7, removal_retention_days: 100 }));
  });

  it("warns before the save when a window is lowered and shows the server's irreversibility warning after it", async () => {
    const WARNING = "The next hourly pass removes observed value sets older than 30 days (now 90 days); this cannot be undone.";
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(30, 400, { changed: true, retention_warning: WARNING, warning: WARNING }));
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    await group();
    expect(document.querySelector("[data-ledger-retention-lowering]")).toBeNull();
    fireEvent.change(valueSetInput(), { target: { value: "30" } });
    expect(document.querySelector("[data-ledger-retention-lowering]")?.textContent).toContain("this cannot be undone");
    fireEvent.click(saveButton());
    const warning = await waitFor(() => { const node = document.querySelector("[data-ledger-retention-warning]"); expect(node).not.toBeNull(); return node!; });
    expect(warning.textContent).toBe(WARNING);
    expect((await group()).textContent).toContain("kept 30 days");
    expect(document.querySelector("[data-ledger-retention-lowering]")).toBeNull();
  });

  it("raising a window shows no lowering note", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(30, 150));
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    await group();
    fireEvent.change(valueSetInput(), { target: { value: "60" } }); fireEvent.change(removalInput(), { target: { value: "300" } });
    expect(document.querySelector("[data-ledger-retention-lowering]")).toBeNull();
    expect(saveButton().disabled).toBe(false);
  });

  it("refuses a window outside the bounds before any request and names the bound", async () => {
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    await group();
    fireEvent.change(valueSetInput(), { target: { value: "91" } }); expect(saveButton().disabled).toBe(true);
    expect(document.body.textContent).toContain("a whole number of days from 1 to 90");
    fireEvent.change(valueSetInput(), { target: { value: "0" } }); expect(saveButton().disabled).toBe(true);
    fireEvent.change(valueSetInput(), { target: { value: "45" } }); expect(saveButton().disabled).toBe(false);
    fireEvent.change(removalInput(), { target: { value: "99" } }); expect(saveButton().disabled).toBe(true);
    expect(document.body.textContent).toContain("a whole number of days from 100 to 800");
    fireEvent.change(removalInput(), { target: { value: "801" } }); expect(saveButton().disabled).toBe(true);
    fireEvent.change(removalInput(), { target: { value: "1.5" } }); expect(saveButton().disabled).toBe(true);
    expect(vi.mocked(putLedgerSettings)).not.toHaveBeenCalled();
  });

  it("returns to the default windows with the default button and sends only the retention keys", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(30, 150));
    vi.mocked(putLedgerSettings).mockResolvedValue(settings({ changed: true }));
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    await group();
    await waitFor(() => expect(screen.getByRole("button", { name: "Use the default windows" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Use the default windows" }));
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ value_set_retention_days: 90, removal_retention_days: 400 }));
    await waitFor(() => expect((document.querySelector("[data-ledger-retention-current]")?.textContent ?? "")).toContain("source DEFAULT"));
    expect(valueSetInput().value).toBe("90");
  });

  it("shows the server's refusal words when the write is refused", async () => {
    vi.mocked(putLedgerSettings).mockRejectedValue({ status: 400, body: { error: "INVALID_REMOVAL_RETENTION_DAYS: removal_retention_days must be a whole number of days from 100 to 800: x" } });
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    await group();
    fireEvent.change(removalInput(), { target: { value: "200" } });
    fireEvent.click(saveButton());
    expect((await screen.findByRole("alert")).textContent).toContain("removal_retention_days must be a whole number of days from 100 to 800");
  });

  it("is read-only text for a caller who may not set the windows", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(30, 150, { can_set: false }));
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    expect((await group()).textContent).toContain("kept 30 days");
    expect(document.querySelector("[data-ledger-retention-readonly]")?.textContent).toContain("Only a security_admin can change these windows");
    expect(valueSetInput()).toBeNull(); expect(screen.queryByRole("button", { name: "Save retention" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Use the default windows" })).toBeNull();
  });

  it("says UNKNOWN, never a value, when the setting cannot be read", async () => {
    vi.mocked(getLedgerSettings).mockRejectedValue({ status: 503, body: { error: "SETTINGS_UNAVAILABLE: the ledger limits could not be read" } });
    render(<RuleUsageLedgerRetentionControl onChanged={vi.fn()} />);
    expect((await screen.findByText(/Retention setting: UNKNOWN/)).textContent).toContain("could not be read");
    expect(screen.queryByRole("group", { name: "Retention" })).toBeNull();
  });
});

describe("the Daily uploads panel", () => {
  const summary = (): RuleUsageLedgerSummary => ({
    days: [], daysHeld: 0, moreDays: 0, coverage: "UNKNOWN", canManage: true, canConfirmAliases: true, aliasCount: 0,
    limits: { maxRows: 10_000_000, maxBytes: 1_000_000_000, maxCompressedBytes: 250_000_000, source: "DEFAULT" },
  });
  it("reads its summary again after a retention save, keeps the control and its warning on screen, and prints no hard-coded retention number", async () => {
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary());
    vi.mocked(listRuleUsageLedgerAliases).mockResolvedValue({ aliasCount: 0, aliases: [], canConfirmAliases: true });
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(45, 300));
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(20, 300, { changed: true, retention_warning: "The next hourly pass removes observed value sets older than 20 days (now 45 days); this cannot be undone." }));
    render(<RuleUsageLedgerPanel policy="p1" targets={[]} />);
    const retention = await group();
    expect(retention.textContent).toContain("kept 45 days"); expect(retention.textContent).toContain("kept 300 days after removal");
    expect(vi.mocked(getRuleUsageLedger)).toHaveBeenCalledTimes(1);
    fireEvent.change(valueSetInput(), { target: { value: "20" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(vi.mocked(getRuleUsageLedger)).toHaveBeenCalledTimes(2));
    expect((await screen.findByRole("group", { name: "Retention" })).textContent).toContain("kept 20 days");
    expect(document.querySelector("[data-ledger-retention-warning]")?.textContent).toContain("this cannot be undone");
  });
});
