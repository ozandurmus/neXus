import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { RuleUsageLedgerEvidenceControl, parsePercent, percentOfBasisPoints } from "../src/product-modules/policy/RuleUsageLedgerEvidenceControl";
import { getLedgerSettings, putLedgerSettings, type LedgerSettings } from "../src/modules/policy/ledgerSettingsApi";

vi.mock("../src/modules/policy/ledgerSettingsApi", async (original) => ({
  ...(await original<typeof import("../src/modules/policy/ledgerSettingsApi")>()),
  getLedgerSettings: vi.fn(), putLedgerSettings: vi.fn(),
}));

/** The "Evidence thresholds" control of the Daily uploads panel (D9 tolerance, L9 cap and minimum days; PO rule 2026-12-02 configurable-not-constant). Synthetic values only. */
const DEFAULTS = {
  max_rows: 10_000_000, max_bytes: 1_000_000_000, max_compressed_bytes: 250_000_000, value_set_retention_days: 90, removal_retention_days: 400,
  unattributable_tolerance_bp: 0, value_set_max_entries: 200, min_value_set_days: 30,
};
const BOUNDS = {
  min_rows: 100_000, max_rows: 20_000_000, min_bytes: 10_000_000, max_bytes: 1_000_000_000,
  min_value_set_retention_days: 1, max_value_set_retention_days: 90, min_removal_retention_days: 100, max_removal_retention_days: 800,
  min_unattributable_tolerance_bp: 0, max_unattributable_tolerance_bp: 10_000, min_value_set_max_entries: 10, max_value_set_max_entries: 1000,
  min_min_value_set_days: 7, max_min_value_set_days: 90,
};
const settings = (over: Partial<LedgerSettings> = {}): LedgerSettings => ({
  ...DEFAULTS, source: "DEFAULT", retention_source: "DEFAULT", evidence_source: "DEFAULT", defaults: DEFAULTS, bounds: BOUNDS,
  updated_at: "2026-12-05T10:00:00Z", can_set: true, ...over,
});
const stored = (bp: number, entries: number, days: number, over: Partial<LedgerSettings> = {}) =>
  settings({ unattributable_tolerance_bp: bp, value_set_max_entries: entries, min_value_set_days: days, evidence_source: "SETTING", ...over });
const toleranceInput = () => document.querySelector("[data-ledger-evidence-tolerance]") as HTMLInputElement;
const entriesInput = () => document.querySelector("[data-ledger-evidence-entries]") as HTMLInputElement;
const daysInput = () => document.querySelector("[data-ledger-evidence-days]") as HTMLInputElement;
const group = () => screen.findByRole("group", { name: "Evidence thresholds" });
const saveButton = () => screen.getByRole("button", { name: "Save thresholds" }) as HTMLButtonElement;

beforeEach(() => { vi.mocked(getLedgerSettings).mockResolvedValue(settings()); });
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); });

describe("basis points and percent", () => {
  it("prints hundredths of a percent without trailing zeros", () => {
    expect(percentOfBasisPoints(0)).toBe("0"); expect(percentOfBasisPoints(250)).toBe("2.5"); expect(percentOfBasisPoints(5)).toBe("0.05");
    expect(percentOfBasisPoints(10_000)).toBe("100"); expect(percentOfBasisPoints(1000)).toBe("10");
  });
  it("reads a typed percent with at most two decimals inside the bounds, never a float in the request", () => {
    expect(parsePercent("2.5", 0, 10_000)).toBe(250); expect(parsePercent("0.05", 0, 10_000)).toBe(5);
    expect(parsePercent("100", 0, 10_000)).toBe(10_000); expect(parsePercent("0", 0, 10_000)).toBe(0);
    expect(parsePercent("100.01", 0, 10_000)).toBeNull(); expect(parsePercent("1.234", 0, 10_000)).toBeNull();
    expect(parsePercent("-1", 0, 10_000)).toBeNull(); expect(parsePercent("", 0, 10_000)).toBeNull(); expect(parsePercent("abc", 0, 10_000)).toBeNull();
  });
});

describe("Evidence thresholds control", () => {
  it("shows the stored thresholds, the defaults, what each counts and the source word", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(250, 500, 14));
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    const text = (await group()).textContent ?? "";
    expect(text).toContain("Unattributable-row tolerance 2.5 %"); expect(text).toContain("value-set cap 500 ranges"); expect(text).toContain("minimum 14 days");
    expect(text).toContain("source SETTING"); expect(text).toContain("Defaults: 0 %, 200 ranges and 30 days");
    expect(text).toContain("more than 2.5 % unattributable rows in an upload reads DEGRADED");
    expect(text).toContain("more than 500 ranges is too diverse");
    expect(text).toContain("needs 14 covered days of observed values");
    expect(text).toContain("a day or value set already stored is not rewritten");
    expect(toleranceInput().value).toBe("2.5"); expect(entriesInput().value).toBe("500"); expect(daysInput().value).toBe("14");
    expect(entriesInput().min).toBe("10"); expect(entriesInput().max).toBe("1000"); expect(daysInput().min).toBe("7"); expect(daysInput().max).toBe("90");
  });

  it("says that any unattributable row degrades at the default tolerance of zero", async () => {
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    const text = (await group()).textContent ?? "";
    expect(text).toContain("source DEFAULT"); expect(text).toContain("Any unattributable row in an upload makes the day of its gateways read DEGRADED");
    expect((screen.getByRole("button", { name: "Use the default thresholds" }) as HTMLButtonElement).disabled).toBe(true);
    expect(saveButton().disabled).toBe(true);
  });

  it("saves only the keys that changed, in whole basis points, and tells the panel to read its summary again", async () => {
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(250, 200, 30, { changed: true }));
    const onChanged = vi.fn();
    render(<RuleUsageLedgerEvidenceControl onChanged={onChanged} />);
    await group();
    fireEvent.change(toleranceInput(), { target: { value: "2.5" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ unattributable_tolerance_bp: 250 }));
    expect((await screen.findByRole("status")).textContent).toContain("Saved. The next evaluation uses these thresholds.");
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect((await group()).textContent).toContain("source SETTING");
  });

  it("sends all three keys when all changed and shows the server's evidence warning", async () => {
    const WARNING = "From the next upload a rule, cell and day with more than 50 ranges is too diverse (now 200); value sets already stored are not rewritten.";
    vi.mocked(putLedgerSettings).mockResolvedValue(stored(100, 50, 14, { changed: true, evidence_warning: WARNING }));
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    await group();
    fireEvent.change(toleranceInput(), { target: { value: "1" } }); fireEvent.change(entriesInput(), { target: { value: "50" } }); fireEvent.change(daysInput(), { target: { value: "14" } });
    fireEvent.click(saveButton());
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ unattributable_tolerance_bp: 100, value_set_max_entries: 50, min_value_set_days: 14 }));
    const warning = await waitFor(() => { const node = document.querySelector("[data-ledger-evidence-warning]"); expect(node).not.toBeNull(); return node!; });
    expect(warning.textContent).toBe(WARNING);
  });

  it("refuses a value outside the bounds before any request and names the bound", async () => {
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    await group();
    fireEvent.change(toleranceInput(), { target: { value: "100.5" } }); expect(saveButton().disabled).toBe(true);
    expect(document.body.textContent).toContain("Use a percent from 0 to 100 with at most two decimals");
    fireEvent.change(toleranceInput(), { target: { value: "5" } }); expect(saveButton().disabled).toBe(false);
    fireEvent.change(entriesInput(), { target: { value: "9" } }); expect(saveButton().disabled).toBe(true);
    expect(document.body.textContent).toContain("a whole number from 10 to 1000");
    fireEvent.change(entriesInput(), { target: { value: "1001" } }); expect(saveButton().disabled).toBe(true);
    fireEvent.change(entriesInput(), { target: { value: "200" } });
    fireEvent.change(daysInput(), { target: { value: "6" } }); expect(saveButton().disabled).toBe(true);
    expect(document.body.textContent).toContain("a whole number of days from 7 to 90");
    fireEvent.change(daysInput(), { target: { value: "91" } }); expect(saveButton().disabled).toBe(true);
    fireEvent.change(daysInput(), { target: { value: "1.5" } }); expect(saveButton().disabled).toBe(true);
    expect(vi.mocked(putLedgerSettings)).not.toHaveBeenCalled();
  });

  it("returns to the defaults with the default button and sends only the evidence keys", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(250, 500, 14));
    vi.mocked(putLedgerSettings).mockResolvedValue(settings({ changed: true }));
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    await group();
    await waitFor(() => expect(screen.getByRole("button", { name: "Use the default thresholds" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Use the default thresholds" }));
    await waitFor(() => expect(vi.mocked(putLedgerSettings)).toHaveBeenCalledWith({ unattributable_tolerance_bp: 0, value_set_max_entries: 200, min_value_set_days: 30 }));
    await waitFor(() => expect((document.querySelector("[data-ledger-evidence-current]")?.textContent ?? "")).toContain("source DEFAULT"));
    expect(toleranceInput().value).toBe("0");
  });

  it("shows the server's refusal words when the write is refused", async () => {
    vi.mocked(putLedgerSettings).mockRejectedValue({ status: 400, body: { error: "MIN_VALUE_SET_DAYS_ABOVE_RETENTION: min_value_set_days 80 is above value_set_retention_days 60: observed value sets are kept only 60 days" } });
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    await group();
    fireEvent.change(daysInput(), { target: { value: "80" } });
    fireEvent.click(saveButton());
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("min_value_set_days 80 is above value_set_retention_days 60");
  });

  it("repeats the server's standing warning while the minimum exceeds the retention window", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(0, 200, 30, { evidence_warning: "Observed-narrower needs 30 days of observed values but observed value sets are kept 14 days; it can never propose until the window or the minimum changes." }));
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    await group();
    expect(document.querySelector("[data-ledger-evidence-standing-warning]")?.textContent).toContain("it can never propose");
  });

  it("is read-only text for a caller that cannot set", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(stored(250, 500, 14, { can_set: false }));
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    const text = (await group()).textContent ?? "";
    expect(text).toContain("Unattributable-row tolerance 2.5 %"); expect(text).toContain("Only a security_admin can change these thresholds.");
    expect(toleranceInput()).toBeNull(); expect(screen.queryByRole("button", { name: "Save thresholds" })).toBeNull();
  });

  it("says UNKNOWN when the read fails and never a default", async () => {
    vi.mocked(getLedgerSettings).mockRejectedValue(new Error("down"));
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    await waitFor(() => expect(document.querySelector("[data-ledger-evidence-unknown]")).not.toBeNull());
    expect(document.body.textContent).toContain("Evidence thresholds: UNKNOWN (they could not be read).");
    expect(screen.queryByRole("group", { name: "Evidence thresholds" })).toBeNull();
  });

  it("says UNKNOWN when the server did not send the thresholds", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(settings({ unattributable_tolerance_bp: undefined }));
    render(<RuleUsageLedgerEvidenceControl onChanged={vi.fn()} />);
    await waitFor(() => expect(document.querySelector("[data-ledger-evidence-unknown]")).not.toBeNull());
    expect(document.body.textContent).toContain("UNKNOWN (the server did not send them)");
  });
});
