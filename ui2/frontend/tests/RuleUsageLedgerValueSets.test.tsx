import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { RuleUsageLedgerValueSets } from "../src/product-modules/policy/RuleUsageLedgerValueSets";
import { deleteRuleUsageLedgerValueSets } from "../src/auth/adminApi";
import { getLedgerSettings, type LedgerSettings } from "../src/modules/policy/ledgerSettingsApi";

vi.mock("../src/modules/policy/ledgerSettingsApi", async (original) => ({
  ...(await original<typeof import("../src/modules/policy/ledgerSettingsApi")>()),
  getLedgerSettings: vi.fn(),
}));
vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  deleteRuleUsageLedgerValueSets: vi.fn(),
}));

/** The observed value sets line of the Daily uploads panel (PO Q6, delete on demand). Synthetic values only. */
const DEFAULTS = { max_rows: 10_000_000, max_bytes: 1_000_000_000, max_compressed_bytes: 250_000_000, value_set_retention_days: 90, removal_retention_days: 400 };
const BOUNDS = {
  min_rows: 100_000, max_rows: 20_000_000, min_bytes: 10_000_000, max_bytes: 1_000_000_000,
  min_value_set_retention_days: 1, max_value_set_retention_days: 90, min_removal_retention_days: 100, max_removal_retention_days: 800,
};
const settings = (days = 90): LedgerSettings => ({
  ...DEFAULTS, value_set_retention_days: days, source: "DEFAULT", retention_source: "DEFAULT", defaults: DEFAULTS, bounds: BOUNDS,
  updated_at: "2026-12-05T10:00:00Z", can_set: true,
});
const POLICY = "policy-synthetic-1";
const held = () => document.querySelector("[data-ledger-value-sets-held]")?.textContent ?? "";
const opener = () => screen.getByRole("button", { name: "Delete observed value sets" });
/** Opens the confirmation, then returns the dialog's own confirm button once it is enabled. */
async function openAndGetConfirm() {
  const trigger = opener();
  await waitFor(() => expect(trigger).toBeEnabled());
  fireEvent.click(trigger);
  const dialog = await screen.findByRole("dialog");
  const confirm = Array.from(dialog.querySelectorAll("button")).find(b => b.textContent === "Delete observed value sets") as HTMLButtonElement;
  await waitFor(() => expect(confirm).toBeEnabled());
  return confirm;
}

beforeEach(() => { vi.mocked(getLedgerSettings).mockResolvedValue(settings()); });
afterEach(() => { vi.clearAllMocks(); });

describe("Observed value sets of the Daily uploads panel", () => {
  it("prints the count and the stored window", async () => {
    vi.mocked(getLedgerSettings).mockResolvedValue(settings(30));
    render(<RuleUsageLedgerValueSets policy={POLICY} held={12} canManage={false} onChanged={vi.fn()} />);
    await waitFor(() => expect(held()).toContain("kept at most 30 days"));
    expect(held()).toContain("Observed value sets held for this policy: 12");
  });

  it("prints UNKNOWN, never 0, when the count is absent or null", async () => {
    const { rerender } = render(<RuleUsageLedgerValueSets policy={POLICY} held={undefined} canManage onChanged={vi.fn()} />);
    expect(held()).toContain("UNKNOWN"); expect(held()).not.toContain(": 0");
    rerender(<RuleUsageLedgerValueSets policy={POLICY} held={null} canManage onChanged={vi.fn()} />);
    expect(held()).toContain("UNKNOWN");
    expect(screen.queryByRole("button", { name: "Delete observed value sets" })).toBeNull();
  });

  it("offers the button only to a session that may manage and only when at least one set is held", async () => {
    const { rerender } = render(<RuleUsageLedgerValueSets policy={POLICY} held={3} canManage={false} onChanged={vi.fn()} />);
    expect(screen.queryByRole("button", { name: "Delete observed value sets" })).toBeNull();
    rerender(<RuleUsageLedgerValueSets policy={POLICY} held={0} canManage onChanged={vi.fn()} />);
    expect(screen.queryByRole("button", { name: "Delete observed value sets" })).toBeNull();
    expect(held()).toContain(": 0");
    rerender(<RuleUsageLedgerValueSets policy={POLICY} held={3} canManage onChanged={vi.fn()} />);
    expect(screen.getByRole("button", { name: "Delete observed value sets" })).toBeTruthy();
  });

  it("names what goes, what stays and that it cannot be undone before anything is sent", async () => {
    render(<RuleUsageLedgerValueSets policy={POLICY} held={3} canManage onChanged={vi.fn()} />);
    await openAndGetConfirm();
    const text = (await screen.findByRole("dialog")).textContent ?? "";
    expect(text).toContain("observed value sets of this policy only");
    expect(text).toContain("daily usage counts, the coverage, the rule history and the uploads stay");
    expect(text).toContain("cannot be undone");
    expect(text).toContain("observed narrower");
    expect(deleteRuleUsageLedgerValueSets).not.toHaveBeenCalled();
  });

  it("confirms, calls the route, prints the number deleted and reads the summary again", async () => {
    vi.mocked(deleteRuleUsageLedgerValueSets).mockResolvedValue({ deleted: true, valueSetsDeleted: 3 });
    const onChanged = vi.fn();
    render(<RuleUsageLedgerValueSets policy={POLICY} held={3} canManage onChanged={onChanged} />);
    const confirm = await openAndGetConfirm();
    fireEvent.click(confirm);
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(deleteRuleUsageLedgerValueSets).toHaveBeenCalledWith(POLICY);
    expect((await screen.findByRole("status")).textContent).toBe("Deleted 3 observed value sets.");
  });

  it("shows the refusal's own reason and keeps the dialog open", async () => {
    vi.mocked(deleteRuleUsageLedgerValueSets).mockRejectedValue({ status: 403, body: { error: "ADMIN_REQUIRED" } });
    const onChanged = vi.fn();
    render(<RuleUsageLedgerValueSets policy={POLICY} held={3} canManage onChanged={onChanged} />);
    const confirm = await openAndGetConfirm();
    fireEvent.click(confirm);
    expect((await screen.findByRole("alert")).textContent).toBe("ADMIN_REQUIRED");
    expect(screen.getByRole("dialog")).toBeTruthy();
    expect(onChanged).not.toHaveBeenCalled();
  });

  it("prints the window as UNKNOWN when the setting cannot be read", async () => {
    vi.mocked(getLedgerSettings).mockRejectedValue(new Error("down"));
    render(<RuleUsageLedgerValueSets policy={POLICY} held={2} canManage={false} onChanged={vi.fn()} />);
    expect(held()).toContain("the retention window is UNKNOWN");
  });
});
