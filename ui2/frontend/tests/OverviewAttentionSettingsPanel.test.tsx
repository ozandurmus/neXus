import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { OVERVIEW_ATTENTION_EXPLANATION, OverviewAttentionSettingsPanel } from "../src/app-shell/admin/settings/OverviewAttentionSettingsPanel";
import type { OverviewAttentionSettingsView } from "../src/auth/overviewAttentionSettingsApi";

const api = vi.hoisted(() => ({ get: vi.fn(), save: vi.fn() }));
vi.mock("../src/auth/overviewAttentionSettingsApi", async original => ({
  ...(await original<typeof import("../src/auth/overviewAttentionSettingsApi")>()),
  getOverviewAttentionSettings: api.get,
  saveOverviewAttentionSettings: api.save,
}));

const stored: OverviewAttentionSettingsView = {
  backup_stale_days: 7, license_soon_days: 30, change_window_days: 7,
  defaults: { backup_stale_days: 7, license_soon_days: 30, change_window_days: 7 },
  min: { backup_stale_days: 1, license_soon_days: 1, change_window_days: 1 },
  max: { backup_stale_days: 90, license_soon_days: 59, change_window_days: 31 },
  updated_at: "2026-12-01T09:00:00Z", can_write: true,
};

const BACKUP = "Backup too old after (days)";
const LICENSE = "License ends soon within (days)";
const CHANGES = "Change look-back (days)";

describe("OverviewAttentionSettingsPanel", () => {
  beforeEach(() => {
    api.get.mockReset().mockResolvedValue(stored);
    api.save.mockReset().mockImplementation(async (body: Record<string, number>) => ({ ...stored, ...body, updated_at: "2026-12-01T10:00:00Z" }));
  });

  it("shows the stored values, the explanation and each field's range and default in its help text", async () => {
    render(<OverviewAttentionSettingsPanel />);
    expect(await screen.findByTestId("overview-attention-current")).toHaveTextContent("In force: backups older than 7 days, licenses ending within 30 days, changes of the last 7 days (the defaults)");
    expect(screen.getByTestId("overview-attention-explanation")).toHaveTextContent(OVERVIEW_ATTENTION_EXPLANATION);
    expect(screen.getByLabelText(BACKUP)).toHaveValue(7);
    expect(screen.getByLabelText(LICENSE)).toHaveValue(30);
    expect(screen.getByLabelText(CHANGES)).toHaveValue(7);
    expect(screen.getByText(/1 to 90 days, default 7 days\./)).toBeInTheDocument();
    expect(screen.getByText(/1 to 59 days, default 30 days\./)).toBeInTheDocument();
    expect(screen.getByText(/the Lifecycle screen's own "within 60 days" window, which is not a setting/)).toBeInTheDocument();
    expect(screen.getByText(/1 to 31 days, default 7 days;/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Reset to defaults" })).toBeDisabled();
  });

  it("saves the three typed whole numbers together and shows the answer", async () => {
    render(<OverviewAttentionSettingsPanel />);
    fireEvent.change(await screen.findByLabelText(BACKUP), { target: { value: "14" } });
    fireEvent.change(screen.getByLabelText(LICENSE), { target: { value: "45" } });
    fireEvent.change(screen.getByLabelText(CHANGES), { target: { value: "3" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ backup_stale_days: 14, license_soon_days: 45, change_window_days: 3 }));
    expect(await screen.findByTestId("overview-attention-current")).toHaveTextContent("backups older than 14 days, licenses ending within 45 days, changes of the last 3 days");
    expect(screen.getByTestId("overview-attention-current")).not.toHaveTextContent("(the defaults)");
    expect(screen.getByText(/Saved\. The Home list names backups older than 14 days, licenses ending within 45 days and changes of the last 3 days/)).toBeInTheDocument();
  });

  it.each([
    [BACKUP, "0", "1 to 90"], [BACKUP, "91", "1 to 90"], [LICENSE, "60", "1 to 59"], [LICENSE, "0", "1 to 59"],
    [CHANGES, "32", "1 to 31"], [CHANGES, "abc", "1 to 31"], [CHANGES, "", "1 to 31"], [CHANGES, "2.5", "1 to 31"], [BACKUP, "-3", "1 to 90"],
  ])("never sends %s = %j: the field explains the range and Save stays off", async (label, text, range) => {
    render(<OverviewAttentionSettingsPanel />);
    fireEvent.change(await screen.findByLabelText(label), { target: { value: text } });
    expect(screen.getByText(new RegExp(`Enter a whole number of days from ${range}`))).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(api.save).not.toHaveBeenCalled();
  });

  it("resets all three to the defaults with one click", async () => {
    api.get.mockResolvedValue({ ...stored, backup_stale_days: 14, license_soon_days: 45, change_window_days: 3 });
    render(<OverviewAttentionSettingsPanel />);
    const reset = await screen.findByRole("button", { name: "Reset to defaults" });
    await waitFor(() => expect(reset).toBeEnabled());
    fireEvent.click(reset);
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ backup_stale_days: 7, license_soon_days: 30, change_window_days: 7 }));
    expect(await screen.findByTestId("overview-attention-current")).toHaveTextContent("(the defaults)");
  });

  it("shows the server's refusal in its own words and keeps the stored values", async () => {
    api.save.mockRejectedValue({ status: 400, body: { code: "OVERVIEW_ATTENTION_SETTINGS_INVALID", message: "Nothing was changed: license_soon_days: must be a whole number of days from 1 to 59." } });
    render(<OverviewAttentionSettingsPanel />);
    fireEvent.change(await screen.findByLabelText(LICENSE), { target: { value: "45" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/must be a whole number of days from 1 to 59/)).toBeInTheDocument();
    expect(screen.getByTestId("overview-attention-current")).toHaveTextContent("licenses ending within 30 days");
  });

  it("is read-only text for an account that cannot write: no field, no Save, no Reset", async () => {
    api.get.mockResolvedValue({ ...stored, can_write: false, backup_stale_days: 21 });
    render(<OverviewAttentionSettingsPanel />);
    expect(await screen.findByTestId("overview-attention-current")).toHaveTextContent("backups older than 21 days");
    expect(screen.getByText(/Read-only: changing these settings needs the Security Admin role/)).toBeInTheDocument();
    for (const label of [BACKUP, LICENSE, CHANGES]) expect(screen.queryByLabelText(label)).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Reset to defaults" })).toBeNull();
  });

  it("says plainly when the values were never changed and when they cannot be read", async () => {
    api.get.mockResolvedValueOnce({ ...stored, updated_at: null });
    const view = render(<OverviewAttentionSettingsPanel />);
    expect(await screen.findByTestId("overview-attention-last-changed")).toHaveTextContent("Never changed: the defaults apply.");
    view.unmount();
    api.get.mockRejectedValueOnce({ status: 500, body: { message: "database unavailable" } });
    render(<OverviewAttentionSettingsPanel />);
    expect(await screen.findByText("Home attention settings could not be read")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});
