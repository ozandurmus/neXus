import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { POLICY_SCHEDULE_EXPLANATION, POLICY_UNUSED_EXPLANATION, PolicyScheduleSettingsPanel } from "../src/app-shell/admin/settings/PolicyScheduleSettingsPanel";
import type { PolicyScheduleSettingsView } from "../src/auth/policyScheduleSettingsApi";

const api = vi.hoisted(() => ({ get: vi.fn(), save: vi.fn() }));
vi.mock("../src/auth/policyScheduleSettingsApi", async original => ({
  ...(await original<typeof import("../src/auth/policyScheduleSettingsApi")>()),
  getPolicyScheduleSettings: api.get,
  savePolicyScheduleSettings: api.save,
}));

const stored: PolicyScheduleSettingsView = { expiring_horizon_days: 14, default_days: 14, min_days: 1, max_days: 90, unused_days: 90, unused_default_days: 90, unused_min_days: 1, unused_max_days: 3650,
  updated_at: "2026-12-01T09:00:00Z", can_write: true };

describe("PolicyScheduleSettingsPanel", () => {
  beforeEach(() => {
    api.get.mockReset().mockResolvedValue(stored);
    api.save.mockReset().mockImplementation(async (change: { expiring_horizon_days?: number; unused_days?: number }) => ({ ...stored, ...change, updated_at: "2026-12-01T10:00:00Z" }));
  });

  it("shows the stored value, the one-sentence explanation and the default", async () => {
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-schedule-current")).toHaveTextContent("Expiring horizon: 14 days (the default)");
    expect(screen.getByTestId("policy-schedule-explanation")).toHaveTextContent(POLICY_SCHEDULE_EXPLANATION);
    expect(POLICY_SCHEDULE_EXPLANATION).toBe("A rule or time object whose schedule ends within this many days is shown as expiring. Rules whose schedule has already ended are expired regardless.");
    expect(screen.getByLabelText("Expiring horizon (days)")).toHaveValue(14);
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Use the default 14 days" })).toBeDisabled();
  });

  it("saves the typed whole number and shows the answer", async () => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Expiring horizon (days)"), { target: { value: "30" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ expiring_horizon_days: 30 }));
    expect(await screen.findByTestId("policy-schedule-current")).toHaveTextContent("Expiring horizon: 30 days (the default is 14 days)");
    expect(screen.getByText(/Saved\. Schedules ending within 30 days are shown as expiring/)).toBeInTheDocument();
  });

  it.each(["0", "91", "abc", "", "2.5", "-3"])("never sends %j: the field explains the range and Save stays off", async (text) => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Expiring horizon (days)"), { target: { value: text } });
    expect(screen.getByText("Enter a whole number of days from 1 to 90.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(api.save).not.toHaveBeenCalled();
  });

  it("returns to the default with one click", async () => {
    api.get.mockResolvedValue({ ...stored, expiring_horizon_days: 45 });
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Use the default 14 days" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ expiring_horizon_days: 14 }));
    expect(await screen.findByTestId("policy-schedule-current")).toHaveTextContent("14 days (the default)");
  });

  it("shows the unused threshold with its explanation, default and range", async () => {
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-unused-current")).toHaveTextContent("Unused threshold: 90 days (the default)");
    expect(screen.getByTestId("policy-unused-explanation")).toHaveTextContent(POLICY_UNUSED_EXPLANATION);
    expect(screen.getByLabelText("Unused threshold (days)")).toHaveValue(90);
    expect(screen.getByText("1 to 3650")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Use the default 90 days" })).toBeDisabled();
  });

  it("saves only the unused threshold when only it was typed, and shows the answer", async () => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Unused threshold (days)"), { target: { value: "180" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ unused_days: 180 }));
    expect(await screen.findByTestId("policy-unused-current")).toHaveTextContent("Unused threshold: 180 days (the default is 90 days)");
    expect(screen.getByText(/Rules with no hit for 180 days are shown as unused/)).toBeInTheDocument();
    expect(screen.getByTestId("policy-schedule-current")).toHaveTextContent("14 days (the default)");
  });

  it("saves both values in one call when both were typed", async () => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Expiring horizon (days)"), { target: { value: "30" } });
    fireEvent.change(screen.getByLabelText("Unused threshold (days)"), { target: { value: "365" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ expiring_horizon_days: 30, unused_days: 365 }));
  });

  it.each(["0", "3651", "abc", "", "2.5", "-3"])("never sends the unused value %j: the field explains the range and Save stays off", async (text) => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Unused threshold (days)"), { target: { value: text } });
    expect(screen.getByText("Enter a whole number of days from 1 to 3650.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(api.save).not.toHaveBeenCalled();
  });

  it("a bad value in one field keeps Save off even when the other one changed", async () => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Expiring horizon (days)"), { target: { value: "30" } });
    fireEvent.change(screen.getByLabelText("Unused threshold (days)"), { target: { value: "0" } });
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("returns the unused threshold to its default with one click, leaving the horizon alone", async () => {
    api.get.mockResolvedValue({ ...stored, unused_days: 365 });
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Use the default 90 days" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ unused_days: 90 }));
    expect(await screen.findByTestId("policy-unused-current")).toHaveTextContent("90 days (the default)");
  });

  it("shows the server's refusal of the unused threshold in its own words and keeps the stored value", async () => {
    api.save.mockRejectedValue({ status: 400, body: { code: "POLICY_SCHEDULE_SETTINGS_INVALID", message: "Nothing was changed: unused_days: must be a whole number of days from 1 to 3650." } });
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Unused threshold (days)"), { target: { value: "200" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/unused_days: must be a whole number of days from 1 to 3650/)).toBeInTheDocument();
    expect(screen.getByTestId("policy-unused-current")).toHaveTextContent("90 days");
  });

  it("shows the server's refusal in its own words and keeps the stored value", async () => {
    api.save.mockRejectedValue({ status: 400, body: { code: "POLICY_SCHEDULE_SETTINGS_INVALID", message: "Nothing was changed: expiring_horizon_days: must be a whole number of days from 1 to 90." } });
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Expiring horizon (days)"), { target: { value: "30" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/must be a whole number of days from 1 to 90/)).toBeInTheDocument();
    expect(screen.getByTestId("policy-schedule-current")).toHaveTextContent("14 days");
  });

  it("is read-only text for an account that cannot write", async () => {
    api.get.mockResolvedValue({ ...stored, can_write: false, expiring_horizon_days: 21, unused_days: 120 });
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-schedule-current")).toHaveTextContent("21 days");
    expect(screen.getByTestId("policy-unused-current")).toHaveTextContent("Unused threshold: 120 days (the default is 90 days)");
    expect(screen.queryByLabelText("Unused threshold (days)")).toBeNull();
    expect(screen.getByText(/Read-only: changing this setting needs the Security Admin role/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Expiring horizon (days)")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Use the default/ })).toBeNull();
  });

  it("says plainly when the value was never changed and when it cannot be read", async () => {
    api.get.mockResolvedValueOnce({ ...stored, updated_at: null });
    const view = render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-schedule-last-changed")).toHaveTextContent("Never changed: the default applies.");
    view.unmount();
    api.get.mockRejectedValueOnce({ status: 500, body: { message: "database unavailable" } });
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByText("Policy schedule settings could not be read")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});
