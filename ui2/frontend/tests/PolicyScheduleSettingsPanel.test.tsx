import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { POLICY_FRESHNESS_EXPLANATION, POLICY_HISTORY_OBJECT_CAP_EXPLANATION, POLICY_SCHEDULE_EXPLANATION, POLICY_UNUSED_EXPLANATION, PolicyScheduleSettingsPanel, refreshToleranceWords } from "../src/app-shell/admin/settings/PolicyScheduleSettingsPanel";
import type { PolicyScheduleSettingsView } from "../src/auth/policyScheduleSettingsApi";

const api = vi.hoisted(() => ({ get: vi.fn(), save: vi.fn() }));
vi.mock("../src/auth/policyScheduleSettingsApi", async original => ({
  ...(await original<typeof import("../src/auth/policyScheduleSettingsApi")>()),
  getPolicyScheduleSettings: api.get,
  savePolicyScheduleSettings: api.save,
}));

const stored: PolicyScheduleSettingsView = { expiring_horizon_days: 14, default_days: 14, min_days: 1, max_days: 90, unused_days: 90, unused_default_days: 90, unused_min_days: 1, unused_max_days: 3650,
  snapshot_stale_hours: 24, snapshot_stale_default_hours: 24, snapshot_stale_min_hours: 1, snapshot_stale_max_hours: 168,
  snapshot_old_days: 7, snapshot_old_default_days: 7, snapshot_old_min_days: 1, snapshot_old_max_days: 90,
  updated_at: "2026-12-01T09:00:00Z", can_write: true };

const withCap: PolicyScheduleSettingsView = { ...stored, history_object_cap: 200, history_object_cap_default: 200, history_object_cap_min: 1, history_object_cap_max: 2000 };

describe("PolicyScheduleSettingsPanel", () => {
  beforeEach(() => {
    api.get.mockReset().mockResolvedValue(stored);
    api.save.mockReset().mockImplementation(async (change: Record<string, number>) => ({ ...stored, ...change, updated_at: "2026-12-01T10:00:00Z" }));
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
  describe("snapshot freshness thresholds", () => {
    it("shows both numbers with default, range, the explanation and what the collection schedule is", async () => {
      render(<PolicyScheduleSettingsPanel />);
      expect(await screen.findByTestId("policy-freshness-current")).toHaveTextContent("Snapshot stale after: 24 hours (the default) · old after: 7 days (the default)");
      expect(screen.getByTestId("policy-freshness-explanation")).toHaveTextContent(POLICY_FRESHNESS_EXPLANATION);
      expect(screen.getByTestId("policy-freshness-schedule")).toHaveTextContent("refreshed every 6 hours (00, 06, 12 and 18 GMT+3) and collected in full daily at 00:00 GMT+3");
      expect(screen.getByTestId("policy-freshness-schedule")).toHaveTextContent("24 hours tolerates 3 missed refreshes");
      expect(screen.getByLabelText("Snapshot is stale after (hours)")).toHaveValue(24);
      expect(screen.getByLabelText("Snapshot is old after (days)")).toHaveValue(7);
      expect(screen.getByText("1 to 168")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Use the default 24 hours" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Use the default 7 days" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    });

    it("saves only the stale hours when only they were typed, and shows the answer in words", async () => {
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("Snapshot is stale after (hours)"), { target: { value: "12" } });
      expect(screen.getByTestId("policy-freshness-schedule")).toHaveTextContent("12 hours tolerates 1 missed refresh before");
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith({ snapshot_stale_hours: 12 }));
      expect(await screen.findByTestId("policy-freshness-current")).toHaveTextContent("Snapshot stale after: 12 hours (the default is 24 hours) · old after: 7 days (the default)");
      expect(screen.getByText(/Saved\. Snapshots older than 12 hours are shown as stale and older than 7 days as old/)).toBeInTheDocument();
    });

    it("saves the four keys together", async () => {
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("Expiring horizon (days)"), { target: { value: "30" } });
      fireEvent.change(screen.getByLabelText("Unused threshold (days)"), { target: { value: "365" } });
      fireEvent.change(screen.getByLabelText("Snapshot is stale after (hours)"), { target: { value: "8" } });
      fireEvent.change(screen.getByLabelText("Snapshot is old after (days)"), { target: { value: "3" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith({ expiring_horizon_days: 30, unused_days: 365, snapshot_stale_hours: 8, snapshot_old_days: 3 }));
    });

    it.each(["0", "169", "abc", "", "2.5", "-3"])("never sends the stale hours %j: the field explains the range and Save stays off", async (text) => {
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("Snapshot is stale after (hours)"), { target: { value: text } });
      expect(screen.getByText("Enter a whole number of hours from 1 to 168.")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
      expect(api.save).not.toHaveBeenCalled();
    });

    it.each(["0", "91", "abc", "", "2.5", "-3"])("never sends the old days %j: the field explains the range and Save stays off", async (text) => {
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("Snapshot is old after (days)"), { target: { value: text } });
      expect(screen.getByText("Enter a whole number of days from 1 to 90.")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
      expect(api.save).not.toHaveBeenCalled();
    });

    it("accepts both bounds", async () => {
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("Snapshot is stale after (hours)"), { target: { value: "1" } });
      fireEvent.change(screen.getByLabelText("Snapshot is old after (days)"), { target: { value: "90" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.change(screen.getByLabelText("Snapshot is stale after (hours)"), { target: { value: "168" } });
      expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    });

    it("explains the cross rule in words and keeps Save off while old is not longer than stale", async () => {
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("Snapshot is stale after (hours)"), { target: { value: "48" } });
      fireEvent.change(screen.getByLabelText("Snapshot is old after (days)"), { target: { value: "2" } });
      expect(screen.getByText("Old after 2 days is 48 hours, which is not longer than stale after 48 hours. Choose a longer old threshold or a shorter stale one.")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
      fireEvent.change(screen.getByLabelText("Snapshot is old after (days)"), { target: { value: "3" } });
      expect(screen.queryByText(/not longer than stale/)).toBeNull();
      expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    });

    it("returns each threshold to its default with one click, leaving the others alone", async () => {
      let current: PolicyScheduleSettingsView = { ...stored, snapshot_stale_hours: 12, snapshot_old_days: 3 };
      api.get.mockResolvedValue(current);
      api.save.mockImplementation(async (change: Record<string, number>) => (current = { ...current, ...change }));
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.click(await screen.findByRole("button", { name: "Use the default 24 hours" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith({ snapshot_stale_hours: 24 }));
      fireEvent.click(await screen.findByRole("button", { name: "Use the default 7 days" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith({ snapshot_old_days: 7 }));
    });

    it("shows the server's refusal of the cross rule with its code and keeps the stored values", async () => {
      api.save.mockRejectedValue({ status: 400, body: { code: "POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER", message: "Nothing was changed: snapshot_old_days (1 d = 24 h) must be greater than snapshot_stale_hours (24 h)." } });
      render(<PolicyScheduleSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("Snapshot is stale after (hours)"), { target: { value: "20" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      expect(await screen.findByText(/must be greater than snapshot_stale_hours/)).toBeInTheDocument();
      expect(screen.getByText("POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER")).toBeInTheDocument();
      expect(screen.getByTestId("policy-freshness-current")).toHaveTextContent("Snapshot stale after: 24 hours (the default)");
    });

    it("is read-only text for an account that cannot write", async () => {
      api.get.mockResolvedValue({ ...stored, can_write: false, snapshot_stale_hours: 12, snapshot_old_days: 3 });
      render(<PolicyScheduleSettingsPanel />);
      expect(await screen.findByTestId("policy-freshness-current")).toHaveTextContent("Snapshot stale after: 12 hours (the default is 24 hours) · old after: 3 days (the default is 7 days)");
      expect(screen.queryByLabelText("Snapshot is stale after (hours)")).toBeNull();
      expect(screen.queryByLabelText("Snapshot is old after (days)")).toBeNull();
      expect(screen.queryByRole("button", { name: /Use the default/ })).toBeNull();
    });

    it("an answer from a server that does not carry the keys shows the shipped defaults", async () => {
      const { snapshot_stale_hours, snapshot_old_days, ...older } = stored;
      void snapshot_stale_hours; void snapshot_old_days;
      api.get.mockResolvedValue(older);
      render(<PolicyScheduleSettingsPanel />);
      expect(await screen.findByTestId("policy-freshness-current")).toHaveTextContent("Snapshot stale after: 24 hours (the default) · old after: 7 days (the default)");
    });

    it("words what a stale threshold means against the 6-hour refresh", () => {
      expect(refreshToleranceWords(4)).toBe("4 hours is shorter than the refresh interval, so a healthy snapshot shows as stale between refreshes.");
      expect(refreshToleranceWords(8)).toBe("8 hours leaves no room for a missed refresh: one missed refresh makes the snapshot stale.");
      expect(refreshToleranceWords(12)).toBe("12 hours tolerates 1 missed refresh before a snapshot is called stale.");
      expect(refreshToleranceWords(24)).toBe("24 hours tolerates 3 missed refreshes before a snapshot is called stale.");
    });
  });
});

describe("PolicyScheduleSettingsPanel history object cap (V407)", () => {
  beforeEach(() => {
    api.get.mockReset().mockResolvedValue(withCap);
    api.save.mockReset().mockImplementation(async (change: Record<string, number>) => ({ ...withCap, ...change, updated_at: "2026-12-01T10:00:00Z" }));
  });

  it("shows the stored cap with its explanation, default and range", async () => {
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-history-cap-current")).toHaveTextContent("History objects stored per change: 200 objects (the default)");
    expect(screen.getByTestId("policy-history-cap-explanation")).toHaveTextContent(POLICY_HISTORY_OBJECT_CAP_EXPLANATION);
    expect(POLICY_HISTORY_OBJECT_CAP_EXPLANATION).toMatch(/stored rows are never rewritten/);
    expect(screen.getByLabelText("History objects stored per change")).toHaveValue(200);
    expect(screen.getByText("1 to 2000")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Use the default 200 objects" })).toBeDisabled();
  });

  it("shows the shipped default when the server does not carry the cap yet", async () => {
    api.get.mockResolvedValue(stored);
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-history-cap-current")).toHaveTextContent("200 objects (the default)");
    expect(screen.getByLabelText("History objects stored per change")).toHaveValue(200);
  });

  it("saves only the cap when only it was typed, and shows the answer", async () => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("History objects stored per change"), { target: { value: "500" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ history_object_cap: 500 }));
    expect(await screen.findByTestId("policy-history-cap-current")).toHaveTextContent("History objects stored per change: 500 objects (the default is 200 objects)");
    expect(screen.getByText(/Policy history stores up to 500 objects per change, from the next capture on\./)).toBeInTheDocument();
    expect(screen.getByTestId("policy-schedule-current")).toHaveTextContent("14 days (the default)");
  });

  it.each(["0", "2001", "abc", "", "2.5", "-3"])("never sends the cap %j: the field explains the range and Save stays off", async (text) => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("History objects stored per change"), { target: { value: text } });
    expect(screen.getByText("Enter a whole number of objects from 1 to 2000.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(api.save).not.toHaveBeenCalled();
  });

  it("returns to the default cap with one click and says a lowered cap applies from the next capture", async () => {
    api.get.mockResolvedValue({ ...withCap, history_object_cap: 20 });
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Use the default 200 objects" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ history_object_cap: 200 }));
    expect(await screen.findByTestId("policy-history-cap-current")).toHaveTextContent("200 objects (the default)");
    expect(screen.getByText(/from the next capture on/)).toBeInTheDocument();
  });

  it("shows the cap as text to a reader and offers no field", async () => {
    api.get.mockResolvedValue({ ...withCap, can_write: false, history_object_cap: 40 });
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-history-cap-current")).toHaveTextContent("40 objects (the default is 200 objects)");
    expect(screen.queryByLabelText("History objects stored per change")).toBeNull();
    expect(screen.getByText(/Read-only: changing this setting needs the Security Admin role/)).toBeInTheDocument();
  });
});
