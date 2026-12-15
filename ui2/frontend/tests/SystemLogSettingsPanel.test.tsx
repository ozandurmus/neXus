import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SystemLogSettingsPanel, SYSTEM_LOG_SETTING_ROWS } from "../src/app-shell/admin/settings/SystemLogSettingsPanel";
import type { SystemLogSettingsView } from "../src/auth/adminApi";

const api = vi.hoisted(() => ({ get: vi.fn(), save: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({
  getSystemLogSettings: api.get,
  saveSystemLogSettings: api.save,
}));

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;
const stored: SystemLogSettingsView = {
  raw_retention_days: 30, device_cap_bytes: 2 * GIB, hcp_retention_days: 7, spike_data_retention_days: 30,
  spike_data_cap_bytes: 512 * MIB, ledger_retention_days: 180, include_management_servers: false, spike_data_enabled: false,
  health_cpu_p95_threshold_percent: 85, health_cpu_days_critical: 3, health_restarts_per_hour_attention: 3,
  min_free_percent: 15,
  updated_at: "2026-10-20T09:00:00Z", updated_by: "system-log-migration", can_write: true,
  bounds: {
    raw_retention_days: { type: "integer", min: 1, max: 3650 }, device_cap_bytes: { type: "integer", min: 64 * MIB, max: 1024 * GIB },
    hcp_retention_days: { type: "integer", min: 1, max: 3650 }, spike_data_retention_days: { type: "integer", min: 1, max: 3650 },
    spike_data_cap_bytes: { type: "integer", min: MIB, max: 1024 * GIB }, ledger_retention_days: { type: "integer", min: 1, max: 3650 },
    include_management_servers: { type: "boolean" }, spike_data_enabled: { type: "boolean" },
    health_cpu_p95_threshold_percent: { type: "integer", min: 1, max: 100 }, health_cpu_days_critical: { type: "integer", min: 1, max: 7 },
    health_restarts_per_hour_attention: { type: "integer", min: 1, max: 60 },
    min_free_percent: { type: "integer", min: 5, max: 50 },
  },
};

describe("SystemLogSettingsPanel", () => {
  beforeEach(() => {
    api.get.mockReset().mockResolvedValue(stored);
    api.save.mockReset().mockImplementation(async (patch: Partial<SystemLogSettingsView>) =>
      ({ ...stored, ...patch, updated_at: "2026-10-20T10:00:00Z", updated_by: "actor-security-admin" }));
  });

  it("shows every documented setting with its explanation, the stored value and the last change", async () => {
    render(<SystemLogSettingsPanel />);
    for (const row of SYSTEM_LOG_SETTING_ROWS) {
      const section = within(await screen.findByTestId(`syslog-setting-${row.key}`));
      expect(section.getAllByText(row.label, { exact: false }).length).toBeGreaterThan(0);
      expect(section.getByText(row.explanation, { exact: false })).toBeInTheDocument();
    }
    expect(screen.getByLabelText("Raw log retention (days)")).toHaveValue(30);
    expect(screen.getByLabelText("Per-device storage cap (MiB)")).toHaveValue(2048);
    expect(screen.getByLabelText("Fetch Spike Detective data")).not.toBeChecked();
    expect(screen.getByTestId("syslog-settings-last-changed")).toHaveTextContent(/by system-log-migration/);
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("asks a confirm step that says what starts happening before spike data is switched on, then saves only that key", async () => {
    render(<SystemLogSettingsPanel />);
    fireEvent.click(await screen.findByLabelText("Fetch Spike Detective data"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const dialog = screen.getByRole("dialog", { name: "Fetch Spike Detective data from the gateways?" });
    expect(dialog).toHaveTextContent(/next job window \(00:00, 06:00, 12:00 and 18:00 Europe\/Istanbul\)/);
    expect(dialog).toHaveTextContent(/command C4/);
    expect(dialog).toHaveTextContent(/lists it \(C5\)/);
    expect(dialog).toHaveTextContent(/\(C8\)/);
    expect(dialog).toHaveTextContent(/encrypted archive/);
    expect(api.save).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Switch on and save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ spike_data_enabled: true }));
    const saved = await screen.findByText(/Fetch Spike Detective data starts at the next job window/);
    expect(saved).toHaveAttribute("role", "status");
    expect(screen.getByTestId("syslog-settings-last-changed")).toHaveTextContent(/by actor-security-admin/);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("cancel in the confirm step saves nothing, and the management-server switch has its own confirm", async () => {
    render(<SystemLogSettingsPanel />);
    fireEvent.click(await screen.findByLabelText("Collect from management servers"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const dialog = screen.getByRole("dialog", { name: "Include management servers in system-log collection?" });
    expect(dialog).toHaveTextContent(/GATE_NOT_KNOWN/);
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.save).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Collect from management servers")).toBeChecked();
  });

  it("a retention or cap change saves directly, sends bytes for a MiB field, and shows the service's problems when refused", async () => {
    render(<SystemLogSettingsPanel />);
    fireEvent.change(await screen.findByLabelText("Raw log retention (days)"), { target: { value: "45" } });
    fireEvent.change(screen.getByLabelText("Spike Detective storage cap (MiB)"), { target: { value: "1024" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ raw_retention_days: 45, spike_data_cap_bytes: 1024 * MIB }));
    expect(screen.queryByRole("dialog")).toBeNull();

    api.save.mockRejectedValueOnce({ status: 400, body: { code: "SYSTEM_LOG_SETTINGS_INVALID", problems: ["raw_retention_days: must be between 1 and 3650"] } });
    fireEvent.change(screen.getByLabelText("Raw log retention (days)"), { target: { value: "0" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const refusal = await screen.findByText("Not saved", { exact: false });
    expect(refusal.closest("[data-state='error']")).toHaveTextContent(/raw_retention_days: must be between 1 and 3650/);
    expect(refusal.closest("[data-state='error']")).toHaveAttribute("role", "status");
  });

  it("without the write permission the values are read-only with the role note and no Save", async () => {
    api.get.mockResolvedValue({ ...stored, can_write: false });
    render(<SystemLogSettingsPanel />);
    const note = await screen.findByText(/needs the Security Admin role/);
    expect(note).toHaveAttribute("role", "status");
    expect(screen.getByTestId("syslog-value-device_cap_bytes")).toHaveTextContent("2048 MiB (2 GiB)");
    expect(screen.getByTestId("syslog-value-raw_retention_days")).toHaveTextContent("30 days");
    expect(screen.getByLabelText("Fetch Spike Detective data")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByLabelText("Raw log retention (days)")).toBeNull();
  });

  it("a refused read is the restricted state, never an error", async () => {
    api.get.mockRejectedValue({ status: 403, body: { error: "ACTION_REFUSED" } });
    render(<SystemLogSettingsPanel />);
    const panel = await screen.findByText("System logs", { exact: false });
    expect(panel.closest("[data-state='restricted']")).toHaveTextContent(/Security Admin/);
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  describe("Device health thresholds", () => {
    it("shows the Device health group with three number rows: stored value, unit, bounds and one plain sentence each", async () => {
      render(<SystemLogSettingsPanel />);
      const group = within(await screen.findByTestId("syslog-group-Device health"));
      expect(group.getByRole("heading", { name: "Device health" })).toBeInTheDocument();
      expect(group.getByText(/health table follows a new value at its next refresh/)).toBeInTheDocument();
      expect(screen.getByLabelText("CPU p95 threshold (%)")).toHaveValue(85);
      expect(screen.getByLabelText("Critical after consecutive days over (days)")).toHaveValue(3);
      expect(screen.getByLabelText("Process restarts per hour for Attention (restarts)")).toHaveValue(3);
      const cpu = within(screen.getByTestId("syslog-setting-health_cpu_p95_threshold_percent"));
      expect(cpu.getByText("1 to 100")).toBeInTheDocument();
      expect(cpu.getByText(/counts as a day over the threshold/)).toBeInTheDocument();
      expect(within(screen.getByTestId("syslog-setting-health_cpu_days_critical")).getByText("1 to 7")).toBeInTheDocument();
      expect(within(screen.getByTestId("syslog-setting-health_restarts_per_hour_attention")).getByText("1 to 60")).toBeInTheDocument();
      expect(screen.getByLabelText("CPU p95 threshold (%)")).toHaveAttribute("min", "1");
      expect(screen.getByLabelText("CPU p95 threshold (%)")).toHaveAttribute("max", "100");
    });

    it("saves the three values directly (no confirm step) with only the changed keys", async () => {
      render(<SystemLogSettingsPanel />);
      fireEvent.change(await screen.findByLabelText("CPU p95 threshold (%)"), { target: { value: "90" } });
      fireEvent.change(screen.getByLabelText("Critical after consecutive days over (days)"), { target: { value: "2" } });
      fireEvent.change(screen.getByLabelText("Process restarts per hour for Attention (restarts)"), { target: { value: "5" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith({
        health_cpu_p95_threshold_percent: 90, health_cpu_days_critical: 2, health_restarts_per_hour_attention: 5,
      }));
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(await screen.findByText(/Settings saved/)).toBeInTheDocument();
      expect(screen.getByLabelText("CPU p95 threshold (%)")).toHaveValue(90);
    });

    it("refuses an out-of-range number in the browser: the field says so and Save stays off", async () => {
      render(<SystemLogSettingsPanel />);
      const cpu = await screen.findByLabelText("CPU p95 threshold (%)");
      for (const bad of ["0", "101"]) {
        fireEvent.change(cpu, { target: { value: bad } });
        expect(await screen.findByText("Must be a whole number from 1 to 100; not saved until it is.")).toBeInTheDocument();
        expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
      }
      fireEvent.change(screen.getByLabelText("Critical after consecutive days over (days)"), { target: { value: "8" } });
      expect(await screen.findByText("Must be a whole number from 1 to 7; not saved until it is.")).toBeInTheDocument();
      fireEvent.change(screen.getByLabelText("Process restarts per hour for Attention (restarts)"), { target: { value: "61" } });
      expect(await screen.findByText("Must be a whole number from 1 to 60; not saved until it is.")).toBeInTheDocument();
      expect(api.save).not.toHaveBeenCalled();
      // Back inside the bounds the row is offered again.
      fireEvent.change(cpu, { target: { value: "70" } });
      fireEvent.change(screen.getByLabelText("Critical after consecutive days over (days)"), { target: { value: "7" } });
      fireEvent.change(screen.getByLabelText("Process restarts per hour for Attention (restarts)"), { target: { value: "60" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    });

    it("without the write permission the three values are plain read-only text", async () => {
      api.get.mockResolvedValue({ ...stored, can_write: false, health_cpu_p95_threshold_percent: 90, health_cpu_days_critical: 2 });
      render(<SystemLogSettingsPanel />);
      await screen.findByText(/needs the Security Admin role/);
      expect(screen.getByTestId("syslog-value-health_cpu_p95_threshold_percent")).toHaveTextContent("90 %");
      expect(screen.getByTestId("syslog-value-health_cpu_days_critical")).toHaveTextContent("2 days");
      expect(screen.getByTestId("syslog-value-health_restarts_per_hour_attention")).toHaveTextContent("3 restarts");
      expect(screen.queryByLabelText("CPU p95 threshold (%)")).toBeNull();
      expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    });
  });
  describe("Collection free-space guard", () => {
    const LABEL = "Minimum free space on the artefact volume (%)";

    it("shows the guard with its stored value, its 5 to 50 range and no warning at the default", async () => {
      render(<SystemLogSettingsPanel />);
      expect(await screen.findByLabelText(LABEL)).toHaveValue(15);
      const section = within(screen.getByTestId("syslog-setting-min_free_percent"));
      expect(section.getByText("5 to 50")).toBeInTheDocument();
      expect(section.getByText(/applies to later collection runs only/)).toBeInTheDocument();
      expect(screen.getByLabelText(LABEL)).toHaveAttribute("min", "5");
      expect(screen.getByLabelText(LABEL)).toHaveAttribute("max", "50");
      expect(screen.queryByTestId("syslog-warning-min_free_percent")).toBeNull();
    });

    it("saves a higher value directly with only that key", async () => {
      render(<SystemLogSettingsPanel />);
      fireEvent.change(await screen.findByLabelText(LABEL), { target: { value: "30" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      expect(screen.queryByTestId("syslog-warning-min_free_percent")).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith({ min_free_percent: 30 }));
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(await screen.findByText(/free-space guard applies from the next collection run/)).toBeInTheDocument();
      expect(screen.getByLabelText(LABEL)).toHaveValue(30);
    });

    it("warns below 15 and names the 2026-10-10 incident, but still saves it (a warning, never a refusal)", async () => {
      render(<SystemLogSettingsPanel />);
      fireEvent.change(await screen.findByLabelText(LABEL), { target: { value: "8" } });
      const warning = await screen.findByTestId("syslog-warning-min_free_percent");
      expect(warning).toHaveTextContent("2026-10-10 disk incident");
      expect(warning).toHaveTextContent("a warning, not a refusal");
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith({ min_free_percent: 8 }));
    });

    it("refuses a number outside 5 to 50 in the browser and shows no warning for it", async () => {
      render(<SystemLogSettingsPanel />);
      const field = await screen.findByLabelText(LABEL);
      for (const bad of ["4", "51"]) {
        fireEvent.change(field, { target: { value: bad } });
        expect(await screen.findByText("Must be a whole number from 5 to 50; not saved until it is.")).toBeInTheDocument();
        expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
        expect(screen.queryByTestId("syslog-warning-min_free_percent")).toBeNull();
      }
      expect(api.save).not.toHaveBeenCalled();
      fireEvent.change(field, { target: { value: "5" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    });

    it("without the write permission the value is plain read-only text", async () => {
      api.get.mockResolvedValue({ ...stored, can_write: false, min_free_percent: 25 });
      render(<SystemLogSettingsPanel />);
      await screen.findByText(/needs the Security Admin role/);
      expect(screen.getByTestId("syslog-value-min_free_percent")).toHaveTextContent("25 %");
      expect(screen.queryByLabelText(LABEL)).toBeNull();
    });
  });
});
