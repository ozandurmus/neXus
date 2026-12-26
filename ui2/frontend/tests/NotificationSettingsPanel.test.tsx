import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { NotificationSettingsPanel } from "../src/app-shell/admin/settings/NotificationSettingsPanel";
import type { CredentialView, NotificationRouteView, NotificationSettingsView } from "../src/auth/adminApi";

const api = vi.hoisted(() => ({
  get: vi.fn(), save: vi.fn(), test: vi.fn(), credentials: vi.fn(),
}));
vi.mock("../src/auth/adminApi", () => ({
  getNotificationSettings: api.get,
  saveNotificationSettings: api.save,
  testNotification: api.test,
  listCredentials: api.credentials,
}));

const types: NotificationRouteView["type"][] = ["admin_event", "login_security", "backup_failure",
  "job_failure", "config_change", "compliance_regression", "device_health", "security_scan",
  "device_crash_file", "backup_size_anomaly", "log_finding_critical",
  "generic_device_connection", "rule_change"];
const settings: NotificationSettingsView = {
  syslog_enabled: false, syslog_host: null, syslog_port: 514, syslog_protocol: "udp", syslog_facility: 16,
  smtp_enabled: true, smtp_host: "relay.example.test", smtp_port: 25, smtp_starttls: false,
  smtp_from: "nexus@example.test", smtp_to: "default@example.test", forward_audit_to_syslog: false,
  notify_job_failure: false, notification_identity: "masked",
  routes: types.map((type) => ({ type, enabled: false, recipients: null, last_sent_at: null, last_error: null })),
};

describe("NotificationSettingsPanel", () => {
  beforeEach(() => {
    api.get.mockReset().mockResolvedValue(settings);
    api.save.mockReset().mockImplementation(async (value: NotificationSettingsView) => value);
    api.test.mockReset().mockResolvedValue({ sent: true, detail: "accepted" });
    api.credentials.mockReset().mockResolvedValue({ credentials: [] });
  });

  it("lists thirteen types with separate recipients and tests the current form values", async () => {
    render(<NotificationSettingsPanel />);
    for (const type of types) expect(await screen.findByTestId(`route-${type}`)).toBeInTheDocument();
    expect(types).toHaveLength(13);
    const critical = within(screen.getByTestId("route-log_finding_critical"));
    expect(critical.getByText("Critical log findings")).toBeInTheDocument();
    expect(critical.getByLabelText("Critical log findings recipients")).toHaveValue("");
    const row = within(screen.getByTestId("route-admin_event"));
    fireEvent.change(row.getByLabelText("Administration changes recipients"), { target: { value: "admin@example.test" } });
    fireEvent.change(screen.getByLabelText("Relay host"), { target: { value: "unsaved.example.test" } });
    fireEvent.click(row.getByRole("button", { name: "Send test" }));
    await waitFor(() => expect(api.test).toHaveBeenCalled());
    expect(api.test).toHaveBeenCalledWith("mail", "admin_event", expect.objectContaining({
      smtp_host: "unsaved.example.test",
      routes: expect.arrayContaining([expect.objectContaining({ type: "admin_event", recipients: "admin@example.test" })]),
    }));
    expect(within(screen.getByTestId("route-login_security")).getByLabelText("Sign-in and access recipients"))
      .toHaveValue("");
  });

  it("defaults to masked, saves raw only after an explicit choice, and explains a disabled control", async () => {
    const { unmount } = render(<NotificationSettingsPanel />);
    const masked = await screen.findByRole("radio", { name: "Masked (recommended)" });
    expect(masked).toBeChecked();
    expect(screen.getByRole("radio", { name: "Raw" })).not.toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: "Raw" }));
    expect(screen.getByText(/real hostnames leave this appliance/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith(expect.objectContaining({ notification_identity: "raw" })));
    unmount();

    render(<NotificationSettingsPanel canChangeIdentity={false} />);
    expect(await screen.findByRole("radio", { name: "Masked (recommended)" })).toBeDisabled();
    expect(screen.getByRole("radio", { name: "Raw" })).toBeDisabled();
    expect(screen.getByText("Only a Security Admin can change this setting.")).toBeInTheDocument();
  });

  it("defaults to one combined alert mail and saves per_type only after an explicit choice", async () => {
    render(<NotificationSettingsPanel />);
    const combined = await screen.findByRole("radio", { name: "One combined mail per cycle (recommended)" });
    expect(combined).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: "One mail per notification type" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith(expect.objectContaining({ mail_mode: "per_type" })));
  });

  it("shows the stored per_type mode as the current choice", async () => {
    api.get.mockResolvedValue({ ...settings, mail_mode: "per_type" });
    render(<NotificationSettingsPanel />);
    expect(await screen.findByRole("radio", { name: "One mail per notification type" })).toBeChecked();
    expect(screen.getByRole("radio", { name: "One combined mail per cycle (recommended)" })).not.toBeChecked();
  });

  describe("relay credential", () => {
    // Built at runtime: a secret-shaped value must never be a literal in the tree.
    const planted = ["pw", Math.random().toString(36).slice(2), Date.now().toString(36)].join("-");
    const credential = (id: string, kind: CredentialView["kind"], name: string, username: string): CredentialView => ({
      credential_id: `c-${id}`, credential_reference_id: id, display_name: name, kind, username,
      allows_check_point: false, allows_palo_alto: false, created_at: "2026-11-01T00:00:00Z", secret_set_at: "2026-11-01T00:00:00Z",
    });
    const list = [
      credential("ref-mail", "api_password", "Mail relay login", "relay-user"),
      credential("ref-key", "ssh_private_key", "Jump key", "keyuser"),
    ];

    it("is empty by default, offers only user name and password credentials, and sends no login when empty", async () => {
      api.credentials.mockResolvedValue({ credentials: list });
      render(<NotificationSettingsPanel />);
      const field = await screen.findByLabelText("Relay credential");
      expect(within(screen.getByTestId("relay-credential")).getByText("None (no login)")).toBeInTheDocument();
      fireEvent.mouseDown(field);
      expect(await screen.findByRole("option", { name: /Mail relay login \(ref-mail · relay-user\)/ })).toBeInTheDocument();
      expect(screen.queryByRole("option", { name: /Jump key/ })).toBeNull();
      fireEvent.click(screen.getByRole("option", { name: "None (no login)" }));
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(api.save).toHaveBeenCalled());
      expect(api.save.mock.calls[0][0].smtp_credential_ref ?? null).toBeNull();
    });

    it("saves the selected reference id and never renders a secret", async () => {
      api.credentials.mockResolvedValue({ credentials: list.map((c) => ({ ...c, secret: planted })) });
      api.get.mockResolvedValue({ ...settings, smtp_starttls: true });
      const { container } = render(<NotificationSettingsPanel />);
      fireEvent.mouseDown(await screen.findByLabelText("Relay credential"));
      fireEvent.click(await screen.findByRole("option", { name: /Mail relay login/ }));
      expect(screen.queryByTestId("relay-credential-starttls-warning")).toBeNull();
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await waitFor(() => expect(api.save).toHaveBeenCalledWith(expect.objectContaining({ smtp_credential_ref: "ref-mail" })));
      await screen.findByText("Notification settings saved.");
      expect(container.innerHTML).not.toContain(planted);
      expect(JSON.stringify(api.save.mock.calls)).not.toContain(planted);
    });

    it("shows a saved reference, warns when STARTTLS is off, and names a refusal", async () => {
      api.credentials.mockResolvedValue({ credentials: list });
      api.get.mockResolvedValue({ ...settings, smtp_starttls: false, smtp_credential_ref: "ref-mail" });
      api.save.mockRejectedValue({ status: 400, body: { error: "INVALID_SETTINGS", problems: ["relay credential does not exist in the credential store"] } });
      render(<NotificationSettingsPanel />);
      expect(await screen.findByTestId("relay-credential-starttls-warning")).toHaveTextContent("Relay credential needs STARTTLS");
      expect(screen.getByText(/Mail relay login \(ref-mail/)).toBeInTheDocument();
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      expect(await screen.findByText(/relay credential does not exist in the credential store/, { selector: ".MuiFormHelperText-root" })).toBeInTheDocument();
    });

    it("keeps a reference that is no longer listed visible instead of hiding it", async () => {
      api.credentials.mockResolvedValue({ credentials: [] });
      api.get.mockResolvedValue({ ...settings, smtp_starttls: true, smtp_credential_ref: "ref-gone" });
      render(<NotificationSettingsPanel />);
      expect(await screen.findByText("ref-gone (not in the credential list)")).toBeInTheDocument();
    });
  });
});
