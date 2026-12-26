import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PolicyScheduleSettingsPanel } from "../src/app-shell/admin/settings/PolicyScheduleSettingsPanel";
import { PROTECTED_SITES_EXPLANATION } from "../src/app-shell/admin/settings/ProtectedSitesSetting";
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
  updated_at: "2026-12-01T09:00:00Z", can_write: true,
  protected_sites: [], protected_sites_readable: true, protected_sites_count: 0, protected_sites_masked: false,
  protected_site_options: [{ name: "SITE-TEST-A", networks: 12, protecting_networks: 10, in_list: true },
    { name: "SITE-TEST-B", networks: 1, protecting_networks: 0, in_list: true }],
  protected_site_networks: 0, protected_sites_not_in_list: 0, protected_site_location_count: 2, ipam_locations_readable: true };

describe("protected sites setting", () => {
  beforeEach(() => {
    api.get.mockReset().mockResolvedValue(stored);
    api.save.mockReset().mockImplementation(async (change: { protected_sites?: string[] }) => ({
      ...stored, ...change, protected_sites_count: change.protected_sites?.length ?? 0, protected_site_networks: 10 }));
  });

  it("starts empty, says so and offers each location with what its numbers count", async () => {
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-protected-current")).toHaveTextContent("Protected sites: none chosen, so no rule is protected.");
    expect(screen.getByTestId("policy-protected-explanation")).toHaveTextContent(PROTECTED_SITES_EXPLANATION);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: /Protected sites/ }));
    const list = within(screen.getByRole("listbox"));
    expect(list.getByText("12 active networks, 10 can protect")).toBeInTheDocument();
    expect(list.getByText("1 active network, 0 can protect")).toBeInTheDocument();
  });

  it("saves the chosen locations as one list", async () => {
    render(<PolicyScheduleSettingsPanel />);
    fireEvent.mouseDown(await screen.findByRole("combobox", { name: /Protected sites/ }));
    fireEvent.click(within(screen.getByRole("listbox")).getByRole("option", { name: /SITE-TEST-A/ }));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ protected_sites: ["SITE-TEST-A"] }));
    expect(await screen.findByTestId("policy-protected-current")).toHaveTextContent("SITE-TEST-A; 10 networks can protect.");
    expect(screen.getByText(/Protected sites chosen: 1\./)).toBeInTheDocument();
  });

  it("keeps a chosen name the list no longer holds and says so", async () => {
    api.get.mockResolvedValue({ ...stored, protected_sites: ["SITE-GONE"], protected_sites_count: 1, protected_sites_not_in_list: 1,
      protected_site_options: [...stored.protected_site_options!, { name: "SITE-GONE", networks: 0, protecting_networks: 0, in_list: false }] });
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-protected-current")).toHaveTextContent("SITE-GONE; 0 networks can protect; 1 not in the network list.");
    fireEvent.mouseDown(screen.getByRole("combobox", { name: /Protected sites/ }));
    expect(within(screen.getByRole("listbox")).getByRole("option", { name: /SITE-GONE/ })).toHaveTextContent("not in the network list");
  });

  it("an unreadable network list reads as UNKNOWN, never as zero", async () => {
    api.get.mockResolvedValue({ ...stored, protected_sites: ["SITE-TEST-A"], protected_sites_count: 1, protected_site_options: [],
      protected_site_networks: null, protected_sites_not_in_list: null, protected_site_location_count: null, ipam_locations_readable: false });
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-protected-current")).toHaveTextContent("SITE-TEST-A; how many networks they hold is UNKNOWN.");
    expect(screen.getByText(/The network list could not be read/)).toBeInTheDocument();
  });

  it("an unreadable stored choice is UNKNOWN and cannot be changed", async () => {
    api.get.mockResolvedValue({ ...stored, protected_sites_readable: false, protected_sites_count: null });
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-protected-current")).toHaveTextContent("UNKNOWN: the stored choice could not be read.");
    expect(screen.getByRole("combobox", { name: /Protected sites/ })).toHaveAttribute("aria-disabled", "true");
  });

  it("AIView gets counts only and no control", async () => {
    api.get.mockResolvedValue({ ...stored, can_write: false, protected_sites_masked: true, protected_sites_count: 2,
      protected_site_networks: 10, protected_site_options: [] });
    render(<PolicyScheduleSettingsPanel />);
    expect(await screen.findByTestId("policy-protected-current")).toHaveTextContent("2 sites chosen (names are hidden in AIView); 10 networks can protect.");
    expect(screen.queryByRole("combobox", { name: /Protected sites/ })).toBeNull();
  });
});
