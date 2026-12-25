import { fireEvent, render, screen, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { GenericDevicesTab } from "../src/product-modules/operations/GenericDevicesTab";
import { m3Theme } from "../src/theme/m3Theme";

const AT = new Date(Date.now() - 2 * 3_600_000).toISOString();
const EARLIER = new Date(Date.now() - 50 * 3_600_000).toISOString();

const detail = {
  device: {
    device_id: "dev-1", name: "SW-TANGO-04", vendor: "cisco_nxos", disabled: false, connection_state: "REACHABLE",
    last_check_result: "REACHABLE", last_checked_at: AT, state_changed_at: null, check_requested: false,
    last_successful_read_at: AT, enrollment_state: "ENROLLED", read_supported: true, identity_warning: false, last_job: null,
    model: null, software_version: null,
  },
  last_read: null, limit: 50, tables: [],
};

const version = (id: string, at: string) => ({ version_id: id, first_read_at: at, last_read_at: at, line_count: 3 });
const sections = [{ section: "interfaces", line_count: 2 }, { section: "vrfs", line_count: 0 }, { section: "routes", line_count: 1 },
  { section: "access_lists", line_count: 0 }, { section: "other", line_count: 0 }];
const overview = {
  sections, versions: [version("v-2", AT), version("v-1", EARLIER)], version: version("v-2", AT), withheld_values: 4,
  withheld_lines: 1, last_read_job: { state: "COMPLETED", reason: "NXOS_CONFIGURATION_STORED" }, read_blocked: null,
};

function serve(configuration: Record<string, unknown>) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    calls.push(`${init?.method ?? "GET"} ${url}`);
    let body: unknown = detail;
    let status = 200;
    if (init?.method === "POST") {
      body = { outcome: "CONFIGURATION_READ_REQUESTED", job_id: "job-1" };
      status = 202;
    } else if (url.includes("/configuration/text")) {
      body = {
        total: 2, offset: 0, limit: 500,
        lines: [{ n: 1, section: "interfaces", text: "interface Ethernet1/1" },
          { n: 2, section: "interfaces", text: "  description SYNTH-UPLINK" }],
      };
    } else if (url.includes("/configuration/compare")) {
      body = {
        ordered: true, added: 1, removed: 1, more: 0,
        changes: [{ change: "removed", n: 3, section: "routes", text: "ip route 198.51.100.0/24 192.0.2.1" },
          { change: "added", n: 3, section: "routes", text: "ip route 198.51.100.0/24 192.0.2.2" }],
      };
    } else if (url.includes("/configuration")) {
      body = configuration;
    }
    return Promise.resolve(new Response(JSON.stringify(body), { status }));
  }));
  return calls;
}

async function openConfigurationTab() {
  window.history.replaceState(null, "", "?tab=generic-devices&generic_device=dev-1");
  render(<ThemeProvider theme={m3Theme}><GenericDevicesTab /></ThemeProvider>);
  fireEvent.click(await screen.findByRole("tab", { name: "Configuration" }));
  return screen.findByTestId("switch-configuration");
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("Switch configuration tab", () => {
  it("shows the masked text by section with its read time and withheld count, searches, compares and reads on request", async () => {
    const calls = serve(overview);
    const tab = await openConfigurationTab();

    expect(within(tab).getByTestId("switch-configuration-read-time")).toHaveTextContent("Read ");
    expect(within(tab).getByTestId("switch-configuration-withheld")).toHaveTextContent("4 secret values and 1 whole lines");
    expect(await within(tab).findByLabelText("Configuration lines")).toHaveTextContent("interface Ethernet1/1");
    expect(within(tab).getByRole("button", { name: "Interfaces (2)" })).toBeInTheDocument();
    expect(within(tab).getByRole("button", { name: "Access lists (0)" })).toBeInTheDocument();
    expect(within(tab).getByRole("combobox", { name: "Version" })).toBeInTheDocument();

    fireEvent.click(within(tab).getByRole("button", { name: "Routes (1)" }));
    fireEvent.change(within(tab).getByRole("textbox", { name: "Search the text" }), { target: { value: "198.51" } });
    await vi.waitFor(() => expect(calls).toContain(
      "GET /api/v2/generic-devices/dev-1/configuration/text?version=v-2&section=routes&filter=198.51&offset=0&limit=500"));

    await vi.waitFor(() => expect(within(tab).getByRole("button", { name: "Compare" })).toBeEnabled());
    fireEvent.click(within(tab).getByRole("button", { name: "Compare" }));
    expect(await within(tab).findByTestId("switch-configuration-compared")).toHaveTextContent("1 lines removed, 1 lines added.");
    expect(within(tab).getByLabelText("Changed lines")).toHaveTextContent("ip route 198.51.100.0/24 192.0.2.2");
    expect(calls).toContain("GET /api/v2/generic-devices/dev-1/configuration/compare?from=v-1&to=v-2");

    await vi.waitFor(() => expect(within(tab).getByRole("button", { name: "Read configuration now" })).toBeEnabled());
    fireEvent.click(within(tab).getByRole("button", { name: "Read configuration now" }));
    expect(await screen.findByText("Configuration read started. Refresh in a moment to see the result.")).toBeInTheDocument();
    expect(calls).toContain("POST /api/v2/generic-device-reads/dev-1/configuration");
  });

  it("shows an aiview session the section names and line counts only", async () => {
    const calls = serve({ sections });
    const tab = await openConfigurationTab();

    expect(tab).toHaveTextContent("section names and line counts only");
    expect(tab).toHaveTextContent("Interfaces: 2 lines");
    expect(within(tab).queryByRole("button")).toBeNull();
    expect(calls.some((c) => c.includes("/configuration/text"))).toBe(false);
  });
});
