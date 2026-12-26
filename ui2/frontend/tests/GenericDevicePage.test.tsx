import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { GenericDevicesTab } from "../src/product-modules/operations/GenericDevicesTab";
import { genericTableCsv } from "../src/shared-domain/GenericDeviceTables";
import { m3Theme } from "../src/theme/m3Theme";

const AT = new Date(Date.now() - 2 * 3_600_000).toISOString();

const device = (vendor: string, over: Record<string, unknown> = {}) => ({
  device_id: "dev-1", name: "FW-TANGO-04", vendor, disabled: false, connection_state: "REACHABLE",
  last_check_result: "REACHABLE", last_checked_at: AT, state_changed_at: null, check_requested: false,
  last_successful_read_at: AT, enrollment_state: "ENROLLED", read_supported: false, identity_warning: false, last_job: null,
  model: null, software_version: null, ...over,
});

const columns = (...labels: ReadonlyArray<readonly [string, string]>) => labels.map(([key, label]) => ({ key, label }));

const table = (key: string, title: string, cols: ReadonlyArray<{ key: string; label: string }>,
  rows: ReadonlyArray<Record<string, unknown>>, over: Record<string, unknown> = {}) => ({
  key, title, state: "READ", read_at: AT, skipped: 0, note: null, columns: cols, child_columns: [], total: rows.length,
  matched: rows.length, offset: 0, rows, ...over,
});

const notRead = (key: string, title: string, note: string) => ({
  key, title, state: "NOT_READ", read_at: null, skipped: 0, note, columns: [], child_columns: [], total: null, matched: null,
  offset: 0, rows: [],
});

/** Answers the list and the one device; records every request. */
function serve(detail: Record<string, unknown>, filtered?: Record<string, unknown>) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    calls.push(`${init?.method ?? "GET"} ${url}`);
    if (init?.method === "POST") {
      return Promise.resolve(new Response(JSON.stringify({ outcome: "READ_REQUESTED", job_id: "job-1" }), { status: 202 }));
    }
    let body: unknown = detail;
    if (url === "/api/v2/generic-devices") {
      body = { devices: [{ ...(detail.device as object), read: null }], total: 1, check_interval_minutes: 60 };
    } else if (url.includes("?") && filtered) {
      body = { ...detail, tables: [filtered] };
    }
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
  }));
  return calls;
}

function open(at = "?tab=generic-devices&generic_device=dev-1") {
  window.history.replaceState(null, "", at);
  return render(<ThemeProvider theme={m3Theme}><GenericDevicesTab /></ThemeProvider>);
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("Generic Device page", () => {
  it("opens a switch from the list at its own address, shows its facts, says what was not read and reads on request", async () => {
    const routes = table("routes", "Routes", columns(["destination", "Destination"], ["next_hop", "Next hop"]),
      [{ destination: "198.51.100.0/24", next_hop: "192.0.2.129" }], { total: 20000, matched: 20000 });
    const calls = serve({
      device: device("cisco_nxos", { read_supported: true, model: "SYNTH-N9K", software_version: "10.3(1)" }),
      last_read: { state: "PARTIAL", finished_at: AT, could_not_read: [{ part: "HSRP groups", reason: "timed out" }] },
      limit: 50,
      tables: [
        table("vrfs", "VRFs", columns(["name", "VRF"], ["state", "State"]), [{ name: "VRF-TANGO", state: "up" }]),
        routes,
        notRead("hsrp", "HSRP groups", "Not read: timed out."),
        table("features", "Features that are on", columns(["feature", "Feature"]), []),
      ],
    }, { ...routes, matched: 1 });
    open("?tab=generic-devices");

    fireEvent.click(await screen.findByRole("button", { name: "FW-TANGO-04" }));
    expect(window.location.search).toContain("generic_device=dev-1");
    expect(await screen.findByTestId("generic-device-facts")).toHaveTextContent("Cisco Nexus switch · model SYNTH-N9K · version 10.3(1)");
    expect(screen.getByTestId("generic-last-read")).toHaveTextContent("Could not read: HSRP groups (timed out).");
    expect(within(screen.getByTestId("generic-table-vrfs")).getByText("VRF-TANGO")).toBeInTheDocument();
    expect(screen.getByTestId("generic-table-vrfs")).toHaveTextContent("read ");
    expect(screen.getByTestId("generic-table-vrfs")).toHaveTextContent("1 row");

    const hsrp = screen.getByTestId("generic-table-hsrp");
    expect(within(hsrp).getByText("not read")).toBeInTheDocument();
    expect(within(hsrp).queryByRole("table")).toBeNull();
    expect(within(screen.getByTestId("generic-table-features")).getByText("Read: the device reported none.")).toBeInTheDocument();

    const section = screen.getByTestId("generic-table-routes");
    expect(section).toHaveTextContent("20000 rows");
    fireEvent.change(within(section).getByRole("textbox", { name: "Filter Routes" }), { target: { value: "198.51" } });
    expect(await within(section).findByText(/1 match the filter/)).toBeInTheDocument();
    expect(calls).toContain("GET /api/v2/generic-devices/dev-1?table=routes&filter=198.51&offset=0&limit=50");

    fireEvent.click(screen.getByRole("button", { name: "Read now" }));
    expect(await screen.findByText("Read started. Refresh in a moment to see the result.")).toBeInTheDocument();
    expect(calls).toContain("POST /api/v2/generic-device-reads/dev-1");

    fireEvent.click(screen.getByRole("button", { name: "All generic devices" }));
    expect(await screen.findByRole("table", { name: "Generic devices" })).toBeInTheDocument();
    expect(window.location.search).not.toContain("generic_device");
  });

  it("says HSRP is not in use on a switch that has it disabled", async () => {
    serve({
      device: device("cisco_nxos"), last_read: null, limit: 50,
      tables: [table("hsrp", "HSRP groups", columns(["group", "Group"]), [],
        { state: "NOT_APPLICABLE", note: "HSRP is not in use on this switch.", total: null, matched: null })],
    });
    open();

    const hsrp = await screen.findByTestId("generic-table-hsrp");
    expect(hsrp).toHaveTextContent("HSRP is not in use on this switch. (read ");
    expect(within(hsrp).queryByRole("table")).toBeNull();
    expect(within(hsrp).queryByText("not read")).toBeNull();
  });

  it("shows an APIC's contracts with their protocol and ports, and no read button while there is no read", async () => {
    serve({
      device: device("cisco_apic"), last_read: null, limit: 50,
      tables: [
        table("contracts", "Contracts and their filters",
          columns(["name", "Contract"], ["protocol", "Protocol"], ["destination_ports", "Destination ports"]),
          [{ name: "CTR-0A1B2C", protocol: "tcp", destination_ports: "443" }]),
        notRead("redirects", "Redirects", "Not read: redirect policies (http error)."),
      ],
    });
    open();

    const contracts = await screen.findByTestId("generic-table-contracts");
    expect(within(contracts).getByText("CTR-0A1B2C")).toBeInTheDocument();
    expect(within(contracts).getByText("443")).toBeInTheDocument();
    expect(screen.getByTestId("generic-table-redirects")).toHaveTextContent("Not read: redirect policies (http error).");
    expect(screen.getByTestId("generic-device-facts")).toHaveTextContent("model not read · version not read");
    expect(screen.getByText("Last read: never read.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Read now" })).toBeNull();
    expect(screen.getByText("No read is available for this kind yet")).toBeInTheDocument();
  });

  it("opens a NetScaler virtual server to its real servers", async () => {
    const servers = table("virtual_servers", "Virtual servers", columns(["name", "Virtual server"], ["address", "Address"]),
      [{
        name: "VS-0A1B2C", address: "198.51.100.20", children_note: null,
        children: [{ pool: "POOL-1", address: "203.0.113.30", port: "8443" }],
      }],
      { child_columns: columns(["pool", "Pool or service"], ["address", "Real server"], ["port", "Port"]) });
    serve({ device: device("citrix_adc"), last_read: null, limit: 50, tables: [servers] });
    open();

    const section = await screen.findByTestId("generic-table-virtual_servers");
    expect(within(section).queryByText("203.0.113.30")).toBeNull();
    fireEvent.click(within(section).getByRole("button", { name: "Show 1" }));
    expect(within(section).getByText("203.0.113.30")).toBeInTheDocument();
    expect(within(section).getByText("8443")).toBeInTheDocument();

    expect(genericTableCsv(servers as never)).toBe(
      "Virtual server,Address,Pool or service,Real server,Port\r\nVS-0A1B2C,198.51.100.20,POOL-1,203.0.113.30,8443\r\n");
  });

  it("offers the confirm of a draft F5, and reads an enrolled one by hand with its identity unknown", async () => {
    serve({
      device: device("f5_bigip", { enrollment_state: "DRAFT", read_supported: true, last_successful_read_at: null }),
      last_read: null, limit: 50, tables: [],
    });
    open();
    expect(await screen.findByRole("button", { name: "Confirm identity" })).toBeEnabled();
    expect(screen.getByText("identity not confirmed")).toBeInTheDocument();
    expect(screen.queryByTestId("generic-schedule")).toBeNull();
    cleanup();

    serve({
      device: device("f5_bigip", { enrollment_state: "ENROLLED", read_supported: true, last_successful_read_at: null }),
      last_read: null, limit: 50, tables: [],
    });
    open();
    expect(await screen.findByText("confirmed, unit identity UNKNOWN")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm identity" })).toBeNull();
    // Read by hand only: the button is there and no schedule line.
    expect(screen.getByRole("button", { name: "Read now" })).toBeEnabled();
    expect(screen.queryByTestId("generic-schedule")).toBeNull();
  });

  it("shows every F5 part as not read", async () => {
    serve({
      device: device("f5_bigip", { last_successful_read_at: null }), last_read: null, limit: 50,
      tables: [
        notRead("virtual_servers", "Virtual servers", "Not read: there is no F5 read yet."),
        notRead("routes", "Routes", "Not read: there is no F5 read yet."),
      ],
    });
    open();

    await screen.findByTestId("generic-table-virtual_servers");
    expect(screen.getAllByText("not read")).toHaveLength(2);
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("says an F5 login is held, how it is cleared and why the last read failed", async () => {
    serve({
      device: device("f5_bigip", { read_supported: true, login_held: true }),
      last_read: { state: "FAILED", finished_at: AT, could_not_read: [], failure_code: "AUTH_FAILED" },
      hold: { code: "F5_CREDENTIAL_HOLD", reason: "A login was refused.", how_cleared: "A security administrator reads one unit." },
      limit: 50, tables: [],
    });
    open();

    expect(await screen.findByTestId("generic-hold"))
      .toHaveTextContent("F5_CREDENTIAL_HOLD: A login was refused. A security administrator reads one unit.");
    expect(screen.getByTestId("generic-last-read")).toHaveTextContent("Reason: AUTH_FAILED (login failed).");
  });
});
