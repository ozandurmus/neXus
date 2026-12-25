import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { GenericDevicesPanel } from "../src/product-modules/operations/GenericDevicesPanel";
import { m3Theme } from "../src/theme/m3Theme";

const row = (n: number, over: Record<string, unknown> = {}) => ({
  device_id: `dev-${n}`, name: `SW-TANGO-0${n}`, vendor: "cisco_nxos", disabled: false, connection_state: "REACHABLE",
  last_check_result: "REACHABLE", last_checked_at: new Date(Date.now() - 5 * 60_000).toISOString(), state_changed_at: null,
  check_requested: false, last_successful_read_at: null, enrollment_state: "DRAFT", read_supported: false,
  identity_warning: false, last_job: null, read: null, ...over,
});

afterEach(() => vi.unstubAllGlobals());

describe("Generic Devices", () => {
  it("shows the state, the last check with its age and 'never read', never UNKNOWN or a failure as reachable, and asks for a check", async () => {
    const devices = [
      row(1),
      row(2, { vendor: "cisco_apic", connection_state: "NOT_REACHABLE", last_check_result: "CERTIFICATE_CHANGED" }),
      row(3, { vendor: "f5_bigip", connection_state: "UNKNOWN", last_check_result: null, last_checked_at: null }),
      row(4, { vendor: "citrix_adc", last_check_result: "TIMEOUT" }),
    ];
    const posted: string[] = [];
    vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        posted.push(url);
        return Promise.resolve(new Response(JSON.stringify({ outcome: "REQUESTED" }), { status: 202 }));
      }
      return Promise.resolve(new Response(JSON.stringify({ devices, total: 4, check_interval_minutes: 60 }), { status: 200 }));
    }));
    render(<ThemeProvider theme={m3Theme}><GenericDevicesPanel /></ThemeProvider>);

    const first = await screen.findByTestId("generic-row-dev-1");
    expect(within(first).getByText("Cisco Nexus switch")).toBeInTheDocument();
    expect(within(first).getByText("reachable · 5 min ago")).toBeInTheDocument();
    expect(within(first).getByText("never read")).toBeInTheDocument();
    expect(within(screen.getByTestId("generic-row-dev-2")).getByText("not reachable")).toBeInTheDocument();
    expect(within(screen.getByTestId("generic-row-dev-2")).getByText("certificate changed · 5 min ago")).toBeInTheDocument();
    const never = screen.getByTestId("generic-row-dev-3");
    expect(within(never).getByText("UNKNOWN")).toBeInTheDocument();
    expect(within(never).getByText("never checked")).toBeInTheDocument();
    expect(within(never).queryByText("reachable")).toBeNull();
    expect(within(screen.getByTestId("generic-row-dev-4")).getByText("last check failed")).toBeInTheDocument();
    expect(screen.getByTestId("generic-count")).toHaveTextContent("4 generic devices");

    await waitFor(() => expect(within(first).getByRole("button", { name: "Check now" })).toBeEnabled());
    fireEvent.click(within(first).getByRole("button", { name: "Check now" }));
    expect(await screen.findByText("Check requested. Refresh in a moment to see the result.")).toBeInTheDocument();
    expect(posted).toEqual(["/api/v2/generic-device-checks/dev-1"]);
  });

  it("shows an APIC with its class counts and why a class was not read, and never calls its fabric identity known", async () => {
    const ago = new Date(Date.now() - 3 * 3_600_000).toISOString();
    const devices = [row(1, {
      vendor: "cisco_apic", name: "FAB-TANGO-01", enrollment_state: "ENROLLED", read_supported: true,
      last_job: { kind: "read", state: "COMPLETED", reason: "APIC_READ_PARTIAL" },
      read: {
        state: "PARTIAL", finished_at: ago,
        rows: [{ row: "A1", outcome: "OK", reason: null }, { row: "A7", outcome: "NOT_READ", reason: "HTTP_ERROR" },
          { row: "A13", outcome: "NOT_READ", reason: "TRUNCATED" }],
        classes: [{ row: "A1", items: 4, skipped: 0, read_at: ago }],
      },
    })];
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(
      new Response(JSON.stringify({ devices, total: 1, check_interval_minutes: 60 }), { status: 200 }))));
    render(<ThemeProvider theme={m3Theme}><GenericDevicesPanel /></ThemeProvider>);

    const apic = await screen.findByTestId("generic-row-dev-1");
    expect(within(apic).getByText("confirmed, fabric identity UNKNOWN")).toBeInTheDocument();
    expect(within(apic).getByText("VRFs: 4")).toBeInTheDocument();
    expect(within(apic).getByText("static routes: not read (request refused)")).toBeInTheDocument();
    expect(within(apic).getByText("redirect policies: not read (truncated)")).toBeInTheDocument();
    expect(within(apic).getByText(/never read/)).toHaveTextContent("never read (partial)");
    expect(within(apic).getByRole("button", { name: "Read now" })).toBeInTheDocument();
  });

  it("names a NetScaler's requests as its own, keeps 'no objects returned' apart from zero and its identity UNKNOWN", async () => {
    const ago = new Date(Date.now() - 3 * 3_600_000).toISOString();
    const devices = [row(1, {
      vendor: "citrix_adc", name: "LB-TANGO-01", enrollment_state: "ENROLLED", read_supported: true,
      read: {
        state: "PARTIAL", finished_at: ago,
        rows: [{ row: "N7", outcome: "OK", reason: null }, { row: "N9", outcome: "NOT_READ", reason: "NO_OBJECTS_RETURNED" },
          { row: "N11a", outcome: "NOT_READ", reason: "HTTP_ERROR" }],
        classes: [{ row: "N7", items: 5, skipped: 0, read_at: ago }],
      },
    })];
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(
      new Response(JSON.stringify({ devices, total: 1, check_interval_minutes: 60 }), { status: 200 }))));
    render(<ThemeProvider theme={m3Theme}><GenericDevicesPanel /></ThemeProvider>);

    const unit = await screen.findByTestId("generic-row-dev-1");
    expect(within(unit).getByText("confirmed, unit identity UNKNOWN")).toBeInTheDocument();
    expect(within(unit).getByText("routes: 5")).toBeInTheDocument();
    expect(within(unit).getByText("load balancing virtual servers: not read (no objects returned, not confirmed empty)"))
      .toBeInTheDocument();
    expect(within(unit).getByText("service group bindings: not read (request refused)")).toBeInTheDocument();
    expect(within(unit).queryByText(/HSRP|: 0/)).toBeNull();
  });

  it("confirms a draft switch, reads an enrolled one, warns on a changed identity and never shows an unread class as zero", async () => {
    const ago = new Date(Date.now() - 2 * 3_600_000).toISOString();
    const devices = [
      row(1, { read_supported: true, last_job: { kind: "confirm", state: "FAILED", reason: "CHASSIS_SERIAL_NOT_READ" } }),
      row(2, {
        read_supported: true, enrollment_state: "ENROLLED", identity_warning: true, last_successful_read_at: ago,
        read: {
          state: "PARTIAL", finished_at: ago,
          rows: [{ row: "N4", outcome: "OK", reason: null }, { row: "N5", outcome: "NOT_READ", reason: "COMMAND_REFUSED" },
            { row: "N6", outcome: "NOT_READ", reason: "TIMED_OUT" }],
          classes: [{ row: "N4", items: 3, skipped: 1, read_at: ago }, { row: "N6", items: 40, skipped: 0, read_at: ago }],
        },
      }),
    ];
    const posted: string[] = [];
    vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        posted.push(url);
        return Promise.resolve(new Response(JSON.stringify({ outcome: "READ_REQUESTED", job_id: "job-1" }), { status: 202 }));
      }
      return Promise.resolve(new Response(JSON.stringify({ devices, total: 2, check_interval_minutes: 60 }), { status: 200 }));
    }));
    render(<ThemeProvider theme={m3Theme}><GenericDevicesPanel /></ThemeProvider>);

    const draft = await screen.findByTestId("generic-row-dev-1");
    expect(within(draft).getByRole("button", { name: "Confirm identity" })).toBeInTheDocument();
    expect(within(draft).getByText(/the chassis serial could not be read/)).toBeInTheDocument();
    const enrolled = screen.getByTestId("generic-row-dev-2");
    expect(within(enrolled).getByText("identity changed")).toBeInTheDocument();
    expect(within(enrolled).getByText("VRFs: 3, 1 not readable")).toBeInTheDocument();
    expect(within(enrolled).getByText("interfaces: not read (command refused)")).toBeInTheDocument();
    expect(within(enrolled).getByText("route prefixes: 40, read 2 h ago, not read this run")).toBeInTheDocument();
    expect(within(enrolled).queryByText(/: 0/)).toBeNull();

    fireEvent.click(within(enrolled).getByRole("button", { name: "Read now" }));
    expect(await screen.findByText("Read started. Refresh in a moment to see the result.")).toBeInTheDocument();
    expect(posted).toEqual(["/api/v2/generic-device-reads/dev-2"]);
  });
});
