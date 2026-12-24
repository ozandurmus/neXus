import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { GenericDevicesPanel } from "../src/product-modules/operations/GenericDevicesPanel";
import { m3Theme } from "../src/theme/m3Theme";

const row = (n: number, over: Record<string, unknown> = {}) => ({
  device_id: `dev-${n}`, name: `SW-TANGO-0${n}`, vendor: "cisco_nxos", disabled: false, connection_state: "REACHABLE",
  last_check_result: "REACHABLE", last_checked_at: new Date(Date.now() - 5 * 60_000).toISOString(), state_changed_at: null,
  check_requested: false, last_successful_read_at: null, ...over,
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
});
