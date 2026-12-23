import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { InventoryScreen } from "../src/product-modules/inventory/InventoryScreen";
import { m3Theme } from "../src/theme/m3Theme";
// The server's own answers: DeviceQueryServiceTest fails when this file and the routes differ.
import bodies from "./fixtures/device-bodies.json";

function open(address: string) {
  window.history.replaceState(null, "", address);
  vi.stubGlobal("fetch", vi.fn().mockImplementation((url: string) => Promise.resolve(
    url === "/devices" ? new Response(JSON.stringify(bodies.list), { status: 200 })
      : url === "/devices/device-full" ? new Response(JSON.stringify(bodies.detail), { status: 200 })
        : new Response("{}", { status: 404 }))));
  render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
}

describe("a device opened by its direct address", () => {
  beforeEach(() => window.localStorage.clear());
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    window.history.replaceState(null, "", "/");
  });

  it("shows the device's tabs, with the tab ?tab= names selected", async () => {
    open("/m/inventory/devices/device-full?tab=logs");
    const tabs = await screen.findByRole("tablist", { name: "Device detail" });
    expect(within(tabs).getByRole("tab", { name: "Logs" })).toHaveAttribute("aria-selected", "true");
    expect(window.location.pathname).toBe("/m/inventory/devices/device-full");
  });

  it("shows a device whose optional facts are all missing", async () => {
    open("/m/inventory/devices/device-bare");
    await waitFor(() => expect(screen.getByRole("tablist", { name: "Device detail" })).toBeInTheDocument());
  });

  it("says so when the list does not hold the named device", async () => {
    open("/m/inventory/devices/device-gone");
    await waitFor(() => expect(screen.getByText("Device not found")).toBeInTheDocument());
    expect(screen.queryByRole("tablist", { name: "Device detail" })).toBeNull();
  });
});
