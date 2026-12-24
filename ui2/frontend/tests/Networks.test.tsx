import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({ getNetworks: vi.fn(), assignNetworks: vi.fn(), decideNetworkLabels: vi.fn() }));
vi.mock("../src/modules/platform-shared/ipamApi", () => ({ ...api, NETWORK_EMPTY: "~empty" }));

import { NetworksSection } from "../src/shared-domain/NetworksSection";

const CATALOG = {
  canManage: true,
  groups: [{ id: "g", name: "Purpose", retired: false,
    labels: [{ id: "l-db", name: "DB", seeded: true, retired: false, deviceCount: 0, policyCount: 0 }] }],
};

const row = (id: string, block: string, role: string | null) => ({
  id, block, vlan: null, description: "synthetic segment", zone: null, role, environment: "Test", state: "ACTIVE",
  conflict: false, labels: [{ labelId: "l-db", state: "SUGGESTED", reason: "NETWORK_ROLE" }], view: "default", source: "CSV",
  importedAt: "2026-12-23T10:00:00Z", missingSince: null, conflicts: [], ipam: { zone: "192.0.2.0", role }, assigned: {},
});

const answer = (masked: boolean) => ({
  total: 240, page: 0, size: 100, canManage: !masked, masked, lastImportAt: "2026-12-23T10:00:00Z",
  rows: masked
    ? [{ id: "n1", zone: null, role: "Other", environment: "Test", state: "ACTIVE", conflict: false, labels: [] }]
    : [row("n1", "192.0.2.0/25", "Db"), row("n2", "192.0.2.128/25", null)],
  values: {
    zone: [{ value: null, count: 240 }],
    role: [{ value: null, count: 40 }, { value: masked ? "Other" : "Db", count: 200 }],
    environment: [{ value: "Test", count: 240 }],
    state: [{ value: "ACTIVE", count: 240 }],
  },
  counts: { all: 240, needsDecision: { zone: 240, role: 40, environment: 0 }, conflicts: 0, missing: 0 },
});

const run = async (work: () => Promise<unknown>) => { await work(); return true; };

beforeEach(() => {
  Object.values(api).forEach((mock) => mock.mockReset());
  api.getNetworks.mockResolvedValue(answer(false));
  api.assignNetworks.mockResolvedValue({ networks: 240, warnings: [] });
});
afterEach(cleanup);

describe("the Networks tab", () => {
  it("shows an empty cell for a value nobody gave and keeps the IPAM value in the row detail", async () => {
    render(<NetworksSection catalog={CATALOG} busy={false} run={run} />);

    expect(await screen.findByRole("button", { name: "Details of 192.0.2.0/25" })).toBeInTheDocument();
    expect(screen.getAllByTestId("network-zone")[0]).toBeEmptyDOMElement();
    expect(screen.getAllByTestId("network-role")[1]).toBeEmptyDOMElement();
    expect(screen.getByTestId("network-counts")).toHaveTextContent("240 networks · 240 match the filter");

    fireEvent.click(screen.getByRole("button", { name: "Details of 192.0.2.0/25" }));
    expect(await screen.findByRole("dialog")).toHaveTextContent("IPAM zone192.0.2.0");
  });

  it("assigns to every row of the filter only after showing the exact count", async () => {
    render(<NetworksSection catalog={CATALOG} busy={false} run={run} />);

    fireEvent.click(await screen.findByRole("button", { name: "Select all 240 matching the filter" }));
    fireEvent.change(screen.getByRole("combobox", { name: "Value" }), { target: { value: "Dmz" } });
    const assign = screen.getByRole("button", { name: "Assign" });
    await waitFor(() => expect(assign).toBeEnabled());
    fireEvent.click(assign);
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("Zone “Dmz” is set on 240 networks");
    expect(api.assignNetworks).not.toHaveBeenCalled();

    const confirm = within(dialog).getByRole("button", { name: "Confirm" });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(api.assignNetworks).toHaveBeenCalledWith({ filter: {} }, "zone", "Dmz", 240));
  });

  it("asks the server for a filtered list, empty included", async () => {
    render(<NetworksSection catalog={CATALOG} busy={false} run={run} />);
    await screen.findByRole("button", { name: "Details of 192.0.2.0/25" });

    fireEvent.click(screen.getByRole("button", { name: "Description empty" }));

    await waitFor(() => expect(api.getNetworks).toHaveBeenLastCalledWith({ description: "~empty" }, 0, 100));
  });

  it("has no block, VLAN, description or change control in a masked answer", async () => {
    api.getNetworks.mockResolvedValue(answer(true));
    render(<NetworksSection catalog={CATALOG} busy={false} run={run} />);

    expect(await screen.findByTestId("network-row")).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Block" })).toBeNull();
    expect(screen.queryByRole("columnheader", { name: "Description" })).toBeNull();
    expect(screen.queryByRole("textbox", { name: "Block" })).toBeNull();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("button", { name: "Assign" })).toBeNull();
  });
});
