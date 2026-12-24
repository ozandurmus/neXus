import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  getApprovedLabels: vi.fn(), getLabelCatalog: vi.fn(), getLabelTargets: vi.fn(), suggestLabels: vi.fn(), decideLabels: vi.fn(),
  retireLabel: vi.fn(), retireLabelGroup: vi.fn(), createLabel: vi.fn(), createLabelGroup: vi.fn(), renameLabelGroup: vi.fn(),
  updateLabel: vi.fn(), reorderLabelGroups: vi.fn(), reorderLabels: vi.fn(), restoreLabel: vi.fn(), restoreLabelGroup: vi.fn(),
  suggestLabelsFromNetworks: vi.fn(),
}));
vi.mock("../src/modules/platform-shared/labelsApi", () => api);

import { LabelsPage } from "../src/shared-domain/LabelsPage";
import { LabelFilter } from "../src/shared-domain/LabelFilter";
import { matchesLabelFilter, parseLabelFilter, unknownFilterValues } from "../src/shared-domain/labelModel";

const GROUPS = [
  { id: "g-purpose", name: "Purpose", labels: [{ id: "l-app", name: "App" }, { id: "l-db", name: "DB" }] },
  { id: "g-env", name: "Environment", labels: [{ id: "l-prod", name: "Production" }] },
];

const catalog = (canManage: boolean) => ({
  canManage,
  groups: GROUPS.map((g) => ({
    ...g, retired: false,
    labels: g.labels.map((l) => ({ ...l, seeded: true, retired: false, nameParts: [l.name.toLowerCase()], deviceCount: l.id === "l-app" ? 2 : 0, policyCount: 0 })),
  })),
});

const TARGETS = {
  devicesReadable: true,
  policiesReadable: false,
  devices: [
    { id: "d2", name: "FW-BRAVO-02", vendor: "checkpoint", cluster: null, role: "gateway", ambiguous: true, ambiguousParts: ["inter"], labels: [] },
    { id: "d1", name: "FW-TANGO-04", vendor: "checkpoint", cluster: null, role: "gateway", ambiguous: false, ambiguousParts: [],
      labels: [{ labelId: "l-app", state: "SUGGESTED", source: "NAME_SUGGESTION", reason: "DEVICE_NAME", matchedPart: "app" }] },
  ],
};

beforeEach(() => {
  window.history.replaceState(null, "", "/m/inventory/labels");
  Object.values(api).forEach((mock) => mock.mockReset().mockResolvedValue({}));
  api.getLabelTargets.mockResolvedValue(TARGETS);
});
afterEach(cleanup);

describe("the label filter rules", () => {
  it("takes any of a group's chosen labels, every group together, and 'not labelled' per group", () => {
    const match = (assigned: string[], values: string[]) => matchesLabelFilter(assigned, values, GROUPS);
    expect(match([], [])).toBe(true);
    expect(match(["l-app"], ["l-app", "l-db"])).toBe(true);
    expect(match(["l-app"], ["l-app", "l-prod"])).toBe(false);
    expect(match(["l-app", "l-prod"], ["l-app", "l-prod"])).toBe(true);
    expect(match([], ["none.g-purpose"])).toBe(true);
    expect(match(["l-prod"], ["none.g-purpose"])).toBe(true);
    expect(match(["l-db"], ["none.g-purpose"])).toBe(false);
    expect(match(["l-db"], ["none.g-purpose", "l-db"])).toBe(true);
    expect(parseLabelFilter("l-app,,l-app,none.g-env")).toEqual(["l-app", "none.g-env"]);
    expect(unknownFilterValues(["l-app", "l-gone"], GROUPS)).toEqual(["l-gone"]);
  });

  it("counts the unlabelled targets and says how many the filter hides", () => {
    render(<LabelFilter read={{ labels: { groups: GROUPS, devices: { d1: ["l-app"] }, policies: {} }, unreadable: false }}
      kind="DEVICE" ids={["d1", "d2", "d3"]} value={["l-app"]} onChange={() => {}} />);
    expect(screen.getByTestId("label-filter-counts")).toHaveTextContent("2 of 3 devices not labelled, 2 of them hidden by this filter");
  });

  it("says the labels are unknown when they could not be read", () => {
    render(<LabelFilter read={{ labels: null, unreadable: true }} kind="DEVICE" ids={["d1"]} value={["l-app"]} onChange={() => {}} />);
    expect(screen.getByTestId("label-filter-unreadable")).toHaveTextContent("the list is not filtered by label");
  });
});

describe("the Labels page", () => {
  it("shows a suggestion with what led to it and approves the selected ones at once", async () => {
    api.getLabelCatalog.mockResolvedValue(catalog(true));
    render(<LabelsPage />);

    expect(await screen.findByText("from device name “app”")).toBeInTheDocument();
    expect(api.suggestLabels).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("label-target-counts")).toHaveTextContent("2 firewalls · 2 not labelled · 1 with suggestions");
    expect(screen.getByText(/Ambiguous name \(“inter”\)/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("checkbox", { name: "Select all 2 shown" }));
    fireEvent.click(screen.getByRole("button", { name: "Approve suggestions · 1" }));

    await waitFor(() => expect(api.decideLabels).toHaveBeenCalledWith([
      { targetKind: "DEVICE", targetId: "d1", labelId: "l-app", action: "APPROVE" },
    ]));
  });

  it("shows both sources, marks a conflict, says old inventory and runs the network suggestions on request", async () => {
    api.getLabelCatalog.mockResolvedValue(catalog(true));
    const collectedAt = new Date(Date.now() - 5 * 3_600_000).toISOString();
    api.getLabelTargets.mockResolvedValue({
      ...TARGETS,
      devices: [
        { id: "d1", name: "FW-TANGO-04", vendor: "checkpoint", cluster: null, role: "gateway", ambiguous: false,
          networkInventory: { state: "FRESH", collectedAt }, conflicts: ["Purpose"],
          labels: [
            { labelId: "l-app", state: "SUGGESTED", source: "NAME_SUGGESTION", reason: "DEVICE_NAME", matchedPart: "app", conflict: true },
            { labelId: "l-db", state: "SUGGESTED", source: "NETWORK_SUGGESTION", reason: "CONNECTED_NETWORK", conflict: true,
              network: { interfaces: 2, virtualSystems: 0, values: [{ attribute: "ROLE", value: "Db" }], collectedAt, stale: false } },
          ] },
        { id: "d2", name: "FW-BRAVO-02", vendor: "checkpoint", cluster: null, role: "gateway", ambiguous: false, labels: [],
          networkInventory: { state: "MISSING", collectedAt: null }, conflicts: [] },
      ],
    });
    api.suggestLabelsFromNetworks.mockResolvedValue({ added: 1, withdrawn: 0, networkEvidence: {
      devicesFresh: 1, devicesStale: 0, devicesMissing: 1, addresses: 7, suggesting: 2, noNetwork: 1, linkNetwork: 1,
      management: 1, sync: 1, loopback: 1, linkLocal: 0, viewsDisagree: 0, noValue: 0,
    } });
    render(<LabelsPage />);

    expect(await screen.findByText("from 2 connected interfaces (role Db), inventory 5 h ago")).toBeInTheDocument();
    expect(screen.getByText("from device name “app”")).toBeInTheDocument();
    expect(screen.getAllByText("Conflict")).toHaveLength(2);
    expect(screen.getByText(/disagree in Purpose/)).toBeInTheDocument();
    expect(screen.getByText(/no inventory with interface addresses/)).toBeInTheDocument();
    expect(api.suggestLabelsFromNetworks).not.toHaveBeenCalled();

    const fromNetworks = screen.getByRole("button", { name: "Suggest from networks" });
    await waitFor(() => expect(fromNetworks).toBeEnabled());
    fireEvent.click(fromNetworks);

    expect(await screen.findByTestId("label-network-run")).toHaveTextContent("1 added, 0 withdrawn");
    expect(screen.getByTestId("label-network-run")).toHaveTextContent("7 interface addresses read");
    expect(api.decideLabels).not.toHaveBeenCalled();
  });

  it("is read only without the right to change labels", async () => {
    api.getLabelCatalog.mockResolvedValue(catalog(false));
    render(<LabelsPage />);

    expect(await screen.findByText("FW-TANGO-04")).toBeInTheDocument();
    expect(api.suggestLabels).not.toHaveBeenCalled();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
  });

  it("asks before removing a label that is in use, then removes it", async () => {
    window.history.replaceState(null, "", "/m/inventory/labels?section=groups");
    api.getLabelCatalog.mockResolvedValue(catalog(true));
    api.retireLabel.mockRejectedValueOnce({ status: 409, body: { error: "IN_USE", devices: 2, policies: 0 } });
    render(<LabelsPage />);

    fireEvent.click(await screen.findByRole("button", { name: "Remove App" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("2 firewalls or devices and 0 policies carry it");
    expect(api.retireLabel).toHaveBeenCalledWith("l-app", false);

    const remove = within(dialog).getByRole("button", { name: "Remove" });
    await waitFor(() => expect(remove).toBeEnabled());
    fireEvent.click(remove);
    await waitFor(() => expect(api.retireLabel).toHaveBeenCalledWith("l-app", true));
  });
});
