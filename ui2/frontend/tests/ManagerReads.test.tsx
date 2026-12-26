import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ManagerReadsDeviceControl, ManagerReadsFleetControl, ManagerReadsNotice } from "../src/shared-domain/ManagerReads";
import { SessionContext } from "../src/ui-kit/gateContext";

const api = vi.hoisted(() => ({ get: vi.fn(), pause: vi.fn(), resume: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ getManagerReads: api.get, pauseManagerReads: api.pause, resumeManagerReads: api.resume }));

const PAUSED = {
  device_id: "mgr-1", vendor_hint: "check_point", hostname: "FW-TANGO-04", paused_at: "2026-12-25T23:01:00Z",
  paused_by: "SN-0000000001", reason: "policy clone in progress", reminder: false,
};
const state = (paused: unknown[], total = 2) => ({ managers_total: total, paused });

function show(node: React.ReactNode, permissions: readonly string[] = ["Devices", "Operations"]) {
  return render(<SessionContext.Provider value={{ displayName: "tester", roleTokens: [], permissions, onSignOut: () => {} }}>{node}</SessionContext.Provider>);
}

describe("manager reads: paused or running", () => {
  beforeEach(() => {
    api.get.mockResolvedValue(state([]));
    api.pause.mockResolvedValue({ paused: 1, already_paused: 0, cancelled_jobs: 0 });
    api.resume.mockResolvedValue({ resumed: 1, not_paused: 0 });
  });
  afterEach(() => { cleanup(); vi.clearAllMocks(); });

  it("pauses one manager with a reason, cancelling running jobs unless unticked", async () => {
    show(<ManagerReadsDeviceControl deviceId="mgr-1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Pause reads of this manager" }));
    const confirm = screen.getByRole("button", { name: "Pause reads" });
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByRole("textbox", { name: "Reason" }), { target: { value: "clone" } });
    expect(screen.getByRole("checkbox", { name: "Cancel running jobs on the manager too" })).toBeChecked();
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    await waitFor(() => expect(api.pause).toHaveBeenCalledWith({ device_id: "mgr-1" }, "clone", true));
    await waitFor(() => expect(api.get).toHaveBeenCalledTimes(2));
  });

  it("keeps running jobs when the box is unticked", async () => {
    show(<ManagerReadsDeviceControl deviceId="mgr-1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Pause reads of this manager" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Reason" }), { target: { value: "policy clone" } });
    fireEvent.click(screen.getByRole("checkbox", { name: "Cancel running jobs on the manager too" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Pause reads" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Pause reads" }));
    await waitFor(() => expect(api.pause).toHaveBeenCalledWith({ device_id: "mgr-1" }, "policy clone", false));
  });

  it("shows since when, by whom and why, and resumes", async () => {
    api.get.mockResolvedValue(state([PAUSED]));
    show(<ManagerReadsDeviceControl deviceId="mgr-1" />);
    expect(await screen.findByText(/^Reads paused since .* by Masked actor$/)).toBeInTheDocument();
    expect(screen.getByText("Reason: policy clone in progress")).toBeInTheDocument();
    expect(screen.queryByTestId("manager-reads-reminder")).toBeNull();
    await waitFor(() => expect(screen.getByRole("button", { name: "Resume reads" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Resume reads" }));
    await waitFor(() => expect(api.resume).toHaveBeenCalledWith({ device_id: "mgr-1" }));
  });

  it("adds the reminder line after 24 hours, and shows a viewer the state without a button", async () => {
    api.get.mockResolvedValue(state([{ ...PAUSED, reminder: true }]));
    show(<ManagerReadsDeviceControl deviceId="mgr-1" />, ["Devices"]);
    expect(await screen.findByTestId("manager-reads-reminder")).toHaveTextContent("more than 24 hours");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("says UNKNOWN when the state cannot be read, never running", async () => {
    api.get.mockRejectedValue({ status: 500, body: {} });
    show(<ManagerReadsDeviceControl deviceId="mgr-1" />);
    expect(await screen.findByTestId("manager-reads-unknown")).toHaveTextContent("UNKNOWN");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("pauses and resumes all managers from the list", async () => {
    api.get.mockResolvedValue(state([PAUSED]));
    show(<ManagerReadsFleetControl present actions />);
    expect(await screen.findByText(/Reads paused on 1 of 2 managers/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Pause all managers" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Reason" }), { target: { value: "stop everything" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Pause reads" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Pause reads" }));
    await waitFor(() => expect(api.pause).toHaveBeenCalledWith({ all: true }, "stop everything", true));
    fireEvent.click(await screen.findByRole("button", { name: "Resume all managers" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Resume reads" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Resume reads" }));
    await waitFor(() => expect(api.resume).toHaveBeenCalledWith({ all: true }));
  });

  it("names the paused ones without actions where the list is not showing managers", async () => {
    api.get.mockResolvedValue(state([PAUSED]));
    show(<ManagerReadsFleetControl present actions={false} />);
    expect(await screen.findByText(/FW-TANGO-04: Reads paused since/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("asks nothing on a list without a management server", () => {
    show(<ManagerReadsFleetControl present={false} actions />);
    expect(api.get).not.toHaveBeenCalled();
  });

  it("caps the Health and policy notice and says how many more", async () => {
    api.get.mockResolvedValue(state(Array.from({ length: 7 }, (_, i) => ({ ...PAUSED, device_id: `mgr-${i}` })), 7));
    show(<ManagerReadsNotice />);
    expect(await screen.findByText("+2 more paused managers")).toBeInTheDocument();
  });

  it("says nothing on Health and the policy list while every manager is running", async () => {
    const { container } = show(<ManagerReadsNotice />);
    await waitFor(() => expect(api.get).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
