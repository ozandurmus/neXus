import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { CpFailoverRunDetail, CpFailoverUnit } from "../src/auth/adminApi";

// FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md: the FortiGate stepper, the execution gate and the execution switch.
// Synthetic, masked names only (FW-TANGO-04).
const api = vi.hoisted(() => ({
  getFgtExecutionSwitch: vi.fn(), setFgtExecutionSwitch: vi.fn(), resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn(),
}));
vi.mock("../src/auth/adminApi", () => api);
const { FailoverRunView, fgtRunStep, FGT_RUN_STEPS } = await import("../src/product-modules/operations/failover/FailoverRunView");
const { FgtExecutionSwitchControl, switchWord } = await import("../src/product-modules/operations/failover/FgtExecutionSwitchControl");
const { failoverExecutionDisabled } = await import("../src/product-modules/operations/failover/failoverRowModel");

afterEach(cleanup);
beforeEach(() => { for (const fn of Object.values(api)) fn.mockReset(); });

const unit = { clusterId: "c", unitId: "c", cluster_member_ref: "CLS-TANGO-04", vendor: "fortinet" as const, canApprove: true, canStart: true,
  canSchedule: false, masked: true, executionOffered: true, members: [{ device_id: "d1", hostname: "FW-TANGO-04", ha_role: "PRIMARY" }] } as CpFailoverUnit;
const run = (over: Partial<CpFailoverRunDetail> = {}): CpFailoverRunDetail => ({ runId: "run-opaque", approvalId: "a", scheduledFor: "2026-12-02T18:00:00Z",
  state: "PRECHECK", step: "PRECHECK", outcome: null, failedCheck: null, message: null, steps: [], checks: [], mutationPossible: false, ...over });

it("FortiGate execution is offered only when the server says so for the unit; Cisco ASA never", () => {
  expect(failoverExecutionDisabled("fortinet")).toBe(true);
  expect(failoverExecutionDisabled("fortinet", false)).toBe(true);
  expect(failoverExecutionDisabled("fortinet", true)).toBe(false);
  expect(failoverExecutionDisabled("cisco_asa", true)).toBe(true);
  expect(failoverExecutionDisabled("palo_alto")).toBe(false);
});

it("the FortiGate stepper is PRECHECK -> FAILOVER -> CONFIRM -> POSTCHECK and follows the worker's state and step", () => {
  expect([...FGT_RUN_STEPS]).toEqual(["Pre-checks", "Fail over", "Confirm new roles", "Post-checks"]);
  expect(fgtRunStep("PRECHECK", "PRECHECK")).toBe(0);
  expect(fgtRunStep("FAILING_OVER", "FAILING_OVER")).toBe(1);
  expect(fgtRunStep("FAILING_OVER", "CONFIRMING")).toBe(2);
  expect(fgtRunStep("SWITCHED", "SWITCHED")).toBe(3);
  expect(fgtRunStep("POSTCHECK", "POSTCHECK")).toBe(3);
  expect(fgtRunStep("DONE", "DONE")).toBe(4);
  expect(fgtRunStep("STOPPED", "CONFIRMING")).toBe(2);
});

it("a confirming FortiGate run shows four steps, no return step, and says what it waits for", () => {
  const { container } = render(<FailoverRunView unit={unit} run={run({ state: "FAILING_OVER", step: "CONFIRMING", mutationPossible: true })} />);
  for (const step of FGT_RUN_STEPS) expect(screen.getAllByText(step).length).toBeGreaterThan(0);
  expect(screen.queryByText("Return")).toBeNull();
  expect(screen.queryByText("Final checks")).toBeNull();
  expect(container.querySelector("[data-run-steps='fortigate']")).not.toBeNull();
  expect(screen.getByRole("status")).toHaveTextContent("waiting for the former secondary to become primary");
});

it("a send that was not confirmed reads as action needed, never as success, with the reason in words", () => {
  render(<FailoverRunView unit={unit} run={run({ state: "STOPPED", step: "CONFIRMING", outcome: "OUTCOME_UNKNOWN", message: "SENT_NOT_CONFIRMED",
    mutationPossible: true, incidentRef: "incident-opaque" })} />);
  expect(screen.getByRole("status")).toHaveTextContent("Stopped after the switch - action needed");
  expect(screen.getByText(/the new roles were not confirmed in time/)).toBeInTheDocument();
  expect(screen.queryByText("Failover verified")).toBeNull();
});

it("a refused pre-check says nothing was sent", () => {
  render(<FailoverRunView unit={unit} run={run({ state: "STOPPED", step: "PRECHECK", outcome: "FAILED_PRECHECK", message: "OVERRIDE_ENABLED",
    failedCheck: "Switch preconditions", mutationPossible: false })} />);
  expect(screen.getByRole("status")).toHaveTextContent("Stopped before anything was sent");
});

it("a switch that was turned off before the send says why, and that the switch command was not sent", () => {
  render(<FailoverRunView unit={unit} run={run({ state: "STOPPED", step: "FAILOVER", outcome: "FAILED", message: "MUTATION_DISABLED_BEFORE_SEND", mutationPossible: false })} />);
  expect(screen.getByText(/Reason:/)).toHaveTextContent("Failover was switched off just before the switch command; the switch command was not sent");
  expect(screen.getByText(/Reason:/)).toHaveTextContent("MUTATION_DISABLED_BEFORE_SEND");
});

it("the switch shows its state and age; an unreadable switch is unknown, never off", async () => {
  api.getFgtExecutionSwitch.mockRejectedValueOnce({ status: 500 });
  const { unmount } = render(<FgtExecutionSwitchControl onChanged={() => {}} />);
  await waitFor(() => expect(screen.getByText(/the setting could not be read/)).toBeInTheDocument());
  expect(screen.getByText("Unknown")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Turn/ })).toBeNull();
  unmount();
  expect(switchWord(undefined)).toBe("Unknown");
  api.getFgtExecutionSwitch.mockResolvedValueOnce({ state: "OFF", updatedAt: "2026-12-02T06:45:00Z", executionOffered: false, canChange: false });
  render(<FgtExecutionSwitchControl onChanged={() => {}} />);
  await waitFor(() => expect(screen.getByText("Off")).toBeInTheDocument());
  expect(screen.getByText(/setting changed/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Turn/ })).toBeNull();
});

it("a security admin turns it on with a reason of at least eight characters; the units are reloaded", async () => {
  const onChanged = vi.fn();
  api.getFgtExecutionSwitch.mockResolvedValue({ state: "OFF", updatedAt: null, executionOffered: false, canChange: true });
  api.setFgtExecutionSwitch.mockResolvedValue({ state: "ON", updatedAt: "2026-12-02T17:00:00Z", executionOffered: true });
  render(<FgtExecutionSwitchControl onChanged={onChanged} />);
  fireEvent.click(await screen.findByRole("button", { name: "Turn on" }));
  const confirm = screen.getAllByRole("button", { name: "Turn on" }).at(-1)!;
  fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "short" } });
  expect(confirm).toBeDisabled();
  fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "FortiGate pilot 2026-12-02" } });
  expect(confirm).toBeEnabled();
  fireEvent.click(confirm);
  await waitFor(() => expect(api.setFgtExecutionSwitch).toHaveBeenCalledWith(true, "FortiGate pilot 2026-12-02"));
  await waitFor(() => expect(onChanged).toHaveBeenCalled());
  expect(await screen.findByText("On")).toBeInTheDocument();
});
