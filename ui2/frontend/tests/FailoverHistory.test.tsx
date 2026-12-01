import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { CpFailoverRun, CpFailoverUnit } from "../src/auth/adminApi";

const api = vi.hoisted(() => ({ detail: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ getCpFailoverRun: api.detail, resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn() }));
const { FailoverHistory, runOutcomeWord } = await import("../src/screens/failover/FailoverHistory");

const unit = { clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", vendor: "check_point", canApprove: true, canStart: true, canSchedule: false, masked: false, members: [] } as unknown as CpFailoverUnit;
const run = (n: number, over: Partial<CpFailoverRun> = {}): CpFailoverRun => ({ runId: `run-${n}`, approvalId: "a", scheduledFor: `2026-11-${String(10 + n).padStart(2, "0")}T09:00:00Z`,
  state: "DONE", step: "DONE", outcome: "SUCCESS", failedCheck: null, message: null, steps: [], kind: "FAILOVER", ...over });
beforeEach(() => { api.detail.mockReset(); });
afterEach(cleanup);

it("lists failover runs newest first as given, ten rows, then Show all", () => {
  const runs = Array.from({ length: 12 }, (_, i) => run(i + 1));
  render(<FailoverHistory runs={runs} unit={unit} />);
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(10);
  fireEvent.click(screen.getByRole("button", { name: "Show all (12)" }));
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(12);
});

it("keeps pre-check runs behind a toggle and words each outcome", () => {
  render(<FailoverHistory runs={[run(1, { state: "STOPPED", outcome: null, message: "OPEN_INCIDENT" }), run(2, { kind: "READINESS" })]} unit={unit} />);
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(1);
  expect(screen.getByText("Failover")).toBeInTheDocument();
  expect(runOutcomeWord(run(1, { state: "STOPPED", outcome: null, message: "OPEN_INCIDENT" }))).toBe("Open failover incident");
  expect(runOutcomeWord(run(3))).toBe(runOutcomeWord(run(4)));
  fireEvent.click(screen.getByRole("button", { name: "Show pre-check runs (1)" }));
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(2);
  expect(screen.getByText("Pre-check run")).toBeInTheDocument();
});

it("Open run reads that run's detail and shows it under its row, without offering to act on it", async () => {
  api.detail.mockResolvedValue({ ...run(1, { state: "STOPPED", outcome: "STOPPED", mutationPossible: true, incidentRef: "incident-opaque", message: "POSTCHECK_FAILED",
    resume: { eligible: true, refusal: null, canResume: true, businessHoursInside: false, businessHours: "08:00-20:00" } }), checks: [] });
  render(<FailoverHistory runs={[run(1), run(2)]} unit={unit} />);
  fireEvent.click(within(document.querySelector("[data-history-run='run-1']") as HTMLElement).getByRole("button", { name: "Open run" }));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Stopped after the switch - action needed"));
  expect(api.detail).toHaveBeenCalledWith("run-1", "check_point");
  expect(screen.queryByRole("button", { name: "Resume return step" })).toBeNull();
});

const rowText = (n: number) => (document.querySelector(`[data-history-run='run-${n}']`) as HTMLElement).textContent ?? "";
const stopped = (n: number, over: Partial<CpFailoverRun> = {}) => run(n, { state: "STOPPED", outcome: null, message: "POSTCHECK_FAILED", ...over });

it("prints on every stopped failover row whether anything may have been sent", () => {
  render(<FailoverHistory runs={[stopped(1, { mutationPossible: false }), stopped(2, { mutationPossible: true }), stopped(3, { mutationPossible: null }), stopped(4)]} unit={unit} />);
  const marks = (n: number) => document.querySelector(`[data-history-run='run-${n}'] [data-run-stop-severity]`);
  expect(marks(1)).toHaveTextContent(/^nothing sent$/);
  expect(marks(1)).toHaveAttribute("data-run-stop-severity", "nothing-sent");
  expect(marks(2)).toHaveTextContent(/^action needed$/);
  expect(marks(2)).toHaveAttribute("data-run-stop-severity", "action-needed");
  expect(marks(3)).toHaveTextContent(/^action needed - not known whether anything was sent$/);
  expect(marks(4)).toHaveTextContent(/^action needed - not known whether anything was sent$/);
});

it("prints nothing extra on done, running and pre-check rows", () => {
  render(<FailoverHistory runs={[run(1, { mutationPossible: false }), run(2, { state: "FAILING_OVER", step: "FAILING_OVER", outcome: null, mutationPossible: true }),
    run(3, { kind: "READINESS", state: "STOPPED", outcome: null, message: "POSTCHECK_FAILED", mutationPossible: true })]} unit={unit} />);
  fireEvent.click(screen.getByRole("button", { name: "Show pre-check runs (1)" }));
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(3);
  expect(document.querySelectorAll("[data-run-stop-severity]")).toHaveLength(0);
  for (const n of [1, 2, 3]) expect(rowText(n)).not.toMatch(/nothing sent|action needed/);
});

it("says so when there is no earlier run", () => {
  render(<FailoverHistory runs={[]} unit={unit} />);
  expect(screen.getByText("No earlier failover runs of this unit.")).toBeInTheDocument();
});

it("says that pre-check runs are hidden when they are the only runs, and stops saying it once they are shown", () => {
  render(<FailoverHistory runs={[run(1, { kind: "READINESS" }), run(2, { kind: "READINESS" })]} unit={unit} />);
  expect(screen.getByText("No failover runs of this unit. 2 pre-check runs are hidden - show them with the button below.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Show pre-check runs (2)" }));
  expect(document.querySelector("[data-history-empty]")).toBeNull();
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(2);
});

it("uses the singular for one hidden pre-check run", () => {
  render(<FailoverHistory runs={[run(1, { kind: "READINESS" })]} unit={unit} />);
  expect(screen.getByText("No failover runs of this unit. 1 pre-check run is hidden - show them with the button below.")).toBeInTheDocument();
});
