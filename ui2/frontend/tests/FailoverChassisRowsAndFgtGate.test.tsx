import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import type { CpFailoverRunDetail } from "../src/auth/adminApi";

// FAILOVER_EXECUTION_CP_CONTRACT section 10 / section 6: each Virtual System row of a VSX chassis shows its approval-window state and
// its last run; FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02 section 8: the FortiGate Fail over button waits for a READY readiness.
// Synthetic, masked names only (FW-TANGO-04, CLS-TANGO-04); every date is pinned so the ages below never depend on the clock.
const api = vi.hoisted(() => ({ units: vi.fn(), approvals: vi.fn(), runs: vi.fn(), detail: vi.fn(), readiness: vi.fn(), incidents: vi.fn(), fgtSwitch: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ listCpFailoverUnits: api.units, listCpFailoverApprovals: api.approvals,
  listCpFailoverRuns: api.runs, getCpFailoverRun: api.detail, runCpFailoverReadiness: api.readiness,
  approveCpFailover: vi.fn(), secondApproveCpFailover: vi.fn(), startCpFailover: vi.fn(),
  listFailoverIncidents: api.incidents, releaseFailoverIncident: vi.fn(),
  resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn(), getFgtExecutionSwitch: api.fgtSwitch, setFgtExecutionSwitch: vi.fn() }));
const { CpFailoverPanel } = await import("../src/product-modules/operations/CpFailoverPanel");
const { fortigateFailoverGate, vsLastRunWord, vsWindowWord } = await import("../src/product-modules/operations/failover/failoverRowModel");

const NOW = "2026-12-09T12:00:00Z";
beforeEach(() => {
  vi.resetAllMocks();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
  sessionStorage.clear();
  api.approvals.mockResolvedValue([]); api.runs.mockResolvedValue([]); api.detail.mockResolvedValue(null);
  api.incidents.mockResolvedValue({ canRelease: false, roleNote: null, incidents: [] });
  api.fgtSwitch.mockResolvedValue({ state: "ON", updatedAt: "2026-12-02T16:00:00Z", executionOffered: true, canChange: true });
});
afterEach(() => { cleanup(); vi.useRealTimers(); });

const members = [{ device_id: "opaque-1", hostname: "FW-TANGO-04", ha_role: "ACTIVE" }, { device_id: "opaque-2", hostname: "FW-TANGO-05", ha_role: "STANDBY" }];
const base = { clusterId: "opaque-cluster", unitId: "opaque-cluster", cluster_member_ref: "CLS-TANGO-04", maskedName: "CLS-TANGO-04", vendor: "check_point" as const, mode: "HA",
  readinessObservedAt: "2026-12-09T09:00:00Z", canApprove: true, canStart: true, canSchedule: false, canRunReadiness: true, masked: false, members };
const panel = (vendor: "check_point" | "palo_alto" | "fortinet" = "check_point") =>
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" vendor={vendor} initialUnitId="opaque-cluster" /></ThemeProvider>);

// ---- Virtual System rows ----
const chassis = (masked: boolean) => ({ ...base, masked, unitKind: "VSX_CHASSIS" as const, chassisMode: "HA" as const, chassisAction: "FAILOVER" as const,
  chassisStartRefusal: null, sequenceAction: "FAILOVER_ALL_VIRTUAL_SYSTEMS" as const, sequenceStartRefusal: null });
const vsUnit = (id: string, label: string, masked: boolean) => ({ ...base, masked, unitId: `opaque-vs-${id}`, unitKind: "VIRTUAL_SYSTEM" as const, virtual_system: label, maskedName: label });
const summaryOf = (id: string, over: Record<string, unknown>) => ({ ...base, unitId: `opaque-vs-${id}`, unitKind: "VIRTUAL_SYSTEM" as const, activeWindow: false,
  lastRunState: null, lastRunOutcome: null, lastRunAt: null, readiness: null, ...over }) as never;

function chassisScreen(masked: boolean, summaryRows: readonly unknown[]) {
  api.units.mockResolvedValue([chassis(masked), vsUnit("12", "VS-TANGO-12", masked), vsUnit("13", "VS-TANGO-13", masked), vsUnit("14", "VS-TANGO-14", masked),
    vsUnit("15", "VS-TANGO-15", masked), vsUnit("16", "VS-TANGO-16", masked)]);
  return render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" initialUnitId="opaque-cluster" summaryRows={summaryRows as never} /></ThemeProvider>);
}
const rowLine = (label: string) => {
  const row = within(screen.getByRole("region", { name: "Virtual systems" })).getByText(label).closest("[data-vs-row]") as HTMLElement;
  return (row.querySelector("[data-vs-window-run]") as HTMLElement).textContent;
};
const vsSummaries = () => {
  const noWindowField = summaryOf("14", { lastRunState: null });
  delete (noWindowField as unknown as Record<string, unknown>).activeWindow;
  return [
    summaryOf("12", { activeWindow: true, lastRunState: "DONE", lastRunOutcome: "SUCCESS", lastRunAt: "2026-12-09T10:00:00Z" }),
    summaryOf("13", { activeWindow: false, lastRunState: "FAILING_OVER", lastRunOutcome: null, lastRunAt: "2026-12-09T11:50:00Z" }),
    noWindowField,
    summaryOf("16", { activeWindow: false, lastRunState: "STOPPED", lastRunOutcome: "FAILED_PRECHECK", lastRunAt: "2026-12-06T12:00:00Z" }),
  ]; // VS-TANGO-15 has no summary row at all
};
it.each([[false, "unmasked"], [true, "aiview masked"]])("each Virtual System row of a chassis says its window and its last run (%s: %s)", async masked => {
  chassisScreen(masked, vsSummaries());
  await screen.findByRole("region", { name: "Virtual systems" });
  expect(rowLine("VS-TANGO-12")).toBe("Approval window open · Last run (check or failover): Done · Completed · 2 h ago");
  expect(rowLine("VS-TANGO-13")).toBe("No approval window · Last run (check or failover): Failing over · 10 min ago");
  expect(rowLine("VS-TANGO-14")).toBe("Window not read · No failover run on record");
  expect(rowLine("VS-TANGO-15")).toBe("Window not read; last run not read");
  expect(rowLine("VS-TANGO-16")).toBe("No approval window · Last run (check or failover): Stopped · Stopped at the pre-checks · 3 d ago");
  const none = within(screen.getByRole("region", { name: "Virtual systems" })).getByText("VS-TANGO-15").closest("[data-vs-row]") as HTMLElement;
  expect(none).toHaveTextContent("Readiness not read");
  // The Open link stays the only way to the VS's own button; the chassis rows carry no failover button of their own.
  expect(within(none).getAllByRole("button")).toHaveLength(1);
});
it("a READY Virtual System row with a warned blocking check reads Ready · 1 warning, never a bare Ready", async () => {
  const ready = (checks: unknown[]) => ({ status: "READY", observedAt: "2026-12-09T09:00:00Z", failedCheck: "", checks });
  chassisScreen(false, [
    summaryOf("12", { readiness: ready([{ checkNo: 5, title: "t", member: "m", result: "WARN", summary: "s", blocking: true }]) }),
    summaryOf("13", { readiness: ready([{ checkNo: 5, title: "t", member: "m", result: "PASS", summary: "s", blocking: true }]) }),
  ]);
  await screen.findByRole("region", { name: "Virtual systems" });
  const chip = (label: string) => (within(screen.getByRole("region", { name: "Virtual systems" })).getByText(label).closest("[data-vs-row]") as HTMLElement);
  expect(chip("VS-TANGO-12")).toHaveTextContent("Ready · 1 warning");
  expect(within(chip("VS-TANGO-13")).getByText("Ready")).toBeInTheDocument();
});
it("the age on a row is the age of the run's own time: the same row reads older when the clock moves on", async () => {
  chassisScreen(false, vsSummaries());
  await screen.findByRole("region", { name: "Virtual systems" });
  expect(rowLine("VS-TANGO-12")).toContain("2 h ago");
  cleanup(); vi.setSystemTime(new Date("2026-12-10T12:00:00Z"));
  chassisScreen(false, vsSummaries());
  await screen.findByRole("region", { name: "Virtual systems" });
  expect(rowLine("VS-TANGO-12")).toContain("26 h ago");
});
it("a row whose server fields are all empty means no run on record; a row with only a time is not called none", () => {
  const now = new Date(NOW);
  expect(vsLastRunWord(summaryOf("12", {}), now)).toBe("No failover run on record");
  expect(vsLastRunWord(summaryOf("12", { lastRunAt: "2026-12-09T11:00:00Z" }), now)).toBe("Last run (check or failover): UNKNOWN · 1 h ago");
  expect(vsLastRunWord(summaryOf("12", { lastRunState: "DONE" }), now)).toBe("Last run (check or failover): Done · time not read");
  expect(vsLastRunWord(undefined, now)).toBe("last run not read");
  expect(vsWindowWord(undefined)).toBe("Window not read");
  expect(vsWindowWord(summaryOf("12", { activeWindow: true }))).toBe("Approval window open");
});

// ---- FortiGate Fail over button waits for a READY readiness ----
const checkAt = "2026-12-09T09:00:00Z";
const readinessRun = (over: Partial<CpFailoverRunDetail> = {}, status = "PASS"): CpFailoverRunDetail => ({ runId: "readiness-opaque", approvalId: "a", scheduledFor: checkAt, kind: "READINESS",
  state: "DONE", step: "DONE", outcome: "READY", failedCheck: null, message: null, steps: [], mutationPossible: false,
  checks: [{ phase: "pre", checkNo: 1, title: "Cluster", member: "Member 1", status, result: status, summary: "Active", blocking: true, observedAt: checkAt }] as never, ...over });
const withReadiness = (run: CpFailoverRunDetail | null) => {
  api.runs.mockResolvedValue(run ? [{ runId: "readiness-opaque", kind: "READINESS", state: run.state }] : []);
  api.detail.mockResolvedValue(run);
};
const fgt = (over = {}) => { api.units.mockResolvedValue([{ ...base, vendor: "fortinet" as const, executionOffered: true, members: [members[0]], ...over }]); return panel("fortinet"); };
const failoverButton = () => screen.getByRole("button", { name: "Fail over" });
const gateCaption = () => document.querySelector("[data-fgt-failover-gate]");

it.each([["READY", readinessRun()], ["READY with warnings", readinessRun({}, "WARN")]])("a FortiGate with a %s readiness gets an enabled Fail over button and no caption", async (_name, run) => {
  withReadiness(run); fgt();
  await waitFor(() => expect(failoverButton()).toBeEnabled());
  expect(gateCaption()).toBeNull();
});
it("a FortiGate with a NOT_READY readiness cannot be failed over from the screen; the caption says why and Re-check stays enabled", async () => {
  withReadiness(readinessRun({ outcome: "NOT_READY" })); fgt();
  await screen.findByText("Fail over needs a READY readiness: latest result is Not ready, checked 3 h ago. Re-check first.");
  expect(failoverButton()).toBeDisabled();
  await waitFor(() => expect(screen.getByRole("button", { name: "Re-check" })).toBeEnabled());
});
it("a FortiGate with no readiness on record, or a run that recorded no verdict, is disabled with its own sentence", async () => {
  withReadiness(null); const first = fgt();
  await screen.findByText("Fail over needs a READY readiness: no readiness result is on record. Re-check first.");
  expect(failoverButton()).toBeDisabled();
  first.unmount();
  withReadiness(readinessRun({ outcome: null })); fgt();
  await screen.findByText("Fail over needs a READY readiness: latest result is UNKNOWN, checked 3 h ago. Re-check first.");
  expect(failoverButton()).toBeDisabled();
});
it("a FortiGate whose pre-checks are still running is disabled until they finish", async () => {
  withReadiness(readinessRun({ state: "PRECHECK", step: "PRECHECK", outcome: null })); fgt();
  await screen.findByText("Fail over needs a READY readiness: the pre-checks are running now. Wait for them to finish.");
  expect(failoverButton()).toBeDisabled();
});
it.each(["check_point", "palo_alto"] as const)("a %s unit with a NOT_READY readiness keeps its enabled button and gets no gate caption", async vendor => {
  withReadiness(readinessRun({ outcome: "NOT_READY" }));
  api.units.mockResolvedValue([{ ...base, vendor }]);
  panel(vendor);
  await waitFor(() => expect(failoverButton()).toBeEnabled());
  expect(gateCaption()).toBeNull();
});
it("aiview (masked) sees no FortiGate Fail over button and no gate caption", async () => {
  withReadiness(readinessRun({ outcome: "NOT_READY" })); fgt({ masked: true });
  await screen.findByLabelText("Failover detail CLS-TANGO-04");
  await waitFor(() => expect(api.runs).toHaveBeenCalled());
  expect(screen.queryByRole("button", { name: /Fail over/ })).toBeNull();
  expect(gateCaption()).toBeNull();
});
it("the gate words: READY opens it; anything else says why", () => {
  const now = new Date(NOW);
  expect(fortigateFailoverGate("READY", checkAt, now)).toBeNull();
  expect(fortigateFailoverGate("NOT_READY", null, now)).toBe("Fail over needs a READY readiness: latest result is Not ready, check time not read. Re-check first.");
  expect(fortigateFailoverGate("UNKNOWN", checkAt, now)).toContain("latest result is UNKNOWN, checked 3 h ago");
  expect(fortigateFailoverGate(null, null, now)).toContain("no readiness result is on record");
  expect(fortigateFailoverGate("RUNNING", checkAt, now)).toContain("running now");
});
