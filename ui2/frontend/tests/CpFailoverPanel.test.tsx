import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { CpFailoverPanel, FailoverRun, errorText, failoverReadinessVerdict, runStep } from "../src/product-modules/operations/CpFailoverPanel";
import type { CpFailoverRunDetail } from "../src/auth/adminApi";
const api = vi.hoisted(() => ({ units: vi.fn(), approvals: vi.fn(), runs: vi.fn(), detail: vi.fn(), readiness: vi.fn(), approve: vi.fn(), second: vi.fn(), start: vi.fn(),
  incidents: vi.fn(), release: vi.fn(), resume: vi.fn(), approveResume: vi.fn(), fgtSwitch: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ listCpFailoverUnits: api.units, listCpFailoverApprovals: api.approvals,
  listCpFailoverRuns: api.runs, getCpFailoverRun: api.detail, runCpFailoverReadiness: api.readiness,
  approveCpFailover: api.approve, secondApproveCpFailover: api.second, startCpFailover: api.start,
  listFailoverIncidents: api.incidents, releaseFailoverIncident: api.release,
  resumeCpFailoverReturn: api.resume, approveCpFailoverResume: api.approveResume, getFgtExecutionSwitch: api.fgtSwitch,
  setFgtExecutionSwitch: vi.fn() }));
const unit = { clusterId: "opaque-cluster", unitId: "opaque-cluster", cluster_member_ref: "CLS-ROMEO-01", vendor: "check_point" as const,
  mode: "HA", readinessObservedAt: "2026-10-06T09:00:00Z", canApprove: true, canStart: true, canSchedule: false, masked: false,
  members: [{ device_id: "opaque-1", hostname: "FW-ROMEO-01", ha_role: "ACTIVE" }, { device_id: "opaque-2", hostname: "FW-ROMEO-02", ha_role: "STANDBY" }] };
const approval = { approvalId: "00000000-0000-4000-8000-000000000001", requestId: "00000000-0000-4000-8000-000000000001", revision: 1, policy: "ADMIN_SINGLE", approved: true,
  executionNonce: "nonce-opaque", canStart: true, windowFrom: new Date(Date.now()-60_000).toISOString(), windowUntil: new Date(Date.now()+3_600_000).toISOString(), revokedAt: null };
const run = (overrides = {}): CpFailoverRunDetail => ({ runId: "run-opaque", approvalId: "00000000-0000-4000-8000-000000000001", scheduledFor: "", state: "PRECHECK", step: "PRECHECK",
  outcome: null, failedCheck: null, message: null, steps: [], checks: [], mutationPossible: false, ...overrides });
function setup() { return render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" /></ThemeProvider>); }
/** The row's action is there without expanding the unit (PO 2026-11-23). */
async function open() { setup(); await waitFor(() => expect(screen.getByRole("button", { name: "Fail over" })).toBeEnabled()); }
/** One click on the row opens the dialog; the work log note is the only thing typed. */
async function warning(note = "change CHG-123 planned failover") {
  fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  fireEvent.change(await screen.findByLabelText(/Work log note/), { target: { value: note } });
}
/** The session that approves and starts alone (ADMIN_SINGLE): the server offers it the incident release. */
const asAdmin = () => api.incidents.mockResolvedValue({ canRelease: true, roleNote: null, incidents: [] });
const HOUR = 3_600_000;
beforeEach(() => {
  vi.resetAllMocks(); vi.spyOn(crypto, "randomUUID").mockReturnValue("00000000-0000-4000-8000-000000000001"); sessionStorage.clear(); api.units.mockResolvedValue([unit]); api.approvals.mockResolvedValue([]); api.runs.mockResolvedValue([]);
  api.approve.mockResolvedValue(approval); api.start.mockResolvedValue({ runId: "run-opaque" }); api.detail.mockResolvedValue(run());
  api.incidents.mockResolvedValue({ canRelease: false, roleNote: null, incidents: [] });
});
it.each(["check_point", "palo_alto"] as const)("empty %s lookup has no actions", async vendor => {
  api.units.mockResolvedValue([]); render(<CpFailoverPanel memberDeviceId="opaque-1" vendor={vendor} />);
  expect(await screen.findByText("No eligible failover units")).toBeInTheDocument(); expect(screen.queryByRole("button")).toBeNull();
});
it.each([
  ["PLANNED", "PLANNED", 0, "Queued"], ["PRECHECK", "PRECHECK", 0, "Failing over - running the pre-checks"],
  ["FAILING_OVER", "FAILING_OVER", 1, "Failing over - switching"], ["SWITCHED", "SWITCHED", 2, "Failing over - roles confirmed, checking the cluster"],
  ["POSTCHECK", "POSTCHECK", 3, "Failing over - checking traffic and cluster after the switch"], ["RETURNING", "RETURNING", 4, "Failing over - returning the former active to standby"],
  ["POSTCHECK", "FINAL_POSTCHECK", 5, "Failing over - verifying final cluster health"], ["POSTCHECK", "POST_RETURN", 5, "Failing over - verifying final cluster health"],
  ["DONE", "DONE", 6, "Failover verified"],
] as const)("renders server state %s / %s", (state, step, index, label) => {
  expect(runStep(state, step)).toBe(index); render(<FailoverRun unit={unit} run={run({ state, step })} />);
  expect(screen.getByRole("status")).toHaveTextContent(label);
  expect(screen.queryAllByText("Session continuity: not evaluated")).toHaveLength(state === "DONE" ? 0 : 1);
});
it.each([false, true, undefined])("reports stopped mutation certainty %s without guessing", mutationPossible => {
  render(<FailoverRun unit={unit} run={run({ state: "STOPPED", step: "POSTCHECK", mutationPossible, incidentRef: "incident-opaque", lastConfirmedRoles: { "opaque-1": "DOWN" },
    checks: [{ checkNo: 8, phase: "post", status: "UNKNOWN", result: "UNKNOWN", title: "Traffic rate", member: "Member 1", summary: "Not observed", blocking: true, derived: "192.0.2.1 SYNTHETIC-PRIVATE" }] })} />);
  expect(screen.getByRole("status")).toHaveTextContent(mutationPossible === false ? "Stopped before anything was sent" : mutationPossible ? "Stopped after the switch - action needed" : "it is not known whether anything was sent");
  expect(screen.getByText(/roles last confirmed:/)).toHaveTextContent("FW-ROMEO-01 down"); expect(screen.getByText(/Failed or unknown check:/)).toHaveTextContent("Traffic rate · UNKNOWN");
  if (mutationPossible === false) expect(screen.queryByText(/Incident:/)).toBeNull(); else expect(screen.getByText(/Incident:/)).toHaveTextContent("incident-opaque");
  expect(screen.queryByText(/SYNTHETIC-PRIVATE/)).toBeNull();
  expect(screen.queryByRole("button", { name: /Cancel/ })).toBeNull();
});
it.each(["UNSUPPORTED_MODE", "IDENTITY_NOT_RECORDED", "OPEN_INCIDENT", "INSUFFICIENT_EVIDENCE"])("lists refusal %s and prevents starting", async refusalReason => {
  api.units.mockResolvedValue([{ ...unit, refusalReason }]); setup(); await screen.findByLabelText("Failover detail CLS-ROMEO-01");
  const line = document.querySelector("[data-unit-refusal]") as HTMLElement;
  expect(line).toHaveAttribute("title", refusalReason); expect(line.textContent).not.toBe(refusalReason); expect(line.textContent).not.toMatch(/^[A-Z_]+$/);
  expect(screen.getByRole("button", { name: "Fail over" })).toBeDisabled(); expect(api.start).not.toHaveBeenCalled();
});
it("words a Palo Alto active-active pair's unsupported mode and keeps the code on hover", async () => {
  api.units.mockResolvedValue([{ ...unit, vendor: "palo_alto", mode: "active-active", refusalReason: "UNSUPPORTED_MODE" }]);
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" vendor="palo_alto" /></ThemeProvider>);
  await screen.findByLabelText("Failover detail CLS-ROMEO-01");
  const line = document.querySelector("[data-unit-refusal]") as HTMLElement;
  expect(line).toHaveTextContent("Cluster mode not supported (Active/active)"); expect(line).toHaveAttribute("title", "UNSUPPORTED_MODE");
  expect(screen.getByText(/Mode:/)).toHaveTextContent("Mode: Active/active"); expect(screen.queryByText(/active-active/)).toBeNull();
});
it("aiview remains read-only even with inconsistent server permission flags", async () => {
  api.units.mockResolvedValue([{ ...unit, masked: true }]); setup(); await screen.findByLabelText("Failover detail CLS-ROMEO-01");
  await waitFor(() => expect(api.runs).toHaveBeenCalled());
  expect(screen.queryByRole("button", { name: /Fail over|Approve|Re-check/ })).toBeNull();
});
// ---- PO 2026-11-23: an administrator fails over with one action and a work log note ----
it("an administrator starts from the row with one dialog: no date field, a required note, valid for 60 minutes", async () => {
  asAdmin(); await open();
  api.start.mockImplementation(async () => { api.runs.mockResolvedValue([{ runId: "run-opaque", kind: "FAILOVER", state: "PRECHECK" }]); return { runId: "run-opaque" }; });
  fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  const dialog = await screen.findByRole("dialog");
  expect(dialog.querySelector("[data-failover-policy]")).toHaveAttribute("data-failover-policy", "single");
  expect(within(dialog).getByText("Target: CLS-ROMEO-01")).toBeInTheDocument();
  expect(within(dialog).getByText(/Traffic may be interrupted/)).toBeInTheDocument();
  expect(within(dialog).getByText("Valid for 60 minutes.")).toBeInTheDocument();
  expect(within(dialog).queryByLabelText(/Window ends/)).toBeNull();
  expect(dialog.querySelector("input[type='datetime-local']")).toBeNull();
  expect(within(dialog).queryByRole("radio")).toBeNull();
  expect(dialog).not.toHaveTextContent(/approv|revision/i);
  const ok = within(dialog).getByRole("button", { name: "Fail over now" });
  expect(ok).toBeDisabled();
  fireEvent.change(within(dialog).getByLabelText(/Work log note/), { target: { value: "   " } });
  expect(ok).toBeDisabled();
  fireEvent.change(within(dialog).getByLabelText(/Work log note/), { target: { value: "  change CHG-123 planned failover  " } });
  const before = Date.now(); fireEvent.click(ok); fireEvent.click(ok);
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1)); expect(api.approve).toHaveBeenCalledTimes(1);
  const [target, from, until, reason, requestId] = api.approve.mock.calls[0];
  expect(target).toEqual(expect.objectContaining({ unitId: unit.unitId }));
  expect(Date.parse(until) - Date.parse(from)).toBe(HOUR);
  expect(Date.parse(from)).toBeGreaterThanOrEqual(before); expect(Date.parse(from)).toBeLessThanOrEqual(Date.now());
  expect(reason).toBe("change CHG-123 planned failover"); expect(requestId).toBe(approval.requestId);
  expect(api.start).toHaveBeenCalledWith(expect.objectContaining({ unitId: unit.unitId }), { requestId: approval.requestId, revision: 1, executionNonce: approval.executionNonce, warningConfirmed: true });
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull()); expect(screen.queryByText("Awaiting second approval")).toBeNull();
  // The detail is the one surface, so the run is on screen without another click.
  expect(await screen.findByText(/Run: run-opaque/)).toBeInTheDocument();
});
it("Enter in the note field confirms an administrator's failover", async () => {
  asAdmin(); await open(); await warning("change CHG-124");
  fireEvent.keyDown(screen.getByLabelText(/Work log note/), { key: "Enter" });
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1));
  expect(api.approve.mock.calls[0][3]).toBe("change CHG-124");
});
it("the failover button of a unit with a run in progress is disabled and asks nothing", async () => {
  asAdmin(); api.runs.mockResolvedValue([run()]); setup();
  expect(await screen.findByText(/Run: run-opaque/)).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over" })).toBeDisabled());
  expect(screen.queryByRole("dialog")).toBeNull(); expect(api.approve).not.toHaveBeenCalled(); expect(api.start).not.toHaveBeenCalled();
});
it.each([
  ["a READY run", { outcome: "READY" }, "ready", "Readiness: Ready"],
  ["a READY run with a warning", { outcome: "READY", warn: true }, "warning", "Readiness: Ready with 1 warning · Traffic rate"],
  ["a run with no verdict", { outcome: "UNKNOWN" }, "unknown", "Readiness: Unknown: the last readiness run recorded no verdict"],
  ["a run still in progress", { outcome: "READY", state: "PRECHECK" }, "unknown", "Readiness: Unknown: pre-checks are still running"],
  ["no readiness run", null, "unknown", "Readiness: Unknown: no readiness result on record"],
] as const)("the dialog words the readiness of %s and never shows UNKNOWN as ready", async (_name, readiness, tone, text) => {
  asAdmin();
  if (readiness) {
    const state = "state" in readiness ? readiness.state : "DONE";
    api.runs.mockResolvedValue([{ runId: "readiness-opaque", kind: "READINESS", state }]);
    api.detail.mockResolvedValue(run({ runId: "readiness-opaque", kind: "READINESS", state, step: state, outcome: readiness.outcome, checks: [
      { phase: "pre", checkNo: 1, title: "Cluster", member: "Member 1", status: "PASS", result: "PASS", summary: "Active", blocking: true, observedAt: "2026-10-06T09:00:00Z" },
      ...("warn" in readiness ? [{ phase: "pre", checkNo: 8, title: "Traffic rate", member: "Member 1", status: "WARN", result: "WARN", summary: "Low", blocking: false, observedAt: "2026-10-06T09:00:00Z" }] : [])] }));
  }
  // A unit read while its pre-checks run offers no failover: the verdict wording is checked on the helper for that case.
  if (readiness && "state" in readiness) {
    expect(failoverReadinessVerdict(unit, await api.detail())).toEqual({ tone, text: text.replace("Readiness: ", "") });
    return;
  }
  await open(); fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  const dialog = await screen.findByRole("dialog");
  const verdict = dialog.querySelector("[data-readiness-verdict]")!;
  expect(verdict).toHaveAttribute("data-readiness-verdict", tone);
  expect(within(dialog).getByText(text)).toBeInTheDocument();
  if (tone === "unknown") expect(verdict).not.toHaveTextContent(/Readiness: Ready/);
  expect(verdict).toHaveTextContent(/The run repeats every pre-check before it switches/);
});
it("a server refusal is worded as sent and never as ready, whatever the readiness run says", () => {
  const ready = run({ kind: "READINESS", state: "DONE", step: "DONE", outcome: "READY" });
  expect(failoverReadinessVerdict({ ...unit, refusalReason: "OPEN_INCIDENT" }, ready)).toEqual({ tone: "blocked", text: "Refused: OPEN_INCIDENT" });
  expect(failoverReadinessVerdict(unit, run({ kind: "READINESS", state: "DONE", step: "DONE", outcome: "NOT_READY", message: "CLUSTER_NOT_HEALTHY",
    checks: [{ phase: "pre", checkNo: 1, title: "Cluster", member: "Member 1", status: "FAIL", result: "FAIL", summary: "Down", blocking: true }] as never })))
    .toEqual({ tone: "blocked", text: "Not ready · 1 blocker", detail: "CLUSTER_NOT_HEALTHY" });
});
it("dialog cancellation sends no request", async () => {
  asAdmin(); await open(); await warning(); fireEvent.click(screen.getByRole("button", { name: "Cancel" })); expect(api.approve).not.toHaveBeenCalled(); expect(api.start).not.toHaveBeenCalled();
});
it("operation admin picks 30 / 60 / 120 minutes, waits for distinct approval and starts without another warning", async () => {
  const pending = { ...approval, policy: "OPERATION_ADMIN_TWO_PERSON", approved: false };
  api.approve.mockResolvedValue(pending); api.approvals.mockResolvedValueOnce([]).mockResolvedValue([pending]);
  await open(); await warning("change CHG-200 planned failover");
  const dialog = screen.getByRole("dialog");
  expect(dialog.querySelector("[data-failover-policy]")).toHaveAttribute("data-failover-policy", "two-person");
  expect(within(dialog).queryByLabelText(/Window ends/)).toBeNull(); expect(dialog.querySelector("input[type='datetime-local']")).toBeNull();
  expect(within(dialog).getAllByRole("radio").map(r => (r as HTMLInputElement).value)).toEqual(["30", "60", "120"]);
  expect(within(dialog).getByRole("radio", { name: "60 minutes" })).toBeChecked();
  expect(within(dialog).getByText(/A second administrator must agree before anything is sent/)).toBeInTheDocument();
  expect(within(dialog).queryByText(/Valid for 60 minutes/)).toBeNull();
  fireEvent.click(within(dialog).getByRole("radio", { name: "120 minutes" }));
  fireEvent.click(screen.getByRole("button", { name: "Request failover" }));
  expect(await screen.findByText("Awaiting second approval")).toBeInTheDocument(); expect(api.start).not.toHaveBeenCalled();
  expect(Date.parse(api.approve.mock.calls[0][2]) - Date.parse(api.approve.mock.calls[0][1])).toBe(2 * HOUR);
  expect(api.approve.mock.calls[0][3]).toBe("change CHG-200 planned failover");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  api.approvals.mockResolvedValue([{ ...pending, approved: true }]);
  // While the request awaits its second approval the detail polls; once approved the requester's page starts the run.
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1), { timeout: 6000 }); expect(screen.queryByRole("dialog")).toBeNull();
});
it("second approver submits only the displayed request revision", async () => {
  api.approvals.mockResolvedValue([{ ...approval, policy: "OPERATION_ADMIN_TWO_PERSON", approved: false, canStart: false, canApprove: true, executionNonce: undefined }]);
  setup(); await screen.findByLabelText("Failover detail CLS-ROMEO-01");
  fireEvent.click(await screen.findByRole("button", { name: "Approve request revision 1" }));
  await waitFor(() => expect(api.second).toHaveBeenCalledWith(expect.objectContaining({ unitId: unit.unitId }), approval.requestId, 1)); expect(api.start).not.toHaveBeenCalled();
});
it("refresh discovers the same active run without submitting", async () => {
  api.runs.mockResolvedValue([run()]); const view = setup(); await screen.findByLabelText("Failover detail CLS-ROMEO-01");
  expect(await screen.findByText(/Run: run-opaque/)).toBeInTheDocument(); view.unmount(); setup(); await screen.findByLabelText("Failover detail CLS-ROMEO-01");
  expect(await screen.findByText(/Run: run-opaque/)).toBeInTheDocument(); expect(api.approve).not.toHaveBeenCalled(); expect(api.start).not.toHaveBeenCalled();
});
it("displays all recorded phases and explicit evidence coverage", () => {
  const checks = ["pre", "post", "post_return"].map(phase => ({ phase, checkNo: 8, title: "Traffic rate", member: "Member 1", status: "PASS", result: "PASS", summary: "Observed", blocking: true }));
  render(<FailoverRun unit={unit} run={run({ state: "DONE", step: "DONE", checks })} />); expect(screen.getByText(/required checks passed/)).toHaveTextContent("3 of 3 required checks passed");
  expect(document.querySelectorAll("[data-run-group]")).toHaveLength(3);
});
it("an uncertain HTTP result retries the same revision without another warning", async () => {
  api.start.mockRejectedValueOnce({ body: { code: "NETWORK_UNCERTAIN" } }).mockResolvedValue({ runId: "run-opaque" });
  api.approvals.mockResolvedValueOnce([]).mockResolvedValue([approval]);
  asAdmin(); await open(); await warning(); fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  expect((await screen.findAllByText("NETWORK_UNCERTAIN")).length).toBeGreaterThan(0);
  // The dialog stays open: confirming again repeats the same revision; the request is not made twice.
  fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(2));
  expect(api.start.mock.calls[1]).toEqual(api.start.mock.calls[0]); expect(api.approve).toHaveBeenCalledTimes(1);
});
const finishedReadiness = (observedAt: string, runId = "readiness-opaque") => run({ runId, kind: "READINESS", state: "DONE", step: "DONE", outcome: "READY",
  checks: [{ phase: "pre", checkNo: 1, title: "Cluster", member: "Member 1", status: "PASS", result: "PASS", summary: "Active", blocking: true, observedAt }] });
const readinessSummary = { runId: "readiness-opaque", kind: "READINESS", state: "DONE" };
it("mounting with the latest readiness already on screen loads the unit list once", async () => {
  api.runs.mockResolvedValue([readinessSummary]); api.detail.mockResolvedValue(finishedReadiness("2026-10-06T08:59:00Z"));
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" initialUnitId={unit.unitId} /></ThemeProvider>);
  await waitFor(() => expect(api.detail).toHaveBeenCalled()); await waitFor(() => expect(screen.getByRole("button", { name: "Fail over" })).toBeEnabled());
  await new Promise(resolve => setTimeout(resolve, 50));
  expect(api.units).toHaveBeenCalledTimes(1);
});
it("a readiness run newer than the listed one refreshes the unit list exactly once", async () => {
  api.runs.mockResolvedValue([readinessSummary]); api.detail.mockResolvedValue(finishedReadiness("2026-10-06T09:30:00Z"));
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" initialUnitId={unit.unitId} /></ThemeProvider>);
  await waitFor(() => expect(api.units).toHaveBeenCalledTimes(2));
  await new Promise(resolve => setTimeout(resolve, 50));
  expect(api.units).toHaveBeenCalledTimes(2); expect(api.units).toHaveBeenNthCalledWith(2, "opaque-1", "check_point");
});

// P0-3: workers write phase "post_return"; the panel used to filter "final" and showed the final checks as not evaluated.
it.each(["post_return", "final"] as const)("final post-checks recorded under phase %s are shown, not reported missing", phase => {
  const checks = [
    { phase: "pre", checkNo: 1, title: "Cluster state", member: "Member 1", status: "PASS", result: "PASS", summary: "Active", blocking: true },
    { phase, checkNo: 9, title: "State synchronization", member: "Member 1", status: "PASS", result: "PASS", summary: "Sync OK after return", blocking: true },
  ];
  render(<FailoverRun unit={unit} run={run({ state: "DONE", step: "DONE", checks })} />);
  // The sentence also appears in the before/after table, so the group is asked for it.
  expect(within(document.querySelector("[data-run-group='final']") as HTMLElement).getByText("Sync OK after return")).toBeInTheDocument();
  expect(screen.getByText(/required checks passed/)).toHaveTextContent("2 of 2 required checks passed");
});
it("shows the unit's recovery mode and its open incident with the role note", async () => {
  api.units.mockResolvedValue([{ ...unit, recoveryMode: "PRIMARY_UP", refusalReason: "OPEN_INCIDENT" }]);
  api.incidents.mockResolvedValue({ canRelease: false, roleNote: "Only a security_admin can release a failover incident.", incidents: [
    { incidentRef: "run-opaque", clusterId: unit.clusterId, unitId: unit.unitId, cluster_member_ref: "CLS-ROMEO-01", reason: "MUTATION_STOPPED",
      openedAt: "2026-10-20T10:00:00Z", incidentActive: true, blocksEstate: false, unresolvedSends: 0, members: [] }] });
  setup();
  expect(await screen.findByText(/Recovery mode: Primary Up/)).toBeInTheDocument();
  expect(await screen.findByText("Only a security_admin can release a failover incident.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Release incident" })).toBeNull();
});
it("a stopped run with a confirmed DOWN offers Resume return step on the unit panel, which requests it once", async () => {
  api.runs.mockResolvedValue([{ runId: "run-opaque", kind: "FAILOVER", state: "STOPPED" }]);
  api.detail.mockResolvedValue(run({ state: "STOPPED", step: "POSTCHECK", mutationPossible: true, incidentRef: "run-opaque",
    message: "TRAFFIC_BELOW_TOLERANCE", kind: "FAILOVER", resume: { eligible: true, refusal: null, canResume: true,
      businessHoursInside: false, businessHours: "08:00–20:00", formerActiveRef: "opaque-1" } }));
  api.resume.mockResolvedValue({ runId: "run-opaque", resumeId: "resume-opaque", state: "QUEUED" });
  setup(); await screen.findByLabelText("Failover detail CLS-ROMEO-01");
  await waitFor(() => expect(screen.getByRole("button", { name: "Resume return step" })).toBeEnabled());
  fireEvent.click(await screen.findByRole("button", { name: "Resume return step" }));
  fireEvent.change(screen.getByLabelText(/Work log note/), { target: { value: "Return the former active" } });
  await waitFor(() => expect(screen.getAllByRole("button", { name: "Resume return step" }).at(-1)!).toBeEnabled());
  fireEvent.click(screen.getAllByRole("button", { name: "Resume return step" }).at(-1)!);
  await waitFor(() => expect(api.resume).toHaveBeenCalledWith("run-opaque", "run-opaque", "Return the former active", false));
});
it("a session whose policy is not known is told both outcomes, and the server's answer decides", async () => {
  api.incidents.mockRejectedValue({ status: 500, body: {} });
  await open(); await warning("change CHG-300");
  const dialog = screen.getByRole("dialog");
  expect(dialog.querySelector("[data-failover-policy]")).toHaveAttribute("data-failover-policy", "unknown");
  expect(within(dialog).getByText(/unless your role needs a second administrator to agree first/)).toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole("button", { name: "Request failover" }));
  // The server answered ADMIN_SINGLE and approved: the run starts as it always did.
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1));
  expect(Date.parse(api.approve.mock.calls[0][2]) - Date.parse(api.approve.mock.calls[0][1])).toBe(HOUR);
});
it("when the screen's shared incidents read failed, the dialog still opens and words both outcomes", async () => {
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" incidents={{ data: null, failed: true, reload: vi.fn() }} /></ThemeProvider>);
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over" })).toBeEnabled());
  await warning("change CHG-310");
  const dialog = screen.getByRole("dialog");
  expect(dialog.querySelector("[data-failover-policy]")).toHaveAttribute("data-failover-policy", "unknown");
  expect(within(dialog).getByText(/unless your role needs a second administrator to agree first/)).toBeInTheDocument();
  expect(screen.getByText(/Open incidents could not be read/)).toBeInTheDocument();
  expect(api.incidents).not.toHaveBeenCalled();
});
it("while the shared incidents are still being read (not failed) the dialog waits for the answer", async () => {
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" incidents={{ data: null, reload: vi.fn() }} /></ThemeProvider>);
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  await act(async () => {});
  expect(screen.queryByRole("dialog")).toBeNull();
});
it("a request the dialog said needs a second administrator never starts on the first confirm, even if the server needed none", async () => {
  await open(); await warning("change CHG-400");
  const dialog = screen.getByRole("dialog");
  expect(within(dialog).getByText(/A second administrator must agree before anything is sent/)).toBeInTheDocument();
  fireEvent.click(within(dialog).getByRole("button", { name: "Request failover" }));
  expect(await within(dialog).findByRole("alert")).toHaveTextContent("No second administrator was needed for this request, so it is already approved on the server. The failover has not been started. Confirm again to start it now.");
  expect(api.start).not.toHaveBeenCalled();
  await new Promise(resolve => setTimeout(resolve, 50)); expect(api.start).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole("button", { name: "Request failover" }));
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1)); expect(api.approve).toHaveBeenCalledTimes(1);
});
it("cancelling after an unneeded second-administrator warning leaves no confirmation: the next row click shows the dialog and starts nothing", async () => {
  await open(); await warning("change CHG-401");
  const dialog = screen.getByRole("dialog");
  fireEvent.click(within(dialog).getByRole("button", { name: "Request failover" }));
  expect(await within(dialog).findByRole("alert")).toBeInTheDocument();
  expect(JSON.parse(sessionStorage.getItem("failover-request:check_point:opaque-cluster")!).confirmedRevision).toBeUndefined();
  fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  // The server now lists the approved request, as the next read would.
  api.approvals.mockResolvedValue([approval]);
  fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  expect(await screen.findByRole("dialog")).toBeInTheDocument();
  await new Promise(resolve => setTimeout(resolve, 50)); expect(api.start).not.toHaveBeenCalled();
});
it("a remembered request shows its note and its end in Turkey time, and is sent again unchanged", async () => {
  sessionStorage.setItem("failover-request:check_point:opaque-cluster", JSON.stringify({ requestId: "00000000-0000-4000-8000-000000000009",
    from: "2099-10-06T08:00:00.000Z", until: "2099-10-06T09:30:00.000Z", reason: "Pilot" }));
  asAdmin(); await open(); fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  const note = await screen.findByLabelText(/Work log note/);
  expect(note).toHaveValue("Pilot"); expect(note).toBeDisabled();
  expect(screen.getByText("This request was already made. Valid until 2099-10-06 12:30 GMT+3.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1));
  expect(api.approve.mock.calls[0].slice(1)).toEqual(["2099-10-06T08:00:00.000Z", "2099-10-06T09:30:00.000Z", "Pilot", "00000000-0000-4000-8000-000000000009"]);
});
it.each([
  [{ status: 403, body: { error: "ACTION_MAPPING_REQUIRED" } }, "ACTION_MAPPING_REQUIRED (HTTP 403)"],
  [{ status: 403, body: { error: "ACTION_REFUSED" } }, "ACTION_REFUSED (HTTP 403)"],
  [{ status: 409, body: { code: "OPEN_INCIDENT", error: "ignored" } }, "An open failover incident blocks this; a security_admin must release it first. (OPEN_INCIDENT, HTTP 409)"],
  [{ status: 500, body: {} }, "Request failed (HTTP 500)"],
])("a refused start names the server's reason and HTTP status (%#)", async (failure, text) => {
  api.approve.mockRejectedValue(failure);
  asAdmin(); await open(); await warning("Pilot");
  fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  expect((await screen.findAllByText(text)).length).toBeGreaterThan(0);
  // The refusal stays in the dialog, word for word, and nothing was started.
  expect(within(screen.getByRole("dialog")).getByRole("alert")).toHaveTextContent(text);
  expect(screen.queryByText("Request failed")).toBeNull(); expect(api.start).not.toHaveBeenCalled();
});
it("shows the VSX chassis first with its own pre-checks and no failover action, and each Virtual System under Virtual systems", async () => {
  const chassis = { ...unit, unitKind: "VSX_CHASSIS" as const, failoverRefusal: "VSX_CHASSIS_MODE_UNKNOWN", refusalReason: "VSX_CHASSIS_COMMANDS_NOT_APPROVED" };
  const vs = { ...unit, unitId: "opaque-vs-13", unitKind: "VIRTUAL_SYSTEM" as const, virtual_system: "VS-ROMEO-13" };
  api.units.mockResolvedValue([vs, chassis]);
  api.readiness.mockResolvedValue({ runId: "run-chassis" });
  setup();
  expect(await screen.findByRole("heading", { name: "VSX chassis · CLS-ROMEO-01" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Re-check" })).toBeEnabled());
  // The chassis offers no failover; its Virtual System is a row of the Virtual systems section.
  expect(screen.queryByRole("button", { name: /^Fail over/ })).toBeNull();
  expect(screen.getByText(/VSX chassis mode not known/)).toHaveAttribute("title", "VSX_CHASSIS_MODE_UNKNOWN");
  const vsRow = within(screen.getByRole("region", { name: "Virtual systems" })).getByText("VS-ROMEO-13").closest("[data-vs-row]") as HTMLElement;
  fireEvent.click(screen.getByRole("button", { name: "Re-check" }));
  await waitFor(() => expect(api.readiness).toHaveBeenCalledWith(expect.objectContaining({ unitId: "opaque-cluster" })));
  fireEvent.click(within(vsRow).getByRole("button", { name: /^Open Virtual System · / }));
  expect(await screen.findByRole("heading", { name: "Virtual System · VS-ROMEO-13" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over VS" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "← CLS-ROMEO-01" }));
  expect(await screen.findByRole("heading", { name: "VSX chassis · CLS-ROMEO-01" })).toBeInTheDocument();
});

// ---- VSX chassis (PO_DECISION_RECORD_2026_11_23_VSX_VS0_INDEPENDENT.md, RATIFIED): VS0 and every VS are independent ----
const chassisUnit = (overrides = {}) => ({ ...unit, maskedName: "CLS-TANGO-04", unitKind: "VSX_CHASSIS" as const, chassisMode: "HA" as const,
  chassisAction: "FAILOVER" as const, chassisStartRefusal: null, sequenceAction: "FAILOVER_ALL_VIRTUAL_SYSTEMS" as const,
  sequenceStartRefusal: null, ...overrides });
const vsUnit = { ...unit, unitId: "opaque-vs-12", unitKind: "VIRTUAL_SYSTEM" as const, virtual_system: "VS-TANGO-12", maskedName: "VS-TANGO-12" };
it.each(["HA", "VSLS"] as const)("offers Fail over VS0 and Fail over all virtual systems in %s mode; each VS keeps its own action", async chassisMode => {
  api.units.mockResolvedValue([chassisUnit({ chassisMode }), vsUnit]); setup();
  await screen.findByRole("heading", { name: "VSX chassis · CLS-TANGO-04" });
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over VS0" })).toBeEnabled());
  const all = screen.getByRole("button", { name: "Fail over all VS (1)" });
  expect(all).toBeEnabled();
  expect(all.closest("[data-failover-action]")).toHaveAttribute("title", expect.stringContaining("one after another"));
  expect(screen.getByText(/VS0 is its own failover unit/)).toHaveAttribute("data-chassis-action", "FAILOVER");
  expect(screen.getByText(/VS0 is its own failover unit/)).toHaveTextContent(chassisMode === "HA" ? "VSX HA mode" : "VSLS mode");
  fireEvent.click(within(screen.getByRole("region", { name: "Virtual systems" })).getByRole("button", { name: /^Open Virtual System · / }));
  expect(await screen.findByRole("heading", { name: "Virtual System · VS-TANGO-12" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over VS" })).toBeEnabled());
  expect(screen.queryByRole("button", { name: /all VS|VS0/ })).toBeNull();
});
it("requests the VS0 run as the chassis unit's own failover, without the sequence operation", async () => {
  asAdmin(); api.units.mockResolvedValue([chassisUnit({ chassisMode: "VSLS" })]); setup();
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over VS0" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Fail over VS0" }));
  expect(await screen.findByText(/VS0 fails over on its own/)).toBeInTheDocument();
  expect(screen.queryByText(/every virtual system must/)).toBeNull();
  fireEvent.change(await screen.findByLabelText(/Work log note/), { target: { value: "change CHG-123 VS0" } });
  fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1));
  expect(api.approve.mock.calls[0]).toHaveLength(5);
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1));
});
it("requests \"Fail over all virtual systems\" with its own operation and says the runs follow one another", async () => {
  asAdmin(); api.units.mockResolvedValue([chassisUnit()]); setup();
  await waitFor(() => expect(screen.getByRole("button", { name: /^Fail over all VS \(\d+\)$/ })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: /^Fail over all VS \(\d+\)$/ }));
  expect(await screen.findByText(/stops at the first virtual system that does not succeed/)).toHaveTextContent("never in parallel");
  expect(within(screen.getByRole("dialog")).getByText(/Every virtual system's latest pre-checks are ready/)).toBeInTheDocument();
  fireEvent.change(await screen.findByLabelText(/Work log note/), { target: { value: "change CHG-123 all VS" } });
  fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1));
  expect(api.approve.mock.calls[0][5]).toBe("FAILOVER_ALL_VIRTUAL_SYSTEMS");
});
it("shows a running sequence and disables a second start of it, but not the VS0 run", async () => {
  api.units.mockResolvedValue([chassisUnit({ chassisMode: "VSLS",
    sequence: { sequenceId: "seq-opaque", state: "RUNNING", outcome: null, total: 3, started: 2, vsIds: ["1", "2", "3"], currentRunId: "run-opaque",
      failedVsId: null, requestedAt: "2026-11-19T20:00:00Z", finishedAt: null } })]); setup();
  expect(await screen.findByText(/virtual system 2 of 3 running/)).toBeInTheDocument();
  await waitFor(() => expect(api.runs).toHaveBeenCalled());
  expect(screen.getByRole("button", { name: /^Fail over all VS \(\d+\)$/ })).toBeDisabled();
});
it("a virtual system not ready refuses only the sequence; the chassis's own readiness refuses only VS0", async () => {
  api.units.mockResolvedValue([chassisUnit({ sequenceStartRefusal: "VIRTUAL_SYSTEM_NOT_READY" })]); const first = setup();
  await screen.findByRole("heading", { name: "VSX chassis · CLS-TANGO-04" });
  await waitFor(() => expect(api.runs).toHaveBeenCalled());
  expect(screen.getByText(/All virtual systems not now: A virtual system of this chassis is not ready/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /^Fail over all VS \(\d+\)$/ })).toBeDisabled();
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over VS0" })).toBeEnabled());
  first.unmount();
  api.units.mockResolvedValue([chassisUnit({ chassisStartRefusal: "VSX_CHASSIS_READINESS_NOT_READY" })]); setup();
  await screen.findByRole("heading", { name: "VSX chassis · CLS-TANGO-04" });
  await waitFor(() => expect(api.runs).toHaveBeenCalled());
  expect(screen.getByText(/VS0 not now: The chassis pre-checks are not ready/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Fail over VS0" })).toBeDisabled();
  await waitFor(() => expect(screen.getByRole("button", { name: /^Fail over all VS \(\d+\)$/ })).toBeEnabled());
});
it("with the VS0 mode unknown offers no VS0 run but keeps \"Fail over all virtual systems\"", async () => {
  api.units.mockResolvedValue([chassisUnit({ chassisMode: "UNKNOWN", chassisAction: null, failoverRefusal: "VSX_CHASSIS_MODE_UNKNOWN" })]); setup();
  await waitFor(() => expect(screen.getByRole("button", { name: /^Fail over all VS \(\d+\)$/ })).toBeEnabled());
  expect(screen.queryByRole("button", { name: "Fail over VS0" })).toBeNull();
  expect(screen.getByText(/VSX chassis mode not known/)).toHaveAttribute("title", "VSX_CHASSIS_MODE_UNKNOWN");
});
it("warns when the directory is unreachable at start and retries the same approval when Retry is clicked", async () => {
  api.start.mockRejectedValueOnce({ status: 409, body: { code: "DIRECTORY_UNREACHABLE_AT_START" } }).mockResolvedValue({ runId: "run-opaque" });
  asAdmin(); await open(); await warning();
  fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  expect((await screen.findAllByText(/DIRECTORY_UNREACHABLE_AT_START/)).length).toBeGreaterThan(0);
  const retryButtons = screen.getAllByRole("button", { name: "Retry" });
  expect(retryButtons.length).toBeGreaterThan(0);
  fireEvent.click(retryButtons[0]);
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(2));
  expect(api.approve).toHaveBeenCalledTimes(1);
  expect(api.start.mock.calls[1]).toEqual(api.start.mock.calls[0]);
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});

it.each([
  ["cisco_asa", "Cisco ASA"],
  ["fortinet", "FortiGate"],
] as const)("shows 'Failover execution not enabled for %s' instead of an execution button, skips approvals and offers Re-check", async (vendor, label) => {
  api.units.mockResolvedValue([{ ...unit, vendor, canApprove: false, canStart: false, canSchedule: false, canRunReadiness: true,
    failoverRefusal: "FAILOVER_VENDOR_NOT_AVAILABLE" }]);
  api.readiness.mockResolvedValue({ runId: "run-readiness" });
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" vendor={vendor} /></ThemeProvider>);
  expect(await screen.findByLabelText(`${label} failover`)).toBeInTheDocument();
  expect(screen.getByText(`Failover execution not enabled for ${label}`)).toBeInTheDocument();
  // The caption names the refusal in words; the code is only the hover title (no raw code is a caption).
  const caption = document.querySelector("[data-failover-refusal-caption]") as HTMLElement;
  expect(caption).toHaveTextContent("Failover is not available for this vendor"); expect(caption.textContent).not.toContain("FAILOVER_VENDOR_NOT_AVAILABLE");
  expect(caption).toHaveAttribute("title", "FAILOVER_VENDOR_NOT_AVAILABLE");
  if (vendor === "fortinet") {
    // The switch above is the way to turn execution on: an unreadable answer is "not offered", never worded as a fixed fact about the product.
    expect(caption).toHaveTextContent("The execution switch could not be read, so failover is not offered.");
    expect(caption).toHaveTextContent("The switch above turns execution on or off.");
    expect(caption.textContent).not.toContain("does not execute");
  } else expect(caption).toHaveTextContent("does not execute failover for Cisco ASA. The checks below describe the pair's state; fail over on the device.");
  await waitFor(() => expect(api.runs).toHaveBeenCalled());
  expect(api.approvals).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: /Start failover|Fail over/ })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Re-check" }));
  await waitFor(() => expect(api.readiness).toHaveBeenCalledWith(expect.objectContaining({ unitId: unit.unitId, vendor })));
});

// FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §8: with the server offering execution, a FortiGate unit gets the ordinary
// Fail over button and the administrator's one dialog, worded for reset-uptime (no return step, no automatic failback).
it("a FortiGate unit the server offers execution for gets the Fail over button and the one-dialog start, with no return step", async () => {
  const fgt = { ...unit, vendor: "fortinet" as const, cluster_member_ref: "CLS-TANGO-04", executionOffered: true,
    members: [{ device_id: "opaque-1", hostname: "FW-TANGO-04", ha_role: "PRIMARY" }] };
  api.units.mockResolvedValue([fgt]);
  // The button waits for a READY readiness on record (contract section 8).
  api.runs.mockResolvedValue([readinessSummary]); api.detail.mockResolvedValue(finishedReadiness("2026-10-06T09:00:00Z"));
  api.fgtSwitch.mockResolvedValue({ state: "ON", updatedAt: "2026-12-02T16:00:00Z", executionOffered: true, canChange: true });
  asAdmin();
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" vendor="fortinet" /></ThemeProvider>);
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over" })).toBeEnabled());
  expect(screen.queryByText("Failover execution not enabled for FortiGate")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  const dialog = await screen.findByRole("dialog");
  expect(within(dialog).getByText(/diagnose sys ha reset-uptime/)).toBeInTheDocument();
  expect(within(dialog).getByText(/there is no return step/)).toBeInTheDocument();
  expect(within(dialog).queryByText(/returned to standby/)).toBeNull();
  fireEvent.change(within(dialog).getByLabelText(/Work log note/), { target: { value: "pilot FW-TANGO-04 planned failover" } });
  fireEvent.click(within(dialog).getByRole("button", { name: "Fail over now" }));
  await waitFor(() => expect(api.start).toHaveBeenCalledTimes(1));
  expect(api.approve).toHaveBeenCalledWith(expect.objectContaining({ unitId: fgt.unitId, vendor: "fortinet" }), expect.anything(), expect.anything(),
    "pilot FW-TANGO-04 planned failover", expect.anything());
});
it("a FortiGate unit whose execution the server does not offer has no Fail over button", async () => {
  api.units.mockResolvedValue([{ ...unit, vendor: "fortinet" as const, cluster_member_ref: "CLS-TANGO-04", executionOffered: false,
    canApprove: false, canStart: false, canRunReadiness: true, failoverRefusal: "FAILOVER_VENDOR_NOT_AVAILABLE",
    members: [{ device_id: "opaque-1", hostname: "FW-TANGO-04", ha_role: "PRIMARY" }] }]);
  api.fgtSwitch.mockResolvedValue({ state: "OFF", updatedAt: null, executionOffered: false, canChange: false });
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" vendor="fortinet" /></ThemeProvider>);
  expect(await screen.findByText("Failover execution not enabled for FortiGate")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /^Fail over$/ })).toBeNull();
  // The caption says the switch is off and points at the switch rendered above it (the same for a reader who cannot change it).
  const caption = document.querySelector("[data-failover-refusal-caption]") as HTMLElement;
  expect(caption).toHaveTextContent("FortiGate failover execution is switched off; a security_admin turns it on with a reason.");
  expect(caption).toHaveTextContent("The checks below describe the pair's state. The switch above turns execution on or off.");
  expect(caption.textContent).not.toContain("does not execute");
  expect(caption).toHaveAttribute("title", "FAILOVER_VENDOR_NOT_AVAILABLE");
  expect(await screen.findByText("Off")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Turn on" })).toBeNull();
});

// ---- VSX chassis refusal and stop codes in plain words (the code stays on hover or beside the words) ----
it.each([
  ["VSX_CHASSIS_MODE_CHANGED", "The chassis mode changed since the approval: request a new one"],
  ["VSX_CHASSIS_MODE_VSLS_USE_SEQUENCE", "VSLS chassis: fail over all virtual systems instead"],
  ["VIRTUAL_SYSTEM_NOT_READY", "A virtual system of this chassis is not ready"],
  ["SEQUENCE_ALREADY_RUNNING", "All virtual systems are already being failed over"],
  ["SEQUENCE_SCHEDULE_NOT_SUPPORTED", "Failing over all virtual systems cannot be scheduled"],
  ["VS_RUN_ACTIVE", "A virtual system failover is open on this cluster"],
  ["CHASSIS_RUN_ACTIVE", "A chassis run is open on this cluster"],
])("a refused chassis request %s reads in words and keeps the code and status", (code, words) => {
  expect(errorText({ status: 409, body: { code } })).toBe(`${words} (${code} (HTTP 409))`);
});
it("an invalid approval window reads in words: 30 to 120 minutes", () => {
  expect(errorText({ status: 422, body: { code: "INVALID_WINDOW" } })).toBe("The approval window must last 30 to 120 minutes.");
});
it("a refusal with words reads in words with the code and status; one without keeps the bare code and status", () => {
  expect(errorText({ status: 409, body: { code: "OPEN_INCIDENT" } })).toBe("An open failover incident blocks this; a security_admin must release it first. (OPEN_INCIDENT, HTTP 409)");
  expect(errorText({ status: 409, body: { code: "SOME_NEW_REFUSAL" } })).toBe("SOME_NEW_REFUSAL (HTTP 409)");
});
it.each([
  ["VSX_VIRTUAL_SYSTEM_NOT_MOVED", "Stopped: a virtual system did not move with the chassis"],
  ["VSX_VIRTUAL_SYSTEM_NOT_RETURNED", "Stopped: a virtual system did not settle after the return"],
  ["VSX_VIRTUAL_SYSTEM_NOT_ON_ACTIVE_MEMBER", "Stopped before the switch: a virtual system is not on the chassis's active member"],
])("a stopped chassis run %s shows its stop in words with the code on hover, never as verified", (message, words) => {
  render(<FailoverRun unit={unit} run={run({ state: "STOPPED", step: "POSTCHECK", mutationPossible: true, message, incidentRef: "incident-opaque" })} />);
  expect(screen.getByText(words)).toHaveAttribute("title", message);
  // The code stays visible beside the words (REDESIGN section 6: label + code).
  expect(screen.getByText(`· ${message}`, { exact: false })).toBeInTheDocument();
  expect(screen.getByRole("status")).not.toHaveTextContent(/^Failover verified$/);
  expect(screen.queryByText(/Evidence coverage/)).toBeNull();
});
it("a run stopped by an unknown code shows a sentence with the code in it", () => {
  render(<FailoverRun unit={unit} run={run({ state: "STOPPED", step: "POSTCHECK", mutationPossible: false, message: "SOME_FUTURE_CODE" })} />);
  expect(screen.getByText("Stopped with an unlisted code (SOME_FUTURE_CODE)")).toBeInTheDocument();
});
it("shows the stopped sequence with its failed VSID in words", async () => {
  api.units.mockResolvedValue([chassisUnit({ chassisMode: "VSLS",
    sequence: { sequenceId: "seq-opaque", state: "STOPPED", outcome: "VIRTUAL_SYSTEM_RUN_NOT_SUCCEEDED", total: 3, started: 2, vsIds: ["1", "2", "3"], currentRunId: null,
      failedVsId: "2", requestedAt: "2026-11-19T20:00:00Z", finishedAt: "2026-11-19T20:10:00Z" } })]); setup();
  expect(await screen.findByText(/Stopped: a virtual system run did not succeed \(VSID 2\)/)).toHaveAttribute("data-sequence-state", "STOPPED");
  expect(screen.queryByText(/virtual system 3 of 3/)).toBeNull();
});

it("without an incidents prop, releasing from the run view clears the incident list above it (one shared read)", async () => {
  const incident = { incidentRef: "run-opaque", clusterId: unit.clusterId, unitId: unit.unitId, cluster_member_ref: "CLS-ROMEO-01", reason: "MUTATION_STOPPED",
    openedAt: "2026-10-20T10:00:00Z", incidentActive: true, blocksEstate: false, unresolvedSends: 0, members: [] };
  api.incidents.mockResolvedValueOnce({ canRelease: true, roleNote: null, incidents: [incident] }).mockResolvedValue({ canRelease: true, roleNote: null, incidents: [] });
  api.release.mockResolvedValue({ incidentRef: "run-opaque", status: "RELEASED" });
  api.runs.mockResolvedValue([{ runId: "run-opaque", kind: "FAILOVER", state: "STOPPED" }]);
  api.detail.mockResolvedValue(run({ state: "STOPPED", step: "POSTCHECK", mutationPossible: true, incidentRef: "run-opaque", kind: "FAILOVER",
    resume: { eligible: true, refusal: null, canResume: false, businessHoursInside: false, businessHours: "08:00-20:00", state: "DONE", step: "DONE", outcome: "RETURN_VERIFIED" } }));
  setup();
  const card = await screen.findByRole("group", { name: "Failover incident run-opaque" });
  const runButton = await waitFor(() => { const el = document.querySelector("[data-run-release-incident] button"); expect(el).not.toBeNull(); return el as HTMLElement; });
  expect(within(card).getByRole("button", { name: "Release incident" })).toBeInTheDocument();
  fireEvent.click(runButton);
  fireEvent.change(await screen.findByLabelText(/Reason/), { target: { value: "Verified out of band" } });
  await waitFor(() => expect(within(screen.getByRole("dialog")).getByRole("button", { name: "Release" })).toBeEnabled());
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Release" }));
  await waitFor(() => expect(api.release).toHaveBeenCalledWith("run-opaque", "Verified out of band"));
  await waitFor(() => expect(screen.queryByRole("group", { name: "Failover incident run-opaque" })).toBeNull());
  expect(document.querySelector("[data-run-release-incident]")).toBeNull();
});

// ---- PO priority 5 (2026-12-01): the HA pair verdict in the header of an ASA / FortiGate failover detail ----
const pairFacts = (vendor: string, extra: Record<string, unknown> = {}) => ({ vendor, state: "HEALTHY", reason: null, sync: "UNKNOWN", syncReason: "NOT_COLLECTED", syncObservedAt: null,
  syncBasis: null, members: [{ device_id: "opaque-1", role: "active" }, { device_id: "opaque-2", role: "standby" }], ...extra });
const pairSummary = (vendor: string, haView?: unknown) => [{ ...unit, vendor, activeWindow: false, lastRunState: null, lastRunOutcome: null, lastRunAt: null, canRunReadiness: true,
  readinessAvailable: true, readiness: null, ...(haView ? { haView } : {}) }] as never;
const pairPanel = (vendor: "cisco_asa" | "fortinet" | "check_point" | "palo_alto", summaryRows?: never) => {
  api.units.mockResolvedValue([{ ...unit, vendor, canApprove: false, canStart: false, canSchedule: false, canRunReadiness: true,
    ...(vendor === "cisco_asa" || vendor === "fortinet" ? { failoverRefusal: "FAILOVER_VENDOR_NOT_AVAILABLE" } : {}) }]);
  return render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" vendor={vendor} summaryRows={summaryRows} /></ThemeProvider>);
};
it.each(["cisco_asa", "fortinet"] as const)("the %s detail header carries the pair verdict of the cluster's summary row", async vendor => {
  const { container } = pairPanel(vendor, pairSummary(vendor, pairFacts(vendor)));
  await screen.findByText(/Failover execution not enabled/);
  const header = container.querySelector("[data-failover-detail-header]") as HTMLElement;
  const pair = header.querySelector(`[data-ha-pair='${vendor}']`) as HTMLElement;
  expect(pair).not.toBeNull();
  expect(within(pair).getByText("Pair healthy")).toBeInTheDocument();
  expect(pair.querySelectorAll("[data-ha-member]")).toHaveLength(2);
  expect(screen.getByText(`Failover execution not enabled for ${vendor === "cisco_asa" ? "Cisco ASA" : "FortiGate"}`)).toBeInTheDocument();
});
it("a degraded pair is degraded in the detail header, with the reason in words", async () => {
  const { container } = pairPanel("cisco_asa", pairSummary("cisco_asa", pairFacts("cisco_asa", { state: "DEGRADED", reason: "ROLES_NOT_COMPLEMENTARY" })));
  await screen.findByText(/Failover execution not enabled/);
  const pair = container.querySelector("[data-failover-detail-header] [data-ha-pair]") as HTMLElement;
  expect(pair).toHaveTextContent("Pair degraded");
  expect(pair).toHaveTextContent("Both members report the same role");
  expect(pair).not.toHaveTextContent("Pair healthy");
});
it.each([["no summary rows were passed", undefined], ["the summary row carries no pair facts", pairSummary("fortinet")]] as const)(
  "a FortiGate detail where %s says the pair state is unknown, never healthy", async (_why, rows) => {
    const { container } = pairPanel("fortinet", rows as never);
    await screen.findByText(/Failover execution not enabled/);
    const pair = container.querySelector("[data-failover-detail-header] [data-ha-pair]") as HTMLElement;
    expect(pair).toHaveTextContent("Pair state unknown");
    expect(pair).not.toHaveTextContent("Pair healthy");
  });
it("a readiness run newer than the listed one asks the owner of the pair facts to re-read them, so the header verdict is not left stale", async () => {
  const stale = vi.fn();
  api.runs.mockResolvedValue([readinessSummary]); api.detail.mockResolvedValue(finishedReadiness("2026-10-06T09:30:00Z"));
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" initialUnitId={unit.unitId} summaryRows={[]} onSummaryStale={stale} /></ThemeProvider>);
  await waitFor(() => expect(stale).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(api.units).toHaveBeenCalledTimes(2));
});
it("a parent re-render with a new onSummaryStale identity does not re-read the failover endpoints", async () => {
  api.runs.mockResolvedValue([readinessSummary]); api.detail.mockResolvedValue(finishedReadiness("2026-10-06T09:30:00Z"));
  const tree = (cb: () => void) => <ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" initialUnitId={unit.unitId} summaryRows={[]} onSummaryStale={cb} /></ThemeProvider>;
  const first = vi.fn(), second = vi.fn();
  const view = render(tree(first));
  await waitFor(() => expect(first).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(api.units).toHaveBeenCalledTimes(2));
  const units = api.units.mock.calls.length, runs = api.runs.mock.calls.length, incidents = api.incidents.mock.calls.length;
  view.rerender(tree(second)); view.rerender(tree(vi.fn()));
  await act(async () => { await new Promise(r => setTimeout(r, 50)); });
  expect(api.units).toHaveBeenCalledTimes(units); expect(api.runs).toHaveBeenCalledTimes(runs); expect(api.incidents).toHaveBeenCalledTimes(incidents);
  expect(first).toHaveBeenCalledTimes(1); expect(second).not.toHaveBeenCalled();
});
it.each(["check_point", "palo_alto"] as const)("a %s detail header carries no pair verdict (unchanged)", async vendor => {
  const { container } = pairPanel(vendor, pairSummary(vendor, pairFacts(vendor)));
  await screen.findByLabelText(/failover$/);
  await waitFor(() => expect(container.querySelector("[data-failover-detail-header]")).not.toBeNull());
  expect(container.querySelector("[data-ha-pair]")).toBeNull();
});
