import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { CpFailoverRunDetail, CpFailoverUnit } from "../src/auth/adminApi";

const api = vi.hoisted(() => ({ incidents: vi.fn(), release: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn(),
  listFailoverIncidents: api.incidents, releaseFailoverIncident: api.release }));
const { FailoverRunView } = await import("../src/product-modules/operations/failover/FailoverRunView");

afterEach(() => { cleanup(); vi.useRealTimers(); });
beforeEach(() => { vi.resetAllMocks(); api.release.mockResolvedValue({ incidentRef: "run-opaque", status: "RELEASED" }); });
const unit = { clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", vendor: "check_point" as const, canApprove: true, canStart: true, canSchedule: false, masked: false,
  members: [{ device_id: "m1", hostname: "FW-ROMEO-01", ha_role: "ACTIVE" }, { device_id: "m2", hostname: "FW-ROMEO-02", ha_role: "STANDBY" }] } as CpFailoverUnit;
const run = (over: Partial<CpFailoverRunDetail> = {}): CpFailoverRunDetail => ({ runId: "run-opaque", approvalId: "a", scheduledFor: "2026-11-23T09:00:00Z", state: "STOPPED", step: "PRECHECK",
  outcome: null, failedCheck: null, message: "COMMAND_GATE_UNAVAILABLE", steps: [], checks: [], mutationPossible: false, ...over });
const post = (status: "PASS" | "FAIL", no: number) => ["m1", "m2"].map((device, i) => ({ checkNo: no, phase: "post", status, result: status, title: `Post ${no}`, member: `Member ${i + 1}`,
  device_id: device, hostname: i === 0 ? "FW-ROMEO-01" : "FW-ROMEO-02", cluster_member_ref: "CLS-ROMEO-01", summary: "x", blocking: true, derived: "{}", observedAt: "2026-11-23T09:05:00Z" }));

it("stopped before anything was sent: says so, shows the code, no resume block and no empty phase groups", () => {
  const { container } = render(<FailoverRunView unit={unit} run={run({ resume: { eligible: false, refusal: "RESUME_RUN_NOT_ELIGIBLE", canResume: false, businessHoursInside: false, businessHours: "08:00-20:00" } })} />);
  expect(screen.getByRole("status")).toHaveTextContent("Stopped before anything was sent");
  expect(screen.getByText("Nothing was sent to a device.")).toBeInTheDocument();
  expect(screen.getByText(/Command gate unavailable · COMMAND_GATE_UNAVAILABLE|COMMAND_GATE_UNAVAILABLE/)).toBeInTheDocument();
  expect(screen.queryByLabelText("Resume return step")).toBeNull();
  expect(screen.queryByText(/Resume is not available/)).toBeNull();
  expect(container.querySelectorAll("[data-run-group]").length).toBe(0);
  expect(screen.queryByText("Not evaluated")).toBeNull();
  expect(screen.getByText("Nothing more is sent.")).toBeInTheDocument();
});

it("shows six steps in plain words and the run id only under Technical details", () => {
  const { container } = render(<FailoverRunView unit={unit} run={run({ state: "POSTCHECK", step: "POSTCHECK", message: null })} />);
  for (const step of ["Pre-checks", "Switch", "Roles confirmed", "Post-checks", "Return", "Final checks"]) expect(screen.getAllByText(step).length).toBeGreaterThan(0);
  expect(screen.getByRole("status")).toHaveTextContent(/^Failing over/);
  const details = container.querySelector("details:last-of-type") as HTMLElement;
  expect(details).toHaveTextContent("Technical details");
  expect(details).toHaveTextContent("Run: run-opaque");
  expect(screen.getAllByText(/Session continuity: not evaluated/)).toHaveLength(1);
});

it("DONE shows the outcome card with the roles, the required checks and no session-continuity claim", () => {
  const { container } = render(<FailoverRunView unit={unit} run={run({ state: "DONE", step: "DONE", outcome: "SUCCESS", message: null, lastConfirmedRoles: { m1: "STANDBY", m2: "ACTIVE" },
    checks: [...post("PASS", 1), ...post("PASS", 2)] as never })} />);
  const card = container.querySelector("[data-run-outcome='verified']") as HTMLElement;
  expect(card).toHaveTextContent("Failover verified · roles now FW-ROMEO-01 standby, FW-ROMEO-02 active");
  expect(card).toHaveTextContent("4 of 4 required checks passed · session continuity not evaluated");
  expect(container.querySelector("[data-run-group='post']")).toHaveTextContent("2 passed, 0 failed");
});

it("stopped after the switch names the incident and offers the resume button when the server allows it", () => {
  render(<FailoverRunView unit={unit} run={run({ mutationPossible: true, incidentRef: "incident-opaque", message: "POSTCHECK_FAILED", lastConfirmedRoles: { m1: "DOWN" },
    resume: { eligible: true, refusal: null, canResume: true, businessHoursInside: false, businessHours: "08:00-20:00", formerActiveRef: "m1", peerRef: "m2" },
    checks: post("FAIL", 8) as never })} />);
  expect(screen.getByRole("status")).toHaveTextContent("Stopped after the switch - action needed");
  expect(screen.getByText(/Incident: incident-opaque/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Resume return step" })).toBeInTheDocument();
  expect(screen.getByText(/Failed or unknown check: Post 8 · \w+ · FW-ROMEO-01, FW-ROMEO-02/)).toBeInTheDocument();
});

it("an unknown mutation state is worded as unknown, never as nothing sent", () => {
  render(<FailoverRunView unit={unit} run={run({ mutationPossible: undefined })} />);
  expect(screen.getByRole("status")).toHaveTextContent("it is not known whether anything was sent");
  expect(screen.queryByText("Nothing was sent to a device.")).toBeNull();
});

const failRow = (device: string, hostname: string | null, over: Record<string, unknown> = {}) => ({ checkNo: 8, phase: "post", status: "FAIL", result: "FAIL", title: "Post 8", member: "x",
  device_id: device, hostname, cluster_member_ref: "CLS-ROMEO-01", summary: "x", blocking: true, derived: "{}", observedAt: "2026-11-23T09:05:00Z", ...over });

it("names the member of a failed check from the unit, never the raw reference", () => {
  render(<FailoverRunView unit={unit} run={run({ mutationPossible: true, message: "POSTCHECK_FAILED", checks: [failRow("m2", null)] as never })} />);
  expect(screen.getByText(/Failed or unknown check: Post 8 · \w+ · FW-ROMEO-02$/)).toBeInTheDocument();
});

it("a check of a device that is not a member of the unit says Unknown member and never prints the id", () => {
  const { container } = render(<FailoverRunView unit={unit} run={run({ mutationPossible: true, message: "POSTCHECK_FAILED", checks: [failRow("device-not-in-unit", null)] as never })} />);
  expect(screen.getByText(/Failed or unknown check: Post 8 · \w+ · Unknown member$/)).toBeInTheDocument();
  expect(container.textContent).not.toContain("device-not-in-unit");
});

it("a masked unit names the failed check's member by its masked label", () => {
  const masked = { ...unit, masked: true, members: [{ device_id: "m1", hostname: null, ha_role: "ACTIVE" }, { device_id: "m2", hostname: null, ha_role: "STANDBY" }],
    maskedMembers: [{ device_id: "m1", ha_role: "ACTIVE", maskedLabel: "FW-TANGO-04" }, { device_id: "m2", ha_role: "STANDBY", maskedLabel: "FW-TANGO-05" }] } as CpFailoverUnit;
  render(<FailoverRunView unit={masked} run={run({ mutationPossible: true, message: "POSTCHECK_FAILED", checks: [failRow("m1", null)] as never })} />);
  expect(screen.getByText(/Failed or unknown check: Post 8 · \w+ · FW-TANGO-04$/)).toBeInTheDocument();
});

it("each phase group says when its newest check was observed, or that the time is not recorded", () => {
  const recent = new Date(Date.now() - 5 * 60_000).toISOString();
  const older = new Date(Date.now() - 3 * 3_600_000).toISOString();
  const pre = (observedAt: string | null) => failRow("m1", "FW-ROMEO-01", { phase: "pre", status: "PASS", result: "PASS", checkNo: 1, title: "Pre 1", observedAt });
  const { container } = render(<FailoverRunView unit={unit} run={run({ state: "POSTCHECK", message: null, checks: [
    pre(older), { ...pre(recent), checkNo: 2, title: "Pre 2" },
    failRow("m1", "FW-ROMEO-01", { phase: "post", status: "PASS", result: "PASS", checkNo: 3, title: "Post 3", observedAt: undefined }),
    failRow("m1", "FW-ROMEO-01", { phase: "final", status: "PASS", result: "PASS", checkNo: 4, title: "Final 4", observedAt: older }),
  ] as never })} />);
  const text = (key: string) => container.querySelector(`[data-run-group='${key}'] [data-run-group-observed]`) as HTMLElement;
  expect(text("pre")).toHaveTextContent("observed 5 min ago");
  expect(text("pre").getAttribute("title")).toMatch(/GMT\+3/);
  expect(text("post")).toHaveTextContent("observation time not recorded");
  expect(text("final")).toHaveTextContent("observed 3 h ago");
});

it.each([
  ["RETURN_PREEMPTION_POSSIBLE", "the cluster is not in Active Up mode"],
  ["UNEXPECTED_ROLES", "Unexpected roles after the return command"],
  ["RETURN_TIMEOUT", "did not rejoin as Standby within 60 s"],
  ["OUTCOME_UNCERTAIN", "outcome is uncertain. It is not resent"],
])("the Reason line words %s and keeps the code beside it", (code, sentence) => {
  render(<FailoverRunView unit={unit} run={run({ mutationPossible: true, message: code })} />);
  const line = screen.getByText(/^Reason:/);
  expect(line).toHaveTextContent(sentence);
  expect(line).toHaveTextContent(`· ${code}`);
});

it("a run whose window ended while its job waited for a worker says so in words, not a bare code", () => {
  render(<FailoverRunView unit={unit} run={run({ outcome: "WINDOW_EXPIRED", message: "WINDOW_EXPIRED_QUEUED:4" })} />);
  expect(screen.getByRole("status")).toHaveTextContent("Stopped before anything was sent");
  const line = screen.getByText(/^Reason:/);
  expect(line).toHaveTextContent("Did not start: waited 4 min for a worker behind routine collections; nothing was changed on the device.");
  expect(screen.getByText("Nothing was sent to a device.")).toBeInTheDocument();
});

it("an unknown stop code reads as an unlisted code: a sentence with the code in it, the code once", () => {
  render(<FailoverRunView unit={unit} run={run({ mutationPossible: true, message: "SOME_FUTURE_CODE" })} />);
  expect(screen.getByText(/^Reason:/).textContent).toBe("Reason: Stopped with an unlisted code (SOME_FUTURE_CODE)");
});

it("a FAILED_PRECHECK run stopped with OVERRIDE_ENABLED words the Reason line and leaves the failed check line as it was", () => {
  const pre = post("FAIL", 8).map(c => ({ ...c, phase: "pre", title: "Switch preconditions" }));
  render(<FailoverRunView unit={unit} run={run({ outcome: "FAILED_PRECHECK", message: "OVERRIDE_ENABLED", checks: pre as never })} />);
  const line = screen.getByText(/^Reason:/);
  expect(line).toHaveTextContent("HA override is enabled in the HA configuration, which the switch preconditions do not allow");
  expect(line).toHaveTextContent("· OVERRIDE_ENABLED");
  expect(screen.getByText(/Failed or unknown check: Switch preconditions · \w+ · FW-ROMEO-01, FW-ROMEO-02/)).toBeInTheDocument();
});

const resumeOf = (over: object) => ({ eligible: true, refusal: null, canResume: false, businessHoursInside: false, businessHours: "08:00-20:00", ...over }) as CpFailoverRunDetail["resume"];
const verified = () => run({ mutationPossible: true, incidentRef: "run-opaque", resume: resumeOf({ state: "DONE", step: "DONE", outcome: "RETURN_VERIFIED" }) });
const memberUp = () => run({ mutationPossible: true, incidentRef: "run-opaque",
  resume: resumeOf({ state: "STOPPED", step: "READING_STATE", outcome: "RESUME_MEMBER_NOT_DOWN", message: "RESUME_MEMBER_NOT_DOWN" }) });
const open = { incidentRef: "run-opaque", clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", maskedName: "CLS-ROMEO-01", reason: "MUTATION_STOPPED",
  openedAt: "2026-11-23T09:00:00Z", incidentActive: true, blocksEstate: false, unresolvedSends: 0, members: [{ device_id: "m1" }, { device_id: "m2" }] };
const incidentsFor = (canRelease: boolean, incidents: unknown[] = [open]) => api.incidents.mockResolvedValue({ canRelease, roleNote: null, incidents });
const settle = () => act(async () => { await new Promise(resolve => setTimeout(resolve, 20)); });
const releaseButton = () => screen.queryByRole("button", { name: "Release incident" });

it("a run that has not started reads Scheduled for, a started one reads Started", () => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-11-23T08:00:00Z"));
  const first = render(<FailoverRunView unit={unit} run={run({ state: "PLANNED", step: "PLANNED", message: null, scheduledFor: "2026-11-23T20:00:00Z" })} />);
  expect(first.container.querySelector("[data-run-facts]")).toHaveTextContent(/^Scheduled for 2026-11-23 23:00 GMT\+3/);
  first.unmount();
  for (const state of ["PRECHECK", "POSTCHECK", "DONE", "STOPPED"] as const) {
    const view = render(<FailoverRunView unit={unit} run={run({ state, step: state, scheduledFor: "2026-11-23T09:00:00Z" })} />);
    expect(view.container.querySelector("[data-run-facts]")).toHaveTextContent(/^Started 2026-11-23 12:00 GMT\+3/);
    view.unmount();
  }
});

it.each([["RETURN_VERIFIED", verified], ["RESUME_MEMBER_NOT_DOWN", memberUp]])("%s with an open incident and canRelease offers Release incident", async (_name, make) => {
  incidentsFor(true);
  render(<FailoverRunView unit={unit} run={make()} />);
  expect(await screen.findByRole("button", { name: "Release incident" })).toBeInTheDocument();
  expect(api.incidents).toHaveBeenCalledTimes(1);
});

it.each([
  ["no canRelease", () => verified(), () => unit, () => incidentsFor(false)],
  ["a masked session", () => verified(), () => ({ ...unit, masked: true }) as CpFailoverUnit, () => incidentsFor(true)],
  ["the incident already released", () => verified(), () => unit, () => incidentsFor(true, [])],
  ["another run's incident", () => verified(), () => unit, () => incidentsFor(true, [{ ...open, incidentRef: "run-other" }])],
  ["an unreadable incidents read", () => verified(), () => unit, () => api.incidents.mockRejectedValue({ status: 500 })],
  ["a stopped run without a verified return", () => run({ mutationPossible: true, incidentRef: "run-opaque",
    resume: resumeOf({ state: "STOPPED", outcome: "RETURN_TIMEOUT", message: "RETURN_TIMEOUT" }) }), () => unit, () => incidentsFor(true)],
  ["a resume still running", () => run({ mutationPossible: true, incidentRef: "run-opaque", resume: resumeOf({ state: "RETURNING" }) }), () => unit, () => incidentsFor(true)],
  ["a stopped run that was never resumed", () => run({ mutationPossible: true, incidentRef: "run-opaque", resume: resumeOf({ canResume: true }) }), () => unit, () => incidentsFor(true)],
  ["a Cisco ASA unit", () => verified(), () => ({ ...unit, vendor: "cisco_asa" }) as CpFailoverUnit, () => incidentsFor(true)],
])("no Release incident for %s", async (_name, make, unitOf, setup) => {
  setup();
  render(<FailoverRunView unit={unitOf()} run={make()} />);
  await settle();
  expect(releaseButton()).toBeNull();
});

it("a read-only run view (the history) never offers it and does not read the incidents", async () => {
  incidentsFor(true);
  render(<FailoverRunView unit={unit} run={verified()} resumeActions={false} />);
  await settle();
  expect(releaseButton()).toBeNull();
  expect(api.incidents).not.toHaveBeenCalled();
});

it("the dialog needs a reason, posts it to the release route and reloads the run and the incidents", async () => {
  const onChanged = vi.fn();
  api.incidents.mockResolvedValueOnce({ canRelease: true, roleNote: null, incidents: [open] }).mockResolvedValue({ canRelease: true, roleNote: null, incidents: [] });
  render(<FailoverRunView unit={unit} run={verified()} onChanged={onChanged} />);
  fireEvent.click(await screen.findByRole("button", { name: "Release incident" }));
  const dialog = within(screen.getByRole("dialog"));
  const confirm = dialog.getByRole("button", { name: "Release" });
  expect(confirm).toBeDisabled();
  fireEvent.change(dialog.getByLabelText(/Reason/), { target: { value: "   " } });
  expect(confirm).toBeDisabled();
  fireEvent.change(dialog.getByLabelText(/Reason/), { target: { value: "  Former active verified out of band  " } });
  fireEvent.click(confirm); fireEvent.click(confirm);
  await waitFor(() => expect(api.release).toHaveBeenCalledTimes(1));
  expect(api.release).toHaveBeenCalledWith("run-opaque", "Former active verified out of band");
  await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
  await waitFor(() => expect(api.incidents).toHaveBeenCalledTimes(2));
  await waitFor(() => expect(releaseButton()).toBeNull());
});

it("a refused release shows the server code, keeps the dialog open and does not reload", async () => {
  const onChanged = vi.fn();
  incidentsFor(true);
  api.release.mockRejectedValue({ body: { code: "RUN_STILL_OWNED" } });
  render(<FailoverRunView unit={unit} run={memberUp()} onChanged={onChanged} />);
  fireEvent.click(await screen.findByRole("button", { name: "Release incident" }));
  fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Reviewed" } });
  await waitFor(() => expect(screen.getByRole("button", { name: "Release" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Release" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("RUN_STILL_OWNED");
  expect(screen.getByRole("dialog")).toBeInTheDocument();
  expect(onChanged).not.toHaveBeenCalled();
});

it("uses the screen's shared incidents read when one is handed down", async () => {
  const reload = vi.fn();
  render(<FailoverRunView unit={unit} run={verified()} incidents={{ data: { canRelease: true, roleNote: null, incidents: [open] }, reload }} />);
  fireEvent.click(await screen.findByRole("button", { name: "Release incident" }));
  fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: "Verified" } });
  await waitFor(() => expect(screen.getByRole("button", { name: "Release" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Release" }));
  await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  expect(api.incidents).not.toHaveBeenCalled();
});

const sharedOf = (data: { canRelease: boolean; roleNote: null; incidents: unknown[] } | null, reload = vi.fn()) => ({ data: data as never, reload });
const view = (shared: ReturnType<typeof sharedOf>) => <FailoverRunView unit={unit} run={verified()} incidents={shared} />;

it("a shared read that misses the run's open incident is reloaded once, and not again when the shared object is recreated", async () => {
  const reload = vi.fn();
  const first = render(view(sharedOf({ canRelease: true, roleNote: null, incidents: [] }, reload)));
  await settle();
  expect(reload).toHaveBeenCalledTimes(1);
  for (let i = 0; i < 3; i++) first.rerender(view(sharedOf({ canRelease: true, roleNote: null, incidents: [] }, reload)));
  await settle();
  expect(reload).toHaveBeenCalledTimes(1);
  expect(releaseButton()).toBeNull();
  // the reload answers: the incident is now open, the button appears and nothing reloads again
  first.rerender(view(sharedOf({ canRelease: true, roleNote: null, incidents: [open] }, reload)));
  expect(await screen.findByRole("button", { name: "Release incident" })).toBeInTheDocument();
  expect(reload).toHaveBeenCalledTimes(1);
});

it("a shared read that still lists an incident the run no longer has is reloaded once", async () => {
  const reload = vi.fn();
  const cleared = () => <FailoverRunView unit={unit} run={{ ...verified(), incidentRef: null }} incidents={sharedOf({ canRelease: true, roleNote: null, incidents: [open] }, reload)} />;
  const first = render(cleared());
  await settle();
  expect(reload).toHaveBeenCalledTimes(1);
  first.rerender(cleared()); first.rerender(cleared());
  await settle();
  expect(reload).toHaveBeenCalledTimes(1);
});

it("an agreeing or not yet answered shared read does not reload", async () => {
  const reload = vi.fn();
  const agree = render(view(sharedOf({ canRelease: true, roleNote: null, incidents: [open] }, reload)));
  await settle(); agree.unmount();
  render(view(sharedOf(null, reload)));
  await settle();
  expect(reload).not.toHaveBeenCalled();
});

// ---- "Checks before and after" (FAILOVER_EXECUTION_CP_CONTRACT.md section 6) -------------------------------------------------
const baRow = (no: number, device: string, phase: string, status: string, over: Record<string, unknown> = {}) => ({ checkNo: no, phase, status, result: status, title: `Check ${no}`,
  member: "x", device_id: device, hostname: device === "m1" ? "FW-ROMEO-01" : "FW-ROMEO-02", cluster_member_ref: "CLS-ROMEO-01", summary: `${phase} says ${status.toLowerCase()}`,
  blocking: true, derived: "{}", observedAt: "2026-12-01T09:00:00Z", ...over });
const baTable = (container: HTMLElement) => container.querySelector("[data-run-before-after]") as HTMLElement;

it("a DONE Check Point run shows the table under the stepper and before the three groups, which stay", () => {
  const { container } = render(<FailoverRunView unit={unit} run={run({ state: "DONE", step: "DONE", outcome: "SUCCESS", message: null, checks: [
    baRow(1, "m1", "pre", "PASS"), baRow(1, "m1", "post", "PASS"), baRow(1, "m1", "post_return", "PASS"),
    baRow(2, "m1", "pre", "PASS"), baRow(2, "m1", "post", "WARN"), baRow(2, "m2", "pre", "FAIL"), baRow(2, "m2", "final", "PASS", { derived: "RAW-DERIVED-TEXT" }),
  ] as never })} />);
  const table = baTable(container);
  expect(table).toHaveAttribute("data-run-before-after", "table");
  expect(within(table).getByRole("columnheader", { name: "Check" })).toBeInTheDocument();
  for (const label of ["Member", "Before", "After", "Result"]) expect(within(table).getByRole("columnheader", { name: label })).toBeInTheDocument();
  expect(table.querySelector("[data-before-after-counts]")).toHaveTextContent("3 checks compared: 1 unchanged, 1 changed, 0 worse, 1 recovered, 0 not compared");
  const rows = [...table.querySelectorAll("[data-before-after-row]")];
  expect(rows.map(r => r.getAttribute("data-result"))).toEqual(["Unchanged", "Changed", "Recovered"]);
  expect(rows[2]).toHaveTextContent("2. Check 2");
  expect(rows[2]).toHaveTextContent("FW-ROMEO-02");
  expect(table.textContent).not.toContain("RAW-DERIVED-TEXT");
  expect(table.textContent).not.toMatch(/ ago|min ago/);
  const groups = [...container.querySelectorAll("[data-run-group]")].map(g => g.getAttribute("data-run-group"));
  expect(groups).toEqual(["pre", "post", "final"]);
  const position = table.compareDocumentPosition(container.querySelector("[data-run-group='pre']") as Element);
  expect(position & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

it("a stopped FortiGate run (outcome uncertain) shows the table and keeps the failed check line", () => {
  const fgt = { ...unit, vendor: "fortinet" as const, members: [{ device_id: "m1", hostname: "FW-TANGO-04", ha_role: "ACTIVE" }, { device_id: "m2", hostname: "FW-TANGO-05", ha_role: "STANDBY" }] } as CpFailoverUnit;
  const { container } = render(<FailoverRunView unit={fgt} resumeActions={false} run={run({ mutationPossible: true, message: "OUTCOME_UNCERTAIN", step: "POSTCHECK", checks: [
    baRow(3, "m1", "pre", "PASS", { hostname: "FW-TANGO-04" }), baRow(3, "m1", "post", "UNKNOWN", { hostname: "FW-TANGO-04" }),
    baRow(4, "m2", "pre", "PASS", { hostname: "FW-TANGO-05" }),
  ] as never })} />);
  const table = baTable(container);
  const rows = [...table.querySelectorAll("[data-before-after-row]")];
  expect(rows.map(r => r.getAttribute("data-result"))).toEqual(["Worse", "Not compared"]);
  expect(rows[0]).toHaveTextContent("not evaluated");
  expect(rows[0]).not.toHaveTextContent(/After\s*Pass/);
  expect(rows[1]).toHaveTextContent("no after row yet");
  expect(table.querySelector("[data-before-after-counts]")).toHaveTextContent("1 check compared: 0 unchanged, 0 changed, 1 worse, 1 not compared");
  expect(screen.getByText(/Failed or unknown check: Check 3 · UNKNOWN · FW-TANGO-04$/)).toBeInTheDocument();
});

it("a Palo Alto run shows the table", () => {
  const pan = { ...unit, vendor: "palo_alto" as const } as CpFailoverUnit;
  const { container } = render(<FailoverRunView unit={pan} resumeActions={false} run={run({ state: "DONE", step: "DONE", message: null, checks: [baRow(1, "m1", "pre", "PASS"), baRow(1, "m1", "final", "PASS")] as never })} />);
  expect(baTable(container).querySelectorAll("[data-before-after-row]")).toHaveLength(1);
  expect(baTable(container)).toHaveTextContent("Unchanged");
});

it("a masked unit names the table's members by their masked labels", () => {
  const masked = { ...unit, masked: true, members: [{ device_id: "m1", hostname: null, ha_role: "ACTIVE" }, { device_id: "m2", hostname: null, ha_role: "STANDBY" }],
    maskedMembers: [{ device_id: "m1", ha_role: "ACTIVE", maskedLabel: "FW-TANGO-04" }, { device_id: "m2", ha_role: "STANDBY", maskedLabel: "FW-TANGO-05" }] } as CpFailoverUnit;
  const { container } = render(<FailoverRunView unit={masked} resumeActions={false} run={run({ state: "DONE", step: "DONE", message: null,
    checks: [baRow(1, "m1", "pre", "PASS", { hostname: null }), baRow(1, "m1", "final", "PASS", { hostname: null })] as never })} />);
  expect(baTable(container)).toHaveTextContent("FW-TANGO-04");
  expect(container.textContent).not.toContain("FW-ROMEO");
});

it("more than 60 rows show the first 60, say +N more and Show all lists the rest", () => {
  const checks = Array.from({ length: 31 }, (_, i) => i + 1).flatMap(no => ["m1", "m2"].flatMap(device => [baRow(no, device, "pre", "PASS"), baRow(no, device, "final", "PASS")]));
  const { container } = render(<FailoverRunView unit={unit} resumeActions={false} run={run({ state: "DONE", step: "DONE", message: null, checks: checks as never })} />);
  const table = baTable(container);
  expect(table.querySelectorAll("[data-before-after-row]")).toHaveLength(60);
  expect(table.querySelector("[data-before-after-more]")).toHaveTextContent("+2 more");
  fireEvent.click(within(table).getByRole("button", { name: "Show all" }));
  expect(table.querySelectorAll("[data-before-after-row]")).toHaveLength(62);
  expect(table.querySelector("[data-before-after-more]")).toBeNull();
});

it("a planned run, and a run with no pre-check row, say so instead of showing an empty table", () => {
  const planned = render(<FailoverRunView unit={unit} resumeActions={false} run={run({ state: "PLANNED", step: "PLANNED", message: null, checks: [baRow(1, "m1", "pre", "PASS")] as never })} />);
  expect(baTable(planned.container)).toHaveTextContent("No pre-check values recorded for this run");
  expect(planned.container.querySelector("table")).toBeNull();
  planned.unmount();
  const noPre = render(<FailoverRunView unit={unit} resumeActions={false} run={run({ state: "POSTCHECK", step: "POSTCHECK", message: null, checks: [baRow(1, "m1", "post", "PASS")] as never })} />);
  expect(baTable(noPre.container)).toHaveTextContent("No pre-check values recorded for this run");
  expect(noPre.container.querySelector("table")).toBeNull();
});

// Palo Alto's check 6 (Sessions carried) blocks, so its run reports that check and never "session continuity not evaluated".
const panUnit = { ...unit, vendor: "palo_alto" as const } as CpFailoverUnit;
const carried = (over: Record<string, unknown> = {}) => ({ status: "PASS", preCount: 1000, postCount: 900, source: "session meter", reason: null, ...over });

it("Palo Alto, DONE: the outcome card carries the run's own Sessions carried result with both counts, the threshold and the source", () => {
  const { container } = render(<FailoverRunView unit={panUnit} run={run({ state: "DONE", step: "DONE", outcome: "SUCCESS", message: null, lastConfirmedRoles: { m1: "STANDBY", m2: "ACTIVE" },
    checks: [...post("PASS", 1), ...post("PASS", 2)] as never, sessionsCarried: carried() as never })} />);
  const card = container.querySelector("[data-run-outcome='verified']") as HTMLElement;
  expect(card).toHaveTextContent("4 of 4 required checks passed · Sessions carried: PASS · before 1000, after 900 (≥ 80 % required) · source session meter");
  expect(container.textContent).not.toMatch(/continuity/i);
  expect(container.textContent).not.toMatch(/survived/i);
  expect(screen.getAllByText(/Sessions carried/)).toHaveLength(1);
});

it("Palo Alto: the session info source and a FAIL result are printed as stored", () => {
  const { container } = render(<FailoverRunView unit={panUnit} run={run({ sessionsCarried: carried({ status: "FAIL", postCount: 100, source: "session info" }) as never })} />);
  expect(container.querySelector("[data-run-sessions]")).toHaveTextContent("Sessions carried: FAIL · before 1000, after 100 (≥ 80 % required) · source session info");
});

it("Palo Alto, UNKNOWN: says not evaluated with the reason in words, no counts, nothing verified", () => {
  const { container } = render(<FailoverRunView unit={panUnit} run={run({ sessionsCarried: carried({ status: "UNKNOWN", preCount: null, postCount: null, source: null, reason: "mixed_sources" }) as never })} />);
  const line = container.querySelector("[data-run-sessions]") as HTMLElement;
  expect(line).toHaveTextContent("Sessions carried: not evaluated · the counts came from different reads and were not compared");
  expect(line.textContent).not.toMatch(/\d|verified|survived|continuity/i);
});

it("Palo Alto: a closed reason with no words is printed as it came", () => {
  const { container } = render(<FailoverRunView unit={panUnit} run={run({ sessionsCarried: carried({ status: "UNKNOWN", preCount: null, postCount: null, source: null, reason: "not_collected" }) as never })} />);
  expect(container.querySelector("[data-run-sessions]")).toHaveTextContent("Sessions carried: not evaluated · the session count was not read");
});

it("Palo Alto, a run that is not DONE: NOT_RUN and an answer without the field read the same, never 'Session continuity'", () => {
  for (const over of [{ sessionsCarried: carried({ status: "NOT_RUN", preCount: null, postCount: null, source: null }) as never }, {}]) {
    const { container, unmount } = render(<FailoverRunView unit={panUnit} run={run({ state: "POSTCHECK", step: "POSTCHECK", message: null, ...over })} />);
    expect(container.querySelector("[data-run-sessions]")).toHaveTextContent(/^Sessions carried: not evaluated$/);
    expect(screen.queryByText(/Session continuity/)).toBeNull();
    unmount();
  }
});

it("Check Point and FortiGate keep their exact session-continuity words", () => {
  for (const vendor of ["check_point", "fortinet"] as const) {
    const { container, unmount } = render(<FailoverRunView unit={{ ...unit, vendor } as CpFailoverUnit}
      run={run({ state: "POSTCHECK", step: "POSTCHECK", message: null, sessionContinuity: "NOT_EVALUATED" })} />);
    expect(container.querySelector("[data-run-sessions]")).toHaveTextContent("Session continuity: not evaluated");
    unmount();
  }
});

// Run times (FAILOVER_EXECUTION_CP_CONTRACT.md, amendment 2026-12-13): the server's stored stamps; the view never reads the clock for a stored run.
const { formatStamp } = await import("../src/ui-kit/time");
const RELEASED = "2026-12-01T10:00:00Z", ENDED = "2026-12-01T10:01:35Z";
const timesLine = () => screen.getByTestId("run-times").textContent;

it("a finished run says when it was released, when it ended and how long it took", () => {
  render(<FailoverRunView unit={unit} run={run({ state: "DONE", step: "DONE", outcome: "SUCCESS", message: null, startedAt: RELEASED, finishedAt: ENDED, durationSeconds: 95 })} />);
  expect(timesLine()).toBe(`Released ${formatStamp(RELEASED)} · ended ${formatStamp(ENDED)} · took 1 min 35 s`);
});

it("a running run says it has not ended yet, with no duration", () => {
  render(<FailoverRunView unit={unit} run={run({ state: "FAILING_OVER", step: "FAILING_OVER", message: null, startedAt: RELEASED, finishedAt: null, durationSeconds: null })} />);
  expect(timesLine()).toBe(`Released ${formatStamp(RELEASED)} · ended not ended yet · took not ended yet`);
});

it("a terminal run without the stamps says not recorded, never zero or now", () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2030-01-01T00:00:00Z"));
  render(<FailoverRunView unit={unit} run={run({ state: "STOPPED", startedAt: RELEASED, finishedAt: null, durationSeconds: null })} />);
  expect(timesLine()).toBe(`Released ${formatStamp(RELEASED)} · ended not recorded · took not recorded`);
  expect(timesLine()).not.toContain("2030");
});

it("a run not yet released says so; a run answered by an older server (no time fields) is not recorded", () => {
  const { unmount } = render(<FailoverRunView unit={unit} run={run({ state: "PLANNED", step: "PLANNED", message: null, startedAt: null })} />);
  expect(timesLine()).toBe("Released not released yet · ended not ended yet · took not ended yet");
  unmount();
  render(<FailoverRunView unit={unit} run={run({ state: "DONE", step: "DONE", outcome: "SUCCESS", message: null })} />);
  expect(timesLine()).toBe("Released not recorded · ended not recorded · took not recorded");
});

it.each(["fortinet", "palo_alto"] as const)("a %s run shows the same line", vendor => {
  render(<FailoverRunView unit={{ ...unit, vendor } as CpFailoverUnit} run={run({ state: "DONE", step: "DONE", outcome: "SUCCESS", message: null, startedAt: RELEASED, finishedAt: ENDED, durationSeconds: 95 })} />);
  expect(timesLine()).toBe(`Released ${formatStamp(RELEASED)} · ended ${formatStamp(ENDED)} · took 1 min 35 s`);
});

// Amendment A1 sections 7 and 8: a finished FortiGate run says failing back is a new failover (words only, no device number).
const fgtNoteUnit = (over: Record<string, unknown> = {}) => ({ ...unit, vendor: "fortinet" as const, ...over,
  members: [{ device_id: "m1", hostname: "FW-TANGO-04", ha_role: "ACTIVE" }, { device_id: "m2", hostname: "FW-TANGO-05", ha_role: "STANDBY" }] }) as CpFailoverUnit;
const doneRun = (state: "DONE" | "STOPPED") => run({ state, step: state, message: state === "DONE" ? null : "OUTCOME_UNCERTAIN", mutationPossible: true });

it("a finished FortiGate run says failing back is a new failover through a new request and approval", () => {
  render(<FailoverRunView unit={fgtNoteUnit()} resumeActions={false} run={doneRun("DONE")} />);
  const note = screen.getByTestId("fgt-failback-note");
  expect(note).toHaveTextContent("new failover");
  expect(note).toHaveTextContent("new request and approval");
  expect(note).toHaveTextContent("300 s by default");
  expect(note.closest("[data-run-outcome='verified']")).not.toBeNull();
});

it("a single-address FortiGate run gets the same sentence", () => {
  const single = fgtNoteUnit({ members: [{ device_id: "m1", hostname: "FW-TANGO-04", ha_role: "ACTIVE" }] });
  render(<FailoverRunView unit={single} resumeActions={false} run={doneRun("DONE")} />);
  expect(screen.getByTestId("fgt-failback-note")).toHaveTextContent("new failover");
});

it("no failback note for a Check Point run, a stopped FortiGate run or a masked FortiGate unit", () => {
  const cp = render(<FailoverRunView unit={unit} resumeActions={false} run={doneRun("DONE")} />);
  expect(cp.queryByTestId("fgt-failback-note")).toBeNull();
  cp.unmount();
  const stopped = render(<FailoverRunView unit={fgtNoteUnit()} resumeActions={false} run={doneRun("STOPPED")} />);
  expect(stopped.queryByTestId("fgt-failback-note")).toBeNull();
  stopped.unmount();
  const masked = render(<FailoverRunView unit={fgtNoteUnit({ masked: true })} resumeActions={false} run={doneRun("DONE")} />);
  expect(masked.queryByTestId("fgt-failback-note")).toBeNull();
});
