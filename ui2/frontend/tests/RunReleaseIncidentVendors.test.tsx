import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { CpFailoverRunDetail, CpFailoverUnit } from "../src/auth/adminApi";

const api = vi.hoisted(() => ({ incidents: vi.fn(), release: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn(),
  listFailoverIncidents: api.incidents, releaseFailoverIncident: api.release }));
const { FailoverRunView } = await import("../src/product-modules/operations/failover/FailoverRunView");
const { releaseOffered } = await import("../src/product-modules/operations/failover/RunReleaseIncident");

afterEach(() => { cleanup(); vi.useRealTimers(); });
beforeEach(() => {
  vi.resetAllMocks();
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-07T08:00:00Z"));
  api.release.mockResolvedValue({ incidentRef: "run-opaque", status: "RELEASED" });
});

type Vendor = NonNullable<CpFailoverUnit["vendor"]>;
const unitOf = (vendor: Vendor | undefined, over: Partial<CpFailoverUnit> = {}) => ({ clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", vendor, canApprove: true, canStart: true,
  canSchedule: false, masked: false, members: [{ device_id: "m1", hostname: "FW-TANGO-04", ha_role: "ACTIVE" }, { device_id: "m2", hostname: "FW-TANGO-05", ha_role: "STANDBY" }], ...over }) as CpFailoverUnit;
const runOf = (over: Partial<CpFailoverRunDetail> = {}): CpFailoverRunDetail => ({ runId: "run-opaque", approvalId: "a", scheduledFor: "2026-12-07T07:00:00Z", state: "STOPPED", step: "CONFIRMING",
  outcome: null, failedCheck: null, message: "OUTCOME_UNCERTAIN", steps: [], checks: [], mutationPossible: true, incidentRef: "run-opaque", kind: "FAILOVER", ...over });
const open = { incidentRef: "run-opaque", clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", maskedName: "CLS-ROMEO-01", reason: "MUTATION_STOPPED",
  openedAt: "2026-12-07T07:00:00Z", incidentActive: true, blocksEstate: false, unresolvedSends: 0, members: [{ device_id: "m1" }, { device_id: "m2" }] };
const incidentsFor = (canRelease: boolean, incidents: unknown[] = [open], roleNote: string | null = null) =>
  api.incidents.mockResolvedValue({ canRelease, roleNote, incidents });
const settle = () => act(async () => { await vi.advanceTimersByTimeAsync?.(0); await new Promise(resolve => setTimeout(resolve, 20)); });
const button = () => screen.queryByRole("button", { name: "Release incident" });
const ROLE_NOTE = "Only a security_admin can release a failover incident.";

it.each([["fortinet"], ["palo_alto"]] as const)("a stopped %s run with an open incident offers the release to a security_admin and posts the run id", async vendor => {
  incidentsFor(true);
  const onChanged = vi.fn();
  const { container } = render(<FailoverRunView unit={unitOf(vendor)} run={runOf()} onChanged={onChanged} />);
  expect(await screen.findByRole("button", { name: "Release incident" })).toBeInTheDocument();
  expect(container.querySelector("[data-run-incident-state]")).toHaveTextContent("Incident run-opaque: open");
  expect(container.querySelector("[data-run-release-words]")).toHaveTextContent("It sends nothing to a device; nothing is resent.");
  expect(api.incidents).toHaveBeenCalledTimes(1);
  fireEvent.click(button()!);
  const dialog = within(screen.getByRole("dialog"));
  fireEvent.change(dialog.getByLabelText(/Reason/), { target: { value: "Roles verified on the device" } });
  const confirm = dialog.getByRole("button", { name: "Release" });
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
  await waitFor(() => expect(api.release).toHaveBeenCalledWith("run-opaque", "Roles verified on the device"));
  await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
});

it.each([["fortinet"], ["palo_alto"]] as const)("a %s run for a reader who cannot release shows the role note and no button", async vendor => {
  incidentsFor(false);
  const { container } = render(<FailoverRunView unit={unitOf(vendor)} run={runOf()} />);
  await waitFor(() => expect(container.querySelector("[data-run-release-role-note]")).toHaveTextContent(ROLE_NOTE));
  expect(button()).toBeNull();
});

it("the server's own role note is printed when it sends one", async () => {
  incidentsFor(false, [open], "Your role cannot release incidents.");
  const { container } = render(<FailoverRunView unit={unitOf("fortinet")} run={runOf()} />);
  await waitFor(() => expect(container.querySelector("[data-run-release-role-note]")).toHaveTextContent("Your role cannot release incidents."));
});

it.each([["fortinet"], ["palo_alto"]] as const)("a masked %s session shows neither the button nor the role note and reads nothing", async vendor => {
  incidentsFor(true);
  const { container } = render(<FailoverRunView unit={unitOf(vendor, { masked: true })} run={runOf()} />);
  await settle();
  expect(button()).toBeNull();
  expect(container.querySelector("[data-run-release-role-note]")).toBeNull();
  expect(api.incidents).not.toHaveBeenCalled();
});

it.each([["fortinet"], ["palo_alto"]] as const)("a %s incident that was released reads released and offers no button", async vendor => {
  incidentsFor(true, []);
  const { container } = render(<FailoverRunView unit={unitOf(vendor)} run={runOf()} />);
  await waitFor(() => expect(container.querySelector("[data-run-incident-state]")).toHaveTextContent("Incident run-opaque: released"));
  expect(button()).toBeNull();
  expect(container.querySelector("[data-run-release-role-note]")).toBeNull();
});

it("a run whose own incident reference was dropped by the release says no open incident and offers no button", async () => {
  incidentsFor(true, []);
  const { container } = render(<FailoverRunView unit={unitOf("palo_alto")} run={runOf({ incidentRef: null })} />);
  await waitFor(() => expect(container.querySelector("[data-run-incident-state]")).toHaveTextContent(/No open incident \(released/));
  expect(button()).toBeNull();
});

it("while the incidents read has not answered, the reference alone is shown and nothing is offered", async () => {
  api.incidents.mockRejectedValue({ status: 500 });
  const { container } = render(<FailoverRunView unit={unitOf("fortinet")} run={runOf()} />);
  await settle();
  expect(container.querySelector("[data-run-incident-state]")).toHaveTextContent("Incident: run-opaque");
  expect(button()).toBeNull();
});

it("a shared incidents read from the screen is used and no second read is made", async () => {
  const reload = vi.fn();
  render(<FailoverRunView unit={unitOf("fortinet")} run={runOf()} incidents={{ data: { canRelease: true, roleNote: null, incidents: [open] as never }, reload }} />);
  expect(await screen.findByRole("button", { name: "Release incident" })).toBeInTheDocument();
  expect(api.incidents).not.toHaveBeenCalled();
});

it.each([
  ["a run that stopped before anything was sent", () => runOf({ mutationPossible: false })],
  ["a run with no incident reference", () => runOf({ incidentRef: null })],
  ["a READINESS run", () => runOf({ kind: "READINESS" })],
  ["a run that is not stopped", () => runOf({ state: "POSTCHECK", step: "POSTCHECK" })],
  ["a run that is done", () => runOf({ state: "DONE", step: "DONE", incidentRef: "run-opaque" })],
])("FortiGate and Palo Alto: no release for %s", async (_name, make) => {
  for (const vendor of ["fortinet", "palo_alto"] as const) {
    incidentsFor(true);
    const view = render(<FailoverRunView unit={unitOf(vendor)} run={make()} />);
    await settle();
    expect(button()).toBeNull();
    expect(view.container.querySelector("[data-run-release-role-note]")).toBeNull();
    view.unmount();
  }
});

it("a read-only run view (the history) offers nothing and makes no read for FortiGate", async () => {
  incidentsFor(true);
  render(<FailoverRunView unit={unitOf("fortinet")} run={runOf()} resumeActions={false} />);
  await settle();
  expect(button()).toBeNull();
  expect(api.incidents).not.toHaveBeenCalled();
});

it("releaseOffered: Cisco ASA and an unknown vendor are offered nothing, an absent vendor keeps the Check Point rule", () => {
  const stoppedWithIncident = runOf();
  expect(releaseOffered(stoppedWithIncident, { vendor: "cisco_asa" })).toBe(false);
  expect(releaseOffered(stoppedWithIncident, { vendor: "juniper" })).toBe(false);
  expect(releaseOffered(stoppedWithIncident, { vendor: "" })).toBe(false);
  expect(releaseOffered(stoppedWithIncident, { vendor: "fortinet" })).toBe(true);
  expect(releaseOffered(stoppedWithIncident, { vendor: "palo_alto" })).toBe(true);
  expect(releaseOffered(stoppedWithIncident, { vendor: "fortinet", masked: true })).toBe(false);
  expect(releaseOffered(stoppedWithIncident, {})).toBe(false);
  expect(releaseOffered(runOf({ resume: { state: "DONE" } as never }), {})).toBe(true);
});

const resumeOf = (over: object) => ({ eligible: true, refusal: null, canResume: false, businessHoursInside: false, businessHours: "08:00-20:00", ...over }) as CpFailoverRunDetail["resume"];

it.each([
  ["RETURN_VERIFIED", () => runOf({ resume: resumeOf({ state: "DONE", step: "DONE", outcome: "RETURN_VERIFIED" }) }), true],
  ["RESUME_MEMBER_NOT_DOWN", () => runOf({ resume: resumeOf({ state: "STOPPED", outcome: "RESUME_MEMBER_NOT_DOWN", message: "RESUME_MEMBER_NOT_DOWN" }) }), true],
  ["another stop (RETURN_TIMEOUT)", () => runOf({ resume: resumeOf({ state: "STOPPED", outcome: "RETURN_TIMEOUT", message: "RETURN_TIMEOUT" }) }), false],
  ["a stop with no resume", () => runOf(), false],
])("Check Point keeps its rule: %s", async (_name, make, offered) => {
  incidentsFor(true);
  const { container } = render(<FailoverRunView unit={unitOf("check_point")} run={make()} />);
  await settle();
  expect(Boolean(button())).toBe(offered);
  // Check Point still prints the reference alone and no role note.
  expect(container.querySelector("[data-run-incident-state]")).toHaveTextContent("Incident: run-opaque");
  expect(container.querySelector("[data-run-release-role-note]")).toBeNull();
});

it("Check Point for a reader who cannot release stays silent", async () => {
  incidentsFor(false);
  const { container } = render(<FailoverRunView unit={unitOf("check_point")} run={runOf({ resume: resumeOf({ state: "DONE", outcome: "RETURN_VERIFIED" }) })} />);
  await settle();
  expect(button()).toBeNull();
  expect(container.querySelector("[data-run-release-role-note]")).toBeNull();
});
