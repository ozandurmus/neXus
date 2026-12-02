import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { CpFailoverRunDetail, CpFailoverUnit } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", () => ({ resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn() }));
const { FailoverRunView } = await import("../src/screens/failover/FailoverRunView");

afterEach(cleanup);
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

it("an unknown stop code is shown as sent, once", () => {
  render(<FailoverRunView unit={unit} run={run({ mutationPossible: true, message: "SOME_FUTURE_CODE" })} />);
  expect(screen.getByText(/^Reason:/).textContent).toBe("Reason: SOME_FUTURE_CODE");
});
