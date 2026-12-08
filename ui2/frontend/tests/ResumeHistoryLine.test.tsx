import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { CpFailoverResumeFacts, CpFailoverRun, CpFailoverRunDetail, CpFailoverUnit } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", () => ({ getCpFailoverRun: vi.fn(), resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn() }));
const { resumeHistoryLine, resumeHistoryShort } = await import("../src/product-modules/operations/failover/resumeHistoryLine");
const { FailoverRunView, RUN_STEPS } = await import("../src/product-modules/operations/failover/FailoverRunView");
const { FailoverHistory } = await import("../src/product-modules/operations/failover/FailoverHistory");

// Fixed instants only; nothing here reads the clock, the pin keeps it that way.
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-01T12:00:00Z")); });
afterEach(() => { cleanup(); vi.useRealTimers(); });

const unit = { clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", vendor: "check_point" as const, canApprove: true, canStart: true, canSchedule: false, masked: false,
  members: [{ device_id: "m1", hostname: "FW-ROMEO-01", ha_role: "ACTIVE" }, { device_id: "m2", hostname: "FW-ROMEO-02", ha_role: "STANDBY" }] } as CpFailoverUnit;
const REQUESTED = "2026-12-01T10:00:00Z", FINISHED = "2026-12-01T10:12:00Z";
const resumeOf = (over: CpFailoverResumeFacts = {}): CpFailoverResumeFacts => ({ state: "DONE", step: "DONE", outcome: "RETURN_VERIFIED", message: "RETURN_VERIFIED",
  requestedAt: REQUESTED, initiatedBy: "admin-alpha", approvedBy: "admin-bravo", finishedAt: FINISHED, ...over });
const stoppedRun = (resume?: CpFailoverResumeFacts, over: Partial<CpFailoverRun> = {}): CpFailoverRun => ({ runId: "run-1", approvalId: "a", scheduledFor: "2026-12-01T09:00:00Z",
  state: "STOPPED", step: "RETURNING", outcome: "OUTCOME_UNKNOWN", failedCheck: null, message: "OUTCOME_UNKNOWN", steps: [], kind: "FAILOVER", mutationPossible: true,
  ...(resume ? { resume } : {}), ...over });
const line = (resume?: CpFailoverResumeFacts, over: Partial<CpFailoverRun> = {}) => resumeHistoryLine(stoppedRun(resume, over), RUN_STEPS);
const AT = "2026-12-01 13:00 GMT+3", END = "2026-12-01 13:12 GMT+3";

it("DONE with RETURN_VERIFIED: stopped at, requested by, approved by, return verified at", () => {
  expect(line(resumeOf())).toBe(`Stopped at Return; resume requested by admin-alpha at ${AT}; approved by admin-bravo; return verified at ${END}`);
});

it("single-admin policy: no approved-by clause", () => {
  expect(line(resumeOf({ approvedBy: null }))).toBe(`Stopped at Return; resume requested by admin-alpha at ${AT}; return verified at ${END}`);
});

it("STOPPED resume: names its own step and outcome, and says the incident stays open", () => {
  const text = line(resumeOf({ state: "STOPPED", step: "RETURNING", message: "RESUME_PEER_NOT_ACTIVE", outcome: "RESUME_PEER_NOT_ACTIVE", finishedAt: FINISHED }))!;
  expect(text).toBe(`Stopped at Return; resume requested by admin-alpha at ${AT}; approved by admin-bravo; resume stopped at Returning former active to standby `
    + "(Stopped before the write: the peer was not Active on both members. Nothing was sent); the incident stays open");
  expect(text).not.toMatch(/verified/i);
});

it("EXPIRED resume: expired without approval, never approved", () => {
  expect(line(resumeOf({ state: "EXPIRED", step: "PENDING_APPROVAL", approvedBy: null, finishedAt: null, message: "RESUME_REQUEST_EXPIRED", outcome: "RESUME_REQUEST_EXPIRED" })))
    .toBe(`Stopped at Return; resume requested by admin-alpha at ${AT}; resume request expired without approval`);
});

it("PENDING_APPROVAL: waiting for approval", () => {
  expect(line(resumeOf({ state: "PENDING_APPROVAL", approvedBy: null, finishedAt: null, message: null, outcome: null })))
    .toBe(`Stopped at Return; resume requested by admin-alpha at ${AT}; resume waiting for approval`);
});

it("QUEUED to POST_RETURN: resume running with its step", () => {
  const running = (state: NonNullable<CpFailoverResumeFacts["state"]>, step: string) => line(resumeOf({ state, step, finishedAt: null, message: null, outcome: null }));
  expect(running("QUEUED", "QUEUED")).toBe(`Stopped at Return; resume requested by admin-alpha at ${AT}; approved by admin-bravo; resume running (Reading cluster state)`);
  expect(running("READING_STATE", "READING_STATE")).toContain("resume running (Reading cluster state)");
  expect(running("RETURNING", "RETURNING")).toContain("resume running (Returning former active to standby)");
  expect(running("POST_RETURN", "POST_RETURN")).toContain("resume running (Verifying final cluster health)");
});

it("a run with no resume row shows nothing new, on the run view and on the History row", () => {
  expect(line(undefined)).toBeNull();
  expect(resumeHistoryShort(stoppedRun())).toBeNull();
  render(<FailoverRunView unit={unit} run={{ ...stoppedRun(), checks: [] } as CpFailoverRunDetail} />);
  expect(document.querySelector("[data-resume-history-line]")).toBeNull();
});

it("never says verified unless the resume is DONE with RETURN_VERIFIED", () => {
  const other = line(resumeOf({ message: "OUTCOME_UNCERTAIN", outcome: "OUTCOME_UNCERTAIN" }))!;
  expect(other).not.toMatch(/verified/i);
  expect(other).toContain("resume finished");
  expect(resumeHistoryShort(stoppedRun(resumeOf({ message: null, outcome: null })))).toBe("resume: finished");
  for (const state of ["STOPPED", "EXPIRED", "PENDING_APPROVAL", "QUEUED", "READING_STATE", "RETURNING", "POST_RETURN"] as const) {
    expect(line(resumeOf({ state, message: "RETURN_VERIFIED" }))).not.toMatch(/return verified/);
    expect(resumeHistoryShort(stoppedRun(resumeOf({ state, message: "RETURN_VERIFIED" })))).not.toMatch(/verified/);
  }
});

it("a step that is not stored is never guessed: only 'Stopped'", () => {
  expect(line(resumeOf(), { step: "" })).toMatch(/^Stopped; resume requested/);
  expect(line(resumeOf(), { step: "SOMETHING_NEW" })).toMatch(/^Stopped; resume requested/);
  expect(line(resumeOf({ state: "STOPPED", step: undefined, message: null, outcome: null }))).toContain("resume stopped; the incident stays open");
});

it("pre-check runs and non-stopped runs get no line", () => {
  expect(line(resumeOf(), { kind: "READINESS" })).toBeNull();
  expect(line(resumeOf(), { state: "DONE" })).toBeNull();
});

it("the run view prints the sentence, also read-only as opened from History", () => {
  const detail = { ...stoppedRun(resumeOf()), checks: [], resume: { eligible: false, refusal: "RESUME_ALREADY_USED", canResume: false, businessHoursInside: false, businessHours: "08:00-20:00", ...resumeOf() } } as CpFailoverRunDetail;
  render(<FailoverRunView unit={unit} run={detail} resumeActions={false} />);
  expect(document.querySelector("[data-resume-history-line]")).toHaveTextContent(`Stopped at Return; resume requested by admin-alpha at ${AT}; approved by admin-bravo; return verified at ${END}`);
  expect(screen.getByRole("status")).toHaveTextContent("Stopped after the switch - action needed");
});

it("the History row carries the short text once a resume exists", () => {
  const runs = [stoppedRun(resumeOf()), { ...stoppedRun(resumeOf({ state: "STOPPED", message: "OUTCOME_UNCERTAIN" })), runId: "run-2" },
    { ...stoppedRun(resumeOf({ state: "PENDING_APPROVAL", approvedBy: null })), runId: "run-3" }, { ...stoppedRun(), runId: "run-4" }];
  render(<FailoverHistory runs={runs} unit={unit} />);
  const short = (id: string) => document.querySelector(`[data-history-run='${id}'] [data-run-resume-short]`);
  expect(short("run-1")).toHaveTextContent(/^resume: return verified$/);
  expect(short("run-2")).toHaveTextContent(/^resume: stopped, incident stays open$/);
  expect(short("run-3")).toHaveTextContent(/^resume: waiting for approval$/);
  expect(short("run-4")).toBeNull();
});
