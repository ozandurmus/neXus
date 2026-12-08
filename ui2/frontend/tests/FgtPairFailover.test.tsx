import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { CpFailoverRunDetail, CpFailoverUnit, ReadinessCheck } from "../src/auth/adminApi";

// FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md Amendment A1: a FortiGate two-member pair on per-unit addresses.
// Each member is read on its own address, so its rows carry two device ids and neither member speaks for the other.
// Synthetic, masked names only (FW-TANGO-01, FW-TANGO-02).
const api = vi.hoisted(() => ({
  getFgtExecutionSwitch: vi.fn(), setFgtExecutionSwitch: vi.fn(), resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn(),
}));
vi.mock("../src/auth/adminApi", () => api);
const { FailoverRunView, runOutcomeSentence } = await import("../src/product-modules/operations/failover/FailoverRunView");
const { fortigatePairUnit, memberColumns } = await import("../src/product-modules/operations/failover/failoverRowModel");
const { runStopLabel } = await import("../src/ui-kit/presenters");

afterEach(cleanup);

const members = [{ device_id: "d1", hostname: "FW-TANGO-01", ha_role: "PRIMARY" }, { device_id: "d2", hostname: "FW-TANGO-02", ha_role: "SECONDARY" }];
const pair = { clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", vendor: "fortinet" as const, canApprove: true, canStart: true,
  canSchedule: false, masked: true, executionOffered: true, members } as CpFailoverUnit;
const single = { ...pair, members: [members[0]] } as CpFailoverUnit;
const run = (over: Partial<CpFailoverRunDetail> = {}): CpFailoverRunDetail => ({ runId: "run-opaque", approvalId: "a", scheduledFor: "2026-12-03T18:00:00Z",
  state: "PRECHECK", step: "PRECHECK", outcome: null, failedCheck: null, message: null, steps: [], checks: [], mutationPossible: false, ...over });
const check = (no: number, deviceId: string, result: string, derived: Record<string, unknown> = {}) =>
  ({ device_id: deviceId, checkNo: no, title: `Check ${no}`, member: "", result, summary: "", blocking: no !== 10, derived }) as unknown as ReadinessCheck;

it("a FortiGate unit with two distinct members is a pair; one member or another vendor is not", () => {
  expect(fortigatePairUnit("fortinet", members)).toBe(true);
  expect(fortigatePairUnit("fortinet", [members[0]])).toBe(false);
  expect(fortigatePairUnit("fortinet", [members[0], members[0]])).toBe(false);
  expect(fortigatePairUnit("palo_alto", members)).toBe(false);
});

it("pair rows carry two device ids: no column speaks for the peer, and the roles come from each member's own check 1", () => {
  const checks = [check(1, "d1", "PASS", { role: "STANDBY", basis: "BOTH_MEMBERS" }), check(1, "d2", "PASS", { role: "ACTIVE", basis: "BOTH_MEMBERS" }),
    check(10, "d2", "PASS"), check(10, "d1", "NOT_EVALUATED", { reason: "NOT_ACTIVE_MEMBER" })];
  const { columns, peerFromPrimary } = memberColumns(checks, members, "fortinet");
  expect(peerFromPrimary).toBe(false);
  expect(columns.map(c => c.label)).toEqual(["FW-TANGO-02", "FW-TANGO-01"]);
  expect(columns.map(c => c.role)).toEqual(["active", "standby"]);
  expect(columns.some(c => c.role.includes("as the primary reports"))).toBe(false);
});

it("the single-address unit keeps reading the peer from the primary", () => {
  const checks = [check(1, "d1", "PASS")];
  expect(memberColumns(checks, [members[0]], "fortinet").peerFromPrimary).toBe(true);
});

it("a confirming pair run says both members must confirm; the single-address unit keeps its sentence", () => {
  const confirming = run({ state: "FAILING_OVER", step: "CONFIRMING", mutationPossible: true });
  render(<FailoverRunView unit={pair} run={confirming} />);
  expect(screen.getByRole("status")).toHaveTextContent("former secondary to answer as primary on its own address and the former primary to agree");
  expect(runOutcomeSentence(confirming, "fortinet")).toBe("Failing over - waiting for the former secondary to become primary");
  expect(runOutcomeSentence(run({ state: "FAILING_OVER", step: "FAILING_OVER", mutationPossible: true }), "fortinet", true))
    .toBe("Failing over - sending the switch to the primary");
  cleanup();
  render(<FailoverRunView unit={single} run={confirming} />);
  expect(screen.getByRole("status")).toHaveTextContent("waiting for the former secondary to become primary");
});

it("the pair's stop reasons read in words, never as codes", () => {
  for (const code of ["PAIR_NOT_SERIAL_CORROBORATED", "MEMBER_UNREACHABLE", "MEMBER_IDENTITY_CHANGED", "SAME_UNIT_ON_BOTH_ADDRESSES",
    "PEER_NOT_CORROBORATED", "ROLE_VIEWS_DISAGREE", "PAIR_IDENTITY_MISMATCH", "PAIR_IDENTITY_NOT_RECORDED", "UNEXPECTED_ROLES"]) {
    const words = runStopLabel(code);
    expect(words).not.toContain("_");
    expect(words.length).toBeGreaterThan(10);
  }
});
