import { describe, expect, it } from "vitest";
import type { CpFailoverCheck } from "../src/auth/adminApi";
import { beforeAfterHeader, countBeforeAfter, pairBeforeAfter } from "../src/product-modules/operations/failover/failoverBeforeAfter";

type Over = Partial<Record<keyof CpFailoverCheck, unknown>>;
const row = (phase: string, status: string, over: Over = {}): CpFailoverCheck => ({ checkNo: 1, phase, status, result: status, title: "Cluster state", member: "Member 1",
  device_id: "m1", hostname: "FW-TANGO-04", cluster_member_ref: "CLS-ROMEO-01", summary: `${phase} ${status} sentence`, blocking: true, derived: "{}",
  observedAt: "2026-12-01T09:00:00Z", ...over }) as unknown as CpFailoverCheck;
const name = (check: CpFailoverCheck) => check.hostname ?? "Unknown member";
const pair = (rows: CpFailoverCheck[]) => pairBeforeAfter(rows, name);

describe("pairBeforeAfter", () => {
  it("pairs the pre row with the post row of the same check and device", () => {
    const [one] = pair([row("pre", "PASS"), row("post", "PASS")]);
    expect(one).toMatchObject({ checkNo: 1, beforeWord: "Pass", afterWord: "Pass", result: "Unchanged", note: null, member: "FW-TANGO-04" });
    expect(one.beforeSummary).toBe("pre PASS sentence");
    expect(one.afterSummary).toBe("post PASS sentence");
  });

  it.each(["post_return", "final"])("a %s row wins over a post row, whatever the order", phase => {
    const rows = pair([row("post", "FAIL", { observedAt: "2026-12-01T09:30:00Z" }), row(phase, "PASS", { observedAt: "2026-12-01T09:10:00Z" }), row("pre", "PASS")]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ afterWord: "Pass", result: "Unchanged", afterSummary: `${phase} PASS sentence` });
  });

  it("takes the latest row inside the winning phase and the later list entry on a tie", () => {
    const rows = pair([row("pre", "PASS"), row("final", "FAIL", { observedAt: "2026-12-01T09:20:00Z" }), row("post_return", "PASS", { observedAt: "2026-12-01T09:40:00Z" })]);
    expect(rows[0].afterWord).toBe("Pass");
    const tie = pair([row("pre", "PASS"), row("post", "FAIL"), row("post", "PASS")]);
    expect(tie[0].afterWord).toBe("Pass");
  });

  it.each([
    ["PASS", "PASS", "Unchanged"], ["FAIL", "FAIL", "Unchanged"], ["UNKNOWN", "NOT_EVALUATED", "Unchanged"],
    ["PASS", "WARN", "Changed"], ["WARN", "PASS", "Changed"], ["FAIL", "UNKNOWN", "Changed"],
    ["PASS", "FAIL", "Worse"], ["PASS", "UNKNOWN", "Worse"], ["PASS", "NOT_EVALUATED", "Worse"],
    ["FAIL", "PASS", "Recovered"], ["UNKNOWN", "PASS", "Recovered"],
  ])("%s before and %s after is %s", (before, after, result) => {
    expect(pair([row("pre", before), row("post", after)])[0].result).toBe(result);
  });

  it("a missing side is Not compared, says which, and is never a pass", () => {
    const rows = pair([row("pre", "PASS", { checkNo: 1 }), row("post", "PASS", { checkNo: 2 }), row("pre", "PASS", { checkNo: 3, device_id: "m2" })]);
    expect(rows.map(r => [r.checkNo, r.result, r.note])).toEqual([[1, "Not compared", "no after row yet"], [2, "Not compared", "no before row"], [3, "Not compared", "no after row yet"]]);
    expect(rows[0].afterWord).toBe("no row");
    expect(rows[1].beforeWord).toBe("no row");
    expect(rows[0].afterSummary).toBeNull();
    expect(rows[1].beforeSummary).toBeNull();
    expect(rows[0].afterWord).not.toBe("Pass");
  });

  it("two members of one check are two rows, ordered by check number then member", () => {
    const rows = pair([row("pre", "PASS", { device_id: "m2", hostname: "FW-TANGO-05" }), row("post", "PASS", { device_id: "m2", hostname: "FW-TANGO-05" }),
      row("pre", "PASS"), row("post", "FAIL"), row("pre", "PASS", { checkNo: 0 }), row("post", "PASS", { checkNo: 0 })]);
    expect(rows.map(r => `${r.checkNo}:${r.member}:${r.result}`)).toEqual(["1:FW-TANGO-04:Worse", "0:FW-TANGO-04:Unchanged", "1:FW-TANGO-05:Unchanged"]);
  });

  it("blocking rows that got worse come first; a non-blocking worse row does not", () => {
    const rows = pair([row("pre", "PASS", { checkNo: 1 }), row("post", "PASS", { checkNo: 1 }),
      row("pre", "PASS", { checkNo: 2, blocking: false }), row("post", "FAIL", { checkNo: 2, blocking: false }),
      row("pre", "PASS", { checkNo: 3 }), row("post", "UNKNOWN", { checkNo: 3 })]);
    expect(rows.map(r => r.checkNo)).toEqual([3, 1, 2]);
  });

  it("UNKNOWN and NOT_EVALUATED are worded not evaluated on either side, never pass", () => {
    const rows = pair([row("pre", "UNKNOWN"), row("post", "NOT_EVALUATED")]);
    expect(rows[0]).toMatchObject({ beforeWord: "not evaluated", afterWord: "not evaluated" });
    const worse = pair([row("pre", "PASS"), row("post", "UNKNOWN")]);
    expect(worse[0].afterWord).toBe("not evaluated");
    expect(worse[0].result).toBe("Worse");
  });

  it("never carries the derived object", () => {
    const secret = "DERIVED-RAW-DEVICE-TEXT";
    const rows = pair([row("pre", "PASS", { derived: { raw: secret } }), row("post", "PASS", { derived: JSON.stringify({ raw: secret }) })]);
    expect(JSON.stringify(rows)).not.toContain(secret);
  });

  it("reads `result` when a row has no `status`", () => {
    const noStatus = (phase: string, result: string) => ({ ...row(phase, "PASS"), status: undefined, result }) as unknown as CpFailoverCheck;
    expect(pair([noStatus("pre", "PASS"), noStatus("post", "FAIL")])[0].result).toBe("Worse");
  });
});

describe("counts and header", () => {
  const rows = pair([row("pre", "PASS", { checkNo: 1 }), row("post", "PASS", { checkNo: 1 }),
    row("pre", "PASS", { checkNo: 2 }), row("post", "WARN", { checkNo: 2 }),
    row("pre", "PASS", { checkNo: 3 }), row("post", "FAIL", { checkNo: 3 }),
    row("pre", "FAIL", { checkNo: 4 }), row("post", "PASS", { checkNo: 4 }),
    row("pre", "PASS", { checkNo: 5 })]);
  it("counts every result and says what it counts", () => {
    expect(countBeforeAfter(rows)).toEqual({ compared: 4, unchanged: 1, changed: 1, worse: 1, recovered: 1, notCompared: 1 });
    expect(beforeAfterHeader(countBeforeAfter(rows))).toBe("4 checks compared: 1 unchanged, 1 changed, 1 worse, 1 recovered, 1 not compared");
  });
  it("omits recovered when there is none and says check for one", () => {
    expect(beforeAfterHeader(countBeforeAfter(pair([row("pre", "PASS"), row("post", "PASS")])))).toBe("1 check compared: 1 unchanged, 0 changed, 0 worse, 0 not compared");
  });
});
