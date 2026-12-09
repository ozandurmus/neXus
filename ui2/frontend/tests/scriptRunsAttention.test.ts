import { describe, expect, it } from "vitest";

import { parseScriptRunsAttention } from "../src/app-shell/Home/scriptRunsAttention";

/** The parser of the Home script runs source (design note rule 22). Synthetic bodies only. */
const script = (over: Record<string, unknown> = {}) => ({
  script_id: "s-1", name: "SCRIPT-ALPHA", enabled: true, schedule: null, last_run_outcome: "SUCCESS", last_run_at: "2026-12-09T08:00:00Z", runner_available: true, ...over,
});
const body = (scripts: unknown[], over: Record<string, unknown> = {}) => ({ scripts, masked: true, runner_available: true, ...over });

describe("parseScriptRunsAttention (rule 22)", () => {
  it("reads a complete body: failed enabled scripts newest first, the scheduled count, the runner flag", () => {
    const p = parseScriptRunsAttention(body([
      script({ script_id: "a", name: "SCRIPT-ALPHA", schedule: "0 2 * * *", last_run_outcome: "FAILURE", last_run_at: "2026-12-08T02:00:00Z" }),
      script({ script_id: "b", name: "SCRIPT-BRAVO", last_run_outcome: "TIMED_OUT", last_run_at: "2026-12-09T01:00:00Z" }),
      script({ script_id: "c", name: "SCRIPT-CHARLIE", schedule: "30 3 * * 1" }),
    ]));
    expect(p).toEqual({
      failed: [{ name: "SCRIPT-BRAVO", outcome: "TIMED_OUT", at: "2026-12-09T01:00:00Z" }, { name: "SCRIPT-ALPHA", outcome: "FAILURE", at: "2026-12-08T02:00:00Z" }],
      scheduledEnabled: 2, enabledNoFinishedRun: 0, disabled: 0, runnerAvailable: true,
    });
  });

  it("does not count a disabled script, failed or not, in any number but the disabled one", () => {
    const p = parseScriptRunsAttention(body([
      script({ script_id: "d", enabled: false, schedule: "0 2 * * *", last_run_outcome: "FAILURE", last_run_at: "2026-12-09T01:00:00Z" }),
      script({ script_id: "e", enabled: false, last_run_outcome: null, last_run_at: null }),
    ]))!;
    expect(p).toMatchObject({ failed: [], scheduledEnabled: 0, enabledNoFinishedRun: 0, disabled: 2 });
  });

  it("keeps an enabled script with no finished run apart: not a failure, counted for the note only", () => {
    const p = parseScriptRunsAttention(body([script({ last_run_outcome: null, last_run_at: null })]))!;
    expect(p).toMatchObject({ failed: [], enabledNoFinishedRun: 1 });
  });

  it("carries the top-level runner flag, and an empty list is a readable answer", () => {
    expect(parseScriptRunsAttention(body([], { runner_available: false }))).toEqual({ failed: [], scheduledEnabled: 0, enabledNoFinishedRun: 0, disabled: 0, runnerAvailable: false });
  });

  it("is unreadable (null), never zero, for a body that lacks a field or has a word outside the closed lists", () => {
    const bad: unknown[] = [
      null, [], "x", {}, { runner_available: true }, { scripts: [] }, body([], { runner_available: "yes" }), body("none" as unknown as unknown[]),
      body([script({ script_id: undefined })]), body([script({ script_id: "" })]), body([script({ enabled: undefined })]), body([script({ enabled: "true" })]),
      body([script({ last_run_outcome: "CANCELLED" })]), body([script({ last_run_outcome: "failure" })]), body([script({ last_run_outcome: 3 })]),
      body([script({ last_run_at: "not a time" })]), body([script({ last_run_at: null })]), body([script({ last_run_outcome: null })]),
      body([script({ last_run_outcome: "FAILURE", name: undefined })]), body([script({ schedule: undefined })]), body([script({ schedule: "" })]), body([null]),
    ];
    for (const b of bad) expect(parseScriptRunsAttention(b)).toBeNull();
  });

  it("does not read the schedule or name of a disabled script that is not a failure", () => {
    expect(parseScriptRunsAttention(body([script({ enabled: false, schedule: undefined, name: undefined })]))).toMatchObject({ disabled: 1 });
  });
});
