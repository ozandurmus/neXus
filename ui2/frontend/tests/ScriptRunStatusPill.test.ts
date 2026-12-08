import { describe, expect, it } from "vitest";

import { runStatusPill } from "../src/product-modules/operations/ScriptFormHelpers";

const STATES = [
  "REQUESTED", "CLAIMED", "EXECUTING", "RUNNING", "COMPLETED", "FAILED", "REJECTED", "CANCELLED",
  "OUTCOME_UNKNOWN", "RECONCILED", "TIMED_OUT", "SOMETHING_NEW",
] as const;
const OUTCOMES: readonly (string | null)[] = [null, "", "SUCCESS", "FAILURE", "TIMED_OUT", "success", "WEIRD"];

type Tone = "ok" | "warn" | "bad" | "neutral";
interface Cell { readonly tone: Tone; readonly word: string }

const label = (outcome: string | null): string | null => (outcome === null || outcome === "" ? null : outcome.toUpperCase());
const disagree = (state: string, outcome: string): Cell => ({ tone: "warn", word: `${state} · ${outcome} (state and outcome disagree)` });

/** The expected cell, written out by state family rather than by the implementation's branch order. */
function expected(state: string, rawOutcome: string | null): Cell {
  const o = label(rawOutcome);
  if (state === "COMPLETED") {
    if (o === null) return { tone: "warn", word: "COMPLETED · outcome not recorded" };
    return o === "SUCCESS" ? { tone: "ok", word: "SUCCESS" } : disagree(state, o);
  }
  if (o === "SUCCESS") return disagree(state, o);
  if (state === "FAILED" || state === "TIMED_OUT" || state === "REJECTED") {
    if (o === null || o === "FAILURE" || o === "TIMED_OUT") return { tone: "bad", word: o ?? state };
    return disagree(state, o);
  }
  if (state === "CANCELLED" || state === "OUTCOME_UNKNOWN") return { tone: "warn", word: o ? `${state} · ${o}` : state };
  if (["REQUESTED", "CLAIMED", "EXECUTING", "RUNNING"].includes(state)) {
    return o === null ? { tone: "neutral", word: state } : disagree(state, o);
  }
  return { tone: "neutral", word: o ? `${state} · ${o}` : state };
}

describe("runStatusPill truth table (state x outcome)", () => {
  for (const state of STATES) {
    for (const outcome of OUTCOMES) {
      it(`${state} x ${outcome === null ? "null" : JSON.stringify(outcome)}`, () => {
        expect(runStatusPill({ state, outcome })).toEqual(expected(state, outcome));
      });
    }
  }

  it("is green only for COMPLETED with SUCCESS, also when the strings arrive in lower case", () => {
    const greens: string[] = [];
    for (const state of [...STATES, "completed", " Completed "]) {
      for (const outcome of OUTCOMES) {
        const pill = runStatusPill({ state, outcome });
        if (pill.tone === "ok") greens.push(`${state.trim().toUpperCase()}|${label(outcome)}`);
        if (/unknown|disagree|not recorded/i.test(pill.word)) expect(pill.tone).not.toBe("ok");
      }
    }
    expect(new Set(greens)).toEqual(new Set(["COMPLETED|SUCCESS"]));
    expect(greens).toHaveLength(6); // COMPLETED x {SUCCESS, success} for the three spellings of the state
    expect(runStatusPill({ state: "completed", outcome: "success" })).toEqual({ tone: "ok", word: "SUCCESS" });
  });

  it("names the two former wrong greens as warnings", () => {
    expect(runStatusPill({ state: "OUTCOME_UNKNOWN", outcome: "SUCCESS" }).tone).toBe("warn");
    expect(runStatusPill({ state: "COMPLETED", outcome: null })).toEqual({ tone: "warn", word: "COMPLETED · outcome not recorded" });
  });

  it("never maps an unknown state to ok", () => {
    expect(runStatusPill({ state: "something_new", outcome: null })).toEqual({ tone: "neutral", word: "SOMETHING_NEW" });
  });
});
