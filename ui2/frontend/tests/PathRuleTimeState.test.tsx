import { render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView } from "../src/product-modules/policy/pathanalysis/PathResultView";
import { TIME_LIMITED_VERDICT_SENTENCE, pathRuleTimeLine, ruleTimeAsOfText } from "../src/product-modules/policy/pathanalysis/pathWords";
import { PATH_ALLOWED, tangoHop } from "../src/preview/pathPreviewData";
import type { PathHop, PathResult, PathRule } from "../src/auth/adminApi";
import type { PolicySchedule } from "../src/modules/policy/api";

/** Every date below is built from this one instant, never from the real today. */
const AS_OF = "2026-12-13T02:00:00Z";
const AS_OF_TEXT = "as of 2026-12-13 02:00 UTC";
const inDays = (days: number) => new Date(Date.parse(AS_OF) + days * 86_400_000).toISOString().slice(0, 16);

const allDay = { days: [], monthDays: [], months: [], start: "00:00", end: "23:59" };
const recurring = (end: string | null, timezoneKnown = true): PolicySchedule => ({
  kind: "recurring", start: null, end, windows: [allDay], timezone: timezoneKnown ? "UTC" : "UNKNOWN", timezoneKnown,
});
const rule = (patch: Partial<PathRule> = {}): PathRule => ({
  rule_id: "r1", rule_number: 1, rule_name: "RULE-SYNTH-1", section_id: "s1", section_name: "Local rules", action: "Accept", ...patch,
});

function withSecurity(deciding: PathRule | null, undecidable: PathRule[], asOf: string | null | undefined = AS_OF, verdict = "ALLOWED"): PathResult {
  const base = PATH_ALLOWED.branches[0];
  const hop: PathHop = { ...tangoHop(), post_nat_security: null, rule_time_as_of: asOf,
    security: { security_verdict: verdict, security_reason: "FIRST_MATCHING_RULE", deciding_rule: deciding, undecidable_rules: undecidable } };
  return { ...PATH_ALLOWED, branches: [{ ...base, hops: [hop, ...base.hops.slice(1)] }] };
}
function show(result: PathResult) {
  return render(<ThemeProvider theme={m3Theme}><PathResultView result={result} now={new Date(AS_OF)} /></ThemeProvider>);
}

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(AS_OF)); });
afterEach(() => { vi.useRealTimers(); });

describe("the time line of a rule a hop names", () => {
  it("is nothing for a rule with no time limit", () => {
    expect(pathRuleTimeLine(rule(), AS_OF)).toBeNull();
  });

  it("says active now, the end and the instant it was judged at", () => {
    const line = pathRuleTimeLine(rule({ time_status: "active", expiring: false, schedules: [recurring(inDays(7))] }), AS_OF);
    expect(line).toBe(`Active now · ends 20 Dec 2026 02:00 · UTC · ${AS_OF_TEXT}`);
  });

  it("says ends soon for an expiring schedule and keeps the state word of the lookup for a not yet active rule", () => {
    expect(pathRuleTimeLine(rule({ time_status: "active", expiring: true, schedules: [recurring(inDays(3))] }), AS_OF)).toMatch(/^Ends soon · ends 16 Dec 2026 02:00 · UTC · as of/);
    expect(pathRuleTimeLine(rule({ time_status: "upcoming", expiring: false, schedules: [recurring(null)] }), AS_OF)).toBe(`Not yet active · ${AS_OF_TEXT}`);
  });

  it("says the state is unknown with the zone caveat in words, never active or unlimited", () => {
    const line = pathRuleTimeLine(rule({ time_status: "unknown", expiring: false, time_status_reason: "TIMEZONE_UNKNOWN", schedules: [recurring(null, false)] }), AS_OF);
    expect(line).toBe(`UNKNOWN · time zone unknown: expiry is shown only 26 h after the end · ${AS_OF_TEXT}`);
    expect(pathRuleTimeLine(rule({ time_status: "unknown", schedules: [] }), AS_OF)).toMatch(/^UNKNOWN/);
  });

  it("prints no as-of when the hop has no instant, never today's time", () => {
    const line = pathRuleTimeLine(rule({ time_status: "active", schedules: [recurring(inDays(7))] }), null);
    expect(line).not.toMatch(/as of/);
    expect(ruleTimeAsOfText(null)).toBeNull();
    expect(ruleTimeAsOfText("not a date")).toBeNull();
  });
});

describe("the hop card", () => {
  it("prints the time line under a could-match rule and nothing under a permanent one", () => {
    show(withSecurity(rule(), [
      rule({ rule_id: "r0", rule_number: 0, rule_name: "RULE-SYNTH-0", time_status: "active", expiring: true, schedules: [recurring(inDays(3))] }),
      rule({ rule_id: "r9", rule_number: 9, rule_name: "RULE-SYNTH-9" }),
    ], AS_OF, "UNKNOWN"));
    const lines = screen.getAllByTestId("could-match-time");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toHaveTextContent(`Ends soon · ends 16 Dec 2026 02:00 · UTC · ${AS_OF_TEXT}`);
    expect(screen.queryByTestId("rule-time")).toBeNull();
    expect(screen.queryByTestId("rule-time-conditional")).toBeNull();
  });

  it("prints the unknown-zone caveat under a could-match rule", () => {
    show(withSecurity(rule(), [rule({ rule_id: "r0", time_status: "unknown", time_status_reason: "TIMEZONE_UNKNOWN", schedules: [recurring(null, false)] })], AS_OF, "UNKNOWN"));
    expect(screen.getByTestId("could-match-time")).toHaveTextContent("time zone unknown: expiry is shown only 26 h after the end");
  });

  it("adds no line and no sentence under an active deciding rule, and its tone does not change", () => {
    show(withSecurity(rule({ time_status: "active", expiring: false, schedules: [recurring(inDays(30))] }), []));
    expect(screen.getByTestId("rule-time")).toHaveTextContent(`Active now · ends 12 Jan 2027 02:00 · UTC · ${AS_OF_TEXT}`);
    expect(screen.queryByTestId("rule-time-conditional")).toBeNull();
  });

  it("adds the fixed sentence under an upcoming or unknown deciding rule", () => {
    const { unmount } = show(withSecurity(rule({ time_status: "upcoming", schedules: [recurring(null)] }), []));
    expect(screen.getByTestId("rule-time-conditional")).toHaveTextContent(TIME_LIMITED_VERDICT_SENTENCE);
    unmount();
    show(withSecurity(rule({ time_status: "unknown", schedules: [] }), []));
    expect(screen.getByTestId("rule-time-conditional")).toHaveTextContent(TIME_LIMITED_VERDICT_SENTENCE);
    expect(TIME_LIMITED_VERDICT_SENTENCE).toBe("This rule is time-limited; the verdict holds only while its schedule is active.");
  });

  it("prints no as-of when the hop carries no instant", () => {
    show(withSecurity(rule({ time_status: "active", schedules: [recurring(inDays(30))] }), [], null));
    expect(screen.getByTestId("rule-time").textContent).not.toMatch(/as of/);
  });

  it("prints nothing extra for a permanent deciding rule", () => {
    show(withSecurity(rule(), []));
    expect(screen.queryByTestId("rule-time")).toBeNull();
    expect(screen.queryByTestId("could-match-time")).toBeNull();
  });
});
