import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView } from "../src/product-modules/policy/pathanalysis/PathResultView";
import { ruleTimeLine } from "../src/product-modules/policy/pathanalysis/pathWords";
import { PATH_ALLOWED } from "../src/preview/pathPreviewData";
import type { PathHop, PathResult, PathRule, PathSecurity } from "../src/auth/adminApi";

const AS_OF = "2026-12-01T12:00:00Z";
const AS_OF_WORDS = "as of 1 Dec 2026 12:00 UTC";

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-01T12:30:00Z")); });
afterEach(() => { cleanup(); vi.useRealTimers(); });

function withSecurity(patch: Partial<PathSecurity>, hopPatch: Partial<PathHop> = { skipped_expired_as_of: AS_OF }): PathResult {
  const hops = PATH_ALLOWED.branches[0].hops;
  const first = hops[0];
  const security = { ...first.security!, ...patch };
  return { ...PATH_ALLOWED, branches: [{ ...PATH_ALLOWED.branches[0], hops: [{ ...first, security, ...hopPatch }, ...hops.slice(1)] }] };
}
const stamped = (patch: Partial<PathRule>): PathRule => ({ ...PATH_ALLOWED.branches[0].hops[0].security!.deciding_rule!, ...patch });
function renderResult(result: PathResult) {
  return render(<ThemeProvider theme={m3Theme}><PathResultView result={result} now={new Date("2026-12-01T12:30:00Z")} /></ThemeProvider>);
}

describe("the time state of the deciding rule of a hop", () => {
  it.each([
    [{ time_status: "active", expiring: false }, "Active now", "active"],
    [{ time_status: "active", expiring: true }, "Ends soon", "active"],
    [{ time_status: "upcoming", expiring: false }, "Not yet active", "upcoming"],
    [{ time_status: "expired", expiring: false }, "Ended", "expired"],
  ] as const)("prints %j as %s at the instant the evaluation used", (keys, words, status) => {
    renderResult(withSecurity({ deciding_rule: stamped(keys) }));
    const line = screen.getByTestId("hop-1-rule-time");
    expect(line).toHaveTextContent(`${words} · ${AS_OF_WORDS}`);
    expect(line).toHaveAttribute("data-time-status", status);
  });

  it("words unknown with the device time zone reason, and without it when the zone is not the reason", () => {
    renderResult(withSecurity({ deciding_rule: stamped({ time_status: "unknown", expiring: false, time_status_reason: "TIMEZONE_UNKNOWN" }) }));
    expect(screen.getByTestId("hop-1-rule-time")).toHaveTextContent("UNKNOWN · time zone unknown: expiry is shown only 26 h after the end");
    cleanup();
    renderResult(withSecurity({ deciding_rule: stamped({ time_status: "unknown", expiring: false }) }));
    const line = screen.getByTestId("hop-1-rule-time");
    expect(line).toHaveTextContent(`UNKNOWN · ${AS_OF_WORDS}`);
    expect(line).not.toHaveTextContent("time zone");
    expect(line).not.toHaveTextContent("Active");
  });

  it("prints nothing extra for a rule without the time keys", () => {
    renderResult(withSecurity({ deciding_rule: stamped({}) }));
    expect(screen.queryByTestId("hop-1-rule-time")).toBeNull();
  });

  it("shows a status word it does not know as UNKNOWN, never as active", () => {
    renderResult(withSecurity({ deciding_rule: stamped({ time_status: "sometimes" }) }));
    const line = screen.getByTestId("hop-1-rule-time");
    expect(line).toHaveTextContent("UNKNOWN");
    expect(line).not.toHaveTextContent("Active");
    expect(line).not.toHaveTextContent("Always");
  });

  it("says the instant is unknown when the hop carries none, never now", () => {
    renderResult(withSecurity({ deciding_rule: stamped({ time_status: "active", expiring: false }) }, { skipped_expired_as_of: null }));
    const line = screen.getByTestId("hop-1-rule-time");
    expect(line).toHaveTextContent("Active now · as of an unknown time");
    expect(line).not.toHaveTextContent("12:30");
  });
});

describe("the time state of a rule that could match", () => {
  it("prints the state on its line and nothing for a rule without a time limit", () => {
    const limited = stamped({ rule_id: "r9", rule_number: 9, rule_name: "RULE-SYNTH-9", time_status: "unknown", expiring: false, time_status_reason: "TIMEZONE_UNKNOWN", lookup_reason: "LOOKUP_UNDECIDABLE" });
    const plain = stamped({ rule_id: "r10", rule_number: 10, rule_name: "RULE-SYNTH-10" });
    renderResult(withSecurity({ security_verdict: "UNKNOWN", undecidable_rules: [limited, plain] }));
    expect(screen.getByTestId("hop-1-rule-time-could-match-0")).toHaveTextContent("UNKNOWN · time zone unknown");
    expect(screen.queryByTestId("hop-1-rule-time-could-match-1")).toBeNull();
  });
});

describe("the one source of words", () => {
  it("is null without a time_status and never invents a state", () => {
    expect(ruleTimeLine(stamped({}), AS_OF)).toBeNull();
    expect(ruleTimeLine(stamped({ time_status: "expired", expiring: false }), AS_OF)).toBe(`Ended · ${AS_OF_WORDS}`);
  });
});
