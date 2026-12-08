import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView } from "../src/product-modules/policy/pathanalysis/PathResultView";
import { SKIPPED_EXPIRED_NAMED, skippedExpiredNote } from "../src/product-modules/policy/pathanalysis/pathWords";
import { PATH_ALLOWED, tangoHop } from "../src/preview/pathPreviewData";
import type { PathHop, PathResult, PathSkippedRule } from "../src/auth/adminApi";

const AS_OF = "2026-12-01T12:00:00Z";
const named = (n: number): PathSkippedRule[] => Array.from({ length: n }, (_, i) => ({ rule_id: `x${i + 1}`, rule_number: i + 1, rule_name: `RULE-SYNTH-${i + 1}` }));

function withSkipped(patch: Partial<PathHop>): PathResult {
  const hops = PATH_ALLOWED.branches[0].hops;
  return { ...PATH_ALLOWED, branches: [{ ...PATH_ALLOWED.branches[0], hops: [{ ...hops[0], ...patch }, ...hops.slice(1)] }] };
}
function renderResult(result: PathResult) {
  return render(<ThemeProvider theme={m3Theme}><PathResultView result={result} now={new Date("2026-12-01T12:30:00Z")} /></ThemeProvider>);
}

describe("the skipped-expired note of a hop", () => {
  it("is nothing for a hop that skipped no rule, or one that carries no disclosure at all", () => {
    expect(skippedExpiredNote(tangoHop())).toBeNull();
    expect(skippedExpiredNote({ skipped_expired_rules: [], skipped_expired_total: 0, skipped_expired_as_of: AS_OF })).toBeNull();
  });

  it("counts the server's full total, names at most ten rules and says +N more for the rest", () => {
    const note = skippedExpiredNote({ skipped_expired_rules: named(50), skipped_expired_total: 63, skipped_expired_as_of: AS_OF });
    expect(note?.total).toBe(63);
    expect(note?.lead).toBe("63 rule(s) skipped: every schedule they use had ended as of");
    expect(note?.named).toHaveLength(SKIPPED_EXPIRED_NAMED);
    expect(note?.named[0]).toBe("#1 · RULE-SYNTH-1");
    expect(note?.more).toBe(53);
    expect(note?.asOf).toBe(AS_OF);
  });

  it("counts a rule whose identity is withheld but never names it", () => {
    const note = skippedExpiredNote({ skipped_expired_rules: [{ rule_identity: "RULE_WITHHELD_NO_POLICY_READ" }, { rule_identity: "RULE_WITHHELD_NO_POLICY_READ" }], skipped_expired_total: 2, skipped_expired_as_of: AS_OF });
    expect(note?.total).toBe(2);
    expect(note?.named).toEqual([]);
  });
});

describe("the hop card", () => {
  it("prints nothing for a hop that skipped no rule", () => {
    renderResult(withSkipped({ skipped_expired_rules: [], skipped_expired_total: 0, skipped_expired_as_of: AS_OF }));
    expect(screen.queryByTestId("hop-1-skipped-expired")).toBeNull();
  });

  it("prints one line with the count, the instant judged at and the rules", () => {
    renderResult(withSkipped({ skipped_expired_rules: named(2), skipped_expired_total: 2, skipped_expired_as_of: AS_OF }));
    const line = screen.getByTestId("hop-1-skipped-expired");
    expect(line).toHaveTextContent("2 rule(s) skipped: every schedule they use had ended as of");
    expect(line).toHaveTextContent("#1 · RULE-SYNTH-1; #2 · RULE-SYNTH-2");
    expect(within(line).getByText((_, el) => el?.tagName === "TIME" && el.getAttribute("datetime") === AS_OF)).toBeInTheDocument();
    expect(screen.queryByTestId("hop-1-skipped-expired-more")).toBeNull();
    expect(screen.queryByTestId("hop-2-skipped-expired")).toBeNull();
  });

  it("caps the named rules at ten and prints +N more", () => {
    renderResult(withSkipped({ skipped_expired_rules: named(50), skipped_expired_total: 63, skipped_expired_as_of: AS_OF }));
    const line = screen.getByTestId("hop-1-skipped-expired");
    expect(line).toHaveTextContent("63 rule(s) skipped");
    expect(line).toHaveTextContent("RULE-SYNTH-10");
    expect(line).not.toHaveTextContent("RULE-SYNTH-11");
    expect(screen.getByTestId("hop-1-skipped-expired-more")).toHaveTextContent("+53 more");
  });

  it("prints the count and an unknown instant when the server did not send one, never a made-up time", () => {
    renderResult(withSkipped({ skipped_expired_rules: named(1), skipped_expired_total: 1, skipped_expired_as_of: null }));
    expect(screen.getByTestId("hop-1-skipped-expired")).toHaveTextContent("1 rule(s) skipped: every schedule they use had ended as of an unknown time");
  });

  it("names no rule for a withheld identity", () => {
    renderResult(withSkipped({ skipped_expired_rules: [{ rule_identity: "RULE_WITHHELD_NO_POLICY_READ" }], skipped_expired_total: 1, skipped_expired_as_of: AS_OF }));
    const line = screen.getByTestId("hop-1-skipped-expired");
    expect(line).toHaveTextContent("1 rule(s) skipped");
    expect(line).not.toHaveTextContent("RULE_WITHHELD");
  });
});
