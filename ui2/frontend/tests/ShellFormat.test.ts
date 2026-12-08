import { describe, expect, it } from "vitest";
import { formatCount, formatPercent, formatShare, formatTimestamp, joinDot, orUnknown, percentDenominator } from "../src/ui-kit/format";

describe("format (UI Design Language v2)", () => {
  it("writes counts with thousands separators; zero is a fact, absent is UNKNOWN", () => {
    expect(formatCount(1234567)).toBe("1,234,567");
    expect(formatCount(0)).toBe("0");
    expect(formatCount(null)).toBe("UNKNOWN");
    expect(formatCount(undefined)).toBe("UNKNOWN");
    expect(formatCount(Number.NaN)).toBe("UNKNOWN");
  });
  it("writes a share with one decimal and its denominator for tooltip and aria", () => {
    expect(formatPercent(1, 8)).toBe("12.5%");
    expect(formatPercent(1, 3)).toBe("33.3%");
    expect(formatPercent(0, 8)).toBe("0.0%");
    expect(percentDenominator(1200, 9600, "rules")).toBe("1,200 of 9,600 rules");
    expect(formatShare(3, 4, "devices")).toEqual({ text: "75.0%", detail: "3 of 4 devices" });
  });
  it("never invents a share from a missing or zero denominator", () => {
    expect(formatPercent(1, 0)).toBe("UNKNOWN");
    expect(formatPercent(null, 5)).toBe("UNKNOWN");
    expect(formatPercent(2, undefined)).toBe("UNKNOWN");
    expect(percentDenominator(2, 0)).toBe("UNKNOWN");
  });
  it("joins present parts with the middle dot and drops absent ones", () => {
    expect(joinDot(["12 rules", null, "3 changed", false, "", undefined, 4])).toBe("12 rules · 3 changed · 4");
    expect(joinDot([])).toBe("");
  });
  it("writes timestamps in GMT+3 and a missing one as UNKNOWN", () => {
    expect(formatTimestamp("2026-10-18T03:49:00Z")).toBe("2026-10-18 06:49 GMT+3");
    expect(formatTimestamp(null)).toBe("UNKNOWN");
    expect(orUnknown("  ")).toBe("UNKNOWN");
    expect(orUnknown(0)).toBe("0");
  });
});
