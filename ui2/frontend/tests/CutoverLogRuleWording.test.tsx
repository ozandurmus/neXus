import { describe, expect, it } from "vitest";
import { PRODUCT_NAME } from "../src/brand/product";
import { FORBIDDEN_PATTERN, coverageText, flagText } from "../src/product-modules/policy/cutover/cutoverWording";

describe("LOG_RULE_DISAGREES and LOG_RULE_COMPARISON wording", () => {
  it("words the flag without deciding which side is right", () => {
    const text = flagText("LOG_RULE_DISAGREES");
    expect(text).toBe(
      `The log records a different rule than the old-path policy picks for this flow (stale snapshot, NAT or a wrong old-path pick are possible); ${PRODUCT_NAME} does not decide which is right.`,
    );
    expect(text).not.toMatch(FORBIDDEN_PATTERN);
  });

  it("words the comparison with its three counts and the assumption", () => {
    const text = coverageText({ code: "LOG_RULE_COMPARISON", agreeRows: 12, disagreeRows: 3, unknownRows: 1200 } as never);
    expect(text).toBe(
      "Log rule column compared with the old-path policy: 12 rows agree, 3 disagree, 1,200 cannot be compared. This assumes the export comes from the old-path firewall.",
    );
    expect(text).not.toMatch(FORBIDDEN_PATTERN);
  });

  it("says nothing was compared when no old-path policy was given", () => {
    const text = coverageText({ code: "LOG_RULE_COMPARISON", agreeRows: 0, disagreeRows: 0, unknownRows: 0, oldPath: false } as never);
    expect(text).toBe("A log rule column was mapped but no old-path policy was given: nothing was compared.");
    expect(text).not.toMatch(FORBIDDEN_PATTERN);
  });

  it("never shows a missing count as zero", () => {
    expect(coverageText({ code: "LOG_RULE_COMPARISON" })).toContain("UNKNOWN rows agree, UNKNOWN disagree, UNKNOWN cannot be compared");
  });
});
