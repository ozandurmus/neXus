import { describe, expect, it } from "vitest";
import { RULE_LABEL_SCREEN_MAX, ruleLabel, ruleLabelParts, ruleLabelText } from "../src/product-modules/policy/ruleLabel";
import { ruleText } from "../src/product-modules/policy/cutover/cutoverWording";

describe("rule label (PI amendment 9.1)", () => {
  it("number then name, name winning over the comment", () => {
    expect(ruleLabel(12, "Allow web", "ignored")).toBe("12 · Allow web");
  });
  it("number then comment when the name is empty or whitespace", () => {
    expect(ruleLabel(12, "", "vendor access")).toBe("12 · vendor access");
    expect(ruleLabel(12, "   ", " vendor access ")).toBe("12 · vendor access");
    expect(ruleLabel(12, null, "c")).toBe("12 · c");
  });
  it("number alone when name and comment are empty or whitespace, never a placeholder", () => {
    expect(ruleLabel(12, "", "")).toBe("12");
    expect(ruleLabel(12, " ", "\t")).toBe("12");
    expect(ruleLabel(12, undefined, undefined)).not.toMatch(/unnamed/i);
    expect(ruleLabelText(" ", " ")).toBe("");
  });
  it("an unknown number prints the text alone, or #? when there is nothing", () => {
    expect(ruleLabel(0, "n")).toBe("n");
    expect(ruleLabel(5, "n", null, { hash: true })).toBe("#5 · n");
    expect(ruleLabel(null, "", "")).toBe("?");
  });
  it("a long comment is shortened on screen only; the full label stays whole", () => {
    const long = "x".repeat(300);
    const parts = ruleLabelParts(3, "", long);
    expect(parts.full).toBe(`3 · ${long}`);
    expect(parts.short.length).toBeLessThan(parts.full.length);
    expect(parts.short.endsWith("…")).toBe(true);
    expect(parts.short.length).toBeLessThanOrEqual(`3 · `.length + RULE_LABEL_SCREEN_MAX);
    expect(ruleLabel(3, "", long)).toBe(`3 · ${long}`);
  });
  it("the cutover rule text uses the same label", () => {
    expect(ruleText({ number: 4, name: "", comment: "note", action: "drop" })).toBe("#4 note (drop)");
    expect(ruleText({ number: 4, action: "drop" })).toBe("#4 (drop)");
  });
});
