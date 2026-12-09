import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import type { MergeShape } from "../src/auth/adminApi";
import { MergeShapeView } from "../src/product-modules/policy/MergeShapeView";
import { carriedRows, mergeShapeReasonWord, mergeShapeRefusal } from "../src/product-modules/policy/policyProposalModel";

const LONG = "OBJ-COMMENT-".concat("x".repeat(600));
const proposed: MergeShape = {
  shapeStatus: "PROPOSED", shapeReason: null,
  mergeSteps: [
    "Add new rule at the position of rule #3 (top-most member), with its service cell holding the union of the members' service cells; every other cell and setting equals the members'.",
    "Disable rule #3 (never delete).", "Disable rule #4 (never delete).",
    "Rollback: re-enable rules #3 and #4, then disable the new rule.",
    "New rule starts without usage history; see disabled members 007 0008",
  ],
  memberRuleIds: ["007", "0008"], memberNumbers: [3, 4],
  carriedName: "OBJ-RULE-A OBJ-RULE-B", carriedComment: LONG, carriedDescription: "Merged from rules 007 0008",
  carriedNote: "Vendor field limit not established (UNKNOWN); the full value is shown and never truncated.",
  descriptionNote: "Member descriptions are not collected; the carried description holds the member rule identifiers only.",
};

it("prints the steps in order, the carried text in full and the UNKNOWN vendor-limit note", () => {
  const { container } = render(<MergeShapeView shape={proposed} />);
  const steps = Array.from(container.querySelectorAll("[data-merge-step]")).map(li => li.textContent);
  expect(steps).toHaveLength(5);
  expect(steps[0]).toMatch(/^Add new rule at the position of rule #3/);
  expect(steps[1]).toBe("Disable rule #3 (never delete).");
  expect(steps[3]).toMatch(/^Rollback: re-enable/);
  expect(steps[4]).toBe("New rule starts without usage history; see disabled members 007 0008");
  expect(container.querySelector('[data-carried="name"]')).toHaveTextContent("OBJ-RULE-A OBJ-RULE-B");
  expect(container.querySelector('[data-carried="comment"]')?.textContent).toContain(LONG);
  expect(container.querySelector('[data-carried="description"]')).toHaveTextContent("Merged from rules 007 0008");
  expect(container).toHaveTextContent("Vendor field limit not established (UNKNOWN)");
  expect(container).toHaveTextContent("Member descriptions are not collected");
});

it("says why a pair is not evaluable and shows no step; a missing shape reads UNKNOWN", () => {
  const { container, rerender } = render(<MergeShapeView shape={{ shapeStatus: "NOT_EVALUABLE", shapeReason: "SETTING_NOT_COLLECTED" }} />);
  expect(container).toHaveTextContent("NOT_EVALUABLE: a setting beyond the differing cell is not collected for a member; no merge is proposed for this pair");
  expect(container.querySelector("[data-merge-step]")).toBeNull();
  rerender(<MergeShapeView shape={null} />);
  expect(container).toHaveTextContent("Merge shape UNKNOWN");
  expect(container.querySelector("[data-merge-shape='PROPOSED']")).toBeNull();
  expect(screen.queryByText(/Add new rule/)).toBeNull();
});

it("maps closed reason words and reads an unknown word as UNKNOWN", () => {
  expect(mergeShapeReasonWord("SETTING_DIFFERS")).toMatch(/not identical/);
  expect(mergeShapeReasonWord("SOMETHING_ELSE")).toBe("UNKNOWN");
  expect(mergeShapeRefusal({ shapeStatus: "PROPOSED" })).toBeNull();
  expect(mergeShapeRefusal({ shapeStatus: "NOT_EVALUABLE", shapeReason: "BOGUS" })).toContain("UNKNOWN");
});

it("returns the three carried fields untouched, including an empty one", () => {
  const rows = carriedRows({ ...proposed, carriedComment: "" });
  expect(rows.map(r => r.key)).toEqual(["name", "comment", "description"]);
  expect(rows[1].value).toBe("");
  expect(rows[2].value).toBe("Merged from rules 007 0008");
});
