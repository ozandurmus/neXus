import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyConsolidationGroups } from "../src/product-modules/policy/PolicyConsolidationGroups";
import { groupHeadline } from "../src/product-modules/policy/policyConsolidationModel";
import type { ConsolidationGroup, ProposalConsolidation } from "../src/auth/adminApi";

const member = (id: string, n: number) => ({ ruleId: id, ruleName: `RULE-ALPHA-0${n}`, ruleNumber: n });
const offered: ConsolidationGroup = {
  groupId: "g1", sectionId: "s1", differingCell: "service", identityBased: false, status: "OFFERED", reason: null, memberCount: 4,
  members: [member("r1", 1), member("r2", 2), member("r3", 3), member("r4", 4)], membersNote: null, placement: "ADJACENT",
  crossedRules: 0, droppedMembers: 0, competingGroups: 0,
  shape: { shapeStatus: "PROPOSED", groupSize: 4, groupSentence: "4 rules can merge", differingCell: "service", mergeSteps: ["Stage 1: add one new rule."],
    memberRuleIds: ["r1", "r2", "r3", "r4"], memberNumbers: [1, 2, 3, 4], carriedName: "A B", carriedComment: "CHG-1 CHG-2", carriedDescription: "",
    carriedTags: [], nameCollision: false, notes: ["Merge provenance lives in the Overwatch record and report only."], mergeCells: [] },
};
const base: ProposalConsolidation = { offered: 1, notEvaluable: 1, evaluatedRules: 9, excluded: { TIMED_RULE: 2 }, budgetStopped: false, emptyReason: null,
  groups: [offered, { ...offered, groupId: "g2", status: "NOT_EVALUABLE", reason: "CROSSING_NOT_PROVEN", memberCount: 3, shape: null, placement: null }], groupsNote: "+4 more" };
const mount = (c: ProposalConsolidation) => render(<ThemeProvider theme={m3Theme}><PolicyConsolidationGroups consolidation={c} /></ThemeProvider>);

it("prints the exact group size, the carried text and what the counts count", () => {
  mount(base);
  expect(screen.getByText("4 rules can merge by their service")).toBeTruthy();
  expect(screen.getByText("1 groups offered; 1 groups not evaluable; 9 enabled rules read.")).toBeTruthy();
  expect(document.querySelector("[data-carried='comment']")?.textContent).toContain("CHG-1 CHG-2");
  expect(screen.getByText("2 rules with a schedule (never merged)")).toBeTruthy();
  expect(screen.getByText("+4 more groups")).toBeTruthy();
});

it("says why a group is not offered and never shows a plan for it", () => {
  mount(base);
  expect(screen.getByText(/Not offered: a rule between the members could change a verdict/)).toBeTruthy();
  expect(document.querySelectorAll("[data-consolidation-shape]").length).toBe(1);
});

it("reads UNKNOWN for a missing count and an unknown reason, never zero or an empty package", () => {
  expect(groupHeadline({ ...offered, memberCount: undefined as unknown as number })).toBe("UNKNOWN number of rules");
  mount({ ...base, groups: [], emptyReason: "something new" });
  expect(screen.getByText("UNKNOWN")).toBeTruthy();
});
