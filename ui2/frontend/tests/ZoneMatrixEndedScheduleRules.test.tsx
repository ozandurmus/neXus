import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

import { ENDED_SCHEDULE_ROW_CAP, EndedScheduleRules } from "../src/product-modules/policy/zonematrix/EndedScheduleRules";
import type { EvaluationEndedSchedule, EvaluationNotApplicable } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/** ZM-24 screen (docs/design/ZONE_MATRIX_CONTRACT.md 7.1): ended-schedule rules listed with their date, capped with "+N more". */
const STAMP = "2026-11-15T08:00:00Z";

function entry(i: number, name = `RULE-${i}`): EvaluationEndedSchedule {
  return { rule_id: `r-${i}`, rule_number: i, rule_name: name, detail: `schedule ended 2026-10-${String((i % 28) + 1).padStart(2, "0")}` };
}

function na(ended: number, list: readonly EvaluationEndedSchedule[]): EvaluationNotApplicable {
  return {
    disabled: 0, deny_type: 0, outside_security_rulebase: 0, apply_layer_decided_by_inline: 0,
    schedule_ended: ended, total: ended, ended_schedules: list,
  };
}

afterEach(() => cleanup());

describe("EndedScheduleRules (ZM-24)", () => {
  it("renders nothing when the count is 0 and the list is empty", () => {
    const { container } = render(<EndedScheduleRules notApplicable={na(0, [])} stamp={STAMP} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("lists 3 rules with number, name, the server's detail and the evaluation stamp", () => {
    render(<EndedScheduleRules notApplicable={na(3, [entry(1), entry(2, ""), entry(3)])} stamp={STAMP} />);
    expect(screen.getByText("Rules left out: schedule ended (3)")).toBeInTheDocument();
    const rows = screen.getAllByTestId("ended-schedule-row");
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent("#1 RULE-1 · schedule ended 2026-10-02");
    expect(rows[1]).not.toHaveTextContent(/unnamed/i);
    expect(rows[1]).toHaveTextContent("#2");
    expect(screen.getByTestId("ended-schedule-stamp")).toHaveTextContent(/^as of /);
    expect(screen.getByTestId("ended-schedule-meaning")).toHaveTextContent("26 h after its end");
    const meaning = screen.getByTestId("ended-schedule-meaning");
    expect(meaning.textContent).not.toMatch(/one-time/i);
    expect(meaning).toHaveTextContent("because their schedule had ended at the evaluation time");
    expect(meaning).toHaveTextContent("26 h");
    expect(screen.queryByTestId("ended-schedule-more")).toBeNull();
    expect(screen.queryByTestId("ended-schedule-gap")).toBeNull();
  });

  it("prints the first 25 of 30 rows and +5 more", () => {
    const list = Array.from({ length: 30 }, (_, i) => entry(i + 1));
    render(<EndedScheduleRules notApplicable={na(30, list)} stamp={STAMP} />);
    expect(ENDED_SCHEDULE_ROW_CAP).toBe(25);
    expect(screen.getAllByTestId("ended-schedule-row")).toHaveLength(25);
    expect(screen.getByTestId("ended-schedule-more")).toHaveTextContent("+5 more");
  });

  it("prints '30 listed of 40' when the count exceeds the list", () => {
    const list = Array.from({ length: 30 }, (_, i) => entry(i + 1));
    render(<EndedScheduleRules notApplicable={na(40, list)} stamp={STAMP} />);
    expect(screen.getByTestId("ended-schedule-gap")).toHaveTextContent("30 listed of 40");
    expect(screen.getByText("Rules left out: schedule ended (40)")).toBeInTheDocument();
    expect(screen.getByTestId("ended-schedule-more")).toHaveTextContent("+5 more");
  });

  it("shows the section for a count with an empty list, with the gap visible", () => {
    render(<EndedScheduleRules notApplicable={na(2, [])} stamp={STAMP} />);
    expect(screen.getByTestId("ended-schedule-gap")).toHaveTextContent("0 listed of 2");
  });

  it("says the evaluation time is not recorded instead of using the browser clock", () => {
    render(<EndedScheduleRules notApplicable={na(1, [entry(1)])} stamp={null} />);
    expect(screen.getByTestId("ended-schedule-stamp")).toHaveTextContent("evaluation time not recorded");
  });

  it("prints masked names exactly as sent", () => {
    render(<EndedScheduleRules notApplicable={na(1, [entry(7, "RULE-ROMEO-07")])} stamp={STAMP} />);
    expect(screen.getByTestId("ended-schedule-row")).toHaveTextContent("#7 RULE-ROMEO-07");
  });
});
