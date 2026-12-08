import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ExpiredScheduleNotes } from "../src/product-modules/policy/PolicyLookupTab";

const row = (n: number) => ({ ruleId: `rule-${n}`, number: n, name: `OBJ-RULE-${n}` });

describe("lookup: schedules evaluated as of, and the rules skipped as proven expired", () => {
  it("prints the as-of line in display time and UTC, and the skipped count with a link per listed rule", () => {
    const openRule = vi.fn();
    render(<ExpiredScheduleNotes openRule={openRule}
      result={{ schedulesAsOf: "2026-12-01T12:00:00Z", skippedExpiredRules: [row(1), row(2)], skippedExpiredTotal: 2 }} />);
    expect(screen.getByText(/Schedules evaluated as of 2026-12-01 15:00 GMT\+3 \(UTC 2026-12-01 12:00\)\./)).toBeTruthy();
    expect(screen.getByText(/2 rules skipped: their schedule had ended \(proven\)\./)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "2 · OBJ-RULE-2" }));
    expect(openRule).toHaveBeenCalledWith("rule-2");
    expect(screen.queryByText(/more/)).toBeNull();
  });
  it("says +N more past the listed rows and uses the singular for one rule", () => {
    const rows = Array.from({ length: 50 }, (_, i) => row(i + 1));
    const { unmount } = render(<ExpiredScheduleNotes openRule={() => {}} result={{ schedulesAsOf: "2026-12-01T12:00:00Z", skippedExpiredRules: rows, skippedExpiredTotal: 63 }} />);
    expect(screen.getByText(/63 rules skipped/)).toBeTruthy();
    expect(screen.getByText("+13 more")).toBeTruthy();
    expect(screen.getAllByRole("button")).toHaveLength(50);
    unmount();
    render(<ExpiredScheduleNotes openRule={() => {}} result={{ schedulesAsOf: "2026-12-01T12:00:00Z", skippedExpiredRules: [row(7)], skippedExpiredTotal: 1 }} />);
    expect(screen.getByText(/1 rule skipped: their schedule had ended \(proven\)\./)).toBeTruthy();
  });
  it("prints only the as-of line when nothing was skipped, and nothing for a result without the fields", () => {
    const { container, unmount } = render(<ExpiredScheduleNotes openRule={() => {}} result={{ schedulesAsOf: "2026-12-01T12:00:00Z", skippedExpiredRules: [], skippedExpiredTotal: 0 }} />);
    expect(screen.getByText(/Schedules evaluated as of/)).toBeTruthy();
    expect(container.textContent).not.toMatch(/skipped/);
    unmount();
    const empty = render(<ExpiredScheduleNotes openRule={() => {}} result={{}} />);
    expect(empty.container.textContent).toBe("");
  });
});
