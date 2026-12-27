import { render, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { planeLine, ReportDocumentPanel } from "../src/app-shell/reports/ReportDocumentPanel";
import type { ReportDocumentView, ReportPlaneAsOf } from "../src/auth/adminApi";

const inventory: ReportPlaneAsOf = { plane: "inventory", newest: "2026-11-05T03:10:00Z", oldest: "2026-11-05T02:40:00Z", covered: 4, total: 4, stale: 0, unit: "devices" };
const backup: ReportPlaneAsOf = { plane: "backup", newest: "2026-11-05T02:20:00Z", oldest: "2026-11-01T02:15:00Z", covered: 3, total: 4, stale: 2, unit: "backup targets" };

function section(data_as_of: readonly ReportPlaneAsOf[]) {
  const doc: ReportDocumentView = {
    template_id: "RPT-01", title: "Executive weekly summary", audience: "Executive", question: "How is the estate?",
    generated_at: "2026-11-05T06:00:00Z", projection: "MASKED", parameters: {}, data_as_of: [inventory, backup], notices: [],
    sections: [{ id: "one", title: "One", data_as_of, kpis: [], tables: [], notes: [] }],
  };
  const { container } = render(<ReportDocumentPanel doc={doc} />);
  return container.querySelector<HTMLElement>('[data-report-section="one"]')!;
}

describe("ReportDocumentPanel section data age", () => {
  it("shows the section's own planes, without a stale label when nothing is stale", () => {
    const s = section([inventory]);
    expect(within(s).getByText(planeLine(inventory))).toBeTruthy();
    expect(within(s).queryByText("stale")).toBeNull();
    expect(within(s).queryByText(/same as the whole report/)).toBeNull();
  });

  it("says the time is not recorded when the section has no planes", () => {
    const s = section([]);
    expect(within(s).getByText("Data as of: not recorded for this section")).toBeTruthy();
    expect(within(s).queryByText(/current/i)).toBeNull();
  });

  it("labels a section stale from the server's stale count", () => {
    const s = section([backup]);
    expect(within(s).getByText("stale")).toBeTruthy();
    expect(within(s).getByText(planeLine(backup))).toBeTruthy();
  });

  it("keeps one short line when the section equals the whole report, still labelled stale", () => {
    const s = section([backup, inventory]);
    expect(within(s).getByText("Data as of: same as the whole report")).toBeTruthy();
    expect(within(s).getByText("stale")).toBeTruthy();
    expect(s.querySelectorAll("[data-plane]").length).toBe(0);
  });
});
