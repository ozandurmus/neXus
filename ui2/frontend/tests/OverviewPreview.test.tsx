import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it } from "vitest";

import { OverviewPreview } from "../src/preview/OverviewPreview";

it("previews the Overview attention list with the live screen's own rules (OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md)", () => {
  render(<OverviewPreview />);
  const list = screen.getByTestId("attention-list");
  const order = [...list.querySelectorAll("[data-attention]")].map((e) => e.getAttribute("data-attention"));
  expect(order.slice(0, 4)).toEqual(["ha-not-ready", "backup-missing", "advisory-exploited", "compliance-critical"]);
  expect(screen.getByText("1 HA cluster not ready for failover")).toBeInTheDocument();
  expect(screen.getByText("CLS-ROMEO-01")).toBeInTheDocument();
  // eight rows, then "Show all": the Watch rows (ageing read, Live Patch, UNKNOWN readiness, unknown actor) wait behind it
  expect(order).toHaveLength(8);
  expect(screen.getByText("Show all 15")).toBeInTheDocument();
  // rule 20: the open log findings row (a Review row behind "Show all"), with the preview's two devices and the Devices link
  fireEvent.click(screen.getByText("Show all 15"));
  const log = screen.getByTestId("attention-list").querySelector('[data-attention="log-findings-open"]');
  expect(log).not.toBeNull();
  expect(log!.textContent).toContain("2 devices have an open ATTENTION log finding (last 7 days)");
  expect(log!.querySelector("a")?.getAttribute("href")).toBe("?screen=inventory&log=attention");
  // rule 21: the log detection indexer's refused chunks (a Review row), linking to the Administration pipeline panel
  const pipe = screen.getByTestId("attention-list").querySelector('[data-attention="log-pipeline-blind"]');
  expect(pipe).not.toBeNull();
  expect(pipe!.textContent).toContain("3 log chunks could not be read, so their device-days are not evaluated (statuses: LINE_TOO_LONG 2, LINE_COUNT_MISMATCH 1)");
  expect(pipe!.querySelector("a")?.getAttribute("href")).toBe("?screen=administration&tab=platform&section=log-detection-pipeline");
  // rule 22: the failed script runs (a Review row), the disabled failure not counted, linking to the Script execution screen
  const runs = screen.getByTestId("attention-list").querySelector('[data-attention="script-runs"]');
  expect(runs).not.toBeNull();
  expect(runs!.textContent).toContain("2 enabled scripts failed their latest run");
  expect(runs!.textContent).toContain("SCRIPT-ALPHA (FAILURE)");
  expect(runs!.textContent).toContain("SCRIPT-BRAVO (TIMED_OUT)");
  expect(runs!.textContent).not.toContain("SCRIPT-DELTA");
  expect(runs!.querySelector("a")?.getAttribute("href")).toBe("?screen=operations&tab=script-execution");
  expect(screen.queryByText(/script runner is not available/)).toBeNull();
  expect(screen.getAllByText(/of evidenced controls pass/)[0].textContent).toBe("37.5% of evidenced controls pass · 19.9% have no evidence");
  expect(document.body.textContent).not.toMatch(/AT RISK|Security posture|Change pulse/);
});
