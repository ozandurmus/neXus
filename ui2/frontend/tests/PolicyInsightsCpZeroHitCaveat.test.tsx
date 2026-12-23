import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import type { PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

/** Policy Insights Unused queue: the Check Point zero-hit and retention notice shows for Check Point only. Synthetic names only. */
// Word for word from PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md section 1.2.
const SILENT_ZERO = "Check Point hit counts total only supported gateways with Hit Count enabled; a zero means no match on those gateways, and gateways with Hit Count disabled, unsupported gateways, or documented vendor hit-count defects also report zero.";
const RETENTION_UNKNOWN = "Management hit-count retention is not known (Check Point default is 3 months); hits older than the management retention period are not reported by the manager.";
const counts: PolicyInsightCounts = {
  rules: 8, decided: 5, upToWithLogs: 6, logResolvable: 1, collectionResolvable: 0, notResolvable: 2,
  notReadable: 2, waiting: 0, notDecidable: [], waitingRules: [],
  hitsCollected: 5, hitsMissing: 3, disabledRules: 0, outsideSecurityRules: 0,
};
const pageOf = (vendor: string): PolicyInsightsPage => ({
  vendor, supported: true, insights: [], counts, total: 0, page: 0, pageSize: 200, days: 180, complete: true,
  collectedAt: "2026-11-29T08:00:00Z", byType: {}, byGrade: { PROVEN: 0, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
  notEvaluable: [],
} as PolicyInsightsPage);

async function openUnused(vendor: string) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(pageOf(vendor)), { status: 200 })));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
  await screen.findByRole("region", { name: "Action queues" });
  fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="unused"]')!);
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.localStorage.clear(); });

it("shows the two ratified sentences below the threshold pills on a Check Point package, with no way to dismiss them", async () => {
  await openUnused("CP");
  const notice = document.querySelector<HTMLElement>("[data-cp-unused-caveat]")!;
  expect(Array.from(notice.children, line => line.textContent)).toEqual([SILENT_ZERO, RETENTION_UNKNOWN]);
  expect(notice.querySelector("button")).toBeNull();
  const pills = screen.getByRole("group", { name: "Unused threshold pills" });
  expect(pills.parentElement!.nextElementSibling).toBe(notice);
});

it("shows no Check Point notice on the Unused queue of a Palo Alto package", async () => {
  await openUnused("PAN");
  expect(screen.getByRole("group", { name: "Unused threshold pills" })).toBeInTheDocument();
  expect(document.querySelector("[data-cp-unused-caveat]")).toBeNull();
});
