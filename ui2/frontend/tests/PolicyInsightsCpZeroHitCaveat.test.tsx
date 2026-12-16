import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { CP_ZERO_HIT_CAVEAT } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyInsightCounts, PolicyInsightsPage } from "../src/auth/adminApi";

/** Policy Insights Unused queue: the Check Point zero-hit and retention caveat shows for Check Point only. Synthetic names only. */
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

it("shows the zero-hit and retention caveat on the Unused queue of a Check Point package", async () => {
  await openUnused("CP");
  expect(document.querySelector("[data-unused-cp-caveat]")).toHaveTextContent(CP_ZERO_HIT_CAVEAT);
});

it("shows no Check Point caveat on the Unused queue of a Palo Alto package", async () => {
  await openUnused("PAN");
  expect(document.querySelector("[data-unused-cp-caveat]")).toBeNull();
});
