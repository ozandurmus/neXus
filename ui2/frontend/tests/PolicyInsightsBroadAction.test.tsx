import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { parseBroadAction } from "../src/product-modules/policy/policyInsightsDeepLink";
import { policyReportRequest } from "../src/product-modules/policy/policyReportRun";
import type { PolicyInsight, PolicyInsightsPage } from "../src/auth/adminApi";

/** The Broad scope queue's rule action filter (PO 2026-12-23). Fixtures carry the masked (AIView) state only. */
function broad(id: string, number: number, action: string | undefined, actionClass: PolicyInsight["actionClass"]): PolicyInsight {
  return {
    insightId: id, insightType: "I6", evidenceGrade: "PROVEN", insightScope: "package",
    rules: [{ ruleId: `r${number}`, number, name: `RULE-ALPHA-${number}`, insightRole: "subject" }], objectIds: [],
    raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" }, insightCaveats: [], evidence: ["Any destination"],
    counter: { permissivenessLevel: "High", permissivenessScore: 5 } as unknown as PolicyInsight["counter"], action, actionClass,
  };
}
const ROWS = [broad("a1", 1, "Accept", "ALLOW"), broad("a2", 2, "Drop", "DENY"), broad("a3", 3, "Reject", "DENY"),
  broad("a4", 4, "Apply Layer", "OTHER"), broad("a5", 5, undefined, undefined)];

function insightsPage(): PolicyInsightsPage {
  return {
    vendor: "CP", supported: true, insights: ROWS,
    counts: { rules: 40, decided: 30, upToWithLogs: 35, logResolvable: 5, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [],
      hitsCollected: 40, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 },
    total: ROWS.length, page: 0, pageSize: 200, days: 180, complete: true, collectedAt: "2026-12-18T10:00:00Z",
    byType: { I6: ROWS.length }, byGrade: { PROVEN: ROWS.length, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
    unionCover: { evaluated: 40, covered: 0, notProven: 0, notEvaluable: [] }, partialShadow: { evaluated: 40, partial: 0, differentAction: 0, notProven: 0, notEvaluable: [] },
    merge: { evaluated: 40, candidates: 0, alreadyShadowed: 0, differsInSeveralCells: 0, differentEffect: 0, differentInstallOn: 0, anchorBlocked: 0, notProven: 0, notEvaluable: [] },
    safeReorder: { evaluated: 0, safe: 0, safeInspectionChanges: 0, unsafeDifferentEffect: 0, anchorBlocked: 0, crossesSection: 0, notProven: 0, notEvaluable: [] },
    notEvaluable: [],
  };
}
const answer = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "X-Nexus-Masked": "true" } });
function stubInsights(other: (url: string) => unknown = () => ({})) {
  vi.stubGlobal("fetch", vi.fn(async (rawUrl: string) => {
    const u = new URL(String(rawUrl), "http://localhost");
    if (u.pathname === "/session/status") return answer({ csrf_token: "csrf-synth-action" });
    if (u.pathname.endsWith("/proposals")) return answer({ proposals: [], proposalsNote: "", may_write: false, may_approve: false });
    if (u.pathname.endsWith("/insights")) return answer(insightsPage());
    return answer(other(String(rawUrl)));
  }));
}

const shown = () => Array.from(document.querySelectorAll<HTMLElement>("tr[data-insight-id]")).map(r => r.getAttribute("data-insight-id")).sort();
const chip = (id: string) => document.querySelector<HTMLElement>(`[data-broad-action="${id}"]`)!;

afterEach(() => { cleanup(); resetSharedApiCache(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); window.history.replaceState(null, "", "/"); });

describe("Policy Insights Broad scope action filter", () => {
  it("reads the address word and ignores anything unknown", () => {
    for (const word of ["all", "allow", "deny", "other"]) expect(parseBroadAction(word)).toBe(word);
    for (const word of [null, undefined, "", "ALLOW", "bogus"]) expect(parseBroadAction(word)).toBe("all");
  });

  it("counts each action, the three add up to All, filters the rows and shows the vendor's own word", async () => {
    stubInsights();
    const changed = vi.fn();
    render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={vi.fn()} initialQueue="broad" onBroadActionChange={changed} /></ThemeProvider>);
    await waitFor(() => expect(shown()).toEqual(["a1", "a2", "a3", "a4", "a5"]));
    expect(chip("all")).toHaveTextContent("All · 5");
    expect(chip("allow")).toHaveTextContent("Allow · 1");
    expect(chip("deny")).toHaveTextContent("Deny · 2");
    expect(chip("other")).toHaveTextContent("Other · 2");
    expect(chip("all")).toHaveAttribute("aria-pressed", "true");
    const word = (id: string) => document.querySelector(`tr[data-insight-id="${id}"] [data-field="queueAction"]`)!.textContent;
    expect([word("a1"), word("a2"), word("a4"), word("a5")]).toEqual(["Accept", "Drop", "Apply Layer", "UNKNOWN"]);
    for (const [filter, ids] of [["allow", ["a1"]], ["deny", ["a2", "a3"]], ["other", ["a4", "a5"]], ["all", ["a1", "a2", "a3", "a4", "a5"]]] as const) {
      fireEvent.click(chip(filter));
      expect(shown()).toEqual(ids);
      expect(changed).toHaveBeenLastCalledWith(filter);
    }
  });

  it("sends the filter with the queue's CSV report only for the Broad queue", () => {
    const target = { kind: "queue", policyId: "p1", queue: "broad", findingAction: "DENY" } as const;
    expect(policyReportRequest(target, "CSV")).toMatchObject({ finding_queue: "broad", finding_action: "DENY" });
    expect(policyReportRequest({ kind: "queue", policyId: "p1", queue: "broad" }, "CSV")).not.toHaveProperty("finding_action");
    expect(policyReportRequest({ ...target, queue: "expired" }, "CSV")).not.toHaveProperty("finding_action");
  });

  it("opens on the action named by the address and writes the choice back to it", async () => {
    window.history.replaceState(null, "", "/?screen=policy&tab=insights&policy_id=p1&queue=broad&broadAction=deny");
    stubInsights(url => url.includes("/tree") ? { sources: [] } : url.includes("/sources") ? { sources: [], canCollect: false } : { policies: [], devices: [] });
    render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
    await screen.findByRole("group", { name: "Rule action filter" });
    await waitFor(() => expect(shown()).toEqual(["a2", "a3"]));
    expect(chip("deny")).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(chip("allow"));
    expect(new URLSearchParams(window.location.search).get("broadAction")).toBe("allow");
    fireEvent.click(chip("all"));
    expect(new URLSearchParams(window.location.search).has("broadAction")).toBe(false);
    fireEvent.click(chip("other"));
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    expect(new URLSearchParams(window.location.search).has("broadAction")).toBe(false);
  });
});
