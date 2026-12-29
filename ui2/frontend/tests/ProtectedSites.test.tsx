import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import { protectedApprovalLine, protectedRules, resultText } from "../src/product-modules/change/ruleChangeModel";
import type { RuleJobItem, RuleJobView } from "../src/modules/change/api";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

/** Protected sites of rule change jobs: the warning with its one action, and the settings editor. Invented names only. */

const session: SessionInfo = {
  displayName: "Synthetic operator", roleTokens: [], permissions: ["Admin", "Operations"], onSignOut: () => {},
  entitledModules: ["inventory", "policy", "operations", "recovery"],
};

type Call = { method: string; path: string; body: any };
function api(routes: Record<string, (body: any) => { status?: number; body: unknown }>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input).replace(/^https?:\/\/[^/]+/, "");
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path, body });
    const route = routes[`${method} ${path}`];
    const answer = route ? route(body) : { body: {} };
    return new Response(JSON.stringify(answer.body), { status: answer.status ?? 200, headers: { "Content-Type": "application/json" } });
  }));
  return calls;
}

function at(path: string) {
  window.history.replaceState(null, "", path);
  return render(<SessionContext.Provider value={session}><RuleChangeScreen /></SessionContext.Provider>);
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

function item(over: Partial<RuleJobItem>): RuleJobItem {
  return {
    line: 1, text: "rule-web", kind: "NAME", result: "WILL_CHANGE", reason: null, duplicateOf: null, partNo: 1, uid: "u-1",
    name: "rule-web", layer: "DG-TANGO-01", rulebase: "PRE", position: 4, enabled: true, action: "allow", source: null,
    destination: null, service: null, hits: 0, lastHit: null, hitsCollectedAt: null, alsoInPolicies: [], contentDigest: "d",
    warnings: [], selected: true, protectedSites: [], ...over,
  };
}

const standby = item({
  line: 2, name: "rule-standby", uid: "u-2", result: "NEEDS_A_LOOK", selected: false, warnings: ["PROTECTED_SITE_NETWORK"],
  protectedSites: [{ cell: "DESTINATION", object: "standby-host", network: "192.0.2.0/24", location: "Site-B" }],
});

function view(items: RuleJobItem[]): RuleJobView {
  return {
    jobId: "job-1", name: "Cleanup one", action: "DISABLE", state: "CHECKED", digest: "x", createdAt: "2026-12-26T10:00:00Z",
    updatedAt: "2026-12-26T10:00:00Z", checkedAt: "2026-12-26T10:00:00Z", cancelledAt: null, listMadeAt: null, chosenCandidateId: null,
    settings: { firstBatch: 10, rulesPerCommit: 500, description: "", afterBatch: "GO_ON", commitWaitMinutes: 30, stopAfterFailures: 5, startAt: null },
    tickedClasses: [], lineCount: items.length, selectedRules: items.filter((i) => i.selected).length,
    results: { WILL_CHANGE: items.filter((i) => i.result === "WILL_CHANGE").length, NEEDS_A_LOOK: items.filter((i) => i.result === "NEEDS_A_LOOK").length },
    warnings: { PROTECTED_SITE_NETWORK: items.filter((i) => i.warnings.length).length }, trafficSinceListEvaluated: false,
    trafficNotKnown: 0, parts: [], items, candidates: [],
    estimate: { paloAltoRules: 1, paloAltoCommits: 1, paloAltoMinSeconds: 86, paloAltoMaxSeconds: 338, checkPointRules: 0, checkPoint: null },
  };
}

describe("the protected site warning", () => {
  it("counts the rules that can be left out and words them", () => {
    expect(protectedRules([item({}), standby, item({ line: 3, result: "ALREADY_DISABLED", warnings: ["PROTECTED_SITE_NETWORK"] })]))
      .toEqual([standby]);
    expect(resultText(standby)).toBe("Needs a look: Protected site network");
    expect(protectedApprovalLine([item({}), standby])).toBe("Warning: 1 rule of protected sites is not selected.");
    expect(protectedApprovalLine([{ ...standby, selected: true }])).toBe("Warning: 1 rule of protected sites is selected on purpose.");
    expect(protectedApprovalLine([item({})])).toBeNull();
  });

  it("stands at the top of the job and leaves the rules out with one button", async () => {
    let current = view([item({}), standby]);
    const calls = api({
      "GET /api/v2/change/rule-jobs/job-1": () => ({ body: current }),
      "PUT /api/v2/change/rule-jobs/job-1": () => {
        current = view([item({})]);
        return { body: current };
      },
    });
    at("/m/change/rule-jobs/job-1");

    const warning = await screen.findByTestId("protected-site-warning");
    expect(warning).toHaveTextContent("1 rule of protected sites");
    expect(warning).toHaveTextContent("rule-standby: destination standby-host is in 192.0.2.0/24 (Site-B)");
    const leaveOut = within(warning).getByRole("button", { name: "Leave out the 1 rule of protected sites" });
    await waitFor(() => expect(leaveOut).toBeEnabled());
    fireEvent.click(leaveOut);

    await waitFor(() => expect(screen.queryByTestId("protected-site-warning")).not.toBeInTheDocument());
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ leaveOutProtected: true });
  });
});

describe("the protected sites settings", () => {
  const sites = {
    revision: 0, extra_networks: [], reason: null, changed_by: null, changed_at: null,
    locations: ["Site-B"], locations_readable: true,
  };

  it("shows the chosen sites and saves only the extra networks with the reason", async () => {
    const calls = api({
      "GET /api/v2/rule-change-settings": () => ({ body: { lock_enabled: false, vendors: [], managers: [] } }),
      "GET /api/v2/rule-change-settings/protected-sites": () => ({ body: sites }),
      "PUT /api/v2/rule-change-settings/protected-sites": (body) => ({
        body: { ...sites, revision: 1, extra_networks: body.extra_networks, reason: body.reason },
      }),
    });
    at("/m/change/rule-jobs/settings");

    expect(await screen.findByTestId("protected-locations")).toHaveTextContent("Protected sites: Site-B");
    expect(screen.getByRole("link", { name: "Choose the protected sites in the policy schedule settings" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Extra protected networks, one per line"), { target: { value: "198.51.100.0/24" } });
    fireEvent.change(screen.getByLabelText("Reason for the protected sites change"), { target: { value: "standby site" } });
    const save = screen.getByRole("button", { name: "Save protected sites" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);

    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
      extra_networks: ["198.51.100.0/24"], revision: 0, reason: "standby site",
    });
  });
});
