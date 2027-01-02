import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import type { RuleJobItem, RuleJobView, RuleListAnswer } from "../src/modules/change/api";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

/** Rule changes: the job list, the new job page and the check of one job. Masked names only. */

const session = (permissions: readonly string[]): SessionInfo => ({
  displayName: "Synthetic operator", roleTokens: [], permissions, onSignOut: () => {},
  entitledModules: ["inventory", "policy", "operations", "recovery"],
});
const ADMIN = ["Admin", "Operations"];
const PERSONA = ["Engineering"];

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

function at(path: string, permissions: readonly string[] = ADMIN) {
  window.history.replaceState(null, "", path);
  return render(<SessionContext.Provider value={session(permissions)}><RuleChangeScreen /></SessionContext.Provider>);
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

const RESOLVE = "POST /api/v2/change/rule-lists/resolve";
const candidate = (id: string, policy: string, lineCount: number) => ({
  candidateId: id, policyId: id, vendor: "PAN" as const, managerId: "m1", manager: "MGR-TANGO-01", container: "DG-TANGO-01",
  policy, lineCount, complete: true, delivery: "DELIVERED",
});
function answer(over: Omit<Partial<RuleListAnswer>, "counts"> & { counts?: Partial<RuleListAnswer["counts"]> } = {}): RuleListAnswer {
  return {
    proposed: null, chosen: null, candidates: [], lines: [],
    searched: { policies: 3, rules: 30, incompletePolicies: 0, incomplete: [], incompleteMore: 0, notDeliveredPolicies: 0, oldestCollectedAt: null, newestCollectedAt: null },
    ...over,
    counts: { lines: 2, FOUND: 2, FOUND_IN_SEVERAL: 0, NOT_FOUND: 0, DUPLICATE_LINE: 0, NUMBER_NEEDS_POLICY: 0, ...over.counts },
  };
}

function item(over: Partial<RuleJobItem>): RuleJobItem {
  return {
    line: 1, text: "rule-web", kind: "NAME", result: "WILL_CHANGE", reason: null, duplicateOf: null, partNo: 1, uid: "u-1",
    name: "rule-web", layer: "DG-TANGO-01", rulebase: "PRE", position: 4, enabled: true, action: "allow",
    source: { count: 25, names: ["net-a", "net-b", "net-c", "net-d"], negated: false }, destination: { count: 1, names: null, negated: false },
    service: { count: 1, names: ["https"], negated: false }, hits: 0, lastHit: null, hitsCollectedAt: null, alsoInPolicies: [],
    contentDigest: "d", warnings: [], selected: true, ...over,
  };
}

function view(over: Partial<RuleJobView> = {}): RuleJobView {
  return {
    jobId: "job-1", name: "Cleanup one", action: "DISABLE", state: "CHECKED", digest: "x", createdAt: "2026-12-26T10:00:00Z",
    updatedAt: "2026-12-26T10:00:00Z", checkedAt: "2026-12-26T10:00:00Z", cancelledAt: null, listMadeAt: null, chosenCandidateId: null,
    settings: { firstBatch: 10, rulesPerCommit: 500, description: "", afterBatch: "GO_ON", commitWaitMinutes: 30, stopAfterFailures: 5, startAt: null },
    tickedClasses: [], lineCount: 4, selectedRules: 1,
    results: { WILL_CHANGE: 1, ALREADY_DISABLED: 1, NEEDS_A_LOOK: 1, NOT_FOUND: 1 }, warnings: { BLOCKING: 1, SHARED: 0 },
    trafficSinceListEvaluated: false, trafficNotKnown: 1,
    parts: [{ partNo: 1, policyId: "p1", vendor: "PAN", managerId: "m1", manager: "MGR-TANGO-01", target: "DG-TANGO-01", policy: "Policy TANGO", collectedAt: "2026-12-26T06:00:00Z", complete: true, delivery: "DELIVERED", rules: 3, selectedRules: 1 }],
    items: [
      item({}),
      item({ line: 2, result: "ALREADY_DISABLED", name: "rule-old", selected: false, enabled: false, lastHit: null, hits: null }),
      item({ line: 3, result: "NEEDS_A_LOOK", name: "rule-block", warnings: ["BLOCKING"], action: "deny", selected: false }),
      item({ line: 4, result: "NOT_FOUND", name: null, uid: null, text: "no-such-rule", partNo: null, selected: false, source: null, destination: null, service: null }),
    ],
    candidates: [],
    estimate: { paloAltoRules: 1, paloAltoCommits: 1, paloAltoMinSeconds: 86, paloAltoMaxSeconds: 338, checkPointRules: 0, checkPoint: null },
    ...over,
  };
}

describe("the job list", () => {
  it("shows an empty state and one button, New job", async () => {
    api({ "GET /api/v2/change/rule-jobs": () => ({ body: { jobs: [], more: 0 } }) });
    at("/m/change/rule-jobs");
    expect(await screen.findByText("No rule change job yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New job" })).toBeInTheDocument();
  });

  it("lists a job and says how many are not listed; the read-only persona has no New job", async () => {
    api({ "GET /api/v2/change/rule-jobs": () => ({ body: { more: 3, jobs: [{ jobId: "job-1", name: "Cleanup one", action: "DELETE", state: "CHECKED", lineCount: 9, selectedRules: 7, partCount: 2, digest: "x", createdAt: "2026-12-26T10:00:00Z", updatedAt: "2026-12-26T10:00:00Z", checkedAt: null }] } }) });
    at("/m/change/rule-jobs", PERSONA);
    expect(await screen.findByRole("link", { name: "Cleanup one" })).toHaveAttribute("href", "/m/change/rule-jobs/job-1");
    expect(screen.getByText("7 of 9 lines")).toBeInTheDocument();
    expect(screen.getByText("+3 more older jobs not listed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New job" })).not.toBeInTheDocument();
  });

  it("names a merge and its take back, and every other job as before", async () => {
    const row = (jobId: string, action: string, merge?: boolean) => ({ jobId, name: `Job ${jobId}`, action, state: "CHECKED", lineCount: 0, selectedRules: 3, partCount: 1, digest: "x", createdAt: "2026-12-30T10:00:00Z", updatedAt: "2026-12-30T10:00:00Z", checkedAt: null, ...(merge ? { merge } : {}) });
    api({ "GET /api/v2/change/rule-jobs": () => ({ body: { more: 0, jobs: [row("a", "WRITE", true), row("b", "TAKE_BACK", true), row("c", "WRITE"), row("d", "TAKE_BACK")] } }) });
    at("/m/change/rule-jobs");
    await screen.findByRole("link", { name: "Job a" });
    const kind = (jobId: string) => screen.getByRole("link", { name: `Job ${jobId}` }).closest("tr")!.querySelectorAll("td")[1].textContent;
    expect([kind("a"), kind("b"), kind("c"), kind("d")]).toEqual(["Merge rules", "Take back of a merge", "Write new rules", "Take back"]);
  });

  it("says a failed read and a refused read apart", async () => {
    api({ "GET /api/v2/change/rule-jobs": () => ({ status: 500, body: { error: "BOOM" } }) });
    const first = at("/m/change/rule-jobs");
    expect(await screen.findByText("The jobs could not be read")).toBeInTheDocument();
    first.unmount();
    api({ "GET /api/v2/change/rule-jobs": () => ({ status: 403, body: { error: "ACTION_REFUSED" } }) });
    at("/m/change/rule-jobs");
    expect(await screen.findByText("Rule change jobs are not open to this account")).toBeInTheDocument();
  });

  it("is reached at its own address in the Operations rail", async () => {
    api({ "GET /api/v2/change/rule-jobs": () => ({ body: { jobs: [], more: 0 } }) });
    window.history.replaceState(null, "", "/m/change/rule-jobs");
    render(<SessionContext.Provider value={session(ADMIN)}><App /></SessionContext.Provider>);
    expect(await screen.findByRole("heading", { name: "Rule changes" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Rule changes" })).toHaveAttribute("aria-current", "page");
  });
});

describe("the new job page", () => {
  const paste = (text: string) => fireEvent.change(screen.getByLabelText("Rules, one per line"), { target: { value: text } });
  const checkButton = () => screen.getByRole("button", { name: "Check the list" });

  it("finds the one policy, sends the list with the default settings and opens the job", async () => {
    const calls = api({
      [RESOLVE]: () => ({ body: answer({ proposed: "p1", candidates: [candidate("p1", "Policy TANGO", 2)] }) }),
      "POST /api/v2/change/rule-jobs": () => ({ status: 201, body: view() }),
      "GET /api/v2/change/rule-jobs/job-1": () => ({ body: view() }),
    });
    at("/m/change/rule-jobs/new");
    expect(checkButton()).toBeDisabled();
    paste("rule-web\nrule-old");
    expect(screen.getByTestId("line-count")).toHaveTextContent("2 of at most 50000 rules");
    expect(await screen.findByText("Policy found: Policy TANGO", {}, { timeout: 3000 })).toBeInTheDocument();
    await waitFor(() => expect(checkButton()).toBeEnabled());
    fireEvent.click(checkButton());
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-1"));
    const created = calls.find((c) => c.method === "POST" && c.path === "/api/v2/change/rule-jobs")!;
    expect(created.body).toMatchObject({ action: "DISABLE", lines: ["rule-web", "rule-old"], settings: { rulesPerCommit: 500, firstBatch: 10, afterBatch: "GO_ON", commitWaitMinutes: 30, stopAfterFailures: 5 } });
    expect(created.body.name).toMatch(/^Rule change /);
    expect(created.body.candidateId).toBeUndefined();
  });

  it("offers the candidates with their counts and asks again with the chosen one", async () => {
    const two = [candidate("p1", "Policy TANGO", 2), candidate("p2", "Policy ROMEO", 1)];
    const calls = api({ [RESOLVE]: (body) => ({ body: answer({ candidates: two, chosen: body.candidateId, counts: { FOUND: 0, FOUND_IN_SEVERAL: 2 } }) }) });
    at("/m/change/rule-jobs/new");
    paste("rule-web\nrule-old");
    expect(await screen.findByText("Choose the policy", {}, { timeout: 3000 })).toBeInTheDocument();
    const radio = screen.getByRole("radio", { name: /Policy ROMEO .*: 1 of 2 lines/ });
    await waitFor(() => expect(radio).toBeEnabled());
    fireEvent.click(radio);
    expect(await screen.findByText("Chosen policy: Policy ROMEO", {}, { timeout: 3000 })).toBeInTheDocument();
    expect(calls.at(-1)!.body.candidateId).toBe("p2");
  });

  it("says when no stored policy holds the rules, and words a refused list", async () => {
    api({ [RESOLVE]: () => ({ body: answer({ counts: { FOUND: 0, NOT_FOUND: 2 } }) }) });
    const first = at("/m/change/rule-jobs/new");
    paste("a\nb");
    expect(await screen.findByText("No stored policy holds these rules", {}, { timeout: 3000 })).toBeInTheDocument();
    expect(screen.getByText("2 lines not found")).toBeInTheDocument();
    first.unmount();
    api({ [RESOLVE]: () => ({ status: 400, body: { error: "TOO_MANY_LINES" } }) });
    at("/m/change/rule-jobs/new");
    paste("a");
    expect(await screen.findByText("A job holds at most 50000 rules, what the server can hold at once. Split the list.", {}, { timeout: 3000 })).toBeInTheDocument();
  });

  const uids = (n: number) => Array.from({ length: n }, (_, i) => `rule-${i + 1}`).join("\n");

  it("takes 2,000 rules without a word and warns above that, with the button still on", async () => {
    const calls = api({ [RESOLVE]: () => ({ body: answer({ proposed: "p1", candidates: [candidate("p1", "Policy TANGO", 2000)] }) }) });
    at("/m/change/rule-jobs/new");
    paste(uids(2000));
    expect(screen.queryByTestId("large-job-warning")).not.toBeInTheDocument();
    paste(uids(2001));
    const warning = screen.getByTestId("large-job-warning");
    expect(warning).toHaveTextContent("2001 rules is a large job. You can go on.");
    expect(warning).toHaveTextContent("One approval covers all of them.");
    expect(warning).toHaveTextContent("Taking the change back takes as long again.");
    expect(checkButton()).toBeEnabled();
    await waitFor(() => expect(calls.at(-1)?.body.lines).toHaveLength(2001), { timeout: 3000 });
    paste(uids(20000));
    expect(screen.getByTestId("large-job-warning")).toHaveTextContent("about 7 h 13 min to 10 h 0 min for these");
    expect(checkButton()).toBeEnabled();
  });

  it("stops only at the server's technical ceiling and names it", () => {
    api({});
    at("/m/change/rule-jobs/new");
    paste(uids(50001));
    expect(screen.getByText("A job holds at most 50000 rules")).toBeInTheDocument();
    expect(checkButton()).toBeDisabled();
  });

  it("takes the named column of a file, or a text file line by line", async () => {
    api({ [RESOLVE]: () => ({ body: answer() }) });
    at("/m/change/rule-jobs/new");
    const csv = new File(["Device Group,Rule Name\nDG-TANGO-01,rule-web\nDG-TANGO-01,\"rule, two\"\n"], "list.csv");
    fireEvent.change(screen.getByLabelText("Rule list file"), { target: { files: [csv] } });
    expect(await screen.findByText("2 rules read from the file.")).toBeInTheDocument();
    expect(screen.getByLabelText("Rules, one per line")).toHaveValue("rule-web\nrule, two");
  });

  it("keeps the read-only persona out", () => {
    api({});
    at("/m/change/rule-jobs/new", PERSONA);
    expect(screen.getByText("This account can read rule change jobs but not prepare one")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Check the list" })).not.toBeInTheDocument();
  });
});

describe("the check of a job", () => {
  const ticked = view({ tickedClasses: ["BLOCKING"], selectedRules: 2 });

  it("shows the four figures, the table, the estimate and the download, and sends a tick", async () => {
    const calls = api({
      "GET /api/v2/change/rule-jobs/job-1": () => ({ body: view() }),
      "POST /api/v2/change/rule-jobs/job-1/ticks": () => ({ body: ticked }),
    });
    const { container } = at("/m/change/rule-jobs/job-1");
    expect(await screen.findByRole("heading", { name: "Cleanup one" })).toBeInTheDocument();
    for (const label of ["Will be changed", "Already disabled", "Need a look", "Not found"]) {
      expect(container.querySelector(`[data-kpi="${label}"] [data-kpi-figure]`)).toHaveTextContent("1");
    }
    const table = screen.getByRole("table", { name: "Checked rules" });
    expect(within(table).getAllByText("net-a, net-b, net-c +22 more").length).toBe(3);
    expect(within(table).getByText("Needs a look: Blocking rule")).toBeInTheDocument();
    expect(within(table).getByText("no-such-rule")).toBeInTheDocument();
    expect(within(table).getAllByText("UNKNOWN").length).toBeGreaterThan(0);
    expect(screen.getByText(/Palo Alto: 1 rule in 1 commit, about 86 seconds to 6 minutes\./)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Download the list" })).toHaveAttribute("href", "/api/v2/change/rule-jobs/job-1/export.xlsx");

    const box = screen.getByRole("checkbox", { name: "Include: Blocking rule (1 rule)" });
    await waitFor(() => expect(box).toBeEnabled());
    fireEvent.click(box);
    await waitFor(() => expect(box).toBeChecked());
    expect(calls.find((c) => c.path.endsWith("/ticks"))!.body).toEqual({ warningClass: "BLOCKING", ticked: true });
  });

  it("is read-only for the persona: no tick, no cancel, no download", async () => {
    api({ "GET /api/v2/change/rule-jobs/job-1": () => ({ body: view() }) });
    at("/m/change/rule-jobs/job-1", PERSONA);
    expect(await screen.findByRole("checkbox", { name: /Include: Blocking rule/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Cancel job" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Download the list" })).not.toBeInTheDocument();
  });

  it("asks for the policy on a draft job and words a missing job", async () => {
    const draft = view({ state: "DRAFT", selectedRules: 0, items: [], results: {}, warnings: {}, parts: [], candidates: [
      { candidateId: "p2", policyId: "p2", vendor: "PAN", managerId: "m1", manager: "MGR-TANGO-01", target: "DG-TANGO-01", policy: "Policy ROMEO", lineCount: 4, complete: true, delivery: "DELIVERED" },
    ] });
    const calls = api({
      "GET /api/v2/change/rule-jobs/job-1": () => ({ body: draft }),
      "PUT /api/v2/change/rule-jobs/job-1": () => ({ body: view() }),
    });
    const first = at("/m/change/rule-jobs/job-1");
    const radio = await screen.findByRole("radio", { name: /Policy ROMEO/ });
    await waitFor(() => expect(radio).toBeEnabled());
    fireEvent.click(radio);
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ candidateId: "p2" }));
    first.unmount();
    api({ "GET /api/v2/change/rule-jobs/gone": () => ({ status: 404, body: { error: "JOB_NOT_FOUND" } }) });
    at("/m/change/rule-jobs/gone");
    expect(await screen.findByText("This job does not exist.")).toBeInTheDocument();
  });

  it("names a rule that cannot be compared, with its reason, outside the selected ones", async () => {
    const items = [item({ result: "CANNOT_BE_COMPARED", selected: false, contentDigest: null })];
    api({ "GET /api/v2/change/rule-jobs/job-1": () => ({ body: view({ items, selectedRules: 0, results: { CANNOT_BE_COMPARED: 1 } }) }) });
    at("/m/change/rule-jobs/job-1", PERSONA);
    expect(await screen.findByTestId("other-lines")).toHaveTextContent("Cannot be compared: 1");
    expect(within(screen.getByRole("table", { name: "Checked rules" })).getByText(/Cannot be compared: what the stored policy holds/)).toBeInTheDocument();
  });

  it("draws 2000 lines a page at a time", async () => {
    const items = Array.from({ length: 2000 }, (_, i) => item({ line: i + 1, name: `rule-${i + 1}` }));
    api({ "GET /api/v2/change/rule-jobs/job-1": () => ({ body: view({ items, lineCount: 2000, results: { WILL_CHANGE: 2000 } }) }) });
    at("/m/change/rule-jobs/job-1");
    const table = await screen.findByRole("table", { name: "Checked rules" });
    expect(within(table).getAllByRole("row")).toHaveLength(101);
    expect(screen.getByText("1\u2013100 of 2,000 lines")).toBeInTheDocument();
  });
});
