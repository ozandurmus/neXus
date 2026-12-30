import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import type { RuleApprovalPreview, RuleJobView, RuleRunRule, RuleRunView } from "../src/modules/change/api";
import type { RuleChangeSettings } from "../src/modules/platform-shared/api";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

/** Rule changes after the check: approve, watch, decide, finish and the settings. Masked names only. */

type Who = "security" | "operation" | "persona";
const session = (who: Who): SessionInfo => ({
  displayName: "Synthetic operator", onSignOut: () => {}, entitledModules: ["operations"],
  roleTokens: [who === "security" ? "role:security_admin" : who === "operation" ? "role:operation_admin" : "role:replay_viewer"],
  permissions: who === "persona" ? ["Engineering"] : ["Admin", "Operations"],
});

type Call = { method: string; path: string; query: string; body: any };
type Route = (body: any) => { status?: number; body: unknown };
function api(routes: Record<string, Route>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const [path, search = ""] = String(input).replace(/^https?:\/\/[^/]+/, "").split("?");
    const query = search ? `?${search}` : "";
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path, query, body });
    const route = routes[`${method} ${path}`];
    const answer = route ? route(body) : { status: 404, body: {} };
    return new Response(JSON.stringify(answer.body), { status: answer.status ?? 200, headers: { "Content-Type": "application/json" } });
  }));
  return calls;
}
function at(path: string, who: Who = "security") {
  window.history.replaceState(null, "", path);
  return render(<SessionContext.Provider value={session(who)}><RuleChangeScreen /></SessionContext.Provider>);
}
afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

function view(over: Partial<RuleJobView> = {}): RuleJobView {
  return {
    jobId: "job-1", name: "Cleanup one", action: "DISABLE", state: "CHECKED", digest: "d1", createdAt: "2026-12-26T10:00:00Z",
    updatedAt: "2026-12-26T10:00:00Z", checkedAt: "2026-12-26T10:00:00Z", cancelledAt: null, listMadeAt: null, chosenCandidateId: null,
    settings: { firstBatch: 10, rulesPerCommit: 500, description: "Disabled by Overwatch", afterBatch: "GO_ON", commitWaitMinutes: 30, stopAfterFailures: 5, startAt: null },
    tickedClasses: [], lineCount: 3, selectedRules: 3, results: { WILL_CHANGE: 3 }, warnings: {}, trafficSinceListEvaluated: false, trafficNotKnown: 0,
    parts: [{ partNo: 1, policyId: "p1", vendor: "PAN", managerId: "m1", manager: "MGR-TANGO-01", target: "DG-TANGO-01", policy: "Policy TANGO", collectedAt: null, complete: true, delivery: "DELIVERED", rules: 3, selectedRules: 3 }],
    items: [], candidates: [],
    estimate: { paloAltoRules: 3, paloAltoCommits: 2, paloAltoMinSeconds: 200, paloAltoMaxSeconds: 600, checkPointRules: 0, checkPoint: null },
    ...over,
  };
}
const preview = (over: Partial<RuleApprovalPreview> = {}): RuleApprovalPreview => ({
  jobId: "job-1", state: "CHECKED", digest: "d1", ruleCount: 3, managerId: "m1", businessHoursConfirmRequired: false,
  reasonRequired: false, reasonCode: null, installState: null, freeFrom: null, rulesWithoutDigest: 0, blockers: [], ...over,
});
function settings(over: Partial<RuleChangeSettings> = {}, certificate = "ACTIVE"): RuleChangeSettings {
  return {
    lock_enabled: true,
    vendors: [{ vendor: "palo_alto", enabled: true, reason: "change window", changed_at: null }],
    managers: [{
      device_id: "m1", name: "MGR-TANGO-01", vendor: "palo_alto", reads_paused: false, targets: [{ target_name: "DG-TANGO-01", allowed: true }],
      accounts: [{ credential_reference_id: "c1", allowed: true }],
      certificates: certificate ? [{ entry_id: "e1", status: certificate, fingerprint_sha256: "ab".repeat(32), subject_cn: "MGR-TANGO-01", issuer_cn: "MGR-TANGO-01", not_after: "2027-12-26T00:00:00Z" }] : [],
    }],
    ...over,
  };
}
const ACCOUNTS = { accounts: [{ credential_reference_id: "c1", name: "change account", kind: "password", allowed: true }] };

const rule = (line: number, state: string, note: string | null = null, batch = 1): RuleRunRule => ({ batch, line, uid: `u-${line}`, name: `rule-${line}`, state, note });
function run(over: Partial<RuleRunView> = {}): RuleRunView {
  const rules = over.rules ?? [rule(1, "PROVEN"), rule(2, "PLANNED", null, 2), rule(3, "PLANNED", null, 2)];
  return {
    jobId: "job-1", state: "RUNNING", reason: "STARTED", engineJobId: "engine-1",
    approval: { approvedAt: "2026-12-26T10:00:00Z", expiresAt: "2026-12-27T10:00:00Z", used: true, revoked: false },
    batches: [{ batch: 1, target: "DG-TANGO-01", state: "DONE", rules: 1 }, { batch: 2, target: "DG-TANGO-01", state: "COMMITTING", rules: 2 }],
    rules, ruleStates: {}, unansweredRequests: 0, decisions: [], runs: [], deleteDay: null, ...over,
  };
}
const LIVE = {
  jobId: "engine-1", state: "EXECUTING", ended: false, serverTime: "2026-12-26T10:00:05Z", more: false,
  lines: [
    { seq: 1, at: "2026-12-26T10:00:00Z", kind: "sent", text: "-> lock the device group [DG-TANGO-01]" },
    { seq: 2, at: "2026-12-26T10:00:01Z", kind: "answer", text: "<- success" },
  ],
};

const JOB = "GET /api/v2/change/rule-jobs/job-1";
function routes(job: RuleJobView, more: Record<string, Route> = {}): Record<string, Route> {
  return {
    [JOB]: () => ({ body: job }),
    [`${JOB}/run`]: () => ({ body: run({ state: job.state, approval: null, rules: [], batches: [] }) }),
    [`${JOB}/approval`]: () => ({ body: preview() }),
    "GET /api/v2/rule-change-settings": () => ({ body: settings() }),
    "GET /api/v2/rule-change-settings/managers/m1/accounts": () => ({ body: ACCOUNTS }),
    "GET /api/v2/jobs/engine-1/live": () => ({ body: LIVE }),
    ...more,
  };
}
const running = (state: string, over: Partial<RuleRunView> = {}, job: Partial<RuleJobView> = {}, more: Record<string, Route> = {}) =>
  api(routes(view({ state, ...job }), { [`${JOB}/run`]: () => ({ body: run({ state, ...over }) }), ...more }));

const start = () => screen.getByRole("button", { name: "Approve and start" });
const count = () => screen.getByLabelText(/Type the number of rules/);
const press = async (name: string | RegExp) => {
  const button = await screen.findByRole("button", { name });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
};

describe("approve", () => {
  it("is off until the typed count is right, then sends what the person saw", async () => {
    let approved = false;
    const calls = api(routes(view(), {
      [`POST /api/v2/change/rule-jobs/job-1/approve`]: () => { approved = true; return { body: run({ state: "APPROVED" }) }; },
      [`${JOB}/run`]: () => ({ body: approved ? run({ state: "APPROVED" }) : run({ state: "CHECKED", approval: null, rules: [], batches: [] }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByText(/turns off 3 rules/)).toBeInTheDocument();
    expect(start()).toBeDisabled();
    expect(screen.getByTestId("why-off")).toHaveTextContent("Type 3, the number of rules.");
    fireEvent.change(count(), { target: { value: "2" } });
    expect(start()).toBeDisabled();
    fireEvent.change(count(), { target: { value: "3" } });
    await waitFor(() => expect(start()).toBeEnabled());
    fireEvent.click(start());
    expect(await screen.findByText("Approved. Waiting for the change program to start.")).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith("/approve"))!.body).toEqual({ digest: "d1", ruleCount: 3, credentialReferenceId: "c1", businessHoursConfirmed: false });
  });

  it("warns about a large job on the approval page and still takes the typed number", async () => {
    api(routes(view(), { [`${JOB}/approval`]: () => ({ body: preview({ ruleCount: 20000 }) }) }));
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("large-job-warning")).toHaveTextContent("20000 rules is a large job. You can go on.");
    fireEvent.change(count(), { target: { value: "20000" } });
    await waitFor(() => expect(start()).toBeEnabled());
  });

  it("says why it is off from the server's list: lock, switch, target, account and certificate", async () => {
    api(routes(view(), {
      [`${JOB}/approval`]: () => ({ body: preview({ blockers: ["RULE_CHANGE_LOCKED", "VENDOR_SWITCH_OFF", "TARGET_NOT_PERMITTED", "NO_PERMITTED_ACCOUNT", "MANAGER_CERTIFICATE_NOT_ACCEPTED"] }) }),
      "GET /api/v2/rule-change-settings/managers/m1/accounts": () => ({ body: { accounts: [{ ...ACCOUNTS.accounts[0], allowed: false }] } }),
    }));
    at("/m/change/rule-jobs/job-1");
    const why = await screen.findByTestId("why-off");
    for (const text of [/locked on this server/, /switch for this vendor is off/, /device group or domain is not permitted/, /No account is permitted/, /certificate is not accepted/]) {
      expect(why).toHaveTextContent(text);
    }
    expect(start()).toBeDisabled();
  });

  it("asks the server again for the chosen account", async () => {
    const calls = api(routes(view()));
    at("/m/change/rule-jobs/job-1");
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/approval") && c.query === "?credentialReferenceId=c1")).toBe(true));
  });

  it("asks for a reason and the business hours tick only when needed, and shows the free day", async () => {
    api(routes(view({ action: "DELETE" }), {
      [`${JOB}/approval`]: () => ({ body: preview({ reasonRequired: true, reasonCode: "WITHIN_7_DAYS", freeFrom: "2027-01-02T10:00:00Z", businessHoursConfirmRequired: true }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByText(/It is free to delete from/)).toBeInTheDocument();
    fireEvent.change(count(), { target: { value: "3" } });
    expect(start()).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Reason for an early delete/), { target: { value: "old rules" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /It is business hours/ }));
    await waitFor(() => expect(start()).toBeEnabled());
  });

  it("words a refused start and lets only a security administrator start", async () => {
    api(routes(view(), { [`POST /api/v2/change/rule-jobs/job-1/approve`]: () => ({ status: 409, body: { error: "MANAGER_BUSY" } }) }));
    const first = at("/m/change/rule-jobs/job-1");
    await screen.findByTestId("why-off");
    fireEvent.change(count(), { target: { value: "3" } });
    await waitFor(() => expect(start()).toBeEnabled());
    fireEvent.click(start());
    expect(await screen.findByText("Another rule change job holds this manager. Finish or settle that job first.")).toBeInTheDocument();
    first.unmount();
    api(routes(view()));
    at("/m/change/rule-jobs/job-1", "operation");
    expect(await screen.findByTestId("why-off")).toHaveTextContent("Only a security administrator can approve.");
  });

  it("gives the masked persona no panel, no settings read and no action", async () => {
    const calls = api(routes(view()));
    at("/m/change/rule-jobs/job-1", "persona");
    expect(await screen.findByText("Read only: this account cannot change the job.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve and start" })).not.toBeInTheDocument();
    expect(calls.some((c) => c.path.startsWith("/api/v2/rule-change-settings"))).toBe(false);
  });
});

describe("watch", () => {
  it("shows progress, time left and the session, which can be searched and paused", async () => {
    running("RUNNING");
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByText(/Rule 1 of 3 handled · 1 proven · batch 2 of 2 \(DG-TANGO-01\): Committing on the manager/)).toBeInTheDocument();
    expect(screen.getByText(/Time left: about/)).toBeInTheDocument();
    const output = screen.getByRole("log");
    expect(await within(output).findByText(/lock the device group/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy output" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download output" })).toBeInTheDocument();
    fireEvent.change(screen.getByRole("searchbox", { name: "Search the output" }), { target: { value: "success" } });
    expect(screen.getByText("1 of 2 lines match")).toBeInTheDocument();
    expect(within(output).queryByText(/lock the device group/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Pause scrolling" }));
    expect(screen.getByRole("button", { name: "Jump to the newest line" })).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  });

  it("stops a running job only after a second press", async () => {
    const calls = running("RUNNING", {}, {}, { "POST /api/v2/change/rule-jobs/job-1/cancel": () => ({ body: view({ state: "RUNNING" }) }) });
    at("/m/change/rule-jobs/job-1");
    await press("Stop the job");
    expect(calls.some((c) => c.path.endsWith("/cancel"))).toBe(false);
    await press("Yes, stop before the next request");
    expect(await screen.findByText("Stop requested. The job stops before its next request.")).toBeInTheDocument();
  });

  it("goes on asking and shows the finish when the run ends", async () => {
    vi.useFakeTimers();
    try {
      let asked = 0;
      api(routes(view({ state: "RUNNING" }), { [`${JOB}/run`]: () => ({ body: run(++asked < 2 ? {} : { state: "DONE", rules: [rule(1, "PROVEN")] }) }) }));
      at("/m/change/rule-jobs/job-1");
      // One act per step: React starts the next request's effect only when an act ends.
      for (let step = 0; step < 8; step += 1) await act(async () => { await vi.advanceTimersByTimeAsync(1000); });
      expect(screen.getByTestId("run-done")).toHaveTextContent("Done: 1 rule disabled and proven");
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows the persona the progress without copy or download", async () => {
    running("RUNNING");
    at("/m/change/rule-jobs/job-1", "persona");
    expect(await screen.findByTestId("run-watch")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Copy output" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Stop the job/ })).not.toBeInTheDocument();
  });
});

describe("after a decision", () => {
  const session1 = { engineJobId: "engine-1", kind: "RUN", at: "2026-12-26T10:00:00Z", status: "COMPLETED" } as const;
  const again = { engineJobId: "engine-2", kind: "COMMIT_AGAIN", at: "2026-12-26T11:00:00Z", status: "ACTIVE" } as const;

  it("follows the newest session and keeps the earlier one reachable", async () => {
    running("WAITING_FOR_PERSON", { engineJobId: "engine-2", runs: [session1, again], decisions: [] }, {}, {
      "GET /api/v2/jobs/engine-2/live": () => ({ body: { ...LIVE, jobId: "engine-2", lines: [{ seq: 1, at: "2026-12-26T11:00:00Z", kind: "sent", text: "-> commit a second time" }] } }),
    });
    at("/m/change/rule-jobs/job-1");
    const output = await screen.findByRole("log");
    expect(await within(output).findByText(/commit a second time/)).toBeInTheDocument();
    fireEvent.mouseDown(screen.getByRole("combobox", { name: /Session shown/ }));
    fireEvent.click(await screen.findByRole("option", { name: /Run as approved/ }));
    expect(await within(screen.getByRole("log")).findByText(/lock the device group/)).toBeInTheDocument();
  });

  it("offers the comparison of an unclear job first and settling after its result", async () => {
    const compare = { engineJobId: "engine-3", kind: "COMPARE", at: "2026-12-26T12:00:00Z", status: "COMPLETED" } as const;
    let compared = false;
    const unclear = () => run(compared
      ? { state: "UNCLEAR", runs: [session1, compare], engineJobId: "engine-3", decisions: ["COMPARE", "SETTLE_UNCLEAR"], rules: [rule(1, "UNCLEAR", "COMPARE_WANTED_STATE")] }
      : { state: "UNCLEAR", runs: [session1], decisions: ["COMPARE"], rules: [rule(1, "UNCLEAR", "NO_CLEAR_ANSWER")] });
    const calls = api(routes(view({ state: "UNCLEAR" }), {
      [`${JOB}/run`]: () => ({ body: unclear() }),
      "POST /api/v2/change/rule-jobs/job-1/decisions": () => { compared = true; return { body: unclear() }; },
    }));
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByText(/Not compared with the manager yet/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Settle" })).not.toBeInTheDocument();
    await press("Compare with the manager");
    await press("Yes, compare");
    expect(await screen.findByTestId("comparison")).toHaveTextContent("rule-1: the manager has what the job wanted");
    expect(screen.getByRole("button", { name: "Settle" })).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith("/decisions"))!.body).toMatchObject({ decision: "COMPARE" });
  });

  it("compares a settled job again and then offers to enable what was proven", async () => {
    const earlier = { engineJobId: "engine-3", kind: "COMPARE", at: "2026-12-26T12:00:00Z", status: "COMPLETED" } as const;
    let compared = false;
    const settled = () => run(compared
      ? { state: "STOPPED", reason: "SETTLED", runs: [session1, earlier], decisions: [], rules: [rule(1, "PROVEN", "COMPARE_WANTED_STATE")] }
      : { state: "STOPPED", reason: "SETTLED", runs: [session1, earlier], decisions: ["COMPARE"], rules: [rule(1, "UNCLEAR", "NO_CLEAR_ANSWER")] });
    const calls = api(routes(view({ state: "STOPPED" }), {
      [`${JOB}/run`]: () => ({ body: settled() }),
      "POST /api/v2/change/rule-jobs/job-1/decisions": () => { compared = true; return { body: settled() }; },
    }));
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("run-decisions")).toHaveTextContent("1 rule of this job may have been changed and is not proven");
    expect(screen.queryByRole("button", { name: "Enable again" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Settle" })).not.toBeInTheDocument();
    await press("Compare with the manager");
    await press("Yes, compare");
    expect(await screen.findByRole("button", { name: "Enable again" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete these rules" })).toBeInTheDocument();
    expect(screen.getByTestId("run-done")).toHaveTextContent("Stopped: 1 rule disabled and proven");
    expect(screen.queryByTestId("run-decisions")).not.toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith("/decisions"))!.body).toEqual({ decision: "COMPARE", businessHoursConfirmed: false });
  });

  it("offers a security administrator the release of the lock an ended job may have left, and nothing otherwise", async () => {
    const ended = { reason: "SETTLED", lockMayStand: true, rules: [rule(1, "PLANNED")] };
    const queued = { engineJobId: "engine-4", kind: "RELEASE_LOCK", at: "2026-12-26T13:00:00Z", status: "ACTIVE" } as const;
    let asked = false;
    const now = () => run({ state: "STOPPED", ...ended, runs: asked ? [queued] : [] });
    const calls = running("STOPPED", ended, {}, {
      [`${JOB}/run`]: () => ({ body: now() }),
      "POST /api/v2/change/rule-jobs/job-1/decisions": () => { asked = true; return { body: now() }; },
    });
    const admin = at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("lock-release");
    expect(card).toHaveTextContent("This job's lock may still stand on the manager");
    expect(within(card).getByRole("button", { name: "Release this job's lock" })).toBeDisabled();
    fireEvent.change(within(card).getByLabelText("Reason for releasing the lock"), { target: { value: "commits are refused" } });
    await press("Release this job's lock");
    await waitFor(() => expect(calls.find((c) => c.path.endsWith("/decisions"))?.body)
      .toEqual({ decision: "RELEASE_LOCK", businessHoursConfirmed: false, reason: "commits are refused" }));
    expect(await within(card).findByRole("status")).toHaveTextContent("queued or running");
    admin.unmount();

    running("STOPPED", ended);
    const other = at("/m/change/rule-jobs/job-1", "operation");
    expect(await screen.findByTestId("lock-release")).toHaveTextContent("Only a security administrator can release it.");
    expect(screen.queryByRole("button", { name: "Release this job's lock" })).not.toBeInTheDocument();
    other.unmount();

    running("STOPPED", { ...ended, lockMayStand: false });
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("run-watch")).toBeInTheDocument();
    expect(screen.queryByTestId("lock-release")).not.toBeInTheDocument();
  });

  it("says from which day a finished disable job may be deleted without a reason", async () => {
    running("DONE", { reason: "", rules: [rule(1, "PROVEN")], deleteDay: { installState: "INSTALLED", freeFrom: "2027-01-02T10:00:00Z" } });
    const first = at("/m/change/rule-jobs/job-1", "persona");
    expect(await screen.findByText(/may be deleted without a reason from .*2027/)).toBeInTheDocument();
    first.unmount();
    running("DONE", { reason: "", rules: [rule(1, "PROVEN")], deleteDay: { installState: "NOT_PROVEN", freeFrom: null } });
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByText(/is not known yet/)).toBeInTheDocument();
  });
});

describe("a job that waits or is unclear", () => {
  const written = [rule(1, "PROVEN"), rule(2, "WRITTEN", null, 2)];
  const waiting = { reason: "COMMIT_FAILED", decisions: ["COMMIT_AGAIN", "TAKE_BACK"] as const, rules: written };

  it("says what happened and what stays, and needs a second press to commit again or take back", async () => {
    const queued = { engineJobId: "engine-2", kind: "TAKE_BACK", at: "2026-12-26T11:00:00Z", status: "ACTIVE" } as const;
    const calls = running("WAITING_FOR_PERSON", waiting, {}, { "POST /api/v2/change/rule-jobs/job-1/decisions": () => ({ body: run({ state: "WAITING_FOR_PERSON", ...waiting, runs: [queued] }) }) });
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("run-decisions");
    expect(card).toHaveTextContent("The manager's commit failed.");
    expect(card).toHaveTextContent("1 rule written but not in force, and our lock");
    await press("Take back");
    expect(calls.some((c) => c.path.endsWith("/decisions"))).toBe(false);
    await press("Yes, take back");
    expect(await screen.findByText(/The decision is queued/)).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith("/decisions"))!.body).toEqual({ decision: "TAKE_BACK", businessHoursConfirmed: false });
  });

  it("offers the commit of everything with its count and a reason, or taking the changes back, after a refused commit", async () => {
    const refused = { reason: "FULL_COMMIT_NEEDED", decisions: ["COMMIT_ALL", "COMMIT_AGAIN", "TAKE_BACK"] as const, rules: written, pendingRuleChanges: 3 };
    const queued = { engineJobId: "engine-2", kind: "COMMIT_ALL", at: "2026-12-26T11:00:00Z", status: "ACTIVE" } as const;
    const calls = running("WAITING_FOR_PERSON", refused, {}, { "POST /api/v2/change/rule-jobs/job-1/decisions": () => ({ body: run({ state: "WAITING_FOR_PERSON", ...refused, runs: [queued] }) }) });
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("run-decisions");
    expect(card).toHaveTextContent("A full commit to the manager is needed");
    expect(card).toHaveTextContent("3 rules of this device group that were not committed before the job");
    expect(screen.getByRole("button", { name: "Stop and take my changes back" })).toBeInTheDocument();
    await press("Commit everything to the manager");
    expect(screen.getByRole("button", { name: "Yes, commit everything" })).toBeDisabled();
    expect(calls.some((c) => c.path.endsWith("/decisions"))).toBe(false);
    fireEvent.change(screen.getByRole("textbox", { name: "Reason for committing everything" }), { target: { value: "agreed with the team" } });
    await press("Yes, commit everything");
    await screen.findByText(/The decision is queued/);
    expect(calls.find((c) => c.path.endsWith("/decisions"))!.body).toEqual({ decision: "COMMIT_ALL", businessHoursConfirmed: false, reason: "agreed with the team" });
  });

  it("asks go on or take back with a reason while a validation warning waits, and says until when", async () => {
    const warned = { reason: "WAITING_FOR_VALIDATION_ANSWER", decisions: ["VALIDATION_GO_ON", "VALIDATION_TAKE_BACK"] as const, rules: written, answerUntil: "2026-12-26T11:30:00Z" };
    const calls = running("WAITING_FOR_PERSON", warned, {}, { "POST /api/v2/change/rule-jobs/job-1/decisions": () => ({ body: run({ state: "WAITING_FOR_PERSON", ...warned, decisions: [] }) }) });
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("run-decisions");
    expect(card).toHaveTextContent("Waiting: the manager's validation ended OK with a warning.");
    expect(card).toHaveTextContent("Everything is taken back when nobody has answered by");
    expect(card).not.toHaveTextContent("the committed batches");
    expect(screen.getByRole("button", { name: "Stop and take my changes back" })).toBeInTheDocument();
    await press("Go on");
    expect(screen.getByRole("button", { name: "Yes, go on" })).toBeDisabled();
    expect(calls.some((c) => c.path.endsWith("/decisions"))).toBe(false);
    fireEvent.change(screen.getByRole("textbox", { name: "Reason for your answer" }), { target: { value: "the warning is known" } });
    await press("Yes, go on");
    expect(await screen.findByText(/An answer is recorded/)).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith("/decisions"))!.body).toEqual({ decision: "VALIDATION_GO_ON", businessHoursConfirmed: false, reason: "the warning is known" });
  });

  it("asks for the business hours tick when the server does", async () => {
    let asked = 0;
    const calls = running("WAITING_FOR_PERSON", waiting, {}, {
      "POST /api/v2/change/rule-jobs/job-1/decisions": () => (++asked === 1
        ? { status: 409, body: { error: "BUSINESS_HOURS_CONFIRM_REQUIRED" } }
        : { body: run({ state: "WAITING_FOR_PERSON", ...waiting, runs: [{ engineJobId: "engine-2", kind: "COMMIT_AGAIN", at: "2026-12-26T11:00:00Z", status: "ACTIVE" }] }) }),
    });
    at("/m/change/rule-jobs/job-1");
    await press("Commit again");
    await press("Yes, commit again");
    fireEvent.click(await screen.findByRole("checkbox", { name: /It is business hours/ }));
    await press("Commit again");
    await press("Yes, commit again");
    await screen.findByText(/The decision is queued/);
    expect(calls.filter((c) => c.path.endsWith("/decisions")).at(-1)!.body).toEqual({ decision: "COMMIT_AGAIN", businessHoursConfirmed: true });
  });

  it("goes on after a batch pause, and only a security administrator decides", async () => {
    running("WAITING_FOR_PERSON", { reason: "BATCH_PAUSE", decisions: ["CONTINUE"] });
    const first = at("/m/change/rule-jobs/job-1");
    expect(await screen.findByRole("button", { name: "Go on" })).toBeInTheDocument();
    first.unmount();
    running("WAITING_FOR_PERSON", { reason: "BATCH_PAUSE", decisions: ["CONTINUE"] });
    at("/m/change/rule-jobs/job-1", "operation");
    expect(await screen.findByText("Only a security administrator can decide.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Go on" })).not.toBeInTheDocument();
  });

  it("settles an unclear job with a reason", async () => {
    const calls = running("UNCLEAR", { reason: "COMMIT_UNCLEAR", decisions: ["SETTLE_UNCLEAR"], rules: [rule(1, "UNCLEAR", "NO_CLEAR_ANSWER")], unansweredRequests: 1 }, {},
      { "POST /api/v2/change/rule-jobs/job-1/decisions": () => ({ body: run({ state: "STOPPED", reason: "SETTLED" }) }) });
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("run-decisions")).toHaveTextContent("1 rule unclear");
    expect(screen.getByRole("button", { name: "Settle" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason for settling"), { target: { value: "checked on the manager" } });
    await press("Settle");
    expect(await screen.findByTestId("run-done")).toHaveTextContent("Stopped:");
    expect(calls.find((c) => c.path.endsWith("/decisions"))!.body).toMatchObject({ decision: "SETTLE_UNCLEAR", reason: "checked on the manager" });
  });
});

describe("the finish", () => {
  const done = { reason: "", rules: [rule(1, "PROVEN"), rule(2, "SKIPPED", "CHANGED_SINCE_APPROVAL"), rule(3, "PROVEN")] };
  const next = view({ jobId: "job-2", name: "Delete: Cleanup one", action: "DELETE", selectedRules: 2 });
  const follow = { "POST /api/v2/change/rule-jobs/job-1/follow-ups": () => ({ status: 201, body: next }) };

  it("counts, names the skipped rules, and one press opens the delete job, which still asks for the count", async () => {
    const calls = running("DONE", done, {}, {
      ...follow,
      "GET /api/v2/change/rule-jobs/job-2": () => ({ body: next }),
      "GET /api/v2/change/rule-jobs/job-2/run": () => ({ body: run({ jobId: "job-2", state: "CHECKED", approval: null, rules: [], batches: [] }) }),
      "GET /api/v2/change/rule-jobs/job-2/approval": () => ({ body: preview({ jobId: "job-2", ruleCount: 2 }) }),
    });
    const first = at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("run-done");
    expect(card).toHaveTextContent("Done: 2 rules disabled and proven");
    expect(card).toHaveTextContent("Skipped: the rule changed on the manager after the approval (1 rule). rule-2");
    expect(screen.getByRole("button", { name: "Download report" })).toBeInTheDocument();
    await press("Delete these rules");
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-2"));
    expect(calls.find((c) => c.path.endsWith("/follow-ups"))!.body).toEqual({ action: "DELETE", name: "Delete: Cleanup one" });
    expect(calls.some((c) => c.path.endsWith("/approve"))).toBe(false);
    first.unmount();
    at("/m/change/rule-jobs/job-2");
    expect(await screen.findByText(/deletes 2 rules/)).toBeInTheDocument();
    expect(start()).toBeDisabled();
  });

  it("words a rule that another session holds locked, never the code", async () => {
    running("DONE", { reason: "", rules: [rule(1, "PROVEN"), rule(2, "SKIPPED", "LOCKED_BY_ANOTHER_SESSION")] });
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("run-done");
    expect(card).toHaveTextContent("Skipped: another session holds a lock on it (1 rule). rule-2");
    expect(card).not.toHaveTextContent("LOCKED_BY_ANOTHER_SESSION");
  });

  it("enables again after a disable and creates again after a delete", async () => {
    const calls = running("DONE", done, {}, follow);
    const first = at("/m/change/rule-jobs/job-1");
    await press("Enable again");
    await waitFor(() => expect(calls.find((c) => c.path.endsWith("/follow-ups"))?.body.action).toBe("ENABLE"));
    first.unmount();
    const second = running("DONE", done, { action: "DELETE" }, follow);
    at("/m/change/rule-jobs/job-1");
    await press("Create again");
    await waitFor(() => expect(second.find((c) => c.path.endsWith("/follow-ups"))?.body.action).toBe("CREATE"));
    expect(screen.queryByRole("button", { name: "Delete these rules" })).not.toBeInTheDocument();
  });

  const oldUid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
  const newUid = (n: number) => `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`;
  const createdRule = (line: number, createdUid: string | null, state = "PROVEN"): RuleRunRule =>
    ({ ...rule(line, state), uid: oldUid(line), createdUid });

  /** The text of the downloaded report. */
  async function downloaded(): Promise<string> {
    const made = vi.fn<(blob: Blob) => string>(() => "blob:report");
    Object.assign(URL, { createObjectURL: made, revokeObjectURL: () => {} });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await press("Download report");
    click.mockRestore();
    const reader = new FileReader();
    return new Promise((resolve) => {
      reader.onload = () => resolve(String(reader.result));
      reader.readAsText(made.mock.calls[0]![0]);
    });
  }

  it("shows old and new UID after a create, copies only the known new ones and reports them", async () => {
    const writeText = vi.fn(async (_text: string) => {});
    Object.assign(navigator, { clipboard: { writeText } });
    running("DONE", { reason: "", rules: [createdRule(1, newUid(1)), createdRule(2, null), createdRule(3, newUid(3)), createdRule(4, null, "SKIPPED")] }, { action: "CREATE" });
    at("/m/change/rule-jobs/job-1");
    const section = await screen.findByRole("region", { name: "New rule UIDs" });
    expect(section).toHaveTextContent("only after the policy is read again");
    const rows = within(section).getAllByRole("row").slice(1).map((row) => within(row).getAllByRole("cell").map((c) => c.textContent));
    expect(rows).toEqual([["rule-1", oldUid(1), newUid(1)], ["rule-2", oldUid(2), "UNKNOWN"], ["rule-3", oldUid(3), newUid(3)]]);
    await press("Copy new UIDs");
    expect(writeText).toHaveBeenCalledWith(`${newUid(1)}\n${newUid(3)}`);
    const csv = (await downloaded()).split("\r\n");
    expect(csv[0]).toBe("batch,line,rule,uid,state,reason,new uid");
    expect(csv[1]).toContain(newUid(1));
    expect(csv[2]!.endsWith(",UNKNOWN")).toBe(true);
    expect(csv[4]!.endsWith(",")).toBe(true);
  });

  it("shows at most 50 new UIDs and says how many more the report holds", async () => {
    running("DONE", { reason: "", rules: Array.from({ length: 52 }, (_, i) => createdRule(i + 1, newUid(i + 1))) }, { action: "CREATE" });
    at("/m/change/rule-jobs/job-1");
    const section = await screen.findByRole("region", { name: "New rule UIDs" });
    expect(within(section).getAllByRole("row")).toHaveLength(51);
    expect(section).toHaveTextContent("+2 more in the report");
  });

  it("has no new UID section and no new report column for another action", async () => {
    running("DONE", done);
    at("/m/change/rule-jobs/job-1");
    await screen.findByTestId("run-done");
    expect(screen.queryByRole("region", { name: "New rule UIDs" })).not.toBeInTheDocument();
    expect((await downloaded()).split("\r\n")[0]).toBe("batch,line,rule,uid,state,reason");
  });

  it("reads a stored copy only on request", async () => {
    const calls = running("DONE", done, {}, {
      [`${JOB}/copies`]: () => ({ body: { copies: [{ batch: 1, ruleUid: "u-1", name: "rule-1", rulebase: "PRE", storedAt: "2026-12-26T10:00:00Z", expiresAt: "2027-12-26T10:00:00Z" }] } }),
      [`${JOB}/copy`]: () => ({ body: { batch: 1, ruleUid: "u-1", name: "rule-1", rulebase: "PRE", content: "<entry name=\"rule-1\"/>", oldText: null } }),
    });
    at("/m/change/rule-jobs/job-1");
    await press("Show the stored rule copies");
    await press("Read rule-1");
    expect(await screen.findByLabelText("Stored rule")).toHaveTextContent("entry name");
    expect(calls.find((c) => c.path.endsWith("/copy"))!.query).toBe("?batch=1&ruleUid=u-1");
  });

  it("says why a job stopped and what to do; the persona has no action", async () => {
    running("STOPPED", { reason: "MANAGER_CERTIFICATE_NOT_ACCEPTED", rules: [rule(1, "PLANNED")] });
    at("/m/change/rule-jobs/job-1", "persona");
    const card = await screen.findByTestId("run-done");
    expect(card).toHaveTextContent("No password or key was sent.");
    expect(card).toHaveTextContent("Compare and accept it in Settings");
    expect(within(card).queryByRole("button")).not.toBeInTheDocument();
  });
});

describe("the settings", () => {
  const read = (body: RuleChangeSettings) => ({
    "GET /api/v2/rule-change-settings": () => ({ body }),
    "GET /api/v2/rule-change-settings/managers/m1/accounts": () => ({ body: ACCOUNTS }),
  });
  const off = settings({ vendors: [{ vendor: "palo_alto", enabled: false, reason: null, changed_at: null }] }, "PENDING");

  it("turns a switch on with a reason, accepts the certificate and permits a target and an account", async () => {
    const ok: Route = () => ({ body: {} });
    const calls = api({
      ...read(off),
      "PUT /api/v2/rule-change-settings/vendors/palo_alto/on": ok,
      "POST /api/v2/rule-change-settings/managers/m1/certificate/accept": ok,
      "PUT /api/v2/rule-change-settings/managers/m1/target-permission": ok,
      "PUT /api/v2/rule-change-settings/managers/m1/account-permission": ok,
    });
    at("/m/change/rule-jobs/settings");
    fireEvent.change(await screen.findByLabelText("Reason to turn Palo Alto on"), { target: { value: "planned cleanup" } });
    await press("Turn Palo Alto on");
    await press("Accept this certificate");
    await press("Remove DG-TANGO-01");
    await press("Show the accounts");
    await press("Remove change account");
    await waitFor(() => expect(calls.filter((c) => c.method !== "GET")).toHaveLength(4));
    expect(calls.find((c) => c.path.endsWith("/vendors/palo_alto/on"))!.body).toEqual({ reason: "planned cleanup" });
    expect(calls.find((c) => c.path.endsWith("/certificate/accept"))!.body).toEqual({ entry_id: "e1", fingerprint_sha256: "ab".repeat(32) });
    expect(calls.find((c) => c.path.endsWith("/target-permission"))!.body).toEqual({ target_name: "DG-TANGO-01", allowed: false });
    expect(calls.find((c) => c.path.endsWith("/account-permission"))!.body).toEqual({ credential_reference_id: "c1", allowed: false });
  });

  it("saves the most new rules one job may write on a Check Point manager", async () => {
    const body = settings();
    const calls = api({
      ...read({ ...body, managers: [{ ...body.managers[0], vendor: "check_point", daily_rule_limit: 200, job_rule_limit: 3 }] }),
      "PUT /api/v2/rule-change-settings/managers/m1/daily-rule-limit": () => ({ body: {} }),
    });
    at("/m/change/rule-jobs/settings");
    expect(await screen.findByText("Most new rules in one job: 3")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Most new rules in one job"), { target: { value: "10" } });
    await press("Save the job limit");
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ new_rules_per_job: 10 }));
  });

  it("saves both numbers of a Panorama manager, with no ceiling of 100 or 10,000", async () => {
    const body = settings();
    const calls = api({
      ...read({ ...body, managers: [{ ...body.managers[0], daily_rule_limit: 200, job_rule_limit: 3 }] }),
      "PUT /api/v2/rule-change-settings/managers/m1/daily-rule-limit": () => ({ body: {} }),
    });
    at("/m/change/rule-jobs/settings");
    expect(await screen.findByText("New rules a day: 200")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Most new rules in one job"), { target: { value: "250" } });
    await press("Save the job limit");
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ new_rules_per_job: 250 }));
    fireEvent.change(screen.getByLabelText("New rules a day"), { target: { value: "20000" } });
    await press("Save the limit");
    await waitFor(() => expect(calls.some((c) => c.method === "PUT" && JSON.stringify(c.body) === JSON.stringify({ new_rules_per_day: 20000 }))).toBe(true));
  });

  it("counts the managers without a stored policy in one line", async () => {
    api(read(settings({ managers_without_policy: 2 })));
    at("/m/change/rule-jobs/settings");
    expect(await screen.findByText("2 managers without a stored policy are not listed.")).toBeInTheDocument();
  });

  it("does not call a filtered-out list unregistered", async () => {
    api(read(settings({ managers: [], managers_without_policy: 1 })));
    at("/m/change/rule-jobs/settings");
    expect(await screen.findByText("No management server with a stored policy")).toBeInTheDocument();
    expect(screen.getByText("1 manager without a stored policy is not listed.")).toBeInTheDocument();
  });

  it("lets an operation administrator only turn a switch off, and keeps the persona out", async () => {
    api(read(settings()));
    const first = at("/m/change/rule-jobs/settings", "operation");
    expect(await screen.findByRole("button", { name: "Turn Palo Alto off" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Permit writing" })).not.toBeInTheDocument();
    first.unmount();
    const calls = api(read(settings()));
    at("/m/change/rule-jobs/settings", "persona");
    expect(screen.getByText("These settings are not open to this account")).toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });
});
