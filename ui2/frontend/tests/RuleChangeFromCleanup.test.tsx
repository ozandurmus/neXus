import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";
import "../src/app-shell/cleanupStageReads";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import { PolicyCleanupRunsPanel } from "../src/product-modules/policy/PolicyCleanupRunsPanel";
import { m3Theme } from "../src/theme/m3Theme";

/** A cleanup run's approved stage opens as a rule change job: a link of ids, the filled form, nothing made on open. */

const RUN = "aaaaaaaa-2222-4333-8444-555555555555";
const session = (permissions: readonly string[]): SessionInfo => ({ displayName: "Synthetic operator", roleTokens: [], permissions, onSignOut: () => {} });
const header = { runId: RUN, policyId: "p1", vendor: "PAN", flow: "UNUSED", runState: "STAGE_APPROVED", thresholdDays: 90, waitDays: 7, createdAt: "2026-12-01T10:00:00Z", createdBy: "USR-1" };
const step = (stage: number, options: Record<string, number>) => ({
  seq: stage * 2, kind: "ACTION", stage, proposalId: `plan-${stage}`, reportRunId: null, reportSha256: null, occurredAt: "2026-12-02T10:00:00Z", summary: { options },
});
const run = (steps: unknown[], over: Record<string, unknown> = {}) => ({
  ...header, phase: steps.length ? "WAITING_OBSERVATION" : "SELECTION", stageCount: 2, flowEnabled: true, statement: "Nothing was changed.", steps, ...over,
});
const item = (number: number, optionKind: string, ruleKey = `uuid:uid-${number}`) => ({ number, ruleName: `RULE-TANGO-${number}`, ruleKey, optionKind });
const MIXED = [item(12, "DISABLE_RULE"), item(39, "DISABLE_RULE"), item(41, "DISABLE_RULE", "name:[\"DG-TANGO-01\", \"pre\", \"RULE-TANGO-41\"]"),
  item(50, "DELETE_RULE"), item(61, "REORDER_RULE"), item(72, "KEEP_WITH_REASON")];
const candidate = (id: string, lineCount: number) => ({
  candidateId: id, policyId: id, vendor: "PAN", managerId: "m1", manager: "MGR-TANGO-01", container: "DG-TANGO-01", policy: `POLICY-${id}`,
  lineCount, complete: true, delivery: "DELIVERED",
});

type Call = { method: string; path: string; body: any };
function stub({ items = MIXED, holders = (lines: number) => [candidate("p1", lines)], steps = [step(1, { DISABLE_RULE: 3 })] as unknown[],
  may = true, planStatus = 200 } = {}): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input).replace(/^https?:\/\/[^/]+/, "");
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path, body });
    let status = 200;
    let answer: unknown = {};
    if (path.endsWith("/policies/p1/cleanup-runs")) {
      answer = { cleanupRuns: [header], cleanupRunsNote: "All stored cleanup runs.", may_write: may, may_approve: may,
        cleanupRunDefaults: { unusedThresholdDays: 180, minimumUnusedDays: 90, waitDays: 7, disabledCleanupEnabled: false, disabledCleanupDays: 90, expiringHorizonDays: 14 } };
    } else if (path === `/api/v2/policy/cleanup-runs/${RUN}`) {
      answer = { cleanupRun: run(steps), may_write: may, may_approve: may };
    } else if (path.startsWith("/api/v2/policy/proposals/")) {
      status = planStatus;
      answer = status === 200 ? { proposalState: "APPROVED", items } : { error: "FORBIDDEN" };
    } else if (path === "/api/v2/change/rule-lists/resolve") {
      const count = body.lines.filter((l: string) => l.trim()).length;
      answer = { proposed: null, chosen: body.candidateId, candidates: holders(count), lines: [],
        counts: { lines: count, FOUND: count, FOUND_IN_SEVERAL: 0, NOT_FOUND: 0, DUPLICATE_LINE: 0, NUMBER_NEEDS_POLICY: 0 },
        searched: { policies: 2, rules: 9, incompletePolicies: 0, incomplete: [], incompleteMore: 0, notDeliveredPolicies: 0, oldestCollectedAt: null, newestCollectedAt: null } };
    } else if (path === "/api/v2/change/rule-jobs") {
      status = 400;
      answer = { error: "NAME_REQUIRED" };
    }
    return new Response(JSON.stringify(answer), { status, headers: { "Content-Type": "application/json" } });
  }));
  return calls;
}

const show = (node: React.ReactNode, permissions: readonly string[] = ["Admin", "Operations"]) =>
  render(<ThemeProvider theme={m3Theme}><SessionContext.Provider value={session(permissions)}>{node}</SessionContext.Provider></ThemeProvider>);
const panel = async (permissions?: readonly string[]) => {
  show(<PolicyCleanupRunsPanel policyId="p1" />, permissions);
  const open = await screen.findByRole("button", { name: "Open" });
  await waitFor(() => expect(open).toBeEnabled());
  fireEvent.click(open);
  await waitFor(() => expect(document.querySelector("[data-cleanup-run]")).not.toBeNull());
};
const form = (stage = 1, permissions?: readonly string[]) => {
  window.history.replaceState(null, "", `/m/change/rule-jobs/new?run_id=${RUN}&stage=${stage}`);
  return show(<RuleChangeScreen />, permissions);
};
const list = () => screen.getByLabelText("Rules, one per line") as HTMLTextAreaElement;
const jobButtons = () => screen.queryAllByRole("button", { name: /Open as rule change job/ });
const check = () => screen.getByRole("button", { name: "Check the list" });
const changes = (calls: Call[]) => calls.filter((c) => c.method !== "GET" && c.path !== "/api/v2/change/rule-lists/resolve");
const WAIT = { timeout: 4000 };

afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

describe("the button in a cleanup run", () => {
  it("opens the form with the run id and the stage only, and sends nothing that changes anything", async () => {
    const calls = stub();
    await panel();
    const button = await screen.findByRole("button", { name: "Open as rule change job" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    expect(window.location.pathname).toBe("/m/change/rule-jobs/new");
    expect(window.location.search).toBe(`?run_id=${RUN}&stage=1`);
    expect(window.location.href).not.toMatch(/uid-|RULE-TANGO/);
    expect(calls.every((c) => c.method === "GET")).toBe(true);
    expect(screen.getByRole("button", { name: "Generate Report.1" })).toBeInTheDocument();
  });

  it("stands on every approved disable or delete stage, and on no other stage", async () => {
    stub({ steps: [step(1, { MERGE_RULES: 2 }), step(2, { DISABLE_RULE: 2 }), step(3, { DELETE_RULE: 2 })] });
    await panel();
    expect(jobButtons().map((b) => b.textContent)).toEqual(["Open as rule change job (stage 2)", "Open as rule change job (stage 3)"]);
  });

  it.each([
    ["no approved stage", []],
    ["only a stage that writes a new rule", [step(1, { MERGE_RULES: 2 })]],
    ["only a stage of objects", [step(1, { REMOVE_OBJECT: 2 })]],
    ["only moves and kept rules", [step(1, { REORDER_RULE: 1, KEEP_WITH_REASON: 1 })]],
  ])("is not there with %s", async (_, steps) => {
    stub({ steps });
    await panel();
    expect(jobButtons()).toHaveLength(0);
  });

  it("is not there for an account that may not prepare a rule change job", async () => {
    stub();
    await panel(["Engineering"]);
    expect(jobButtons()).toHaveLength(0);
  });
});

describe("the form of a cleanup stage", () => {
  it("is filled with the exact UIDs and the action, says N of M and why, and makes nothing on open", async () => {
    const calls = stub();
    form();
    await waitFor(() => expect(list().value).toBe("uid-12\nuid-39"), WAIT);
    expect(screen.getByRole("button", { name: "Disable" })).toHaveAttribute("aria-pressed", "true");
    const card = screen.getByTestId("cleanup-stage");
    expect(card).toHaveTextContent("From cleanup run stage 1: 2 of 6 rules to disable");
    expect(card).toHaveTextContent("The stage's approval is not the job's approval");
    expect(screen.getAllByTestId("cleanup-left").map((e) => e.textContent)).toEqual([
      "#41 RULE-TANGO-41: no rule UID is stored for it, so add it by its name or number yourself",
      "#50 RULE-TANGO-50: approved to be deleted, not disabled",
      "#61 RULE-TANGO-61: approved to be moved, and a rule change job does not move rules",
      "#72 RULE-TANGO-72: kept, so no change is approved for it",
    ]);
    expect(await screen.findByText(/Chosen policy: POLICY-p1/, {}, WAIT)).toBeInTheDocument();
    expect(changes(calls)).toEqual([]);
    // The person makes the job with the form's own button, with what the form shows.
    await waitFor(() => expect(check()).toBeEnabled());
    fireEvent.click(check());
    await waitFor(() => expect(changes(calls)).toHaveLength(1));
    expect(changes(calls)[0]).toMatchObject({ path: "/api/v2/change/rule-jobs", body: { action: "DISABLE", lines: ["uid-12", "uid-39"], candidateId: "p1" } });
  });

  it("fills the other action of a stage that approved both", async () => {
    stub();
    form();
    await waitFor(() => expect(list().value).toBe("uid-12\nuid-39"), WAIT);
    const other = screen.getByRole("button", { name: "Fill in the rules approved to delete instead" });
    await waitFor(() => expect(other).toBeEnabled());
    fireEvent.click(other);
    expect(list().value).toBe("uid-50");
    expect(screen.getByRole("button", { name: "Delete" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("cleanup-stage")).toHaveTextContent("1 of 6 rules to delete");
  });

  it("keeps the run's policy when another policy holds the rules too, and drops it when it does not hold them all", async () => {
    stub({ holders: (n) => [candidate("p1", n), candidate("p2", n)] });
    form();
    expect(await screen.findByText(/Chosen policy: POLICY-p1/, {}, WAIT)).toBeInTheDocument();
    expect(screen.queryByTestId("plan-policy-note")).toBeNull();
    cleanup();

    const calls = stub({ holders: (n) => [candidate("p2", n), candidate("p1", 1)] });
    form();
    expect(await screen.findByTestId("plan-policy-note", {}, WAIT))
      .toHaveTextContent("The policy of the cleanup run does not hold all of these rules, so it is not chosen for you.");
    await waitFor(() => expect(calls.filter((c) => c.path.endsWith("/resolve")).map((c) => c.body.candidateId)).toEqual(["p1", null]), WAIT);
  });

  it("fills nothing for a stage that is not approved", async () => {
    stub();
    form(2);
    expect(await screen.findByText("Stage 2 of this cleanup run is not approved.", {}, WAIT)).toBeInTheDocument();
    expect(list().value).toBe("");
    expect(screen.queryByTestId("cleanup-stage")).toBeNull();
  });

  it("shows a server refusal and leaves the form empty", async () => {
    stub({ planStatus: 403 });
    form();
    expect(await screen.findByText("Your role does not allow this.", {}, WAIT)).toBeInTheDocument();
    expect(list().value).toBe("");
  });

  it("reads nothing for an account that may not prepare a job", () => {
    const calls = stub();
    form(1, ["Engineering"]);
    expect(screen.getByText("This account can read rule change jobs but not prepare one")).toBeInTheDocument();
    expect(calls).toEqual([]);
  });
});
