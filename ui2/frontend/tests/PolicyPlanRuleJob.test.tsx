import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRulePlan } from "../src/product-modules/policy/PolicyRulePlan";
import { NO_PICKS, pickedGroups, planJob, type PickedRule, type PlanPicks } from "../src/product-modules/policy/policyRulePlanModel";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import { dropRuleJobHandover, offerRuleJobHandover, peekRuleJobHandover, type RuleJobHandover } from "../src/contracts/ruleJobHandover";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

/** The picked rules of the policy plan handed to a new rule change job. Synthetic names only. */

const session = (permissions: readonly string[]): SessionInfo => ({ displayName: "Synthetic operator", roleTokens: [], permissions, onSignOut: () => {} });
const cell = { refs: [] as string[], negated: false };
const row = (number: number, ruleDecision: string, over: Record<string, unknown> = {}) => ({
  ruleId: `r${number}`, ruleUid: `uid-${number}`, number, name: `RULE-TANGO-${number}`, sectionName: null,
  source: cell, destination: cell, service: cell, application: cell, "source-user": [],
  ruleDecision, decisionReasons: ["NO_HIT_RECORDED"], decisionCautions: [] as string[], relatedRules: [], wideFields: [],
  openSpace: null, openSpaceKnown: false, hits: 0, lastHit: null, logged: true, ...over,
});
const ROWS: Record<string, ReturnType<typeof row>[]> = {
  DISABLE: [row(12, "DISABLE", { decisionCautions: ["CONFIRM_IN_LOGS", "USED_NEAR_THRESHOLD"] }), row(39, "DISABLE", { decisionCautions: ["CONFIRM_IN_LOGS"] })],
  NARROW: [row(35, "NARROW")],
};

type Call = { method: string; path: string; body: any };
const candidate = (id: string) => ({
  candidateId: id, policyId: id, vendor: "PAN", managerId: "m1", manager: "MGR-TANGO-01", container: "DG-TANGO-01",
  policy: `POL-${id}`, lineCount: 2, complete: true, delivery: "DELIVERED",
});
function stub({ holders = ["p1"], protectedSites = "NOT_SET", masked = false, resolveStatus = (_body: any): number => 200 } = {}): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method: init?.method ?? "GET", path: url.pathname, body });
    let answer: unknown = {};
    let status = 200;
    if (url.pathname.endsWith("/rule-lists/resolve")) {
      status = resolveStatus(body);
      answer = status !== 200 ? { error: "UNKNOWN_CANDIDATE" } : {
        proposed: holders.length === 1 ? holders[0] : null, chosen: body.candidateId, candidates: holders.map(candidate), lines: [],
        counts: { lines: 2, FOUND: 2, FOUND_IN_SEVERAL: 0, NOT_FOUND: 0, DUPLICATE_LINE: 0, NUMBER_NEEDS_POLICY: 0 },
        searched: { incompletePolicies: 0 },
      };
    } else if (url.pathname.endsWith("/schedule-settings")) answer = {};
    else {
      const decision = url.searchParams.get("decision") ?? "", list = ROWS[decision] ?? [];
      answer = {
        vendor: "PAN", supported: true, complete: true, assessed: 3, unusedDays: 180, recentDays: 60, protectedSites,
        collectedAt: "2026-12-26T09:38:00Z", decisions: [{ id: "TURN_ON_LOG", count: 0 }, { id: "DISABLE", count: 2 }, { id: "NARROW", count: 1 }],
        decision, page: 0, pageSize: 100, total: list.length, rows: list, objects: [],
      };
    }
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (masked) headers["X-Nexus-Masked"] = "true";
    return new Response(JSON.stringify(answer), { status, headers });
  }));
  return calls;
}

function Held() {
  const [picks, setPicks] = useState<PlanPicks>(NO_PICKS);
  return <PolicyRulePlan policy="p1" days={180} picks={picks} onPicks={setPicks} openRule={() => {}} openQueue={() => {}} />;
}
const plan = (permissions: readonly string[] = ["Operations"]) =>
  render(<ThemeProvider theme={m3Theme}><SessionContext.Provider value={session(permissions)}><Held /></SessionContext.Provider></ThemeProvider>);
const form = () => render(<SessionContext.Provider value={session(["Operations"])}><RuleChangeScreen /></SessionContext.Provider>);
const table = (title: string) => screen.findByRole("table", { name: `Plan: ${title}` });
const pick = (number: number) => fireEvent.click(screen.getByRole("checkbox", { name: `Pick rule ${number}` }));
const step = (id: string) => fireEvent.click(document.querySelector(`[data-plan-step="${id}"]`)!);
const jobButton = () => screen.queryByRole("button", { name: /rule change job|Disable job with/ });
const list = () => screen.getByLabelText("Rules, one per line");
const resolves = (calls: Call[]) => calls.filter(call => call.path.endsWith("/resolve")).map(call => call.body.candidateId);
const WAIT = { timeout: 4000 };

const handover: RuleJobHandover = { policyId: "p1", ruleUids: ["uid-12", "uid-39"], confirmInLogs: 2, usedNearThreshold: 1, protectedSites: "NOT_SET" };
function openForm(offered: RuleJobHandover | null = handover) {
  if (offered) offerRuleJobHandover(offered);
  window.history.replaceState(null, "", "/m/change/rule-jobs/new");
  return form();
}

afterEach(() => {
  cleanup(); vi.unstubAllGlobals(); dropRuleJobHandover(); resetSharedApiCache();
  window.history.replaceState(null, "", "/");
});

describe("the button of the picked rules", () => {
  it("takes only the rules of the step Disable and says how many stay", async () => {
    const calls = stub();
    plan();
    await table("Disable");
    step("NARROW");
    await table("Narrow");
    pick(35);
    expect(jobButton()).toBeDisabled();
    expect(document.querySelector("[data-plan-job-blocked]")).toHaveTextContent("No picked rule is in the step Disable.");
    step("DISABLE");
    await table("Disable");
    pick(12);
    pick(39);
    expect(jobButton()).toHaveTextContent("Disable job with 2 rules; 1 picked rule of other steps stays here");
    fireEvent.click(jobButton()!);
    expect(window.location.pathname).toBe("/m/change/rule-jobs/new");
    expect(window.location.href).not.toMatch(/uid-|RULE-TANGO|p1/);
    expect(peekRuleJobHandover()).toEqual(handover);
    expect(calls.every(call => call.method === "GET")).toBe(true);
  });

  it("is named Create rule change job when only rules of Disable are picked", async () => {
    stub();
    plan();
    await table("Disable");
    pick(12);
    expect(jobButton()).toHaveTextContent(/^Create rule change job$/);
    expect(jobButton()).toBeEnabled();
  });

  it("is not offered without the permission of the change screens", async () => {
    stub();
    plan(["Engineering"]);
    await table("Disable");
    pick(12);
    expect(screen.getByRole("region", { name: "Picked rules" })).toBeInTheDocument();
    expect(jobButton()).toBeNull();
  });

  it("is not offered to the masked persona", async () => {
    stub({ masked: true });
    plan();
    await table("Disable");
    pick(12);
    expect(jobButton()).toBeNull();
  });

  it("blocks a rule without a UID and more rules than the server holds, hands a large list over whole", () => {
    const groups = (rules: ReturnType<typeof row>[]) =>
      pickedGroups(null, new Map<string, PickedRule>(rules.map((item): [string, PickedRule] => [item.ruleId, { row: item } as unknown as PickedRule])));
    const noUid = planJob(groups([row(1, "DISABLE", { ruleUid: "" })]), "p1", "SET");
    expect(noUid.blocked).toContain("1 rule of the step Disable has no UID");
    expect(noUid.handover).toBeNull();
    const many = Array.from({ length: 50001 }, (_, index) => row(index + 1, "DISABLE"));
    expect(planJob(groups(many), "p1", "SET").blocked).toContain("A job holds at most 50,000 rules and 50,001");
    for (const size of [2000, 2001, 20000]) {
      const job = planJob(groups(many.slice(0, size)), "p1", "SET");
      expect(job.blocked).toBe("");
      expect(job.handover?.ruleUids).toHaveLength(size);
    }
  });
});

describe("the new job form opened from the plan", () => {
  it("is filled, resolves with the plan's policy, shows the cautions, and reads the hand-over once", async () => {
    const calls = stub();
    const first = openForm();
    expect(list()).toHaveValue("uid-12\nuid-39");
    expect(peekRuleJobHandover()).toBeNull();
    expect(screen.getByRole("button", { name: "Disable" })).toHaveAttribute("aria-pressed", "true");
    expect((screen.getByLabelText("Job name") as HTMLInputElement).value).toMatch(/^Rule change \d{4}-\d{2}-\d{2} /);
    const cautions = screen.getByTestId("plan-cautions");
    expect(cautions).toHaveTextContent("Confirm in the traffic log: 2 rules");
    expect(cautions).toHaveTextContent("Last used close to the limit: 1 rule");
    expect(cautions).toHaveTextContent("Protected site not set: 2 rules");
    expect(screen.getByRole("button", { name: "Check the list" })).toBeDisabled();
    expect(await screen.findByText("Chosen policy: POL-p1", undefined, WAIT)).toBeInTheDocument();
    expect(resolves(calls)).toEqual(["p1"]);
    expect(screen.getByRole("button", { name: "Check the list" })).toBeEnabled();
    expect(calls.filter(call => call.path.endsWith("/rule-jobs"))).toEqual([]);

    first.unmount();
    form();
    expect(list()).toHaveValue("");
    expect(screen.queryByTestId("plan-cautions")).toBeNull();
  });

  it("warns about a large hand-over and keeps the button on", async () => {
    stub();
    openForm({ ...handover, ruleUids: Array.from({ length: 20000 }, (_, index) => `uid-${index + 1}`) });
    expect(screen.getByTestId("large-job-warning")).toHaveTextContent("20000 rules is a large job. You can go on.");
    await waitFor(() => expect(screen.getByRole("button", { name: "Check the list" })).toBeEnabled(), WAIT);
  });

  const unresolved: { name: string; holders: string[]; note: string; title: string }[] = [
    { name: "another policy", holders: ["p2"], note: "do not resolve to the policy of the plan", title: "Policy found: POL-p2" },
    { name: "more than one policy", holders: ["p1", "p2"], note: "More than the plan's policy holds these rules", title: "The rules are in 2 policies; the job gets one part for each" },
  ];
  it.each(unresolved)("leaves today's choice when the list resolves to $name", async ({ holders, note, title }) => {
    const calls = stub({ holders });
    openForm();
    expect(await screen.findByText(title, undefined, WAIT)).toBeInTheDocument();
    expect(screen.getByTestId("plan-policy-note")).toHaveTextContent(note);
    expect(resolves(calls)).toEqual(["p1", null]);
  });

  it("drops a plan policy the server no longer stores", async () => {
    const calls = stub({ resolveStatus: body => (body.candidateId ? 400 : 200) });
    openForm();
    expect(await screen.findByText("Policy found: POL-p1", undefined, WAIT)).toBeInTheDocument();
    expect(resolves(calls)).toEqual(["p1", null]);
  });

  it("forgets the plan's policy and cautions when the list is replaced", async () => {
    const calls = stub();
    openForm();
    fireEvent.change(list(), { target: { value: "rule-web" } });
    expect(screen.queryByTestId("plan-cautions")).toBeNull();
    await waitFor(() => expect(resolves(calls)).toEqual([null]), WAIT);
  });
});
