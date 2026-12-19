import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyWhatIfPanel } from "../src/product-modules/policy/PolicyWhatIfPanel";
import {
  EMPTY_FORM, MAX_CELL_ENTRIES, buildWhatIfRequest, cappedRules, downstreamSentence, entryCount, formReady, reachabilitySentence, splitCell, zoneSentence,
} from "../src/product-modules/policy/policyWhatIfModel";
import type { PolicyWhatIfRequest, PolicyWhatIfResult } from "../src/auth/adminApi";

/**
 * Policy Insights cleanup step 5 (Flow 10): the pre-change what-if panel. Read-only, sent only on a click, four checks each with
 * its own state; a check that could not be evaluated is never worded as fine; capped lists print "+N more".
 * Synthetic pseudonyms only (RULE-ALPHA-*, 192.0.2.x, 198.51.100.x).
 */
const COMMAND_TEXT = /mgmt_cli|set access-rule|add access-rule|\bclish\b|install-policy|\bpublish\b|commit-all|xpath=/i;

const rule = (n: number) => ({ ruleId: `r${n}`, number: n, name: `RULE-ALPHA-${String(n).padStart(3, "0")}`, role: "subject", insightType: "I1" });

function result(over: Partial<PolicyWhatIfResult> = {}): PolicyWhatIfResult {
  return {
    vendor: "CP", supported: true, package: { name: "PKG-ALPHA-01" }, collectedAt: "2026-12-18T10:00:00Z", complete: true,
    candidate: { action: "accept", placement: "TOP", sectionId: "s1", sectionName: "SEC-ALPHA-01", position: 1, ruleCountBefore: 30,
      cellCounts: { source: 1, destination: 1, service: 1, application: 0 }, resolution: { objects: 0, literals: 3, any: 0, unresolved: 0 }, notes: ["INSTALL_ON_FROM_NEIGHBOUR"] },
    headline: "SHADOWS_LATER_RULES", notEvaluated: [],
    checks: {
      zoneMatrix: { state: "COMPLIANT", versionNumber: 4 },
      reachability: { state: "NOT_COVERED", rules: [], more: 0 },
      mergeAlternative: { state: "NONE", rules: [] },
      downstream: { state: "EVALUATED", newlyAffected: 14, rules: Array.from({ length: 12 }, (_, i) => rule(i + 2)), more: 2, notEvaluable: 0, evaluatedRules: 30 },
      breadth: { state: "EVALUATED", permissiveness: { level: "Medium", score: 3, reasons: [] }, highRiskServices: [{ service: "tcp/80", label: "HTTP" }], anyService: false, unreadableServiceEntries: 0 },
    },
    limits: ["Stored management policy intent only: gateway installation state is not verified (INSTALL_STATE_NOT_VERIFIED)."],
    digest: "a".repeat(64),
    ...over,
  };
}

function mount(answer: PolicyWhatIfResult | { status: number; body: unknown } = result(), masked = false) {
  const calls: PolicyWhatIfRequest[] = [];
  const headers = masked ? { "X-Nexus-Masked": "true" } : undefined;
  const fetchMock = vi.fn(async (rawUrl: string, init?: RequestInit) => {
    const u = new URL(String(rawUrl), "http://localhost");
    if (u.pathname === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth-1" }), { status: 200, headers });
    if (u.pathname.endsWith("/what-if")) {
      const body = JSON.parse(String(init?.body ?? "{}")) as PolicyWhatIfRequest & { format?: string };
      calls.push(body);
      if ("status" in answer) return new Response(JSON.stringify(answer.body), { status: answer.status, headers });
      return new Response(JSON.stringify({ whatIf: answer }), { status: 200, headers });
    }
    return new Response("{}", { status: 404 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyWhatIfPanel policy="pol-w1" /></ThemeProvider>);
  fireEvent.click(screen.getByRole("button", { name: "Planned rule what-if check" }));
  return { fetchMock, calls };
}

async function runCheck() {
  await waitFor(() => expect(screen.getByRole("button", { name: "Run what-if check" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Run what-if check" }));
}

afterEach(() => { cleanup(); resetSharedApiCache(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("what-if model", () => {
  it("splits cells on lines and commas, drops blanks and repeats, caps at the request limit", () => {
    expect(splitCell(" 192.0.2.0/24,\n198.51.100.5 ,, 192.0.2.0/24\n")).toEqual(["192.0.2.0/24", "198.51.100.5"]);
    const many = Array.from({ length: 70 }, (_, i) => `198.51.100.${i}`).join("\n");
    expect(splitCell(many)).toHaveLength(MAX_CELL_ENTRIES);
    expect(entryCount(many)).toBe(70);
  });

  it("builds only what was entered; the anchor travels for ABOVE and BELOW only", () => {
    expect(buildWhatIfRequest(EMPTY_FORM)).toEqual({ action: "accept", placement: "TOP" });
    expect(buildWhatIfRequest({ ...EMPTY_FORM, placement: "ABOVE", anchor: " 12 ", source: "192.0.2.0/24", service: "tcp/443" }))
      .toEqual({ action: "accept", placement: "ABOVE", anchorRule: "12", source: ["192.0.2.0/24"], service: ["tcp/443"] });
    expect(buildWhatIfRequest({ ...EMPTY_FORM, anchor: "12" })).not.toHaveProperty("anchorRule");
    expect(formReady({ ...EMPTY_FORM, placement: "BELOW" })).toBe(false);
    expect(formReady({ ...EMPTY_FORM, placement: "BELOW", anchor: "12" })).toBe(true);
  });

  it("caps rule lists with +N more and never words an unevaluated check as fine", () => {
    expect(cappedRules([rule(1), rule(2), rule(3)], 4, 2)).toEqual({ labels: ["#1 RULE-ALPHA-001", "#2 RULE-ALPHA-002"], more: 5 });
    const notEvaluated = result({ checks: { ...result().checks!, zoneMatrix: { state: "NO_PUBLISHED_VERSION", reason: "NO_PUBLISHED_VERSION" },
      reachability: { state: "NOT_EVALUABLE", reason: "UNKNOWN", rules: [], more: 0 }, downstream: { state: "NOT_EVALUABLE", newlyAffected: 0, rules: [], more: 0, notEvaluable: 3, evaluatedRules: 30 } } });
    for (const sentence of [zoneSentence(notEvaluated), reachabilitySentence(notEvaluated), downstreamSentence(notEvaluated)]) {
      expect(sentence).toMatch(/Not evaluated/);
      expect(sentence).not.toMatch(/\b(ok|safe|pass|healthy|no violation)\b/i);
    }
  });
});

describe("what-if panel", () => {
  it("sends nothing until the user runs the check, then shows the four checks, the +N more list and the digest", async () => {
    const { fetchMock, calls } = mount();
    expect(calls).toHaveLength(0);
    expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith("/what-if"))).toBe(false);
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "192.0.2.0/24" } });
    fireEvent.change(screen.getByLabelText("Service"), { target: { value: "tcp/80" } });
    await runCheck();
    await waitFor(() => expect(screen.getByText("It would newly shadow rules behind it.")).toBeTruthy());
    expect(calls).toEqual([{ action: "accept", placement: "TOP", source: ["192.0.2.0/24"], service: ["tcp/80"] }]);
    for (const title of ["1. Zone matrix", "2. Rules before this position", "3. Merge instead", "4. Rules behind it and breadth"]) expect(screen.getByRole("region", { name: title })).toBeTruthy();
    const list = screen.getByRole("list", { name: "Newly affected rules" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(11);
    expect(within(list).getByText("+4 more")).toBeTruthy();
    expect(screen.getByText(/tcp\/80 HTTP/)).toBeTruthy();
    expect(screen.getByText(/SHA-256 of this assessment: a{64}/)).toBeTruthy();
    expect(screen.getByText(/evidence is the stored snapshot collected/)).toBeTruthy();
    expect(document.body.textContent ?? "").not.toMatch(COMMAND_TEXT);
  });

  it("asks for the rule an ABOVE or BELOW position is relative to before it can run", () => {
    mount();
    fireEvent.mouseDown(screen.getByLabelText("Position"));
    fireEvent.click(screen.getByRole("option", { name: "Above a rule" }));
    expect((screen.getByRole("button", { name: "Run what-if check" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Rule number or id"), { target: { value: "7" } });
    expect((screen.getByRole("button", { name: "Run what-if check" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("says a check could not be evaluated instead of reading it as a pass", async () => {
    mount(result({ headline: "NOT_EVALUABLE", notEvaluated: ["zoneMatrix"], checks: { ...result().checks!, zoneMatrix: { state: "NO_PUBLISHED_VERSION", reason: "NO_PUBLISHED_VERSION" },
      downstream: { state: "EVALUATED", newlyAffected: 0, rules: [], more: 0, notEvaluable: 0, evaluatedRules: 30 } } }));
    await runCheck();
    await waitFor(() => expect(screen.getByText(/at least one check could not be evaluated/)).toBeTruthy());
    expect(within(screen.getByRole("region", { name: "1. Zone matrix" })).getByText("Not evaluated: no published matrix")).toBeTruthy();
    expect(screen.getByText(/A check that was not evaluated is not a pass\./)).toBeTruthy();
  });

  it("shows a refusal as a sentence and an unsupported vendor as no check run", async () => {
    mount({ status: 400, body: { code: "WHAT_IF_ANCHOR_NOT_FOUND", error: "BAD_REQUEST", message: "No rule of the package has that id or number." } });
    await runCheck();
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    cleanup();
    mount(result({ supported: false, checks: undefined, candidate: undefined, headline: undefined }));
    await runCheck();
    await waitFor(() => expect(screen.getByText(/vendor Policy Insights does not analyse/)).toBeTruthy());
  });

  it("downloads the proof with the same request and format csv", async () => {
    const { calls } = mount();
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:synthetic"), revokeObjectURL: vi.fn() }));
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await runCheck();
    await waitFor(() => expect(screen.getByRole("button", { name: /Download POL-01 what-if proof/ })).toBeTruthy());
    await waitFor(() => expect(screen.getByRole("button", { name: /Download POL-01 what-if proof/ })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: /Download POL-01 what-if proof/ }));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1]).toMatchObject({ action: "accept", placement: "TOP", format: "csv" });
  });
});
