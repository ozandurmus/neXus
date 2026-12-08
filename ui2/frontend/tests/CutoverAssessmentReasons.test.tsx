import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CutoverAssessmentPage } from "../src/product-modules/policy/cutover/CutoverAssessmentPage";
import { FORBIDDEN_PATTERN, REASON_SENTENCE } from "../src/product-modules/policy/cutover/cutoverWording";
import { getCutoverAssessment, getCutoverFlows, getCutoverSegment, listDevices, type CutoverAssessmentView } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getCutoverAssessment: vi.fn(), getCutoverFlows: vi.fn(), getCutoverSegment: vi.fn(), deleteCutoverAssessment: vi.fn(), listDevices: vi.fn(),
}));

/**
 * ACI step 1, Not decided tab: the reason list counts every reason across the WHOLE assessment (the server's reasonCounts),
 * choosing one asks the server with that reason on page 0 and writes it to the address, "All reasons" clears it.
 * Synthetic data only: 130 Not decided flows over three reasons, so the tab has two pages of 100.
 */
const SEGMENT_ID = "11111111-1111-4111-8111-111111111111";
const ASSESSMENT_ID = "33333333-3333-4333-8333-333333333333";
const CODED = "VENDOR_POLICY_NOT_COLLECTED";
const PHRASE = "first matching rule";
const OTHER = "time or content constraint";
const COUNTS = [{ decisionReason: PHRASE, count: 70 }, { decisionReason: CODED, count: 40 }, { decisionReason: OTHER, count: 20 }];
const view: CutoverAssessmentView = {
  assessmentId: ASSESSMENT_ID, segmentId: SEGMENT_ID, segmentRevision: 1, createdAt: "2026-08-01T10:00:00Z", actor: "ACTOR-ALPHA",
  targetSource: "PATH", topologySnapshotId: "topo-1", status: "COMPLETE", readiness: "NOT_DECIDED_ONLY", engineVersion: "cutover-1",
  headline: "No flow is proven dropped, but 130 of 130 flows are not decided or not evaluable.",
  counts: { tuples: 130, flows: 900, WOULD_DROP: 0, NOT_DECIDED: 130, NOT_EVALUABLE: 0, WOULD_ALLOW: 0, alreadyDroppedTuples: 0, missingRuleGroups: 0 },
  coverage: [{ code: "LOG_PERIOD", periodStart: "2026-07-01T00:00:00Z", periodEnd: "2026-07-08T00:00:00Z" }], uploads: [], stale: false, staleReasons: [],
};
const flow = (n: number, reason: string) => ({
  direction: "SEGMENT_TO_PEER", flowSource: `192.0.2.${n % 250}`, flowDestination: "198.51.100.8", protocol: "tcp", port: 443, flowCount: 3,
  decision: "NOT_DECIDED", decisionReason: reason, decidingRule: null, flags: [], targetSource: "OPERATOR_OVERRIDE",
});
/** The server's answer: the filter narrows total and items, reasonCounts always covers the whole decision. */
function server(more = 0) {
  vi.mocked(getCutoverFlows).mockImplementation((async (_id: string, kind: string, decision: string | null, page: number, reason?: string | null) => {
    if (kind !== "FLOW" || decision !== "NOT_DECIDED") return { total: 0, page, items: [] };
    const all = [...Array(70).fill(PHRASE), ...Array(40).fill(CODED), ...Array(20).fill(OTHER)] as string[];
    const rows = reason ? all.filter((r) => r === reason) : all;
    return {
      total: rows.length, page, items: rows.slice(page * 100, page * 100 + 100).map((r, i) => flow(page * 100 + i, r)),
      reasonCounts: COUNTS, ...(more > 0 ? { reasonCountsMore: more } : {}),
    };
  }) as never);
}

beforeEach(() => {
  window.history.replaceState(null, "", "/?screen=cutover&tab=open");
  vi.mocked(getCutoverAssessment).mockResolvedValue(view);
  vi.mocked(getCutoverSegment).mockResolvedValue({ segmentId: SEGMENT_ID, name: "SEG-ALPHA", revision: 1, blocks: ["192.0.2.0/24"], peerBlocks: ["198.51.100.0/24"], assessments: [], canManage: false } as never);
  vi.mocked(listDevices).mockResolvedValue({ devices: [{ device_id: "d-cp", hostname: "FW-TANGO-04", vendor_hint: "check_point" }] } as never);
});
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

const picker = async () => within(await screen.findByRole("region", { name: "Reasons across the whole assessment" }));
const urlReason = () => new URLSearchParams(window.location.search).get("reason");

describe("Not decided tab: reasons across the whole assessment", () => {
  it("shows each reason with its whole-assessment count, not the count of the page", async () => {
    server();
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    const reasons = await picker();
    expect(reasons.getByRole("button", { name: `${PHRASE} · 70` })).toBeInTheDocument();
    expect(reasons.getByRole("button", { name: `${REASON_SENTENCE[CODED]} (${CODED}) · 40` })).toBeInTheDocument();
    expect(reasons.getByRole("button", { name: `${OTHER} · 20` })).toBeInTheDocument();
    expect(reasons.getByRole("button", { name: "All reasons" })).toHaveAttribute("aria-pressed", "true");
    expect(container.querySelector("[data-fact='reason-counts']")!.textContent).toContain("(130 flows)");
    // The page holds 100 rows (70 + 30), its group heading names the whole count.
    expect(await screen.findByText(`Reason: ${PHRASE} · 70 of 70 in this assessment`)).toBeInTheDocument();
    expect(screen.getByText(`Reason: ${REASON_SENTENCE[CODED]} (${CODED}) · 30 of 40 in this assessment`)).toBeInTheDocument();
    expect(container.querySelector(`[data-reason="${CODED}"] [data-fact="decision-reason"]`)?.textContent).toBe(`${REASON_SENTENCE[CODED]} (${CODED})`);
    expect(screen.getByText(/1–100 of 130/)).toBeInTheDocument();
    expect(getCutoverFlows).toHaveBeenCalledWith(ASSESSMENT_ID, "FLOW", "NOT_DECIDED", 0);
    expect(document.body.textContent ?? "").not.toMatch(FORBIDDEN_PATTERN);
  });

  it("choosing a reason asks the server with that reason on page 0, writes it to the address and marks it pressed; All reasons clears it", async () => {
    server();
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    fireEvent.click((await picker()).getByRole("button", { name: `${REASON_SENTENCE[CODED]} (${CODED}) · 40` }));
    await waitFor(() => expect(getCutoverFlows).toHaveBeenLastCalledWith(ASSESSMENT_ID, "FLOW", "NOT_DECIDED", 0, CODED));
    expect(urlReason()).toBe(CODED);
    expect(new URLSearchParams(window.location.search).get("tab")).toBe("open");
    expect(await screen.findByText(`Reason: ${REASON_SENTENCE[CODED]} (${CODED}) · 40 of 40 in this assessment`)).toBeInTheDocument();
    expect(container.querySelectorAll("tbody tr")).toHaveLength(40);
    expect(container.querySelector("[data-reason]:not([data-reason='" + CODED + "'])")).toBeNull();
    const reasons = await picker();
    expect(reasons.getByRole("button", { name: `${REASON_SENTENCE[CODED]} (${CODED}) · 40` })).toHaveAttribute("aria-pressed", "true");
    expect(reasons.getByRole("button", { name: "All reasons" })).toHaveAttribute("aria-pressed", "false");
    expect(reasons.getByRole("button", { name: `${PHRASE} · 70` })).toBeInTheDocument();   // the list still counts the whole assessment

    fireEvent.click(reasons.getByRole("button", { name: "All reasons" }));
    await waitFor(() => expect(urlReason()).toBeNull());
    await waitFor(() => expect(getCutoverFlows).toHaveBeenLastCalledWith(ASSESSMENT_ID, "FLOW", "NOT_DECIDED", 0));
    expect(await screen.findByText(/1–100 of 130/)).toBeInTheDocument();
  });

  it("returns to page 0 when a reason is chosen from a later page", async () => {
    server();
    render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Next" })).toBeEnabled());
    fireEvent.click(await screen.findByRole("button", { name: "Next" }));
    await waitFor(() => expect(getCutoverFlows).toHaveBeenLastCalledWith(ASSESSMENT_ID, "FLOW", "NOT_DECIDED", 1));
    fireEvent.click((await picker()).getByRole("button", { name: `${OTHER} · 20` }));
    await waitFor(() => expect(getCutoverFlows).toHaveBeenLastCalledWith(ASSESSMENT_ID, "FLOW", "NOT_DECIDED", 0, OTHER));
    expect(urlReason()).toBe(OTHER);
  });

  it("opens with the reason named in the address, and leaving the tab drops it", async () => {
    server();
    window.history.replaceState(null, "", `/?screen=cutover&tab=open&reason=${encodeURIComponent(PHRASE)}`);
    render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    expect(await screen.findByText(`Reason: ${PHRASE} · 70 of 70 in this assessment`)).toBeInTheDocument();
    expect(getCutoverFlows).toHaveBeenCalledWith(ASSESSMENT_ID, "FLOW", "NOT_DECIDED", 0, PHRASE);
    expect((await picker()).getByRole("button", { name: `${PHRASE} · 70` })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("tab", { name: /Would drop/ }));
    await waitFor(() => expect(urlReason()).toBeNull());
    expect(new URLSearchParams(window.location.search).get("tab")).toBe("drop");
  });

  it("prints how many further reasons the capped list left out", async () => {
    server(3);
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    expect(await screen.findByText("+3 more reasons")).toBeInTheDocument();
    expect(container.querySelector("[data-fact='reason-counts']")!.textContent).not.toContain("(130 flows)");
  });

  it("a reason with no flow says so and keeps the list to return from", async () => {
    server();
    window.history.replaceState(null, "", "/?screen=cutover&tab=open&reason=NO_SUCH_REASON");
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(container.querySelector("[data-fact='no-rows']")).not.toBeNull());
    expect(container.querySelector("[data-fact='no-rows']")!.textContent).toContain("NO_SUCH_REASON");
    expect(screen.getByRole("button", { name: "All reasons" })).toBeInTheDocument();
  });

  it("the other tabs have no reason list and ignore a reason in the address", async () => {
    server();
    window.history.replaceState(null, "", `/?screen=cutover&tab=drop&reason=${CODED}`);
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    await waitFor(() => expect(container.querySelector("[data-fact='no-rows']")).not.toBeNull());
    expect(container.querySelector("[data-fact='reason-counts']")).toBeNull();
    expect(getCutoverFlows).toHaveBeenCalledWith(ASSESSMENT_ID, "FLOW", "WOULD_DROP", 0);
  });

  it("an expired assessment still reads as removed after N days, with no reason list and no 'no flows'", async () => {
    vi.mocked(getCutoverFlows).mockResolvedValue({ total: 0, page: 0, items: [], flowsExpired: true, retentionDays: 90, reasonCounts: [] } as never);
    const { container } = render(<CutoverAssessmentPage assessmentId={ASSESSMENT_ID} back={() => undefined} />);
    const notice = await screen.findByText(/Flow rows were removed after/);
    expect(notice.textContent).toBe("Flow rows were removed after 90 days (retention); the verdict and counts above are kept.");
    expect(container.querySelector("[data-fact='no-rows']")).toBeNull();
    expect(container.querySelector("[data-fact='reason-counts']")).toBeNull();
  });
});
