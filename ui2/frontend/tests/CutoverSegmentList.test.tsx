import { render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { CutoverScreen } from "../src/product-modules/policy/CutoverScreen";
import { FORBIDDEN_PATTERN } from "../src/product-modules/policy/cutover/cutoverWording";
import { formatStamp } from "../src/ui-kit/time";
import { getCutoverSettings, listCutoverSegments, type CutoverAssessmentHead, type CutoverSegment } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  listCutoverSegments: vi.fn(),
  getCutoverSettings: vi.fn(),
}));

/** The segment list shows each segment's newest assessment (brief deviation 2). Documentation ranges and masked names only. */
const head = (segmentId: string, over: Partial<CutoverAssessmentHead> = {}): CutoverAssessmentHead => ({
  assessmentId: "22222222-2222-4222-8222-222222222222", segmentId, segmentRevision: 1, createdAt: "2026-11-14T10:00:00Z",
  targetSource: "PATH", status: "COMPLETE", readiness: "BLOCKERS_FOUND",
  headline: "2 of 5 evaluated flows would be dropped by the target policy.", ...over,
});
const seg = (id: string, name: string, over: Partial<CutoverSegment> = {}): CutoverSegment => ({
  segmentId: id, name, revision: 1, blocks: ["192.0.2.0/24"], peerBlocks: ["198.51.100.0/24"], updatedAt: "2026-11-14T09:00:00Z", ...over,
});
const ID_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ID_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const ID_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc", ID_D = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

const row = (id: string) => document.querySelector(`[data-segment="${id}"]`) as HTMLElement;

beforeEach(() => {
  vi.mocked(listCutoverSegments).mockReset();
  vi.mocked(getCutoverSettings).mockReset().mockResolvedValue({
    flow_retention_days: 90, default_flow_retention_days: 90, min_flow_retention_days: 7, max_flow_retention_days: 1825,
    retention_enabled: true, deployment_enabled: true, source: "DEFAULT", updated_at: null, can_write: false,
  });
});

describe("segment list: newest assessment", () => {
  it("shows the verdict chip, the assessment's own stamp and the server's headline", async () => {
    vi.mocked(listCutoverSegments).mockResolvedValue({ canManage: true, segments: [seg(ID_A, "SEG-ALPHA", { latestAssessment: head(ID_A) })] });
    render(<CutoverScreen />);
    await screen.findByRole("button", { name: "SEG-ALPHA" });
    expect(screen.getByRole("columnheader", { name: "Latest assessment" })).toBeInTheDocument();
    const cell = within(row(ID_A));
    expect(cell.getByText("Blockers found")).toBeInTheDocument();
    expect(cell.getByText(`assessed ${formatStamp("2026-11-14T10:00:00Z")}`)).toBeInTheDocument();
    expect(cell.getByText("2 of 5 evaluated flows would be dropped by the target policy.")).toBeInTheDocument();
    expect(cell.queryByText(/older definition/)).toBeNull();
    expect(cell.queryByText(/Incomplete\./)).toBeNull();
  });

  it("says Incomplete. for an incomplete assessment and does not compute a verdict of its own", async () => {
    vi.mocked(listCutoverSegments).mockResolvedValue({ canManage: true, segments: [seg(ID_B, "SEG-BRAVO", {
      latestAssessment: head(ID_B, { status: "INCOMPLETE", readiness: "NOT_DECIDED", headline: "3 evaluated flows are not decided." }) })] });
    render(<CutoverScreen />);
    await screen.findByRole("button", { name: "SEG-BRAVO" });
    const cell = within(row(ID_B));
    expect(cell.getByText("Not decided")).toBeInTheDocument();
    expect(cell.getByText("3 evaluated flows are not decided. Incomplete.")).toBeInTheDocument();
  });

  it("says when the segment was edited after the assessment", async () => {
    vi.mocked(listCutoverSegments).mockResolvedValue({ canManage: true, segments: [seg(ID_C, "SEG-CHARLIE", {
      revision: 4, latestAssessment: head(ID_C, { segmentRevision: 2 }) })] });
    render(<CutoverScreen />);
    await screen.findByRole("button", { name: "SEG-CHARLIE" });
    expect(within(row(ID_C)).getByText("Assessed against revision 2; the segment is now at revision 4, so this verdict describes an older definition."))
      .toBeInTheDocument();
  });

  it("says No assessment yet only for a segment the server answered without one", async () => {
    vi.mocked(listCutoverSegments).mockResolvedValue({ canManage: true, segments: [seg(ID_D, "SEG-DELTA")] });
    render(<CutoverScreen />);
    await screen.findByRole("button", { name: "SEG-DELTA" });
    expect(within(row(ID_D)).getByText("No assessment yet")).toBeInTheDocument();
  });

  it("never words an unread head as no assessment", async () => {
    vi.mocked(listCutoverSegments).mockResolvedValue({ canManage: true, segments: [seg(ID_D, "SEG-DELTA", { latestAssessmentUnavailable: true })] });
    render(<CutoverScreen />);
    await screen.findByRole("button", { name: "SEG-DELTA" });
    expect(within(row(ID_D)).getByText("Latest assessment could not be read")).toBeInTheDocument();
    expect(screen.queryByText("No assessment yet")).toBeNull();
  });

  it("carries none of the words the screen forbids", async () => {
    vi.mocked(listCutoverSegments).mockResolvedValue({ canManage: true, segments: [
      seg(ID_A, "SEG-ALPHA", { latestAssessment: head(ID_A, { readiness: "NO_BLOCKERS_IN_EVALUATED_FLOWS", headline: "No blockers among 4 evaluated flows." }) }),
      seg(ID_B, "SEG-BRAVO", { revision: 3, latestAssessment: head(ID_B, { status: "INCOMPLETE", readiness: "NO_EVIDENCE", headline: "No evidence." }) }),
      seg(ID_D, "SEG-DELTA")] });
    render(<CutoverScreen />);
    await screen.findByRole("button", { name: "SEG-ALPHA" });
    expect(document.body.textContent ?? "").not.toMatch(FORBIDDEN_PATTERN);
  });
});
