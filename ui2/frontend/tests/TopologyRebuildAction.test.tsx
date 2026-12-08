import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { SessionContext } from "../src/auth/SessionContext";
import { TopologyRebuildAction } from "../src/product-modules/policy/pathanalysis/TopologyRebuildAction";
import { rebuildFailureWord } from "../src/product-modules/policy/pathanalysis/topologyRebuildWords";
import { FailureState } from "../src/product-modules/policy/PathAnalysisScreen";
import { ValidationFailureState } from "../src/product-modules/policy/pathanalysis/PathValidationPanel";
import { CutoverNewAssessment } from "../src/product-modules/policy/cutover/CutoverNewAssessment";
import * as api from "../src/auth/adminApi";
import type { ApiError } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/auth/adminApi")>(),
  rebuildTopology: vi.fn(),
  responsesAreMasked: vi.fn(() => false),
  listDevices: vi.fn(), listPolicies: vi.fn(), runCutoverAssessment: vi.fn(),
}));

const rebuildTopology = vi.mocked(api.rebuildTopology);
const responsesAreMasked = vi.mocked(api.responsesAreMasked);
const refusal = (status: number, body: Record<string, unknown>): ApiError => ({ status, body });
const BUTTON = "Rebuild topology from the stored inventory";
const wrap = (node: React.ReactNode) => <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;

beforeEach(() => {
  rebuildTopology.mockReset();
  responsesAreMasked.mockReturnValue(false);
  vi.mocked(api.listDevices).mockResolvedValue({ devices: [] } as never);
  vi.mocked(api.listPolicies).mockResolvedValue({ policies: [], devices: [] } as never);
});
afterEach(() => { vi.clearAllMocks(); });

describe("TopologyRebuildAction", () => {
  it("posts once and, on 200, says Topology built. and calls onBuilt exactly once", async () => {
    rebuildTopology.mockResolvedValue({ status: "BUILT" });
    const onBuilt = vi.fn();
    render(wrap(<TopologyRebuildAction onBuilt={onBuilt} />));
    expect(screen.getByText("No device is contacted: the topology is built from the stored inventory.")).toBeInTheDocument();
    expect(rebuildTopology).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: BUTTON }));
    expect(await screen.findByText("Topology built.")).toBeInTheDocument();
    expect(rebuildTopology).toHaveBeenCalledTimes(1);
    expect(onBuilt).toHaveBeenCalledTimes(1);
  });

  it("calls the rebuild route with a POST and no body", async () => {
    const original = await vi.importActual<typeof import("../src/auth/adminApi")>("../src/auth/adminApi");
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ status: "BUILT" }), { status: 200, headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    try {
      await original.rebuildTopology();
    } finally { vi.unstubAllGlobals(); }
    const rebuildCalls = (fetchMock.mock.calls as unknown as [string, RequestInit][]).filter(([url]) => url === "/api/v2/topology/rebuild");
    expect(rebuildCalls).toHaveLength(1);
    expect(rebuildCalls[0][1].method).toBe("POST");
    expect(rebuildCalls[0][1].body).toBeUndefined();
  });

  const refusals: [string, unknown, string][] = [
    ["403 WRONG_ROLE", refusal(403, { code: "WRONG_ROLE" }), "Only a Security Administrator can rebuild the topology."],
    ["409 TOPOLOGY_REBUILD_IN_PROGRESS", refusal(409, { code: "TOPOLOGY_REBUILD_IN_PROGRESS" }), "A rebuild is already running. Evaluate again in a moment."],
    ["422 TOPOLOGY_INPUT_TOO_LARGE", refusal(422, { code: "TOPOLOGY_INPUT_TOO_LARGE" }), "The stored inventory is too large to build a topology; nothing was built."],
    ["an unknown code", refusal(500, { code: "SOMETHING_ELSE" }), "The rebuild failed (SOMETHING_ELSE); nothing was built."],
    ["a refusal without a code", refusal(500, {}), "The rebuild failed (UNKNOWN); nothing was built."],
    ["a rejected request", new Error("network down"), "The rebuild failed (UNKNOWN); nothing was built."],
  ];
  it.each(refusals)("%s: says its word and never calls onBuilt", async (_name, error, word) => {
    rebuildTopology.mockRejectedValue(error);
    const onBuilt = vi.fn();
    render(wrap(<TopologyRebuildAction onBuilt={onBuilt} />));
    fireEvent.click(screen.getByRole("button", { name: BUTTON }));
    expect(await screen.findByText(word)).toBeInTheDocument();
    expect(screen.queryByText("Topology built.")).toBeNull();
    expect(onBuilt).not.toHaveBeenCalled();
    expect(rebuildFailureWord(error)).toBe(word);
  });

  it("is disabled while pending, so a second click sends no second request", async () => {
    let finish: (v: { status: "BUILT" }) => void = () => undefined;
    rebuildTopology.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    const onBuilt = vi.fn();
    render(wrap(<TopologyRebuildAction onBuilt={onBuilt} />));
    const button = screen.getByRole("button", { name: BUTTON });
    fireEvent.click(button);
    await waitFor(() => expect(button).toBeDisabled());
    fireEvent.click(button);
    expect(rebuildTopology).toHaveBeenCalledTimes(1);
    await act(async () => { finish({ status: "BUILT" }); });
    expect(onBuilt).toHaveBeenCalledTimes(1);
  });

  it("renders nothing in a masked session", () => {
    responsesAreMasked.mockReturnValue(true);
    const { container } = render(wrap(<TopologyRebuildAction onBuilt={vi.fn()} />));
    expect(container.textContent).toBe("");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("is hidden for a session whose plane list lacks Admin, shown for one that has it", () => {
    const session = (permissions: string[]) => wrap(
      <SessionContext.Provider value={{ displayName: "Synthetic user", roleTokens: [], permissions, onSignOut: vi.fn() }}>
        <TopologyRebuildAction onBuilt={vi.fn()} />
      </SessionContext.Provider>);
    const first = render(session(["Operations"]));
    expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
    first.unmount();
    render(session(["Admin"]));
    expect(screen.getByRole("button", { name: BUTTON })).toBeInTheDocument();
  });
});

describe("where the screens ask for a rebuild", () => {
  it("FailureState (not_built) shows the action and re-runs the evaluation after a build", async () => {
    rebuildTopology.mockResolvedValue({ status: "BUILT" });
    const retry = vi.fn();
    render(wrap(<FailureState failure={{ kind: "not_built", code: "TOPOLOGY_NOT_BUILT", status: 409 }} retry={retry} />));
    expect(screen.getByText("Topology not built")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: BUTTON }));
    await waitFor(() => expect(retry).toHaveBeenCalledTimes(1));
    expect(rebuildTopology).toHaveBeenCalledTimes(1);
  });

  it("ValidationFailureState (not_built) shows the action and re-runs on success", async () => {
    rebuildTopology.mockResolvedValue({ status: "BUILT" });
    const retry = vi.fn();
    render(wrap(<ValidationFailureState failure={{ kind: "not_built", code: "TOPOLOGY_NOT_BUILT", status: 409, message: null, nextWindowStart: null }} afterSubmit={false} retry={retry} checkAgain={vi.fn()} />));
    fireEvent.click(screen.getByRole("button", { name: BUTTON }));
    await waitFor(() => expect(retry).toHaveBeenCalledTimes(1));
  });

  it("the other refusals do not offer a rebuild", () => {
    render(wrap(<FailureState failure={{ kind: "busy", code: "POLICY_BUSY", status: 503 }} retry={vi.fn()} />));
    expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
  });
});

describe("Cutover new assessment on 409 TOPOLOGY_NOT_BUILT", () => {
  async function runIntoMissingTopology() {
    vi.mocked(api.runCutoverAssessment).mockRejectedValueOnce({ status: 409, body: { error: "TOPOLOGY_NOT_BUILT: no topology is held" } });
    render(wrap(<CutoverNewAssessment segmentId="seg-1" onDone={vi.fn()} />));
    const panel = await screen.findByRole("region", { name: "New assessment" });
    const text = "src,dst,dstport,proto\n192.0.2.8,198.51.100.8,443,tcp\n";
    const file = new File([text], "synthetic.csv", { type: "text/csv" });
    vi.spyOn(file, "slice").mockReturnValue({ size: file.size, text: async () => text } as Blob);
    fireEvent.change(within(panel).getByLabelText("Traffic-log CSV files"), { target: { files: [file] } });
    await waitFor(() => expect(within(panel).getByLabelText(/I confirm the column mappings/)).toBeEnabled());
    fireEvent.click(within(panel).getByLabelText(/I confirm the column mappings/));
    await waitFor(() => expect(within(panel).getByRole("button", { name: "Run assessment" })).toBeEnabled());
    fireEvent.click(within(panel).getByRole("button", { name: "Run assessment" }));
    await within(panel).findByText(/TOPOLOGY_NOT_BUILT/);
    return panel;
  }

  it("shows the action beside the error and, after a build, says to run the assessment again", async () => {
    rebuildTopology.mockResolvedValue({ status: "BUILT" });
    const panel = await runIntoMissingTopology();
    expect(within(panel).getByText(/name a target override/)).toBeInTheDocument();
    expect(within(panel).queryByRole("link", { name: /Open Trace/ })).toBeNull();
    fireEvent.click(within(panel).getByRole("button", { name: BUTTON }));
    expect(await within(panel).findByText("Topology built; run the assessment again.")).toBeInTheDocument();
    expect(within(panel).queryByText(/TOPOLOGY_NOT_BUILT/)).toBeNull();
    expect(rebuildTopology).toHaveBeenCalledTimes(1);
  });

  it("keeps the error when the rebuild is refused", async () => {
    rebuildTopology.mockRejectedValue(refusal(403, { code: "WRONG_ROLE" }));
    const panel = await runIntoMissingTopology();
    fireEvent.click(within(panel).getByRole("button", { name: BUTTON }));
    expect(await within(panel).findByText("Only a Security Administrator can rebuild the topology.")).toBeInTheDocument();
    expect(within(panel).getByText(/TOPOLOGY_NOT_BUILT/)).toBeInTheDocument();
    expect(within(panel).queryByText("Topology built; run the assessment again.")).toBeNull();
  });
});
