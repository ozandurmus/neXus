import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { PolicyOfflineTab } from "../src/product-modules/policy/PolicyOfflineTab";
import { detectBindingMapping, detectMapping } from "../src/product-modules/policy/offlineCsv";
import { getOfflineAnalysis, listOfflineAnalyses, uploadBoundOfflineAnalysis, uploadOfflineAnalysis, type OfflineAnalysisResult, type OfflineBoundUpload } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getOfflineAnalysis: vi.fn(), listOfflineAnalyses: vi.fn(), uploadBoundOfflineAnalysis: vi.fn(), uploadOfflineAnalysis: vi.fn(),
}));

/** ROU ledger amendment D17: an upload with a rule column names no policy; the screen shows where the rows went. Synthetic values only. */
const stored = (id: string, policyId: string): OfflineAnalysisResult => ({
  id, policyId, fileName: "FILE-ALPHA", uploader: "ACTOR-ALPHA", createdAt: "2026-11-30T09:00:00Z", periodStart: "", periodEnd: "", rowCount: 2, invalidRows: 0,
  flowCount: 12, attributedFlows: 12, agreementCount: 0, disagreementCount: 0, comparisonUnknownCount: 0, comparisonEnabled: true, comparisonNote: "", attributionNote: "Sample flows only.",
  limitations: "Policy intent only.", caution: "Verify before applying.", parseStats: [], unknownStats: [], verdictStats: [], rules: [],
} as OfflineAnalysisResult);
const bound: OfflineBoundUpload = {
  id: "a1", uploadId: "u1",
  analyses: [{ id: "a1", policyId: "p1", rowCount: 2, flowCount: 12, attributedFlows: 12 }, { id: "a2", policyId: "p2", rowCount: 1, flowCount: 3, attributedFlows: 3 }],
  binding: { totalRows: 6, totalFlows: 20, storedPolicies: 4, otherRuleRows: 0,
    rows: { RESOLVED: 2, RESOLVED_NEWEST: 1, RESOLVED_BY_DEVICE: 0, RULE_NOT_IN_ANY_SNAPSHOT: 2, AMBIGUOUS: 1, RULE_IDENTITY_MISSING: 0, ROW_UNREADABLE: 0 },
    flows: { RESOLVED: 12, RESOLVED_NEWEST: 3, RESOLVED_BY_DEVICE: 0, RULE_NOT_IN_ANY_SNAPSHOT: 4, AMBIGUOUS: 1, RULE_IDENTITY_MISSING: 0, ROW_UNREADABLE: 0 } },
};
beforeEach(() => {
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: true });
  vi.mocked(getOfflineAnalysis).mockImplementation(async (id) => stored(id, id === "a1" ? "p1" : "p2"));
  vi.mocked(uploadBoundOfflineAnalysis).mockResolvedValue(bound);
  vi.mocked(uploadOfflineAnalysis).mockResolvedValue({ id: "a9" });
});
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); window.localStorage.clear(); });

function csvFile(text: string) {
  const f = new File([text], "synthetic.csv", { type: "text/csv" });
  vi.spyOn(f, "slice").mockReturnValue({ size: f.size, text: async () => text } as Blob); return f;
}
const CP_CSV = "src,dst,dstport,proto,rule_uid,layer_uuid\n192.0.2.8,198.51.100.8,443,tcp,uid-1,layer-1\n";
const PAN_CSV = "Source address,Destination address,Destination Port,IP Protocol,Action,Repeat Count,Rule,Rule UUID,Serial Number,Device Name\n"
  + "192.0.2.8,198.51.100.8,443,tcp,allow,5,RULE-ALPHA,uuid-1,SN-SYNTH-1,FW-TANGO-04\n";
async function choose(text: string) {
  fireEvent.change(await screen.findByLabelText("SIEM CSV file"), { target: { files: [csvFile(text)] } });
  await screen.findByText(/Confirm column mapping/);
}

describe("mapping presets", () => {
  it("maps the Palo Alto traffic export: Rule UUID (not the rule name) is the rule, Serial Number the firewall, Repeat Count the count", () => {
    const headers = PAN_CSV.split("\n")[0].split(",");
    expect(detectMapping(headers)).toEqual({ source: "Source address", destination: "Destination address", port: "Destination Port", protocol: "IP Protocol",
      action: "Action", count: "Repeat Count", rule: "Rule UUID" });
    expect(detectBindingMapping(headers)).toEqual({ device: "Serial Number" });
  });
  it("maps the Check Point rule_uid and layer_uuid columns", () => {
    const headers = CP_CSV.split("\n")[0].split(",");
    expect(detectMapping(headers).rule).toBe("rule_uid");
    expect(detectBindingMapping(headers)).toEqual({ layer: "layer_uuid" });
  });
  it("never maps a device name or an address as the firewall identity", () => {
    expect(detectBindingMapping(["Device Name", "Hostname", "Source address"])).toEqual({});
  });
});

describe("upload without a policy", () => {
  it("binds by rule identity: no policy chosen, one call without a policy, and the screen says where the rows went", async () => {
    render(<PolicyOfflineTab policy="" mode="policy" openRule={vi.fn()} policyLabel={(id) => `POLICY-${id.toUpperCase()}`} />);
    await choose(PAN_CSV);
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadBoundOfflineAnalysis).toHaveBeenCalledTimes(1));
    expect(uploadOfflineAnalysis).not.toHaveBeenCalled();
    const [, columns] = vi.mocked(uploadBoundOfflineAnalysis).mock.calls[0];
    expect(columns).toMatchObject({ rule: "Rule UUID", device: "Serial Number", count: "Repeat Count" });
    expect(Object.values(columns)).not.toContain("Device Name");
    const panel = await screen.findByRole("region", { name: "Where the uploaded rows went" });
    expect(panel).toHaveTextContent("6 rows · 2 policies received rows · 4 stored policies searched");
    expect(panel.querySelector("[data-outcome=RULE_NOT_IN_ANY_SNAPSHOT]")).toHaveTextContent("2 rows");
    expect(panel.querySelector("[data-outcome=AMBIGUOUS]")).toHaveTextContent("not attributed");
    expect(panel.querySelector("[data-outcome=RESOLVED_BY_DEVICE]")).toBeNull();
    expect(within(panel).getByRole("button", { name: /POLICY-P2/ })).toBeInTheDocument();
    fireEvent.click(within(panel).getByRole("button", { name: /POLICY-P2/ }));
    await waitFor(() => expect(getOfflineAnalysis).toHaveBeenLastCalledWith("a2"));
  });

  it("asks for the policy only when no rule column is mapped", async () => {
    render(<PolicyOfflineTab policy="" mode="policy" openRule={vi.fn()} />);
    await choose("src,dst,dstport,proto\n192.0.2.8,198.51.100.8,443,tcp\n");
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
    expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
    expect(screen.getByRole("note")).toHaveTextContent("Without a rule column, choose the policy above.");
    expect(uploadBoundOfflineAnalysis).not.toHaveBeenCalled();
  });

  it("binds by rule identity even when a policy is open for its stored analyses: the upload names none", async () => {
    render(<PolicyOfflineTab policy="p1" mode="policy" openRule={vi.fn()} />);
    await choose(CP_CSV);
    expect(within(screen.getByRole("group", { name: "Where the rows go" })).getByRole("button", { name: "Each row to the policy that holds its rule" })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadBoundOfflineAnalysis).toHaveBeenCalledTimes(1));
    expect(uploadOfflineAnalysis).not.toHaveBeenCalled();
  });

  it("sends the whole file to one policy only when the operator says so: the old route, no binding", async () => {
    render(<PolicyOfflineTab policy="p1" mode="policy" openRule={vi.fn()} />);
    await choose(CP_CSV);
    fireEvent.click(screen.getByRole("button", { name: "One policy I choose" }));
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadOfflineAnalysis).toHaveBeenCalledTimes(1));
    expect(vi.mocked(uploadOfflineAnalysis).mock.calls[0][0]).toBe("p1");
    expect(uploadBoundOfflineAnalysis).not.toHaveBeenCalled();
  });

  it("shows nothing attributed when no stored policy holds any rule", async () => {
    vi.mocked(uploadBoundOfflineAnalysis).mockResolvedValue({ ...bound, id: "", analyses: [],
      binding: { ...bound.binding, rows: { ...bound.binding.rows, RESOLVED: 0, RESOLVED_NEWEST: 0, RULE_NOT_IN_ANY_SNAPSHOT: 6, AMBIGUOUS: 0 }, flows: { ...bound.binding.flows, RESOLVED: 0, RESOLVED_NEWEST: 0, RULE_NOT_IN_ANY_SNAPSHOT: 20, AMBIGUOUS: 0 } } });
    render(<PolicyOfflineTab policy="" mode="policy" openRule={vi.fn()} />);
    await choose(CP_CSV);
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
    await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    const panel = await screen.findByRole("region", { name: "Where the uploaded rows went" });
    expect(panel).toHaveTextContent("no row was attributed to a stored policy");
    expect(getOfflineAnalysis).not.toHaveBeenCalled();
  });
});
