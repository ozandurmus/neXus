import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { PolicyOfflineTab, offlineResultsCsv } from "../src/product-modules/policy/PolicyOfflineTab";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { detectMapping, parsePreview } from "../src/product-modules/policy/offlineCsv";
import { deleteOfflineAnalysis, getOfflineAnalysis, listOfflineAnalyses, uploadOfflineAnalysis, type OfflineAnalysisResult } from "../src/auth/adminApi";
vi.mock("../src/auth/adminApi", () => ({ deleteOfflineAnalysis: vi.fn(), getOfflineAnalysis: vi.fn(), listOfflineAnalyses: vi.fn(), uploadOfflineAnalysis: vi.fn() }));
const result: OfflineAnalysisResult = {
  id: "a1", policyId: "p1", fileName: "FILE-ALPHA", uploader: "ACTOR-ALPHA", createdAt: "2026-10-09T12:00:00Z", periodStart: "", periodEnd: "",
  rowCount: 3, invalidRows: 1, flowCount: 2, attributedFlows: 1, agreementCount: 0, disagreementCount: 1, comparisonUnknownCount: 1, comparisonEnabled: true,
  comparisonNote: "Disagreement may indicate a stale snapshot or NAT/routing effects.", attributionNote: "Sample flows only.", limitations: "Policy intent only.",
  caution: "Verify before applying; sample may be incomplete.", parseStats: [{ statReason: "invalid IP address", count: 1 }], unknownStats: [{ statReason: "protocol unsupported", count: 1 }], verdictStats: [{ statReason: "ALLOWED", count: 1 }],
  rules: [{ ruleId: "r1", name: "RULE-ALPHA", number: 1, action: "allow", sectionName: "SECTION-ALPHA", flowCount: 1, firstTime: "", lastTime: "",
    distinctSources: 1, distinctDestinations: 1, distinctServices: 1, topObserved: [{ observedSource: "192.0.2.8", count: 1 }], zeroTraffic: "", severity: "LOW", memberStatus: "RESOLVED",
    unseenMembers: [{ memberId: "o2", name: "OBJECT-BRAVO", dimension: "source" }], narrowing: { memberStatus: "RESOLVED", observedSource: ["192.0.2.8/32"], observedDestination: ["198.51.100.8/32"], observedService: ["tcp/443"], coveragePercent: 100, coveredFlows: 1, caution: "Verify before applying; sample may be incomplete." } },
    { ruleId: "r2", name: "RULE-BRAVO", number: 2, action: "deny", sectionName: "SECTION-ALPHA", flowCount: 0, firstTime: "", lastTime: "", distinctSources: 0, distinctDestinations: 0, distinctServices: 0,
      topObserved: [], zeroTraffic: "No traffic in this sample (period UNKNOWN–UNKNOWN, 3 rows).", severity: "LOW", memberStatus: "UNKNOWN", lookupReason: "unresolved object", unseenMembers: [], narrowing: {} }],
};
beforeEach(() => {
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [result], canManage: false });
  vi.mocked(getOfflineAnalysis).mockResolvedValue(result); vi.mocked(uploadOfflineAnalysis).mockResolvedValue({ id: "a1" });
  vi.mocked(deleteOfflineAnalysis).mockResolvedValue({ deleted: true });
});
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); vi.unstubAllGlobals(); window.localStorage.clear(); window.history.replaceState(null, "", "/"); });
async function chooseAnalysis() {
  const select = await screen.findByLabelText("Stored analysis"); fireEvent.mouseDown(select); fireEvent.click(await screen.findByRole("option", { name: /FILE-ALPHA/ }));
  await screen.findByRole("region", { name: "Whole policy result" });
}
function file(text: string) {
  const f = new File([text], "synthetic.csv", { type: "text/csv" });
  vi.spyOn(f, "slice").mockReturnValue({ size: f.size, text: async () => text } as Blob); return f;
}
/** A .csv.gz pick: the picker hands over a File; the preview reads its first compressed bytes and a stubbed DecompressionStream inflates them. */
function gzFile(name = "log.csv.gz") {
  const f = new File([new Uint8Array([0x1f, 0x8b, 8, 0])], name, { type: "application/gzip" });
  vi.spyOn(f, "slice").mockReturnValue({ size: f.size, arrayBuffer: async () => new Uint8Array([0x1f, 0x8b, 8, 0]).buffer } as unknown as Blob); return f;
}
function stubDecompression(text: string | Error) {
  class FakeDecompression {
    readable = new ReadableStream<Uint8Array>({ start(controller) { if (text instanceof Error) controller.error(text); else { controller.enqueue(new TextEncoder().encode(text)); controller.close(); } } });
    writable = new WritableStream<Uint8Array>();
  }
  vi.stubGlobal("DecompressionStream", FakeDecompression);
}
it("detects common vendor headers without guessing ambiguous columns", () => {
  for (const headers of [["Source IP", "Destination IP", "Destination Port", "Protocol", "Event Count"],
    ["src_ip", "dest_ip", "dest_port", "transport", "_time"], ["srcip", "dstip", "dstport", "proto", "policyid", "srcintf"]]) {
    const mapping = detectMapping(headers); expect(mapping.source).toBe(headers[0]); expect(mapping.destination).toBe(headers[1]); expect(mapping.port).toBe(headers[2]); expect(mapping.protocol).toBe(headers[3]);
  }
  expect(detectMapping(["src", "srcip"]).source).toBeUndefined();
});
it("previews at most 20 rows, handles quoting/BOM, and rejects mapping-unsafe headers", () => {
  const preview = parsePreview('\uFEFFsrc,dst,port,proto,note\r\n192.0.2.8,198.51.100.8,443,tcp,"hello,""world""\nnext"\r\n', true);
  expect(preview.headers[0]).toBe("src"); expect(preview.rows[0][4]).toBe('hello,"world"\nnext');
  expect(parsePreview("a,b\n" + "x,y\n".repeat(30), true).rows).toHaveLength(20);
  expect(() => parsePreview("src,src\nx,y", true)).toThrow(); expect(() => parsePreview('a,b\n"bad', true)).toThrow();
  expect(parsePreview('a,b\nx,y\n"partial', false).rows).toEqual([["x", "y"]]);
});
it("accepts a .csv.gz file, previews its decompressed head and still refuses other names", async () => {
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: true });
  stubDecompression("src,dst,dstport,proto\n192.0.2.8,198.51.100.8,443,tcp\n");
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  const input = await screen.findByLabelText("SIEM CSV file");
  expect(input).toHaveAttribute("accept", expect.stringContaining(".csv.gz"));
  expect(document.body).toHaveTextContent("the limit of 100 MB is counted after decompression");
  fireEvent.change(input, { target: { files: [gzFile()] } });
  await screen.findByRole("table", { name: "CSV preview, first 20 rows" });
  expect(screen.getByText("192.0.2.8")).toBeInTheDocument(); expect(document.querySelector("[data-preview-note]")).toBeNull();
  fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
  await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
  await waitFor(() => expect(uploadOfflineAnalysis).toHaveBeenCalledWith("p1", expect.objectContaining({ name: "log.csv.gz" }), { source: "src", destination: "dst", port: "dstport", protocol: "proto" }));
  for (const name of ["log.txt", "log.csv.gz.exe", "log.gz"]) {
    fireEvent.change(input, { target: { files: [new File(["x"], name)] } });
    // the standing hint and the refusal carry the same sentence
    await waitFor(() => expect(screen.getAllByText(/Select a nonempty \.csv or \.csv\.gz file, maximum 100 MB/)).toHaveLength(2));
    expect(screen.queryByRole("table", { name: "CSV preview, first 20 rows" })).not.toBeInTheDocument();
    fireEvent.change(input, { target: { files: [] } }); await waitFor(() => expect(screen.getAllByText(/Select a nonempty/)).toHaveLength(1));
  }
});
it("falls back to typing the column names when the browser cannot preview a compressed file, or the stream is damaged", async () => {
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: true });
  vi.stubGlobal("DecompressionStream", undefined);
  const view = render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  let input = await screen.findByLabelText("SIEM CSV file");
  for (const damaged of [false, true]) {
    if (damaged) { view.unmount(); stubDecompression(new Error("synthetic damaged stream")); render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />); input = await screen.findByLabelText("SIEM CSV file"); }
    fireEvent.change(input, { target: { files: [gzFile("LOG.CSV.GZ")] } });
    await waitFor(() => expect(document.querySelector("[data-preview-note]")).toHaveTextContent("This browser cannot preview a compressed file; map the columns by name"));
    expect(screen.queryByRole("table", { name: "CSV preview, first 20 rows" })).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
    for (const [label, value] of [["Source IP", "src"], ["Destination IP", "dst"], ["Destination port", "dstport"], ["Protocol", "proto"]])
      fireEvent.change(screen.getByRole("textbox", { name: new RegExp(`^${label}`) }), { target: { value } });
    await waitFor(() => expect(screen.getByLabelText(/I confirm the mapping/)).toBeEnabled());
    fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
  await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
    await waitFor(() => expect(uploadOfflineAnalysis).toHaveBeenLastCalledWith("p1", expect.objectContaining({ name: "LOG.CSV.GZ" }), { source: "src", destination: "dst", port: "dstport", protocol: "proto" }));
  }
});
it("says which snapshot the sample was evaluated against, with its freshness, and UNKNOWN when it was not recorded", async () => {
  vi.mocked(getOfflineAnalysis).mockResolvedValue({ ...result, collectedAt: "2026-10-08T12:00:00Z" });
  const { unmount } = render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />); await chooseAnalysis();
  const line = document.querySelector<HTMLElement>("[data-evaluated-snapshot]")!;
  expect(line).toHaveTextContent(/^Evaluated against snapshot collected 2026-10-08/);
  expect(line.querySelector("[data-freshness]")).not.toBeNull();
  unmount();
  vi.mocked(getOfflineAnalysis).mockResolvedValue({ ...result, collectedAt: undefined });
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />); await chooseAnalysis();
  expect(document.querySelector("[data-evaluated-snapshot]")).toHaveTextContent("Evaluated against snapshot collected UNKNOWN");
});
it("viewer sees stored masked results, uncertainty and export but no upload or delete", async () => {
  const openRule = vi.fn(); render(<PolicyOfflineTab policy="p1" openRule={openRule} />); await chooseAnalysis();
  expect(screen.queryByLabelText("SIEM CSV file")).not.toBeInTheDocument(); expect(screen.queryByRole("button", { name: "Delete stored analysis" })).not.toBeInTheDocument();
  // why a row could not be read and why a flow was not attributed, each once, in words
  expect(document.querySelector('[data-fact="invalid-reasons"] [data-reason="invalid IP address"]')).toHaveTextContent("The source or destination is not an IP address. 1 row.");
  expect(document.querySelector('[data-fact="unattributed-reasons"] [data-reason="protocol unsupported"]')).toHaveTextContent("Protocols other than TCP and UDP are not analysed. 1 flow.");
  // the rule without traffic is listed apart, never among the rules with traffic
  const idle = document.querySelector<HTMLElement>("[data-no-traffic]")!;
  expect(idle).toHaveTextContent("No traffic in this sample · 1 rule"); expect(idle).toHaveTextContent("RULE-BRAVO");
  expect(screen.getByRole("table", { name: "Rules with traffic" })).not.toHaveTextContent("RULE-BRAVO");
  expect(screen.getByRole("button", { name: "Export rule table CSV" })).toBeEnabled();
  // a rule's objects open beside the table; the rule itself opens in Policy with the policy of the analysis
  fireEvent.click(screen.getByRole("button", { name: "Objects of rule 1 RULE-ALPHA" }));
  const detail = await screen.findByRole("dialog", { name: /Rule 1 · RULE-ALPHA/ });
  expect(detail).toHaveTextContent("OBJECT-BRAVO"); expect(detail).toHaveTextContent(/Coverage: 100%/);
  fireEvent.click(screen.getByRole("button", { name: "Open rule in Policy" })); expect(openRule).toHaveBeenCalledWith("r1", "p1");
  const csv = offlineResultsCsv({ ...result, fileName: "=synthetic-formula", uploader: " +synthetic-formula" });
  expect(csv).toContain("'=synthetic-formula"); expect(csv).toContain("' +synthetic-formula"); expect(csv).toContain("rules.0.narrowing.coveragePercent"); expect(csv).toContain("rules.0.narrowing.warning"); expect(csv).toContain("parseStats.0.statReason");
});
it("admin confirms mapping, sees progress, uploads once and deletes the stored analysis", async () => {
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [result], canManage: true });
  let resolve!: (value: { id: string }) => void;
  vi.mocked(uploadOfflineAnalysis).mockReturnValue(new Promise(r => { resolve = r; }));
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  fireEvent.change(await screen.findByLabelText("SIEM CSV file"), { target: { files: [file("src,dst,dstport,proto\n192.0.2.8,198.51.100.8,443,tcp\n")] } });
  await screen.findByRole("table", { name: "CSV preview, first 20 rows" });
  expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
  fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
  await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
  expect(await screen.findByText(/Processing/)).toBeInTheDocument(); expect(uploadOfflineAnalysis).toHaveBeenCalledTimes(1);
  expect(uploadOfflineAnalysis).toHaveBeenCalledWith("p1", expect.any(File), { source: "src", destination: "dst", port: "dstport", protocol: "proto" });
  resolve({ id: "a1" }); await screen.findByRole("region", { name: "Whole policy result" });
  expect(screen.queryByRole("table", { name: "CSV preview, first 20 rows" })).not.toBeInTheDocument();
  await waitFor(() => expect(screen.getByRole("button", { name: "Delete stored analysis" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Delete stored analysis" })); await waitFor(() => expect(deleteOfflineAnalysis).toHaveBeenCalledWith("a1"));
  await waitFor(() => expect(screen.queryByRole("region", { name: "Whole policy result" })).not.toBeInTheDocument());
});
it("invalid mapping stays disabled and failed uploads never show a fabricated result", async () => {
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: true });
  vi.mocked(uploadOfflineAnalysis).mockRejectedValue({ status: 400, body: { error: "CSV_ROW_LIMIT: maximum 2000000 rows" } });
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  const input = await screen.findByLabelText("SIEM CSV file");
  fireEvent.change(input, { target: { files: [file("src,dst,unknown,proto\nx,y,z,tcp\n")] } });
  await screen.findByRole("table", { name: "CSV preview, first 20 rows" }); expect(screen.getByLabelText(/I confirm the mapping/)).toBeDisabled();
  fireEvent.change(input, { target: { files: [file("src,dst,dstport,proto\n192.0.2.8,198.51.100.8,443,tcp\n")] } });
  await waitFor(() => expect(screen.getByLabelText(/I confirm the mapping/)).toBeEnabled());
  fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
  await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("CSV_ROW_LIMIT"); expect(screen.queryByRole("region", { name: "Whole policy result" })).not.toBeInTheDocument();
});
it("reads the bulkhead's 503 POLICY_BUSY as a wait on upload and on the stored list, never as a rejected CSV", async () => {
  const busy = { status: 503, body: { error: "POLICY_BUSY" } };
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: true });
  vi.mocked(uploadOfflineAnalysis).mockRejectedValue(busy);
  const view = render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  const input = await screen.findByLabelText("SIEM CSV file");
  fireEvent.change(input, { target: { files: [file("src,dst,dstport,proto\n192.0.2.8,198.51.100.8,443,tcp\n")] } });
  await waitFor(() => expect(screen.getByLabelText(/I confirm the mapping/)).toBeEnabled());
  fireEvent.click(screen.getByLabelText(/I confirm the mapping/));
  await waitFor(() => expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Upload and analyze" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("Policy analysis is busy; retry in a few seconds."); expect(alert).not.toHaveTextContent(/rejected/);
  view.unmount();
  vi.mocked(listOfflineAnalyses).mockRejectedValue(busy);
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Policy analysis is busy; retry in a few seconds.");
});
it("viewer gets a disabled dropzone that says Role: not permitted and counts the stored analyses (UI review 2026-10-18, P0-4B)", async () => {
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  const zone = await screen.findByRole("group", { name: "SIEM CSV upload" });
  expect(zone).toHaveAttribute("aria-disabled", "true");
  expect(zone).toHaveTextContent("Drop a SIEM CSV here · Role: not permitted");
  expect(zone).toHaveTextContent("1 stored analysis for this policy");
  expect(screen.queryByLabelText("SIEM CSV file")).not.toBeInTheDocument();
});
it("says there is no stored analysis when the viewer's list is empty, and shows no dropzone to an administrator", async () => {
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: false });
  const { unmount } = render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  expect(await screen.findByText("No stored analysis for this policy.")).toBeInTheDocument();
  unmount();
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [result], canManage: true });
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  await screen.findByLabelText("SIEM CSV file");
  expect(screen.queryByRole("group", { name: "SIEM CSV upload" })).not.toBeInTheDocument();
});
it("shows the locked dropzone before a policy is chosen -- Role: not permitted for a Viewer, 0 stored analyses -- and none while the list is loading (post-release review 2026-10-18, 2.5)", async () => {
  const viewer: SessionInfo = { displayName: "Synthetic viewer", roleTokens: [], permissions: ["Devices", "Config", "Compliance"], onSignOut: () => {} };
  const { unmount } = render(<SessionContext.Provider value={viewer}><PolicyOfflineTab policy="" openRule={vi.fn()} /></SessionContext.Provider>);
  const zone = screen.getByRole("group", { name: "SIEM CSV upload" });
  expect(zone).toHaveAttribute("aria-disabled", "true");
  expect(zone).toHaveTextContent("Drop a SIEM CSV here · Role: not permitted");
  expect(zone).toHaveTextContent("0 stored analyses · select a stored policy to list its analyses.");
  expect(listOfflineAnalyses).not.toHaveBeenCalled();
  unmount();
  // One rule still needs a policy: a role that may upload gets the upload line and is told so (Whole policy needs none when the rule column is mapped, D17)
  const second = render(<PolicyOfflineTab policy="" mode="rule" openRule={vi.fn()} />);
  expect(screen.queryByRole("group", { name: "SIEM CSV upload" })).not.toBeInTheDocument();
  expect(within(screen.getByRole("group", { name: "New analysis" })).getByRole("note")).toHaveTextContent("select a stored policy first");
  expect(screen.getByRole("button", { name: "Upload and analyze" })).toBeDisabled();
  second.unmount();
  vi.mocked(listOfflineAnalyses).mockReturnValue(new Promise(() => undefined));
  render(<PolicyOfflineTab policy="p1" openRule={vi.fn()} />);
  expect(screen.getByRole("status")).toHaveTextContent("Loading stored analyses");
  expect(screen.queryByRole("group", { name: "SIEM CSV upload" })).not.toBeInTheDocument();
});
