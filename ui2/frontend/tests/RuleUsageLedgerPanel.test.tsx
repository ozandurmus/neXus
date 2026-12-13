import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { REMOVED_RULES_EMPTY, REMOVED_RULES_UNREADABLE, removedRuleSeen } from "../src/product-modules/policy/ruleUsageLedgerWords";
import type { RuleUsageLedgerRemovedRule } from "../src/modules/policy/api";
import { RuleUsageLedgerPanel } from "../src/product-modules/policy/RuleUsageLedgerPanel";
import { downloadText } from "../src/ui-kit/csv";
import { elapsedWords, ledgerLimitSentence, ledgerLimitsCaption, ledgerMappingValid, previewGateways, sharedGatewayNotes, suggestLedgerMapping } from "../src/product-modules/policy/ruleUsageLedgerWords";
import { confirmRuleUsageLedgerAlias, deleteRuleUsageLedgerUpload, getRuleUsageLedger, getRuleUsageLedgerReadiness, listRuleUsageLedgerAliases, uploadRuleUsageLedgerDay, type RuleUsageLedgerOutcome, type RuleUsageLedgerReadiness, type RuleUsageLedgerReadinessKnown, type RuleUsageLedgerSummary } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getRuleUsageLedger: vi.fn(), getRuleUsageLedgerReadiness: vi.fn(), uploadRuleUsageLedgerDay: vi.fn(), listRuleUsageLedgerAliases: vi.fn(), confirmRuleUsageLedgerAlias: vi.fn(), removeRuleUsageLedgerAlias: vi.fn(), deleteRuleUsageLedgerUpload: vi.fn(),
}));

vi.mock("../src/ui-kit/csv", async importOriginal => ({ ...(await importOriginal<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

/** The "Daily uploads" panel of the rule object usage screen (ledger amendment step L5). Synthetic values only. */
const day = (d: string, over: Record<string, unknown> = {}) => ({ day: d, status: "LIVE" as const, uploads: 1, rows: 120, attributedRows: 100, unattributableRows: 5,
  notInSnapshotRows: 7, gatewayCount: 2, invalidByReason: { GATEWAY_NOT_CONFIRMED: 8 }, uploadedAt: "2026-11-25T10:00:00Z", coverage: "UNKNOWN", ...over });
const upload = (id: string, over: Record<string, unknown> = {}) => ({ uploadId: id, variant: "S1", status: "LIVE" as const, gatewayCount: 2, rows: 120, uploadedAt: "2026-11-25T10:00:00Z", deletable: true, ...over });
const summary = (over: Partial<RuleUsageLedgerSummary> = {}): RuleUsageLedgerSummary => ({ days: [day("2026-11-20", { uploadList: [upload("aaaaaaaa-1111-4111-8111-111111111111")] }),
  day("2026-11-19", { status: "SEALED", invalidByReason: {}, uploadList: [upload("bbbbbbbb-2222-4222-8222-222222222222", { status: "SEALED", deletable: false })] })], daysHeld: 2, moreDays: 0,
  coverage: "UNKNOWN", canManage: true, canConfirmAliases: true, aliasCount: 1, limits: { maxRows: 10_000_000, maxBytes: 1_000_000_000, maxCompressedBytes: 250_000_000 }, ...over });
const outcome = (word: RuleUsageLedgerOutcome["outcome"], over: Partial<RuleUsageLedgerOutcome> = {}): RuleUsageLedgerOutcome => ({ outcome: word, uploadId: "u1", day: "2026-11-20", rows: 6, attributedRows: 2,
  unattributableRows: 1, notInSnapshotRows: 1, dayMismatchRows: 0, invalidByReason: {}, coveredGateways: 1, unresolvedGatewayValues: 0, notEnrolledGatewayValues: 0, identityFactsRecorded: true, coverageRecomputed: false, ...over });
const targets = [{ deviceId: "device-1", name: "FW-TANGO-04", context: "vsys1", syncStatus: "IN_SYNC" }];
const CSV = "src,dst,port,proto,rule_uid,gateway,first_time,last_time,count\n192.0.2.8,198.51.100.8,443,tcp,uid-1,GW-LOG-1,2026-11-20T01:00:00Z,2026-11-20T02:00:00Z,5\n";
function csvFile(text: string, name = "synthetic-day.csv") {
  const f = new File([text], name, { type: "text/csv" });
  vi.spyOn(f, "slice").mockReturnValue({ size: f.size, text: async () => text } as Blob); return f;
}
const readiness = (over: Partial<RuleUsageLedgerReadinessKnown> = {}): RuleUsageLedgerReadinessKnown => ({ state: "KNOWN", rulesInPolicy: 1240, ready: 310, underObservation: 420, noCoveredDay: 380,
  noCoveredDayByLatestWord: { PARTIAL_GATEWAYS: 200, NOT_LOGGED: 100, LOG_UNKNOWN: 30, RULE_CHANGED: 20, LOG_COUNTER_MISMATCH: 0, DEGRADED: 10, COUNTER_COVERED: 20 }, noLedgerDays: 90, notKeyed: 40,
  notKeyedReasons: { NO_STABLE_KEY: 25, SHARED_KEY: 15, ASA_NOT_KEYED: 0 }, rulesSeenInLogs: 700, coveredDayThreshold: 90, newestLedgerDay: "2026-11-30", countedWords: ["COVERED"], ...over });
beforeEach(() => {
  vi.mocked(getRuleUsageLedgerReadiness).mockResolvedValue(readiness());
  vi.mocked(getRuleUsageLedger).mockResolvedValue(summary());
  vi.mocked(listRuleUsageLedgerAliases).mockResolvedValue({ aliasCount: 1, aliases: [{ aliasId: "alias-0001", logValue: "GW-LOG-1", deviceId: "device-1", confirmedAt: "2026-11-25T10:00:00Z" }], canConfirmAliases: true });
  vi.mocked(uploadRuleUsageLedgerDay).mockResolvedValue(outcome("ACCEPTED"));
  vi.mocked(confirmRuleUsageLedgerAlias).mockResolvedValue({ aliasId: "alias-0002" });
  vi.mocked(deleteRuleUsageLedgerUpload).mockResolvedValue({ deleted: true });
});
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); });

describe("column suggestion", () => {
  it("maps the S1 export columns by exact header alias and needs every required column mapped once", () => {
    const headers = CSV.split("\n")[0].split(",");
    const mapping = suggestLedgerMapping(headers);
    expect(mapping).toMatchObject({ rule: "rule_uid", device: "gateway", time: "first_time", lastTime: "last_time", source: "src", destination: "dst", port: "port", protocol: "proto", count: "count" });
    expect(ledgerMappingValid(mapping)).toBe(true);
    expect(ledgerMappingValid({ ...mapping, device: undefined })).toBe(false);
    expect(ledgerMappingValid({ ...mapping, lastTime: "first_time" })).toBe(false);
  });
});

describe("the words of a refused limit", () => {
  it("has one sentence per limit word with the value, none for an unknown word or a missing value", () => {
    expect(ledgerLimitSentence({ limit: "ROWS", limitValue: 10_000_000 })).toContain("more than 10,000,000 rows");
    expect(ledgerLimitSentence({ limit: "BYTES", limitValue: 1_000_000_000 })).toContain("larger than 1,000,000,000 bytes");
    expect(ledgerLimitSentence({ limit: "AGGREGATES", limitValue: 500_000 })).toContain("more than 500,000 distinct rule/value combinations");
    expect(ledgerLimitSentence({ limit: "GATEWAY_VALUES", limitValue: 1_000 })).toContain("more than 1,000 distinct gateway values");
    expect(ledgerLimitSentence({ limit: "NEW_WORD", limitValue: 1 })).toBeNull();
    expect(ledgerLimitSentence({ limit: "ROWS" })).toBeNull();
    expect(ledgerLimitSentence({})).toBeNull();
  });
  it("leaves a fixed cap the service did not send out of the caption instead of guessing it", () => {
    const caption = ledgerLimitsCaption({ maxRows: 1_000_000, maxBytes: 50_000_000, maxCompressedBytes: 12_500_000 });
    expect(caption).toContain("rows 1,000,000"); expect(caption).not.toContain("distinct");
  });
});

describe("Daily uploads panel", () => {
  it("lists the days held with what every count counts, and says coverage is UNKNOWN", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const region = await screen.findByRole("region", { name: "Daily uploads" });
    expect(await within(region).findByText(/2 days held for this policy/)).toBeTruthy();
    expect(region.querySelector("[data-ledger-coverage]")?.textContent).toBe("UNKNOWN");
    for (const header of ["Rows read", "Rows attributed to a rule", "Rows with no usable rule identity", "Rows whose rule is not in this policy", "Gateways covered", "Rows not used, by reason", "Rule coverage"])
      expect(within(region).getByText(header)).toBeTruthy();
    const first = region.querySelector('[data-ledger-day="2026-11-20"]')!;
    expect(first.textContent).toContain("Correctable"); expect(first.textContent).toContain("8 rows naming a gateway value with no confirmed alias"); expect(first.textContent).toContain("UNKNOWN");
    expect(region.querySelector('[data-ledger-day="2026-11-19"]')!.textContent).toContain("Sealed");
    expect(region.querySelector("[data-ledger-more]")).toBeNull();
  });

  it("prints +N more past the cap and an empty ledger as empty, never as covered", async () => {
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ moreDays: 12, daysHeld: 72 }));
    const { unmount } = render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect((await screen.findByText(/\+12 more days held/)).textContent).toContain("older than the days listed");
    unmount();
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ days: [], daysHeld: 0 }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect(await screen.findByText(/No day is held for this policy yet/)).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("posts one day with the confirmed mapping and shows the outcome word and counts", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    fireEvent.change(await screen.findByLabelText("Daily CSV files"), { target: { files: [csvFile(CSV)] } });
    const button = screen.getByRole("button", { name: "Upload this day" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    const banner = await screen.findByText("ACCEPTED");
    expect(vi.mocked(uploadRuleUsageLedgerDay)).toHaveBeenCalledTimes(1);
    const [policy, file, mapping] = vi.mocked(uploadRuleUsageLedgerDay).mock.calls[0];
    expect(policy).toBe("p1"); expect((file as File).name).toBe("synthetic-day.csv");
    expect(mapping).toMatchObject({ rule: "rule_uid", device: "gateway", time: "first_time", lastTime: "last_time" });
    const alert = banner.closest("[data-ledger-outcome]")!;
    expect(alert.textContent).toContain("The day was added to the ledger.");
    expect(alert.textContent).toContain("6 rows read · 2 attributed to a rule · 1 with no usable rule identity · 1 whose rule is not in this policy · 1 gateway covered");
  });

  it("says a refusal by its word and why, and keeps the file for another try", async () => {
    vi.mocked(uploadRuleUsageLedgerDay).mockResolvedValue(outcome("NO_COVERED_GATEWAY", { coveredGateways: 0, unresolvedGatewayValues: 2, invalidByReason: { GATEWAY_NOT_CONFIRMED: 6 } }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    fireEvent.change(await screen.findByLabelText("Daily CSV files"), { target: { files: [csvFile(CSV)] } });
    const button = screen.getByRole("button", { name: "Upload this day" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    const alert = (await screen.findByText("NO_COVERED_GATEWAY")).closest("[data-ledger-outcome]")!;
    expect(alert.textContent).toContain("no gateway is covered"); expect(alert.textContent).toContain("2 gateway values with no confirmed alias");
    expect(alert.textContent).toContain("6 rows naming a gateway value with no confirmed alias");
    expect((screen.getByRole("button", { name: "Upload this day" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("keeps the upload locked, with the reason, for a role that may not upload, and offers alias confirmation only to a security administrator", async () => {
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ canManage: false, canConfirmAliases: false }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect(await screen.findByText(/Upload a day · Role: not permitted/)).toBeTruthy();
    expect(screen.queryByLabelText("Daily CSV files")).toBeNull();
    expect(screen.queryByRole("group", { name: "Gateway aliases" })).toBeNull();
    expect(listRuleUsageLedgerAliases).not.toHaveBeenCalled();
  });

  it("confirms one gateway alias for an enrolled gateway of the policy", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const group = await screen.findByRole("group", { name: "Gateway aliases" });
    expect(await within(group).findByText("GW-LOG-1 = FW-TANGO-04")).toBeTruthy();
    fireEvent.change(within(group).getByLabelText("Gateway value as the log writes it"), { target: { value: "GW-LOG-2" } });
    fireEvent.mouseDown(within(group).getByLabelText("Enrolled gateway"));
    fireEvent.click(await screen.findByRole("option", { name: "FW-TANGO-04" }));
    await waitFor(() => expect(within(group).getByRole("button", { name: "Confirm alias" })).toBeEnabled());
    fireEvent.click(within(group).getByRole("button", { name: "Confirm alias" }));
    await waitFor(() => expect(confirmRuleUsageLedgerAlias).toHaveBeenCalledWith("p1", "GW-LOG-2", "device-1"));
  });

  it("shows a failed read as an error, not as an empty ledger", async () => {
    vi.mocked(getRuleUsageLedger).mockRejectedValue({ status: 500, body: {} });
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByText(/No day is held/)).toBeNull();
  });
});

const part = (gateway: string, name: string) => csvFile(CSV.replace("GW-LOG-1", gateway), name);
const pick = async (...files: File[]) => {
  fireEvent.change(await screen.findByLabelText("Daily CSV files"), { target: { files } });
  await waitFor(() => expect(screen.getByRole("list", { name: "Upload queue" }).querySelectorAll("li").length).toBe(files.length));
};
const queueItem = (name: string) => screen.getByRole("list", { name: "Upload queue" }).querySelector(`[data-ledger-queue-item="${name}"]`)!;

describe("elapsed time and previewed gateways", () => {
  it("says elapsed time in whole seconds, then minutes", () => {
    expect(elapsedWords(0)).toBe("0 s"); expect(elapsedWords(59_999)).toBe("59 s"); expect(elapsedWords(61_000)).toBe("1 min 1 s"); expect(elapsedWords(-5)).toBe("0 s");
  });
  it("lists the exact gateway values of the previewed rows once each, in order, and none when the column is not mapped", () => {
    const headers = ["origin", "x"], rows = [["GW-LOG-2", "1"], ["GW-LOG-1", "2"], ["GW-LOG-2", "3"], ["", "4"]];
    expect(previewGateways(headers, rows, "origin")).toEqual(["GW-LOG-2", "GW-LOG-1"]);
    expect(previewGateways(headers, rows, undefined)).toEqual([]); expect(previewGateways(headers, rows, "missing")).toEqual([]);
  });
  it("names a later file whose previewed rows share a gateway value with an earlier one, capped with +N more", () => {
    expect(sharedGatewayNotes([{ name: "a.csv", gateways: ["GW-LOG-1"] }, { name: "b.csv", gateways: ["GW-LOG-2"] }])).toEqual([]);
    const notes = sharedGatewayNotes([{ name: "a.csv", gateways: ["GW-LOG-1", "GW-LOG-2"] }, { name: "b.csv", gateways: ["GW-LOG-2", "GW-LOG-9"] }]);
    expect(notes).toHaveLength(1); expect(notes[0]).toContain("b.csv (file 2)"); expect(notes[0]).toContain("GW-LOG-2"); expect(notes[0]).toContain("a.csv (file 1)"); expect(notes[0]).toContain("supersede");
    const many = Array.from({ length: 8 }, (_, i) => ({ name: `f${i}.csv`, gateways: ["GW-LOG-1"] }));
    const capped = sharedGatewayNotes(many);
    expect(capped.at(-1)).toMatch(/^\+\d+ more$/); expect(capped).toHaveLength(6);
  });
});

describe("Daily uploads queue (several files of one day)", () => {
  it("takes several files in one selection, lists them in order and uploads them strictly one after another", async () => {
    let running = 0, overlap = 0; const order: string[] = [];
    vi.mocked(uploadRuleUsageLedgerDay).mockImplementation(async (_policy, file) => {
      running++; if (running > 1) overlap++; order.push((file as File).name);
      await Promise.resolve(); running--;
      return outcome("ACCEPTED", { uploadId: `u-${order.length}`, coveredGateways: 1 });
    });
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect((await screen.findByLabelText("Daily CSV files")).hasAttribute("multiple")).toBe(true);
    await pick(part("GW-LOG-1", "part-tango.csv"), part("GW-LOG-2", "part-bravo.csv"), part("GW-LOG-3", "part-romeo.csv"));
    for (const name of ["part-tango.csv", "part-bravo.csv", "part-romeo.csv"]) expect(queueItem(name).getAttribute("data-ledger-queue-state")).toBe("waiting");
    const button = screen.getByRole("button", { name: "Upload 3 files in order" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(queueItem("part-romeo.csv").getAttribute("data-ledger-queue-state")).toBe("recorded"));
    expect(order).toEqual(["part-tango.csv", "part-bravo.csv", "part-romeo.csv"]); expect(overlap).toBe(0);
    for (const name of order) expect(queueItem(name).getAttribute("data-ledger-queue-state")).toBe("recorded");
    expect(screen.getAllByText("ACCEPTED")).toHaveLength(3);
    expect((screen.getByRole("button", { name: "Upload this day" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("shows the file being read with its elapsed time only, and the others waiting, until the answer comes", async () => {
    let release: (value: RuleUsageLedgerOutcome) => void = () => {};
    vi.mocked(uploadRuleUsageLedgerDay).mockImplementationOnce(() => new Promise(resolve => { release = resolve; }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await pick(part("GW-LOG-1", "part-1.csv"), part("GW-LOG-2", "part-2.csv"));
    const button = screen.getByRole("button", { name: "Upload 2 files in order" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(queueItem("part-1.csv").getAttribute("data-ledger-queue-state")).toBe("reading"));
    expect(queueItem("part-1.csv").textContent).toMatch(/file 1 of 2, \d+ s elapsed/);
    expect(queueItem("part-1.csv").textContent).not.toMatch(/rows read so far/);
    expect(queueItem("part-2.csv").getAttribute("data-ledger-queue-state")).toBe("waiting");
    expect(vi.mocked(uploadRuleUsageLedgerDay)).toHaveBeenCalledTimes(1);
    release(outcome("ACCEPTED"));
    await waitFor(() => expect(queueItem("part-2.csv").getAttribute("data-ledger-queue-state")).toBe("recorded"));
    expect(vi.mocked(uploadRuleUsageLedgerDay)).toHaveBeenCalledTimes(2);
  });

  it("records two gateways of one day, refuses the third file over the row limit with the split advice, and keeps the order", async () => {
    const answers = [outcome("ACCEPTED", { uploadId: "u1" }), outcome("ACCEPTED", { uploadId: "u2" }), outcome("LIMIT_EXCEEDED", { uploadId: undefined, rows: 10_000_001, attributedRows: 0, coveredGateways: 0,
      error: "LIMIT_EXCEEDED: ROWS: split this day's export by gateway (origin) and upload the parts together" }), outcome("ACCEPTED", { uploadId: "u4" })];
    const order: string[] = [];
    vi.mocked(uploadRuleUsageLedgerDay).mockImplementation(async (_policy, file) => { order.push((file as File).name); return answers[order.length - 1]; });
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await pick(part("GW-LOG-1", "part-tango.csv"), part("GW-LOG-2", "part-bravo.csv"), part("GW-LOG-3", "part-oversize.csv"), part("GW-LOG-4", "part-romeo.csv"));
    const button = screen.getByRole("button", { name: "Upload 4 files in order" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(queueItem("part-romeo.csv").getAttribute("data-ledger-queue-state")).toBe("recorded"));
    expect(order).toEqual(["part-tango.csv", "part-bravo.csv", "part-oversize.csv", "part-romeo.csv"]);
    expect(queueItem("part-tango.csv").getAttribute("data-ledger-queue-state")).toBe("recorded");
    expect(queueItem("part-bravo.csv").getAttribute("data-ledger-queue-state")).toBe("recorded");
    const refused = queueItem("part-oversize.csv");
    expect(refused.getAttribute("data-ledger-queue-state")).toBe("refused");
    expect(refused.textContent).toContain("LIMIT_EXCEEDED"); expect(refused.textContent).toContain("Split this day's export by gateway (origin) and upload the parts together.");
    expect(refused.textContent).toContain("10000001 rows read");
    // The refused file stays for another try; the recorded ones do not go again.
    const retry = screen.getByRole("button", { name: "Upload this day" });
    expect((retry as HTMLButtonElement).disabled).toBe(false);
    vi.mocked(uploadRuleUsageLedgerDay).mockClear(); order.length = 0;
    vi.mocked(uploadRuleUsageLedgerDay).mockImplementation(async (_policy, file) => { order.push((file as File).name); return outcome("ACCEPTED"); });
    fireEvent.click(retry);
    await waitFor(() => expect(queueItem("part-oversize.csv").getAttribute("data-ledger-queue-state")).toBe("recorded"));
    expect(order).toEqual(["part-oversize.csv"]);
  });

  it("names the limit that stopped each refused file of the queue, with its value and what to do next, and keeps the generic sentence for an unknown word", async () => {
    const refusals: Partial<RuleUsageLedgerOutcome>[] = [
      { limit: "ROWS", limitValue: 2_000_000 }, { limit: "BYTES", limitValue: 50_000_000 }, { limit: "AGGREGATES", limitValue: 500_000 },
      { limit: "GATEWAY_VALUES", limitValue: 1_000 }, { limit: "SOMETHING_NEW", limitValue: 7 },
    ];
    const names = ["part-rows.csv", "part-bytes.csv", "part-aggregates.csv", "part-gateways.csv", "part-unknown.csv"];
    let at = 0;
    vi.mocked(uploadRuleUsageLedgerDay).mockImplementation(async () => outcome("LIMIT_EXCEEDED", { uploadId: undefined, coveredGateways: 0, ...refusals[at++] }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await pick(...names.map((name, i) => part(`GW-LOG-${i + 1}`, name)));
    const button = screen.getByRole("button", { name: "Upload 5 files in order" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(queueItem("part-unknown.csv").getAttribute("data-ledger-queue-state")).toBe("refused"));
    const text = (name: string) => queueItem(name).textContent ?? "";
    expect(text("part-rows.csv")).toContain("more than 2,000,000 rows"); expect(text("part-rows.csv")).toContain("Split this day's export by gateway (origin) and upload the parts together.");
    expect(text("part-bytes.csv")).toContain("larger than 50,000,000 bytes after decompression"); expect(text("part-bytes.csv")).toContain("Split this day's export by gateway (origin)");
    expect(text("part-aggregates.csv")).toContain("more than 500,000 distinct rule/value combinations"); expect(text("part-aggregates.csv")).toContain("per file and fixed");
    expect(text("part-aggregates.csv")).toContain("by gateway (origin) or by time of day gives each part its own count");
    expect(text("part-gateways.csv")).toContain("more than 1,000 distinct gateway values"); expect(text("part-gateways.csv")).toContain("probably not one policy's gateways");
    expect(text("part-gateways.csv")).toContain("Check the export filter");
    expect(text("part-unknown.csv")).toContain("(rows, bytes or distinct values)");
    expect(queueItem("part-aggregates.csv").querySelector("[data-ledger-limit]")?.getAttribute("data-ledger-limit")).toBe("AGGREGATES");
    expect(queueItem("part-unknown.csv").querySelector("[data-ledger-limit]")).toBeNull();
  });

  it("prints all four limits in force in the caption above the upload button", async () => {
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ limits: { maxRows: 10_000_000, maxBytes: 1_000_000_000, maxCompressedBytes: 250_000_000, maxAggregates: 500_000, maxGatewayValues: 1_000 } }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const caption = (await screen.findByText(/Limits for each file:/)).textContent ?? "";
    expect(caption).toContain("rows 10,000,000"); expect(caption).toContain("bytes 1,000,000,000 after decompression (250,000,000 compressed)");
    expect(caption).toContain("distinct rule/value combinations 500,000 (fixed)"); expect(caption).toContain("distinct gateway values 1,000 (fixed)");
  });

  it("tells before it runs that a later file follows the supersede rule when its previewed rows name a gateway an earlier file named", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await pick(part("GW-LOG-1", "first.csv"), part("GW-LOG-2", "second.csv"));
    expect(document.querySelector("[data-ledger-supersede]")!.textContent).toContain("supersede rule");
    expect(document.querySelector("[data-ledger-shared-gateway]")).toBeNull();
    await pick(part("GW-LOG-1", "first.csv"), part("GW-LOG-1", "second.csv"));
    const warning = document.querySelector("[data-ledger-shared-gateway]")!;
    expect(warning.textContent).toContain("second.csv (file 2)"); expect(warning.textContent).toContain("GW-LOG-1"); expect(warning.textContent).toContain("first.csv (file 1)");
    expect(vi.mocked(uploadRuleUsageLedgerDay)).not.toHaveBeenCalled();
  });

  it("stops the queue at a request that gave no outcome word and says which files were not sent", async () => {
    const order: string[] = [];
    vi.mocked(uploadRuleUsageLedgerDay).mockImplementation(async (_policy, file) => {
      order.push((file as File).name);
      if (order.length === 2) throw { status: 429, body: {} };
      return outcome("ACCEPTED");
    });
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await pick(part("GW-LOG-1", "a.csv"), part("GW-LOG-2", "b.csv"), part("GW-LOG-3", "c.csv"));
    const button = screen.getByRole("button", { name: "Upload 3 files in order" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(queueItem("c.csv").getAttribute("data-ledger-queue-state")).toBe("stopped"));
    expect(order).toEqual(["a.csv", "b.csv"]);
    expect(queueItem("a.csv").getAttribute("data-ledger-queue-state")).toBe("recorded");
    expect(queueItem("b.csv").getAttribute("data-ledger-queue-state")).toBe("failed");
    expect(queueItem("b.csv").textContent).toContain("Another upload is running.");
    expect(queueItem("c.csv").textContent).toContain("nothing of this file was sent");
  });

  it("leaves a file that is not a CSV out of the queue and says so", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    fireEvent.change(await screen.findByLabelText("Daily CSV files"), { target: { files: [part("GW-LOG-1", "ok.csv"), new File(["x"], "notes.txt")] } });
    await waitFor(() => expect(screen.getByRole("list", { name: "Upload queue" }).querySelectorAll("li").length).toBe(1));
    expect(screen.getByRole("alert").textContent).toContain("1 file left out");
    expect(screen.getByRole("button", { name: "Upload this day" })).toBeTruthy();
  });
});

describe("Deleting one uploaded day", () => {
  const LIVE_ID = "aaaaaaaa-1111-4111-8111-111111111111";
  const open = async (name: RegExp | string = /Show the uploads of 2026-11-20/) => { fireEvent.click(await screen.findByRole("button", { name })); };

  it("offers the delete button only to a manager and only for a correctable upload", async () => {
    const { unmount } = render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await open();
    const row = document.querySelector(`[data-ledger-upload="${LIVE_ID}"]`)!;
    expect(within(row as HTMLElement).getByRole("button", { name: /Delete this upload/ })).toBeTruthy();
    expect(row.textContent).toContain("variant S1"); expect(row.textContent).toContain("2 gateways covered"); expect(row.textContent).toContain("120 rows read");
    // A sealed day lists its upload as sealed and offers no delete.
    fireEvent.click(screen.getByRole("button", { name: /Show the uploads of 2026-11-19/ }));
    const sealed = document.querySelector('[data-ledger-upload="bbbbbbbb-2222-4222-8222-222222222222"]')!;
    expect(sealed.textContent).toContain("sealed, cannot be deleted"); expect(within(sealed as HTMLElement).queryByRole("button")).toBeNull();
    unmount();
    // A role without the manage right sees the uploads but no button.
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ canManage: false, canConfirmAliases: false }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await open();
    expect(screen.queryByRole("button", { name: /Delete this upload/ })).toBeNull();
  });

  it("confirms what is removed, then deletes exactly that upload and refreshes the list", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await open();
    fireEvent.click(screen.getByRole("button", { name: /Delete this upload of 2026-11-20/ }));
    const dialog = await screen.findByRole("dialog", { name: "Delete this upload?" });
    expect(dialog.querySelector("[data-ledger-delete-text]")!.textContent).toContain("This removes the counts this upload added for 2026-11-20");
    expect(dialog.textContent).toContain("The other uploads of the day and the older days stay.");
    expect(deleteRuleUsageLedgerUpload).not.toHaveBeenCalled();
    const reads = vi.mocked(getRuleUsageLedger).mock.calls.length;
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Delete upload" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete upload" }));
    await waitFor(() => expect(deleteRuleUsageLedgerUpload).toHaveBeenCalledWith("p1", LIVE_ID));
    expect(await screen.findByText(/The upload of 2026-11-20 was deleted/)).toBeTruthy();
    await waitFor(() => expect(vi.mocked(getRuleUsageLedger).mock.calls.length).toBe(reads + 1));
  });

  it("cancelling the confirmation deletes nothing", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    await open();
    fireEvent.click(screen.getByRole("button", { name: /Delete this upload of 2026-11-20/ }));
    fireEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(deleteRuleUsageLedgerUpload).not.toHaveBeenCalled();
  });

  it("says a sealed day and an upload that is gone in words, and never as a success", async () => {
    for (const [status, text] of [[409, /This day is sealed/], [404, /no longer held for this policy/]] as const) {
      vi.mocked(deleteRuleUsageLedgerUpload).mockRejectedValue({ status, body: {} });
      const { unmount } = render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
      await open();
      fireEvent.click(screen.getByRole("button", { name: /Delete this upload of 2026-11-20/ }));
      const dialog316 = await screen.findByRole("dialog");
      await waitFor(() => expect(within(dialog316).getByRole("button", { name: "Delete upload" })).toBeEnabled());
      fireEvent.click(within(dialog316).getByRole("button", { name: "Delete upload" }));
      expect((await screen.findByRole("alert")).textContent).toMatch(text);
      expect(document.querySelector("[data-ledger-deleted]")).toBeNull();
      unmount();
    }
  });

  it("names the delete in the day overlap refusal", async () => {
    vi.mocked(uploadRuleUsageLedgerDay).mockResolvedValue(outcome("DAY_OVERLAP", { uploadId: undefined }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    fireEvent.change(await screen.findByLabelText("Daily CSV files"), { target: { files: [csvFile(CSV)] } });
    const button = screen.getByRole("button", { name: "Upload this day" });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    const alert = (await screen.findByText("DAY_OVERLAP")).closest("[data-ledger-outcome]")!;
    expect(alert.textContent).toContain("Delete the old upload first");
    expect(alert.textContent).toContain("or upload the union of the gateways");
  });
});

describe("Evidence readiness card", () => {
  it("says in one sentence what each count counts, why the rest does not count, the rules seen, the newest day and what a covered day is", async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const card = await screen.findByRole("region", { name: "Evidence readiness" });
    const headline = await within(card).findByText(/Of 1,240 rules in this policy/);
    expect(headline.textContent).toBe("Of 1,240 rules in this policy: 310 have 90 or more covered days, 420 are under observation, 380 have days on record but none counted, 90 have no log day yet, 40 cannot be tied to the ledger");
    const why = card.querySelector("[data-ledger-readiness-why]")!.textContent!;
    for (const part of ["200 (a gateway of the rule was not uploaded)", "100 (the rule does not log)", "30 (its log setting is unknown)", "20 (the rule changed that day)", "10 (too many rows could not be attributed)",
      "25 (no stable rule identity)", "15 (an identity shared by two rules)"]) expect(why).toContain(part);
    expect(why).not.toContain("ASA");
    expect(card.querySelector("[data-ledger-readiness-seen]")!.textContent).toBe("700 rules were seen in the uploaded logs at least once.");
    expect(card.querySelector("[data-ledger-readiness-newest]")!.textContent).toContain("2026-11-30");
    expect(card.querySelector("[data-ledger-readiness-note]")!.textContent).toBe("A covered day is a day on which every gateway of the rule was uploaded and the rule logs; 90 covered days are needed before a removal is proposed.");
    expect(vi.mocked(getRuleUsageLedgerReadiness)).toHaveBeenCalledWith("p1");
  });

  it("uses the singular for one rule and says so for a policy with no rule", async () => {
    vi.mocked(getRuleUsageLedgerReadiness).mockResolvedValue(readiness({ rulesInPolicy: 1, ready: 1, underObservation: 0, noCoveredDay: 0, noLedgerDays: 0, notKeyed: 0, rulesSeenInLogs: 1,
      noCoveredDayByLatestWord: { PARTIAL_GATEWAYS: 0, NOT_LOGGED: 0, LOG_UNKNOWN: 0, RULE_CHANGED: 0, LOG_COUNTER_MISMATCH: 0, DEGRADED: 0, COUNTER_COVERED: 0 }, notKeyedReasons: { NO_STABLE_KEY: 0, SHARED_KEY: 0, ASA_NOT_KEYED: 0 } }));
    const { unmount } = render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const card = await screen.findByRole("region", { name: "Evidence readiness" });
    expect((await within(card).findByText(/Of 1 rule in this policy/)).textContent).toContain("1 has 90 or more covered days, 0 are under observation");
    expect(card.querySelector("[data-ledger-readiness-why]")).toBeNull();
    expect(card.querySelector("[data-ledger-readiness-seen]")!.textContent).toBe("1 rule was seen in the uploaded logs at least once.");
    unmount();
    vi.mocked(getRuleUsageLedgerReadiness).mockResolvedValue(readiness({ rulesInPolicy: 0, ready: 0, underObservation: 0, noCoveredDay: 0, noLedgerDays: 0, notKeyed: 0, rulesSeenInLogs: 0, newestLedgerDay: null }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect(await screen.findByText("This policy has no rules.")).toBeTruthy();
    expect(screen.getByText(/No ledger day with a coverage word is on record/)).toBeTruthy();
  });

  it("prints the reason of an UNKNOWN answer in words, with no number and no covered-day sentence", async () => {
    const unknown: RuleUsageLedgerReadiness = { state: "UNKNOWN", reason: "LEDGER_UNREADABLE" };
    vi.mocked(getRuleUsageLedgerReadiness).mockResolvedValue(unknown);
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const card = await screen.findByRole("region", { name: "Evidence readiness" });
    const alert = await within(card).findByText(/ledger could not be read/);
    expect(alert.closest("[data-ledger-readiness-unknown]")!.getAttribute("data-ledger-readiness-unknown")).toBe("LEDGER_UNREADABLE");
    expect(card.textContent).toContain("UNKNOWN");
    expect(card.textContent).toContain("This is not the same as no evidence");
    expect(card.textContent).not.toMatch(/\d/);
    expect(card.querySelector("[data-ledger-readiness-headline]")).toBeNull();
    expect(card.querySelector("[data-ledger-readiness-note]")).toBeNull();
  });

  it("a failed request is a warning inside the card only: the rest of the ledger panel stays usable", async () => {
    vi.mocked(getRuleUsageLedgerReadiness).mockRejectedValue(Object.assign(new Error("boom"), { status: 500 }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const card = await screen.findByRole("region", { name: "Evidence readiness" });
    await waitFor(() => expect(card.querySelector("[data-ledger-readiness-failure]")).not.toBeNull());
    expect(card.querySelector("[data-ledger-readiness-headline]")).toBeNull();
    const region = screen.getByRole("region", { name: "Daily uploads" });
    expect(await within(region).findByText(/2 days held for this policy/)).toBeTruthy();
    expect(within(region).getByLabelText("Daily CSV files")).toBeTruthy();
    expect(region.querySelectorAll('[data-ledger-readiness-failure]').length).toBe(1);
  });
});

describe("Removed rules card", () => {
  const removedRule = (over: Partial<RuleUsageLedgerRemovedRule> = {}): RuleUsageLedgerRemovedRule => ({ label: "7 · RULE-SYNTH-OLD", removedOn: "2026-11-20", addedOn: "2026-10-01",
    lastSeenInLogs: "2026-11-10", daysSeen: 12, flowCount: 120_000, coveredDays: 30, keptUntil: "2027-12-25", identityFallback: false, ...over });
  const withRemoved = (removedRules: RuleUsageLedgerSummary["removedRules"]) => vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ removedRules }));
  const card = async () => {
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    return await screen.findByRole("region", { name: "Removed rules" });
  };
  beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date("2026-12-12T08:00:00Z")); });
  afterEach(() => { vi.useRealTimers(); });

  it("lists one row per removed rule with its removal day, last day seen, days, flows and the day its history is kept until", async () => {
    withRemoved({ rules: [removedRule(), removedRule({ label: "9 · RULE-SYNTH-TWO", removedOn: "2026-11-01", lastSeenInLogs: "2026-10-30", daysSeen: 1, flowCount: 1, keptUntil: "2027-12-06" })], notShown: 0, removalRetentionDays: 400 });
    const region = await card();
    const rows = region.querySelectorAll("[data-ledger-removed-rule]");
    expect(rows.length).toBe(2);
    expect(rows[0].textContent).toContain("7 · RULE-SYNTH-OLD");
    expect(rows[0].textContent).toContain("Removed 2026-11-20");
    expect(rows[0].textContent).toContain("Last seen in logs 2026-11-10");
    expect(rows[0].textContent).toContain("12 days");
    expect(rows[0].textContent).toContain("120,000");
    expect(rows[0].textContent).toContain("History kept until 2027-12-25");
    expect(rows[1].textContent).toContain("1 day");
    expect(region.querySelector("[data-ledger-removed-more]")).toBeNull();
    expect(region.textContent).not.toContain("Unnamed rule");
  });

  it("prints +N more when the list is capped", async () => {
    withRemoved({ rules: [removedRule()], notShown: 5, removalRetentionDays: 400 });
    const region = await card();
    expect(region.querySelector("[data-ledger-removed-more]")?.textContent).toContain("+5 more removed rules");
  });

  it("says Rule name not recorded for a rule with no label, never a guess or Unnamed rule", async () => {
    withRemoved({ rules: [removedRule({ label: null })], notShown: 0, removalRetentionDays: 400 });
    const region = await card();
    expect(region.querySelector("[data-ledger-removed-label]")?.textContent).toBe("Rule name not recorded");
    expect(region.textContent).not.toContain("Unnamed rule");
  });

  it("says Never seen in logs only when the ledger proves it, otherwise UNKNOWN, and never prints 0 for a count it does not hold", async () => {
    const unknown = removedRule({ label: "3 · RULE-SYNTH-UNKNOWN", lastSeenInLogs: null, daysSeen: null, flowCount: null, coveredDays: null, keptUntil: null });
    const never = removedRule({ label: "4 · RULE-SYNTH-NEVER", lastSeenInLogs: null, daysSeen: null, flowCount: null, coveredDays: 31 });
    withRemoved({ rules: [never, unknown], notShown: 0, removalRetentionDays: null });
    const region = await card();
    const [first, second] = Array.from(region.querySelectorAll("[data-ledger-removed-rule]"));
    expect(first.textContent).toContain("Never seen in logs (31 covered days before removal)");
    expect(second.textContent).toContain("Last seen in logs: UNKNOWN");
    expect(second.textContent).not.toContain("Never seen");
    expect(second.textContent).toContain("History kept until UNKNOWN");
    expect(second.textContent).not.toMatch(/\b0 days\b/);
    expect(removedRuleSeen(unknown)).toBe("Last seen in logs: UNKNOWN");
  });

  it("says in words that no rule was removed, only when the read succeeded", async () => {
    withRemoved({ rules: [], notShown: 0, removalRetentionDays: 400 });
    const region = await card();
    expect(region.querySelector("[data-ledger-removed-empty]")?.textContent).toBe(REMOVED_RULES_EMPTY);
    expect(region.querySelector("[data-ledger-removed-unreadable]")).toBeNull();
  });

  it("says an unreadable list in words and never draws it as an empty list", async () => {
    withRemoved({ unreadable: true });
    const region = await card();
    expect(region.querySelector("[data-ledger-removed-unreadable]")?.textContent).toContain(REMOVED_RULES_UNREADABLE);
    expect(region.querySelector("[data-ledger-removed-empty]")).toBeNull();
    expect(region.querySelector("[data-ledger-removed-rule]")).toBeNull();
    // The rest of the screen is unaffected.
    expect(await screen.findByText(/2 days held for this policy/)).toBeTruthy();
  });

  it("shows no card when an older service sends no removed rules at all", async () => {
    withRemoved(undefined);
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect(await screen.findByText(/2 days held for this policy/)).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Removed rules" })).toBeNull();
  });

  describe("CSV export", () => {
    const EXPORT = { name: "Export the removed rules as CSV" };

    it("offers the button only when a removed rule is listed", async () => {
      withRemoved({ rules: [removedRule()], notShown: 0, removalRetentionDays: 400 });
      const region = await card();
      expect(within(region).getByRole("button", EXPORT)).toBeTruthy();
      expect(downloadText).not.toHaveBeenCalled();
    });

    it("offers no file for an empty list or an unreadable read", async () => {
      withRemoved({ rules: [], notShown: 0, removalRetentionDays: 400 });
      const { unmount } = render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
      await screen.findByRole("region", { name: "Removed rules" });
      expect(screen.queryByRole("button", EXPORT)).toBeNull();
      unmount();
      withRemoved({ unreadable: true });
      render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
      await screen.findByRole("region", { name: "Removed rules" });
      expect(screen.queryByRole("button", EXPORT)).toBeNull();
      expect(downloadText).not.toHaveBeenCalled();
    });

    it("hands downloadText the policy id and the pinned UTC day in the file name, the list of the answer on screen, an unknown word and a +N more note", async () => {
      const unknown = removedRule({ label: "3 · RULE-SYNTH-UNKNOWN", lastSeenInLogs: null, daysSeen: null, flowCount: null, coveredDays: null, keptUntil: null });
      withRemoved({ rules: [removedRule(), unknown], notShown: 5, removalRetentionDays: 400 });
      const region = await card();
      fireEvent.click(within(region).getByRole("button", EXPORT));
      expect(downloadText).toHaveBeenCalledTimes(1);
      const [fileName, body] = vi.mocked(downloadText).mock.calls[0] as [string, string];
      expect(fileName).toBe("rule-usage-removed-rules-p1-2026-12-12.csv");
      const lines = body.split("\r\n").filter(Boolean);
      expect(lines[0]).toBe("Policy id,Rule,Removed from the policy,Last day seen in the logs,Days seen in the logs,Flows counted,History in the ledger");
      expect(lines[1]).toBe("p1,7 · RULE-SYNTH-OLD,2026-11-20,Last seen in logs 2026-11-10,12 days,\"120,000\",History kept until 2027-12-25");
      expect(lines[2]).toBe("p1,3 · RULE-SYNTH-UNKNOWN,2026-11-20,Last seen in logs: UNKNOWN,UNKNOWN,UNKNOWN,History kept until UNKNOWN");
      expect(lines[3]).toBe('p1,NOTE,"5 more removed rules, removed earlier than the rules in this answer",,,,');
    });
  });
});

describe("Held days CSV export", () => {
  const EXPORT = { name: "Export the held days as CSV" };
  afterEach(() => { vi.useRealTimers(); });

  it("offers the button only when a day is listed, and no file before a click", async () => {
    const { unmount } = render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect(await screen.findByRole("button", EXPORT)).toBeTruthy();
    expect(downloadText).not.toHaveBeenCalled();
    unmount();
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ days: [], daysHeld: 0 }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    expect(await screen.findByText(/No day is held for this policy yet/)).toBeTruthy();
    expect(screen.queryByRole("button", EXPORT)).toBeNull();
  });

  it("hands downloadText the policy id and the UTC day of the click in the file name, and the held days of the answer on screen", async () => {
    vi.mocked(getRuleUsageLedger).mockResolvedValue(summary({ moreDays: 3, daysHeld: 5 }));
    render(<RuleUsageLedgerPanel policy="p1" targets={targets} />);
    const button = await screen.findByRole("button", EXPORT);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-13T23:30:00Z"));
    fireEvent.click(button);
    expect(downloadText).toHaveBeenCalledTimes(1);
    const [fileName, body] = vi.mocked(downloadText).mock.calls[0] as [string, string];
    expect(fileName).toBe("rule-usage-days-p1-2026-12-13.csv");
    const lines = body.split("\r\n").filter(Boolean);
    expect(lines[0]).toBe('Policy id,Day,State of the day,Uploads of the day,Rows read,Rows attributed to a rule,Rows with no usable rule identity,Rows whose rule is not in this policy,Gateways covered,"Rows not used, by reason",Rule coverage');
    expect(lines[1]).toBe("p1,2026-11-20,Correctable,1,120,100,5,7,2,8 rows naming a gateway value with no confirmed alias,UNKNOWN");
    expect(lines[2]).toBe("p1,2026-11-19,Sealed (no longer correctable),1,120,100,5,7,2,none,UNKNOWN");
    expect(lines[3]).toBe('p1,NOTE,"3 more days are held, older than the days in this answer",,,,,,,,');
    expect(getRuleUsageLedger).toHaveBeenCalledTimes(1);
  });
});
