import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ChangeFeedEvent, ChangeFeedPage } from "../src/auth/adminApi";
import { sourceLabel } from "../src/product-modules/policy/ChangeFeedPanel";
import { EXPORT_INCOMPLETE_REASON, buildChangeFeedCsv, changeFeedCsvFileName, collectChangeFeedExport } from "../src/product-modules/policy/changeFeedCsv";

/** Fixture instants are built from a pinned clock, never from the real one. */
const PINNED = "2026-11-30T12:00:00.000Z";
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(PINNED)); });
afterEach(() => { vi.useRealTimers(); });
const ago = (hours: number) => new Date(Date.now() - hours * 3600_000).toISOString();

const MARKER = "DIFF-MARKER-should-never-be-exported";
const base = (over: Partial<ChangeFeedEvent> = {}): ChangeFeedEvent => ({
  key: "k1", kind: "USER", source: "policy_rule_history", time: ago(2), time_basis: "UTC", device_time: null, vendor: "check_point", device_id: "d1",
  device_name: "FW-TANGO-04", actor: "USR-0123456789", what: "modified rule 7 · RULE-BRAVO-02", detail: "time observed at collection", tone: "NEUTRAL",
  diff: [{ op: "+", text: MARKER }], links: { device: null, policy_id: null, rule_id: null, job_id: null, job_type: null },
  actor_state: "VENDOR_STAMPED", actor_reason: null, changed_at: ago(3), changed_at_basis: "VENDOR_STAMP", observed_at: ago(2), targets: ["FW-TANGO-04", "FW-TANGO-05"],
  batch: { key: "batch:p1:x", kind: "COLLECTION", policy_id: "p1", observed_at: ago(2) }, ...over,
});
/** A small CSV reader for the tests (RFC 4180 quoting, CRLF). */
function parse(csv: string): string[][] {
  const rows: string[][] = []; let row: string[] = []; let cell = ""; let quoted = false;
  for (let i = 0; i < csv.length; i += 1) {
    const ch = csv[i];
    if (quoted) { if (ch === '"' && csv[i + 1] === '"') { cell += '"'; i += 1; } else if (ch === '"') quoted = false; else cell += ch; }
    else if (ch === '"') quoted = true;
    else if (ch === ",") { row.push(cell); cell = ""; }
    else if (ch === "\r") { /* the \n closes the row */ }
    else if (ch === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; }
    else cell += ch;
  }
  return rows;
}
const envelope = { rangeFrom: "2026-11-29T09:00:00Z", rangeTo: "2026-11-30T09:00:00Z", masked: true };

describe("buildChangeFeedCsv", () => {
  it("writes the header in the fixed order", () => {
    const [header] = parse(buildChangeFeedCsv([], envelope));
    expect(header).toEqual(["Time (ordering instant)", "Time basis", "Device clock text", "Kind", "Source", "Vendor", "Device", "Actor", "Actor state", "Actor reason",
      "What", "Detail", "Changed at", "Changed at basis", "Observed at", "Targets", "Batch", "Range from", "Range to", "Masked session"]);
  });
  it("keeps a UTC event and a device-clock event apart, with the device text verbatim", () => {
    const device = base({ key: "k2", kind: "USER", source: "pan_config", time: "2026-11-29T23:14:09Z", time_basis: "DEVICE_LOCAL", device_time: "2026/11/30 02:14:09", device_name: "FW-JULIET-06" });
    const rows = parse(buildChangeFeedCsv([base(), device], envelope));
    expect(rows).toHaveLength(3);
    expect(rows[1].slice(0, 7)).toEqual([base().time, "UTC", "UNKNOWN", "User", "Policy rule history", "check_point", "FW-TANGO-04"]);
    expect(rows[2].slice(0, 7)).toEqual(["2026-11-29T23:14:09Z", "DEVICE_LOCAL", "2026/11/30 02:14:09", "User", "Palo Alto config log", "check_point", "FW-JULIET-06"]);
    expect(rows[1][15]).toBe("FW-TANGO-04 | FW-TANGO-05");
    expect(rows[1].slice(17)).toEqual(["2026-11-29T09:00:00Z", "2026-11-30T09:00:00Z", "YES"]);
    expect(rows[2].slice(17)).toEqual(rows[1].slice(17));
  });
  it("writes UNKNOWN for a missing value and keeps an unattributed actor's state word", () => {
    const unattributed = base({ actor: null, detail: null, actor_state: "UNSUPPORTED", actor_reason: "VENDOR_RECORDS_NO_RULE_AUTHOR", device_name: null, vendor: null, targets: undefined, batch: null, changed_at: null });
    const [, row] = parse(buildChangeFeedCsv([unattributed], envelope));
    expect(row[7]).toBe("UNKNOWN");
    expect(row[8]).toBe("UNSUPPORTED");
    expect(row[9]).toBe("VENDOR_RECORDS_NO_RULE_AUTHOR");
    expect(row[11]).toBe("UNKNOWN");
    expect([row[5], row[6], row[12], row[15], row[16]]).toEqual(["UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN"]);
    expect(row.every((c) => c !== "")).toBe(true);
    expect(parse(buildChangeFeedCsv([unattributed], { ...envelope, masked: null }))[1][19]).toBe("UNKNOWN");
  });
  it("neutralises a cell that starts like a formula", () => {
    for (const lead of ["=", "+", "-", "@"]) {
      const csv = buildChangeFeedCsv([base({ what: `${lead}cmd rule` })], envelope);
      expect(parse(csv)[1][10]).toBe(`'${lead}cmd rule`);
    }
  });
  it("never writes a diff line", () => {
    const csv = buildChangeFeedCsv([base(), base({ key: "k3", source: "device_configuration", diff: [{ op: "-", text: MARKER }, { op: " ", text: MARKER }] })], envelope);
    expect(csv).not.toContain(MARKER);
  });
  it("ends with a COVERAGE row per source that is not read and an INCOMPLETE row when truncated", () => {
    const coverage = [
      { source: "policy_rule_history", kind: "USER" as const, state: "OK", note: "", events: 1 },
      { source: "pan_config", kind: "USER" as const, state: "PARTIAL", note: "", events: 1 },
      { source: "jobs", kind: "NEXUS_JOB" as const, state: "UNAVAILABLE", note: "", events: 0 },
    ];
    const rows = parse(buildChangeFeedCsv([base()], { ...envelope, coverage, incompleteReason: EXPORT_INCOMPLETE_REASON }));
    expect(rows).toHaveLength(5);
    expect(rows[2][0]).toBe("COVERAGE: Palo Alto config log Partial");
    expect(rows[3][0]).toBe(`COVERAGE: ${sourceLabel("jobs")} UNKNOWN`);
    expect(rows[4][0]).toBe("INCOMPLETE: first 2,000 events of the range; narrow the range or the filters");
    expect(rows[4].slice(17)).toEqual(["2026-11-29T09:00:00Z", "2026-11-30T09:00:00Z", "YES"]);
    expect(rows.every((r) => r.length === rows[0].length)).toBe(true);
    const clean = parse(buildChangeFeedCsv([base()], { ...envelope, coverage: [coverage[0]] }));
    expect(clean).toHaveLength(2);
  });
});

describe("changeFeedCsvFileName", () => {
  it("is built from the UTC dates of the range the answer carries", () => {
    expect(changeFeedCsvFileName({ rangeFrom: "2026-11-29T23:30:00Z", rangeTo: "2026-11-30T09:00:00Z" })).toBe("change-feed-2026-11-29-to-2026-11-30.csv");
  });
  it("says so when the answer carries no range", () => {
    expect(changeFeedCsvFileName({ rangeFrom: null, rangeTo: null })).toBe("change-feed-range-unknown.csv");
    expect(changeFeedCsvFileName({ rangeFrom: "2026-11-29T00:00:00Z", rangeTo: null })).toBe("change-feed-range-unknown.csv");
    expect(changeFeedCsvFileName({ rangeFrom: "not a date", rangeTo: "2026-11-30T00:00:00Z" })).toBe("change-feed-range-unknown.csv");
  });
});

describe("collectChangeFeedExport", () => {
  const pageOf = (n: number, next: string): ChangeFeedPage => ({
    events: Array.from({ length: n }, (_, i) => base({ key: `e${next}${i}` })), next_cursor: next, range_start: "2026-11-29T09:00:00Z", range_end: "2026-11-30T09:00:00Z",
    kinds: ["USER"], vendor: null, device_id: null, masked: true, ordering_note: "", coverage: [],
  });
  it("follows next_cursor with limit 200 and reports a cursor still open at the cap", async () => {
    const fetchPage = vi.fn(async (q: { cursor?: string }) => pageOf(2, `c${(q.cursor ?? "").length + 1}`.padEnd(2 + (q.cursor ?? "").length, "x")));
    const result = await collectChangeFeedExport(fetchPage, { from: "2026-11-29T09:00:00Z" });
    expect(fetchPage).toHaveBeenCalledTimes(10);
    expect(fetchPage.mock.calls.every(([q]) => (q as { limit?: number }).limit === 200)).toBe(true);
    expect(result.events).toHaveLength(20);
    expect(result.envelope.incompleteReason).toBe(EXPORT_INCOMPLETE_REASON);
  });
});
