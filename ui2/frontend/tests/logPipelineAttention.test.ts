import { describe, expect, it } from "vitest";

import { FAULT_STATUSES, NON_FAULT_STATUSES, parseLogPipelineAttention } from "../src/app-shell/Home/logPipelineAttention";

/** The parser of the Home log pipeline source (design note rule 21). Synthetic bodies only. */
const statuses = (counts: Record<string, number> = {}) =>
  [...FAULT_STATUSES, ...NON_FAULT_STATUSES].map((status) => ({ status, chunks: counts[status] ?? 0, meaning: "synthetic" }));
const body = (over: Record<string, unknown> = {}, counts: Record<string, number> = {}, chunks: Record<string, unknown> = {}) => ({
  marker_list_version: "v1", masking_rule_set: "r1", pass_chunks: 50, pass_minutes: 5, enabled: true, shadow: false, shadow_until: null,
  state: "INDEXING", headline: "synthetic",
  chunks: { stored: 100, indexed: 80, pending: 20, not_indexed: 0, statuses: statuses(counts), ...chunks },
  newest_indexed_at: "2026-12-09T08:50:00Z", newest_indexed_age_minutes: 10, ...over,
});

describe("parseLogPipelineAttention (rule 21)", () => {
  it("reads a complete body", () => {
    expect(parseLogPipelineAttention(body())).toEqual({
      state: "INDEXING", enabled: true, shadow: false, faultChunks: 0, faultStatuses: [], nonFaultChunks: 0, pending: 20,
      newestIndexedAgeMinutes: 10, newestIndexedAt: "2026-12-09T08:50:00Z", passMinutes: 5,
    });
  });

  it("sums the five fault statuses and names each that holds a chunk", () => {
    const p = parseLogPipelineAttention(body({ state: "COMPLETE" }, { MASKING_UNAVAILABLE: 1, UNREADABLE: 2, STORE_UNAVAILABLE: 3, LINE_TOO_LONG: 4, LINE_COUNT_MISMATCH: 5 }))!;
    expect(p.faultChunks).toBe(15);
    expect(p.faultStatuses.map((s) => s.status)).toEqual(["MASKING_UNAVAILABLE", "UNREADABLE", "STORE_UNAVAILABLE", "LINE_TOO_LONG", "LINE_COUNT_MISMATCH"]);
  });

  it("never counts UNSUPPORTED, PRUNED or NOT_APPLICABLE as faults", () => {
    const p = parseLogPipelineAttention(body({}, { UNSUPPORTED: 4, PRUNED: 2, NOT_APPLICABLE: 1 }, { not_indexed: 7 }))!;
    expect(p.faultChunks).toBe(0);
    expect(p.faultStatuses).toEqual([]);
    expect(p.nonFaultChunks).toBe(7);
  });

  it("reads OFF with no chunks and no cadence", () => {
    const p = parseLogPipelineAttention({ ...body({ state: "OFF", enabled: false }), chunks: null, newest_indexed_at: null, newest_indexed_age_minutes: null })!;
    expect(p).toMatchObject({ state: "OFF", enabled: false, faultChunks: 0, passMinutes: null });
  });

  it("reads NO_CHUNKS", () => {
    const p = parseLogPipelineAttention(body({ state: "NO_CHUNKS", newest_indexed_age_minutes: null, newest_indexed_at: null }, {}, { stored: 0, indexed: 0, pending: 0 }))!;
    expect(p.state).toBe("NO_CHUNKS");
    expect(p.newestIndexedAgeMinutes).toBeNull();
    expect(p.newestIndexedAt).toBeNull();
  });

  it("keeps a missing newest-indexed time as null without failing, and ignores an unreadable one", () => {
    expect(parseLogPipelineAttention(body({ newest_indexed_at: "not a time" }))?.newestIndexedAt).toBeNull();
    expect(parseLogPipelineAttention(body({ newest_indexed_at: undefined }))?.newestIndexedAt).toBeNull();
  });

  it("is unreadable (null), never a zero, when a field is missing or mistyped", () => {
    expect(parseLogPipelineAttention(null)).toBeNull();
    expect(parseLogPipelineAttention([])).toBeNull();
    expect(parseLogPipelineAttention("INDEXING")).toBeNull();
    for (const key of ["enabled", "shadow", "pass_minutes", "chunks", "newest_indexed_age_minutes"]) {
      const b = body() as Record<string, unknown>;
      delete b[key];
      expect(parseLogPipelineAttention(b), key).toBeNull();
    }
    for (const field of ["stored", "indexed", "pending", "not_indexed", "statuses"]) {
      const chunks = { ...body().chunks } as Record<string, unknown>;
      delete chunks[field];
      expect(parseLogPipelineAttention(body({ chunks })), field).toBeNull();
    }
    expect(parseLogPipelineAttention(body({}, {}, { pending: "20" }))).toBeNull();
    expect(parseLogPipelineAttention(body({}, {}, { pending: -1 }))).toBeNull();
    expect(parseLogPipelineAttention(body({ pass_minutes: 0 }))).toBeNull();
    expect(parseLogPipelineAttention(body({ newest_indexed_age_minutes: -3 }))).toBeNull();
    expect(parseLogPipelineAttention(body({ enabled: false }))).toBeNull();
    expect(parseLogPipelineAttention(body({ state: "OFF", enabled: true }))).toBeNull();
  });

  it("is unreadable for the server's own UNKNOWN state and for a state word outside the closed list", () => {
    expect(parseLogPipelineAttention({ ...body({ state: "UNKNOWN", enabled: null, shadow: null }), chunks: null })).toBeNull();
    expect(parseLogPipelineAttention(body({ state: "HEALTHY" }))).toBeNull();
    expect(parseLogPipelineAttention(body({ state: undefined }))).toBeNull();
  });

  it("is unreadable for a status word it cannot classify, or a status listed twice", () => {
    const unknownWord = { ...body().chunks, statuses: [...statuses(), { status: "SOMETHING_NEW", chunks: 1, meaning: "x" }] };
    expect(parseLogPipelineAttention(body({ chunks: unknownWord }))).toBeNull();
    const twice = { ...body().chunks, statuses: [...statuses(), { status: "UNREADABLE", chunks: 1, meaning: "x" }] };
    expect(parseLogPipelineAttention(body({ chunks: twice }))).toBeNull();
    const noCount = { ...body().chunks, statuses: [{ status: "UNREADABLE", meaning: "x" }] };
    expect(parseLogPipelineAttention(body({ chunks: noCount }))).toBeNull();
  });
});
