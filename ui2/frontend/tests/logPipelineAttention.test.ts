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
      newestIndexedAgeMinutes: 10, newestIndexedAt: "2026-12-09T08:50:00Z", passMinutes: 5, collection: null,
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

/** The collection section (design 7.4 and 9): the server's own count of runs refused for lack of artefact space. */
const OUTCOMES = ["COLLECTED", "STORAGE_REFUSED", "SOURCE_FAILED"];
const collection = (lowByOutcome: Record<string, number> = {}, sources: Array<{ source_key: unknown; low_space_runs: unknown }> = [], over: Record<string, unknown> = {}) => ({
  window_days: 7, runs: 40, devices: 9, not_collected_runs: 12, not_collected_devices: 6,
  by_outcome: OUTCOMES.map((outcome) => ({ outcome, runs: 10, devices: 3, low_space_runs: lowByOutcome[outcome] ?? 0, meaning: "synthetic" })),
  sources: sources.map((s) => ({ ...s, runs: 5, outcomes: {}, newest_run_at: null, newest_run_age_minutes: null })),
  sentence: "synthetic", counts: "synthetic", ...over,
});

describe("parseLogPipelineAttention collection section (rule 26)", () => {
  it("sums the low-space runs over the outcomes and keeps the source keys that hold one, in the server's order", () => {
    const p = parseLogPipelineAttention(body({ collection: collection({ STORAGE_REFUSED: 4, SOURCE_FAILED: 1 },
      [{ source_key: "cp_messages", low_space_runs: 3 }, { source_key: "cp_fwd_elg", low_space_runs: 0 }, { source_key: "pan_system", low_space_runs: 2 }]) }))!;
    expect(p.collection).toEqual({ windowDays: 7, lowSpaceRuns: 5, lowSpaceSources: ["cp_messages", "pan_system"] });
  });

  it("reads a real zero as zero runs", () => {
    expect(parseLogPipelineAttention(body({ collection: collection({}, [{ source_key: "cp_messages", low_space_runs: 0 }]) }))!.collection)
      .toEqual({ windowDays: 7, lowSpaceRuns: 0, lowSpaceSources: [] });
  });

  it("is null, never a zero, when the section is missing or null", () => {
    expect(parseLogPipelineAttention(body())!.collection).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: null }))!.collection).toBeNull();
  });

  it("is null when the server marks the section unreadable, and the rest of the answer still reads", () => {
    const p = parseLogPipelineAttention(body({ collection: { state: "UNKNOWN", sentence: "synthetic" } }))!;
    expect(p.collection).toBeNull();
    expect(p.state).toBe("INDEXING");
  });

  it("makes the whole answer unreadable for a mistyped section field", () => {
    expect(parseLogPipelineAttention(body({ collection: collection({}, [], { window_days: "7" }) }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: collection({}, [], { window_days: 0 }) }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: collection({}, [], { by_outcome: "x" }) }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: collection({}, [{ source_key: "cp_messages", low_space_runs: -1 }]) }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: collection({}, [{ source_key: 7, low_space_runs: 1 }]) }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: collection({}, [{ source_key: "has space; <b>", low_space_runs: 1 }]) }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: { ...collection(), by_outcome: [{ outcome: "X", low_space_runs: 1.5 }] } }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: { state: "OTHER" } }))).toBeNull();
    expect(parseLogPipelineAttention(body({ collection: [] }))).toBeNull();
  });

  it("still returns null for an unreadable body as a whole", () => {
    expect(parseLogPipelineAttention({ state: "UNKNOWN", collection: collection({ STORAGE_REFUSED: 2 }) })).toBeNull();
    expect(parseLogPipelineAttention(null)).toBeNull();
  });

  it("parses an OFF answer with a collection section", () => {
    const p = parseLogPipelineAttention({ ...body({ state: "OFF", enabled: false, collection: collection({ STORAGE_REFUSED: 6 }, [{ source_key: "cp_messages", low_space_runs: 6 }]) }),
      chunks: null, newest_indexed_at: null, newest_indexed_age_minutes: null })!;
    expect(p).toMatchObject({ state: "OFF", enabled: false, collection: { windowDays: 7, lowSpaceRuns: 6, lowSpaceSources: ["cp_messages"] } });
  });
});
