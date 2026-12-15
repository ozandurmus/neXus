import { getLogPipelineStatus } from "../../auth/adminApi";

/**
 * The Home attention source added for design note rule 21 (docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md section 3):
 * how far the log detection indexer is and which chunks it could not read (`GET /api/v2/log-findings/pipeline`, the read the
 * Administration > Log detection pipeline panel makes; design docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.4).
 * This file types only the fields the row uses and checks them at runtime: a body that lacks one, or that carries a word outside
 * the closed lists, is unreadable (an UNKNOWN row on Home), never a zero and never "nothing wrong".
 */

/** The states the server answers with, minus UNKNOWN, which is the server saying it could not read the index (a parse failure here). */
export type LogPipelineReadState = "OFF" | "INDEXING" | "COMPLETE" | "NO_CHUNKS";

/** Statuses that are a fault of the engine: the chunk was not read (the first three are tried again after 15 minutes). */
export const FAULT_STATUSES = ["MASKING_UNAVAILABLE", "UNREADABLE", "STORE_UNAVAILABLE", "LINE_TOO_LONG", "LINE_COUNT_MISMATCH"] as const;
/** Statuses that are not a fault of the engine: the source is not analysed in this phase, the chunk is gone, or the device has no such log. */
export const NON_FAULT_STATUSES = ["UNSUPPORTED", "PRUNED", "NOT_APPLICABLE"] as const;
const ALL_STATUSES: readonly string[] = [...FAULT_STATUSES, ...NON_FAULT_STATUSES];
const STATES: readonly string[] = ["OFF", "INDEXING", "COMPLETE", "NO_CHUNKS"];

/**
 * What the `collection` section of the answer says about runs refused for lack of artefact space (design 7.4 and 9): the server's own
 * count of runs whose reason is the closed word ARTEFACT_VOLUME_LOW_SPACE over the last `windowDays` days, and the source keys that
 * hold such a run. Runs, never devices: the section's per-device count includes other reasons.
 */
export interface LogPipelineCollectionSummary {
  readonly windowDays: number;
  readonly lowSpaceRuns: number;
  readonly lowSpaceSources: readonly string[];
}

export interface LogPipelineAttention {
  readonly state: LogPipelineReadState;
  readonly enabled: boolean;
  /** In shadow the row still shows: a blind engine is what the shadow review must know. Null only while detection is off. */
  readonly shadow: boolean | null;
  /** Chunks in a fault status (the sum of {@link FAULT_STATUSES}); 0 while detection is off (no chunk is read then). */
  readonly faultChunks: number;
  /** The fault statuses that hold at least one chunk, in the server's closed order. */
  readonly faultStatuses: ReadonlyArray<{ readonly status: string; readonly chunks: number }>;
  /** Chunks in a status that is not a fault of the engine; named in the source note, never counted as faults. */
  readonly nonFaultChunks: number;
  readonly pending: number;
  /** Minutes since the newest indexed chunk was indexed (the age of the evidence); null when no chunk is indexed. */
  readonly newestIndexedAgeMinutes: number | null;
  /** The newest indexed chunk's time, when the answer carries a readable one. */
  readonly newestIndexedAt: string | null;
  /** The server's own pass cadence in minutes; null while detection is off. */
  readonly passMinutes: number | null;
  /** Null when the answer has no collection section or the server marks it unreadable: never a zero. Present in every state, OFF included. */
  readonly collection: LogPipelineCollectionSummary | null;
}

const isCount = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 0;

/** A source key is a short closed word of the server (`cp_messages`); anything else is not shown and makes the answer unreadable. */
const SOURCE_KEY = /^[A-Za-z0-9_.-]{1,64}$/;

/**
 * The collection section: null when it is absent or the server says it could not read the run records (state UNKNOWN);
 * `undefined` when it is present but mistyped (the whole answer is then unreadable).
 */
function parseCollection(raw: unknown): LogPipelineCollectionSummary | null | undefined {
  if (raw === undefined || raw === null) return null;
  const c = raw as Record<string, unknown>;
  if (typeof c !== "object" || Array.isArray(c)) return undefined;
  if (c.state === "UNKNOWN") return null;
  if (c.state !== undefined) return undefined;
  if (typeof c.window_days !== "number" || !Number.isInteger(c.window_days) || c.window_days <= 0 || !Array.isArray(c.by_outcome) || !Array.isArray(c.sources)) return undefined;
  let lowSpaceRuns = 0;
  for (const o of c.by_outcome) {
    const r = o as { low_space_runs?: unknown } | null;
    if (!r || typeof r !== "object" || !isCount(r.low_space_runs)) return undefined;
    lowSpaceRuns += r.low_space_runs;
  }
  const lowSpaceSources: string[] = [];
  for (const raw of c.sources) {
    const s = raw as { source_key?: unknown; low_space_runs?: unknown } | null;
    if (!s || typeof s !== "object" || typeof s.source_key !== "string" || !SOURCE_KEY.test(s.source_key) || !isCount(s.low_space_runs)) return undefined;
    if (s.low_space_runs > 0 && !lowSpaceSources.includes(s.source_key)) lowSpaceSources.push(s.source_key);
  }
  return { windowDays: c.window_days, lowSpaceRuns, lowSpaceSources };
}

/**
 * The summary of a pipeline answer, or null when the body is not a readable pipeline answer (state UNKNOWN, a missing or
 * mistyped field, a state or status word outside the closed lists): the source then reads as failed.
 */
export function parseLogPipelineAttention(body: unknown): LogPipelineAttention | null {
  const b = body as Record<string, unknown> | null | undefined;
  if (!b || typeof b !== "object" || Array.isArray(b)) return null;
  const state = b.state;
  if (typeof state !== "string" || !STATES.includes(state)) return null;
  const collection = parseCollection(b.collection);
  if (collection === undefined) return null;
  if (state === "OFF") {
    if (b.enabled !== false) return null;
    return { state, enabled: false, shadow: null, faultChunks: 0, faultStatuses: [], nonFaultChunks: 0, pending: 0, newestIndexedAgeMinutes: null, newestIndexedAt: null, passMinutes: null, collection };
  }
  if (b.enabled !== true || typeof b.shadow !== "boolean") return null;
  if (typeof b.pass_minutes !== "number" || !Number.isFinite(b.pass_minutes) || b.pass_minutes <= 0) return null;
  const c = b.chunks as Record<string, unknown> | null | undefined;
  if (!c || typeof c !== "object" || Array.isArray(c) || !isCount(c.stored) || !isCount(c.indexed) || !isCount(c.pending) || !isCount(c.not_indexed) || !Array.isArray(c.statuses)) return null;
  const counts = new Map<string, number>();
  for (const raw of c.statuses) {
    const s = raw as { status?: unknown; chunks?: unknown } | null;
    // A status word outside the closed list could be a fault this build does not know: unreadable, never "not a fault".
    if (!s || typeof s !== "object" || typeof s.status !== "string" || !ALL_STATUSES.includes(s.status) || !isCount(s.chunks) || counts.has(s.status)) return null;
    counts.set(s.status, s.chunks);
  }
  const age = b.newest_indexed_age_minutes;
  if (age !== null && !(typeof age === "number" && Number.isFinite(age) && age >= 0)) return null;
  const at = typeof b.newest_indexed_at === "string" && !Number.isNaN(new Date(b.newest_indexed_at).getTime()) ? b.newest_indexed_at : null;
  const faultStatuses = FAULT_STATUSES.flatMap((status) => ((counts.get(status) ?? 0) > 0 ? [{ status, chunks: counts.get(status)! }] : []));
  return {
    state: state as LogPipelineReadState, enabled: true, shadow: b.shadow,
    faultChunks: faultStatuses.reduce((n, s) => n + s.chunks, 0), faultStatuses,
    nonFaultChunks: NON_FAULT_STATUSES.reduce((n, s) => n + (counts.get(s) ?? 0), 0),
    pending: c.pending, newestIndexedAgeMinutes: age, newestIndexedAt: age === null ? null : at, passMinutes: b.pass_minutes, collection,
  };
}

/** The read, as the Home screen issues it (only for a session entitled to the owning module). */
export const readLogPipelineForOverview = (): Promise<unknown> => getLogPipelineStatus();
