import { getEventTriggerStatus } from "../../auth/adminApi";

/**
 * The Home attention source added for design note rule 23 (docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md section 3):
 * whether the policy-change event feed is delivering (`GET /api/v2/event-trigger/status`, the read the Operations > Event trigger
 * screen makes; design docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md sections 7.1 and 7.2).
 * This file types only the fields the row uses and checks them at runtime: a body that lacks one, or that carries a word outside
 * the closed lists, is unreadable (an UNKNOWN row on Home), never a zero and never "nothing wrong". The silence thresholds are the
 * server's (`livenessState`); the browser decides nothing from a timestamp. The summary carries counts and fixed words only: never
 * a source name, reference or address.
 */

/** The liveness words of an event source (design 7.1), plus the server's own UNKNOWN. */
export const LIVENESS_WORDS = ["CONNECTED", "HEARTBEAT_OK", "DISCONNECTED", "HEARTBEAT_STALE", "PASSIVE_NO_HEARTBEAT", "DEGRADED", "NOT_ENROLLED", "UNKNOWN"] as const;
/** Sources that are not delivering although they are enrolled. */
export const FAULT_LIVENESS = ["DISCONNECTED", "HEARTBEAT_STALE", "DEGRADED"] as const;
/** The words of the receiver's `problem` field. */
export const RECEIVER_PROBLEMS = ["NONE", "NOT_CONFIGURED", "BIND_FAILED", "DEDUPE_KEY_MISSING"] as const;
/** The receiver problems that are a fault of a configured receiver. */
export const RECEIVER_FAULT_PROBLEMS = ["BIND_FAILED", "DEDUPE_KEY_MISSING"] as const;

export interface EventFeedAttention {
  /** A receiver with a configured transport and port, or at least one enrolled source: the feature is in use. */
  readonly inUse: boolean;
  /** False when the answer carries no receiver (an older server, or the server could not read it): UNKNOWN, never "not listening". */
  readonly receiverKnown: boolean;
  /** The receiver is configured but not listening, or reports a bind or dedupe-key problem. */
  readonly receiverFault: boolean;
  /** The receiver is configured and not listening. */
  readonly receiverNotListening: boolean;
  /** The receiver's problem word when it is a fault word, else null. */
  readonly receiverProblem: (typeof RECEIVER_FAULT_PROBLEMS)[number] | null;
  /** False when the server could not read the event source status: no claim about the enrolled sources. */
  readonly statusReadable: boolean;
  /** Enrolled sources (every listed source except NOT_ENROLLED); a lower bound while {@link sourcesMore} is above 0. */
  readonly totalSources: number;
  /** Enrolled sources whose liveness is DISCONNECTED, HEARTBEAT_STALE or DEGRADED; a lower bound while {@link sourcesMore} is above 0. */
  readonly faultySources: number;
  /** Enrolled sources reported PASSIVE_NO_HEARTBEAT: "liveness not measurable", never a fault. */
  readonly notMeasurable: number;
  /** Enrolled sources whose liveness the server itself calls UNKNOWN. */
  readonly unknownSources: number;
  /** Sources the answer did not list (the server's cap): the counts above are then "at least". */
  readonly sourcesMore: number;
  /** When the server built the answer, if it says so readably (the age of the evidence). */
  readonly generatedAt: string | null;
}

const isCount = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 0;
const record = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const inList = (list: readonly string[], v: unknown): v is string => typeof v === "string" && list.includes(v);

/**
 * The summary of a status answer, or null when the body is not a readable status answer (a missing or mistyped field, a
 * liveness or problem word outside the closed lists): the source then reads as failed.
 */
export function parseEventFeedAttention(body: unknown): EventFeedAttention | null {
  if (!record(body)) return null;
  if (typeof body.sourceStatusAvailable !== "boolean" || !Array.isArray(body.sources) || !isCount(body.sourcesMore)) return null;
  let totalSources = 0, faultySources = 0, notMeasurable = 0, unknownSources = 0;
  for (const raw of body.sources) {
    if (!record(raw) || !inList(LIVENESS_WORDS, raw.livenessState)) return null;
    if (raw.livenessState === "NOT_ENROLLED") continue;
    totalSources += 1;
    if (inList(FAULT_LIVENESS, raw.livenessState)) faultySources += 1;
    else if (raw.livenessState === "PASSIVE_NO_HEARTBEAT") notMeasurable += 1;
    else if (raw.livenessState === "UNKNOWN") unknownSources += 1;
  }
  let receiverKnown = false, receiverFault = false, receiverNotListening = false, receiverConfigured = false;
  let receiverProblem: EventFeedAttention["receiverProblem"] = null;
  const receiver = body.receiver;
  if (receiver !== undefined && receiver !== null) {
    if (!record(receiver) || !record(receiver.configured) || typeof receiver.listening !== "boolean" || !inList(RECEIVER_PROBLEMS, receiver.problem)) return null;
    const { transport, port } = receiver.configured;
    if (transport !== null && transport !== undefined && transport !== "UDP" && transport !== "TCP") return null;
    if (port !== null && port !== undefined && !isCount(port)) return null;
    receiverKnown = true;
    receiverConfigured = (transport === "UDP" || transport === "TCP") && port !== null && port !== undefined;
    receiverNotListening = receiverConfigured && !receiver.listening;
    if (inList(RECEIVER_FAULT_PROBLEMS, receiver.problem)) receiverProblem = receiver.problem as (typeof RECEIVER_FAULT_PROBLEMS)[number];
    receiverFault = receiverNotListening || receiverProblem !== null;
  }
  const generatedAt = typeof body.generatedAt === "string" && !Number.isNaN(new Date(body.generatedAt).getTime()) ? body.generatedAt : null;
  return {
    inUse: receiverConfigured || receiverProblem !== null || totalSources > 0, receiverKnown, receiverFault, receiverNotListening, receiverProblem,
    statusReadable: body.sourceStatusAvailable, totalSources: body.sourceStatusAvailable ? totalSources : 0,
    faultySources: body.sourceStatusAvailable ? faultySources : 0, notMeasurable: body.sourceStatusAvailable ? notMeasurable : 0,
    unknownSources: body.sourceStatusAvailable ? unknownSources : 0, sourcesMore: body.sourceStatusAvailable ? body.sourcesMore : 0, generatedAt,
  };
}

/** The read, as the Home screen issues it (only for a session entitled to Operations; the route is guarded by the system log read action). */
export const readEventFeedForOverview = (): Promise<unknown> => getEventTriggerStatus();
