import { describe, expect, it } from "vitest";

import { FAULT_LIVENESS, LIVENESS_WORDS, RECEIVER_PROBLEMS, parseEventFeedAttention } from "../src/app-shell/Home/eventFeedAttention";

/** The parser of the Home event feed source (design note rule 23). Synthetic bodies only; no time is read from the clock. */
const source = (livenessState: string, ref = "SRC-1") => ({ sourceRef: ref, vendor: "CHECK_POINT", transport: "UDP", livenessState, livenessHealthy: livenessState === "CONNECTED" });
const receiver = (over: Record<string, unknown> = {}, configured: Record<string, unknown> = { transport: "UDP", port: 5514 }) => ({
  configured, effective: configured, listening: true, problem: "NONE", warnings: [], mayWrite: false, ...over,
});
const body = (over: Record<string, unknown> = {}) => ({
  masked: true, generatedAt: "2026-12-09T08:55:00Z", killSwitch: { globalEnabled: true }, sourceStatusAvailable: true, eventSourceConfigured: true,
  sources: [source("CONNECTED")], sourcesMore: 0, receiver: receiver(), ...over,
});

describe("parseEventFeedAttention (rule 23)", () => {
  it("reads a healthy configured feed", () => {
    expect(parseEventFeedAttention(body())).toEqual({
      inUse: true, receiverKnown: true, receiverFault: false, receiverNotListening: false, receiverProblem: null, statusReadable: true,
      totalSources: 1, faultySources: 0, notMeasurable: 0, unknownSources: 0, sourcesMore: 0, generatedAt: "2026-12-09T08:55:00Z",
    });
  });

  it("is not in use with nothing configured and nothing enrolled", () => {
    const p = parseEventFeedAttention(body({ sources: [], eventSourceConfigured: false, receiver: receiver({ listening: false, problem: "NOT_CONFIGURED" }, { transport: null, port: null }) }))!;
    expect(p.inUse).toBe(false);
    expect(p.receiverFault).toBe(false);
    expect(p.totalSources).toBe(0);
  });

  it("classifies every liveness word", () => {
    const counts = (word: string) => {
      const p = parseEventFeedAttention(body({ sources: [source(word)] }))!;
      return { total: p.totalSources, faulty: p.faultySources, passive: p.notMeasurable, unknown: p.unknownSources };
    };
    for (const w of ["DISCONNECTED", "HEARTBEAT_STALE", "DEGRADED"]) expect(counts(w), w).toEqual({ total: 1, faulty: 1, passive: 0, unknown: 0 });
    for (const w of ["CONNECTED", "HEARTBEAT_OK"]) expect(counts(w), w).toEqual({ total: 1, faulty: 0, passive: 0, unknown: 0 });
    expect(counts("PASSIVE_NO_HEARTBEAT")).toEqual({ total: 1, faulty: 0, passive: 1, unknown: 0 });
    expect(counts("UNKNOWN")).toEqual({ total: 1, faulty: 0, passive: 0, unknown: 1 });
    expect(counts("NOT_ENROLLED")).toEqual({ total: 0, faulty: 0, passive: 0, unknown: 0 });
    expect([...FAULT_LIVENESS].every((w) => (LIVENESS_WORDS as readonly string[]).includes(w))).toBe(true);
  });

  it("counts sources by their liveness over a mixed list", () => {
    const p = parseEventFeedAttention(body({ sources: [source("CONNECTED", "A"), source("DISCONNECTED", "B"), source("DEGRADED", "C"), source("PASSIVE_NO_HEARTBEAT", "D"), source("NOT_ENROLLED", "E")] }))!;
    expect(p).toMatchObject({ totalSources: 4, faultySources: 2, notMeasurable: 1, inUse: true });
  });

  it("keeps sourcesMore so the counts read as 'at least'", () => {
    expect(parseEventFeedAttention(body({ sourcesMore: 7 }))!.sourcesMore).toBe(7);
  });

  it("reads every receiver problem word", () => {
    for (const problem of RECEIVER_PROBLEMS) {
      const p = parseEventFeedAttention(body({ receiver: receiver({ problem }) }))!;
      expect(p, problem).not.toBeNull();
      expect(p.receiverProblem, problem).toBe(problem === "BIND_FAILED" || problem === "DEDUPE_KEY_MISSING" ? problem : null);
      expect(p.receiverFault, problem).toBe(problem === "BIND_FAILED" || problem === "DEDUPE_KEY_MISSING");
    }
  });

  it("is a receiver fault when configured and not listening, and not when nothing is configured", () => {
    expect(parseEventFeedAttention(body({ receiver: receiver({ listening: false }) }))).toMatchObject({ receiverFault: true, receiverNotListening: true, receiverProblem: null });
    expect(parseEventFeedAttention(body({ receiver: receiver({ listening: false, problem: "BIND_FAILED" }) }))).toMatchObject({ receiverFault: true, receiverNotListening: true, receiverProblem: "BIND_FAILED" });
    expect(parseEventFeedAttention(body({ sources: [], receiver: receiver({ listening: false }, { transport: null, port: null }) }))).toMatchObject({ receiverFault: false, inUse: false });
  });

  it("reads a missing or null receiver as unknown, never as not listening", () => {
    for (const r of [undefined, null]) {
      const p = parseEventFeedAttention(body({ receiver: r }))!;
      expect(p).toMatchObject({ receiverKnown: false, receiverFault: false, receiverNotListening: false });
    }
  });

  it("says nothing about sources when the server could not read them", () => {
    const p = parseEventFeedAttention(body({ sourceStatusAvailable: false, sources: [source("DISCONNECTED")], sourcesMore: 3 }))!;
    expect(p).toMatchObject({ statusReadable: false, totalSources: 0, faultySources: 0, sourcesMore: 0 });
  });

  it("is unreadable (null) for an unknown word or a missing or mistyped field", () => {
    expect(parseEventFeedAttention(null)).toBeNull();
    expect(parseEventFeedAttention([])).toBeNull();
    expect(parseEventFeedAttention("ok")).toBeNull();
    expect(parseEventFeedAttention(body({ sources: [source("ALIVE")] }))).toBeNull();
    expect(parseEventFeedAttention(body({ sources: [{ sourceRef: "SRC-1" }] }))).toBeNull();
    expect(parseEventFeedAttention(body({ sources: ["x"] }))).toBeNull();
    expect(parseEventFeedAttention(body({ receiver: receiver({ problem: "SOMETHING_NEW" }) }))).toBeNull();
    expect(parseEventFeedAttention(body({ receiver: receiver({ listening: "yes" }) }))).toBeNull();
    expect(parseEventFeedAttention(body({ receiver: receiver({}, { transport: "SCTP", port: 5514 }) }))).toBeNull();
    expect(parseEventFeedAttention(body({ receiver: receiver({}, { transport: "UDP", port: "5514" }) }))).toBeNull();
    for (const key of ["sourceStatusAvailable", "sources", "sourcesMore"]) {
      const b = body() as Record<string, unknown>;
      delete b[key];
      expect(parseEventFeedAttention(b), key).toBeNull();
    }
    expect(parseEventFeedAttention(body({ sourcesMore: -1 }))).toBeNull();
    expect(parseEventFeedAttention(body({ sourceStatusAvailable: "true" }))).toBeNull();
  });

  it("ignores an unreadable generation time without failing", () => {
    expect(parseEventFeedAttention(body({ generatedAt: "not a time" }))!.generatedAt).toBeNull();
  });
});
