import { describe, expect, it } from "vitest";

import type { LogPipelineStatus } from "../src/auth/adminApi";
import {
  COLLECTION_OK_OUTCOMES,
  STATE_WORDS,
  UNKNOWN_WORD,
  collectionKnown,
  countOf,
  findingsMeaning,
  lowSpaceSeenWord,
  newestChunkWord,
  newestRunWord,
  outcomeTone,
  severityLine,
  shareWord,
  sourceOutcomes,
  stateTone,
  statusRowTone,
  unparsedCell,
} from "../src/app-shell/admin/settings/logPipelineWords";

/** The words of the pipeline panel: every count says what it counts, UNKNOWN is never 0, nothing says healthy. Synthetic. */
const base: LogPipelineStatus = {
  marker_list_version: "markers-p1-2", masking_rule_set: "logmask-v8", pass_chunks: 40, pass_minutes: 5, enabled: true, shadow: true,
  shadow_until: "2026-12-09T00:00:00Z", switch_sentence: "on", state: "INDEXING", headline: "h", chunks: {
    stored: 10, indexed: 7, pending: 3, not_indexed: 0, statuses: [],
  }, estimate: null, sources: [], newest_indexed_at: null, newest_indexed_age_minutes: null,
  findings: { total: 0, devices: 0, by_severity: { CRITICAL: 0, ATTENTION: 0, INFO: 0, UNKNOWN: 0 } },
  findings_sentence: "0 findings on 0 devices so far. Indexing is not finished, so this is not a complete count and says nothing about the device-days still waiting.",
};

describe("logPipelineWords", () => {
  it("names what each number counts and pluralises", () => {
    expect(countOf(1, "chunk")).toBe("1 chunk");
    expect(countOf(7150, "chunk")).toBe("7,150 chunks");
    expect(countOf(0, "device")).toBe("0 devices");
  });

  it("writes a missing share as UNKNOWN, never as 0", () => {
    expect(shareWord(null)).toBe(UNKNOWN_WORD);
    expect(shareWord(undefined)).toBe(UNKNOWN_WORD);
    expect(shareWord(Number.NaN)).toBe(UNKNOWN_WORD);
    expect(shareWord(0)).toBe("0.0%");
    expect(shareWord(0.25)).toBe("25.0%");
  });

  it("writes the unparsed cell with its denominator, or UNKNOWN when no line was indexed", () => {
    expect(unparsedCell({ lines: 400, unparsed_lines: 100, unparsed_share: 0.25 })).toBe("100 of 400 lines (25.0%)");
    expect(unparsedCell({ lines: 0, unparsed_lines: 0, unparsed_share: null })).toBe(UNKNOWN_WORD);
  });

  it("writes the age of the newest chunk as the age of the evidence and no chunk as UNKNOWN", () => {
    expect(newestChunkWord(null)).toContain(UNKNOWN_WORD);
    expect(newestChunkWord(0)).toBe("the newest indexed chunk was indexed less than a minute ago");
    expect(newestChunkWord(125)).toBe("the newest indexed chunk was indexed about 2 hours ago");
    expect(newestChunkWord(30)).toBe("the newest indexed chunk was indexed 30 minutes ago");
    expect(newestChunkWord(3 * 1440)).toBe("the newest indexed chunk was indexed about 3 days ago");
  });

  it("says nothing is analysed when off and never reads zero findings as no problems", () => {
    const off: LogPipelineStatus = { ...base, state: "OFF", enabled: false, shadow: false, chunks: null, findings: null, findings_sentence: null };
    const words = findingsMeaning(off);
    expect(words).toBe("Log detection is off: nothing is analysed, so there is no finding count to read.");
    expect(words.toLowerCase()).not.toContain("no problems");
  });

  it("writes unreadable findings as UNKNOWN", () => {
    const unknown: LogPipelineStatus = { ...base, state: "UNKNOWN", chunks: null, findings: null, findings_sentence: null };
    expect(findingsMeaning(unknown)).toContain(UNKNOWN_WORD);
  });

  it("keeps the server sentence while indexing is not finished", () => {
    expect(findingsMeaning(base)).toContain("not a complete count");
  });

  it("lists severities in a fixed order and an absent map as UNKNOWN", () => {
    expect(severityLine({ ATTENTION: 2, CRITICAL: 1, INFO: 0, UNKNOWN: 0 })).toBe("CRITICAL 1 · ATTENTION 2 · INFO 0 · UNKNOWN 0");
    expect(severityLine(undefined)).toBe(UNKNOWN_WORD);
  });

  it("is never a plain end state while a chunk was not indexed", () => {
    expect(stateTone({ state: "OFF", chunks: null })).toBe("neutral");
    expect(stateTone({ state: "UNKNOWN", chunks: null })).toBe("unknown");
    expect(stateTone({ state: "INDEXING", chunks: base.chunks })).toBe("warn");
    expect(stateTone({ state: "COMPLETE", chunks: { ...base.chunks!, not_indexed: 2 } })).toBe("warn");
    expect(stateTone({ state: "COMPLETE", chunks: { ...base.chunks!, not_indexed: 0 } })).toBe("neutral");
    expect(statusRowTone(0)).toBe("neutral");
    expect(statusRowTone(3)).toBe("warn");
  });

  it("uses no word that claims health", () => {
    const all = [...Object.values(STATE_WORDS), UNKNOWN_WORD].join(" ").toLowerCase();
    for (const w of ["healthy", " ok", "safe"]) expect(all).not.toContain(w);
  });
});

describe("collection words", () => {
  it("a non-OK outcome with runs is a warning, never green; OK outcomes and empty outcomes are neutral", () => {
    expect(COLLECTION_OK_OUTCOMES).toEqual(["COLLECTED", "NO_NEW_DATA"]);
    expect(outcomeTone("STORAGE_REFUSED", 3)).toBe("warn");
    expect(outcomeTone("UNKNOWN", 1)).toBe("warn");
    expect(outcomeTone("ABSENT", 1)).toBe("warn");
    expect(outcomeTone("STORAGE_REFUSED", 0)).toBe("neutral");
    expect(outcomeTone("COLLECTED", 9)).toBe("neutral");
    expect(outcomeTone("NO_NEW_DATA", 9)).toBe("neutral");
    for (const o of ["COLLECTED", "NO_NEW_DATA", "BACKLOG", "STORAGE_REFUSED", "UNKNOWN"]) expect(outcomeTone(o, 5)).not.toBe("ok");
  });

  it("writes the newest run as the age of the evidence and no run as UNKNOWN, never 0", () => {
    expect(newestRunWord(null)).toBe("newest run UNKNOWN");
    expect(newestRunWord(undefined)).toBe("newest run UNKNOWN");
    expect(newestRunWord(0)).toBe("newest run less than a minute ago");
    expect(newestRunWord(45)).toBe("newest run 45 min ago");
    expect(newestRunWord(180)).toBe("newest run 3 h ago");
    expect(newestRunWord(3 * 1440)).toBe("newest run 3 days ago");
  });

  it("collectionKnown is null for a missing key and for the UNKNOWN object", () => {
    expect(collectionKnown(undefined)).toBeNull();
    expect(collectionKnown(null)).toBeNull();
    expect(collectionKnown({ state: "UNKNOWN", sentence: "x" })).toBeNull();
    const known = {
      window_days: 7, runs: 0, devices: 0, not_collected_runs: 0, not_collected_devices: 0, by_outcome: [], sources: [], sentence: "s", counts: "c",
    };
    expect(collectionKnown(known)).toBe(known);
  });

  it("lists only the outcomes of a source that hold runs", () => {
    expect(sourceOutcomes({ outcomes: { COLLECTED: 2, BACKLOG: 0, UNKNOWN: 1 } })).toEqual([["COLLECTED", 2], ["UNKNOWN", 1]]);
  });

  it("says the lowest free space a refused run saw with the guard, and says older runs did not record it when there is none (never 0)", () => {
    expect(lowSpaceSeenWord({ lowest_free_percent: 9, guard_percent_newest: 25 })).toBe("the lowest free space a refused run saw: 9 % (guard 25 %)");
    expect(lowSpaceSeenWord({ lowest_free_percent: 0, guard_percent_newest: 15 })).toBe("the lowest free space a refused run saw: 0 % (guard 15 %)");
    expect(lowSpaceSeenWord({ lowest_free_percent: 12, guard_percent_newest: null })).toBe(`the lowest free space a refused run saw: 12 % (guard ${UNKNOWN_WORD})`);
    for (const none of [{ lowest_free_percent: null, guard_percent_newest: 15 }, { lowest_free_percent: undefined }, {}]) {
      expect(lowSpaceSeenWord(none)).toBe("older runs did not record the free space");
    }
  });
});
