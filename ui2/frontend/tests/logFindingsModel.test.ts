import { describe, expect, it } from "vitest";

import type { LogFinding, LogFindingChipData, LogFindingChipsAnswer } from "../src/auth/adminApi";
import {
  chipCaption, chipCoverageText, findingHistoryLabel, historyWords, silentDayCount, groupByIncident, incidentHeader, worstIncidentSeverity, chipLabel, chipTone, clusterLogChip, countedFindings, coverageEvaluated, coverageLine, coverageWord, expectedWindowReason, findingCounts, findingTitle, findingsOverflow, labelWord,
  layerBKindWord, layerBKinds, layerBStatsLine, normalizeLogChipsAnswer, unknownWindowLines, windowReason, scoreLine, severityRuleWord, severityTone, shadowNote, splitSuppressed,
  LOG_CSV_HEADERS, LOG_FILTER_ROW_LABEL, LOG_FILTER_WORDS, logCsvCells, logFilterCounts, logFilterFromUrl, matchesLogFilter, type LogFilter,
  suppressedCountLine, suppressionConfirmText, suppressionInputError, suppressionLine, suppressionNotOffered, suppressionRuleKey,
} from "../src/product-modules/inventory/logFindingsModel";

const summary = (total: number, evaluated: number) => ({ windows_total: total, windows_evaluated: evaluated, by_state: {}, counts: "recorded windows" });
const chip = (over: Partial<LogFindingChipData> = {}): LogFindingChipData => ({
  device_id: "FW-TANGO-04", state: "FINDINGS", severity: "ATTENTION", count: 2, text: "hw.edac.ce", coverage: summary(4, 4), ...over,
});
const finding = (over: Partial<LogFinding> = {}): LogFinding => ({
  finding_id: "a".repeat(32), device_id: "FW-TANGO-04", source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
  marker_id: "hw.edac.ce", key_token: "CPU_SrcID#1_MC#0_Chan#2_DIMM#0", window_day: "2026-11-24", window_start: "2026-11-24T00:30:00",
  window_end: "2026-11-24T04:54:00", time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
  score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
  counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
  chronic: false, fleet_background: false, labels: ["HISTORY_UNDER_7_DAYS"], incident_group: "0123456789abcdef", coverage_state: "NOT_EVALUABLE",
  evidence_pointers: [{ chunk_id: "c1", offset: 120, length: 160 }],
  versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p1-config-1", catalog: null },
  review_state: "OPEN", review_at: null, first_raised_at: null, updated_at: null, ...over,
});

describe("log findings model", () => {
  it("words the history of a young device on the coverage line and nowhere else without a learning window", () => {
    const learn = (n: number | null | undefined, by: Record<string, number>, ev: number, total: number) => ({ ...summary(total, ev), by_state: by, ...(n === undefined ? {} : { history_days_least: n }) });
    expect(coverageLine(learn(4, { NOT_EVALUABLE: 2 }, 2, 2))).toBe("2 of 2 recorded windows evaluated; learning (history 4 of 7 days)");
    expect(coverageLine(learn(9, { BASELINE_LEARNING: 1, GAP: 1 }, 1, 2))).toBe("1 of 2 recorded windows evaluated; 1 UNKNOWN; learning (history 9 of 14 days)");
    expect(chipCoverageText(learn(4, { NOT_EVALUABLE: 2 }, 2, 2))).toContain("learning (history 4 of 7 days)");
    expect(coverageLine(learn(null, { EVALUATED: 2 }, 2, 2))).toBe("2 of 2 recorded windows evaluated");
    expect(coverageLine(learn(undefined, { NOT_EVALUABLE: 2 }, 2, 2))).toBe("2 of 2 recorded windows evaluated");
    expect(historyWords(learn(0, { NOT_EVALUABLE: 1 }, 1, 1))).toBe("history 0 of 7 days");
    expect(historyWords(learn(14, { EVALUATED: 1, BASELINE_LEARNING: 1 }, 2, 2))).toBeNull();
    expect(historyWords(undefined)).toBeNull();
  });

  it("keeps the least history of the members on a cluster chip", () => {
    const mk = (id: string, n: number | null) => chip({
      device_id: id, state: "NO_FINDINGS", severity: null, count: 0,
      coverage: { windows_total: 2, windows_evaluated: 2, by_state: n === null ? { EVALUATED: 2 } : { NOT_EVALUABLE: 2 }, counts: "recorded windows", history_days_least: n },
    });
    const m = (id: string) => ({ device_id: id, hostname: id });
    const merged = clusterLogChip([m("FW-TANGO-04"), m("FW-TANGO-05"), m("FW-TANGO-06")], new Map([["FW-TANGO-04", mk("FW-TANGO-04", 9)], ["FW-TANGO-05", mk("FW-TANGO-05", 4)], ["FW-TANGO-06", mk("FW-TANGO-06", null)]]));
    expect(merged?.coverage.history_days_least).toBe(4);
    const none = clusterLogChip([m("FW-TANGO-06")], new Map([["FW-TANGO-06", mk("FW-TANGO-06", null)]]));
    expect(none?.coverage.history_days_least).toBeUndefined();
  });

  it("labels a finding of a young device with its own history days and no label without the number", () => {
    const withHistory = (n: number | undefined) => finding({ counts: { ...finding().counts, history_days: n as number } });
    expect(findingHistoryLabel(withHistory(4))).toBe("history 4 days");
    expect(findingHistoryLabel(withHistory(13))).toBe("history 13 days");
    expect(findingHistoryLabel(withHistory(14))).toBeNull();
    expect(findingHistoryLabel(withHistory(undefined))).toBeNull();
    expect(findingHistoryLabel(withHistory(Number.NaN))).toBeNull();
    expect(findingHistoryLabel(finding({ counts: undefined as never }))).toBeNull();
  });

  it("colours severities and never reads UNKNOWN as healthy", () => {
    expect(severityTone("CRITICAL")).toBe("bad");
    expect(severityTone("ATTENTION")).toBe("warn");
    expect(severityTone("INFO")).toBe("neutral");
    expect(severityTone("UNKNOWN")).toBe("unknown");
  });

  describe("chipCaption (the coverage sentence printed on the row)", () => {
    const withCov = (by_state: Record<string, number>, evaluated: number, total: number) => ({ windows_total: total, windows_evaluated: evaluated, by_state, counts: "recorded windows" });
    const none = (coverage: LogFindingChipData["coverage"]) => chip({ state: "NO_FINDINGS", severity: null, count: 0, coverage });
    const unk = (coverage: LogFindingChipData["coverage"]) => chip({ state: "UNKNOWN", severity: null, count: 0, coverage });

    it("says 4 of 4 windows evaluated for a complete NO_FINDINGS device", () => {
      expect(chipCaption(none(withCov({ EVALUATED: 4 }, 4, 4)))).toBe("4 of 4 windows evaluated");
    });

    it("counts the UNKNOWN windows and names the closed reason word", () => {
      expect(chipCaption(none(withCov({ EVALUATED: 3, GAP: 1 }, 3, 4)))).toBe("3 of 4 windows evaluated, 1 UNKNOWN (gap)");
      expect(chipCaption(none(withCov({ EVALUATED: 2, NOT_COLLECTED: 2 }, 2, 4)))).toBe("2 of 4 windows evaluated, 2 UNKNOWN (not collected)");
    });

    it("adds the learning count for windows evaluated by a still-forming baseline", () => {
      expect(chipCaption(none(withCov({ EVALUATED: 2, BASELINE_LEARNING: 2 }, 4, 4)))).toBe("4 of 4 windows evaluated, 2 learning");
      expect(chipCaption(none(withCov({ EVALUATED: 1, NOT_EVALUABLE: 1, GAP: 1 }, 2, 3)))).toBe("2 of 3 windows evaluated, 1 UNKNOWN (gap), 1 learning");
    });

    it("adds the days of history to the learning count: 4 of 7 while not evaluated yet, 9 of 14 while the baseline learns", () => {
      const young = (n: number | null | undefined, by: Record<string, number>, ev: number, total: number) => ({ ...withCov(by, ev, total), ...(n === undefined ? {} : { history_days_least: n }) });
      expect(chipCaption(none(young(4, { NOT_EVALUABLE: 2 }, 2, 2)))).toBe("2 of 2 windows evaluated, 2 learning (history 4 of 7 days)");
      expect(chipCaption(none(young(9, { EVALUATED: 2, BASELINE_LEARNING: 2 }, 4, 4)))).toBe("4 of 4 windows evaluated, 2 learning (history 9 of 14 days)");
      // the reason words are shortened to one before the history words are dropped
      expect(chipCaption(unk(young(4, { NOT_EVALUABLE: 1, GAP: 2, NOT_COLLECTED: 1 }, 1, 4)))).toBe("1 of 4 windows evaluated, 3 UNKNOWN (gap, +1), 1 learning (history 4 of 7 days)");
      // a findings chip with a young device carries the caption too: its history is not a complete picture
      expect(chipCaption(chip({ coverage: young(3, { NOT_EVALUABLE: 4 }, 4, 4) }))).toBe("4 of 4 windows evaluated, 4 learning (history 3 of 7 days)");
    });

    it("prints exactly what it printed before without a learning window, without the key, with null or an unreadable number", () => {
      expect(chipCaption(none({ ...withCov({ EVALUATED: 4 }, 4, 4), history_days_least: null }))).toBe("4 of 4 windows evaluated");
      expect(chipCaption(none({ ...withCov({ EVALUATED: 4 }, 4, 4), history_days_least: 4 }))).toBe("4 of 4 windows evaluated");
      expect(chipCaption(none(withCov({ EVALUATED: 2, BASELINE_LEARNING: 2 }, 4, 4)))).toBe("4 of 4 windows evaluated, 2 learning");
      expect(chipCaption(none({ ...withCov({ BASELINE_LEARNING: 2 }, 2, 2), history_days_least: Number.NaN }))).toBe("2 of 2 windows evaluated, 2 learning");
      expect(chipCaption(none({ ...withCov({ BASELINE_LEARNING: 2 }, 2, 2), history_days_least: -1 }))).toBe("2 of 2 windows evaluated, 2 learning");
      expect(chipCaption(chip({ coverage: { ...withCov({ EVALUATED: 4 }, 4, 4), history_days_least: null } }))).toBe("");
    });

    it("has a reader word for every UNKNOWN reason the model knows", () => {
      const words: Record<string, string> = {
        GAP: "gap", NOT_COLLECTED: "not collected", MASKING_UNAVAILABLE: "masking unavailable", UNPARSED_HIGH: "unparsed lines",
        EVALUATION_FAILED: "evaluation failed", UNSUPPORTED: "not analysed",
      };
      for (const [state, word] of Object.entries(words)) {
        expect(chipCaption(unk(withCov({ [state]: 4 }, 0, 4)))).toBe(`0 of 4 windows evaluated, 4 UNKNOWN (${word})`);
      }
    });

    it("lists the most frequent reasons first, two words at most, then +N", () => {
      const c = withCov({ EVALUATED: 1, GAP: 3, NOT_COLLECTED: 2, UNSUPPORTED: 1, EVALUATION_FAILED: 1 }, 1, 8);
      expect(chipCaption(unk(c))).toBe("1 of 8 windows evaluated, 7 UNKNOWN (gap, not collected, +2)");
    });

    it("prints a reason placeholder when the state counts do not name the non-evaluated windows", () => {
      expect(chipCaption(unk(withCov({}, 0, 4)))).toBe("0 of 4 windows evaluated, 4 UNKNOWN (reason not recorded)");
    });

    it("says UNKNOWN with a word when nothing was recorded, and 'coverage UNKNOWN' when the payload has no coverage", () => {
      expect(chipCaption(unk(withCov({}, 0, 0)))).toBe("UNKNOWN: no window recorded");
      expect(chipCaption(chip({ state: "NO_FINDINGS", severity: null, count: 0, coverage: undefined as unknown as LogFindingChipData["coverage"] }))).toBe("coverage UNKNOWN");
      expect(chipCaption(chip({ state: "FINDINGS", coverage: null as unknown as LogFindingChipData["coverage"] }))).toBe("coverage UNKNOWN");
      expect(chipCaption(chip({ state: "UNKNOWN", severity: null, count: 0, coverage: { windows_total: Number.NaN } as unknown as LogFindingChipData["coverage"] }))).toBe("coverage UNKNOWN");
    });

    it("adds coverage to a FINDINGS chip only when it is incomplete", () => {
      expect(chipCaption(chip({ coverage: withCov({ EVALUATED: 4 }, 4, 4) }))).toBe("");
      expect(chipCaption(chip({ coverage: withCov({ EVALUATED: 3, GAP: 1 }, 3, 4) }))).toBe("3 of 4 windows evaluated, 1 UNKNOWN (gap)");
    });

    it("names the days with no collection record and counts them as UNKNOWN windows of the expected total", () => {
      const silent = (n: number | undefined, evaluated: number, total: number, by: Record<string, number> = { EVALUATED: evaluated }) =>
        ({ ...withCov(by, evaluated, total), ...(n === undefined ? {} : { silent_days: n, windows_expected: total + n, silent_day_list: [] }) });
      expect(chipCaption(unk(silent(2, 4, 4)))).toBe("4 of 6 windows evaluated, 2 day(s) with no collection record");
      expect(chipCaption(chip({ coverage: silent(2, 4, 4) }))).toBe("4 of 6 windows evaluated, 2 day(s) with no collection record");
      expect(chipCaption(unk(silent(1, 3, 4, { EVALUATED: 3, GAP: 1 })))).toBe("3 of 5 windows evaluated, 1 day(s) with no collection record, 1 UNKNOWN (gap)");
      // silent_days 0 and an answer without the key read as before: nothing extra, never "all days covered"
      expect(chipCaption(none(silent(0, 4, 4)))).toBe("4 of 4 windows evaluated");
      expect(chipCaption(none(silent(undefined, 4, 4)))).toBe("4 of 4 windows evaluated");
      expect(chipCaption(none(silent(undefined, 4, 4))).toLowerCase()).not.toContain("covered");
    });

    it("words the summary sentence with the expected windows when a day has no collection record", () => {
      const c = { ...withCov({ EVALUATED: 4 }, 4, 4), silent_days: 2, windows_expected: 6, silent_day_list: [] };
      expect(coverageLine(c)).toBe("4 of 6 windows evaluated, 2 day(s) with no collection record");
      expect(chipCoverageText(c)).toBe("4 of 6 windows evaluated, 2 day(s) with no collection record");
      expect(coverageLine(withCov({ EVALUATED: 4 }, 4, 4))).toBe("4 of 4 recorded windows evaluated");
      expect(coverageLine({ ...withCov({ EVALUATED: 4 }, 4, 4), silent_days: 0 })).toBe("4 of 4 recorded windows evaluated");
      expect(silentDayCount(c)).toBe(2);
      expect(silentDayCount(withCov({}, 0, 0))).toBe(0);
    });

    it("sums the silent days of a cluster only when every member's answer carries them", () => {
      const m = (id: string) => ({ device_id: id, hostname: id });
      const mk = (id: string, coverage: LogFindingChipData["coverage"]) => chip({ device_id: id, state: "UNKNOWN", severity: null, count: 0, coverage });
      const withSilent = (silent: number) => ({ ...withCov({ EVALUATED: 3 }, 3, 3), silent_days: silent, windows_expected: 3 + silent, silent_day_list: [] });
      const both = clusterLogChip([m("FW-TANGO-04"), m("FW-TANGO-05")], new Map([["FW-TANGO-04", mk("FW-TANGO-04", withSilent(1))], ["FW-TANGO-05", mk("FW-TANGO-05", withSilent(2))]]));
      expect(both?.coverage.silent_days).toBe(3);
      expect(both?.coverage.windows_expected).toBe(9);
      const older = clusterLogChip([m("FW-TANGO-04"), m("FW-TANGO-05")], new Map([["FW-TANGO-04", mk("FW-TANGO-04", withSilent(1))], ["FW-TANGO-05", mk("FW-TANGO-05", withCov({ EVALUATED: 3 }, 3, 3))]]));
      expect(older?.coverage.silent_days).toBeUndefined();
    });

    it("never words any coverage as OK or healthy", () => {
      const states = ["EVALUATED", "BASELINE_LEARNING", "NOT_EVALUABLE", "GAP", "NOT_COLLECTED", "MASKING_UNAVAILABLE", "UNPARSED_HIGH", "EVALUATION_FAILED", "UNSUPPORTED", "SOMETHING_NEW"];
      for (const state of states) {
        for (const st of ["FINDINGS", "NO_FINDINGS", "UNKNOWN"] as const) {
          const caption = chipCaption(chip({ state: st, coverage: withCov({ [state]: 2 }, coverageEvaluated(state) ? 2 : 0, 2) }));
          expect(caption).not.toMatch(/\bOK\b/i);
          expect(caption.toLowerCase()).not.toContain("healthy");
        }
      }
      expect(chipCaption(unk(withCov({ SOMETHING_NEW: 2 }, 0, 2)))).toBe("0 of 2 windows evaluated, 2 UNKNOWN (something new)");
    });
  });

  it("words the chip from the worst open finding, else from the coverage", () => {
    expect(chipLabel(chip())).toBe("ATTENTION 2");
    expect(chipTone(chip())).toBe("warn");
    expect(chipLabel(chip({ state: "NO_FINDINGS", severity: null, count: 0 }))).toBe("NO FINDINGS");
    expect(chipTone(chip({ state: "NO_FINDINGS", severity: null, count: 0 }))).toBe("ok");
    expect(chipLabel(chip({ state: "UNKNOWN", severity: null, count: 0 }))).toBe("UNKNOWN");
    expect(chipTone(chip({ state: "UNKNOWN", severity: null, count: 0 }))).toBe("unknown");
  });

  it("words the chip coverage: windows of sources not analysed are named apart from UNKNOWN windows of analysed sources", () => {
    const by = (total: number, evaluated: number, states: Record<string, number>) => ({ ...summary(total, evaluated), by_state: states });
    // every non-evaluated window is UNSUPPORTED: the numbers of coverageLine are unchanged, the sentence says where they come from
    const allNotAnalysed = by(5, 2, { EVALUATED: 2, UNSUPPORTED: 3 });
    expect(chipCoverageText(allNotAnalysed)).toContain(coverageLine(allNotAnalysed));
    expect(chipCoverageText(allNotAnalysed)).toContain("3 windows are from sources not analysed in this phase");
    expect(chipCoverageText(allNotAnalysed)).toContain("cp_messages, pan_system");
    expect(chipCoverageText(allNotAnalysed)).toContain("they stay UNKNOWN");
    expect(chipCoverageText(allNotAnalysed)).not.toMatch(/more windows? (is|are) UNKNOWN/);
    expect(chipCoverageText(by(3, 2, { EVALUATED: 2, UNSUPPORTED: 1 }))).toContain("1 window is from a source not analysed in this phase");
    // a real non-evaluated analysed window keeps "N UNKNOWN" and carries no not-analysed sentence
    const analysedGap = by(5, 4, { EVALUATED: 4, GAP: 1 });
    expect(chipCoverageText(analysedGap)).toBe("4 of 5 recorded windows evaluated; 1 UNKNOWN");
    expect(chipCoverageText(analysedGap)).not.toContain("not analysed");
    // both kinds: the split is said, the total is still the unchanged count
    const mixed = by(6, 2, { EVALUATED: 2, UNSUPPORTED: 3, GAP: 1 });
    expect(chipCoverageText(mixed)).toContain("2 of 6 recorded windows evaluated; 4 UNKNOWN");
    expect(chipCoverageText(mixed)).toContain("3 windows are from sources not analysed in this phase");
    expect(chipCoverageText(mixed)).toContain("1 more window is UNKNOWN in analysed sources");
    // fully evaluated, nothing recorded, or no state breakdown: the text is the coverage line alone
    expect(chipCoverageText(by(4, 4, { EVALUATED: 4 }))).toBe("4 of 4 recorded windows evaluated");
    expect(chipCoverageText(summary(0, 0))).toBe("UNKNOWN: no window has been evaluated yet");
    expect(chipCoverageText(summary(4, 3))).toBe("3 of 4 recorded windows evaluated; 1 UNKNOWN");
  });

  it("says what the coverage counts and names the unknown windows", () => {
    expect(coverageLine(summary(4, 4))).toBe("4 of 4 recorded windows evaluated");
    expect(coverageLine(summary(4, 3))).toBe("3 of 4 recorded windows evaluated; 1 UNKNOWN");
    expect(coverageLine(summary(0, 0))).toBe("UNKNOWN: no window has been evaluated yet");
  });

  it("treats only the three evaluated states as evaluated", () => {
    for (const s of ["EVALUATED", "BASELINE_LEARNING", "NOT_EVALUABLE"]) expect(coverageEvaluated(s)).toBe(true);
    for (const s of ["GAP", "NOT_COLLECTED", "MASKING_UNAVAILABLE", "UNPARSED_HIGH", "EVALUATION_FAILED", "UNSUPPORTED", "SOMETHING_NEW"]) {
      expect(coverageEvaluated(s)).toBe(false);
      expect(coverageWord(s)).toMatch(/^UNKNOWN/);
    }
  });

  it("prints the live limit for an UNPARSED_HIGH window when the answer carries its sentence, never a fixed number", () => {
    expect(coverageWord("UNPARSED_HIGH")).toBe("UNKNOWN: too many lines could not be read");
    expect(coverageWord("UNPARSED_HIGH", null)).toBe("UNKNOWN: too many lines could not be read");
    expect(coverageWord("UNPARSED_HIGH", "more than 3 % of the window's lines could not be read"))
      .toBe("UNKNOWN: more than 3 % of the window's lines could not be read");
  });

  it("prints the server's sentence for every non-evaluated state, and keeps the state's own word for an evaluated one", () => {
    const refused = "the free-space guard refused to store the run; the cursor did not move, so nothing is lost while the device still holds the bytes";
    expect(coverageWord("NOT_COLLECTED", refused, "RUN_STORAGE_REFUSED")).toBe(`UNKNOWN: ${refused}`);
    expect(coverageWord("GAP", "a gap was recorded", "GAP_ROTATED_AWAY")).toBe("UNKNOWN: a gap was recorded");
    expect(coverageWord("EVALUATION_FAILED", "the findings of this window could not be evaluated")).toBe("UNKNOWN: the findings of this window could not be evaluated");
    // an evaluated window is never UNKNOWN, whatever sentence it carries
    expect(coverageWord("EVALUATED", "evaluated; the stored reason says layer A only", "LAYER_A_ONLY")).toBe("evaluated");
    expect(coverageWord("NOT_EVALUABLE", "evaluated by the hardware rules only: under 7 days of history", "HISTORY_UNDER_7_DAYS"))
      .toBe("evaluated by the hardware rules only (under 7 days of history)");
  });

  it("falls back to 'reason code <WORD>' when the server sent the key with null, and to today's word when the key is absent", () => {
    expect(coverageWord("NOT_COLLECTED", null, "RUN_SOMETHING_NEW")).toBe("UNKNOWN: the window was not collected; reason code RUN_SOMETHING_NEW");
    expect(coverageWord("NOT_COLLECTED", undefined, "RUN_SOMETHING_NEW")).toBe("UNKNOWN: the window was not collected");
    expect(coverageWord("NOT_COLLECTED")).toBe("UNKNOWN: the window was not collected");
    expect(coverageWord("EVALUATED", null, "LAYER_A_ONLY")).toBe("evaluated");
  });

  it("says why a window is UNKNOWN in the panel's lines, capped with '+N more', and prints no line for an evaluated window", () => {
    const w = (state: string, reason: string, reason_sentence?: string | null, day = "2026-11-24") => ({ source_key: "cp_messages", window_day: day, state, reason, ...(reason_sentence === undefined ? {} : { reason_sentence }) });
    expect(windowReason(w("EVALUATED", "LAYER_A_ONLY", "x"))).toBeNull();
    expect(windowReason(w("NOT_COLLECTED", "NO_RUN_RECORD", "no run outcome was recorded"))).toBe("no run outcome was recorded");
    expect(windowReason(w("NOT_COLLECTED", "RUN_SOMETHING_NEW", null))).toBe("reason code RUN_SOMETHING_NEW");
    expect(windowReason(w("NOT_COLLECTED", "NO_RUN_RECORD"))).toBeNull();
    const one = unknownWindowLines([w("EVALUATED", "LAYER_A_ONLY", "x"), w("NOT_COLLECTED", "NO_RUN_RECORD", "no run outcome was recorded"), w("GAP", "GAP_NEW", null), w("GAP", "GAP_OLD")]);
    expect(one.lines).toEqual([
      "cp_messages, 2026-11-24: NOT_COLLECTED, no run outcome was recorded",
      "cp_messages, 2026-11-24: GAP, reason code GAP_NEW",
      "cp_messages, 2026-11-24: GAP",
    ]);
    expect(one.more).toBe(0);
    const many = unknownWindowLines(Array.from({ length: 11 }, (_, i) => w("NOT_COLLECTED", "NO_RUN_RECORD", "s", `2026-11-${10 + i}`)));
    expect(many.lines).toHaveLength(8);
    expect(many.more).toBe(3);
  });

  it("titles and counts a finding from its closed-vocabulary parts", () => {
    expect(findingTitle(finding())).toBe("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
    expect(findingTitle(finding({ key_token: "" }))).toBe("hw.edac.ce");
    expect(findingCounts(finding())).toBe("45 lines on 2026-11-24, 00:30 to 04:54 (device-local)");
    expect(labelWord("HISTORY_UNDER_7_DAYS")).toBe("history under 7 days");
    expect(labelWord("PROVISIONAL_CAP")).toMatch(/capped to ATTENTION/);
  });

  it("formats Layer B kinds, composite 100 x S x R x C score, z, baseline and prevalence", () => {
    const bFinding = finding({
      layer: "B",
      rule_id: "layer-b-statistics",
      kind: "FLEET_RARE",
      marker_id: "tpl.cp_messages",
      key_token: "t-model-synth-a",
      coverage_state: "EVALUATED",
      score: { s: 0.8, r: 0.7312, c: 1.0, score: 58.5, note: "100 x S x R x C, used to order findings only; severity comes from rules" },
      counts: { lines: 45, peak_bucket_lines: 18, history_days: 21, baseline_days: 14, presence_days: 2, cohort_devices: 57, prevalence_devices: 1, counts: "" },
      labels: ["CATALOG_BASELINE", "CATALOG_PREVALENCE", "HA_ROLE_UNKNOWN", "STATISTICAL_FLOOR"],
      versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p2-config-1", catalog: "cat-1", normaliser: "norm-p2-1" },
      layer_b: {
        template_id: "t-model-synth-a",
        template_text: "kernel: EDAC MC<NUM>: <NUM> CE <W> on <DIMM_LABEL> (channel:<NUM> slot:<NUM>)",
        kinds: ["FLEET_RARE", "RATE_SPIKE", "NEW_ON_DEVICE"],
        z: 8.45,
        baseline_median: 1,
        baseline_mad: 0,
        device_first_seen: "2026-11-24",
        fleet_first_seen: "2026-11-10",
        prevalence: "1 other of 57 cohort devices",
      },
    });
    expect(layerBKinds(bFinding)).toEqual(["FLEET_RARE", "RATE_SPIKE", "NEW_ON_DEVICE"]);
    expect(findingTitle(bFinding)).toBe("FLEET_RARE · RATE_SPIKE · NEW_ON_DEVICE (t-model-synth-a)");
    expect(scoreLine(bFinding)).toContain("score 58.5 (100 x S x R x C · S 0.8 · R 0.7312 · C 1; ordering only, severity by rule)");
    expect(scoreLine(finding())).toContain("S 0.8 (severity weight, provisional)");
    expect(layerBStatsLine(bFinding)).toBe(
      "baseline median 1/h, MAD 0 (peak 18/h) · z 8.45 · prevalence: 1 other of 57 cohort devices · first seen: device 2026-11-24, fleet 2026-11-10",
    );
    for (const k of ["NEW_ON_DEVICE", "FLEET_RARE", "RATE_SPIKE", "SILENCE", "BOOT_BURST"]) {
      expect(layerBKindWord(k).length).toBeGreaterThan(5);
    }
    expect(labelWord("BASELINE_LEARNING")).toMatch(/baseline learning/);
    expect(labelWord("PROVISIONAL_TEMPLATE")).toMatch(/provisional template/);
    expect(labelWord("HA_ROLE_UNKNOWN")).toMatch(/pooled baseline/);
    expect(labelWord("STATISTICAL_FLOOR")).toMatch(/statistical finding/);

    // During 7..13 day learning, baseline and z are null rather than fabricated zeros.
    const learning = finding({
      ...bFinding,
      kind: "NEW_ON_DEVICE",
      counts: { ...bFinding.counts, baseline_days: 9, peak_bucket_lines: 3 },
      layer_b: {
        ...bFinding.layer_b!,
        kinds: ["NEW_ON_DEVICE"],
        z: null,
        baseline_median: null,
        baseline_mad: null,
        device_first_seen: null,
        fleet_first_seen: null,
      },
    });
    expect(layerBStatsLine(learning)).toBe("baseline learning (9 usable days) · z not evaluable · prevalence: 1 other of 57 cohort devices");
  });

  it("shows UNKNOWN, not learning or new, for unevaluated Layer B statistics and missing fleet provenance", () => {
    const base = finding({
      layer: "B", labels: [], kind: "RATE_SPIKE",
      counts: { ...finding().counts, baseline_days: 20, peak_bucket_lines: 0 },
      layer_b: {
        kinds: ["RATE_SPIKE"], z: null, baseline_median: null, baseline_mad: null, prevalence: "2 other of 10 cohort devices",
        device_first_seen: "2026-10-01", fleet_first_seen: null,
      } as unknown as LogFinding["layer_b"],
    });
    const line = layerBStatsLine(base)!;
    expect(line).toContain("baseline not evaluable (UNKNOWN; 20 usable baseline days)");
    expect(line).not.toContain("baseline learning");
    expect(line).toContain("device 2026-10-01, fleet UNKNOWN");
    expect(line).not.toContain("new");
  });

  it("counts ATTENTION and above only", () => {
    const list = [finding(), finding({ severity: "INFO" }), finding({ severity: "CRITICAL" }), finding({ severity: "UNKNOWN" })];
    expect(countedFindings(list).map((f) => f.severity)).toEqual(["ATTENTION", "CRITICAL"]);
  });

  it("words the expected-window rule and lists an EXPECTED_WINDOW finding without counting it", () => {
    const expected = finding({
      layer: "B", severity: "INFO", severity_rule: "B_EXPECTED_WINDOW_FAILOVER_RUN", labels: ["EXPECTED_WINDOW", "HA_ROLE_UNKNOWN"],
    });
    expect(labelWord("EXPECTED_WINDOW")).toBe("expected window");
    expect(severityRuleWord("B_EXPECTED_WINDOW_FAILOVER_RUN")).toBe("expected: Overwatch ran a failover on this device in this window");
    expect(severityRuleWord("B_RATE_SPIKE_S_AT_LEAST_0_3")).toBe("Severity by rule B_RATE_SPIKE_S_AT_LEAST_0_3");
    expect(expectedWindowReason(expected)).toBe("expected: Overwatch ran a failover on this device in this window");
    expect(expectedWindowReason(finding())).toBeNull();
    expect(countedFindings([expected])).toEqual([]);
    expect(countedFindings([expected, finding()]).length).toBe(1);
  });

  it("words the upgrade-novelty rule, keeps it out of the expected-window reason, and gives an unknown rule the neutral sentence", () => {
    const novelty = finding({ layer: "B", severity: "INFO", severity_rule: "B_UPGRADE_NOVELTY", labels: ["UPGRADE_NOVELTY"] });
    const sentence = "expected: new on this device since its software version changed, and common on other devices already on that version";
    expect(labelWord("UPGRADE_NOVELTY")).toBe("upgrade novelty");
    expect(severityRuleWord("B_UPGRADE_NOVELTY")).toBe(sentence);
    expect(expectedWindowReason(novelty)).toBeNull();
    expect(countedFindings([novelty])).toEqual([]);
    expect(severityRuleWord("B_UPGRADE_SOMETHING_NEW")).toBe("Severity by rule B_UPGRADE_SOMETHING_NEW");
  });

  it("words the upgrade and policy-install windows, and never answers the failover sentence for an unknown rule", () => {
    const upgrade = finding({ layer: "B", severity: "INFO", severity_rule: "B_EXPECTED_WINDOW_UPGRADE", labels: ["EXPECTED_WINDOW"] });
    const policy = finding({ layer: "B", severity: "INFO", severity_rule: "B_EXPECTED_WINDOW_POLICY_INSTALL", labels: ["EXPECTED_WINDOW"] });
    const unknown = finding({ layer: "B", severity: "INFO", severity_rule: "B_EXPECTED_WINDOW_SOMETHING_NEW", labels: ["EXPECTED_WINDOW"] });
    expect(expectedWindowReason(upgrade)).toBe("expected: a software install was recorded on this device shortly before (inside the expected window after it, set in the log detection settings)");
    expect(expectedWindowReason(policy)).toBe("expected: a policy was installed on this device shortly before (inside the expected window after it, set in the log detection settings)");
    expect(severityRuleWord("B_EXPECTED_WINDOW_UPGRADE")).toBe(expectedWindowReason(upgrade));
    expect(expectedWindowReason(unknown)).toBe("expected window");
    expect(countedFindings([upgrade, policy, unknown])).toEqual([]);
  });

  it("explains the shadow period only while it runs", () => {
    expect(shadowNote(false, null)).toBeNull();
    expect(shadowNote(true, "2026-12-08T10:00:00Z")).toMatch(/until 2026-12-08/);
    expect(shadowNote(true, null)).toMatch(/Shadow period/);
  });

  it("downgrades NO_FINDINGS to UNKNOWN when /log-findings/chips is truncated and suppresses chips during shadow", () => {
    const base: LogFindingChipsAnswer = {
      enabled: true,
      shadow: false,
      shadow_until: null,
      phase: "P2",
      layers: ["A", "B"],
      time_basis: "DEVICE_LOCAL",
      window_days: 7,
      counts: "open findings",
      truncated: true,
      truncated_note: "more than 50000 open findings in the window; per-device counts are partial",
      chips: [
        chip({ device_id: "dev-a", state: "FINDINGS", severity: "CRITICAL", count: 2 }),
        chip({ device_id: "dev-b", state: "NO_FINDINGS", severity: null, count: 0, text: "No findings" }),
        chip({ device_id: "dev-c", state: "UNKNOWN", severity: null, count: 0, text: "UNKNOWN" }),
      ],
    };
    const res = normalizeLogChipsAnswer(base);
    expect(res.truncatedNote).toContain("50000 open findings");
    expect(res.chips.get("dev-a")?.state).toBe("FINDINGS");
    expect(res.chips.get("dev-a")?.text).toContain("partial");
    expect(res.chips.get("dev-b")?.state).toBe("UNKNOWN");
    expect(chipTone(res.chips.get("dev-b")!)).toBe("unknown");
    expect(res.chips.get("dev-c")?.state).toBe("UNKNOWN");

    expect(normalizeLogChipsAnswer({ ...base, shadow: true }).chips.size).toBe(0);
    expect(normalizeLogChipsAnswer({ ...base, enabled: false }).chips.size).toBe(0);
  });

  it("aggregates cluster member log chips: worst severity wins, NO_FINDINGS only when all members are NO_FINDINGS", () => {
    const members = [
      { device_id: "dev-m1", hostname: "FW-TANGO-04" },
      { device_id: "dev-m2", hostname: "FW-TANGO-05" },
    ];
    const withFindings = new Map<string, LogFindingChipData>([
      ["dev-m1", chip({ device_id: "dev-m1", state: "FINDINGS", severity: "CRITICAL", count: 2, text: "hw.edac.ue" })],
      ["dev-m2", chip({ device_id: "dev-m2", state: "FINDINGS", severity: "ATTENTION", count: 3, text: "hw.edac.ce" })],
    ]);
    const agg = clusterLogChip(members, withFindings);
    expect(agg?.state).toBe("FINDINGS");
    expect(agg?.severity).toBe("CRITICAL");
    expect(agg?.count).toBe(5);
    expect(agg?.coverage.windows_total).toBe(8);

    const allGreen = new Map<string, LogFindingChipData>([
      ["dev-m1", chip({ device_id: "dev-m1", state: "NO_FINDINGS", severity: null, count: 0 })],
      ["dev-m2", chip({ device_id: "dev-m2", state: "NO_FINDINGS", severity: null, count: 0 })],
    ]);
    expect(clusterLogChip(members, allGreen)?.state).toBe("NO_FINDINGS");

    const oneMissing = new Map<string, LogFindingChipData>([
      ["dev-m1", chip({ device_id: "dev-m1", state: "NO_FINDINGS", severity: null, count: 0 })],
    ]);
    expect(clusterLogChip(members, oneMissing)?.state).toBe("UNKNOWN");
    expect(clusterLogChip(members, oneMissing)?.text).toContain("1 member has no log coverage");

    const oneUnknown = new Map<string, LogFindingChipData>([
      ["dev-m1", chip({ device_id: "dev-m1", state: "NO_FINDINGS", severity: null, count: 0 })],
      ["dev-m2", chip({ device_id: "dev-m2", state: "UNKNOWN", severity: null, count: 0 })],
    ]);
    expect(clusterLogChip(members, oneUnknown)?.state).toBe("UNKNOWN");
    expect(clusterLogChip(members, new Map())).toBeUndefined();
  });
});

describe("log finding suppression model", () => {
  const held = (over: Partial<LogFinding> = {}) => finding({
    review_state: "SUPPRESSED",
    suppression: { suppression_id: "00000000-0000-0000-0000-000000000001", reason: "known noise", expires_at: "2026-12-13T12:00:00Z", acknowledged: false },
    ...over,
  });

  it("names the marker for a layer-A finding and the template for a layer-B finding", () => {
    expect(suppressionRuleKey(finding())).toBe("hw.edac.ce");
    const b = finding({
      layer: "B", marker_id: "tpl.synthetic",
      layer_b: { template_id: "t0123456789abcdef0123456789abcde", template_text: "x", kinds: ["NEW_ON_DEVICE"], z: null, baseline_median: null,
        baseline_mad: null, device_first_seen: null, fleet_first_seen: null, prevalence: "" },
    });
    expect(suppressionRuleKey(b)).toBe("t0123456789abcdef0123456789abcde");
  });

  it("does not offer suppress on a weight-1.0 marker or on a finding that is already suppressed, and says why", () => {
    expect(suppressionNotOffered(finding())).toBeNull();
    expect(suppressionNotOffered(finding({ score: { s: 1, r: null, c: null, score: null, note: "" } }))).toContain("severity weight 1.0");
    expect(suppressionNotOffered(held())).toContain("already suppressed");
  });

  it("checks days (1 to 90, whole) and reason (1 to 500) before anything is sent", () => {
    expect(suppressionInputError("14", "known noise")).toBeNull();
    expect(suppressionInputError("90", "r")).toBeNull();
    expect(suppressionInputError("1", "r")).toBeNull();
    for (const days of ["0", "91", "-1", "1.5", "", "abc"]) expect(suppressionInputError(days, "r")).toContain("1 to 90");
    expect(suppressionInputError("5", "   ")).toBe("A reason is required.");
    expect(suppressionInputError("5", "x".repeat(501))).toContain("at most 500");
    expect(suppressionInputError("5", "x".repeat(500))).toBeNull();
  });

  it("words the confirmation with what is kept and what changes", () => {
    const text = suppressionConfirmText(finding(), 1);
    expect(text).toContain("hw.edac.ce on this device for 1 day?");
    expect(text).toContain("stays created and counted");
    expect(text).toContain("leaves the chip and the open counts");
    expect(suppressionConfirmText(finding(), 30)).toContain("30 days");
  });

  it("reads a suppressed finding as text with reason and expiry, and never invents one for another state", () => {
    expect(suppressionLine(held())).toBe("Suppressed until 2026-12-13: known noise");
    expect(suppressionLine(held({ suppression: { suppression_id: "x", reason: "r", expires_at: "2026-12-13T00:00:00Z", acknowledged: true } })))
      .toBe("Suppressed until 2026-12-13: r (also acknowledged)");
    expect(suppressionLine(held({ suppression: null }))).toContain("could not be read");
    expect(suppressionLine(finding())).toBeNull();
  });

  it("splits suppressed from the others and says what the count counts", () => {
    const parts = splitSuppressed([finding(), held({ finding_id: "b".repeat(32) })]);
    expect(parts.open).toHaveLength(1);
    expect(parts.suppressed).toHaveLength(1);
    expect(suppressedCountLine(1, 7)).toContain("1 suppressed finding in the last 7 days: still created and counted");
    expect(suppressedCountLine(3, 7)).toContain("3 suppressed findings");
  });
});

describe("Devices log filter", () => {
  const f = (over: Partial<LogFindingChipData>) => chip(over);
  const critical = f({ state: "FINDINGS", severity: "CRITICAL" });
  const attention = f({ state: "FINDINGS", severity: "ATTENTION" });
  const info = f({ state: "FINDINGS", severity: "INFO" });
  const none = f({ state: "NO_FINDINGS", severity: null, count: 0 });
  const unknown = f({ state: "UNKNOWN", severity: null, count: 0 });

  it("matches each state and severity to exactly the filters that name it", () => {
    const table: Array<[LogFindingChipData, Record<string, boolean>]> = [
      [critical, { critical: true, attention: false, unknown: false, findings: true }],
      [attention, { critical: false, attention: true, unknown: false, findings: true }],
      [info, { critical: false, attention: false, unknown: false, findings: true }],
      [none, { critical: false, attention: false, unknown: false, findings: false }],
      [unknown, { critical: false, attention: false, unknown: true, findings: false }],
    ];
    for (const [c, expected] of table) {
      for (const [filter, want] of Object.entries(expected)) expect(matchesLogFilter(c, filter as LogFilter)).toBe(want);
      expect(matchesLogFilter(c, "")).toBe(true);
    }
  });

  it("a device without a chip is UNKNOWN only when the engine analyses it and the chips could not be fully read", () => {
    expect(matchesLogFilter(undefined, "unknown", { analysed: true, readProblem: true })).toBe(true);
    expect(matchesLogFilter(undefined, "unknown", { analysed: true, readProblem: false })).toBe(false);
    expect(matchesLogFilter(undefined, "unknown", { analysed: false, readProblem: true })).toBe(false);
    expect(matchesLogFilter(undefined, "unknown")).toBe(false);
    for (const filter of ["critical", "attention", "findings"] as const) {
      expect(matchesLogFilter(undefined, filter, { analysed: true, readProblem: true })).toBe(false);
    }
  });

  it("follows the truncation downgrade: a NO_FINDINGS device of a truncated answer is UNKNOWN, never clean", () => {
    const res = normalizeLogChipsAnswer({
      enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL", window_days: 7,
      counts: "open findings", truncated: true, chips: [f({ device_id: "a", state: "NO_FINDINGS", severity: null, count: 0 })],
    } as LogFindingChipsAnswer);
    expect(matchesLogFilter(res.chips.get("a"), "unknown")).toBe(true);
  });

  it("counts devices once each, per filter, and turns unread analysed devices into UNKNOWN", () => {
    const devices = [
      { device_id: "a", vendor_hint: "check_point" }, { device_id: "b", vendor_hint: "check_point" }, { device_id: "c", vendor_hint: "palo_alto" },
      { device_id: "d", vendor_hint: "palo_alto" }, { device_id: "e", vendor_hint: "cisco_asa" },
    ];
    const chips = new Map([["a", critical], ["b", attention], ["c", unknown], ["d", none]]);
    expect(logFilterCounts(devices, chips, false)).toEqual({ critical: 1, attention: 1, unknown: 1, findings: 2 });
    expect(logFilterCounts(devices, new Map(), true)).toEqual({ critical: 0, attention: 0, unknown: 4, findings: 0 });
    expect(logFilterCounts(devices, new Map(), false)).toEqual({ critical: 0, attention: 0, unknown: 0, findings: 0 });
  });

  it("reads ?log= strictly and words the row without ever saying healthy", () => {
    expect(logFilterFromUrl("critical")).toBe("critical");
    expect(logFilterFromUrl("Critical")).toBe("");
    expect(logFilterFromUrl(null)).toBe("");
    expect(LOG_FILTER_ROW_LABEL).toBe("Log detection");
    for (const w of Object.values(LOG_FILTER_WORDS)) expect(`${w.label} ${w.title}`).not.toMatch(/healthy|\bok\b|clean/i);
    expect(LOG_FILTER_WORDS.unknown.title).toContain("this is not health");
  });

  it("writes the CSV cells: empty for an unanalysed vendor, UNKNOWN for unread facts, the server text as sent", () => {
    const cells = logCsvCells({ device_id: "a", vendor_hint: "check_point" }, new Map([["a", f({ severity: "CRITICAL", count: 3, text: "CRITICAL 3", coverage: summary(4, 3) })]]));
    expect(cells).toEqual(["FINDINGS", "CRITICAL", "3", "3", "4", "CRITICAL 3"]);
    expect(logCsvCells({ device_id: "x", vendor_hint: "cisco_asa" }, new Map())).toEqual(["", "", "", "", "", ""]);
    expect(logCsvCells({ device_id: "x", vendor_hint: "palo_alto" }, new Map())).toEqual(["UNKNOWN", "", "UNKNOWN", "UNKNOWN", "UNKNOWN", ""]);
    expect(logCsvCells({ device_id: "u" }, new Map([["u", unknown]]))[2]).toBe("UNKNOWN");
    expect(LOG_CSV_HEADERS).toHaveLength(6);
  });
});

describe("incident groups (design 3.4 rule 2, section 9)", () => {
  const ids = (groups: readonly (readonly LogFinding[])[]) => groups.map((g) => g.map((x) => x.finding_id));
  const at = (c: string, over: Partial<LogFinding> = {}) => finding({ finding_id: c.repeat(32), ...over });

  it("groups by the stored group id: a group sits at its first member and members keep their order", () => {
    const list = [at("a", { incident_group: "g1" }), at("b", { incident_group: "g2" }), at("c", { incident_group: "g1" }), at("d", { incident_group: "g1" })];
    expect(ids(groupByIncident(list))).toEqual([["a", "c", "d"].map((c) => c.repeat(32)), ["b".repeat(32)]]);
  });

  it("never merges two different ids, even when they look alike", () => {
    const groups = groupByIncident([at("a", { incident_group: "0123456789abcdef" }), at("b", { incident_group: "0123456789ABCDEF" }), at("c", { incident_group: "0123456789abcdef " })]);
    expect(groups.map((g) => g.length)).toEqual([1, 1, 1]);
  });

  it("makes a finding with an empty or missing id its own group, and never groups under the empty string", () => {
    const missing = at("c");
    delete (missing as { incident_group?: string }).incident_group;
    const groups = groupByIncident([at("a", { incident_group: "" }), at("b", { incident_group: "" }), missing, at("d", { incident_group: "" })]);
    expect(groups.map((g) => g.length)).toEqual([1, 1, 1, 1]);
    expect(groupByIncident([])).toEqual([]);
  });

  it("words the header with the count shown, the earliest start, the latest end and the worst severity, never the id", () => {
    const early = at("a", { incident_group: "g-secret", severity: "ATTENTION", window_start: "2026-11-24T00:30:00", window_end: "2026-11-24T04:54:00" });
    const late = at("b", { incident_group: "g-secret", severity: "CRITICAL", window_start: "2026-11-24T02:10:00", window_end: "2026-11-24T06:20:00" });
    const text = incidentHeader([late, early]);
    expect(text).toBe("Incident: 2 findings, 2026-11-24 00:30 to 2026-11-24 06:20 (device-local), worst severity CRITICAL");
    expect(text).not.toContain("g-secret");
  });

  it("reads the worst severity with UNKNOWN above INFO, and a window it cannot read as UNKNOWN", () => {
    expect(worstIncidentSeverity([at("a", { severity: "INFO" }), at("b", { severity: "UNKNOWN" })])).toBe("UNKNOWN");
    expect(worstIncidentSeverity([at("a", { severity: "UNKNOWN" }), at("b", { severity: "ATTENTION" })])).toBe("ATTENTION");
    expect(worstIncidentSeverity([])).toBe("UNKNOWN");
    expect(incidentHeader([at("a", { window_start: "" }), at("b", { window_end: "x" })])).toContain("window UNKNOWN");
  });
});

describe("findings overflow (design 7.2, alert budget)", () => {
  it("words the left-out findings per severity in the server's order and flags a CRITICAL", () => {
    expect(findingsOverflow({ truncated: true, overflow_total: 14, overflow_by_severity: { CRITICAL: 2, ATTENTION: 12 } }))
      .toEqual({ text: "+2 more CRITICAL, +12 more ATTENTION", critical: true, unknown: false });
    expect(findingsOverflow({ truncated: true, overflow_total: 12, overflow_by_severity: { ATTENTION: 12 } })?.critical).toBe(false);
  });

  it("says nothing for a complete list", () => {
    expect(findingsOverflow({ truncated: false, overflow_total: 0, overflow_by_severity: {} })).toBeNull();
    expect(findingsOverflow({ truncated: false })).toBeNull();
  });

  it("gives a bare total as UNKNOWN by severity and an unreadable count as UNKNOWN, never a number", () => {
    expect(findingsOverflow({ truncated: true, overflow_total: 7 })?.text).toBe("+7 more findings (UNKNOWN by severity)");
    for (const a of [{ truncated: true, overflow_total: null, overflow_by_severity: null }, { truncated: true }]) {
      expect(findingsOverflow(a)).toEqual({ text: "the count of the findings left out is UNKNOWN", critical: false, unknown: true });
    }
  });
});
