import type { LogFindingsAnswer } from "../../auth/adminApi";
import type { LogCoverageAnswer, LogCoverageSummary, LogFinding, LogFindingChipData, LogFindingChipsAnswer, LogFindingSeverity, LogP2Status } from "../../auth/adminApi";
import type { LogCohortPreview, LogSuppressionRequest } from "../../auth/adminApi";
import { actorLabel } from "../../ui-kit/presenters";
import { formatStamp } from "../../ui-kit/time";
import { severityTone as sharedSeverityTone } from "../../ui-kit/severity";
import type { Tone } from "../../ui-kit/tone";

/**
 * The reading of the log detection engine's answers (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 7.4 and 9).
 * Pure functions, no fetch: every sentence says what it counts, UNKNOWN is never worded as healthy, and a finding is
 * shown with its coverage and its history label.
 */

/** The state colour of a finding severity; INFO is quiet, UNKNOWN is the neutral unknown tone. */
export function severityTone(severity: LogFindingSeverity): Tone {
  return sharedSeverityTone(severity);
}

/** What a capped findings list left out, worded for the list's caption. */
export interface FindingsOverflow {
  /** "+12 more ATTENTION, +2 more CRITICAL" (the server's order and words), or the sentence for a total or an unreadable count. */
  readonly text: string;
  /** True when a CRITICAL finding is among those not listed. */
  readonly critical: boolean;
  /** True when the count of the left-out findings could not be read. */
  readonly unknown: boolean;
}

/**
 * The overflow of a findings list (design 7.2: overflow stays listed and is counted). Null when nothing was left out. A list the
 * server marks truncated without readable counts says the left-out count is UNKNOWN, never a number; only a total says
 * "+N more findings (UNKNOWN by severity)".
 */
export function findingsOverflow(a: Pick<LogFindingsAnswer, "truncated" | "overflow_total" | "overflow_by_severity">): FindingsOverflow | null {
  if (!a.truncated) return null;
  const by = a.overflow_by_severity;
  const parts = by && typeof by === "object"
    ? Object.entries(by).filter(([, n]) => typeof n === "number" && n > 0).map(([sev, n]) => ({ sev, n }))
    : [];
  if (parts.length > 0) {
    return { text: parts.map((p) => `+${p.n} more ${p.sev}`).join(", "), critical: parts.some((p) => p.sev === "CRITICAL"), unknown: false };
  }
  if (typeof a.overflow_total === "number" && a.overflow_total > 0) {
    return { text: `+${a.overflow_total} more findings (UNKNOWN by severity)`, critical: false, unknown: false };
  }
  return { text: "the count of the findings left out is UNKNOWN", critical: false, unknown: true };
}

const COVERAGE_WORDS: Record<string, string> = {
  EVALUATED: "read",
  BASELINE_LEARNING: "read, baseline still learning (7 to 13 days)",
  NOT_EVALUABLE: "read, checked by the hardware rules only (under 7 days of history)",
  GAP: "UNKNOWN: a collection gap overlaps the window",
  NOT_COLLECTED: "UNKNOWN: the window was not collected",
  MASKING_UNAVAILABLE: "UNKNOWN: masking was unavailable, nothing was processed",
  UNPARSED_HIGH: "UNKNOWN: too many lines could not be read",
  EVALUATION_FAILED: "UNKNOWN: evaluation failed on this window",
  UNSUPPORTED: "UNKNOWN: this source is not analysed yet",
};

/**
 * The reader's word for a window state. {@code reasonSentence} is the server's sentence for the window's stored reason word (the
 * collection contract's wording; the unparsed words carry the limit in force, both stored words, the old fixed-5 % one and the
 * current one); a non-evaluated window with a sentence reads "UNKNOWN: <sentence>". A server that sent the key with null has no
 * sentence for that word: the window then also says "reason code <WORD>" when {@code reason} is given, the stored closed word and
 * never an invented sentence. An answer without the key (an older server) reads as the state's own word, no number and no code.
 */
export function coverageWord(state: string, reasonSentence?: string | null, reason?: string): string {
  const evaluated = coverageEvaluated(state);
  if (!evaluated && reasonSentence) return `UNKNOWN: ${reasonSentence}`;
  const word = COVERAGE_WORDS[state] ?? `UNKNOWN: ${state}`;
  if (!evaluated && reasonSentence === null && reason) return `${word}; reason code ${reason}`;
  return word;
}

/** One window of the coverage answer, as far as the reason words need it. */
export interface CoverageWindowReason {
  readonly source_key: string;
  readonly window_day: string;
  readonly state: string;
  readonly reason: string;
  readonly reason_sentence?: string | null;
}

/**
 * Why a non-evaluated window is UNKNOWN: the server's sentence, or "reason code <WORD>" when it sent the key with null; null when the
 * answer carries no key at all (an older server) or the window is evaluated.
 */
export function windowReason(w: CoverageWindowReason): string | null {
  if (coverageEvaluated(w.state)) return null;
  if (w.reason_sentence) return w.reason_sentence;
  return w.reason_sentence === null && w.reason ? `reason code ${w.reason}` : null;
}

/** True for the states in which the window was evaluated; the others are UNKNOWN to the reader. */
export function coverageEvaluated(state: string): boolean {
  return state === "EVALUATED" || state === "BASELINE_LEARNING" || state === "NOT_EVALUABLE";
}

/**
 * The days with no coverage row of any source (each an UNKNOWN window). Zero when the answer does not carry the key: an older
 * server's silence about it is "not known", so callers print nothing extra and never claim "all days covered" from it.
 */
export function silentDayCount(c: LogCoverageSummary | null | undefined): number {
  const n = c?.silent_days;
  return typeof n === "number" && Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

/** The windows the span calls for: the server's `windows_expected`, else the recorded windows plus the silent days. */
function expectedWindows(c: LogCoverageSummary): number {
  const e = c.windows_expected;
  return typeof e === "number" && Number.isFinite(e) && e >= c.windows_total ? e : c.windows_total + silentDayCount(c);
}

/** "3 days with no collection record" / "1 day with no collection record". */
function silentDaysText(silent: number): string {
  return `${silent} day(s) with no collection record`;
}

/** "3 of 4 recorded windows evaluated"; never a bare "OK". With silent days: "3 of 5 windows evaluated, 1 day(s) with no collection record". */
export function coverageLine(c: LogCoverageSummary): string {
  if (c.windows_total === 0) return "UNKNOWN: no window has been evaluated yet";
  const base = coverageTotals(c);
  const history = historyWords(c);
  return history ? `${base}; learning (${history})` : base;
}

function coverageTotals(c: LogCoverageSummary): string {
  const silent = silentDayCount(c);
  if (silent > 0) return `${c.windows_evaluated} of ${expectedWindows(c)} windows evaluated, ${silentDaysText(silent)}`;
  const unknown = c.windows_total - c.windows_evaluated;
  return unknown === 0
    ? `${c.windows_evaluated} of ${c.windows_total} recorded windows evaluated`
    : `${c.windows_evaluated} of ${c.windows_total} recorded windows evaluated; ${unknown} UNKNOWN`;
}

/** The history thresholds of design 7.4: under 7 days nothing is evaluated by the baseline, 7 to 13 days it is learning. */
const HISTORY_NOT_EVALUATED_BELOW = 7;
const HISTORY_FULL_BASELINE_FROM = 14;

/**
 * "history 4 of 7 days" (under 7 days of history: the windows are not evaluated by a baseline yet) or "history 9 of 14 days"
 * (7 to 13 days: baseline learning); the server's `history_days_least`, the days with an indexed chunk of the least-covered
 * learning source. Null when the key is absent (an older server), null, not a readable non-negative number, or 14 and over:
 * then no history is worded, never "0 days". A summary with no learning window prints none either.
 */
export function historyWords(c: LogCoverageSummary | null | undefined): string | null {
  const n = c?.history_days_least;
  if (typeof n !== "number" || !Number.isFinite(n) || n < 0 || learningWindows(c as LogCoverageSummary) <= 0) return null;
  const days = Math.floor(n);
  if (days < HISTORY_NOT_EVALUATED_BELOW) return `history ${days} of ${HISTORY_NOT_EVALUATED_BELOW} days`;
  if (days < HISTORY_FULL_BASELINE_FROM) return `history ${days} of ${HISTORY_FULL_BASELINE_FROM} days`;
  return null;
}

/**
 * The label of a finding raised on a young device: "history N days" while the finding's own `counts.history_days` is under 14
 * (design section 12 question 1). Null for a finding without the number (an older server) or one on a full baseline.
 */
export function findingHistoryLabel(f: LogFinding): string | null {
  const n = f.counts?.history_days;
  if (typeof n !== "number" || !Number.isFinite(n) || n < 0 || n >= HISTORY_FULL_BASELINE_FROM) return null;
  return `history ${Math.floor(n)} days`;
}

/** The sources layer A analyses when the server does not say (design 3.1); every other source is UNSUPPORTED until the template census. */
export const DEFAULT_ANALYSED_SOURCES: readonly string[] = ["cp_messages", "pan_system"];

/**
 * The chip's coverage text: `coverageLine` unchanged, then, when some recorded windows are `UNSUPPORTED` (their source is not
 * analysed in this phase), a sentence that says how many of the non-evaluated windows those are. The chip carries no per-source
 * rows, so the not-analysed count is the `UNSUPPORTED` state count, capped by the non-evaluated total. Those windows stay UNKNOWN
 * (the chip tone is not changed by this wording); a non-evaluated window of an analysed source stays "UNKNOWN" only.
 */
export function chipCoverageText(c: LogCoverageSummary): string {
  const base = coverageLine(c);
  const unknown = c.windows_total - c.windows_evaluated;
  const notAnalysed = Math.min(Math.max(0, c.by_state?.UNSUPPORTED ?? 0), Math.max(0, unknown));
  if (notAnalysed === 0) return base;
  const head = notAnalysed === 1
    ? "1 window is from a source not analysed in this phase"
    : `${notAnalysed} windows are from sources not analysed in this phase`;
  const rest = unknown - notAnalysed;
  const tail = rest > 0 ? `; ${rest} more ${rest === 1 ? "window is" : "windows are"} UNKNOWN in analysed sources` : "";
  return `${base}. ${head} (analysed: ${DEFAULT_ANALYSED_SOURCES.join(", ")}), they stay UNKNOWN${tail}`;
}

const P2_REASON_WORDS: Record<string, string> = {
  P1_SWITCH_OFF: "off (log detection is off)",
  P2_SWITCH_OFF: "off (switched off in the settings)",
  NO_FROZEN_CATALOG: "off (no approved message catalog yet)",
};

/** The unusual-message check's status line. Null for a server that predates the block (the panel then says nothing it cannot know). */
export function patternCheckLine(s: LogP2Status | undefined): string | null {
  if (!s) return null;
  if (s.p2_reason === "ACTIVE") {
    return `Unusual-message check: on · catalog ${s.frozen_catalog_version ?? "unknown"} · ${s.template_count} message patterns`;
  }
  const word = P2_REASON_WORDS[s.p2_reason] ?? `UNKNOWN (${s.p2_reason})`;
  const waiting = s.p2_reason === "NO_FROZEN_CATALOG" || s.p2_reason === "P2_SWITCH_OFF"
    ? "; other logs (for example .elg files) stay not analysed until it is on"
    : "";
  return `Unusual-message check: ${word}${waiting}`;
}

/** The chip's label: the worst open severity with its count, or the coverage word when there is nothing to count. */
export function chipLabel(chip: LogFindingChipData): string {
  if (chip.state === "FINDINGS" && chip.severity) return `${chip.severity} ${chip.count}`;
  return chip.state === "NO_FINDINGS" ? "NO FINDINGS" : "UNKNOWN";
}

const CAPTION_REASON_WORDS: Record<string, string> = {
  GAP: "gap",
  NOT_COLLECTED: "not collected",
  MASKING_UNAVAILABLE: "masking unavailable",
  UNPARSED_HIGH: "unparsed lines",
  EVALUATION_FAILED: "evaluation failed",
  UNSUPPORTED: "not analysed",
};

/** The windows of a recorded state set that are evaluated by a still-forming baseline (BASELINE_LEARNING, NOT_EVALUABLE). */
function learningWindows(c: LogCoverageSummary): number {
  return Math.max(0, c.by_state?.BASELINE_LEARNING ?? 0) + Math.max(0, c.by_state?.NOT_EVALUABLE ?? 0);
}

/** The closed reader words of the non-evaluated states, the most frequent first; at most two, then "+N". */
function unknownReasonWords(c: LogCoverageSummary, maxWords = 2): string {
  const states = Object.entries(c.by_state ?? {})
    .filter(([state, n]) => n > 0 && !coverageEvaluated(state))
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  if (states.length === 0) return "reason not recorded";
  const words = states.map(([state]) => CAPTION_REASON_WORDS[state] ?? state.toLowerCase().replace(/_/g, " "));
  return words.length <= maxWords ? words.join(", ") : `${words.slice(0, maxWords).join(", ")}, +${words.length - maxWords}`;
}

/**
 * The short coverage caption printed on the row beside the log chip (design section 7.4 and 9: "no findings" travels with its
 * coverage, incomplete coverage is never shown as healthy). Counts and closed words only, about 40 characters; the full sentence
 * stays in the chip title. NO_FINDINGS and UNKNOWN always carry it; FINDINGS carry it only when the coverage is incomplete
 * (the severity chip already says the device is not clear). A payload without coverage prints "coverage UNKNOWN", never nothing.
 * Returns "" only for a FINDINGS chip whose recorded windows were all evaluated.
 */
export function chipCaption(chip: LogFindingChipData): string {
  const c = chip.coverage as LogCoverageSummary | null | undefined;
  if (!c || !Number.isFinite(c.windows_total) || !Number.isFinite(c.windows_evaluated)) return "coverage UNKNOWN";
  if (c.windows_total <= 0) return "UNKNOWN: no window recorded";
  const unknown = Math.max(0, c.windows_total - c.windows_evaluated);
  const learning = learningWindows(c);
  const silent = silentDayCount(c);
  const evaluated = silent > 0
    ? `${c.windows_evaluated} of ${expectedWindows(c)} windows evaluated, ${silentDaysText(silent)}`
    : `${c.windows_evaluated} of ${c.windows_total} windows evaluated`;
  // The history words travel with the learning count; to keep the caption short the reason words are shortened first.
  const history = historyWords(c);
  const learningPart = learning > 0 ? `, ${learning} learning${history ? ` (${history})` : ""}` : "";
  if (unknown === 0) {
    if (chip.state === "FINDINGS" && silent === 0 && !history) return "";
    return `${evaluated}${learningPart}`;
  }
  return `${evaluated}, ${unknown} UNKNOWN (${unknownReasonWords(c, history ? 1 : 2)})${learningPart}`;
}

export function chipTone(chip: LogFindingChipData): Tone {
  if (chip.state === "FINDINGS" && chip.severity) return severityTone(chip.severity);
  // A device without findings is green only when every recorded window was evaluated (the server decided that).
  return chip.state === "NO_FINDINGS" ? "ok" : "unknown";
}

const LAYER_B_KIND_WORDS: Record<string, string> = {
  NEW_ON_DEVICE: "first seen on this device since learning began",
  FLEET_RARE: "rare across the cohort (at most 5% of cohort devices)",
  RATE_SPIKE: "hourly rate spike above the device's robust baseline",
  SILENCE: "periodic template absent over the observed day",
  BOOT_BURST: "post-boot burst above cohort profile",
};

export function layerBKindWord(kind: string): string {
  return LAYER_B_KIND_WORDS[kind] ?? kind;
}

/** Layer B kinds on a finding, in evaluation order. */
export function layerBKinds(f: LogFinding): readonly string[] {
  if (!f.layer_b && f.layer !== "B") return [];
  return f.layer_b?.kinds && f.layer_b.kinds.length > 0 ? f.layer_b.kinds : [f.kind];
}

/**
 * Layer A: "hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0" (marker and, when present, its evidence key).
 * Layer B: "FLEET_RARE · RATE_SPIKE (t-0123...)" (triggered statistical kinds with the opaque template id).
 */
export function findingTitle(f: LogFinding): string {
  if (f.layer === "B" || f.layer_b) {
    const kinds = layerBKinds(f).join(" · ");
    const tpl = f.layer_b?.template_id || f.key_token;
    return tpl ? `${kinds} (${tpl})` : kinds;
  }
  return f.key_token ? `${f.marker_id} on ${f.key_token}` : f.marker_id;
}

/** "45 lines on 2026-11-24, 00:30 to 04:54 (device-local)". */
export function findingCounts(f: LogFinding): string {
  const time = (t: string) => t.slice(11, 16);
  return `${f.counts.lines} lines on ${f.window_day}, ${time(f.window_start)} to ${time(f.window_end)} (device-local)`;
}

/**
 * Ordering score line: shows `100 x S x R x C` with S, R and C next to it for Layer B (section 4.4), or S alone for Layer A.
 */
export function scoreLine(f: LogFinding): string {
  if (f.score.score !== null && f.score.r !== null && f.score.c !== null) {
    return `score ${f.score.score} (100 x S x R x C · S ${f.score.s} · R ${f.score.r} · C ${f.score.c}; ordering only, severity by rule) · provenance: ${f.provenance.toLowerCase()} · logs: ${coverageWord(f.coverage_state)}`;
  }
  return `S ${f.score.s} (severity weight, ${f.provenance.toLowerCase()}) · rarity and change are not scored · logs: ${coverageWord(f.coverage_state)}`;
}

/**
 * The four versions that produced the finding (design sections 6.3 and 7.2: a finding records its masking rule set, marker list,
 * config, and catalog + normaliser). A version the answer does not carry prints "unknown", never hidden.
 */
export function versionsLine(f: LogFinding): string {
  const v = (x: string | null | undefined) => (x ? x : "unknown");
  return `Versions: masking ${v(f.versions.masking_rule_set)} · markers ${v(f.versions.marker_list)} · config ${v(f.versions.config)} · catalog ${v(f.versions.catalog)} · normaliser ${v(f.versions.normaliser)}`;
}

/** Learning is claimed only when the evaluator labelled it or the usable baseline days sit in the 7 to 13 day window. */
function baselineLearning(f: LogFinding): boolean {
  return f.labels.includes("BASELINE_LEARNING") || (f.counts.baseline_days >= 7 && f.counts.baseline_days < 14);
}

/**
 * Layer B statistical evidence line: baseline median/MAD, z-score, cohort prevalence and first-seen dates.
 * Uncomputed baselines (7 to 13 learning days) say so explicitly rather than printing 0.
 */
export function layerBStatsLine(f: LogFinding): string | null {
  const b = f.layer_b;
  if (!b) return null;
  const baseline = b.baseline_median !== null && b.baseline_mad !== null
    ? `baseline median ${b.baseline_median}/h, MAD ${b.baseline_mad}${f.counts.peak_bucket_lines > 0 ? ` (peak ${f.counts.peak_bucket_lines}/h)` : ""}`
    : baselineLearning(f)
      ? `baseline learning (${f.counts.baseline_days} usable days)`
      : `baseline not evaluable (UNKNOWN; ${f.counts.baseline_days} usable baseline days)`;
  const zPart = b.z !== null ? `z ${b.z}` : "z not evaluable";
  const parts = [baseline, zPart, `prevalence: ${b.prevalence}`];
  if (b.device_first_seen || b.fleet_first_seen) {
    parts.push(`first seen: device ${b.device_first_seen ?? (b.kinds.includes("NEW_ON_DEVICE") ? "new" : "UNKNOWN")}, fleet ${b.fleet_first_seen ?? "UNKNOWN"}`);
  }
  return parts.join(" · ");
}

const LABEL_WORDS: Record<string, string> = {
  HISTORY_UNDER_7_DAYS: "history under 7 days",
  BASELINE_LEARNING: "baseline learning (7 to 13 days)",
  CHRONIC: "chronic on this device",
  FLEET_BACKGROUND: "fleet background",
  PROVISIONAL_CAP: "capped to ATTENTION: meaning not yet cited",
  PROVISIONAL_TEMPLATE: "provisional template (not yet in frozen catalog)",
  CATALOG_BASELINE: "baseline from catalog",
  CATALOG_PREVALENCE: "prevalence from catalog",
  HA_ROLE_UNKNOWN: "HA role unknown (pooled baseline)",
  STATISTICAL_FLOOR: "capped to ATTENTION: statistical finding",
  EXPECTED_WINDOW: "expected window",
  UPGRADE_NOVELTY: "upgrade novelty",
};

export function labelWord(label: string): string {
  return LABEL_WORDS[label] ?? label;
}

/** Words of the severity rules whose reason the reader must see (design 4.6, 7.1); any other rule keeps the plain wording. */
const SEVERITY_RULE_WORDS: Record<string, string> = {
  B_EXPECTED_WINDOW_FAILOVER_RUN: "expected: Overwatch ran a failover on this device in this window",
  B_EXPECTED_WINDOW_UPGRADE: "expected: a software install was recorded on this device shortly before (inside the expected window after it, set in the log detection settings)",
  B_EXPECTED_WINDOW_POLICY_INSTALL: "expected: a policy was installed on this device shortly before (inside the expected window after it, set in the log detection settings)",
  B_UPGRADE_NOVELTY: "expected: new on this device since its software version changed, and common on other devices already on that version",
};

/** The neutral sentence of an expected window whose rule id this build does not know (never the failover sentence). */
const EXPECTED_WINDOW_NEUTRAL = "expected window";

/** The reason a finding has its severity: a named sentence for a known rule, else "Severity by rule <code>". */
export function severityRuleWord(rule: string): string {
  return SEVERITY_RULE_WORDS[rule] ?? `Severity by rule ${rule}`;
}

/** The sentence shown on a finding capped by an expected window, or null for any other finding. */
export function expectedWindowReason(f: LogFinding): string | null {
  return f.labels.includes("EXPECTED_WINDOW") ? (SEVERITY_RULE_WORDS[f.severity_rule] ?? EXPECTED_WINDOW_NEUTRAL) : null;
}

/** The shadow banner: findings are stored but shown on this admin screen only. */
export function shadowNote(shadow: boolean, until: string | null): string | null {
  if (!shadow) return null;
  return until
    ? `Shadow period until ${until.slice(0, 10)}: findings are stored and shown here only; the devices list does not show them yet.`
    : "Shadow period: findings are stored and shown here only; the devices list does not show them yet.";
}

// ---------------------------------------------------------------------------------------------------------------
// Suppression of a finding rule on chosen devices (design section 7.3).

/** The sentence for the default ages (design section 8.5), used only when the server's retention read has no `kept` sentence. */
export const LOG_RETENTION_FALLBACK_NOTE = "Kept: findings 180 days, event counts 30 days then daily";

/** What the log detection keeps: the server's sentence (built from the retention ages in force), else the default-ages text. */
export function logRetentionNote(kept: string | null | undefined): string {
  return typeof kept === "string" && kept.trim() !== "" ? kept : LOG_RETENTION_FALLBACK_NOTE;
}

export { SUPPRESSION_MAX_DAYS, SUPPRESSION_MAX_REASON, suppressionInputError } from "../../shared-domain/logSuppressionModel";

/** The rule key a suppression of this finding names: the marker id (layer A) or the template id (layer B). */
export function suppressionRuleKey(f: LogFinding): string {
  return f.layer === "B" && f.layer_b?.template_id ? f.layer_b.template_id : f.marker_id;
}

/**
 * Null when the suppress action may be offered on this finding; otherwise the sentence that says why not. A layer-A finding of
 * severity weight 1.0 (an S = 1.0 marker) can be acknowledged but never suppressed by rule; the server refuses it too.
 */
export function suppressionNotOffered(f: LogFinding): string | null {
  if (f.review_state === "SUPPRESSED") return "This rule is already suppressed on this device.";
  if (f.layer !== "B" && f.score.s >= 1) {
    return "Suppress is not offered: this marker has severity weight 1.0. It can be acknowledged, but never suppressed by rule.";
  }
  return null;
}

export type SuppressionScope = "DEVICES" | "COHORT";

/** Whether the cohort of this finding's device is known and has devices: only then is the cohort scope offered. */
export function cohortOffered(preview: LogCohortPreview | null | undefined): preview is LogCohortPreview & { readonly vendor: string; readonly source_key: string } {
  return !!preview && preview.available && !!preview.vendor && !!preview.source_key && (preview.devices ?? 0) > 0;
}

/** "All devices of Check Point with log source cp messages (3 devices today)". */
export function cohortChoiceLabel(preview: LogCohortPreview | null | undefined): string {
  if (!cohortOffered(preview)) return "All devices of this vendor and log source (cohort)";
  const n = preview.devices ?? 0;
  return `All devices of this vendor and log source (cohort): ${preview.vendor_words}, source ${preview.source_words} (${n} device${n === 1 ? "" : "s"} today)`;
}

/** The request body of the chosen scope: the finding's device, or the cohort of the finding's vendor and source. */
export function suppressionRequest(f: LogFinding, scope: SuppressionScope, preview: LogCohortPreview | null | undefined, days: number, reason: string): LogSuppressionRequest {
  const rule_key = suppressionRuleKey(f);
  if (scope === "COHORT" && cohortOffered(preview)) {
    return { rule_key, scope: "COHORT", vendor: preview.vendor, source_key: preview.source_key, days, reason };
  }
  return { rule_key, device_ids: [f.device_id], days, reason };
}

/** The confirmation sentence: what is suppressed, where, until when, and what is not lost. */
export function suppressionConfirmText(f: LogFinding, days: number, scope: SuppressionScope = "DEVICES", preview?: LogCohortPreview | null): string {
  const length = `${days} day${days === 1 ? "" : "s"}`;
  const kept = "The finding stays created and counted and is listed under suppressed; it leaves the chip and the open counts until the "
    + "suppression expires or is revoked.";
  if (scope === "COHORT" && cohortOffered(preview)) {
    const n = preview.devices ?? 0;
    return `Suppress ${suppressionRuleKey(f)} for the whole cohort (${preview.vendor_words}, log source ${preview.source_words}) for ${length}? `
      + `The cohort has ${n} device${n === 1 ? "" : "s"} today; devices that join it later are covered too. ${kept}`;
  }
  return `Suppress ${suppressionRuleKey(f)} on this device for ${length}? ${kept}`;
}

/** "Suppressed until 2026-12-13: known noise (also acknowledged)"; null for a finding no suppression holds. */
export function suppressionLine(f: LogFinding): string | null {
  const s = f.suppression;
  if (f.review_state !== "SUPPRESSED") return null;
  if (!s) return "Suppressed (the suppression record could not be read)";
  return `Suppressed until ${s.expires_at.slice(0, 10)}: ${s.reason}${s.acknowledged ? " (also acknowledged)" : ""}`;
}

/** The most characters an acknowledgement note holds; the server refuses a longer one (`NOTE_TOO_LONG`). */
export const ACKNOWLEDGE_MAX_NOTE = 500;

/** "Acknowledged 2026-11-24 10:15 UTC+3 by <principal>"; null unless the finding is ACKNOWLEDGED and its acknowledgement was read. */
export function acknowledgementLine(f: LogFinding): string | null {
  const a = f.acknowledgement;
  if (f.review_state !== "ACKNOWLEDGED" || !a) return null;
  const by = actorLabel(a.by);
  return `Acknowledged ${formatStamp(a.at)} by ${by.label}${by.raw ? ` (${by.raw})` : ""}`;
}

/** The note written with the acknowledgement; null when none was written (or none was read), never an empty text. */
export function acknowledgementNote(f: LogFinding): string | null {
  const note = f.acknowledgement?.note;
  return f.review_state === "ACKNOWLEDGED" && note && note.trim() !== "" ? note : null;
}

/** The findings a suppression holds, and the others. */
export function splitSuppressed(findings: readonly LogFinding[]): { readonly open: readonly LogFinding[]; readonly suppressed: readonly LogFinding[] } {
  return {
    open: findings.filter((f) => f.review_state !== "SUPPRESSED"),
    suppressed: findings.filter((f) => f.review_state === "SUPPRESSED"),
  };
}

/**
 * The shown findings as ordered incident groups (design 3.4 rule 2, section 9). Findings are grouped by the exact `incident_group`
 * string the server sent; a finding with an empty or missing group (an older server) is its own group of one and is never put
 * under "". Two different group ids are never merged. A group sits where its first member sits in the incoming list, and its
 * members keep their incoming order.
 */
export function groupByIncident(findings: readonly LogFinding[]): readonly (readonly LogFinding[])[] {
  const groups: LogFinding[][] = [];
  const byId = new Map<string, LogFinding[]>();
  for (const f of findings) {
    const id = typeof f.incident_group === "string" ? f.incident_group : "";
    if (id === "") {
      groups.push([f]);
      continue;
    }
    const existing = byId.get(id);
    if (existing) {
      existing.push(f);
    } else {
      const created = [f];
      byId.set(id, created);
      groups.push(created);
    }
  }
  return groups;
}

/** Worst first: CRITICAL, ATTENTION, then a word the panel does not know (UNKNOWN is never hidden behind INFO), then INFO. */
const INCIDENT_SEVERITY_RANK: Readonly<Record<string, number>> = { CRITICAL: 3, ATTENTION: 2, INFO: 0 };
const incidentRank = (severity: string) => INCIDENT_SEVERITY_RANK[severity] ?? 1;

/** The worst severity word among the members (an empty list reads UNKNOWN). */
export function worstIncidentSeverity(members: readonly LogFinding[]): LogFindingSeverity {
  let worst: LogFindingSeverity | null = null;
  for (const f of members) {
    if (worst === null || incidentRank(f.severity) > incidentRank(worst)) worst = f.severity;
  }
  return worst ?? "UNKNOWN";
}

/** "2026-11-24 00:30" from a device-local stamp without a zone; null when it is not that shape. */
const deviceLocalMinute = (t: string | null | undefined): string | null => {
  const m = typeof t === "string" ? /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/.exec(t) : null;
  return m ? `${m[1]} ${m[2]}` : null;
};

/**
 * The header of a group of two or more findings that are shown now: "Incident: 2 findings, 2026-11-24 00:30 to 2026-11-24 04:54
 * (device-local), worst severity ATTENTION". N counts the findings in the list as shown, not the incident as stored; the group id
 * is never printed. When any member's window start or end is not a device-local stamp the window reads UNKNOWN instead of being guessed.
 */
export function incidentHeader(members: readonly LogFinding[]): string {
  const starts = members.map((f) => deviceLocalMinute(f.window_start));
  const ends = members.map((f) => deviceLocalMinute(f.window_end));
  // One unreadable bound makes "earliest" and "latest" a guess: the whole window then reads UNKNOWN.
  const readable = !starts.includes(null) && !ends.includes(null);
  const window = readable
    ? `${(starts as string[]).sort()[0]} to ${(ends as string[]).sort().reverse()[0]} (device-local)`
    : "window UNKNOWN";
  return `Incident: ${members.length} findings, ${window}, worst severity ${worstIncidentSeverity(members)}`;
}

/** The incident groups worst first; groups of equal severity keep the order the server gave them. */
export function worstFirst(groups: readonly (readonly LogFinding[])[]): readonly (readonly LogFinding[])[] {
  return [...groups].sort((a, b) => incidentRank(worstIncidentSeverity(b)) - incidentRank(worstIncidentSeverity(a)));
}

// ---------------------------------------------------------------------------------------------------------------
// The findings screen (design section 9, amendment 2026-12-23): the headline, what was not read, and one table of what
// was checked. A source the product does not analyse appears once, in that table and in the "Not read" sentence.

/** The sources whose every recorded window is UNSUPPORTED: not analysed at all, as against a source with a gap. */
export function notAnalysedSourceKeys(c: LogCoverageAnswer): ReadonlySet<string> {
  const states = new Map<string, string[]>();
  for (const w of c.windows) states.set(w.source_key, [...(states.get(w.source_key) ?? []), w.state]);
  const out = new Set<string>();
  for (const [key, list] of states) if (list.every((s) => s === "UNSUPPORTED")) out.add(key);
  for (const s of c.sources) {
    if (s.windows_total > 0 && (s.by_state.UNSUPPORTED ?? 0) >= s.windows_total) out.add(s.source_key);
  }
  return out;
}

/** What each log source is, in plain words. A source without an entry says so rather than guessing. */
const SOURCE_DESCRIPTIONS: Readonly<Record<string, string>> = {
  cp_messages: "Operating system messages",
  cp_fwk_elg: "Firewall kernel instance log",
  cp_cpd_elg: "Check Point base service log",
  cp_cpwd_elg: "Process watchdog log",
  cp_fwd_elg: "Firewall logging service log",
  cp_mq_mng_elg: "Network queue manager log",
  cp_spike_log: "CPU spike records",
  cp_spike_csv: "CPU spike records (table)",
  cp_spike_data: "CPU spike recordings",
  cp_sar_daily: "Daily performance statistics",
  cp_hcp_report: "Health check report",
  cp_crash_listing: "List of crash files",
  pan_system: "Firewall system events",
  pan_config: "Configuration change log",
};

export type SourceReadState = "Read" | "Partly read" | "Not read" | "Not analysed yet";

/** One row of "What was checked": one log source over the whole period. */
export interface CheckedSource {
  readonly sourceKey: string;
  readonly name: string;
  readonly what: string;
  readonly state: SourceReadState;
  readonly windowsRead: number;
  readonly windowsRecorded: number;
  /** "2026-11-24 04:54" of the last stored line, or null when the answer does not say (UNKNOWN). */
  readonly lastLog: string | null;
  /** Why something was not read (the server's sentences), or what limits a read source; empty when there is nothing to say. */
  readonly reasons: readonly string[];
  /** The stored state words with their counts, for the hover title only: "EVALUATED 3, GAP 1". */
  readonly stateWords: string;
}

const REASONS_SHOWN = 3;
const DAYS_SHOWN = 3;
const STATE_ORDER: readonly SourceReadState[] = ["Partly read", "Not read", "Read", "Not analysed yet"];

/** The states a window can be read in that still have something to say: a young device is read with fewer rules. */
const LIMITED_STATES: readonly string[] = ["BASELINE_LEARNING", "NOT_EVALUABLE"];

function sourceReasons(windows: LogCoverageAnswer["windows"], byState: Readonly<Record<string, number>>, state: SourceReadState): readonly string[] {
  const days = new Map<string, string[]>();
  for (const w of windows) {
    const why = coverageEvaluated(w.state)
      ? (LIMITED_STATES.includes(w.state) ? (w.reason_sentence ?? coverageWord(w.state)) : null)
      : (windowReason(w) ?? coverageWord(w.state));
    if (why !== null) days.set(why, [...(days.get(why) ?? []), w.window_day]);
  }
  if (days.size === 0) {
    // The answer lists no window: the state counts still say why.
    return Object.entries(byState).filter(([s, n]) => n > 0 && !coverageEvaluated(s)).map(([s, n]) => `${coverageWord(s)} (${n} window${n === 1 ? "" : "s"})`);
  }
  const out = [...days.entries()].map(([why, list]) => {
    // A source not analysed at all has one reason for every day: the days add nothing.
    if (state === "Not analysed yet") return why;
    const distinct = [...new Set(list)].sort().reverse();
    const more = distinct.length - DAYS_SHOWN;
    return `${why} (${distinct.slice(0, DAYS_SHOWN).join(", ")}${more > 0 ? `, +${more} more days` : ""})`;
  });
  return out.length > REASONS_SHOWN ? [...out.slice(0, REASONS_SHOWN), `+${out.length - REASONS_SHOWN} more reasons`] : out;
}

/** One row per log source that has a recorded window: those not fully read first, those not analysed last. */
export function checkedSources(c: LogCoverageAnswer, nameOf: (key: string) => string): readonly CheckedSource[] {
  const notAnalysed = notAnalysedSourceKeys(c);
  const keys = [...new Set([...c.sources.map((s) => s.source_key), ...c.windows.map((w) => w.source_key)])];
  const rows = keys.map((sourceKey): CheckedSource => {
    const windows = c.windows.filter((w) => w.source_key === sourceKey);
    const summary = c.sources.find((s) => s.source_key === sourceKey);
    const byState: Record<string, number> = { ...(summary?.by_state ?? {}) };
    if (!summary) for (const w of windows) byState[w.state] = (byState[w.state] ?? 0) + 1;
    const windowsRecorded = summary?.windows_total ?? windows.length;
    const windowsRead = summary?.windows_evaluated ?? windows.filter((w) => coverageEvaluated(w.state)).length;
    const state: SourceReadState = notAnalysed.has(sourceKey)
      ? "Not analysed yet"
      : windowsRead <= 0 ? "Not read" : windowsRead >= windowsRecorded ? "Read" : "Partly read";
    const ends = windows.map((w) => deviceLocalMinute(w.window_end)).filter((t): t is string => t !== null).sort();
    return {
      sourceKey,
      name: nameOf(sourceKey),
      what: SOURCE_DESCRIPTIONS[sourceKey] ?? "No description",
      state,
      windowsRead,
      windowsRecorded,
      lastLog: ends.length > 0 ? ends[ends.length - 1] : null,
      reasons: sourceReasons(windows, byState, state),
      stateWords: Object.entries(byState).map(([s, n]) => `${s} ${n}`).join(", "),
    };
  });
  return rows.sort((a, b) => STATE_ORDER.indexOf(a.state) - STATE_ORDER.indexOf(b.state));
}

const NAMES_SHOWN = 4;
const nameList = (names: readonly string[]) =>
  names.length > NAMES_SHOWN ? `${names.slice(0, NAMES_SHOWN).join(", ")}, +${names.length - NAMES_SHOWN} more` : names.join(", ");

/**
 * The sentence under the headline: what of the last days was not read. It always names the sources that are not analysed,
 * and it never says more than the recorded windows prove.
 */
export function notReadSentence(c: LogCoverageAnswer, nameOf: (key: string) => string): string {
  const s = c.summary;
  const silent = silentDayCount(s);
  if (s.windows_total === 0) return "Not read: no log has been recorded for this device in these days.";
  const rows = checkedSources(c, nameOf);
  const notAnalysed = rows.filter((r) => r.state === "Not analysed yet").map((r) => r.name);
  const gaps = rows.filter((r) => r.state === "Partly read").map((r) => r.name);
  const missed = rows.filter((r) => r.state === "Not read").map((r) => r.name);
  const parts: string[] = [];
  if (notAnalysed.length > 0) parts.push(`${notAnalysed.length} log source${notAnalysed.length === 1 ? "" : "s"} not analysed yet (${nameList(notAnalysed)})`);
  if (missed.length > 0) parts.push(`${nameList(missed)} not read at all`);
  if (gaps.length > 0) parts.push(`parts of ${nameList(gaps)}`);
  const unread = s.windows_total - s.windows_evaluated;
  if (rows.length === 0 && unread > 0) parts.push(`${unread} of ${s.windows_total} recorded windows`);
  if (silent > 0) parts.push(`${silent} day${silent === 1 ? "" : "s"} with no collection record`);
  const history = historyWords(s);
  const head = parts.length > 0 ? `Not read: ${parts.join("; ")}.` : "All recorded logs of these days were read.";
  return history ? `${head} Still learning what is normal (${history}).` : head;
}

/**
 * The first sentence of the screen: the open findings by severity, or why there is nothing to count. "No findings" is only
 * ever said about logs that were read, and never when the list was cut short.
 */
export function findingsHeadline(a: LogFindingsAnswer, coverage: LogCoverageSummary): string {
  const open = a.findings.filter((f) => f.review_state === "OPEN");
  const cut = a.truncated;
  if (open.length > 0) {
    const words = [...new Set(["CRITICAL", "ATTENTION", "INFO", "UNKNOWN", ...open.map((f) => f.severity)])];
    const parts = words.map((w) => [w, open.filter((f) => f.severity === w).length] as const).filter(([, n]) => n > 0).map(([w, n]) => `${n} ${w}`);
    return `${cut ? "At least " : ""}${open.length} open finding${open.length === 1 ? "" : "s"} in the last ${a.days} days: ${parts.join(", ")}.`;
  }
  if (!a.enabled) return "Log detection is switched off: no logs are being checked, so this is not a statement about the device.";
  if (cut) return "No open finding is among those listed, but the list was cut short.";
  if (coverage.windows_evaluated === 0) return `No logs have been checked for this device in the last ${a.days} days, so there is no result.`;
  const others = a.findings.length;
  return others > 0
    ? `No open findings in the logs that were read (last ${a.days} days); ${others} acknowledged, suppressed or closed.`
    : `No findings in the logs that were read (last ${a.days} days).`;
}

/** Says what the number counts: findings in the window that an active suppression holds. */
export function suppressedCountLine(n: number, days: number): string {
  return `${n} suppressed finding${n === 1 ? "" : "s"} in the last ${days} days: still created and counted by the engine, but not in the chip or the open counts`;
}

/** Findings of ATTENTION or above are counted; INFO is listed. */
export function countedFindings(findings: readonly LogFinding[]): readonly LogFinding[] {
  return findings.filter((f) => f.severity === "CRITICAL" || f.severity === "ATTENTION");
}

/**
 * Normalize a `/api/v2/log-findings/chips` response for the Devices list.
 * - Chips are shown ONLY outside the shadow period (`enabled && !shadow`).
 * - When `truncated` is true (the backend hit its 50,000-finding paging bound), per-device counts are partial and any
 *   device emitted as `NO_FINDINGS` may have unread findings past the cutoff, so it is downgraded to `UNKNOWN` (never
 *   green `NO FINDINGS`).
 */
export function normalizeLogChipsAnswer(ans: LogFindingChipsAnswer | null | undefined): {
  readonly chips: ReadonlyMap<string, LogFindingChipData>;
  readonly truncatedNote: string | null;
} {
  if (!ans || ans.enabled !== true || ans.shadow !== false || !Array.isArray(ans.chips)) {
    return { chips: new Map(), truncatedNote: null };
  }
  const truncated = ans.truncated === true;
  const truncatedNote = truncated
    ? (ans.truncated_note?.trim() || "Open findings read limit reached; per-device counts are partial and devices without listed findings are UNKNOWN.")
    : null;
  const entries = ans.chips.map((c): readonly [string, LogFindingChipData] => {
    if (!truncated) return [c.device_id, c];
    if (c.state === "NO_FINDINGS") {
      return [
        c.device_id,
        {
          ...c,
          state: "UNKNOWN",
          severity: null,
          count: 0,
          text: "UNKNOWN: open findings list truncated; unread findings may exist for this device",
        },
      ];
    }
    if (c.state === "FINDINGS") {
      return [
        c.device_id,
        {
          ...c,
          text: `${c.text} (partial — read limit reached)`,
        },
      ];
    }
    return [c.device_id, c];
  });
  return { chips: new Map(entries), truncatedNote };
}

function severityOrder(severity: LogFindingSeverity | null): number {
  switch (severity) {
    case "CRITICAL": return 3;
    case "ATTENTION": return 2;
    case "INFO": return 1;
    default: return 0;
  }
}

/**
 * Aggregate member log-finding chips for a cluster header row (covering both VSX/multi-VSYS clusters where member rows
 * are not rendered and collapsed non-VSX clusters).
 * - Any member with open findings lifts the cluster to `FINDINGS` with the worst severity and summed open finding count.
 * - A cluster is green `NO_FINDINGS` ONLY when every member in the cluster has a chip with `state === "NO_FINDINGS"`.
 * - Partial coverage or any `UNKNOWN` member yields `UNKNOWN`, never green.
 */
export function clusterLogChip(
  members: ReadonlyArray<{ readonly device_id: string; readonly hostname?: string | null }>,
  logChips?: ReadonlyMap<string, LogFindingChipData>,
): LogFindingChipData | undefined {
  if (!logChips || members.length === 0) return undefined;
  const present = members
    .map((member) => ({ member, chip: logChips.get(member.device_id) }))
    .filter((entry): entry is { readonly member: { readonly device_id: string; readonly hostname?: string | null }; readonly chip: LogFindingChipData } =>
      entry.chip !== undefined,
    );
  if (present.length === 0) return undefined;

  const byState: Record<string, number> = {};
  let windowsTotal = 0;
  let windowsEvaluated = 0;
  let silentDays = 0;
  let windowsExpected = 0;
  // The silent-day facts are summed only when every member's answer carries them; one older answer makes them unknown, not zero.
  let silentKnown = true;
  for (const { chip } of present) {
    windowsTotal += chip.coverage.windows_total;
    windowsEvaluated += chip.coverage.windows_evaluated;
    if (typeof chip.coverage.silent_days === "number" && typeof chip.coverage.windows_expected === "number") {
      silentDays += chip.coverage.silent_days;
      windowsExpected += chip.coverage.windows_expected;
    } else {
      silentKnown = false;
    }
    for (const [k, v] of Object.entries(chip.coverage.by_state ?? {})) {
      byState[k] = (byState[k] ?? 0) + v;
    }
  }
  // The cluster's history is the least of its members' (a member with no learning window says null and adds nothing).
  const histories = present.map((e) => e.chip.coverage.history_days_least).filter((n): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0);
  const historyCounts = present.find((e) => typeof e.chip.coverage.history_days_least === "number")?.chip.coverage.history_days_counts;
  const coverage: LogCoverageSummary = {
    windows_total: windowsTotal,
    windows_evaluated: windowsEvaluated,
    by_state: byState,
    counts: present[0].chip.coverage.counts,
    ...(silentKnown ? { silent_days: silentDays, windows_expected: windowsExpected } : {}),
    ...(histories.length > 0 ? { history_days_least: Math.min(...histories), ...(historyCounts ? { history_days_counts: historyCounts } : {}) } : {}),
  };

  const withFindings = present.filter((e) => e.chip.state === "FINDINGS" && e.chip.severity !== null);
  if (withFindings.length > 0) {
    const worst = withFindings.reduce((best, cur) => {
      const bestRank = severityOrder(best.chip.severity);
      const curRank = severityOrder(cur.chip.severity);
      if (curRank !== bestRank) return curRank > bestRank ? cur : best;
      return cur.chip.count > best.chip.count ? cur : best;
    });
    const totalCount = withFindings.reduce((sum, e) => sum + e.chip.count, 0);
    const worstName = worst.member.hostname ?? worst.member.device_id;
    const text = withFindings.length === 1
      ? `${worstName}: ${worst.chip.text}`
      : `${totalCount} open findings across ${withFindings.length} of ${members.length} members; worst ${worstName}: ${worst.chip.text}`;
    return {
      device_id: worst.member.device_id,
      state: "FINDINGS",
      severity: worst.chip.severity,
      count: totalCount,
      text,
      coverage,
    };
  }

  const allNoFindings = present.length === members.length && present.every((e) => e.chip.state === "NO_FINDINGS");
  if (allNoFindings) {
    return {
      device_id: members[0].device_id,
      state: "NO_FINDINGS",
      severity: null,
      count: 0,
      text: `No findings across ${members.length} ${members.length === 1 ? "member" : "members"}`,
      coverage,
    };
  }

  const missing = members.length - present.length;
  const text = missing > 0
    ? `No findings on ${present.length} of ${members.length} members; ${missing} ${missing === 1 ? "member has" : "members have"} no log coverage`
    : `No findings in evaluated windows across ${members.length} members; at least one member is UNKNOWN`;
  return {
    device_id: members[0].device_id,
    state: "UNKNOWN",
    severity: null,
    count: 0,
    text,
    coverage,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Devices list: the "Log detection" filter and the log columns of the Devices CSV (design sections 7.1, 7.4 and 9).
// Everything here works on chips that `normalizeLogChipsAnswer` already let through, so during the shadow period (no chips)
// no filter, count or column is offered. UNKNOWN is never worded or counted as healthy.
// ---------------------------------------------------------------------------------------------------------------------

export type LogFilter = "" | "critical" | "attention" | "unknown" | "findings";

export const LOG_FILTER_VALUES: readonly Exclude<LogFilter, "">[] = ["critical", "attention", "unknown", "findings"];

/** The vendors the log detection engine analyses (design 3.1); a device of any other vendor never carries a log state. */
const LOG_ANALYSED_VENDORS: readonly string[] = ["check_point", "palo_alto"];

export function logAnalysedVendor(vendor: string | null | undefined): boolean {
  return vendor !== null && vendor !== undefined && LOG_ANALYSED_VENDORS.includes(vendor);
}

/** The row label and, per chip, its label prefix and title: the one place these sentences live. */
export const LOG_FILTER_ROW_LABEL = "Log detection";
export const LOG_FILTER_WORDS: Readonly<Record<Exclude<LogFilter, "">, { readonly label: string; readonly title: string }>> = {
  critical: { label: "Critical", title: "Devices whose newest open log finding is CRITICAL (counts devices, not clusters)" },
  attention: { label: "Attention", title: "Devices whose newest open log finding is ATTENTION (counts devices, not clusters)" },
  unknown: {
    label: "UNKNOWN",
    title: "UNKNOWN: the log state of these devices could not be read or is not covered; this is not health (counts devices, not clusters)",
  },
  findings: { label: "Any finding", title: "Devices with at least one open log finding of any severity, INFO included (counts devices, not clusters)" },
};

/** `?log=` accepts only the four values; anything else is no filter. */
export function logFilterFromUrl(value: string | null | undefined): LogFilter {
  return (LOG_FILTER_VALUES as readonly string[]).includes(value ?? "") ? (value as LogFilter) : "";
}

/**
 * Whether one device passes a log filter. `chip` is the device's chip (undefined when it has none). A device with no chip
 * that the engine analyses (`analysed`) while the chips answer was truncated or failed (`readProblem`) is UNKNOWN: its log
 * state could not be read, which is never "no findings". A device the engine does not analyse never matches. NO_FINDINGS
 * matches nothing: it is neither a finding nor UNKNOWN.
 */
export function matchesLogFilter(
  chip: LogFindingChipData | undefined,
  filter: LogFilter,
  context: { readonly analysed: boolean; readonly readProblem: boolean } = { analysed: false, readProblem: false },
): boolean {
  if (filter === "") return true;
  if (!chip) return filter === "unknown" && context.analysed && context.readProblem;
  switch (filter) {
    case "critical": return chip.state === "FINDINGS" && chip.severity === "CRITICAL";
    case "attention": return chip.state === "FINDINGS" && chip.severity === "ATTENTION";
    case "findings": return chip.state === "FINDINGS";
    case "unknown": return chip.state === "UNKNOWN";
    default: return false;
  }
}

/** `matchesLogFilter` for a device row: looks up the chip and the vendor. */
export function deviceMatchesLogFilter(
  device: { readonly device_id: string; readonly vendor_hint?: string | null },
  chips: ReadonlyMap<string, LogFindingChipData>,
  filter: LogFilter,
  readProblem: boolean,
): boolean {
  return matchesLogFilter(chips.get(device.device_id), filter, { analysed: logAnalysedVendor(device.vendor_hint), readProblem });
}

/** The counts the chips print; each counts devices (a cluster's members count one by one). */
export function logFilterCounts(
  devices: ReadonlyArray<{ readonly device_id: string; readonly vendor_hint?: string | null }>,
  chips: ReadonlyMap<string, LogFindingChipData>,
  readProblem: boolean,
): Readonly<Record<Exclude<LogFilter, "">, number>> {
  const counts = { critical: 0, attention: 0, unknown: 0, findings: 0 };
  for (const device of devices) {
    for (const value of LOG_FILTER_VALUES) {
      if (deviceMatchesLogFilter(device, chips, value, readProblem)) counts[value] += 1;
    }
  }
  return counts;
}

export const LOG_CSV_HEADERS: readonly string[] = [
  "log_state", "log_severity", "log_open_findings", "log_windows_evaluated", "log_windows_total", "log_chip_text",
];

/**
 * The six log columns of one Devices CSV row. A device the engine does not analyse has them all empty (the relation does not
 * exist); an analysed device whose chip is missing, or whose state is UNKNOWN, has state UNKNOWN and the facts it could not
 * read written UNKNOWN. `log_chip_text` is the server's own text, as sent (masked for aiview), never rebuilt here.
 */
export function logCsvCells(
  device: { readonly device_id: string; readonly vendor_hint?: string | null },
  chips: ReadonlyMap<string, LogFindingChipData>,
): string[] {
  const chip = chips.get(device.device_id);
  if (!chip) {
    return logAnalysedVendor(device.vendor_hint) ? ["UNKNOWN", "", "UNKNOWN", "UNKNOWN", "UNKNOWN", ""] : ["", "", "", "", "", ""];
  }
  const windows = [String(chip.coverage.windows_evaluated), String(chip.coverage.windows_total)];
  if (chip.state === "UNKNOWN") return ["UNKNOWN", "", "UNKNOWN", ...windows, chip.text];
  return [chip.state, chip.severity ?? "", String(chip.count), ...windows, chip.text];
}
