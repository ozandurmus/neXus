import type { LogFinding, LogFindingSeverity } from "../../auth/adminApi";
import { findingTitle, layerBKinds, worstIncidentSeverity } from "./logFindingsModel";

/**
 * The findings table of the device Logs tab (PO 2026-12-23): one row per distinct finding, not one card per occurrence.
 * A row is the same marker (or message template), the same log source and the same severity; its occurrences are the
 * stored findings (one per device-day and key) and nothing of them is dropped. Pure functions, no fetch.
 *
 * "What happened" says what the marker matches (design section 3.2, the closed marker list) or what the source wrote
 * about itself (its severity and event word). It never names a cause, and a marker without a sentence says so.
 */

/** What each closed marker matches, in plain words (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 3.2). */
const MARKER_WORDS: Readonly<Record<string, string>> = {
  "hw.edac.ce": "Memory error corrected by the hardware (EDAC CE)",
  "hw.edac.ue": "Memory error the hardware could not correct (EDAC UE)",
  "hw.mce": "The kernel logged a hardware error (machine check)",
  "kern.panic": "The kernel logged a panic",
  "kern.oops": "The kernel logged an oops or BUG",
  "kern.oom": "Out of memory: the kernel killed a process",
  "io.error": "Disk input or output (I/O) error",
  "fs.readonly": "A file system was remounted read-only",
  "disk.medium": "A disk reported a read error or hardware error",
  "disk.ata": "A disk link (ATA) logged an exception or a failed command",
  "disk.offline": "I/O refused: a disk is offline or not ready",
  "disk.smart": "The disk self-monitoring (SMART) reported a failed test or unreadable sectors",
  "raid.degraded": "A RAID array reported a failed or removed disk",
  "raid.ctrl": "The RAID controller reported a fault state",
};

const PAN_PREFIX = "sev.pan.";
const CP_PREFIX = "sev.cp.";

const CP_LEVEL_WORDS: Readonly<Record<string, string>> = {
  emerg: "an emergency", alert: "an alert", crit: "a critical", err: "an error", warning: "a warning", notice: "a notice",
  info: "an informational", debug: "a debug",
};

const TEMPLATE_WORDS: Readonly<Record<string, string>> = {
  NEW_ON_DEVICE: "a message not logged by this device before",
  FLEET_RARE: "a message rarely seen on similar devices",
  RATE_SPIKE: "a message logged far more often than usual",
  SILENCE: "a periodic message stopped appearing",
  BOOT_BURST: "more of a message than usual after a restart",
};

/** The distinct non-empty values, in first-seen order. */
const distinct = (values: readonly string[]): readonly string[] => [...new Set(values.filter((v) => v !== ""))];

const listed = (values: readonly string[], shown = 2) =>
  values.length > shown ? `${values.slice(0, shown).join(", ")}, +${values.length - shown} more` : values.join(", ");

const isTemplateFinding = (f: LogFinding): boolean => f.layer === "B" || Boolean(f.layer_b);

/** The sentence of a row: what was logged, from the marker or the template kinds of its occurrences. */
export function whatHappened(occurrences: readonly LogFinding[]): string {
  const first = occurrences[0];
  if (!first) return "";
  if (isTemplateFinding(first)) {
    const kinds = distinct(occurrences.flatMap((f) => [...layerBKinds(f)]));
    const words = kinds.map((k) => TEMPLATE_WORDS[k] ?? `an unusual message (${k})`);
    const text = words.length > 0 ? words.slice(0, 2).join("; ") : "an unusual message";
    return text.charAt(0).toUpperCase() + text.slice(1);
  }
  const marker = first.marker_id;
  const keys = distinct(occurrences.map((f) => f.key_token));
  if (marker.startsWith(PAN_PREFIX)) {
    const level = marker.slice(PAN_PREFIX.length);
    const article = /^[aeiou]/i.test(level) ? "an" : "a";
    const type = keys.length === 0 ? "type not recorded" : `${keys.length === 1 ? "type" : "types"} ${listed(keys)}`;
    return `PAN-OS system log reported ${article} ${level} event, ${type}`;
  }
  if (marker.startsWith(CP_PREFIX)) {
    const level = marker.slice(CP_PREFIX.length);
    const word = CP_LEVEL_WORDS[level] ?? `a ${level}`;
    const from = keys.length === 0 ? "program not recorded" : `${keys.length === 1 ? "program" : "programs"} ${listed(keys)}`;
    return `Gaia syslog reported ${word} message, ${from}`;
  }
  return MARKER_WORDS[marker] ?? `A log line matched marker ${marker || "UNKNOWN"}; there is no description for it yet`;
}

/** The raw words under the sentence: the template text or the marker with its key; several keys are counted, not guessed. */
export function rawText(occurrences: readonly LogFinding[]): string {
  const first = occurrences[0];
  if (!first) return "";
  if (isTemplateFinding(first)) return first.layer_b?.template_text || findingTitle(first);
  const keys = distinct(occurrences.map((f) => f.key_token));
  return keys.length > 1 ? `${first.marker_id} (${keys.length} different keys)` : findingTitle(first);
}

/** "2026-11-24 04:54" from a device-local stamp; null when it is not that shape. */
export function localMinute(value: string | null | undefined): string | null {
  const m = typeof value === "string" ? /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/.exec(value) : null;
  return m ? `${m[1]} ${m[2]}` : null;
}

const newestFirst = (a: LogFinding, b: LogFinding) => (localMinute(b.window_end) ?? "").localeCompare(localMinute(a.window_end) ?? "");

/** CRITICAL, ATTENTION, then a word this screen does not know (UNKNOWN is never put behind INFO), then INFO. */
const SEVERITY_RANK: Readonly<Record<string, number>> = { CRITICAL: 3, ATTENTION: 2, INFO: 0 };
export const severityRank = (severity: string) => SEVERITY_RANK[severity] ?? 1;

const STATE_WORDS: Readonly<Record<string, string>> = { OPEN: "open", ACKNOWLEDGED: "acknowledged", SUPPRESSED: "suppressed", CLOSED: "closed" };

/** "Open", or "3 open, 5 acknowledged" when the occurrences differ. */
export function stateWords(occurrences: readonly LogFinding[]): string {
  const states = distinct(occurrences.map((f) => f.review_state));
  if (states.length === 1) {
    const word = STATE_WORDS[states[0]] ?? states[0];
    return word.charAt(0).toUpperCase() + word.slice(1);
  }
  return ["OPEN", "ACKNOWLEDGED", "SUPPRESSED", "CLOSED", ...states.filter((s) => !(s in STATE_WORDS))]
    .map((s) => [s, occurrences.filter((f) => f.review_state === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n} ${STATE_WORDS[s] ?? s}`)
    .join(", ");
}

/** The occurrences an acknowledgement can be sent for: open and above INFO (the rule of the single Acknowledge button). */
export function acknowledgeable(f: LogFinding): boolean {
  return f.review_state === "OPEN" && f.severity !== "INFO";
}

export interface FindingRowModel {
  readonly key: string;
  readonly severity: LogFindingSeverity;
  readonly sourceKey: string;
  /** Newest first. */
  readonly occurrences: readonly LogFinding[];
  readonly what: string;
  readonly raw: string;
  /** The counted log lines of all occurrences. */
  readonly lines: number;
  /** The end of the newest occurrence, device-local; null when no time could be read. */
  readonly lastSeen: string | null;
  readonly state: string;
}

/** The identity of a row: the marker or the template, the source and the severity. Never the device, the day or the incident. */
export function rowKey(f: LogFinding): string {
  const rule = isTemplateFinding(f) ? `template:${f.layer_b?.template_id || f.key_token || f.marker_id}` : `marker:${f.marker_id}`;
  return `${rule}|${f.source_key}|${f.severity}`;
}

/** One row per distinct finding, worst first, then the newest. */
export function findingRows(findings: readonly LogFinding[]): readonly FindingRowModel[] {
  const groups = new Map<string, LogFinding[]>();
  for (const f of findings) {
    const key = rowKey(f);
    const list = groups.get(key);
    if (list) list.push(f);
    else groups.set(key, [f]);
  }
  return [...groups.entries()]
    .map(([key, list]): FindingRowModel => {
      const occurrences = [...list].sort(newestFirst);
      return {
        key,
        severity: occurrences[0].severity,
        sourceKey: occurrences[0].source_key,
        occurrences,
        what: whatHappened(occurrences),
        raw: rawText(occurrences),
        lines: occurrences.reduce((sum, f) => sum + f.counts.lines, 0),
        lastSeen: localMinute(occurrences[0].window_end),
        state: stateWords(occurrences),
      };
    })
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (b.lastSeen ?? "").localeCompare(a.lastSeen ?? ""));
}

export interface Incident {
  /** The server's group id: a filter key only, never printed. */
  readonly group: string;
  /** 1 is the newest incident of the list. */
  readonly number: number;
  readonly members: readonly LogFinding[];
}

/**
 * The incidents of the shown list: groups of two or more findings with the same non-empty `incident_group` (design 3.4
 * rule 2), numbered newest first. A lone finding and an older server's empty group are no incident.
 */
export function incidentsOf(findings: readonly LogFinding[]): readonly Incident[] {
  const groups = new Map<string, LogFinding[]>();
  for (const f of findings) {
    const id = typeof f.incident_group === "string" ? f.incident_group : "";
    if (id === "") continue;
    const list = groups.get(id);
    if (list) list.push(f);
    else groups.set(id, [f]);
  }
  const latest = (members: readonly LogFinding[]) => members.map((f) => localMinute(f.window_end) ?? "").sort().reverse()[0];
  return [...groups.entries()]
    .filter(([, members]) => members.length > 1)
    .sort(([, a], [, b]) => latest(b).localeCompare(latest(a))
      || severityRank(worstIncidentSeverity(b)) - severityRank(worstIncidentSeverity(a)))
    .map(([group, members], i) => ({ group, number: i + 1, members }));
}
