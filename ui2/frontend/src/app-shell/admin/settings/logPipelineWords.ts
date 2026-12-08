import type { LogPipelineSource, LogPipelineState, LogPipelineStatus } from "../../../auth/adminApi";
import type { Tone } from "../../../ui-kit/tone";

/**
 * The words of the log detection pipeline panel (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.4). Pure functions, no
 * rendering. Every count says what it counts; an unknown value is the word UNKNOWN and never 0; an estimate says it is one;
 * nothing here says healthy, ok or safe, because a chunk that was not indexed is a device-day that is not evaluated.
 */

export const UNKNOWN_WORD = "UNKNOWN";

/** The pill word of each state (not a verdict on the devices: a state of the indexer). */
export const STATE_WORDS: Readonly<Record<LogPipelineState, string>> = {
  OFF: "OFF",
  INDEXING: "INDEXING",
  COMPLETE: "ALL CHUNKS TRIED",
  NO_CHUNKS: "NO CHUNKS",
  UNKNOWN: UNKNOWN_WORD,
};

/** COMPLETE with chunks that were not indexed is a warning, not a plain end state. */
export function stateTone(status: Pick<LogPipelineStatus, "state" | "chunks">): Tone {
  switch (status.state) {
    case "OFF":
      return "neutral";
    case "UNKNOWN":
      return "unknown";
    case "INDEXING":
      return "warn";
    case "NO_CHUNKS":
      return "warn";
    case "COMPLETE":
      return (status.chunks?.not_indexed ?? 0) > 0 ? "warn" : "neutral";
  }
}

/** "1 chunk" / "7 chunks": the noun says what the number counts. */
export function countOf(n: number, noun: string): string {
  return `${n.toLocaleString("en-US")} ${noun}${n === 1 ? "" : "s"}`;
}

/** "25.0%" of lines without a readable device-local time; a missing share is UNKNOWN, never 0. */
export function shareWord(share: number | null | undefined): string {
  if (share === null || share === undefined || !Number.isFinite(share)) return UNKNOWN_WORD;
  return `${(share * 100).toFixed(1)}%`;
}

/** The unparsed cell of one source: "100 of 400 lines (25.0%)" or UNKNOWN when no line was indexed. */
export function unparsedCell(source: Pick<LogPipelineSource, "lines" | "unparsed_lines" | "unparsed_share">): string {
  if (source.unparsed_share === null || source.lines <= 0) return UNKNOWN_WORD;
  return `${source.unparsed_lines.toLocaleString("en-US")} of ${countOf(source.lines, "line")} (${shareWord(source.unparsed_share)})`;
}

/**
 * The age of the newest INDEXED chunk, which is the age of the evidence (the time the chunk was indexed), not the age of this
 * answer. No indexed chunk: UNKNOWN, never "0 minutes ago".
 */
export function newestChunkWord(ageMinutes: number | null | undefined): string {
  if (ageMinutes === null || ageMinutes === undefined || ageMinutes < 0) return `${UNKNOWN_WORD} (no chunk is indexed yet)`;
  if (ageMinutes < 1) return "the newest indexed chunk was indexed less than a minute ago";
  if (ageMinutes < 90) return `the newest indexed chunk was indexed ${countOf(ageMinutes, "minute")} ago`;
  if (ageMinutes < 48 * 60) return `the newest indexed chunk was indexed about ${countOf(Math.round(ageMinutes / 60), "hour")} ago`;
  return `the newest indexed chunk was indexed about ${countOf(Math.round(ageMinutes / 1440), "day")} ago`;
}

/** The one line that answers whether findings are missing because there is nothing or because indexing is not finished. */
export function findingsMeaning(status: LogPipelineStatus): string {
  if (status.state === "OFF") return "Log detection is off: nothing is analysed, so there is no finding count to read.";
  if (status.state === "UNKNOWN" || status.findings === null) return `The finding counts are ${UNKNOWN_WORD}: the pipeline state could not be read.`;
  return status.findings_sentence ?? `${UNKNOWN_WORD}: no sentence for the findings.`;
}

/** Severity words in the order they are listed; a word the server did not send is not shown as 0. */
export const SEVERITY_ORDER: readonly string[] = ["CRITICAL", "ATTENTION", "INFO", "UNKNOWN"];

export function severityLine(by: Readonly<Record<string, number>> | undefined): string {
  if (!by) return UNKNOWN_WORD;
  return SEVERITY_ORDER.filter((k) => k in by).map((k) => `${k} ${by[k]}`).join(" · ");
}

/** A chunk status row is a problem when it holds chunks: its device-days are not evaluated. */
export function statusRowTone(chunks: number): Tone {
  return chunks > 0 ? "warn" : "neutral";
}
