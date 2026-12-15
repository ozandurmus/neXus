import type {
  LogPipelineCollection,
  LogPipelineCollectionKnown,
  LogPipelineCollectionSource,
  LogPipelineSource,
  LogPipelineState,
  LogPipelineStatus,
} from "../../../auth/adminApi";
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

/** The run outcomes that are not a failure to collect; every other outcome is shown in the warning tone, never green. */
export const COLLECTION_OK_OUTCOMES: readonly string[] = ["COLLECTED", "NO_NEW_DATA"];

/** The reason word of the one surfaced run reason, in plain form. */
export const LOW_SPACE_WORDS = "artefact volume low on space";

/**
 * What the refused runs of one source saw of the volume (V392): "the lowest free space a refused run saw: 9 % (guard 25 %)", or the
 * plain statement that older runs did not record it. Null is UNKNOWN and never printed as 0.
 */
export function lowSpaceSeenWord(source: Pick<LogPipelineCollectionSource, "lowest_free_percent" | "guard_percent_newest">): string {
  const free = source.lowest_free_percent;
  if (free === null || free === undefined || !Number.isFinite(free)) return "older runs did not record the free space";
  const guard = source.guard_percent_newest;
  const guardWord = guard === null || guard === undefined || !Number.isFinite(guard) ? UNKNOWN_WORD : `${guard} %`;
  return `the lowest free space a refused run saw: ${free} % (guard ${guardWord})`;
}

/** A non-OK outcome that holds runs is a warning; an outcome with no run, or an OK outcome, is neutral (there is no green here). */
export function outcomeTone(outcome: string, runs: number): Tone {
  return runs > 0 && !COLLECTION_OK_OUTCOMES.includes(outcome) ? "warn" : "neutral";
}

/** The collection object when it is a readable answer with numbers; null for a missing key or the UNKNOWN object. */
export function collectionKnown(c: LogPipelineCollection | null | undefined): LogPipelineCollectionKnown | null {
  if (!c || c.state === "UNKNOWN") return null;
  return c;
}

/** The age of the newest run record, which is the age of the evidence. No run: UNKNOWN, never "0 minutes ago". */
export function newestRunWord(ageMinutes: number | null | undefined): string {
  if (ageMinutes === null || ageMinutes === undefined || ageMinutes < 0) return `newest run ${UNKNOWN_WORD}`;
  if (ageMinutes < 1) return "newest run less than a minute ago";
  if (ageMinutes < 90) return `newest run ${ageMinutes} min ago`;
  if (ageMinutes < 48 * 60) return `newest run ${Math.round(ageMinutes / 60)} h ago`;
  return `newest run ${Math.round(ageMinutes / 1440)} days ago`;
}

/** The outcomes of one source that hold runs, in the order the server sent them: [outcome, runs]. */
export function sourceOutcomes(source: Pick<LogPipelineCollectionSource, "outcomes">): readonly (readonly [string, number])[] {
  return Object.entries(source.outcomes).filter(([, runs]) => runs > 0);
}
