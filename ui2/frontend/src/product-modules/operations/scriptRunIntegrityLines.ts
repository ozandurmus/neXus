/**
 * Words for the integrity lines of a script run's detail: what started the run, and what was recorded about the stored
 * output. Pure functions of a `ScriptRunSummary`; nothing is computed from the output itself.
 *
 * Producing code: `ScriptRunDispatchService` writes the masked, combined stdout/stderr bytes to the artefact store and
 * records `plaintextSha256` and `plaintextBytes` of that artefact (the bytes before encryption) through
 * `ScriptRepository.completeRun`; `ScriptExecutionController` sends them as `output_sha256` and `output_size_bytes`.
 * `scheduled_slot` is the fenced slot of a scheduled fire (contract 3.4).
 */

import type { ScriptRunSummary } from "../../auth/adminApi";
import { PRODUCT_NAME } from "../../brand/product";
import { formatBytes } from "../../ui-kit/bytes";
import { actorLabel } from "../../ui-kit/presenters";
import { formatStamp } from "../../ui-kit/time";

/** What a masked inspection prints for a value the server did not send. */
export const MASKED_ABSENT = "-";

/** The one sentence for a run without a stored output artefact. */
export const NO_STORED_OUTPUT_SENTENCE = "No stored output artefact for this run.";

/**
 * The one sentence for a run whose output is older than the output retention (never an empty box or a dead download).
 * `days` is the stored retention (a security_admin setting, default 30); without it the sentence does not claim a number.
 */
export function outputExpiredSentence(days: number | null | undefined): string {
  if (typeof days !== "number" || !Number.isInteger(days) || days < 1) return "Output expired";
  return `Output expired (kept ${days} ${days === 1 ? "day" : "days"})`;
}

/**
 * True when the server says the run's output is past the retention AND the run had output (an artefact, a tail, or
 * captured stream bytes). A run that never had output keeps the plain "no stored output" sentence.
 */
export function scriptRunOutputExpired(run: ScriptRunSummary): boolean {
  if (run.output_expired !== true) return false;
  return run.has_output || run.output_tail !== null || run.stdout_bytes + run.stderr_bytes > 0;
}

/** The label of the recorded checksum: it is the SHA-256 of the stored artefact's bytes before encryption. */
export const OUTPUT_CHECKSUM_LABEL = "SHA-256 of the stored output, before encryption";

/** How the run started: the slot of a scheduled fire, or the actor of a manual run. */
export function scriptRunTriggerLine(run: ScriptRunSummary, isMasked: boolean): string {
  if (run.trigger_kind === "SCHEDULED") {
    if (run.scheduled_slot) return `Scheduled, slot ${formatStamp(run.scheduled_slot)}`;
    return isMasked ? `Scheduled, slot ${MASKED_ABSENT}` : "Scheduled, slot not recorded";
  }
  if (run.trigger_kind === "MANUAL") return `Run now, requested by ${actorLabel(run.requested_by).label}`;
  return run.trigger_kind;
}

/** The warning a run carries when its declared egress reached an enrolled device's management address directly. */
export interface ScriptRunDeviceEgressWarning {
  /** Same wording as the script form's warning: "Enrolled device egress (N): direct path outside <product> command gates". */
  readonly headline: string;
  /** The opaque device identifiers the server recorded for the run. */
  readonly ids: readonly string[];
}

/**
 * The direct-path warning of a run, or null. An empty or absent `egress_device_targets` (an older run record) says nothing:
 * absence is never worded as "no direct path". The run is never refused for it (PO 2026-11-18).
 */
export function scriptRunDeviceEgressWarning(
  run: Partial<Pick<ScriptRunSummary, "egress_device_targets">>,
): ScriptRunDeviceEgressWarning | null {
  const ids = run.egress_device_targets ?? [];
  if (ids.length === 0) return null;
  return {
    headline: `Enrolled device egress (${ids.length}): direct path outside ${PRODUCT_NAME} command gates`,
    ids,
  };
}

export type ScriptRunStoredOutput =
  | { readonly kind: "none" | "expired"; readonly sentence: string }
  | {
      readonly kind: "stored";
      readonly sizeLine: string;
      readonly checksumLabel: string;
      /** The recorded checksum, or the words saying none was recorded. */
      readonly checksum: string;
      readonly checksumRecorded: boolean;
    };

/** The recorded size and checksum of the stored output. */
export function scriptRunStoredOutput(
  run: ScriptRunSummary,
  isMasked: boolean,
  retentionDays?: number | null,
): ScriptRunStoredOutput {
  if (scriptRunOutputExpired(run)) return { kind: "expired", sentence: outputExpiredSentence(retentionDays) };
  if (!run.has_output) return { kind: "none", sentence: NO_STORED_OUTPUT_SENTENCE };
  const size = run.output_size_bytes;
  const sizeLine =
    size === null
      ? isMasked
        ? MASKED_ABSENT
        : "size not recorded"
      : `${formatBytes(size)} (${size.toLocaleString("en-US")} bytes)`;
  const sha = run.output_sha256;
  return {
    kind: "stored",
    sizeLine,
    checksumLabel: OUTPUT_CHECKSUM_LABEL,
    checksum: sha ?? (isMasked ? MASKED_ABSENT : "no checksum recorded"),
    checksumRecorded: sha !== null,
  };
}

/**
 * One informational sentence when the downloaded text's size differs from the recorded size; empty otherwise. The masked
 * download may legitimately differ, so this is never an error.
 */
export function scriptRunDownloadSizeNote(run: ScriptRunSummary, downloadedBytes: number): string {
  const recorded = run.output_size_bytes;
  if (recorded === null || recorded === downloadedBytes) return "";
  return `The downloaded size differs from the recorded size ${recorded} bytes.`;
}
