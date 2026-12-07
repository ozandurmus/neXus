import { formatStamp } from "./time";

/**
 * UI Design Language v2, shared formatting (PO poll 2026-12-07): one way to write a count, a share, a joined line, a
 * stamp and a missing value. A missing value is the word UNKNOWN, never blank and never 0 (0 is a counted fact).
 * `time.ts` (stamps, ages, durations) and `plural.ts` stay the owners of their own helpers; this file reuses them.
 */
export const UNKNOWN_WORD = "UNKNOWN";
/** The middle-dot joiner, with the spaces: `12 rules · 3 changed`. */
export const DOT_JOINER = " · ";

const isNumber = (value: number | null | undefined): value is number => typeof value === "number" && Number.isFinite(value);

/** `1,234`; `0` stays `0`; absent or not finite is `UNKNOWN`. */
export function formatCount(value: number | null | undefined): string {
  return isNumber(value) ? value.toLocaleString("en-US", { maximumFractionDigits: 0 }) : UNKNOWN_WORD;
}

/** A share with one decimal, `12.5%`; `UNKNOWN` when either side is absent or the denominator is not positive. */
export function formatPercent(part: number | null | undefined, whole: number | null | undefined): string {
  if (!isNumber(part) || !isNumber(whole) || whole <= 0 || part < 0) return UNKNOWN_WORD;
  return `${((part / whole) * 100).toFixed(1)}%`;
}

/** The denominator text for a tooltip or aria-label: `1,200 of 9,600 rules`; `UNKNOWN` when it cannot be stated. */
export function percentDenominator(part: number | null | undefined, whole: number | null | undefined, noun?: string): string {
  if (!isNumber(part) || !isNumber(whole) || whole <= 0 || part < 0) return UNKNOWN_WORD;
  return `${formatCount(part)} of ${formatCount(whole)}${noun ? ` ${noun}` : ""}`;
}

/** Both halves of a share in one call: visible `text`, and `detail` for the tooltip / aria-label. */
export function formatShare(part: number | null | undefined, whole: number | null | undefined, noun?: string): { readonly text: string; readonly detail: string } {
  return { text: formatPercent(part, whole), detail: percentDenominator(part, whole, noun) };
}

/** Joins the present parts with the middle dot; null, undefined, false and blank parts are dropped, never rendered as gaps. */
export function joinDot(parts: readonly (string | number | null | undefined | false)[]): string {
  return parts
    .filter((part): part is string | number => part !== null && part !== undefined && part !== false)
    .map(String)
    .filter((part) => part.trim() !== "")
    .join(DOT_JOINER);
}

/** The product stamp in GMT+3 (`2026-10-18 06:49 GMT+3`); `UNKNOWN` when absent. One implementation: `time.formatStamp`. */
export function formatTimestamp(iso: string | null | undefined): string {
  return formatStamp(iso);
}

/** A text value, or `UNKNOWN` when it is absent or blank. */
export function orUnknown(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return UNKNOWN_WORD;
  const text = String(value);
  return text.trim() === "" ? UNKNOWN_WORD : text;
}
