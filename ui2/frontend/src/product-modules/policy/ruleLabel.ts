/**
 * The one rule label of every policy screen (PI amendment 2026-12-09 section 9 item 1): the rule number, then the rule's
 * name when it is not empty, otherwise its comment when not empty, otherwise the number alone. Whitespace-only text is
 * empty. No placeholder word for a missing name is ever produced. Mirrors the Java `RuleLabel` used by reports, CSV and the CLI.
 * Callers pass the name and comment the masked projection gave them; nothing is masked here.
 */
export type RuleNumber = number | string | null | undefined;

/** Screen-only shortening of a long comment; the full text belongs in a tooltip. Exports never use it. */
export const RULE_LABEL_SCREEN_MAX = 80;

const clean = (text: string | null | undefined): string => (typeof text === "string" ? text.trim() : "");

/** The name part: the name, else the comment, else "". UNKNOWN stays text as the source wrote it. */
export function ruleLabelText(name?: string | null, comment?: string | null): string {
  return clean(name) || clean(comment);
}

const numberText = (number: RuleNumber, hash: boolean): string => {
  const mark = hash ? "#" : "";
  if (number === null || number === undefined || number === "") return "";
  if (typeof number === "number") return number > 0 ? `${mark}${number}` : "";
  return number.trim() ? `${mark}${number.trim()}` : "";
};

export interface RuleLabelOptions {
  /** Print the number as `#12` (the Insights wording) instead of `12`. */
  readonly hash?: boolean;
}

/** `#12 · name`, `#12 · comment`, `#12`; the text alone when the number is unknown. Full text, never shortened. */
export function ruleLabel(number: RuleNumber, name?: string | null, comment?: string | null, options: RuleLabelOptions = {}): string {
  const num = numberText(number, options.hash === true);
  const text = ruleLabelText(name, comment);
  if (!num) return text || (options.hash === true ? "#?" : "?");
  return text ? `${num} · ${text}` : num;
}

/** The label as the screen prints it (comment text shortened) with the full label for the tooltip / detail. */
export function ruleLabelParts(number: RuleNumber, name?: string | null, comment?: string | null, options: RuleLabelOptions = {}): { readonly short: string; readonly full: string } {
  const full = ruleLabel(number, name, comment, options);
  const num = numberText(number, options.hash === true);
  const text = ruleLabelText(name, comment);
  if (text.length <= RULE_LABEL_SCREEN_MAX) return { short: full, full };
  const cut = `${text.slice(0, RULE_LABEL_SCREEN_MAX - 1).trimEnd()}…`;
  return { short: num ? `${num} · ${cut}` : cut, full };
}
