import { Box, Chip, FormControlLabel, Radio, RadioGroup, Typography } from "@mui/material";
import type { RuleTighteningResult } from "../../auth/adminApi";

/** A decimal string with thousands separators; a value that is not one is UNKNOWN, never a guess. */
export const wholeNumber = (text: string | undefined) => text && /^\d+$/.test(text) ? text.replace(/\B(?=(\d{3})+$)/g, ",") : "UNKNOWN";

export type Narrowing = NonNullable<RuleTighteningResult["narrowing"]>;
export type NarrowingOption = Narrowing["options"][number];
type CellReport = Narrowing["cells"][number];

const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const texts = (value: unknown): boolean => Array.isArray(value) && value.every(item => typeof item === "string");
const CELL_KEYS = [["SOURCE", "source"], ["DESTINATION", "destination"], ["SERVICE", "service"]] as const;
/** A narrowed cell must hold its values and every other cell must be open, so that a lost value never reads as "as in the rule today". */
const goodRule = (rule: unknown, cells: readonly string[]) => record(rule) && CELL_KEYS.every(([cell, key]) => {
  const value = (rule as Record<string, unknown>)[key];
  return cells.includes(cell) ? Array.isArray(value) && value.length > 0 && texts(value) : value === null || value === undefined;
});
const goodCell = (cell: unknown) => record(cell) && typeof cell.cell === "string" && typeof cell.verdict === "string"
  && typeof cell.observedValues === "number" && typeof cell.lateValues === "number";
const goodOption = (option: unknown) => record(option) && typeof option.id === "string" && texts(option.cells)
  && typeof option.exact === "boolean" && typeof option.available === "boolean"
  // A part that is offered must come with its rules; the exact one uses the rules of the result itself.
  && (!option.available || option.exact || (Array.isArray(option.rules) && option.rules.length > 0
    && option.rules.every(rule => goodRule(rule, option.cells as string[]))));

/** The server's choices; null when there are none or the answer is not in the expected form, so that the screen stays as without them. */
export function readNarrowing(result: RuleTighteningResult): Narrowing | null {
  const value: unknown = result.narrowing;
  if (!record(value) || !Array.isArray(value.cells) || !value.cells.every(goodCell)
    || !Array.isArray(value.options) || value.options.length === 0 || !value.options.every(goodOption)) return null;
  const narrowing = value as unknown as Narrowing;
  // The exact option can be taken only when the result holds its rules.
  const options = narrowing.options.map(option => option.exact && option.available && !result.proposedRules?.length
    ? { ...option, available: false, reason: "" } : option);
  const recommended = options.some(option => option.available && option.id === narrowing.recommended) ? narrowing.recommended : "";
  return { cells: narrowing.cells, options, recommended };
}

const CELL_ORDER = ["SOURCE", "DESTINATION", "SERVICE"];
const CELL_NAMES: Readonly<Record<string, string>> = { SOURCE: "source", DESTINATION: "destination", SERVICE: "service" };
const cellName = (cell: string) => CELL_NAMES[cell] ?? "UNKNOWN";
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
const joined = (words: readonly string[]) => words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;

/** The server's count of ports that may change with every connection; 0 when it is absent or not a count. */
const dynamicCount = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : 0;

export function cellSentence({ cell, verdict, reason, observedValues, growth, lateValues, dynamicPorts }: CellReport): string {
  const name = capital(cellName(cell));
  if (verdict === "KEEP" && reason === "ALREADY_NARROW") return `${name}: already as narrow as the traffic.`;
  const values = `${name}: ${wholeNumber(String(observedValues))} ${observedValues === 1 ? "value" : "different values"}`;
  if (verdict === "NARROW") return `${values}. Can be narrowed.${growth === "STABLE" ? ""
    : growth === "UNKNOWN" ? " The log is too short, or has rows without a time, to see whether new ones keep appearing."
      : growth === "GROWING" ? " New ones keep appearing." : " Whether new ones keep appearing is UNKNOWN."}`;
  if (verdict !== "KEEP") return `${values}. UNKNOWN verdict.`;
  if (reason === "TOO_MANY_VALUES") return `${values}. Better left as it is: too many to list.`;
  if (reason === "STILL_GROWING") return `${values}, ${wholeNumber(String(lateValues))} of them first seen in the last quarter of the period. Better left as it is: new ones keep appearing.`;
  if (reason === "DYNAMIC_PORTS") {
    const count = dynamicCount(dynamicPorts);
    const high = count === 1 ? "1 of them a high port" : `${count === 0 ? "some" : wholeNumber(String(count))} of them high ports`;
    return `${values}, ${high} that may change with every connection. Better left as it is.`;
  }
  return `${values}. Better left as it is: UNKNOWN reason.`;
}

export function optionName({ cells }: NarrowingOption): string {
  const names = cells.map(cellName);
  return names.length === 1 ? `${capital(names[0])} only` : capital(joined(names)) || "UNKNOWN";
}
function optionLabel(option: NarrowingOption): string {
  const needed = typeof option.rulesNeeded === "number" && option.rulesNeeded > 0 ? option.rulesNeeded : null;
  if (option.available) return `${optionName(option)} · ${needed === 1 ? "1 rule" : `${wholeNumber(needed === null ? undefined : String(needed))} rules`} · allows ${wholeNumber(option.combinationsAfter)} combinations`;
  const why = option.reason === "RULE_EXPANSION_LIMIT_EXCEEDED"
    ? `it needs more rules, or longer lists in a rule, than the limit allows${needed === null ? "" : ` (rules needed: ${wholeNumber(String(needed))})`}`
    : option.reason === "VALIDATION_FAILED" ? "its rules did not pass their own check" : "UNKNOWN reason";
  return `${optionName(option)}: not available, ${why}`;
}

/** What the rules of a part option still let through, in one warning. */
export function openCellsWarning(narrowing: Narrowing, option: NarrowingOption): string {
  const open = CELL_ORDER.filter(cell => !option.cells.includes(cell)
    && !narrowing.cells.some(report => report.cell === cell && report.reason === "ALREADY_NARROW")).map(cellName);
  if (open.length === 0) return "These rules do not narrow everything, so they can also allow traffic that was never seen in the log.";
  return `The ${joined(open)} ${open.length === 1 ? "stays as it is" : "stay as they are"} today, so these rules also allow ${joined(open.map(name => `${name}s`))} that were never seen in the log.`;
}

export const DYNAMIC_PORTS_WARNING = "Some of these ports may change with every connection, as in voice and video calls. Ask the application owner for the port range before you write single ports.";
/** Whether the rules of this option write down ports that may change with every connection. */
export const writesDynamicPorts = (narrowing: Narrowing, option: NarrowingOption) => option.cells.includes("SERVICE")
  && narrowing.cells.some(report => report.cell === "SERVICE" && dynamicCount(report.dynamicPorts) > 0);

/** What the log says about each cell, and the choice of what to narrow; the person decides. */
export function NarrowingChoice({ narrowing, selected, onSelect }: {
  readonly narrowing: Narrowing; readonly selected: string; readonly onSelect: (id: string) => void;
}) {
  // The recommended option is listed first, the others in the server's order.
  const options = [...narrowing.options].sort((a, b) => Number(b.id === narrowing.recommended) - Number(a.id === narrowing.recommended));
  return <>
    <Typography variant="subtitle2" sx={{ mt: 1.5 }}>What the log says</Typography>
    <Box component="ul" aria-label="What the log says" sx={{ m: 0, mt: 0.5, pl: 2.5 }}>
      {narrowing.cells.map((cell, i) => <li key={i}><Typography variant="body2">{cellSentence(cell)}</Typography></li>)}</Box>
    <Typography variant="subtitle2" sx={{ mt: 1.5 }}>What to narrow</Typography>
    <RadioGroup aria-label="What to narrow" value={selected} onChange={(_e, value) => onSelect(value)}>
      {options.map(option => <FormControlLabel key={option.id} value={option.id} disabled={!option.available} control={<Radio size="small" />}
        label={<Box component="span" sx={{ display: "inline-flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
          <Typography component="span" variant="body2">{optionLabel(option)}</Typography>
          {option.id === narrowing.recommended && <Chip size="small" color="primary" variant="outlined" label="Recommended" />}
        </Box>} />)}
    </RadioGroup>
    {narrowing.recommended === "" && <Typography variant="body2" sx={{ mt: 0.5 }}>
      {narrowing.options.some(option => option.available)
        ? "Overwatch recommends none of these. Choose one yourself."
        : "None of these is available; each line says why. Analyse a shorter period or fewer rows."}</Typography>}
  </>;
}
