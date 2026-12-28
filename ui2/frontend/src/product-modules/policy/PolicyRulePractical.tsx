import { useState, type ReactNode } from "react";
import { Alert, Box, Button, FormControlLabel, Switch, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import type { RuleTighteningResult } from "../../auth/adminApi";
import { downloadText } from "../../ui-kit/csv";
import { m3 } from "../../theme/m3Theme";
import { RulesTable, combinationWords, counted, seenCsv, type Ticks } from "./PolicyRuleTable";

export type Practical = NonNullable<RuleTighteningResult["practical"]>;
export type Finding = Practical["findings"][number];
export type Level = NonNullable<Practical["levels"]>[number];
export type LevelId = "EXACT_CLEAN" | "FEWEST";
export type ProposalView = "practical" | "exact" | LevelId;

const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const texts = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === "string");
const numbers = (value: Record<string, unknown>, keys: readonly string[]) => keys.every(key => typeof value[key] === "number");
const goodFinding = (f: unknown) => record(f) && typeof f.id === "string" && typeof f.kind === "string" && typeof f.applied === "boolean"
  && typeof f.effect === "string" && texts(f.values) && numbers(f, ["valuesTotal", "distinctFlows", "flowCount", "daysSeen"])
  && typeof f.firstSeen === "string" && typeof f.lastSeen === "string"
  && (f.effect !== "NETWORK" || (typeof f.network === "string" && typeof f.networkAddresses === "number"
    && (f.networkName === null || f.networkName === undefined || typeof f.networkName === "string")))
  && (f.scanDay === undefined || typeof f.scanDay === "string")
  && [f.scanDestinations, f.scanPorts].every(n => n === undefined || typeof n === "number");
const goodRule = (r: unknown) => record(r) && [r.source, r.destination, r.service].every(cell => texts(cell) && cell.length > 0)
  && numbers(r, ["distinctFlows", "flowCount", "daysSeen"]) && typeof r.unobservedCombinations === "string";
const goodReplay = (r: unknown) => r === null || (record(r) && numbers(r, ["learnedDays", "replayedDays", "replayedCount", "exactCut", "practicalCut"]));

/** The practical proposal; null when absent or not in the expected form, so that the screen stays as without it. */
export function readPractical(result: RuleTighteningResult): Practical | null {
  const value: unknown = result.practical;
  if (!record(value) || !Array.isArray(value.findings) || !value.findings.every(goodFinding) || !Array.isArray(value.rules) || !value.rules.every(goodRule)
    || !numbers(value, ["rulesExact", "rulesPractical", "coveredFlows", "coveredCount", "leftOutFlows", "leftOutCount"])
    || typeof value.unobservedCombinations !== "string" || !goodReplay(value.replay) || !texts(value.reasons)) return null;
  return value as unknown as Practical;
}

const LEVEL_IDS: readonly string[] = ["EXACT_CLEAN", "FEWEST"];
const goodLevelReplay = (r: unknown) => r === null || (record(r) && numbers(r, ["learnedDays", "replayedDays", "replayedCount", "cut"]));
const goodLevel = (l: unknown) => record(l) && typeof l.id === "string" && LEVEL_IDS.includes(l.id) && Array.isArray(l.rules) && l.rules.every(goodRule)
  && numbers(l, ["ruleCount", "coveredFlows", "coveredCount", "leftOutFlows", "leftOutCount"]) && typeof l.unobservedCombinations === "string"
  && goodLevelReplay(l.replay) && texts(l.reasons);

/** The further levels that are in the expected form; an answer without them, or with a broken one, shows the proposals it can. */
export function readLevels(practical: Practical): readonly Level[] {
  const value: unknown = practical.levels;
  return Array.isArray(value) ? value.filter(goodLevel) as Level[] : [];
}

const rulesWord = (count: number) => count === 1 ? "1 rule" : `${counted(count) ?? "UNKNOWN"} rules`;
const PROPOSALS: readonly { view: ProposalView; name: string; words: string }[] = [
  { view: "practical", name: "Practical", words: "Leaves out what looks like scans and one-off access, writes networks for changing addresses and merges similar rules. May open traffic that was not seen." },
  { view: "exact", name: "Exact", words: "Only what the log shows. Breaks when an address changes." },
];

const LEVEL_NAMES: Readonly<Record<LevelId, string>> = { EXACT_CLEAN: "Exact without noise", FEWEST: "Fewest rules" };
const LEVEL_REASON_WORDS: Readonly<Record<string, string>> = {
  RULE_LIMIT_EXCEEDED: "More rules are needed than the limit allows.",
  ENTRY_LIMIT_EXCEEDED: "Longer lists are needed than the limit allows.",
  ONLY_LEFT_OUT_FLOWS: "Nothing is left after what the findings leave out.",
  ANALYSIS_BUDGET_EXCEEDED: "This level needs more work than one analysis may use.",
  LEVEL_CHECK_FAILED: "This level did not pass its own check and is withheld.",
};
const levelReason = (code: string) => LEVEL_REASON_WORDS[code] ?? "UNKNOWN reason.";

/** One sentence per further level: what it leaves out and what it opens beyond the traffic seen. */
function levelWords(level: Level): string {
  if (level.reasons.length > 0) return `Not available. ${level.reasons.map(levelReason).join(" ")}`;
  const left = level.leftOutFlows === 0 ? "nothing" : plural(level.leftOutFlows, "observed combination", "observed combinations");
  const opened = `${combinationWords(level.unobservedCombinations) ?? "UNKNOWN"} ${level.unobservedCombinations === "1" ? "combination" : "combinations"} beyond the traffic seen`;
  return level.id === "EXACT_CLEAN" ? `The log without what the findings mark as noise: leaves out ${left} and opens ${opened}.`
    : `Writes known networks and merges more: leaves out ${left} and opens ${opened}. This is the widest of the four.`;
}

/** With further levels the entries stand from strict to wide; without them the two are as before. */
function entries(practical: Practical): readonly { view: ProposalView; name: string; words: string; rules: number }[] {
  const two = PROPOSALS.map(p => ({ ...p, rules: p.view === "exact" ? practical.rulesExact : practical.rulesPractical }));
  const levels = readLevels(practical);
  if (levels.length === 0) return two;
  const level = (id: LevelId) => levels.filter(l => l.id === id).slice(0, 1)
    .map(l => ({ view: id as ProposalView, name: LEVEL_NAMES[id], words: levelWords(l), rules: l.ruleCount }));
  return [...two.filter(p => p.view === "exact"), ...level("EXACT_CLEAN"), ...two.filter(p => p.view === "practical"), ...level("FEWEST")];
}

export function ProposalChoice({ practical, view, disabled, onView }: {
  readonly practical: Practical; readonly view: ProposalView; readonly disabled: boolean; readonly onView: (view: ProposalView) => void;
}) {
  const shown = entries(practical);
  return <Box sx={{ mt: 1.5 }}>
    <ToggleButtonGroup exclusive size="small" color="primary" aria-label="Which proposal" value={view} disabled={disabled} sx={{ flexWrap: "wrap" }}
      onChange={(_e, value: ProposalView | null) => { if (value) onView(value); }}>
      {shown.map(p => <ToggleButton key={p.view} value={p.view} aria-describedby={`proposal-${p.view}`} sx={{ textTransform: "none" }}>
        {p.name} ({rulesWord(p.rules)})</ToggleButton>)}
    </ToggleButtonGroup>
    {shown.map(p => <Typography key={p.view} id={`proposal-${p.view}`} variant="body2" sx={{ mt: 0.5, color: p.view === view ? "inherit" : m3.onSurfaceVar }}>
      {p.name}: {p.words}</Typography>)}
  </Box>;
}

const LEVEL_FILES: Readonly<Record<LevelId, string>> = { EXACT_CLEAN: "narrower-rules-exact-without-noise.csv", FEWEST: "narrower-rules-fewest.csv" };

/** A further level: what it covers and opens, and its rules. Its findings and switches are those of the practical proposal. */
export function LevelProposal({ level, countMapped, busy, ticks, action }: {
  readonly level: Level; readonly countMapped: boolean; readonly busy: boolean; readonly ticks?: Ticks; readonly action?: ReactNode;
}) {
  const { rules, replay, reasons } = level;
  const id = level.id as LevelId;
  const times = (count: number) => countMapped ? plural(count, "time seen", "times seen") : plural(count, "log row", "log rows");
  return <>
    {rules.length > 0 && <Typography variant="body2" sx={{ mt: 1 }}>Covers {plural(level.coveredFlows, "observed combination", "observed combinations")} ({times(level.coveredCount)}), leaves out {counted(level.leftOutFlows) ?? "UNKNOWN"} ({times(level.leftOutCount)}). Combinations opened that were not observed: {combinationWords(level.unobservedCombinations) ?? "UNKNOWN"}.</Typography>}
    {replay && <Typography variant="body2" sx={{ mt: 0.5 }}>Tried on the last {counted(replay.replayedDays)} days with rules from the first {counted(replay.learnedDays)}: this level would cut {counted(replay.cut)} connections.</Typography>}
    <Typography variant="body2" sx={{ mt: 0.5 }}>The switches under Practical apply here too.</Typography>
    {reasons.map(code => <Alert key={code} severity="warning" sx={{ mt: 1 }}>{levelReason(code)}</Alert>)}
    {rules.length > 0 && <>
      <Typography variant="subtitle2" sx={{ mt: 1.5 }}>{rulesWord(rules.length)}</Typography>
      <RulesTable key={id} rules={rules} seenColumns={{ countMapped, unobserved: true }} ticks={ticks} />
      <Button size="small" variant="outlined" sx={{ mt: 1 }} disabled={busy}
        onClick={() => downloadText(LEVEL_FILES[id], seenCsv(rules, countMapped, true))}>Export rules (CSV)</Button>
      {action}
    </>}
    <Typography variant="body2" sx={{ mt: 1 }}>{LEVEL_NAMES[id]} rules are exported as CSV for now; only exact rules can be sent to approval.</Typography>
  </>;
}

const TITLES: Readonly<Record<string, string>> = {
  FIREWALL_OWN_ADDRESS: "Traffic to the firewall itself left out",
  PORT_SWEEP: "Looks like a port scan, left out",
  SCANNING_SOURCE: "Looks like a scan: many servers or ports in one day",
  CLIENT_SOURCE: "Personal client addresses left out",
  RARE_FLOW: "Seen on one day only, left out",
  STOPPED_SOURCE: "Sources without recent traffic left out",
  CHANGING_ADDRESSES: "Changing addresses written as a network",
  SIMILAR_RULES: "Similar rules merged",
};
/** How many values a finding shows before it is opened. */
const FIRST_VALUES = 5;
const plural = (count: number, one: string, many: string) => `${counted(count) ?? "UNKNOWN"} ${count === 1 ? one : many}`;

function findingNumbers(f: Finding, countMapped: boolean): string {
  return [
    plural(f.distinctFlows, "combination", "combinations"),
    countMapped ? `seen ${plural(f.flowCount, "time", "times")}` : plural(f.flowCount, "log row", "log rows"),
    ...(f.daysSeen > 0 ? [`on ${plural(f.daysSeen, "day", "days")}`] : []),
    ...(f.firstSeen && f.lastSeen ? [`${f.firstSeen} to ${f.lastSeen}`] : []),
  ].join(" · ");
}

function FindingRow({ finding, on, countMapped, disabled, onToggle }: {
  readonly finding: Finding; readonly on: boolean; readonly countMapped: boolean; readonly disabled: boolean; readonly onToggle: (on: boolean) => void;
}) {
  const [all, setAll] = useState(false);
  const { values, valuesTotal } = finding;
  const title = TITLES[finding.kind] ?? finding.kind;
  // A finding of one source (id "KIND:address") names it, so that each switch is told apart.
  const source = (finding.kind === "PORT_SWEEP" || finding.kind === "SCANNING_SOURCE") && finding.id.includes(":") ? values[0] : undefined;
  const scan = finding.kind === "SCANNING_SOURCE" && source !== undefined;
  const name = finding.network ? `${title} (${finding.network})` : scan ? `Leave out the scan accesses of ${source}` : source ? `${title} (${source})` : title;
  const listed = all ? values : values.slice(0, FIRST_VALUES);
  const showAll = valuesTotal > values.length ? `Show ${values.length} of ${counted(valuesTotal)}` : `Show all ${values.length}`;
  return <Box component="li" sx={{ display: "flex", gap: 1, alignItems: "flex-start", py: 0.5, borderBottom: `1px solid ${m3.outlineVar}` }}>
    <Switch size="small" checked={on} disabled={disabled} inputProps={{ role: "switch", "aria-label": name }} onChange={e => onToggle(e.target.checked)} />
    <Box sx={{ minWidth: 0, overflowWrap: "anywhere" }}>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{title}</Typography>
      {finding.effect === "NETWORK" && <Typography variant="body2">{finding.network}{finding.networkName ? ` · ${finding.networkName}` : ""} · {plural(valuesTotal, "address", "addresses")} seen, {counted(finding.networkAddresses) ?? "UNKNOWN"} in the network</Typography>}
      {scan && <>
        <Typography variant="body2">{source}{finding.scanDay ? `: on ${finding.scanDay} reached ${plural(finding.scanDestinations ?? NaN, "server", "servers")} on ${plural(finding.scanPorts ?? NaN, "port", "ports")}` : ""}. Give these accesses?</Typography>
        <Typography variant="body2">Switch on: left out of the rules. Switch off: these accesses are given.</Typography>
      </>}
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{findingNumbers(finding, countMapped)}</Typography>
      {!scan && values.length > 0 && <Typography variant="body2">{listed.join(", ")}{listed.length < values.length ? ", …" : ""}
        {values.length > FIRST_VALUES && <Button size="small" sx={{ ml: 0.5, p: 0, minWidth: 0, verticalAlign: "baseline" }} aria-expanded={all}
          aria-label={`${all ? "Show fewer" : showAll} values of ${name}`} onClick={() => setAll(!all)}>{all ? "Show fewer" : showAll}</Button>}</Typography>}
      {finding.effect === "LEFT_OUT" && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>Confirm with the owner.</Typography>}
    </Box>
  </Box>;
}

export function replayWords({ learnedDays, replayedDays, exactCut, practicalCut }: NonNullable<Practical["replay"]>): string {
  return `Tried on the last ${counted(replayedDays)} days with rules from the first ${counted(learnedDays)}: exact would cut ${counted(exactCut)} connections, practical ${counted(practicalCut)}.`;
}

/** The practical proposal: what was changed, with a switch for each finding, and the rules that result. */
export function PracticalProposal({ practical, off, countMapped, busy, words, onSwitch, onApply, ticks, action }: {
  readonly practical: Practical; readonly off: ReadonlySet<string>; readonly countMapped: boolean; readonly busy: boolean;
  readonly words: (code: string) => string; readonly onSwitch: (id: string, on: boolean) => void; readonly onApply: (off: readonly string[]) => void;
  readonly ticks?: Ticks; readonly action?: ReactNode;
}) {
  const { findings, rules, replay, reasons } = practical;
  const changed = findings.some(f => off.has(f.id) === f.applied);
  const times = (count: number) => countMapped ? plural(count, "time seen", "times seen") : plural(count, "log row", "log rows");
  return <>
    <Typography variant="body2" sx={{ mt: 1 }}>Covers {plural(practical.coveredFlows, "observed combination", "observed combinations")} ({times(practical.coveredCount)}), leaves out {counted(practical.leftOutFlows) ?? "UNKNOWN"} ({times(practical.leftOutCount)}). Combinations opened that were not observed: {combinationWords(practical.unobservedCombinations) ?? "UNKNOWN"}.</Typography>
    {replay && <Typography variant="body2" sx={{ mt: 0.5 }}>{replayWords(replay)}</Typography>}
    {findings.length > 0 && <>
      <Typography variant="subtitle2" sx={{ mt: 1.5 }}>What was changed</Typography>
      <Box component="ul" aria-label="What was changed" sx={{ m: 0, p: 0, listStyle: "none" }}>
        {findings.map(f => <FindingRow key={f.id} finding={f} on={!off.has(f.id)} countMapped={countMapped} disabled={busy} onToggle={on => onSwitch(f.id, on)} />)}
      </Box>
      <Button size="small" variant="contained" sx={{ mt: 1 }} disabled={busy || !changed}
        onClick={() => onApply(findings.filter(f => off.has(f.id)).map(f => f.id))}>Apply changes</Button>
      {changed && <Typography variant="caption" sx={{ ml: 1, color: m3.onSurfaceVar }}>The rules below do not show these changes yet.</Typography>}
    </>}
    {reasons.map(code => <Alert key={code} severity="warning" sx={{ mt: 1 }}>{words(code)}</Alert>)}
    {rules.length > 0 && <>
      <Typography variant="subtitle2" sx={{ mt: 1.5 }}>{rulesWord(rules.length)}</Typography>
      <RulesTable rules={rules} seenColumns={{ countMapped, unobserved: true }} ticks={ticks} />
      <Button size="small" variant="outlined" sx={{ mt: 1 }} disabled={busy}
        onClick={() => downloadText("narrower-rules-practical.csv", seenCsv(rules, countMapped, true))}>Export rules (CSV)</Button>
      {action}
    </>}
    <Typography variant="body2" sx={{ mt: 1 }}>Practical rules are exported as CSV for now; only exact rules can be sent to approval.</Typography>
  </>;
}
