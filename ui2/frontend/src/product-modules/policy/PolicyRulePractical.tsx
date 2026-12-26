import { useState } from "react";
import { Alert, Box, Button, FormControlLabel, Switch, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import type { RuleTighteningResult } from "../../auth/adminApi";
import { downloadText } from "../../ui-kit/csv";
import { m3 } from "../../theme/m3Theme";
import { RulesTable, combinationWords, counted, seenCsv } from "./PolicyRuleTable";

export type Practical = NonNullable<RuleTighteningResult["practical"]>;
export type Finding = Practical["findings"][number];
export type ProposalView = "practical" | "exact";

const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const texts = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === "string");
const numbers = (value: Record<string, unknown>, keys: readonly string[]) => keys.every(key => typeof value[key] === "number");
const goodFinding = (f: unknown) => record(f) && typeof f.id === "string" && typeof f.kind === "string" && typeof f.applied === "boolean"
  && typeof f.effect === "string" && texts(f.values) && numbers(f, ["valuesTotal", "distinctFlows", "flowCount", "daysSeen"])
  && typeof f.firstSeen === "string" && typeof f.lastSeen === "string"
  && (f.effect !== "NETWORK" || (typeof f.network === "string" && typeof f.networkAddresses === "number"
    && (f.networkName === null || f.networkName === undefined || typeof f.networkName === "string")));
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

const rulesWord = (count: number) => count === 1 ? "1 rule" : `${counted(count) ?? "UNKNOWN"} rules`;
const PROPOSALS: readonly { view: ProposalView; name: string; words: string }[] = [
  { view: "practical", name: "Practical", words: "Leaves out what looks like scans and one-off access, writes networks for changing addresses and merges similar rules. May open traffic that was not seen." },
  { view: "exact", name: "Exact", words: "Only what the log shows. Breaks when an address changes." },
];

export function ProposalChoice({ practical, view, disabled, onView }: {
  readonly practical: Practical; readonly view: ProposalView; readonly disabled: boolean; readonly onView: (view: ProposalView) => void;
}) {
  return <Box sx={{ mt: 1.5 }}>
    <ToggleButtonGroup exclusive size="small" color="primary" aria-label="Which proposal" value={view} disabled={disabled}
      onChange={(_e, value: ProposalView | null) => { if (value) onView(value); }}>
      {PROPOSALS.map(p => <ToggleButton key={p.view} value={p.view} aria-describedby={`proposal-${p.view}`} sx={{ textTransform: "none" }}>
        {p.name} ({rulesWord(p.view === "exact" ? practical.rulesExact : practical.rulesPractical)})</ToggleButton>)}
    </ToggleButtonGroup>
    {PROPOSALS.map(p => <Typography key={p.view} id={`proposal-${p.view}`} variant="body2" sx={{ mt: 0.5, color: p.view === view ? "inherit" : m3.onSurfaceVar }}>
      {p.name}: {p.words}</Typography>)}
  </Box>;
}

const TITLES: Readonly<Record<string, string>> = {
  FIREWALL_OWN_ADDRESS: "Traffic to the firewall itself left out",
  PORT_SWEEP: "Looks like a port scan, left out",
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
  const name = finding.network ? `${title} (${finding.network})` : title;
  const listed = all ? values : values.slice(0, FIRST_VALUES);
  const showAll = valuesTotal > values.length ? `Show ${values.length} of ${counted(valuesTotal)}` : `Show all ${values.length}`;
  return <Box component="li" sx={{ display: "flex", gap: 1, alignItems: "flex-start", py: 0.5, borderBottom: `1px solid ${m3.outlineVar}` }}>
    <Switch size="small" checked={on} disabled={disabled} inputProps={{ role: "switch", "aria-label": name }} onChange={e => onToggle(e.target.checked)} />
    <Box sx={{ minWidth: 0, overflowWrap: "anywhere" }}>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{title}</Typography>
      {finding.effect === "NETWORK" && <Typography variant="body2">{finding.network}{finding.networkName ? ` · ${finding.networkName}` : ""} · {plural(valuesTotal, "address", "addresses")} seen, {counted(finding.networkAddresses) ?? "UNKNOWN"} in the network</Typography>}
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{findingNumbers(finding, countMapped)}</Typography>
      {values.length > 0 && <Typography variant="body2">{listed.join(", ")}{listed.length < values.length ? ", …" : ""}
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
export function PracticalProposal({ practical, off, countMapped, busy, words, onSwitch, onApply }: {
  readonly practical: Practical; readonly off: ReadonlySet<string>; readonly countMapped: boolean; readonly busy: boolean;
  readonly words: (code: string) => string; readonly onSwitch: (id: string, on: boolean) => void; readonly onApply: (off: readonly string[]) => void;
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
      <RulesTable rules={rules} seenColumns={{ countMapped, unobserved: true }} />
      <Button size="small" variant="outlined" sx={{ mt: 1 }} disabled={busy}
        onClick={() => downloadText("narrower-rules-practical.csv", seenCsv(rules, countMapped, true))}>Export rules (CSV)</Button>
    </>}
    <Typography variant="body2" sx={{ mt: 1 }}>Practical rules are exported as CSV for now; only exact rules can be sent to approval.</Typography>
  </>;
}
