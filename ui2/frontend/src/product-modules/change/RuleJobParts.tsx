/**
 * The parts of the rule change pages. A job page is a column of these; approval, live watching and the finish are added as
 * further parts beside them (design section 4).
 */
import { useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import Radio from "@mui/material/Radio";
import Step from "@mui/material/Step";
import StepLabel from "@mui/material/StepLabel";
import Stepper from "@mui/material/Stepper";
import TextField from "@mui/material/TextField";
import MenuItem from "@mui/material/MenuItem";
import Typography from "@mui/material/Typography";

import type { RuleJobItem, RuleJobView, RuleWarningClass } from "../../modules/change/api";
import { m3 } from "../../theme/m3Theme";
import { RADIUS, TYPE } from "../../theme/tokens";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { KpiCard, KpiRow } from "../../ui-kit/KpiCard";
import { formatStamp } from "../../ui-kit/time";
import {
  RESULT_WORDS, WARNING_WORDS, WARN_LINES, cellText, estimateLines, largeJobWords, leaveOutLabel, plural, protectedRules, protectedSiteText, resultText,
} from "./ruleChangeModel";
import { M3Button } from "../../ui-kit/M3Widgets";

export const cardSx = {
  bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`,
  p: 2, display: "flex", flexDirection: "column", gap: 1.5, minWidth: 0,
} as const;

const STEPS = ["New", "Check", "Approve", "Watch", "Done"];

export function StepBar({ active }: { readonly active: number }) {
  return (
    <Stepper activeStep={active} aria-label="Steps of a rule change">
      {STEPS.map((label) => <Step key={label}><StepLabel>{label}</StepLabel></Step>)}
    </Stepper>
  );
}

const CANDIDATES_SHOWN = 10;

export function PolicyChoice({ candidates, selected, lineTotal, disabled = false, onChoose }: {
  readonly candidates: ReadonlyArray<{ readonly candidateId: string; readonly policy: string; readonly manager: string; readonly target: string; readonly lineCount: number }>;
  readonly selected: string | null | undefined;
  readonly lineTotal: number;
  readonly disabled?: boolean;
  readonly onChoose: (candidateId: string) => void;
}) {
  return (
    <Box role="radiogroup" aria-label="Policies that hold the rules" sx={{ display: "flex", flexDirection: "column" }}>
      {candidates.slice(0, CANDIDATES_SHOWN).map((c) => (
        <FormControlLabel key={c.candidateId} disabled={disabled}
          control={<Radio size="small" name="policy" checked={selected === c.candidateId} onChange={() => onChoose(c.candidateId)} />}
          label={`${c.policy} (${c.manager} / ${c.target}): ${c.lineCount} of ${lineTotal} lines`} />
      ))}
      {candidates.length > CANDIDATES_SHOWN ? <Typography sx={{ ...TYPE.label }}>+{candidates.length - CANDIDATES_SHOWN} more policies, each holding fewer lines</Typography> : null}
    </Box>
  );
}

/** The four figures of the check, and every line that is in none of them. */
export function CheckFigures({ view }: { readonly view: RuleJobView }) {
  const r = (key: string) => view.results[key] ?? 0;
  const others = Object.keys(RESULT_WORDS)
    .filter((key) => !["WILL_CHANGE", "ALREADY_DISABLED", "NEEDS_A_LOOK", "NOT_FOUND"].includes(key) && r(key) > 0)
    .map((key) => `${RESULT_WORDS[key]}: ${r(key)}`);
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
      <KpiRow ariaLabel="Result of the check" minCard={200}>
        <KpiCard label="Will be changed" value={view.selectedRules} sentence={`rules selected, from ${view.lineCount} lines`} />
        <KpiCard label="Already disabled" value={r("ALREADY_DISABLED")} sentence="lines left as they are" />
        <KpiCard label="Need a look" value={r("NEEDS_A_LOOK")} sentence="lines with a warning; left out until ticked" />
        <KpiCard label="Not found" value={r("NOT_FOUND")} sentence="lines no stored policy answers" />
      </KpiRow>
      {others.length ? <Typography data-testid="other-lines" sx={{ ...TYPE.body }}>Also left out, in lines. {others.join(" · ")}</Typography> : null}
    </Box>
  );
}

export function WarningTicks({ view, disabled, onTick }: {
  readonly view: RuleJobView; readonly disabled: boolean; readonly onTick: (warning: RuleWarningClass, ticked: boolean) => void;
}) {
  const present = (Object.keys(WARNING_WORDS) as RuleWarningClass[]).filter((key) => (view.warnings[key] ?? 0) > 0);
  if (present.length === 0) return null;
  return (
    <Card sx={cardSx}>
      <Typography component="h3" sx={{ ...TYPE.section }}>Rules that need a look</Typography>
      <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
        They are left out. Tick a kind to include its rules; a rule with two kinds needs both ticked.
      </Typography>
      {present.map((key) => (
        <Box key={key}>
          <FormControlLabel disabled={disabled}
            control={<Checkbox size="small" checked={view.tickedClasses.includes(key)} onChange={(e) => onTick(key, e.target.checked)} />}
            label={`Include: ${WARNING_WORDS[key].title} (${plural(view.warnings[key], "rule")})`} />
          <Typography sx={{ ...TYPE.body, pl: 3.5 }}>{WARNING_WORDS[key].sentence}</Typography>
        </Box>
      ))}
    </Card>
  );
}

const PROTECTED_SHOWN = 10;

/** Rules of protected sites stay in the job unless the person leaves them out; nothing is refused. */
export function ProtectedSiteWarning({ view, canLeaveOut, disabled, onLeaveOut }: {
  readonly view: RuleJobView; readonly canLeaveOut: boolean; readonly disabled: boolean; readonly onLeaveOut: () => void;
}) {
  const rules = protectedRules(view.items);
  if (rules.length === 0) return null;
  return (
    <Alert severity="warning" data-testid="protected-site-warning">
      <Typography sx={{ ...TYPE.body, fontWeight: 700 }}>
        {plural(rules.length, "rule")} of protected sites. A standby site has no hits while it is passive, and its rules are still needed.
      </Typography>
      <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
        {rules.slice(0, PROTECTED_SHOWN).map((item) => (
          <Typography component="li" key={item.line} sx={{ ...TYPE.body }}>
            Line {item.line}, {item.name || item.uid || "Withheld"}
            {item.protectedSites?.length ? `: ${item.protectedSites.map(protectedSiteText).join("; ")}` : ""}
          </Typography>
        ))}
      </Box>
      {rules.length > PROTECTED_SHOWN ? <Typography sx={{ ...TYPE.label }}>+{rules.length - PROTECTED_SHOWN} more</Typography> : null}
      {canLeaveOut ? (
        <M3Button emphasis="outlined" disabled={disabled} onClick={onLeaveOut}>
          {leaveOutLabel(rules.length)}
        </M3Button>
      ) : null}
    </Alert>
  );
}

export function EstimateCard({ view }: { readonly view: RuleJobView }) {
  return (
    <Card sx={cardSx}>
      <Typography component="h3" sx={{ ...TYPE.section }}>Estimate</Typography>
      {estimateLines(view.estimate).map((line) => <Typography key={line} sx={{ ...TYPE.body }}>{line}</Typography>)}
      {view.parts.map((p) => (
        <Typography key={p.partNo} sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
          {p.policy} ({p.manager} / {p.target}): {p.selectedRules} of {p.rules} rules selected. Policy read {p.collectedAt ? formatStamp(p.collectedAt) : "UNKNOWN"}
          {p.complete ? "" : ", incomplete"}{p.delivery === "NOT_DELIVERED" ? ", no longer delivered by the manager" : ""}.
        </Typography>
      ))}
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
        {view.trafficSinceListEvaluated ? "Traffic since the list was made is checked." : "Traffic since the list was made is not checked: no list date was given."}
        {view.trafficNotKnown > 0 ? ` For ${view.trafficNotKnown} rules traffic is not known.` : ""}
      </Typography>
    </Card>
  );
}

function lastHit(item: RuleJobItem): string {
  if (item.partNo === null) return "";
  if (item.lastHit) return formatStamp(item.lastHit);
  if (item.hits === 0) return "No hits counted";
  return "UNKNOWN";
}

function where(view: RuleJobView, item: RuleJobItem): string {
  const part = view.parts.find((p) => p.partNo === item.partNo);
  if (!part) return "";
  const layer = item.layer && item.layer !== part.policy ? ` / ${item.layer}` : "";
  const place = item.position !== null ? ` #${item.position}` : "";
  const also = item.alsoInPolicies.length ? `, also in ${item.alsoInPolicies.length} more` : "";
  return `${part.policy}${layer}${place}${also}`;
}

/** A warning, never a refusal: the person goes on (PO 2026-12-28). */
export function LargeJobWarning({ count }: { readonly count: number }) {
  if (count <= WARN_LINES) return null;
  return (
    <Alert severity="warning" data-testid="large-job-warning">
      <Typography sx={{ ...TYPE.body, fontWeight: 700 }}>{count} rules is a large job. You can go on.</Typography>
      <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
        {largeJobWords(count).map((line) => <Typography component="li" key={line} sx={{ ...TYPE.body }}>{line}</Typography>)}
      </Box>
    </Alert>
  );
}

const ROWS = 100;

/** One row per pasted line, a page at a time: 2,000 lines never draw 2,000 rows. */
export function CheckTable({ view }: { readonly view: RuleJobView }) {
  const [result, setResult] = useState("ALL");
  const [offset, setOffset] = useState(0);
  const rows = result === "ALL" ? view.items : view.items.filter((i) => i.result === result);
  const start = offset < rows.length ? offset : 0;
  const cell = (value: string) => (item: RuleJobItem) => (item.partNo === null ? "" : value === "source" ? cellText(item.source) : value === "destination" ? cellText(item.destination) : cellText(item.service));
  const columns: ReadonlyArray<DataColumn<RuleJobItem>> = [
    { key: "line", header: "Line", width: 52, render: (i) => i.line },
    { key: "rule", header: "Rule", wrap: true, render: (i) => i.name || i.uid || i.text || "Withheld" },
    { key: "where", header: "Where", width: 160, render: (i) => where(view, i) },
    { key: "action", header: "Action", width: 72, render: (i) => (i.partNo === null ? "" : i.action ?? "UNKNOWN") },
    { key: "source", header: "Source", width: 130, render: cell("source") },
    { key: "destination", header: "Destination", width: 130, render: cell("destination") },
    { key: "service", header: "Service", width: 100, render: cell("service") },
    { key: "hit", header: "Last hit", width: 120, render: lastHit },
    { key: "result", header: "Result", width: 180, wrap: true, render: resultText },
  ];
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}>
      <TextField select size="small" label="Show" value={result} sx={{ maxWidth: 320 }}
        onChange={(e) => { setResult(e.target.value); setOffset(0); }}>
        <MenuItem value="ALL">All lines ({view.items.length})</MenuItem>
        {Object.keys(RESULT_WORDS).filter((key) => (view.results[key] ?? 0) > 0).map((key) => (
          <MenuItem key={key} value={key}>{RESULT_WORDS[key]} ({view.results[key]})</MenuItem>
        ))}
      </TextField>
      <DataTable ariaLabel="Checked rules" columns={columns} rows={rows.slice(start, start + ROWS)} rowKey={(i) => String(i.line)}
        emptyText="No line has this result."
        page={{ offset: start, size: ROWS, total: rows.length, onPage: setOffset, noun: "lines" }} />
    </Box>
  );
}
