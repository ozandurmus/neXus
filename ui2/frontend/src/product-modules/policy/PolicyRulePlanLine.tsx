import { Box, Button, Checkbox, Stack, TableCell, TableRow, Typography } from "@mui/material";
import type { RuleDecisionRow, RuleDecisionsPage } from "../../modules/policy/api";
import { m3 } from "../../theme/m3Theme";
import {
  cautionWords, cellFull, cellShort, evidenceWords, lastHitWords, notProvenWords, openSpaceSentence, readOnWords, reasonWords,
  relatedWords, uidFull, uidShort, type CellView, type DisableQueue, type RuleCells,
} from "./policyRulePlanModel";

export const PLAN_COLUMNS: readonly (readonly [string, string])[] = [
  ["Pick", "5%"], ["Rule", "7%"], ["UID", "11%"], ["Source", "20%"], ["Destination", "20%"], ["Service", "19%"], ["Evidence", "18%"],
];

const muted = { color: m3.onSurfaceVar };
const anyStyle = { color: m3.seriousInk, fontWeight: 700 };

function ShortCell({ view }: { view: CellView }) {
  return <TableCell title={cellFull(view)} sx={{ overflowWrap: "anywhere", ...(view.any ? anyStyle : {}) }}>{cellShort(view)}</TableCell>;
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return <Box sx={{ display: "grid", gridTemplateColumns: "96px minmax(0, 1fr)", gap: 1, mb: 0.5 }}>
    <Typography variant="body2" component="dt" sx={muted}>{label}</Typography>
    <Typography variant="body2" component="dd" sx={{ m: 0, overflowWrap: "anywhere" }}>{children}</Typography>
  </Box>;
}

const FIELDS = [["source", "Source"], ["destination", "Destination"], ["service", "Service"]] as const;

function fieldWords(row: RuleDecisionRow, cells: RuleCells, field: (typeof FIELDS)[number][0]) {
  const wide = row.wideFields.includes(field);
  return <Box component="span" sx={wide || cells[field].any ? { color: m3.seriousInk } : undefined}>{cellFull(cells[field])}{wide ? " (wide)" : ""}</Box>;
}

export interface PlanLineProps {
  row: RuleDecisionRow; cells: RuleCells; data: RuleDecisionsPage;
  picked: boolean; open: boolean; onPick: () => void; onToggle: () => void;
  openRule: (id: string) => void; openQueue: (queue: DisableQueue, ruleId: string) => void;
}

/** One rule of a step: one line, and in place the full cells, why, what is not proven and where to go next. */
export function PolicyRulePlanLine({ row, cells, data, picked, open, onPick, onToggle, openRule, openQueue }: PlanLineProps) {
  const narrowing = row.ruleDecision === "NARROW" || row.ruleDecision === "CHANGE_SERVICE";
  const queue: DisableQueue = row.decisionReasons.includes("COVERED_BY_EARLIER_RULE") ? "shadowed" : "unused";
  const detailId = `plan-rule-${row.number}`;
  const why = row.decisionReasons.map(reason => <Box component="span" display="block" key={reason}>{reasonWords(reason, data)}</Box>);
  const extra = <>
    {cells.application.names.length > 0 && !cells.application.any && <Fact label="Application">{cellFull(cells.application)}</Fact>}
    {row["source-user"].length > 0 && <Fact label="Users">{row["source-user"].join(", ")}</Fact>}
    <Fact label="Name">{row.name || "—"}{row.sectionName ? ` · ${row.sectionName}` : ""}</Fact>
    <Fact label="UID">{uidFull(row)}</Fact>
    <Fact label="Opens">{openSpaceSentence(row, cells)}</Fact>
  </>;
  const facts = <>
    <Fact label="Why">{why}</Fact>
    <Fact label="Read on">{readOnWords(row, data)}</Fact>
    <Fact label="Not proven">{notProvenWords(row)}</Fact>
    {row.decisionCautions.length > 0 && <Fact label="Cautions">
      {row.decisionCautions.map(caution => <Box component="span" display="block" key={caution}>{cautionWords(caution)}</Box>)}
    </Fact>}
  </>;

  return <>
    <TableRow hover data-decision-row={row.ruleId} selected={open} sx={{ cursor: "pointer" }} onClick={event => {
      // The tick box and the buttons of the line answer for themselves.
      if (!(event.target as HTMLElement).closest("button, input, a, label")) onToggle();
    }}>
      <TableCell padding="checkbox">
        <Checkbox size="small" checked={picked} onChange={onPick} inputProps={{ "aria-label": `Pick rule ${row.number}` }} />
      </TableCell>
      <TableCell>
        <Button size="small" sx={{ minWidth: 0, fontWeight: 700 }} aria-expanded={open} aria-controls={open ? detailId : undefined}
          aria-label={`Details of rule ${row.number}`} onClick={onToggle}>{row.number}</Button>
      </TableCell>
      <TableCell title={uidFull(row)} sx={{ fontFamily: "monospace", ...muted }}>{uidShort(row)}</TableCell>
      <ShortCell view={cells.source} />
      <ShortCell view={cells.destination} />
      <ShortCell view={cells.service} />
      <TableCell>{evidenceWords(row)}</TableCell>
    </TableRow>
    {open && <TableRow>
      <TableCell colSpan={PLAN_COLUMNS.length} sx={{ bgcolor: m3.scLow }}>
        <Box id={detailId} data-plan-detail={row.ruleId} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1.5 }}>
          {narrowing ? <>
            <Box role="table" aria-label={`Rule ${row.number}: now and proposed`} sx={{ display: "grid", gridTemplateColumns: "96px minmax(0, 1fr) minmax(0, 1fr)", columnGap: 1, rowGap: 0.5, mb: 1 }}>
              <Box role="row" sx={{ display: "contents" }}>
                <span role="columnheader" />
                <Typography role="columnheader" variant="body2" sx={{ fontWeight: 700 }}>Now</Typography>
                <Typography role="columnheader" variant="body2" sx={{ fontWeight: 700 }}>Proposed</Typography>
              </Box>
              {FIELDS.map(([field, label], index) => <Box role="row" key={field} sx={{ display: "contents" }}>
                <Typography role="rowheader" variant="body2" sx={muted}>{label}</Typography>
                <Typography role="cell" variant="body2" sx={{ overflowWrap: "anywhere" }}>{fieldWords(row, cells, field)}</Typography>
                {index === 0 && <Typography role="cell" variant="body2" sx={{ gridColumn: 3, gridRow: "span 3" }}>No traffic log read yet</Typography>}
              </Box>)}
            </Box>
            <Box component="dl" sx={{ m: 0 }}>
              <Fact label="Evidence">{row.lastHit ? `Used, last hit ${lastHitWords(row)}` : lastHitWords(row)}</Fact>
              {facts}{extra}
            </Box>
          </> : <Box sx={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr)", columnGap: 3 }}>
            <Box component="dl" sx={{ m: 0 }}>
              {FIELDS.map(([field, label]) => <Fact key={field} label={label}>{fieldWords(row, cells, field)}</Fact>)}
              {extra}
            </Box>
            <Box component="dl" sx={{ m: 0 }}>{facts}</Box>
          </Box>}
          <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ mt: 1 }}>
            {narrowing && <Button size="small" variant="outlined" aria-label={`Narrow rule ${row.number} from a log`} onClick={() => openRule(row.ruleId)}>Narrow from a log</Button>}
            {row.ruleDecision === "DISABLE" && <Button size="small" variant="outlined" aria-label={`Open rule ${row.number} in the ${queue} queue`} onClick={() => openQueue(queue, row.ruleId)}>
              {queue === "shadowed" ? "Open in Shadowed" : "Open in Unused"}
            </Button>}
            <Button size="small" variant="outlined" aria-label={`Open rule ${row.number}`} onClick={() => openRule(row.ruleId)}>Open the rule</Button>
            {row.relatedRules.map(related => <Button key={related.ruleId} size="small" sx={{ textTransform: "none" }} onClick={() => openRule(related.ruleId)}>
              {relatedWords(row, related.number)}
            </Button>)}
          </Stack>
        </Box>
      </TableCell>
    </TableRow>}
  </>;
}
