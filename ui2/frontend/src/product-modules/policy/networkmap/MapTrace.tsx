import { useRef, useState, type FormEvent } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { queryPath, responsesAreMasked, type PathResult } from "../../../auth/adminApi";
import { StatusPill } from "../../../ui-kit/StatusPill";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { FailureState, INPUT_HINT, MASKED_INPUT_HINT, toRequest } from "../PathAnalysisScreen";
import {
  ASSUMPTION_PILL, assumptionLines, classifyPathFailure, explain, pathFormMissing, verdictTone, verdictWord, type PathFailure, type PathFormValues,
} from "../pathanalysis/pathWords";
import type { MapModel, PathOverlay } from "./mapModel";

export interface Traced { readonly result: PathResult; readonly branchId: string | null }

const EMPTY: PathFormValues = { src: "", dst: "", protocol: "tcp", port: "443", ingressNode: "", ingressInterface: "", edge: false };

const button = (primary: boolean) => ({
  font: "inherit", fontWeight: 500, fontSize: 14, cursor: "pointer", borderRadius: `${RADIUS.button}px`, px: 2.5, height: 36,
  border: `1px solid ${primary ? "transparent" : m3.outlineVar}`, bgcolor: primary ? m3.primary : "transparent",
  color: primary ? m3.onPrimary : m3.onSurface, "&:disabled": { opacity: 0.6, cursor: "default" },
});

/** Source, destination and service over the map. The query is the Trace screen's own; nothing is computed here. */
export function MapTrace({ model, traced, overlay, onTraced, onSelect, open }: {
  readonly model: MapModel;
  readonly traced: Traced | null;
  readonly overlay: PathOverlay | null;
  readonly onTraced: (next: Traced | null) => void;
  readonly onSelect: (id: string) => void;
  /** The form is folded away when false; what was typed and the traced result stay. */
  readonly open: boolean;
}) {
  const [values, setValues] = useState<PathFormValues>(EMPTY);
  const [failure, setFailure] = useState<PathFailure | null>(null);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);
  const missing = pathFormMissing(values);
  const set = <K extends keyof PathFormValues>(key: K, value: PathFormValues[K]) => setValues((v) => ({ ...v, [key]: value }));

  const run = async (form: PathFormValues) => {
    if (inFlight.current || pathFormMissing(form).length) return;
    inFlight.current = true; setBusy(true); setFailure(null);
    try {
      const answer = await queryPath(toRequest(form));
      if (answer?.status !== "COMPUTED" || !Array.isArray(answer.branches)) {
        onTraced(null); setFailure({ kind: "error", code: "UNEXPECTED_RESULT_SHAPE", status: 200 });
      } else {
        onTraced({ result: answer, branchId: answer.blocking_hop?.branch_id ?? answer.branches[0]?.branch_id ?? null });
      }
    } catch (error) {
      onTraced(null); setFailure(classifyPathFailure(error));
    } finally {
      inFlight.current = false; setBusy(false);
    }
  };
  const submit = (event: FormEvent) => { event.preventDefault(); void run(values); };
  const startAt = (nodeId: string) => {
    const next = { ...values, ingressNode: nodeId, ingressInterface: "" };
    setValues(next);
    void run(next);
  };
  const result = traced?.result ?? null;
  const ambiguous = result && result.branches.length === 0 ? result.ingress.candidates.filter((c) => model.unitById.has(c.node_id)) : [];
  const startName = values.ingressNode ? model.unitById.get(values.ingressNode)?.name ?? values.ingressNode : null;

  return (
    <Stack spacing={1.5}>
      <Card component="form" onSubmit={submit} aria-label="Trace on the map" id="map-trace-form" hidden={!open}
        sx={{ display: open ? "block" : "none",  border: `1px solid ${m3.outlineVar}`, boxShadow: "none", borderRadius: `${RADIUS.card}px`, p: 2, bgcolor: m3.scLowest }}>
        <Box sx={{ display: "grid", gap: 1.5, gridTemplateColumns: "repeat(auto-fill, minmax(170px, 1fr))", alignItems: "start" }}>
          <TextField size="small" label="Source" value={values.src} inputProps={{ maxLength: 15, inputMode: "decimal" }} onChange={(e) => set("src", e.target.value)} />
          <TextField size="small" label="Destination" value={values.dst} inputProps={{ maxLength: 15, inputMode: "decimal" }} onChange={(e) => set("dst", e.target.value)} />
          <TextField size="small" select label="Protocol" value={values.protocol} onChange={(e) => set("protocol", e.target.value === "udp" ? "udp" : "tcp")}>
            <MenuItem value="tcp">TCP</MenuItem>
            <MenuItem value="udp">UDP</MenuItem>
          </TextField>
          <TextField size="small" label="Port" value={values.port} inputProps={{ maxLength: 5, inputMode: "numeric" }} onChange={(e) => set("port", e.target.value.replace(/[^\d]/g, ""))} />
          <Stack direction="row" spacing={1}>
            <Box component="button" type="submit" disabled={busy || missing.length > 0} sx={button(true)}>{busy ? "Tracing…" : "Trace on the map"}</Box>
            {traced || failure ? <Box component="button" type="button" sx={button(false)} onClick={() => { onTraced(null); setFailure(null); set("ingressNode", ""); }}>Clear path</Box> : null}
          </Stack>
        </Box>
        <Typography variant="caption" sx={{ display: "block", mt: 0.75, color: m3.onSurfaceVar }}>
          {startName ? `Starts at ${startName}. ` : ""}{responsesAreMasked() ? MASKED_INPUT_HINT : INPUT_HINT}
        </Typography>
      </Card>
      {failure ? <FailureState failure={failure} retry={() => void run(values)} /> : null}
      {result && overlay ? (
        <Box role="status" data-testid="map-path" data-verdict={result.verdict}
          sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, p: 2, bgcolor: m3.scLowest }}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <StatusPill tone={verdictTone(result.verdict)} word={verdictWord(result.verdict)} />
            {result.verdict !== "UNKNOWN" && assumptionLines(result).length ? <StatusPill tone="attn" word={ASSUMPTION_PILL} /> : null}
            <Typography variant="body2" sx={{ fontWeight: 600 }}>{overlay.end}</Typography>
          </Stack>
          {assumptionLines(result).map((line) => (
            <Typography key={line} variant="body2" data-testid="map-path-assumption" sx={{ mt: 0.75 }}>{line}</Typography>
          ))}
          {result.branches.length > 1 ? (
            <TextField size="small" select label="Route branch" value={traced!.branchId ?? ""} sx={{ mt: 1, minWidth: 220 }}
              onChange={(e) => onTraced({ result, branchId: e.target.value })}>
              {result.branches.map((b, i) => <MenuItem key={b.branch_id} value={b.branch_id}>Branch {i + 1} of {result.branches.length}: {verdictWord(b.verdict)}</MenuItem>)}
            </TextField>
          ) : null}
          {overlay.steps.length ? (
            <Box component="ol" aria-label="Hops in order" sx={{ my: 1, pl: 3, fontSize: 13 }}>
              {overlay.steps.map((step) => (
                <li key={step.hopIndex}>
                  {step.onMap ? (
                    <Box component="button" type="button" onClick={() => onSelect(step.nodeId)}
                      sx={{ font: "inherit", border: 0, p: 0, background: "transparent", color: m3.primary, cursor: "pointer" }}>{step.name}</Box>
                  ) : step.name}
                  {": "}{verdictWord(step.verdict)}{step.verdict === "ALLOWED" ? "" : ` · ${explain(step.reason)}`}
                </li>
              ))}
            </Box>
          ) : null}
          {ambiguous.length ? (
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap sx={{ mt: 1 }}>
              {ambiguous.map((c) => (
                <Box key={c.node_id} component="button" type="button" sx={button(false)} onClick={() => startAt(c.node_id)}>
                  Start at {model.unitById.get(c.node_id)!.name}
                </Box>
              ))}
            </Stack>
          ) : null}
          {overlay.missing ? <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{overlay.missing} hop(s) are on units the map does not show.</Typography> : null}
          <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            Management intent from stored evidence, never observed traffic. Rules, NAT and the return path are in the Topology path tab.
          </Typography>
        </Box>
      ) : null}
    </Stack>
  );
}
