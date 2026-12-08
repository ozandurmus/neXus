import { useState } from "react";
import { Box, Button, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";

import { getPolicyHaPairs } from "../../auth/adminApi";
import { StatusChip } from "../../ui-kit/M3Widgets";
import { m3 } from "../../theme/m3Theme";
import { HA_PAIRS_COUNTS_WHAT, HA_PAIRS_NONE, HA_PAIRS_UNREADABLE, haPairsView, type HaPairsView } from "./policyHaPairsModel";

type Load = { readonly state: "idle" } | { readonly state: "loading" } | { readonly state: "unreadable" } | { readonly state: "ready"; readonly view: HaPairsView };

/**
 * "Show HA pair details" under the HA_POLICY_DIVERGENT / counted-once sentences of the Hygiene fleet view (PO 2026-11-14
 * decision 6): which ASA / FortiGate HA pair contexts are identical, divergent or UNKNOWN, and why. Nothing is fetched
 * until the operator opens it. A failed or unreadable answer is UNKNOWN, never an empty list. Names arrive masked from
 * the service and are shown as sent; the pair reference is opaque and never shown; the hash and the rule content are
 * never in the answer.
 */
export function PolicyHaPairsList() {
  const [open, setOpen] = useState(false);
  const [load, setLoad] = useState<Load>({ state: "idle" });
  const fetchPairs = () => {
    setLoad({ state: "loading" });
    getPolicyHaPairs().then(
      answer => { const view = haPairsView(answer); setLoad(view ? { state: "ready", view } : { state: "unreadable" }); },
      () => setLoad({ state: "unreadable" }));
  };
  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next && load.state !== "ready" && load.state !== "loading") fetchPairs();
  };
  return (
    <Box aria-label="HA pair details" sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-start" }}>
      <Button size="small" variant="text" aria-expanded={open} onClick={toggle}>
        {open ? "Hide HA pair details" : "Show HA pair details"}
      </Button>
      {open && load.state === "loading" && <Typography variant="body2" role="status" sx={{ color: "text.secondary" }}>Reading HA pair details…</Typography>}
      {open && load.state === "unreadable" && (
        <Typography variant="body2" role="status" sx={{ color: m3.warningInk, fontWeight: 600 }}>{HA_PAIRS_UNREADABLE}</Typography>
      )}
      {open && load.state === "ready" && <HaPairsBody view={load.view} />}
    </Box>
  );
}

function HaPairsBody({ view }: { readonly view: HaPairsView }) {
  if (view.pairCount === 0 && view.rows.length === 0) {
    return <Typography variant="body2" role="status" sx={{ color: "text.secondary" }}>{HA_PAIRS_NONE}</Typography>;
  }
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, maxWidth: "100%", overflowX: "auto" }}>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{view.counts}</Typography>
      <Typography variant="body2" sx={{ color: "text.secondary" }}>{HA_PAIRS_COUNTS_WHAT}</Typography>
      {view.rows.length > 0 && (
        <Table size="small" aria-label="HA pair contexts">
          <TableHead>
            <TableRow>
              <TableCell>Vendor</TableCell>
              <TableCell>Context (ASA context / FortiGate VDOM)</TableCell>
              <TableCell>Members</TableCell>
              <TableCell>Outcome</TableCell>
              <TableCell>Why</TableCell>
              <TableCell>Evidence age</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {view.rows.map((row, index) => (
              <TableRow key={`${row.key}:${index}`}>
                <TableCell>{row.vendor}</TableCell>
                <TableCell>{row.context}</TableCell>
                <TableCell>{row.members.join(" · ")}</TableCell>
                <TableCell>
                  <StatusChip tone={row.tone} label={row.outcome} dense />
                  <Typography variant="body2">{row.outcomeSentence}</Typography>
                </TableCell>
                <TableCell>{row.reasonSentence ?? "—"}</TableCell>
                <TableCell>{row.ages}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Box>
  );
}
