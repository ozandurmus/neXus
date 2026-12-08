import { useState } from "react";
import { Box, Button, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";

import { getPolicyLocalGatewayCoverage } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import {
  LOCAL_GATEWAYS_COUNTS_WHAT, LOCAL_GATEWAYS_NONE_LISTED, LOCAL_GATEWAYS_NOT_READ, LOCAL_GATEWAYS_UNREADABLE,
  localGatewayView, type LocalGatewayView,
} from "./policyLocalGatewayModel";

type Load = { readonly state: "idle" } | { readonly state: "loading" } | { readonly state: "unreadable" } | { readonly state: "ready"; readonly view: LocalGatewayView };

/**
 * "Show which gateways" under the missing-gateways sentence of the Hygiene fleet view (PO 2026-11-14 decision 6): which
 * enrolled ASA / FortiGate gateways are not in the policy counts, and why. Nothing is fetched until the operator opens it.
 * A failed or unreadable answer is UNKNOWN (with a retry), never an empty list. Names arrive masked from the service and
 * are shown as sent; the device id is not in the answer. Nothing here is worded or styled as healthy.
 */
export function PolicyLocalGatewayList({ now }: { readonly now?: Date }) {
  const [open, setOpen] = useState(false);
  const [load, setLoad] = useState<Load>({ state: "idle" });
  const fetchList = () => {
    setLoad({ state: "loading" });
    getPolicyLocalGatewayCoverage().then(
      answer => { const view = localGatewayView(answer, now ?? new Date()); setLoad(view ? { state: "ready", view } : { state: "unreadable" }); },
      () => setLoad({ state: "unreadable" }));
  };
  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next && load.state !== "ready" && load.state !== "loading") fetchList();
  };
  return (
    <Box aria-label="Gateways missing from the policy counts" sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-start" }}>
      <Button size="small" variant="text" aria-expanded={open} onClick={toggle}>
        {open ? "Hide which gateways" : "Show which gateways"}
      </Button>
      {open && load.state === "loading" && <Typography variant="body2" role="status" sx={{ color: "text.secondary" }}>Reading the gateway list…</Typography>}
      {open && load.state === "unreadable" && (
        <Box sx={{ display: "flex", gap: 1, alignItems: "center" }}>
          <Typography variant="body2" role="status" sx={{ color: m3.warningInk, fontWeight: 600 }}>{LOCAL_GATEWAYS_UNREADABLE}</Typography>
          <Button size="small" variant="outlined" onClick={fetchList}>Retry</Button>
        </Box>
      )}
      {open && load.state === "ready" && <GatewayBody view={load.view} />}
    </Box>
  );
}

function GatewayBody({ view }: { readonly view: LocalGatewayView }) {
  const anyRead = view.vendors.some(v => v.state === "READY");
  if (!anyRead) return <Typography variant="body2" role="status" sx={{ color: m3.warningInk, fontWeight: 600 }}>{LOCAL_GATEWAYS_NOT_READ}</Typography>;
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, maxWidth: "100%", overflowX: "auto" }}>
      {view.vendors.map(v => (
        <Typography key={v.vendor} variant="body2" sx={{ fontWeight: 600 }}>
          {v.counts ? `${v.vendor}: ${v.counts}` : `${v.vendor}: ${v.state === "NOT_READ_YET" ? "not read yet (UNKNOWN)" : `${v.state} (UNKNOWN)`}`}
        </Typography>
      ))}
      <Typography variant="body2" sx={{ color: "text.secondary" }}>{LOCAL_GATEWAYS_COUNTS_WHAT}</Typography>
      {view.rows.length === 0 && <Typography variant="body2" role="status" sx={{ color: "text.secondary" }}>{LOCAL_GATEWAYS_NONE_LISTED}</Typography>}
      {view.rows.length > 0 && (
        <Table size="small" aria-label="Gateways missing from the policy counts">
          <TableHead>
            <TableRow>
              <TableCell>Gateway</TableCell>
              <TableCell>Vendor</TableCell>
              <TableCell>Why it is not in the counts</TableCell>
              <TableCell>Evidence age</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {view.rows.map((row, index) => (
              <TableRow key={`${row.vendor}:${index}`}>
                <TableCell>{row.name}</TableCell>
                <TableCell>{row.vendor}</TableCell>
                <TableCell>{row.reasonSentence}</TableCell>
                <TableCell>{row.evidenceAge}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {view.vendors.filter(v => v.more > 0).map(v => (
        <Typography key={v.vendor} variant="body2" sx={{ color: "text.secondary" }}>{v.vendor}: +{v.more} more not listed here</Typography>
      ))}
    </Box>
  );
}
