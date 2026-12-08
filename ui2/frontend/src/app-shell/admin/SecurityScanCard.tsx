import { useEffect, useMemo, useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TablePagination from "@mui/material/TablePagination";
import TextField from "@mui/material/TextField";
import MenuItem from "@mui/material/MenuItem";
import Skeleton from "@mui/material/Skeleton";
import Typography from "@mui/material/Typography";

import { StatusChip } from "../../ui-kit/M3Widgets";
import { SeverityPill } from "../../ui-kit/severity";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { getSecurityScanSummary, type SecurityScanSummaryView } from "../../auth/adminApi";

const TOOLS = ["semgrep", "gitleaks", "trivy", "zap"] as const;
const PAGE_SIZE = 25;
const fmt = (n: number) => n.toLocaleString("en-US");
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"] as const;

/** Why the daily results are not reaching a person by mail, in the words of Settings > Notifications. */
export function mailWarning(view: SecurityScanSummaryView): string | null {
  const mail = view.mail;
  if (mail.delivering) return null;
  const missing = [
    !mail.route_enabled && "the Security scans notification route is off",
    !mail.smtp_configured && "SMTP is not configured",
    !mail.recipients_configured && "no recipient is set",
  ].filter(Boolean);
  return `Daily scan results are not being mailed: configure Settings > Notifications (${missing.join("; ")}).`;
}

type FindingRow = NonNullable<SecurityScanSummaryView["findings"]>[number];

/** The findings list: search, severity/status/tool filters and 25-row pages, so the cards below it stay reachable. */
function FindingsTable({ rows, total }: { readonly rows: readonly FindingRow[]; readonly total: number }) {
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("all");
  const [status, setStatus] = useState("all");
  const [tool, setTool] = useState("all");
  const [page, setPage] = useState(0);
  const statuses = useMemo(() => Array.from(new Set(rows.map((r) => r.status))).sort(), [rows]);
  const tools = useMemo(() => Array.from(new Set(rows.map((r) => r.tool))).sort(), [rows]);
  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return rows.filter((r) => (severity === "all" || r.severity === severity)
      && (status === "all" || r.status === status)
      && (tool === "all" || r.tool === tool)
      && (needle === "" || `${r.rule} ${r.location}`.toLowerCase().includes(needle)));
  }, [rows, q, severity, status, tool]);
  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const current = Math.min(page, pageCount - 1);
  const visible = filtered.slice(current * PAGE_SIZE, (current + 1) * PAGE_SIZE);
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); setPage(0); };
  const select = (label: string, value: string, options: readonly string[], set: (v: string) => void) => (
    <TextField select size="small" label={label} value={value} onChange={(e) => reset(set)(e.target.value)} sx={{ minWidth: 130 }}>
      <MenuItem value="all">All</MenuItem>
      {options.map((o) => <MenuItem key={o} value={o}>{o}</MenuItem>)}
    </TextField>
  );
  return (
    <>
      <Typography variant="subtitle2" sx={{ mb: 1 }}>High and medium findings ({fmt(total)}{total > rows.length ? `, first ${fmt(rows.length)} listed` : ""})</Typography>
      <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap", mb: 1 }}>
        <TextField size="small" label="Search rule or location" value={q} onChange={(e) => reset(setQ)(e.target.value)} sx={{ minWidth: 220 }} inputProps={{ "data-testid": "security-scan-search" }} />
        {select("Severity", severity, ["HIGH", "MEDIUM", "CRITICAL"], setSeverity)}
        {select("Status", status, statuses, setStatus)}
        {select("Tool", tool, tools, setTool)}
      </Box>
      <Box sx={{ overflowX: "auto", maxWidth: "100%" }}>
        <Table size="small" data-testid="security-scan-findings" sx={{ tableLayout: "fixed", width: "100%" }}>
          <TableHead>
            <TableRow>
              {["SEVERITY", "STATUS", "TOOL", "RULE", "LOCATION", "FIX AVAILABLE"].map((h) => <TableCell key={h} sx={{ fontSize: 11, letterSpacing: "0.06em", width: h === "RULE" || h === "LOCATION" ? "30%" : "10%" }}>{h}</TableCell>)}
            </TableRow>
          </TableHead>
          <TableBody>
            {visible.map((r, i) => (
              <TableRow key={`${r.tool}-${r.rule}-${r.location}-${i}`} hover>
                <TableCell><SeverityPill severity={r.severity} dense /></TableCell>
                <TableCell>{r.status}</TableCell>
                <TableCell>{r.tool}</TableCell>
                <TableCell sx={{ fontFamily: "monospace", fontSize: 12, overflowWrap: "anywhere", wordBreak: "break-word" }}>{r.rule}</TableCell>
                <TableCell sx={{ fontFamily: "monospace", fontSize: 12, overflowWrap: "anywhere", wordBreak: "break-word" }}>{r.location}</TableCell>
                <TableCell>{r.fix_available ? "Yes" : "No"}</TableCell>
              </TableRow>
            ))}
            {visible.length === 0 && <TableRow><TableCell colSpan={6}>No findings match the filters.</TableCell></TableRow>}
          </TableBody>
        </Table>
      </Box>
      <TablePagination component="div" data-testid="security-scan-pagination" count={filtered.length} page={current} rowsPerPage={PAGE_SIZE} rowsPerPageOptions={[PAGE_SIZE]}
        onPageChange={(_e, p) => setPage(p)} />
    </>
  );
}

/** Administration > Platform status > Security scans: the last daily scan, counts and the HIGH/MEDIUM findings. */
export function SecurityScanCard() {
  const [view, setView] = useState<SecurityScanSummaryView | null>(null);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    let live = true;
    Promise.resolve().then(() => getSecurityScanSummary())
      .then((v) => { if (live) setView(v); })
      .catch(() => { if (live) setUnavailable(true); });
    return () => { live = false; };
  }, []);

  const shell = (children: React.ReactNode) => (
    <Card data-testid="security-scans-card" sx={{ p: 2, boxShadow: "none", borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}` }}>
      <Typography variant="overline" sx={{ color: m3.onSurfaceVar }}>Security scans</Typography>
      <Typography variant="h6" sx={{ fontWeight: 600, mt: -0.5, mb: 1.5 }}>Latest daily scan</Typography>
      {children}
    </Card>
  );

  if (unavailable) return shell(<Typography variant="body2" color="text.secondary">The latest scan summary is not available to your role or could not be read.</Typography>);
  if (!view) return shell(<Box data-testid="security-scan-loading"><Skeleton variant="text" width="40%" /><Skeleton variant="rounded" height={96} /></Box>);

  const warning = mailWarning(view);
  const rows = view.findings ?? [];
  const total = view.findings_total ?? rows.length;
  return shell(
    <>
      {warning && <Alert severity="warning" data-status-alert="operational" data-testid="security-scan-mail-warning" sx={{ mb: 1.5 }}>{warning}</Alert>}
      {!view.available && (
        <Alert severity="warning" data-status-alert="operational" sx={{ mb: 1.5 }}>
          {view.reason === "SUMMARY_UNREADABLE"
            ? "The daily scan wrote a summary this page cannot read."
            : "No daily scan summary exists yet. The scan runs at 02:30."}
        </Alert>
      )}
      {view.available && view.stale && (
        <Alert severity="warning" data-status-alert="operational" data-testid="security-scan-stale" sx={{ mb: 1.5 }}>
          {`The last daily scan finished ${view.age_hours} h ago; it is expected every 24 h. Check the security-daily job.`}
        </Alert>
      )}
      {view.available && (
        <>
          <Box sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap", mb: 1.5 }}>
            <Typography variant="body2">Last daily scan: {formatStamp(view.generated_at ?? "")}</Typography>
            <StatusChip tone={view.passed ? "ok" : "bad"} label={view.passed ? "Gate passed" : "Gate blocked"} dense />
            {(view.scan_errors ?? 0) > 0 && <StatusChip tone="warn" label={`${view.scan_errors} scan error${view.scan_errors === 1 ? "" : "s"}`} dense />}
            {(view.blocking ?? 0) > 0 && <StatusChip tone="bad" label={`${view.blocking} blocking`} dense />}
          </Box>
          {(view.failed ?? []).length > 0 && (
            <Typography variant="body2" sx={{ mb: 1 }}>Failed reads: {(view.failed ?? []).map((f) => `${f.file} (${f.cause})`).join(", ")}</Typography>
          )}
          <Table size="small" data-testid="security-scan-counts" sx={{ mb: 2 }}>
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontSize: 11, letterSpacing: "0.06em" }}>TOOL</TableCell>
                {SEVERITIES.map((s) => <TableCell key={s} sx={{ fontSize: 11, letterSpacing: "0.06em" }}>{s}</TableCell>)}
              </TableRow>
            </TableHead>
            <TableBody>
              {TOOLS.map((tool) => (
                <TableRow key={tool}>
                  <TableCell sx={{ fontWeight: 600 }}>{tool}</TableCell>
                  {SEVERITIES.map((s) => {
                    const c = view.counts?.[tool]?.[s];
                    const open = c ? c.new + c.existing + c.accepted : 0;
                    return <TableCell key={s} title={c ? `new ${c.new}, existing ${c.existing}, accepted ${c.accepted}, fixed ${c.fixed}` : undefined}>{open === 0 ? "—" : c && c.new > 0 ? `${fmt(open)} (${fmt(c.new)} new)` : fmt(open)}</TableCell>;
                  })}
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {view.findings_listed_in_summary === false ? (
            <Typography variant="body2" color="text.secondary">This summary was written before the finding list existed; the list appears after the next daily scan.</Typography>
          ) : rows.length === 0 ? (
            <Typography variant="body2">No high or medium findings.</Typography>
          ) : (
            <FindingsTable rows={rows} total={total} />
          )}
        </>
      )}
    </>,
  );
}
