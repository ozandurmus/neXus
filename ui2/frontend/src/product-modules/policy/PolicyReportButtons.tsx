import { useEffect, useRef, useState } from "react";
import { Button, Stack, Typography } from "@mui/material";
import { m3 } from "../../theme/m3Theme";
import { navigateTo } from "../../app-shell/urlParams";
import {
  POLICY_REPORT_BUTTONS, policyReportErrorText, reportsHistoryHref, runPolicyReport,
  type PolicyReportFormat, type PolicyReportOutcome, type PolicyReportTarget,
} from "./policyReportRun";

/**
 * The three one-click POL-01 report buttons (Policy Insights Part R lane R-6, design section 2.5): Report (PDF), Report
 * (CSV) and Report (Excel), with the "Open in Reports History" deep link once a run exists. One component serves every queue
 * toolbar, the Basket Bar and every proposal card, so the three never drift apart. The buttons are always shown: whether this
 * session may report is the server's decision and a refusal is printed in words (no role is read here).
 *
 * `target` is the report as it stands; `prepare` (the Basket Bar) first saves the basket as a draft proposal and returns the
 * report target for it, or null when nothing could be saved (the caller then shows why).
 */
export function PolicyReportButtons({ scope, target, prepare, label }: {
  readonly scope: string;
  readonly target?: PolicyReportTarget | null;
  readonly prepare?: () => Promise<PolicyReportTarget | null>;
  readonly label?: string;
}) {
  const [busy, setBusy] = useState<PolicyReportFormat | null>(null);
  const [outcome, setOutcome] = useState<PolicyReportOutcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);
  // A new target (another queue, another window, another proposal) is another report: the last outcome no longer describes it.
  const targetKey = target ? JSON.stringify(target) : "";
  useEffect(() => { setOutcome(null); setFailure(null); }, [targetKey]);

  const click = async (format: PolicyReportFormat) => {
    setBusy(format); setFailure(null); setOutcome(null);
    try {
      const resolved = prepare ? await prepare() : target ?? null;
      if (!resolved) return;
      const result = await runPolicyReport(resolved, format);
      if (!mounted.current) return;
      setOutcome(result);
      if (result.state === "FAILED") setFailure(`${result.errorCode ?? "FAILED"}: the report run failed; no file was made.`);
      else if (!result.downloadable) setFailure("The report is still running; it will appear in Reports History when it ends.");
    } catch (e) {
      if (mounted.current) setFailure(policyReportErrorText(e));
    } finally {
      if (mounted.current) setBusy(null);
    }
  };

  const href = outcome ? reportsHistoryHref(outcome.runId, outcome.correlationId) : null;
  return (
    <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" role="group" aria-label={label ?? "One-click report"} data-policy-report={scope}>
      {POLICY_REPORT_BUTTONS.map(button => (
        <Button key={button.format} size="small" variant="outlined" data-report-button={button.format}
          disabled={busy !== null || (!prepare && !target)} onClick={() => void click(button.format)}
          sx={{ textTransform: "none", whiteSpace: "nowrap" }}>
          {busy === button.format ? "Building…" : button.label}
        </Button>
      ))}
      {busy && <Typography variant="caption" role="status" sx={{ color: m3.onSurfaceVar }}>Building the report from stored evidence…</Typography>}
      {outcome && outcome.state === "SUCCEEDED" && href && (
        <Typography variant="caption" role="status" data-report-ready sx={{ color: m3.onSurfaceVar }}>
          {outcome.format} report downloaded.{" "}
          <a href={href} data-report-history-link onClick={event => { event.preventDefault(); navigateTo(href); }}>Open in Reports History ↗</a>
        </Typography>
      )}
      {outcome && outcome.state !== "SUCCEEDED" && href && (
        <Typography variant="caption" data-report-history-pending sx={{ color: m3.onSurfaceVar }}>
          <a href={href} data-report-history-link onClick={event => { event.preventDefault(); navigateTo(href); }}>Open in Reports History ↗</a>
        </Typography>
      )}
      {failure && <Typography variant="caption" role="alert" data-report-error sx={{ color: m3.error }}>{failure}</Typography>}
    </Stack>
  );
}
