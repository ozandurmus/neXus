import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Skeleton from "@mui/material/Skeleton";
import Stack from "@mui/material/Stack";
import ToggleButton from "@mui/material/ToggleButton";
import ToggleButtonGroup from "@mui/material/ToggleButtonGroup";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../../auth/adminApi";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { LogAlertBudgetBreakdown } from "./LogAlertBudgetBreakdown";
import { getLogAlertBudget, type LogAlertBudgetAnswer, type LogBudgetWindow } from "./logBudgetApi";

/** The breakdown windows the server answers, in days. */
const LOG_BUDGET_WINDOWS: readonly LogBudgetWindow[] = [7, 14, 28];

/** The CRITICAL budget of design section 7.2: the server does not compute it, so the card shows the count and does not judge it. */
const CRITICAL_BUDGET_NOTE =
  "budget: at most 3 a fleet-week outside real incidents; this count does not separate real incidents, so it is shown and not judged";

function errorOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { message?: string; code?: string; error?: string };
  const code = body.code ?? body.error ?? null;
  if (typeof body.message === "string") return { message: body.message, code };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code };
}

interface Counter {
  readonly key: string;
  readonly label: string;
  readonly observed: number;
  readonly limit: number;
}

function counters(a: LogAlertBudgetAnswer): readonly Counter[] {
  return [
    { key: "median", label: "Median per device-week", observed: a.median_device_week, limit: a.budget.median_device_week },
    { key: "p95", label: "95th percentile per device-week", observed: a.p95_device_week, limit: a.budget.p95_device_week },
    { key: "fleet-day", label: "Busiest fleet day", observed: a.max_fleet_day, limit: a.budget.fleet_day },
  ];
}

function sentence(text: string): string {
  const t = text.trim();
  return t.length ? t.charAt(0).toUpperCase() + t.slice(1) : t;
}

/**
 * The alert-budget counters on the "Log detection phases" screen (design section 7.2): what the shadow review compares
 * the findings with. Display only; the budget numbers are the server's and PROVISIONAL, and nothing here changes a threshold.
 * The read runs once on mount, on Refresh and when the window (7, 14 or 28 days) is switched; there is no polling. The three
 * counters always cover the server's fixed four weeks; the breakdown below them covers the window picked.
 */
export function LogAlertBudgetCard() {
  const [answer, setAnswer] = useState<LogAlertBudgetAnswer | null>(null);
  const [restricted, setRestricted] = useState(false);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(true);
  const [windowDays, setWindowDays] = useState<LogBudgetWindow>(28);
  const seqRef = useRef(0);

  const load = useCallback(() => {
    const seq = ++seqRef.current;
    setBusy(true);
    setError(null);
    getLogAlertBudget(windowDays)
      .then((res) => {
        if (seqRef.current !== seq) return;
        setRestricted(false);
        setAnswer(res);
      })
      .catch((err) => {
        if (seqRef.current !== seq) return;
        if (isRestricted(err)) {
          setRestricted(true);
          return;
        }
        setRestricted(false);
        setError(errorOf(err));
      })
      .finally(() => {
        if (seqRef.current === seq) setBusy(false);
      });
  }, [windowDays]);

  useEffect(() => {
    load();
    return () => { seqRef.current += 1; };
  }, [load]);

  const refresh = (
    <M3Button emphasis="outlined" disabled={busy} onClick={load}>Refresh</M3Button>
  );
  const windowSelector = (
    <ToggleButtonGroup
      size="small"
      exclusive
      value={windowDays}
      aria-label="Breakdown window in days"
      data-testid="log-alert-budget-window"
      onChange={(_e, next: LogBudgetWindow | null) => { if (next !== null) setWindowDays(next); }}
    >
      {LOG_BUDGET_WINDOWS.map((w) => <ToggleButton key={w} value={w} aria-label={`${w} days`}>{`${w} days`}</ToggleButton>)}
    </ToggleButtonGroup>
  );

  if (restricted) {
    return (
      <Box data-testid="log-alert-budget-card">
        <RestrictedPanel
          area="Alert budget (provisional)"
          nextStep="Reading the log findings needs the system log read permission."
        />
      </Box>
    );
  }

  let body;
  if (error && !answer) {
    body = (
      <StatePanel
        variant="error"
        title="Alert budget counters could not be read"
        body={error.message}
        code={error.code}
        action={refresh}
      />
    );
  } else if (!answer) {
    body = (
      <Stack spacing={1} aria-busy="true" data-testid="log-alert-budget-loading">
        <Skeleton variant="text" width="80%" />
        <Skeleton variant="text" width="60%" />
        <Skeleton variant="text" width="70%" />
        <Skeleton variant="text" width="50%" />
      </Stack>
    );
  } else {
    const rows = counters(answer);
    const over = rows.filter((r) => r.observed > r.limit);
    const evaluable = answer.evaluable !== false;
    const withinAll = evaluable && answer.within_budget === true;
    const verdict = !evaluable
      ? "Not evaluable: no device has log coverage in the window"
      : withinAll
        ? "The three counters are within the provisional budget"
        : `Over the provisional budget: ${over.length ? over.map((r) => r.label).join(", ") : "see the counters above"}`;
    const verdictTone = !evaluable ? "unknown" : withinAll ? "neutral" : "warn";
    const basis = answer.time_basis.toLowerCase().replace(/_/g, " ");
    body = (
        <Stack spacing={1.5}>
          {error && <StatePanel variant="error" announce="status" title="Refresh failed; the counters below are the previous read" body={error.message} code={error.code} />}
          <Typography variant="body2" data-testid="log-alert-budget-counts">
            {`${sentence(answer.counts)}, over the last ${answer.window_days} days and ${answer.devices_with_coverage} devices with log coverage. Time basis: ${basis}.`}
          </Typography>
          <Stack spacing={1} component="ul" sx={{ listStyle: "none", m: 0, p: 0 }}>
            {rows.map((r) => (
              <Stack
                key={r.key}
                component="li"
                direction="row"
                spacing={1.5}
                alignItems="center"
                flexWrap="wrap"
                useFlexGap
                data-testid={`log-alert-budget-row-${r.key}`}
              >
                <Typography variant="body2" sx={{ minWidth: 220 }}>{r.label}</Typography>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>{r.observed}</Typography>
                <Typography variant="body2" color="text.secondary">{`budget: at most ${r.limit}`}</Typography>
                {evaluable
                  ? (r.observed > r.limit
                    ? <StatusChip tone="warn" label="over budget" dense />
                    : <StatusChip tone="neutral" label="within budget" dense />)
                  : <StatusChip tone="unknown" label="not evaluable" dense />}
              </Stack>
            ))}
            <Stack
              component="li"
              direction="row"
              spacing={1.5}
              alignItems="baseline"
              flexWrap="wrap"
              useFlexGap
              data-testid="log-alert-budget-row-critical"
            >
              <Typography variant="body2" sx={{ minWidth: 220 }}>CRITICAL findings in the window</Typography>
              <Typography variant="body2" sx={{ fontWeight: 600 }}>{answer.critical_total}</Typography>
              <Typography variant="body2" color="text.secondary">{CRITICAL_BUDGET_NOTE}</Typography>
            </Stack>
          </Stack>
          <Typography variant="body2" sx={{ fontWeight: 600 }} data-testid="log-alert-budget-verdict" data-tone={verdictTone}>{verdict}</Typography>
          <Typography variant="caption" color="text.secondary">
            The budget is a tuning target, not a filter: nothing is dropped to meet it
          </Typography>
          {answer.shadow && (
            <Typography variant="caption" color="text.secondary" data-testid="log-alert-budget-shadow">
              {`Shadow period until ${answer.shadow_until ? answer.shadow_until.slice(0, 10) : "its end"}: findings are stored and shown here only`}
            </Typography>
          )}
          <Typography variant="caption" color="text.secondary">{`Budget status: ${answer.budget.status}${answer.budget.source === "OPERATOR" ? "; set by an operator" : ""}`}</Typography>
          <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
            <Typography variant="body2" sx={{ fontWeight: 600 }}>Breakdown window</Typography>
            {windowSelector}
            <Typography variant="caption" color="text.secondary">{`The three counters above always cover the last ${answer.window_days} days; the window picked sets the breakdown below`}</Typography>
          </Stack>
          <LogAlertBudgetBreakdown answer={answer} />
        </Stack>
    );
  }

  return (
    <Card variant="outlined" data-testid="log-alert-budget-card">
      <CardContent>
        <Stack spacing={2}>
          <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between" flexWrap="wrap" useFlexGap>
            <Typography variant="h6" component="h3">Alert budget (provisional)</Typography>
            {(answer || !error) && refresh}
          </Stack>
          {body}
        </Stack>
      </CardContent>
    </Card>
  );
}
