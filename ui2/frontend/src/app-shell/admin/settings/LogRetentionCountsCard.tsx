import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Skeleton from "@mui/material/Skeleton";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../../auth/adminApi";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";
import type { Tone } from "../../../ui-kit/tone";
import { getLogRetention, type LogRetentionAnswer, type LogRetentionTable } from "./logRetentionApi";

const STORE_WORDS: Readonly<Record<string, string>> = {
  log_event_count: "Event counts (per run)",
  log_event_count_daily: "Event counts (daily roll-ups)",
  log_finding: "Findings",
  log_finding_action: "Finding actions",
  log_coverage: "Coverage",
};

const OUTCOME_TONE: Readonly<Record<string, Tone>> = { COMPLETE: "neutral", PARTIAL: "warn", FAILED: "bad" };

const NOT_RUNNING_LINE = "The daily retention pass is not running while log detection is off; rows stay as they are.";
const UNFINISHED_LINE = "The last pass did not finish; the next daily pass continues.";
const NO_PASS_TITLE = "no pass has run";

function errorOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { message?: string; code?: string; error?: string };
  const code = body.code ?? body.error ?? null;
  if (typeof body.message === "string") return { message: body.message, code };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code };
}

function basisLabel(basis: string): string {
  return basis.toLowerCase().replace(/_/g, "-");
}

function unfinished(t: LogRetentionTable): boolean {
  return t.last_pass_outcome === "FAILED" || t.last_pass_outcome === "PARTIAL";
}

function RetentionRow({ table, basis }: { readonly table: LogRetentionTable; readonly basis: string }) {
  const never = table.last_pass_at == null;
  const oldest = table.oldest_day != null
    ? `${table.oldest_day} (${basis} day)`
    : table.rows === 0 ? "none" : "UNKNOWN";
  const passCount = (n: number) => (never
    ? <Box component="span" title={NO_PASS_TITLE} aria-label={NO_PASS_TITLE}>-</Box>
    : n);
  return (
    <TableRow data-testid={`log-retention-row-${table.store}`}>
      <TableCell component="th" scope="row">{STORE_WORDS[table.store] ?? table.store}</TableCell>
      <TableCell data-testid="log-retention-retention">{table.retention}</TableCell>
      <TableCell align="right">{table.rows}</TableCell>
      <TableCell>{oldest}</TableCell>
      <TableCell>{never ? "never ran" : <Timestamp at={table.last_pass_at} age={false} />}</TableCell>
      <TableCell align="right">{passCount(table.rows_removed_last_pass)}</TableCell>
      <TableCell align="right">{passCount(table.rows_rolled_last_pass)}</TableCell>
      <TableCell>
        {table.last_pass_outcome
          ? <StatusChip tone={OUTCOME_TONE[table.last_pass_outcome] ?? "unknown"} label={table.last_pass_outcome} dense />
          : "-"}
        {unfinished(table) && (
          <Typography variant="caption" color="text.secondary" component="div" data-testid="log-retention-unfinished">{UNFINISHED_LINE}</Typography>
        )}
      </TableCell>
    </TableRow>
  );
}

/**
 * What log detection keeps, per table, on the "Log detection phases" screen (design sections 8.5 and 9): rows now, oldest
 * day, the last retention pass and how it ended. Display only. The `kept` sentence and the `retention` words are the server's
 * and are printed as sent, so this card carries no retention number of its own. The read runs once on mount and on Refresh;
 * there is no polling and no clock read (the last pass is shown as its stamp, not as an age).
 */
export function LogRetentionCountsCard() {
  const [answer, setAnswer] = useState<LogRetentionAnswer | null>(null);
  const [restricted, setRestricted] = useState(false);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(true);
  const seqRef = useRef(0);

  const load = useCallback(() => {
    const seq = ++seqRef.current;
    setBusy(true);
    setError(null);
    getLogRetention()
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
  }, []);

  useEffect(() => {
    load();
    return () => { seqRef.current += 1; };
  }, [load]);

  if (restricted) {
    return (
      <Box data-testid="log-retention-card">
        <RestrictedPanel
          area="What log detection keeps"
          nextStep="Reading the log findings needs the system log read permission."
        />
      </Box>
    );
  }

  const refresh = <M3Button emphasis="outlined" disabled={busy} onClick={load}>Refresh</M3Button>;
  const retry = <M3Button emphasis="outlined" disabled={busy} onClick={load}>Retry</M3Button>;

  let body;
  if (error && !answer) {
    body = (
      <StatePanel
        variant="error"
        title="Retention counts could not be read"
        body={error.message}
        code={error.code}
        action={retry}
      />
    );
  } else if (!answer) {
    body = (
      <Stack spacing={1} aria-busy="true" data-testid="log-retention-loading">
        <Skeleton variant="text" width="80%" />
        <Skeleton variant="text" width="60%" />
        <Skeleton variant="text" width="70%" />
      </Stack>
    );
  } else if (answer.state === "UNKNOWN") {
    body = (
      <Stack spacing={1.5}>
        {error && <StatePanel variant="error" announce="status" title="Refresh failed; the answer below is the previous read" body={error.message} code={error.code} />}
        <Typography variant="body2" data-testid="log-retention-kept">{answer.kept}</Typography>
        <StatePanel
          variant="error"
          title="Retention could not be read"
          body={`Reason: ${answer.reason ?? "UNKNOWN"}. The row counts are not known, which is not the same as zero rows.`}
          code={answer.reason ?? null}
        />
      </Stack>
    );
  } else {
    const basis = basisLabel(answer.time_basis);
    body = (
      <Stack spacing={1.5}>
        {error && <StatePanel variant="error" announce="status" title="Refresh failed; the counts below are the previous read" body={error.message} code={error.code} />}
        <Typography variant="body2" data-testid="log-retention-kept">{answer.kept}</Typography>
        <Typography variant="caption" color="text.secondary" data-testid="log-retention-counts">{answer.counts}</Typography>
        {answer.pass_runs === false && (
          <Typography variant="body2" sx={{ fontWeight: 600 }} data-testid="log-retention-not-running">{NOT_RUNNING_LINE}</Typography>
        )}
        <Box sx={{ overflowX: "auto" }}>
          <Table size="small" aria-label="What log detection keeps, per table">
            <TableHead>
              <TableRow>
                <TableCell>Store</TableCell>
                <TableCell>Retention</TableCell>
                <TableCell align="right">Rows</TableCell>
                <TableCell>Oldest day</TableCell>
                <TableCell>Last pass</TableCell>
                <TableCell align="right">Removed</TableCell>
                <TableCell align="right">Rolled up</TableCell>
                <TableCell>Outcome</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {answer.tables.map((t) => <RetentionRow key={t.store} table={t} basis={basis} />)}
            </TableBody>
          </Table>
        </Box>
      </Stack>
    );
  }

  return (
    <Card variant="outlined" data-testid="log-retention-card">
      <CardContent>
        <Stack spacing={2}>
          <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between" flexWrap="wrap" useFlexGap>
            <Typography variant="h6" component="h3">What log detection keeps</Typography>
            {(answer || !error) && refresh}
          </Stack>
          {body}
        </Stack>
      </CardContent>
    </Card>
  );
}
