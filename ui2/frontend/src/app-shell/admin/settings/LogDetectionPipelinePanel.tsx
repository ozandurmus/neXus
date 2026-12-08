import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { getLogPipelineStatus, type LogPipelineStatus } from "../../../auth/adminApi";
import { systemLogSourceLabel as sourceLabel } from "../../../ui-kit/presenters";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { describeApiError } from "../../../ui-kit/apiErrorText";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { useFetchOnMount } from "../../../ui-kit/useFetchOnMount";
import { MONO, m3 } from "../../../theme/m3Theme";
import { LogBacktestCard } from "./LogBacktestCard";
import {
  STATE_WORDS,
  UNKNOWN_WORD,
  countOf,
  findingsMeaning,
  newestChunkWord,
  severityLine,
  stateTone,
  statusRowTone,
  unparsedCell,
} from "./logPipelineWords";

function Fact({ label, children, testId }: { readonly label: string; readonly children: React.ReactNode; readonly testId?: string }) {
  return (
    <Box data-testid={testId}>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar, display: "block" }}>{label}</Typography>
      <Typography variant="body2" component="div">{children}</Typography>
    </Box>
  );
}

function Chunks({ status }: { readonly status: LogPipelineStatus }) {
  const c = status.chunks;
  if (!c) return null;
  return (
    <Stack spacing={1} data-testid="pipeline-chunks">
      <Typography variant="subtitle2">{`Stored chunks under marker list ${status.marker_list_version} and masking rule set ${status.masking_rule_set}`}</Typography>
      <Stack direction="row" spacing={3} flexWrap="wrap" useFlexGap>
        <Fact label="stored chunks" testId="pipeline-stored">{countOf(c.stored, "chunk")}</Fact>
        <Fact label="INDEXED" testId="pipeline-indexed">{countOf(c.indexed, "chunk")}</Fact>
        <Fact label="waiting (pending)" testId="pipeline-pending">{countOf(c.pending, "chunk")}</Fact>
        <Fact label="not indexed (a status below)" testId="pipeline-not-indexed">{countOf(c.not_indexed, "chunk")}</Fact>
      </Stack>
      {status.estimate && (
        <Typography variant="body2" data-testid="pipeline-estimate">{status.estimate.sentence}</Typography>
      )}
      <Table size="small" aria-label="Chunks by status" data-testid="pipeline-statuses">
        <TableHead>
          <TableRow>
            <TableCell>Status</TableCell>
            <TableCell align="right">Chunks</TableCell>
            <TableCell>What it means</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {c.statuses.map((row) => (
            <TableRow key={row.status} data-testid={`pipeline-status-${row.status}`}>
              <TableCell><StatusChip tone={statusRowTone(row.chunks)} dense label={row.status} /></TableCell>
              <TableCell align="right" sx={{ fontFamily: MONO }}>{row.chunks.toLocaleString("en-US")}</TableCell>
              <TableCell>{row.meaning}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Stack>
  );
}

function Sources({ status }: { readonly status: LogPipelineStatus }) {
  if (!status.sources) return null;
  return (
    <Stack spacing={1} data-testid="pipeline-sources">
      <Typography variant="subtitle2">Lines without a readable device-local time, per source</Typography>
      <Table size="small" aria-label="Unparsed lines per source">
        <TableHead>
          <TableRow>
            <TableCell>Source</TableCell>
            <TableCell>Lines with no readable time (unparsed)</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {status.sources.map((s) => (
            <TableRow key={s.source_key} data-testid={`pipeline-source-${s.source_key}`}>
              <TableCell>{sourceLabel(s.source_key)}</TableCell>
              <TableCell>
                <Typography variant="body2" component="span">{unparsedCell(s)}</Typography>
                {s.over_limit && <Box component="span" sx={{ ml: 1 }}><StatusChip tone="warn" dense label="above the limit" title={s.sentence} /></Box>}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Stack>
  );
}

/**
 * Administration > Notifications and logging > Log detection pipeline (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.3,
 * 7.4 and 10; `GET /api/v2/log-findings/pipeline`). Answers from counts only: is the engine switched on and is it still in its
 * shadow period, how far the indexer is under the current marker list version, what it could not read, and what it has produced.
 * Read-only; no device id and no log line is shown.
 *
 *  - Off says "nothing is analysed" and never shows zero findings as "no problems".
 *  - Chunks that are still waiting mean a missing finding is not a clear day; the estimate says it is an estimate.
 *  - An unreadable store is UNKNOWN, never zeros. A chunk that was not indexed is a device-day that is not evaluated.
 */
export function LogDetectionPipelinePanel() {
  const { data, error, rawError, refresh } = useFetchOnMount<LogPipelineStatus>(getLogPipelineStatus, describeApiError);
  if (rawError && isRestricted(rawError)) {
    return <RestrictedPanel area="Log detection pipeline" role="Operator" nextStep="Reading the log detection answers needs the Operator role or above." />;
  }
  if (error) {
    return (
      <StatePanel variant="error" title="The log detection pipeline status could not be read"
        body={`${error}. The state is ${UNKNOWN_WORD}: this is not a statement that nothing is missing.`}
        action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />
    );
  }
  if (!data) return <Typography sx={{ p: 3 }} role="status">Loading the log detection pipeline status…</Typography>;
  return (
    <Stack spacing={2} sx={{ maxWidth: 1100 }} data-testid="log-pipeline-panel" data-state={data.state}>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <StatusChip tone={stateTone(data)} label={STATE_WORDS[data.state] ?? UNKNOWN_WORD} />
        <Typography variant="body1" sx={{ fontWeight: 600 }} data-testid="pipeline-headline">{data.headline}</Typography>
        <M3Button emphasis="outlined" onClick={refresh}>Refresh</M3Button>
      </Stack>
      <Typography variant="body2" data-testid="pipeline-switch">
        {data.switch_sentence}
        {data.shadow_until && data.shadow ? <>{" "}<Timestamp at={data.shadow_until} age={false} /></> : null}
      </Typography>
      {data.state === "UNKNOWN" && (
        <Typography variant="body2" data-testid="pipeline-unknown" sx={{ color: m3.onSurfaceVar }}>
          {`Every count is ${UNKNOWN_WORD} here; none of them is zero.`}
        </Typography>
      )}
      <Chunks status={data} />
      <Sources status={data} />
      {data.state !== "OFF" && data.state !== "UNKNOWN" && (
        <Fact label="newest indexed chunk (age of the evidence)" testId="pipeline-newest">
          {data.newest_indexed_at
            ? <><Timestamp at={data.newest_indexed_at} /> {` — ${newestChunkWord(data.newest_indexed_age_minutes)}`}</>
            : newestChunkWord(null)}
        </Fact>
      )}
      <Stack spacing={0.5} data-testid="pipeline-findings">
        <Typography variant="subtitle2">Findings produced so far</Typography>
        <Typography variant="body2" data-testid="pipeline-findings-sentence">{findingsMeaning(data)}</Typography>
        {data.findings && (
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontFamily: MONO }} data-testid="pipeline-severity">
            {`${countOf(data.findings.total, "finding")} on ${countOf(data.findings.devices, "device")} · ${severityLine(data.findings.by_severity)}`}
          </Typography>
        )}
      </Stack>
      <LogBacktestCard />
    </Stack>
  );
}
