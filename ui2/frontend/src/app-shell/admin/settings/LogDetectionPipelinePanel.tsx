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
  LOW_SPACE_WORDS,
  STATE_WORDS,
  UNKNOWN_WORD,
  collectionKnown,
  countOf,
  findingsMeaning,
  lowSpaceSeenWord,
  newestChunkWord,
  newestRunWord,
  outcomeTone,
  severityLine,
  sourceOutcomes,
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
 * "Collection, last 7 days": how the collection runs ended, per source, from the stored run records (design 7.4 and 9). It is
 * independent of the detection switch. A non-OK outcome is in the warning tone and never green; the UNKNOWN object prints its
 * sentence and no number; a body without the key (an older server) prints nothing, never "all collected".
 */
function Collection({ status }: { readonly status: LogPipelineStatus }) {
  const c = status.collection;
  if (!c) return null;
  const known = collectionKnown(c);
  if (!known) {
    return (
      <Stack spacing={0.5} data-testid="pipeline-collection" data-collection-state="UNKNOWN">
        <Typography variant="subtitle2">Collection, last 7 days</Typography>
        <Typography variant="body2" data-testid="pipeline-collection-sentence" sx={{ color: m3.onSurfaceVar }}>{c.sentence}</Typography>
      </Stack>
    );
  }
  return (
    <Stack spacing={1} data-testid="pipeline-collection" data-collection-state="KNOWN">
      <Typography variant="subtitle2">{`Collection, last ${known.window_days} days`}</Typography>
      <Typography variant="body2" data-testid="pipeline-collection-sentence">{known.sentence}</Typography>
      {known.sources.length > 0 && (
        <Table size="small" aria-label="Collection runs per source" data-testid="pipeline-collection-sources">
          <TableHead>
            <TableRow>
              <TableCell>Source</TableCell>
              <TableCell align="right">Runs</TableCell>
              <TableCell>How the runs ended</TableCell>
              <TableCell>Newest run</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {known.sources.map((s) => (
              <TableRow key={s.source_key} data-testid={`pipeline-collection-source-${s.source_key}`}>
                <TableCell>{sourceLabel(s.source_key)}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{s.runs.toLocaleString("en-US")}</TableCell>
                <TableCell>
                  <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                    {sourceOutcomes(s).map(([outcome, runs]) => (
                      <StatusChip key={outcome} tone={outcomeTone(outcome, runs)} dense label={`${outcome} ${runs.toLocaleString("en-US")}`}
                        title={known.by_outcome.find((o) => o.outcome === outcome)?.meaning} />
                    ))}
                  </Stack>
                  {s.low_space_runs > 0 && (
                    <Typography variant="caption" component="div" sx={{ color: m3.onSurfaceVar }} data-testid={`pipeline-collection-lowspace-${s.source_key}`}>
                      {`${countOf(s.low_space_runs, "run")} with the reason ${LOW_SPACE_WORDS}; ${lowSpaceSeenWord(s)}.`}
                    </Typography>
                  )}
                </TableCell>
                <TableCell data-testid={`pipeline-collection-newest-${s.source_key}`}>
                  {s.newest_run_at ? <Timestamp at={s.newest_run_at} age={false} /> : null}
                  {s.newest_run_at ? " — " : ""}{newestRunWord(s.newest_run_age_minutes)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <Table size="small" aria-label="Collection runs by outcome" data-testid="pipeline-collection-outcomes">
        <TableHead>
          <TableRow>
            <TableCell>Outcome</TableCell>
            <TableCell align="right">Runs</TableCell>
            <TableCell align="right">Devices</TableCell>
            <TableCell>What it means</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {known.by_outcome.map((o) => (
            <TableRow key={o.outcome} data-testid={`pipeline-collection-outcome-${o.outcome}`}>
              <TableCell><StatusChip tone={outcomeTone(o.outcome, o.runs)} dense label={o.outcome} /></TableCell>
              <TableCell align="right" sx={{ fontFamily: MONO }}>{o.runs.toLocaleString("en-US")}</TableCell>
              <TableCell align="right" sx={{ fontFamily: MONO }}>{o.devices.toLocaleString("en-US")}</TableCell>
              <TableCell>
                {o.meaning}
                {o.low_space_runs > 0 ? ` ${countOf(o.low_space_runs, "run")}: ${LOW_SPACE_WORDS}.` : ""}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="pipeline-collection-counts">{known.counts}</Typography>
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
      <Collection status={data} />
      <LogBacktestCard />
    </Stack>
  );
}
