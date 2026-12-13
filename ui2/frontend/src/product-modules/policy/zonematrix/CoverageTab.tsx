import { useCallback, useMemo, useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { StatePanel, Ts, Unknown } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import { Hint, SectionTitle, panelSx } from "./zoneMatrixUi";
import { stalenessHeadlineText } from "./ViolationsTab";
import { runFailureWords } from "./zoneMatrixRunFailureWords";
import { FOLLOW_CAPPED_TEXT, FOLLOW_LINE_TEXT, inProgressText, useRunFollow } from "./zoneMatrixRunFollow";
import { coverageItemText } from "./coverageItemWords";
import { StalenessThresholdControl } from "./StalenessThresholdControl";
import { zoneMatrixRuleCountsText } from "./zoneMatrixRuleCounts";
import { runCountsLine } from "./zoneMatrixRunCounts";
import { ALL_VENDORS, coverageVendorOptions, matchesCoverageVendor, showingText } from "./coverageVendorFilter";
import { UNKNOWN_VENDOR_VALUE } from "./violationFilters";
import {
  SummaryReadFailure, ThresholdNote, ageText, flagWords, stalenessReasonWords, summaryGate, useEnsureSummary,
  type ZoneSummaryHandle,
} from "./zoneMatrixSummaryUi";
import {
  startZoneMatrixRun, zoneErrorLines,
  type SummaryNotEvaluated, type SummaryPolicy, type SummaryRun,
} from "./zoneMatrixApi";

/** A FAILED run says why: the sentence with the stored token beside it; text outside the closed list prints as stored. */
function RunFailure({ run }: { readonly run: SummaryRun }) {
  if (run.state === "FAILED" && !run.failure_reason) {
    return <Box data-testid="run-failure" sx={{ color: m3.onSurfaceVar }}>Failure reason <Unknown /></Box>;
  }
  if (!run.failure_reason) return null;
  const words = run.state === "FAILED" ? runFailureWords(run.failure_reason) : null;
  return (
    <Box data-testid="run-failure" sx={{ color: m3.onSurfaceVar }}>
      {words !== null ? `${words.sentence} (${words.token})` : run.failure_reason}
    </Box>
  );
}

/**
 * One stored run. The neutral counts line (contract 5.4, 7.1; ZM-26, ZM-35) is printed once per run: `sameRunAs` names the cell that
 * carries it when the latest run and the latest complete run are the same run id.
 */
function RunCell({ run, label, sameRunAs }: { readonly run: SummaryRun | null; readonly label: string; readonly sameRunAs?: string }) {
  if (run === null) return <Box>{label}: <Unknown reason="No such run is stored" /></Box>;
  return (
    <Box data-testid="run-cell">
      {label}: {flagWords(run.state)} · version {run.version_number}
      {run.finished_at ? <> · finished <Ts at={run.finished_at} /></> : run.state === "RUNNING" ? " · running" : <> · finish time <Unknown /></>}
      <RunFailure run={run} />
      {sameRunAs !== undefined ? (
        <Box data-testid="run-counts-same" sx={{ color: m3.onSurfaceVar }}>Same run as the {sameRunAs}: its rule counts are printed there</Box>
      ) : (
        <Box data-testid="run-counts" sx={{ color: m3.onSurfaceVar }}>{runCountsLine(run, flagWords(run.state))}</Box>
      )}
      {run.retried_once === true && (
        <Box data-testid="run-retried-once" sx={{ color: m3.onSurfaceVar }}>
          Retried once after an earlier run ended without a result
        </Box>
      )}
    </Box>
  );
}

/**
 * Zone matrix delivery step 4, Coverage tab (contract 7.1, 7.2, 5.9; ZM-26, ZM-34, ZM-35): per policy whether the stored
 * evaluation is current and complete, what it covers and what failed, and which policies are not evaluated at all.
 */
export function CoverageTab({ summary }: { readonly summary: ZoneSummaryHandle }) {
  useEnsureSummary(summary);
  const { data } = summary;
  const follow = useRunFollow(summary);
  const { watchRun, clearFinished } = follow;
  const [inFlightPolicies, setInFlightPolicies] = useState<ReadonlySet<string>>(() => new Set());
  const [submissionNotice, setSubmissionNotice] = useState<string | null>(null);
  const [submissionError, setSubmissionError] = useState<readonly string[] | null>(null);
  const [vendor, setVendor] = useState(ALL_VENDORS);

  const canTriggerRun = Boolean(data?.can?.evaluate) && data !== null && !data.masked && data.active_version !== null;

  const triggerRun = useCallback(async (policyId: string) => {
    setSubmissionNotice(null);
    setSubmissionError(null);
    clearFinished(policyId);
    setInFlightPolicies((prev) => {
      const next = new Set(prev);
      next.add(policyId);
      return next;
    });
    try {
      const res = await startZoneMatrixRun(policyId);
      setSubmissionNotice(
        res.already_running
          ? `Run ${res.run_id} is already running (${res.state}). Stored findings update only after the run finishes COMPLETE.`
          : `Run ${res.run_id} queued (${res.state}). Stored findings update only after the run finishes COMPLETE.`,
      );
      watchRun(policyId, res.run_id);
      summary.reload();
    } catch (err: unknown) {
      setSubmissionError(zoneErrorLines(err));
    } finally {
      setInFlightPolicies((prev) => {
        const next = new Set(prev);
        next.delete(policyId);
        return next;
      });
    }
  }, [summary, watchRun, clearFinished]);

  const columns: readonly DataColumn<SummaryPolicy>[] = useMemo(() => [
    {
      key: "policy", header: "Policy", width: 220, wrap: true,
      render: (p) => <Box><b>{p.policy_name}</b><Box sx={{ color: m3.onSurfaceVar }}>{p.vendor}{p.source_name ? ` · ${p.source_name}` : ""} · {zoneMatrixRuleCountsText(p)}</Box></Box>,
    },
    {
      key: "staleness", header: "Evaluation currency", width: 280, wrap: true,
      render: (p) => (
        <Box data-testid="policy-staleness">
          <StatusChip tone={p.staleness.verdict === "CURRENT" ? "ok" : p.staleness.verdict === "STALE" ? "warn" : "unknown"}
            label={p.staleness.verdict === "CURRENT" || p.staleness.verdict === "STALE" ? p.staleness.verdict : "UNKNOWN"} />
          {p.staleness.reasons.map((r) => <Box key={r} data-testid="stale-reason">{stalenessReasonWords(r)}</Box>)}
        </Box>
      ),
    },
    {
      key: "age", header: "Snapshot age", width: 130,
      render: (p) => p.staleness.snapshot_age_known && p.staleness.snapshot_age_seconds !== null
        ? <span data-testid="snapshot-age">{ageText(p.staleness.snapshot_age_seconds)}</span>
        : <span data-testid="snapshot-age"><Unknown reason="The snapshot time is missing, unreadable or in the future" /></span>,
    },
    {
      key: "coverage", header: "Coverage", width: 320, wrap: true,
      render: (p) => (
        <Box data-testid="policy-coverage">
          <StatusChip tone={p.coverage === "COMPLETE" ? "ok" : p.coverage === "INCOMPLETE" ? "warn" : "unknown"}
            label={p.coverage === "COMPLETE" || p.coverage === "INCOMPLETE" ? p.coverage : "UNKNOWN"} />
          {p.coverage_items.length > 0
            ? <Box component="ul" sx={{ m: 0, pl: 2 }}>{p.coverage_items.map((c, i) => <li key={i} data-testid="coverage-item">{coverageItemText(c)}</li>)}</Box>
            : p.has_complete_run ? <Box sx={{ color: m3.onSurfaceVar }}>No coverage item is listed.</Box>
            : <Box sx={{ color: m3.onSurfaceVar }}>No complete run: coverage is not known.</Box>}
        </Box>
      ),
    },
    {
      key: "failures", header: "Collection failures", width: 130,
      render: (p) => p.collection_failures === null
        ? <span data-testid="collection-failures"><Unknown reason="The policy has no complete run, so the number of collection failures is not known" /></span>
        : <span data-testid="collection-failures">{p.collection_failures}</span>,
    },
    {
      key: "runs", header: "Runs", width: 330, wrap: true,
      render: (p) => {
        const busy = inFlightPolicies.has(p.policy_id) || p.latest_run?.state === "RUNNING";
        return (
          <Box>
            <RunCell run={p.latest_run} label="Latest run"
              sameRunAs={p.latest_run !== null && p.latest_complete_run !== null && p.latest_run.run_id === p.latest_complete_run.run_id
                ? "latest complete run" : undefined} />
            <RunCell run={p.latest_complete_run} label="Latest complete run" />
            {canTriggerRun ? (
              <Box
                sx={{ mt: 0.75 }}
                ref={(node: HTMLDivElement | null) => {
                  const btn = node?.querySelector("button");
                  if (btn) btn.setAttribute("data-testid", `run-policy-${p.policy_id}`);
                }}
              >
                <M3Button
                  emphasis="outlined"
                  disabled={busy}
                  onClick={() => { void triggerRun(p.policy_id); }}
                >
                  {busy ? "Running…" : "Run evaluation"}
                </M3Button>
              </Box>
            ) : null}
          </Box>
        );
      },
    },
  ], [canTriggerRun, inFlightPolicies, triggerRun]);

  const notEvaluatedColumns: readonly DataColumn<SummaryNotEvaluated>[] = useMemo(() => [
    { key: "vendor", header: "Vendor", width: 110, mono: true, render: (r) => r.vendor },
    { key: "name", header: "Source / policy", wrap: true, render: (r) => r.source_name ? `${r.name} (${r.source_name})` : r.name },
    { key: "reason", header: "Why it is not evaluated", width: 360, wrap: true, render: (r) => <StatusChip tone="unknown" label={r.reason} /> },
  ], []);

  const vendorOptions = useMemo(() => {
    const options = coverageVendorOptions(data?.policies ?? [], data?.not_evaluated ?? []);
    // A selected vendor that a reload no longer lists stays selectable, so the filter never silently resets.
    return vendor !== ALL_VENDORS && !options.some((o) => o.value === vendor)
      ? [...options, { value: vendor, label: vendor === UNKNOWN_VENDOR_VALUE ? "Vendor unknown" : vendor }]
      : options;
  }, [data, vendor]);
  const shownPolicies = useMemo(
    () => (data?.policies ?? []).filter((p) => matchesCoverageVendor(p, vendor)),
    [data, vendor],
  );
  const shownNotEvaluated = useMemo(
    () => (data?.not_evaluated ?? []).filter((r) => matchesCoverageVendor(r, vendor)),
    [data, vendor],
  );

  const gate = summaryGate(summary, "Zone matrix coverage");
  if (gate !== null || data === null) return <Box sx={{ pt: 1.5 }}>{gate}</Box>;
  const filtered = vendor !== ALL_VENDORS;

  return (
    <Stack gap={2} sx={{ pt: 1.5 }} aria-busy={summary.loading}>
      <SummaryReadFailure summary={summary} />
      <Typography variant="body2" data-testid="summary-state-text" sx={{ color: m3.onSurfaceVar }}>{data.state_text}</Typography>
      <ThresholdNote threshold={data.staleness_threshold} />
      <StalenessThresholdControl onChanged={summary.reload} />
      {data.headline ? <Typography variant="body2" data-testid="staleness-headline">{stalenessHeadlineText(data, data.headline)}</Typography> : null}
      {data.masked ? <Hint>Names are shown as the server masked them.</Hint> : null}

      <Box sx={panelSx}>
        <SectionTitle note="Every stored policy of the supported vendors (Check Point, Palo Alto, Cisco ASA and FortiGate). A policy that is stale or incomplete is never counted as clean.">
          Policies evaluated
        </SectionTitle>
        {submissionNotice !== null ? (
          <Alert severity="info" data-testid="zone-run-submission-notice">
            {submissionNotice}
          </Alert>
        ) : null}
        {follow.finished.map((n) => (
          <Alert key={n.policyId} severity={n.terminal === "COMPLETE" ? "info" : "warning"} data-testid="zone-run-finished-notice">
            {n.text}
          </Alert>
        ))}
        {follow.following ? follow.foreignRunning.map((r) => (
          <Alert key={r.run.run_id} severity="info" data-testid="zone-run-in-progress-notice">
            {inProgressText(r, data.evaluated_at)}
          </Alert>
        )) : null}
        {follow.following ? <Hint><span data-testid="zone-run-follow-line">{FOLLOW_LINE_TEXT}</span></Hint> : null}
        {follow.capped ? (
          <Alert severity="info" data-testid="zone-run-follow-capped">{FOLLOW_CAPPED_TEXT}</Alert>
        ) : null}
        {submissionError !== null ? (
          <Alert severity="error" data-testid="zone-run-submission-error">
            {submissionError.map((line, index) => (
              <Typography key={index} variant="body2">{line}</Typography>
            ))}
          </Alert>
        ) : null}
        <TextField select size="small" label="Vendor" value={vendor} sx={{ minWidth: 160, alignSelf: "flex-start" }}
          onChange={(e) => setVendor(e.target.value)} inputProps={{ "data-testid": "coverage-vendor-filter" }}>
          <MenuItem value={ALL_VENDORS}>All vendors</MenuItem>
          {vendorOptions.map((v) => <MenuItem key={v.value} value={v.value}>{v.label}</MenuItem>)}
        </TextField>
        {filtered ? (
          <Hint><span data-testid="coverage-policies-showing">{showingText(shownPolicies.length, data.policies.length, "policies")}</span>.
            {" "}The vendor filter narrows the lists only; the headline above stays the run&apos;s own.</Hint>
        ) : null}
        <DataTable
          ariaLabel="Policy coverage"
          columns={columns}
          rows={shownPolicies}
          rowKey={(p) => p.policy_id}
          emptyText={filtered && data.policies.length > 0
            ? "No listed policy has this vendor. This is not a statement that nothing needs evaluating."
            : "No stored Check Point, Palo Alto, Cisco ASA or FortiGate policy is listed. This is not a statement that nothing needs evaluating."}
        />
      </Box>

      <Box sx={panelSx}>
        <SectionTitle note="Sources the zone matrix cannot evaluate. They are outside every count above, never counted as compliant.">
          Policies not evaluated ({data.not_evaluated.length})
        </SectionTitle>
        {data.not_evaluated.length === 0 && data.policies.length === 0 && data.state === "NO_ACTIVE_VERSION" ? (
          <StatePanel variant="empty" title={data.state_text} />
        ) : (
          <>
          {filtered ? (
            <Hint><span data-testid="coverage-not-evaluated-showing">{showingText(shownNotEvaluated.length, data.not_evaluated.length, "policies not evaluated")}</span>.</Hint>
          ) : null}
          <DataTable
            ariaLabel="Policies not evaluated"
            columns={notEvaluatedColumns}
            rows={shownNotEvaluated}
            rowKey={(r) => r.id}
            emptyText={filtered && data.not_evaluated.length > 0
              ? "No policy that is not evaluated has this vendor."
              : "The response lists no policy that is not evaluated."}
          />
          </>
        )}
      </Box>
    </Stack>
  );
}
