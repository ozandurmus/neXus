import { useEffect, useRef, useState } from "react";
import { Alert, Box, Checkbox, FormControlLabel, MenuItem, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Typography } from "@mui/material";
import {
  askTufin, getSourceReach, type TufinProgress,
  generateReport, getReportCatalogue, getReportRun, listPolicies, listReportRuns, listZoneMatrixPolicies, previewReport, reportDownloadHref, type PolicyMetadata, type ZoneMatrixPolicyItem,
  type ApiError, type ReportCatalogue, type ReportDocumentView, type ReportFormat, type ReportProjection,
  type ReportPermissions, type ReportRequest, type ReportRunView, type ReportTemplateCard,
} from "../../auth/adminApi";
import { M3Button, M3Tabs, StatusChip } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { formatStamp } from "../../ui-kit/time";
import { urlParam, useLocationSearch, writeUrlParams } from "../urlParams";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { m3 } from "../../theme/m3Theme";
import { ReportRetentionControl } from "./ReportRetentionControl";
import { FRAMEWORK_LABELS, ReportDocumentPanel, parameterLabel, parametersSummary, planeLine, toneOf } from "./ReportDocumentPanel";
import { TufinQueryPanel } from "./tufin/TufinQueryPanel";
import { SplunkSearchPanel } from "./splunk/SplunkSearchPanel";
import { RiskyMonthsPanel } from "./risky/RiskyMonthsPanel";
import { RuleCleanupPanel } from "./cleanup/RuleCleanupPanel";
import { InsightsLabelFilter } from "../../shared-domain/InsightsLabelFilter";
import { useApprovedLabels, useLabelFilter } from "../../shared-domain/LabelFilter";
import { formatLabelFilter } from "../../shared-domain/labelModel";

export { ReportDocumentPanel, parameterLabel };

/**
 * Reports R1 (docs/design/REPORTS_R1_CONTRACT.md "UI"): Catalog, Run & preview, History, and the Tufin query tab
 * (PO 2026-12-23: ready-made questions to Tufin). The server builds, masks
 * and stamps every report; this screen renders what it receives and offers RAW only when the server says the session
 * holds it (`permissions.raw_view`), never from a role of its own.
 */

const TUFIN_TAB = 3;
/** The free read-only Splunk search (PO 2026-12-27), `?tab=splunk`. */
const SPLUNK_TAB = 4;
/** Monthly risky rules, `?tab=risky-months`; `month`, `policyId` and `policy_id` in the address belong to it while shown. */
const RISKY_TAB = 5;
/** Rule cleanup, `?tab=rule-cleanup`; its period and `policyId`, `policy_id` belong to it while shown. */
const CLEANUP_TAB = 6;
/** ACC-01 and EXP-01 are made from a stored Tufin run, so they have no run form of their own. */
const TUFIN_TEMPLATES: readonly string[] = ["ACC-01", "EXP-01"];

export const REPORT_FORMATS: readonly ReportFormat[] = ["PDF", "XLSX", "CSV"];

/**
 * ZM-01 outcome filter values. Copied from the server's `ZoneMatrixSummaryView.OUTCOMES` (the only outcomes the
 * zone matrix run service stores, in that order); the server refuses any other value with INVALID_OUTCOME.
 */
export const ZONE_MATRIX_REPORT_OUTCOMES: readonly string[] = ["VIOLATION", "UNKNOWN", "NOT_EVALUABLE"];

/** A refusal reads "CODE: reason" when the server sent its closed code, so the code is never hidden. */
export function reportError(err: unknown): string {
  const e = err as Partial<ApiError> | undefined;
  const body = e?.body as Record<string, unknown> | undefined;
  if (body && typeof body.reason === "string") {
    const code = body.error;
    return typeof code === "string" && /^[A-Z][A-Z0-9_]+$/.test(code) ? `${code}: ${body.reason}` : body.reason;
  }
  if (e?.status === 403) return "This session may not read reports.";
  return "The report service could not be reached.";
}



/** What a failed run's closed error code means for the user (the code itself stays visible). */
export function reportRunErrorText(code: string | null | undefined): { readonly label: string; readonly hint: string } | null {
  switch (code) {
    case "PROPOSAL_NOT_FOUND":
      return { label: "Proposal not found", hint: "No stored proposal has that id; it may belong to another environment." };
    case "POLICY_NOT_FOUND":
      return { label: "Policy snapshot not found", hint: "No stored policy snapshot has that id." };
    case "UNKNOWN_LABEL":
      return { label: "A chosen label was removed", hint: "No file was made. Clear the label filter, choose again and generate." };
    case "STORE_QUOTA_EXCEEDED":
      return {
        label: "Report store quota exceeded",
        hint: "The report store quota for this store is full; an administrator can raise it on the Backup screen.",
      };
    default:
      return null;
  }
}

function RunErrorNote({ code }: { readonly code: string | null | undefined }) {
  const text = reportRunErrorText(code);
  if (!text) return null;
  return <Typography variant="caption" display="block" data-report-error-hint={code ?? undefined}>{text.label}. {text.hint}</Typography>;
}

function today(): string {
  return new Date().toISOString().slice(0, 10);
}
function daysAgo(days: number): string {
  return new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10);
}

const RUN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ASSESSMENT_ID = RUN_ID;

/** `?run=<runId>` (the Cutover assessment export opens its run here): the History tab, with that run marked. */
function runFromUrl(): string | null {
  const run = urlParam("run");
  return run !== null && RUN_ID.test(run) ? run : null;
}

const TEMPLATE_ID = /^[A-Z]{2,4}-\d{2}$/;

/** `?template=LIC-01` (the Lifecycle screen's expired licenses shortcut): that report opened on Run & preview. */
function templateFromUrl(): string | null {
  const t = urlParam("template");
  return t !== null && TEMPLATE_ID.test(t) ? t : null;
}

const LICENSE_SCOPE_LABELS: Readonly<Record<string, string>> = {
  EXPIRED: "Expired only",
  EXPIRING_30: "Expired & expiring <= 30d",
  EXPIRING_90: "Expired & expiring <= 90d",
  ALL: "All stored licenses",
};
const LICENSE_SCOPES = ["EXPIRED", "EXPIRING_30", "EXPIRING_90", "ALL"];

/** POL-01 (Policy Insights Part R lane R-6): the finding queues the server accepts, and the proposal id shape. */
const POLICY_QUEUES: readonly { readonly id: string; readonly label: string }[] = [
  { id: "expired", label: "Expired" }, { id: "disabled", label: "Disabled" }, { id: "shadowed", label: "Shadowed" },
  { id: "unused", label: "Unused" }, { id: "broad", label: "Broad" }, { id: "reorder", label: "Reorder and merge" },
  { id: "all", label: "All insights" },
];
const PROPOSAL_ID = RUN_ID;
/** POL-01 over several policies: the server takes at most this many. */
const MAX_REPORT_POLICIES = 50;

export function ReportsScreen() {
  const catalogue = useFetchOnMount(getReportCatalogue, reportError);
  const focusRun = runFromUrl();
  const urlTemplate = templateFromUrl();
  const search = useLocationSearch();
  const tufinAddressed = new URLSearchParams(search).get("tab") === "tufin" || (urlTemplate !== null && TUFIN_TEMPLATES.includes(urlTemplate));
  const splunkAddressed = new URLSearchParams(search).get("tab") === "splunk";
  const riskyAddressed = new URLSearchParams(search).get("tab") === "risky-months";
  const cleanupAddressed = new URLSearchParams(search).get("tab") === "rule-cleanup";
  const [tab, setTab] = useState(focusRun ? 2 : tufinAddressed ? TUFIN_TAB : splunkAddressed ? SPLUNK_TAB : riskyAddressed ? RISKY_TAB : cleanupAddressed ? CLEANUP_TAB : urlTemplate ? 1 : 0);
  // A link to the tab (the global search) opens it on a screen that is already shown.
  useEffect(() => { if (tufinAddressed) setTab(TUFIN_TAB); }, [tufinAddressed]);
  const changeTab = (next: number) => {
    setTab(next);
    writeUrlParams({
      tab: next === TUFIN_TAB ? "tufin" : next === SPLUNK_TAB ? "splunk" : next === RISKY_TAB ? "risky-months" : next === CLEANUP_TAB ? "rule-cleanup" : null,
      ...(tab === RISKY_TAB && next !== RISKY_TAB ? { month: null, policyId: null, policy_id: null } : {}),
      ...(tab === CLEANUP_TAB && next !== CLEANUP_TAB
        ? { period: null, day: null, dateFrom: null, dateTo: null, policyId: null, policy_id: null } : {}),
    });
  };
  const [template, setTemplate] = useState(urlTemplate && !TUFIN_TEMPLATES.includes(urlTemplate) ? urlTemplate : "RPT-01");
  const [historyKey, setHistoryKey] = useState(0);
  const masked = catalogue.data?.permissions.masked ?? true;
  const open = (id: string) => {
    if (TUFIN_TEMPLATES.includes(id)) { changeTab(TUFIN_TAB); return; }
    setTemplate(id); changeTab(1);
  };
  return (
    <ScreenRoot screenType="summary">
      <ScreenHeader title="Reports"
        subtitle={tab === CLEANUP_TAB
          ? "Rules disabled or deleted in a period, from stored policy data: no device is contacted."
          : tab === RISKY_TAB
          ? "The risky rules of each policy per month, compared with the month before, from stored policy data: no device is contacted."
          : tab === SPLUNK_TAB
          ? "A search you write, sent read-only to Splunk: no device is contacted. Rows are held for at most 10 minutes and are not stored."
          : tab === TUFIN_TAB
          ? "Ready-made questions to Tufin: no device is contacted. A result is what Tufin said at its read time, and UNKNOWN is shown as its own category."
          : "Predefined reports built from stored evidence only: no device is contacted. Every report and section states its data age and coverage, and UNKNOWN is shown as its own category."}
        actions={catalogue.data ? <StatusChip tone={masked ? "neutral" : "warn"}
          label={masked ? "Masked" : catalogue.data.permissions.raw_view ? "RAW available" : "Masked"} /> : undefined} />
      <M3Tabs ariaLabel="Reports sections" value={tab} onChange={changeTab} tabs={[
        { label: "Catalog", panel: <CataloguePanel catalogue={catalogue.data} error={catalogue.error} onRetry={catalogue.refresh} onOpen={open} /> },
        { label: "Run & preview", panel: <RunPanel catalogue={catalogue.data} error={catalogue.error} template={template} onTemplate={setTemplate}
          onGenerated={() => setHistoryKey(k => k + 1)} /> },
        { label: "History", panel: <HistoryPanel key={historyKey} focusRun={focusRun} templates={catalogue.data?.templates ?? []}
          retentionDays={catalogue.data?.retention_days ?? null} onRetentionChanged={catalogue.refresh} /> },
        { label: "Tufin query", panel: <TufinQueryPanel rawAllowed={catalogue.data?.permissions.raw_view ?? false} /> },
        { label: "Splunk search", panel: <SplunkSearchPanel /> },
        { label: "Monthly risky rules", panel: <RiskyMonthsPanel /> },
        { label: "Rule cleanup", panel: <RuleCleanupPanel /> },
      ]} />
    </ScreenRoot>
  );
}

function CataloguePanel({ catalogue, error, onRetry, onOpen }: {
  readonly catalogue: ReportCatalogue | null; readonly error: string | null; readonly onRetry: () => void; readonly onOpen: (id: string) => void;
}) {
  if (error) return <Alert severity="error" action={<M3Button emphasis="text" onClick={onRetry}>Retry</M3Button>}>
    The report catalogue could not be read: {error}</Alert>;
  if (!catalogue) return <Typography>Reading the report catalogue…</Typography>;
  return (
    <Box sx={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))", gap: 2 }}>
      {catalogue.templates.map(t => <CatalogueCard key={t.template_id} card={t} onOpen={onOpen} />)}
    </Box>
  );
}

function CatalogueCard({ card, onOpen }: { readonly card: ReportTemplateCard; readonly onOpen: (id: string) => void }) {
  const refused = card.missing_reads.length > 0;
  return (
    <Box data-report-card={card.template_id} sx={{ p: 2, border: `1px solid ${m3.outlineVar}`, borderRadius: 2, display: "flex", flexDirection: "column", gap: 1 }}>
      <Typography variant="overline" title={card.template_id}>{card.audience}</Typography>
      <Typography variant="h6">{card.title}</Typography>
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar, flex: 1 }}>{card.question}</Typography>
      <Typography variant="caption">On screen · {card.formats.join(" · ")}</Typography>
      {refused && <Typography variant="caption" sx={{ color: m3.error }}>Needs read access: {card.missing_reads.join(", ")}</Typography>}
      <Box><M3Button emphasis="tonal" disabled={refused} onClick={() => onOpen(card.template_id)}>Open report</M3Button></Box>
    </Box>
  );
}

function RunPanel({ catalogue, error, template, onTemplate, onGenerated }: {
  readonly catalogue: ReportCatalogue | null; readonly error: string | null; readonly template: string;
  readonly onTemplate: (id: string) => void; readonly onGenerated: () => void;
}) {
  const [from, setFrom] = useState(daysAgo(6));
  const [to, setTo] = useState(today());
  const [framework, setFramework] = useState("ALL");
  const [projection, setProjection] = useState<ReportProjection>("MASKED");
  const [assessmentId, setAssessmentId] = useState(() => urlParam("assessment_id") ?? "");
  const [policyId, setPolicyId] = useState(() => urlParam("policy_id") ?? "");
  const [outcome, setOutcome] = useState("");
  const [appendix, setAppendix] = useState(false);
  const [licenseScope, setLicenseScope] = useState("EXPIRED");
  // POL-01: one stored proposal id, or a policy id with a finding queue and the unused window (links from Policy > Insights prefill them).
  const [proposalId, setProposalId] = useState(() => urlParam("proposal_id") ?? "");
  const [findingQueue, setFindingQueue] = useState(() => urlParam("finding_queue") ?? "unused");
  const [unusedDays, setUnusedDays] = useState(() => urlParam("unused_days") ?? "180");
  // SRC-01: the pasted sources and the entry policy; empty means "from the inventory".
  const [sources, setSources] = useState("");
  const [entryPolicy, setEntryPolicy] = useState("");
  const [doc, setDoc] = useState<ReportDocumentView | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [run, setRun] = useState<ReportRunView | null>(null);
  const labelRead = useApprovedLabels();
  const [labelValues, setLabelValues] = useLabelFilter();
  const labels = formatLabelFilter(labelValues);
  const poll = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => { if (poll.current) clearTimeout(poll.current); }, []);
  // SRC-01 runs in two steps: the rules, then Tufin for the destinations whose firewall nothing on file names.
  const [tufin, setTufin] = useState<{ readonly progress: TufinProgress | null; readonly note: string | null }>({ progress: null, note: null });
  const tufinStopped = useRef(false);
  // Changes when the report on screen changes or the screen is left: a second step still running belongs to nobody.
  const generation = useRef(0);
  const tufinKept = useRef<{ readonly input: string; readonly runs: readonly string[] } | null>(null);
  useEffect(() => () => { generation.current++; }, []);
  useEffect(() => {
    generation.current++; setDoc(null); setFailure(null); setMessage(null); setTufin({ progress: null, note: null });
  }, [template, labels]);
  const zoneMatrix = catalogue?.templates.find(t => t.template_id === template)?.zone_matrix_parameters === true;
  const policies = useZoneMatrixPolicies(zoneMatrix);
  const entryPolicies = useEntryPolicies(catalogue?.templates.find(t => t.template_id === template)?.source_reach_parameters === true);
  if (error) return <Alert severity="error">The report catalogue could not be read: {error}</Alert>;
  if (!catalogue) return <Typography>Reading the report catalogue…</Typography>;
  const runnable = catalogue.templates.filter(t => !t.access_run_parameter);
  const card = runnable.find(t => t.template_id === template) ?? runnable[0];
  if (!card) return <Typography>No report is available.</Typography>;
  const rawAllowed = catalogue.permissions.raw_view;
  const effectiveProjection: ReportProjection = rawAllowed ? projection : "MASKED";
  const appendixAllowed = rawAllowed && effectiveProjection === "RAW";
  // ZM-01 only: the server refuses these keys on every other template, and a masked projection never asks for the appendix.
  const zoneMatrixKeys = (): Partial<ReportRequest> => !card.zone_matrix_parameters ? {} : {
    ...(policyId ? { policy_id: policyId } : {}), ...(outcome ? { outcome } : {}),
    ...(appendixAllowed && appendix ? { include_blocks_appendix: true } : {}),
  };
  // ACI-01 only: one stored assessment id instead of a date range; the server refuses either on the other kind of template.
  const byAssessment = card.assessment_parameter === true;
  const assessmentValid = ASSESSMENT_ID.test(assessmentId.trim());
  // POL-01 only: one proposal, or a policy queue; no date range (the server refuses every other combination).
  const byPolicy = card.policy_proposal_parameters === true;
  // SRC-01 only: pasted source addresses and an optional entry policy; no date range.
  const bySources = card.source_reach_parameters === true;
  // Date-range reports (including ZM-01, contract 7.3 / Q15 A): refuse From after To; equal or one-sided stays allowed.
  const periodReversed = !byAssessment && !byPolicy && !bySources && from !== "" && to !== "" && from > to;
  const proposalValid = PROPOSAL_ID.test(proposalId.trim());
  // Several policy ids in the field (comma or space separated) ask for the unused-rule workbook over them.
  const policyList = [...new Set(policyId.split(/[\s,]+/).filter(Boolean))];
  const severalPolicies = policyList.length > 1;
  const policyValid = severalPolicies ? findingQueue === "unused" && policyList.length <= MAX_REPORT_POLICIES
    : policyId.trim() !== "" && POLICY_QUEUES.some(q => q.id === findingQueue)
    && Number.isInteger(Number(unusedDays)) && Number(unusedDays) >= 1 && Number(unusedDays) <= 36500;
  const policyTargetValid = proposalId.trim() !== "" ? proposalValid : policyValid;
  const policyKeys = (): Partial<ReportRequest> => proposalId.trim() !== "" ? { proposal_id: proposalId.trim() }
    : severalPolicies ? { policy_ids: policyList, finding_queue: findingQueue }
    : { policy_id: policyId.trim(), finding_queue: findingQueue, unused_days: Number(unusedDays) };
  const labelKind = card.label_parameter === "DEVICE" || card.label_parameter === "POLICY" ? card.label_parameter : null;
  const request = (format?: ReportFormat, tufinRuns?: string): ReportRequest => ({
    template_id: card.template_id,
    ...(bySources && tufinRuns ? { tufin_runs: tufinRuns } : {}),
    ...(byAssessment ? { assessment_id: assessmentId.trim() } : byPolicy ? policyKeys()
      : bySources ? { source_addresses: sources.trim(), ...(entryPolicy.trim() ? { policy_id: entryPolicy.trim() } : {}) } : { from, to }),
    projection: effectiveProjection,
    ...(card.framework_parameter ? { framework } : {}), ...(byPolicy ? {} : zoneMatrixKeys()), ...(format ? { format } : {}),
    // LIC-01 only: the server refuses a license scope on every other template.
    ...(card.license_scope_parameter ? { license_scope: licenseScope } : {}),
    ...(labelKind && labels ? { labels } : {}),
  });
  const blocked = busy || card.missing_reads.length > 0 || (byAssessment && !assessmentValid) || (byPolicy && !policyTargetValid)
    || (bySources && sources.trim() === "") || periodReversed;
  /** Step two of SRC-01. It never stops the report: whatever Tufin does, the report is built with what was answered. */
  const askForFirewalls = async (mine: number): Promise<string | undefined> => {
    const input = `${entryPolicy.trim()}\n${sources.trim()}`;
    const kept = tufinKept.current?.input === input ? tufinKept.current.runs : [];
    const known = kept.join(",") || undefined;
    tufinStopped.current = false;
    setTufin({ progress: null, note: null });
    try {
      const answer = await getSourceReach({
        sources: sources.trim(), ...(entryPolicy.trim() ? { policyId: entryPolicy.trim() } : {}),
        ...(known ? { tufinRuns: known } : {}),
      });
      if (answer.tufin.requests.length === 0 || generation.current !== mine) return known;
      const asked = await askTufin(answer.tufin.requests, {
        onProgress: progress => setTufin({ progress, note: null }),
        cancelled: () => tufinStopped.current || generation.current !== mine,
      });
      // The server takes five runs: the newest ones.
      const runIds = [...kept, ...asked.runIds].slice(-5);
      if (asked.stopped === null) tufinKept.current = { input, runs: runIds };
      setTufin({ progress: null, note: asked.stopped });
      return runIds.join(",") || undefined;
    } catch (e) {
      setTufin({ progress: null, note: `Tufin was not asked: ${reportError(e)}` });
      return known;
    }
  };
  const runPreview = async () => {
    setBusy(true); setFailure(null); setMessage(null);
    const mine = generation.current;
    try {
      const rules = await previewReport(request());
      if (generation.current !== mine) return;
      setDoc(rules);
      if (bySources) {
        const tufinRuns = await askForFirewalls(mine);
        if (!tufinRuns || generation.current !== mine) return;
        const finished = await previewReport(request(undefined, tufinRuns));
        if (generation.current === mine) setDoc(finished);
      }
    } catch (e) { setFailure(reportError(e)); setDoc(null); } finally { setBusy(false); }
  };
  const follow = (runId: string, attempts: number) => {
    poll.current = setTimeout(async () => {
      try {
        const next = await getReportRun(runId);
        setRun(next);
        if ((next.state === "QUEUED" || next.state === "RUNNING") && attempts > 0) follow(runId, attempts - 1);
        else onGenerated();
      } catch (e) { setFailure(reportError(e)); }
    }, 1500);
  };
  const runGenerate = async (format: ReportFormat) => {
    setBusy(true); setFailure(null); setMessage(null);
    const mine = generation.current;
    try {
      const tufinRuns = bySources ? await askForFirewalls(mine) : undefined;
      if (generation.current !== mine) return;
      const queued = await generateReport(request(format, tufinRuns));
      setRun(queued);
      setMessage(`${card.template_id} ${format} requested; it stays available for ${catalogue.retention_days} days under History.`);
      if (queued.state === "QUEUED" || queued.state === "RUNNING") follow(queued.run_id, 40); else onGenerated();
    } catch (e) { setFailure(reportError(e)); } finally { setBusy(false); }
  };
  return (
    <Stack spacing={2}>
      <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", gap: 1, alignItems: "center" }}>
        <TextField label="Report" select size="small" value={card.template_id} onChange={e => { onTemplate(e.target.value); setDoc(null); }}
          sx={{ minWidth: 320 }}>
          {runnable.map(t => <MenuItem key={t.template_id} value={t.template_id}>{t.template_id} · {t.title}</MenuItem>)}
        </TextField>
        {byAssessment
          ? <TextField label="Assessment id" size="small" value={assessmentId} onChange={e => setAssessmentId(e.target.value)}
              error={assessmentId.trim() !== "" && !assessmentValid} sx={{ minWidth: 340 }}
              helperText="The id of one stored cutover assessment (Cutover screen, or cutover-assessment in the CLI)."
              inputProps={{ "data-assessment-id": true }} />
          : byPolicy
            ? <>
                <TextField label="Proposal id" size="small" value={proposalId} onChange={e => setProposalId(e.target.value)}
                  error={proposalId.trim() !== "" && !proposalValid} sx={{ minWidth: 340 }}
                  helperText="One stored proposal (Policy > Insights > Saved proposals); leave empty to report a policy queue instead."
                  inputProps={{ "data-proposal-id": true }} />
                {proposalId.trim() === "" && <>
                  <TextField label="Policy id" size="small" value={policyId} onChange={e => setPolicyId(e.target.value)}
                    error={policyId.trim() === "" || (severalPolicies && !policyValid)} sx={{ minWidth: 260 }} inputProps={{ "data-policy-id": true }}
                    helperText={severalPolicies
                      ? `${policyList.length} policies: unused-rule workbook (Excel), Unused queue only, at most ${MAX_REPORT_POLICIES}; fixed 90 and 180 day groups.`
                      : "Several ids, comma separated, give one unused-rule workbook."} />
                  <TextField label="Finding queue" select size="small" value={findingQueue} onChange={e => setFindingQueue(e.target.value)} sx={{ minWidth: 190 }}>
                    {POLICY_QUEUES.map(q => <MenuItem key={q.id} value={q.id}>{q.label}</MenuItem>)}
                  </TextField>
                  <TextField label="Unused window (days)" type="number" size="small" value={unusedDays} onChange={e => setUnusedDays(e.target.value)}
                    error={!Number.isInteger(Number(unusedDays)) || Number(unusedDays) < 1 || Number(unusedDays) > 36500}
                    inputProps={{ min: 1, max: 36500 }} sx={{ width: 190 }} />
                </>}
              </>
            : bySources ? null : <>
              <TextField label="From" type="date" size="small" value={from} error={periodReversed} onChange={e => setFrom(e.target.value)} InputLabelProps={{ shrink: true }} />
              <TextField label="To" type="date" size="small" value={to} error={periodReversed} onChange={e => setTo(e.target.value)} InputLabelProps={{ shrink: true }} />
            </>}
        {card.framework_parameter && <TextField label="Framework" select size="small" value={framework} onChange={e => setFramework(e.target.value)}>
          {["ALL", ...catalogue.frameworks].map(f => <MenuItem key={f} value={f}>{FRAMEWORK_LABELS[f] ?? f}</MenuItem>)}
        </TextField>}
        {card.license_scope_parameter && <TextField label="License scope" select size="small" value={licenseScope}
          onChange={e => setLicenseScope(e.target.value)} sx={{ minWidth: 240 }}>
          {(catalogue.license_scopes ?? LICENSE_SCOPES).map(sc => <MenuItem key={sc} value={sc}>{LICENSE_SCOPE_LABELS[sc] ?? sc}</MenuItem>)}
        </TextField>}
        {rawAllowed
          ? <TextField label="Projection" select size="small" value={projection} onChange={e => setProjection(e.target.value as ReportProjection)}>
              <MenuItem value="MASKED">Masked (for sharing)</MenuItem>
              <MenuItem value="RAW">RAW (restricted)</MenuItem>
            </TextField>
          : <Typography variant="caption" data-projection-locked>Projection: masked</Typography>}
      </Stack>
      {bySources && <SourceReachParameters policies={entryPolicies} sources={sources} onSources={setSources}
        entryPolicy={entryPolicy} onEntryPolicy={setEntryPolicy} />}
      {card.zone_matrix_parameters && <ZoneMatrixParameters policies={policies} policyId={policyId} onPolicy={setPolicyId}
        outcome={outcome} onOutcome={setOutcome} appendix={appendix && appendixAllowed} onAppendix={setAppendix}
        appendixAllowed={appendixAllowed} rawAllowed={rawAllowed} />}
      {labelKind && <InsightsLabelFilter read={labelRead} kind={labelKind} value={labelValues} onChange={setLabelValues} />}
      <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", gap: 1 }}>
        <M3Button emphasis="filled" disabled={blocked} onClick={runPreview}>Preview</M3Button>
        {card.formats.map(f => <M3Button key={f} emphasis="tonal" disabled={blocked} onClick={() => runGenerate(f)}>Generate {f}</M3Button>)}
      </Stack>
      {periodReversed && <Alert severity="error" data-period-reversed>The report period start (From) is after its end (To). Choose a From date on or before To.</Alert>}
      {card.missing_reads.length > 0 && <Alert severity="warning">This report needs read access to: {card.missing_reads.join(", ")}</Alert>}
      {failure && <Alert severity="error">{failure}</Alert>}
      {message && <Alert severity="info">{message}</Alert>}
      {run && <RunLine run={run} />}
      {tufin.progress && <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", gap: 1, alignItems: "center" }}>
        <Typography variant="body2" role="status" data-report-tufin>
          Step 2 of 2: asking Tufin, {tufin.progress.done} of {tufin.progress.total}.</Typography>
        <M3Button emphasis="tonal" onClick={() => { tufinStopped.current = true; }}>Stop asking</M3Button>
      </Stack>}
      {tufin.note && <Alert severity="info" data-report-tufin>{tufin.note}</Alert>}
      {busy && !doc && !tufin.progress && <Typography>Building the report…</Typography>}
      {doc && <ReportDocumentPanel doc={doc} />}
    </Stack>
  );
}

type PolicyList =
  | { readonly state: "loading" }
  | { readonly state: "ok"; readonly items: readonly ZoneMatrixPolicyItem[] }
  | { readonly state: "refused"; readonly reason: string };

/** Reads the stored policies for the ZM-01 filter only while the ZM-01 card is open; a refusal is kept as its reason. */
function useZoneMatrixPolicies(enabled: boolean): PolicyList {
  const [list, setList] = useState<PolicyList>({ state: "loading" });
  useEffect(() => {
    if (!enabled) return;
    let active = true;
    setList({ state: "loading" });
    listZoneMatrixPolicies().then(
      r => { if (active) setList({ state: "ok", items: r.policies }); },
      (e: unknown) => { if (active) setList({ state: "refused", reason: reportError(e) }); });
    return () => { active = false; };
  }, [enabled]);
  return list;
}

function ZoneMatrixParameters({ policies, policyId, onPolicy, outcome, onOutcome, appendix, onAppendix, appendixAllowed, rawAllowed }: {
  readonly policies: PolicyList; readonly policyId: string; readonly onPolicy: (v: string) => void;
  readonly outcome: string; readonly onOutcome: (v: string) => void;
  readonly appendix: boolean; readonly onAppendix: (v: boolean) => void;
  readonly appendixAllowed: boolean; readonly rawAllowed: boolean;
}) {
  const items = policies.state === "ok" ? policies.items : [];
  const policyChoosable = policies.state === "ok" && items.length > 0;
  return (
    <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", gap: 1, alignItems: "center" }} data-zone-matrix-parameters>
      <TextField label="Policy" select size="small" value={policyChoosable ? policyId : ""} disabled={!policyChoosable}
        onChange={e => onPolicy(e.target.value)} sx={{ minWidth: 260 }} SelectProps={{ displayEmpty: true }} InputLabelProps={{ shrink: true }}>
        <MenuItem value="">All policies</MenuItem>
        {items.map(p => <MenuItem key={p.id} value={p.id}>{p.name || p.id}</MenuItem>)}
      </TextField>
      {policies.state === "loading" && <Typography variant="caption" data-policy-filter-note>Reading the policy list…</Typography>}
      {policies.state === "refused" && <Typography variant="caption" data-policy-filter-note>
        Filtering by policy is unavailable, so the report covers all policies: {policies.reason}</Typography>}
      {policies.state === "ok" && items.length === 0 && <Typography variant="caption" data-policy-filter-note>
        No stored policy is listed, so the report covers all policies.</Typography>}
      <TextField label="Outcome" select size="small" value={outcome} onChange={e => onOutcome(e.target.value)}
        sx={{ minWidth: 200 }} SelectProps={{ displayEmpty: true }} InputLabelProps={{ shrink: true }}>
        <MenuItem value="">All outcomes</MenuItem>
        {ZONE_MATRIX_REPORT_OUTCOMES.map(o => <MenuItem key={o} value={o}>{o}</MenuItem>)}
      </TextField>
      <FormControlLabel label="Blocks appendix" control={<Checkbox size="small" checked={appendix} disabled={!appendixAllowed}
        onChange={e => onAppendix(e.target.checked)} />} />
      {!appendixAllowed && <Typography variant="caption" data-blocks-appendix-note>
        {rawAllowed ? "Choose the RAW projection to include the blocks appendix." : "The blocks appendix needs the RAW projection, which this session does not hold."}</Typography>}
    </Stack>
  );
}

type EntryPolicyList =
  | { readonly state: "loading" }
  | { readonly state: "ok"; readonly items: readonly PolicyMetadata[] }
  | { readonly state: "refused"; readonly reason: string };

/** The stored policies installed on a firewall, read only while SRC-01 is open. */
function useEntryPolicies(enabled: boolean): EntryPolicyList {
  const [list, setList] = useState<EntryPolicyList>({ state: "loading" });
  useEffect(() => {
    if (!enabled) return;
    let active = true;
    setList({ state: "loading" });
    listPolicies().then(
      r => { if (active) setList({ state: "ok", items: r.policies.filter(p => p.targets.length > 0) }); },
      (e: unknown) => { if (active) setList({ state: "refused", reason: reportError(e) }); });
    return () => { active = false; };
  }, [enabled]);
  return list;
}

/** SRC-01: paste the addresses and press a button. The entry policy stays "from the inventory" unless one is picked. */
function SourceReachParameters({ policies, sources, onSources, entryPolicy, onEntryPolicy }: {
  readonly policies: EntryPolicyList; readonly sources: string; readonly onSources: (v: string) => void;
  readonly entryPolicy: string; readonly onEntryPolicy: (v: string) => void;
}) {
  return (
    <Stack spacing={1} data-source-reach-parameters>
      <TextField label="Source addresses" multiline minRows={3} size="small" value={sources} onChange={e => onSources(e.target.value)}
        helperText="Up to 20 IPv4 addresses or networks, separated by spaces, commas or lines." sx={{ maxWidth: 720 }} />
      {policies.state === "refused"
        ? <TextField label="Entry policy id" size="small" value={entryPolicy} onChange={e => onEntryPolicy(e.target.value)} sx={{ maxWidth: 420 }}
            helperText={`Leave empty to take it from the inventory. Picking from a list is not available: ${policies.reason}`} />
        : <TextField label="Entry policy" select size="small" value={policies.state === "ok" ? entryPolicy : ""} onChange={e => onEntryPolicy(e.target.value)}
            sx={{ maxWidth: 420 }} SelectProps={{ displayEmpty: true }} InputLabelProps={{ shrink: true }}
            helperText={policies.state === "loading" ? "Reading the policy list…" : "The policy the sources' traffic enters."}>
            <MenuItem value="">From the inventory</MenuItem>
            {(policies.state === "ok" ? policies.items : []).map(p => <MenuItem key={p.id} value={p.id}>
              {(p.name || p.id) + (p.containerName ? ` · ${p.containerName}` : "")}</MenuItem>)}
          </TextField>}
    </Stack>
  );
}

function RunLine({ run }: { readonly run: ReportRunView }) {
  return (
    <Stack direction="row" spacing={1} alignItems="center" data-report-run={run.run_id}>
      <StatusChip tone={toneOf(run.state)} label={run.state} dense />
      <Typography variant="body2">{run.template_id} · {run.format} · {run.projection}{run.error_code ? ` · ${run.error_code}` : ""}</Typography>
      <RunErrorNote code={run.error_code} />
      {run.downloadable && <a href={reportDownloadHref(run.run_id)}>Download</a>}
    </Stack>
  );
}

const RUN_STATES: readonly ReportRunView["state"][] = ["QUEUED", "RUNNING", "SUCCEEDED", "FAILED"];

/**
 * The history (R1 "History"): newest first, filtered by report and state on the server, paged by the server's opaque
 * cursor. "Showing N of M runs" says what the list is: N rows are loaded, M is the server's count of the runs that
 * match the filters and that this session may see. A run opened from elsewhere (`focusRun`) is looked for in the first
 * page of the unfiltered history, which is the page this panel starts with.
 */
function HistoryPanel({ focusRun, templates, retentionDays, onRetentionChanged }: {
  readonly focusRun?: string | null; readonly templates: readonly ReportTemplateCard[];
  readonly retentionDays: number | null; readonly onRetentionChanged: () => void;
}) {
  // The stored days: the settings read when it answers, else the catalogue's own figure; never a number the screen made up.
  const [settingDays, setSettingDays] = useState<number | null>(null);
  const keptDays = settingDays ?? retentionDays;
  const [template, setTemplate] = useState("");
  const [state, setState] = useState<"" | ReportRunView["state"]>("");
  const [rows, setRows] = useState<readonly ReportRunView[] | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);
  const [total, setTotal] = useState<number | null>(null);
  const [permissions, setPermissions] = useState<ReportPermissions | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [moreBusy, setMoreBusy] = useState(false);
  const [moreError, setMoreError] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  // Bumped on every first-page load so a late answer for an older filter, or a late "Show more", is dropped.
  const seq = useRef(0);

  useEffect(() => {
    const mine = ++seq.current;
    listReportRuns({ template: template || undefined, state: state || undefined }).then(
      page => {
        if (seq.current !== mine) return;
        setRows(page.runs); setCursor(page.next_cursor ?? null); setTotal(page.total_matching ?? page.runs.length);
        setPermissions(page.permissions); setError(null); setMoreError(null);
      },
      (e: unknown) => { if (seq.current === mine) setError(reportError(e)); });
  }, [template, state, generation]);

  const changeFilter = (apply: () => void) => {
    apply(); setRows(null); setCursor(null); setTotal(null); setError(null); setMoreError(null); setMoreBusy(false);
  };
  const refresh = () => setGeneration(g => g + 1);
  const showMore = () => {
    if (!cursor) return;
    const mine = seq.current;
    setMoreBusy(true); setMoreError(null);
    listReportRuns({ template: template || undefined, state: state || undefined, before: cursor }).then(
      page => {
        if (seq.current !== mine) return;
        setRows(prev => {
          const have = new Set((prev ?? []).map(r => r.run_id));
          return [...(prev ?? []), ...page.runs.filter(r => !have.has(r.run_id))];
        });
        setCursor(page.next_cursor ?? null);
        if (page.total_matching !== undefined) setTotal(page.total_matching);
        setMoreBusy(false);
      },
      (e: unknown) => { if (seq.current === mine) { setMoreError(reportError(e)); setMoreBusy(false); } });
  };

  const focused = focusRun ? rows?.find(r => r.run_id === focusRun) : undefined;
  const open = focused !== undefined && (focused.state === "QUEUED" || focused.state === "RUNNING");
  // A run opened from elsewhere (the Cutover assessment export) may still be building: look again until it ends.
  useEffect(() => {
    if (!open) return;
    const timer = setTimeout(refresh, 2000);
    return () => clearTimeout(timer);
  }, [open, rows]);

  if (error) return <Alert severity="error" action={<M3Button emphasis="text" onClick={refresh}>Retry</M3Button>}>
    The report history could not be read: {error}</Alert>;
  const filtered = template !== "" || state !== "";
  const headings = ["Requested", "Report", "Format", "Projection", "State", "Data as of", "Expires", "File"];
  return (
    <Stack spacing={1}>
      <Stack direction="row" spacing={1} alignItems="center">
        <Typography variant="caption" data-report-kept-sentence>{keptDays === null ? "Generated files are kept for a limited time." : `Generated files are kept for ${keptDays} days.`} {permissions && !permissions.raw_view ? "Only masked reports are listed for this session." : ""}</Typography>
        <M3Button emphasis="text" onClick={refresh}>Refresh</M3Button>
      </Stack>
      <ReportRetentionControl onDays={setSettingDays} onSaved={onRetentionChanged} />
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <TextField label="Report" select size="small" value={template} sx={{ minWidth: 260 }}
          onChange={e => changeFilter(() => setTemplate(e.target.value))}>
          <MenuItem value="">All</MenuItem>
          {templates.map(t => <MenuItem key={t.template_id} value={t.template_id}>{t.template_id} · {t.title}</MenuItem>)}
        </TextField>
        <TextField label="State" select size="small" value={state} sx={{ minWidth: 160 }}
          onChange={e => changeFilter(() => setState(e.target.value as "" | ReportRunView["state"]))}>
          <MenuItem value="">All</MenuItem>
          {RUN_STATES.map(st => <MenuItem key={st} value={st}>{st}</MenuItem>)}
        </TextField>
        {rows && <Typography variant="caption" data-history-count>Showing {rows.length} of {total ?? rows.length} runs</Typography>}
      </Stack>
      {rows && filtered && focusRun && !focused && <Alert severity="info" action={
        <M3Button emphasis="text" onClick={() => changeFilter(() => { setTemplate(""); setState(""); })}>Show all runs</M3Button>}>
        The run you opened is not in this filtered list.</Alert>}
      {!rows ? <Typography>Reading the report history…</Typography> : <>
        <TableContainer><Table size="small" aria-label="Report history"><TableHead><TableRow>
          {headings.map(h => <TableCell key={h}>{h}</TableCell>)}</TableRow></TableHead><TableBody>
          {rows.map(r => <TableRow key={r.run_id} data-history-run={r.run_id} data-history-focus={r.run_id === focusRun ? "true" : undefined}
            selected={r.run_id === focusRun}>
            <TableCell>{formatStamp(r.requested_at)}</TableCell>
            <TableCell><Box component="span" display="block">{r.template_id} · {r.title}</Box><Typography variant="caption" display="block">
              {parametersSummary(r.parameters)}</Typography></TableCell>
            <TableCell>{r.format}</TableCell>
            <TableCell>{r.projection}</TableCell>
            <TableCell><StatusChip tone={toneOf(r.state)} label={r.state} dense />{r.error_code && <Typography variant="caption" display="block">{r.error_code}</Typography>}<RunErrorNote code={r.error_code} /></TableCell>
            <TableCell>{(r.data_as_of.planes ?? []).length === 0 ? "UNKNOWN"
              : (r.data_as_of.planes ?? []).map(p => <Typography key={p.plane} variant="caption" display="block">{planeLine(p)}</Typography>)}</TableCell>
            <TableCell>{formatStamp(r.expires_at)}</TableCell>
            <TableCell>{r.downloadable ? <a href={reportDownloadHref(r.run_id)}>Download</a>
              : r.state === "SUCCEEDED" ? "Expired" : "No file"}</TableCell>
          </TableRow>)}
          {rows.length === 0 && <TableRow><TableCell colSpan={headings.length}>
            {filtered ? "No report run matches this filter." : "No report has been generated yet."}</TableCell></TableRow>}
        </TableBody></Table></TableContainer>
        {moreError && <Alert severity="error">More runs could not be read: {moreError}</Alert>}
        {cursor && <Box><M3Button emphasis="outlined" onClick={showMore} disabled={moreBusy}>{moreBusy ? "Reading…" : "Show more"}</M3Button></Box>}
      </>}
    </Stack>
  );
}
