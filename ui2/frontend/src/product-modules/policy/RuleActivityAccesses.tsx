import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Alert, Box, Button, TextField, Typography } from "@mui/material";

import {
  askRuleActivity, cancelRuleActivity, fetchRuleActivityCsv, getRuleActivity,
  type RuleAccessRow, type RuleActivityPolicy, type RuleActivityRule, type RuleActivityRun, type RuleActivityState,
} from "../../auth/ruleActivityApi";
import { downloadText } from "../../ui-kit/csv";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { displayInputToIso, formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { mayNarrow } from "./narrowingEligibility";
import { PolicyRuleTightening, RuleLogNarrowing } from "./PolicyRuleTightening";
import { ruleLabel } from "./ruleLabel";

const POLL_MS = 2_000;
const PAGE = 50;

type Failure = { readonly status?: number; readonly body?: { readonly message?: string; readonly error?: string; readonly code?: string } };

const words = (failure: unknown) => {
  const { status, body } = failure as Failure;
  return body?.message ?? (status === 403 ? "This account cannot ask for the accesses of a rule." : "The request to Overwatch failed. Ask again.");
};

const installTimeUnknown = (failure: unknown) => {
  const { body } = failure as Failure;
  return body?.error === "INSTALL_TIME_UNKNOWN" || body?.code === "INSTALL_TIME_UNKNOWN";
};

export interface RuleTarget {
  readonly rule: RuleActivityRule;
  readonly policy: RuleActivityPolicy;
}

export const ruleKey = (rule: Pick<RuleActivityRule, "policyId" | "ruleId">) => `${rule.policyId}/${rule.ruleId}`;

/** The install time a person typed for the policy, when it is the one that counts: both questions start at it. */
const typedStart = ({ policy }: RuleTarget) => policy.install.typed ? policy.install.lastInstall ?? undefined : undefined;

/** The server cuts a start to whole seconds, and a long period to its last days. */
const startsAt = (run: { readonly from?: string | null; readonly shortened?: boolean | null }, start: string) =>
  Boolean(run.shortened) || Math.floor(Date.parse(run.from ?? "") / 1000) === Math.floor(Date.parse(start) / 1000);

/** Whether a held answer is for the period this policy's rules are asked for now. */
const fits = (run: RuleActivityRun, target: RuleTarget) => {
  const start = typedStart(target);
  return start ? run.fromSource === "ENTERED" && startsAt(run, start)
    : run.fromSource === "LAST_INSTALL" || target.policy.install.lastInstall === null;
};

export interface RuleAccessesView extends RuleTarget {
  readonly availability?: RuleActivityState["availability"];
  readonly byName: boolean;
  readonly run: RuleActivityRun | null;
  readonly busy: "" | "READING" | "ASKING";
  readonly error: string;
  readonly needFrom: boolean;
}

/**
 * The question of one opened rule. It is started by the click itself, never by an effect, so one click sends at most one
 * question; an answer that arrives for a rule that is not open any more is dropped.
 */
export function useRuleAccesses() {
  const [view, setView] = useState<RuleAccessesView | null>(null);
  const shown = useRef<RuleAccessesView | null>(null);
  const turn = useRef(0);
  const alive = useRef(true);
  const sending = useRef(new Map<string, Promise<RuleActivityRun>>());

  const show = useCallback((next: RuleAccessesView | null) => { shown.current = next; setView(next); }, []);
  const patch = useCallback((key: string, change: Partial<RuleAccessesView>) => {
    if (alive.current && shown.current && ruleKey(shown.current.rule) === key) show({ ...shown.current, ...change });
  }, [show]);
  const isOpen = (key: string) => alive.current && shown.current !== null && ruleKey(shown.current.rule) === key;

  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

  const stopRunning = () => {
    const current = shown.current;
    if (current?.run?.state === "RUNNING") void cancelRuleActivity(current.rule.policyId, current.run.runId).catch(() => {});
  };

  const send = async (rule: RuleActivityRule, from?: string) => {
    const key = ruleKey(rule);
    patch(key, { busy: "ASKING", error: "", run: null });
    let pending = sending.current.get(key);
    const first = !pending;
    if (!pending) {
      pending = askRuleActivity(rule.policyId, rule.ruleId, from);
      sending.current.set(key, pending);
    }
    try {
      const run = await pending;
      if (isOpen(key)) patch(key, { busy: "", run });
      else if (first && run.state === "RUNNING") void cancelRuleActivity(rule.policyId, run.runId).catch(() => {});
    } catch (failure) {
      patch(key, { busy: "", error: words(failure), ...(installTimeUnknown(failure) ? { needFrom: true } : {}) });
    } finally {
      if (first) sending.current.delete(key);
    }
  };

  const open = async (target: RuleTarget) => {
    const key = ruleKey(target.rule);
    if (isOpen(key)) return;
    stopRunning();
    const mine = ++turn.current;
    const needFrom = target.policy.install.lastInstall === null;
    show({ ...target, byName: false, run: null, busy: "READING", error: "", needFrom });
    if (sending.current.has(key)) {
      patch(key, { availability: "READY" });
      return send(target.rule, typedStart(target));
    }
    try {
      const state = await getRuleActivity(target.rule.policyId, target.rule.ruleId);
      if (mine !== turn.current || !isOpen(key)) return;
      const held = state.run && (state.run.state === "RUNNING" || state.run.state === "DONE") && fits(state.run, target) ? state.run : null;
      patch(key, { availability: state.availability, byName: state.ruleKey === "NAME", run: held, busy: "" });
      // A rule with no hit since the install is asked only when the person says so.
      if (state.availability === "READY" && !held && !needFrom && target.rule.usage !== "NO_HIT_SEEN") await send(target.rule, typedStart(target));
    } catch (failure) {
      if (mine === turn.current) patch(key, { busy: "", error: words(failure) });
    }
  };

  const close = () => { stopRunning(); turn.current++; show(null); };

  const askAgain = (from?: string) => {
    const current = shown.current;
    if (!current || current.busy) return;
    if (current.availability === undefined) {
      show(null);
      void open(current);
    } else void send(current.rule, from ?? typedStart(current));
  };

  const cancel = async () => {
    const current = shown.current;
    if (!current?.run) return;
    const key = ruleKey(current.rule);
    try {
      const run = await cancelRuleActivity(current.rule.policyId, current.run.runId);
      patch(key, { run });
    } catch (failure) { patch(key, { error: words(failure) }); }
  };

  const key = view ? ruleKey(view.rule) : "";
  const run = view?.run;
  useEffect(() => {
    const current = shown.current;
    if (!current || run?.state !== "RUNNING") return;
    let live = true;
    const timer = setTimeout(() => {
      getRuleActivity(current.rule.policyId, current.rule.ruleId).then(data => {
        if (!live || shown.current?.run?.runId !== run.runId) return;
        if (data?.run?.runId === run.runId) patch(key, { run: data.run });
        else patch(key, { run: null, error: "The question ended without an answer. Ask again." });
      }).catch(() => { if (live && shown.current?.run?.runId === run.runId) patch(key, { run: { ...run } }); });
    }, POLL_MS);
    return () => { live = false; clearTimeout(timer); };
  }, [key, run, patch]);

  return { view, open, close, askAgain, cancel };
}

const COLUMNS: ReadonlyArray<DataColumn<RuleAccessRow>> = [
  { key: "src", header: "Source", mono: true, wrap: true, render: row => row.src },
  { key: "dest", header: "Destination", mono: true, wrap: true, render: row => row.dest },
  { key: "port", header: "Port", width: 70, mono: true, render: row => row.port },
  { key: "proto", header: "Protocol", width: 80, render: row => row.proto },
  { key: "count", header: "Count", width: 80, align: "right", render: row => row.count.toLocaleString("en-US") },
  { key: "first", header: "First", width: 140, mono: true, wrap: true, render: row => formatStamp(row.first) },
  { key: "last", header: "Last", width: 140, mono: true, wrap: true, render: row => formatStamp(row.last) },
];

/** What the drawer of one rule shows: the period, the narrower rules, the accesses that passed, and the way to ask again. */
export function RuleAccesses({ view, storedAt, onAskAgain, onCancel }: {
  readonly view: RuleAccessesView;
  /** The collection time the list holds now; `view.policy` is from when the rule was opened. */
  readonly storedAt?: string;
  readonly onAskAgain: (from?: string) => void;
  readonly onCancel: () => void;
}) {
  const { run, availability, needFrom, busy, error, policy, rule } = view;
  const [from, setFrom] = useState("");
  const [offset, setOffset] = useState(0);
  const [fileError, setFileError] = useState("");
  const [fetching, setFetching] = useState(false);
  const runId = run?.runId;
  useEffect(() => { setOffset(0); setFileError(""); }, [runId]);

  const running = run?.state === "RUNNING";
  const entered = displayInputToIso(from);
  const rows = run?.state === "DONE" ? [...run.rows].sort((a, b) => b.count - a.count) : [];

  const download = async () => {
    if (!run) return;
    setFetching(true); setFileError("");
    try {
      downloadText(`rule-accesses-${run.to.slice(0, 10)}.csv`, await fetchRuleActivityCsv(rule.policyId, run.runId));
    } catch { setFileError("The file could not be fetched. Ask again."); }
    finally { setFetching(false); }
  };

  const line = (text: string) => <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{text}</Typography>;
  if (availability === "UNSUPPORTED") return line("Splunk cannot be asked for the rules of this policy.");

  const ruleName = ruleLabel(rule.number, rule.name, undefined, { hash: true });
  const narrowable = mayNarrow(policy.vendor, rule, rule.section);
  // With no Splunk the upload of a log is the only way to narrow.
  if (availability === "NOT_SET_UP") return <Box sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}>
    {line("Splunk is not set up. A Security Admin sets it up under Administration, Notifications and logging, Splunk integration.")}
    {narrowable && rule.usage === "USED" && <Box sx={{ minWidth: 0, "&:empty": { display: "none" } }}>
      <PolicyRuleTightening key={ruleKey(rule)} policy={policy.policyId} vendor={policy.vendor} storedAt={storedAt ?? policy.collectedAt ?? undefined} ruleId={rule.ruleId} ruleName={ruleName} />
    </Box>}
  </Box>;

  const proposals = () => {
    if (run?.state !== "DONE") return null;
    const why = !narrowable ? "only an enabled rule that allows traffic can be narrowed."
      : run.total === 0 ? "no traffic was found."
        : run.logRows === null || run.logRows === undefined ? run.logNote ?? "the traffic per day is not available. Ask again."
          : run.logRows === 0 ? "no tcp or udp traffic with a source, a destination and a port was found." : "";
    if (why) return line(`No narrower rules are proposed: ${why}`);
    return <RuleLogNarrowing key={run.runId} policy={policy.policyId} vendor={policy.vendor} storedAt={storedAt ?? policy.collectedAt ?? undefined}
      ruleId={rule.ruleId} ruleName={ruleName} log={() => fetchRuleActivityCsv(rule.policyId, run.runId, "log")} />;
  };

  return <Box sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}>
    {view.byName && line("Splunk is asked by the name of the rule. Traffic of another rule with the same name on another firewall is in the answer too; traffic from before the rule was renamed is not.")}
    {needFrom && availability === "READY" && <>
      <Alert severity="warning">The last install time of this policy is unknown. {policy.install.warning}</Alert>
      <Box component="form" sx={{ display: "flex", gap: 1, alignItems: "flex-start", flexWrap: "wrap" }}
        onSubmit={(event: FormEvent) => { event.preventDefault(); if (entered && !busy && !running) onAskAgain(entered); }}>
        <TextField size="small" type="datetime-local" label="Start of the period" helperText="Time in GMT+3"
          InputLabelProps={{ shrink: true }} value={from} onChange={event => setFrom(event.target.value)} />
        <Button type="submit" variant="contained" disabled={!entered || busy !== "" || running}>Show accesses from this time</Button>
      </Box>
    </>}
    {busy && <Typography role="status" variant="body2">{busy === "READING" ? "Reading the rule…" : "Asking Splunk…"}</Typography>}
    {run && <Box>
      <Typography variant="body2">Period: {formatStamp(run.from)} to {formatStamp(run.to)}</Typography>
      {line(run.fromSource === "LAST_INSTALL" ? "The period starts at the last install of the policy." : "The start of the period was typed in.")}
      {run.shortened && line("The period was longer than 93 days. Only the last 93 days are shown.")}
    </Box>}
    {running && <Box sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
      <Typography role="status" variant="body2">Asking Splunk: part {run.part} of {run.parts}, {run.elapsedSeconds} s.</Typography>
      <Button size="small" onClick={onCancel}>Cancel</Button>
    </Box>}
    {run?.state === "CANCELLED" && !run.message && <Alert severity="info">The question was cancelled.</Alert>}
    {run && !running && run.message && <Alert severity={run.state === "FAILED" ? "error" : "info"}>{run.message}</Alert>}
    {error && <Alert severity="error">{error}</Alert>}
    {availability === "READY" && rule.usage === "NO_HIT_SEEN" && !needFrom && !run && !busy && !error && <>
      {line("The firewall counted no hit on this rule since the last install, so Splunk was not asked.")}
      <Button variant="outlined" size="small" sx={{ alignSelf: "flex-start" }} onClick={() => onAskAgain()}>Ask Splunk anyway</Button>
    </>}
    {proposals()}
    {run?.state === "DONE" && <>
      <Typography variant="subtitle2" component="h3">Accesses that passed</Typography>
      {run.total > run.rows.length && <Typography variant="body2">{run.rows.length.toLocaleString("en-US")} of {run.total.toLocaleString("en-US")} rows shown, all are in the CSV file.</Typography>}
      <DataTable ariaLabel="Accesses that passed" columns={COLUMNS} rows={rows.slice(offset, offset + PAGE)}
        rowKey={(_row, index) => String(offset + index)} emptyText="No access passed on this rule in this period."
        page={rows.length > PAGE ? { offset, size: PAGE, total: rows.length, onPage: setOffset, noun: "rows" } : undefined} />
    </>}
    {fileError && <Alert severity="error">{fileError}</Alert>}
    <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap" }}>
      {run?.state === "DONE" && run.total > 0 && <Button variant="outlined" size="small" disabled={fetching} onClick={() => void download()}>Download CSV</Button>}
      {!needFrom && !busy && !running && (run || error) && <Button variant="outlined" size="small" onClick={() => onAskAgain()}>Ask again</Button>}
    </Box>
  </Box>;
}
