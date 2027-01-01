import { useEffect, useRef, useState } from "react";
import { Alert, Box, Button, MenuItem, TextField, Typography } from "@mui/material";
import { askSplunkRuleLog, cancelSplunkRuleLog, fetchSplunkRuleFile, getSplunkRuleLog, type SplunkRuleAvailability, type SplunkRuleRun } from "../../auth/splunkRuleLogApi";
import { downloadText } from "../../ui-kit/csv";
import { m3 } from "../../theme/m3Theme";

const PERIODS = [1, 7, 31, 62, 93] as const;
/** Below this many days the answer misses what runs once a month. */
const MONTH = 31;
const POLL_MS = 2_000;
const words = (failure: unknown) =>
  (failure as { body?: { message?: string } }).body?.message ?? "The request to Overwatch failed. Ask again.";

/**
 * "Ask Splunk for this rule", beside the log upload: nothing to type, the server builds the search from the stored rule.
 * A finished question is handed to the panel as its chosen file.
 */
export function PolicyRuleSplunk({ policy, ruleId, disabled, onFile }: {
  readonly policy: string; readonly ruleId: string; readonly disabled: boolean;
  readonly onFile: (file: File, headers: string[]) => void;
}) {
  const [availability, setAvailability] = useState<SplunkRuleAvailability | undefined>();
  const [byName, setByName] = useState(false);
  const [run, setRun] = useState<SplunkRuleRun | null>(null);
  const [days, setDays] = useState<number>(93);
  const [sending, setSending] = useState(false), [fetching, setFetching] = useState(false), [error, setError] = useState("");
  const [saved, setSaved] = useState<{ readonly name: string; readonly text: string } | null>(null);
  const alive = useRef(true), fetched = useRef(""), deliver = useRef(onFile);
  deliver.current = onFile;
  const running = run?.state === "RUNNING";

  useEffect(() => {
    alive.current = true;
    getSplunkRuleLog(policy, ruleId).then(data => {
      if (!alive.current) return;
      setAvailability(data?.availability);
      setByName(data?.ruleKey === "NAME");
      setRun(data?.run ?? null);
    }).catch(() => {});
    return () => { alive.current = false; };
  }, [policy, ruleId]);

  useEffect(() => {
    if (run?.state !== "RUNNING") return;
    let current = true;
    const timer = setTimeout(() => {
      getSplunkRuleLog(policy, ruleId).then(data => {
        if (!current) return;
        if (data?.run?.runId === run.runId) setRun(data.run);
        else { setRun(null); setError("The question to Splunk ended without an answer. Ask again."); }
      }).catch(() => { if (current) setRun({ ...run }); });
    }, POLL_MS);
    return () => { current = false; clearTimeout(timer); };
  }, [policy, ruleId, run]);

  useEffect(() => {
    if (run?.state !== "DONE" || !run.fileName || fetched.current === run.runId) return;
    fetched.current = run.runId;
    const name = run.fileName;
    setFetching(true);
    fetchSplunkRuleFile(policy, run.runId).then(text => {
      if (!alive.current) return;
      setSaved({ name, text });
      deliver.current(new File([text], name, { type: "text/csv" }), text.split(/\r?\n/, 1)[0].split(","));
    }).catch(() => { if (alive.current) setError("The file could not be fetched. Ask again."); })
      .finally(() => { if (alive.current) setFetching(false); });
  }, [policy, run]);

  const ask = async () => {
    setSending(true); setError(""); setSaved(null); setRun(null);
    try {
      const answer = await askSplunkRuleLog(policy, ruleId, days);
      if (alive.current) setRun(answer);
    } catch (failure) { if (alive.current) setError(words(failure)); }
    finally { if (alive.current) setSending(false); }
  };
  const cancel = async (runId: string) => {
    try {
      const answer = await cancelSplunkRuleLog(policy, runId);
      if (alive.current) setRun(answer);
    } catch (failure) { if (alive.current) setError(words(failure)); }
  };

  const line = (text: string) => <Typography variant="caption" sx={{ flexBasis: "100%", color: m3.onSurfaceVar }}>{text}</Typography>;
  if (availability === "NOT_SET_UP") return line("Splunk is not set up. A Security Admin sets it up under Administration, Notifications and logging, Splunk integration.");
  if (availability !== "READY") return null;
  return <>
    <Button variant="outlined" size="small" disabled={disabled || sending || running || fetching}
      onClick={() => void ask()}>Ask Splunk for this rule</Button>
    <TextField select size="small" label="Period" value={days} disabled={sending || running} sx={{ minWidth: 120 }}
      onChange={e => setDays(Number(e.target.value))}>
      {PERIODS.map(period => <MenuItem key={period} value={period}>{period === 1 ? "1 day" : `${period} days`}</MenuItem>)}
    </TextField>
    {days < MONTH && line("A short period does not show rare traffic, for example a job that runs once a month. Use it when the answer for a longer period is too large.")}
    {byName && line("Splunk is asked by the name of the rule. Traffic of another rule with the same name on another firewall is in the answer too; traffic from before the rule was renamed is not.")}
    {running && <Box sx={{ flexBasis: "100%", display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
      <Typography role="status" variant="body2">Asking Splunk: part {run.part} of {run.parts}, {run.elapsedSeconds} s.</Typography>
      <Button size="small" onClick={() => void cancel(run.runId)}>Cancel</Button>
    </Box>}
    {fetching && <Typography role="status" variant="body2" sx={{ flexBasis: "100%" }}>Fetching the answer of Splunk…</Typography>}
    {saved && <Box sx={{ flexBasis: "100%", display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
      <Typography role="status" variant="body2">Splunk answered with {run?.rows} rows. They are the chosen file now.</Typography>
      <Button size="small" onClick={() => downloadText(saved.name, saved.text)}>Save the file</Button>
    </Box>}
    {run && run.state !== "RUNNING" && run.message && <Alert severity={run.state === "FAILED" ? "error" : "info"} sx={{ flexBasis: "100%" }}>{run.message}</Alert>}
    {error && <Alert severity="error" sx={{ flexBasis: "100%" }}>{error}</Alert>}
  </>;
}
