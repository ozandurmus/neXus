import { useEffect, useMemo, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Card from "@mui/material/Card";
import CircularProgress from "@mui/material/CircularProgress";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";
import ToggleButton from "@mui/material/ToggleButton";
import ToggleButtonGroup from "@mui/material/ToggleButtonGroup";
import Typography from "@mui/material/Typography";

import { navigateTo, urlParam } from "../../app-shell/urlParams";
import { dropRuleJobHandover, peekRuleJobHandover, type RuleJobHandover } from "../../contracts/ruleJobHandover";
import { createRuleJob, resolveRuleList, type RuleJobAction, type RuleListAnswer } from "../../modules/change/api";
import { m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { StatePanel } from "../../ui-kit/States";
import { CleanupStageCard } from "./CleanupStageCard";
import { CleanupStageRefusal, cleanupStageRules, planHasAction, readCleanupStage, type CleanupAction, type CleanupStageHandover } from "./cleanupHandover";
import { LargeJobWarning, PolicyChoice, StepBar, cardSx } from "./RuleJobParts";
import { MAX_LINES, RULE_JOBS_PATH, errorText, plural, ruleJobPath } from "./ruleChangeModel";
import { readRuleList } from "./ruleListFile";

const two = (n: number) => String(n).padStart(2, "0");
function defaultName(): string {
  const d = new Date();
  return `Rule change ${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
}
const number = (text: string) => (text.trim() === "" ? undefined : Math.trunc(Number(text)));

/** The whole new job on one page: name, action, the pasted list with the policy found, the settings, one button. */
export function NewRuleJob({ canPrepare }: { readonly canPrepare: boolean }) {
  const [name, setName] = useState(defaultName);
  // Read once, when the form opens, then dropped: a reload shows the empty form.
  const [handover] = useState(peekRuleJobHandover);
  useEffect(dropRuleJobHandover, []);
  const [action, setAction] = useState<RuleJobAction>("DISABLE");
  const [list, setList] = useState(() => handover?.ruleUids.join("\n") ?? "");
  const [fileNote, setFileNote] = useState<string | null>(null);
  const [candidateId, setCandidateId] = useState<string | undefined>(handover?.policyId);
  // The plan's policy stays chosen only when the list resolves to it and to nothing else.
  const [proposal, setProposal] = useState<string | undefined>(handover?.policyId);
  const [proposalNote, setProposalNote] = useState<string | null>(null);
  const [fromPlan, setFromPlan] = useState<RuleJobHandover | null>(handover);
  const [found, setFound] = useState<RuleListAnswer | null>(null);
  const [finding, setFinding] = useState(false);
  const [findFailure, setFindFailure] = useState<string | null>(null);
  const [perCommit, setPerCommit] = useState("500");
  const [firstBatch, setFirstBatch] = useState("10");
  const [description, setDescription] = useState<string | null>(null);
  const [afterBatch, setAfterBatch] = useState<"GO_ON" | "WAIT">("GO_ON");
  const [wait, setWait] = useState("30");
  const [failures, setFailures] = useState("5");
  const [startAt, setStartAt] = useState("");
  const [listMadeAt, setListMadeAt] = useState("");
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const sequence = useRef(0);
  // A link of a cleanup run names the run and the stage only; the stage is read here.
  const [link] = useState(() => {
    const runId = urlParam("run_id"), stage = Number(urlParam("stage"));
    return runId && Number.isInteger(stage) && stage > 0 ? { runId, stage } : null;
  });
  const [cleanup, setCleanup] = useState<{ readonly read: CleanupStageHandover; readonly action: CleanupAction } | null>(null);
  const [reading, setReading] = useState(link !== null && canPrepare);
  const [readFailure, setReadFailure] = useState<string | null>(null);
  /** The policy of the cleanup run: it stays chosen while it holds every found rule, though others may hold them too. */
  const runPolicy = useRef<string>();

  const fill = (read: CleanupStageHandover, of: CleanupAction) => {
    runPolicy.current = read.policyId;
    setCleanup({ read, action: of });
    setAction(of);
    setList(cleanupStageRules(read.items, of).uids.join("\n"));
    setCandidateId(read.policyId);
    setProposal(read.policyId);
    setProposalNote(null);
    setFileNote(null);
  };

  useEffect(() => {
    if (!link || !canPrepare) return undefined;
    let stale = false;
    setReading(true);
    readCleanupStage(link.runId, link.stage).then(
      (read) => {
        if (stale) return;
        fill(read, planHasAction(read.items, "DISABLE") ? "DISABLE" : "DELETE");
        setReading(false);
      },
      (error) => {
        if (stale) return;
        setReadFailure(error instanceof CleanupStageRefusal ? error.message : errorText(error));
        setReading(false);
      },
    );
    return () => { stale = true; };
  }, [link, canPrepare]);

  // Blank lines are sent too, so that the line numbers of the answer are those of the pasted list.
  const lines = useMemo(() => list.split(/\r?\n/), [list]);
  const count = useMemo(() => lines.filter((l) => l.trim()).length, [lines]);

  useEffect(() => {
    const current = ++sequence.current;
    setFound(null);
    setFindFailure(null);
    if (count === 0 || count > MAX_LINES) { setFinding(false); return; }
    setFinding(true);
    const proposed = proposal !== undefined && proposal === candidateId ? proposal : undefined;
    const withdraw = (note: string) => { setProposal(undefined); setCandidateId(undefined); setProposalNote(note); };
    const fromRun = proposed !== undefined && proposed === runPolicy.current;
    const source = fromRun ? "cleanup run" : "plan";
    const timer = setTimeout(() => {
      resolveRuleList(lines, candidateId).then(
        (answer) => {
          if (current !== sequence.current) return;
          const held = answer.candidates.find((c) => c.candidateId === proposed);
          const { lines: asked, NOT_FOUND, DUPLICATE_LINE } = answer.counts;
          const kept = fromRun ? held !== undefined && held.lineCount >= asked - NOT_FOUND - DUPLICATE_LINE
            : answer.candidates.length === 1 && held !== undefined;
          if (proposed && !kept) {
            withdraw(!held ? `These rules do not resolve to the policy of the ${source}.`
              : fromRun ? "The policy of the cleanup run does not hold all of these rules, so it is not chosen for you."
              : "More than the plan's policy holds these rules, so the policy of the plan is not chosen for you.");
            return;
          }
          setFound(answer);
          setFinding(false);
        },
        (error) => {
          if (current !== sequence.current) return;
          if (proposed) { withdraw(`The list could not be looked up with the policy of the ${source}, so it is not chosen.`); return; }
          setFindFailure(errorText(error));
          setFinding(false);
        },
      );
    }, 500);
    return () => clearTimeout(timer);
  }, [lines, count, candidateId, proposal]);

  if (!canPrepare) {
    return (
      <ScreenRoot>
        <ScreenHeader title="New job" subtitle="Prepare a rule change." />
        <StatePanel variant="restricted" title="This account can read rule change jobs but not prepare one" />
      </ScreenRoot>
    );
  }

  const paste = (text: string) => {
    setList(text); setCandidateId(undefined); setFileNote(null);
    setProposal(undefined); setProposalNote(null); setFromPlan(null);
  };
  const choose = async (file: File | undefined) => {
    if (!file) return;
    try {
      const read = await readRuleList(file);
      paste(read.join("\n"));
      setFileNote(`${read.length} rules read from the file.`);
    } catch (error) {
      setFileNote((error as Error).message);
    }
  };

  const check = async () => {
    setSaving(true);
    setFailure(null);
    try {
      const created = await createRuleJob({
        name, action, lines, candidateId,
        listMadeAt: listMadeAt || undefined,
        settings: {
          rulesPerCommit: number(perCommit), firstBatch: number(firstBatch), afterBatch,
          commitWaitMinutes: number(wait), stopAfterFailures: number(failures),
          description: action === "DISABLE" ? description ?? undefined : undefined,
          startAt: startAt ? new Date(startAt).toISOString() : undefined,
        },
      });
      navigateTo(ruleJobPath(created.jobId), "replace");
    } catch (error) {
      setFailure(errorText(error));
      setSaving(false);
    }
  };

  const checkPoint = found?.candidates.some((c) => c.vendor === "CP") ?? false;
  // A policy of the plan that is not yet confirmed by the lookup is not sent with a job.
  const confirming = proposal !== undefined && proposal === candidateId && !found;
  const ready = name.trim() !== "" && count > 0 && count <= MAX_LINES && !confirming;

  return (
    <ScreenRoot>
      <ScreenHeader title="New job" subtitle="Paste the rules, check the settings, then check the list. Nothing is changed on a manager or a firewall."
        actions={<M3Button emphasis="text" onClick={() => navigateTo(RULE_JOBS_PATH)}>Back to jobs</M3Button>} />
      <StepBar active={0} />
      {fromPlan ? <PlanCautions handover={fromPlan} /> : null}
      {reading ? <Box sx={{ display: "flex", gap: 1, alignItems: "center" }}><CircularProgress size={18} aria-label="Reading the cleanup stage" /><Typography sx={TYPE.body}>Reading the cleanup stage…</Typography></Box> : null}
      {readFailure ? <StatePanel variant="error" title="The cleanup stage was not filled in" body={readFailure} /> : null}
      {cleanup ? <CleanupStageCard read={cleanup.read} action={cleanup.action} onFill={(of) => fill(cleanup.read, of)} /> : null}

      <Card sx={cardSx}>
        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 2, alignItems: "center" }}>
          <TextField size="small" label="Job name" value={name} onChange={(e) => setName(e.target.value)} inputProps={{ maxLength: 120 }} sx={{ minWidth: 340 }} />
          <ToggleButtonGroup exclusive size="small" value={action} aria-label="What to do with the rules"
            onChange={(_, value: RuleJobAction | null) => { if (value) setAction(value); }}>
            <ToggleButton value="DISABLE" sx={{ textTransform: "none", px: 2.5 }}>Disable</ToggleButton>
            <ToggleButton value="DELETE" sx={{ textTransform: "none", px: 2.5 }}>Delete</ToggleButton>
          </ToggleButtonGroup>
        </Box>
      </Card>

      <Card sx={cardSx}>
        <Typography component="h3" sx={{ ...TYPE.section }}>Rules</Typography>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
          One rule per line: a rule UID (best), a rule name, or #12 for the rule number once a policy is chosen.
        </Typography>
        <Box component="textarea" aria-label="Rules, one per line" rows={10} value={list} spellCheck={false} disabled={reading}
          onChange={(e: { target: { value: string } }) => paste(e.target.value)}
          sx={{ width: "100%", boxSizing: "border-box", resize: "vertical", p: 1.5, ...TYPE.mono, color: m3.onSurface, bgcolor: m3.scLowest, border: `1px solid ${m3.outline}`, borderRadius: "8px" }} />
        <Box sx={{ display: "flex", gap: 2, alignItems: "center", flexWrap: "wrap" }}>
          <Button component="label" variant="outlined" disabled={reading} sx={{ textTransform: "none", borderRadius: "20px" }}>
            Choose a file
            <input type="file" hidden aria-label="Rule list file" accept=".txt,.csv,.xlsx"
              onChange={(e) => { void choose(e.target.files?.[0]); e.target.value = ""; }} />
          </Button>
          <Typography component="span" sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
            .txt, .csv or .xlsx: the column "Rule UID" or "Rule Name", else the first column.
          </Typography>
          <Typography component="span" data-testid="line-count" sx={{ ...TYPE.label, ml: "auto" }}>{count} of at most {MAX_LINES} rules</Typography>
        </Box>
        {fileNote ? <Typography role="status" sx={{ ...TYPE.body }}>{fileNote}</Typography> : null}
        {count > MAX_LINES
          ? <StatePanel variant="error" title={`A job holds at most ${MAX_LINES} rules`} body="This is what the server can hold at once. Split the list into several jobs." />
          : <LargeJobWarning count={count} />}
        {finding ? <Box sx={{ display: "flex", gap: 1, alignItems: "center" }}><CircularProgress size={18} aria-label="Finding the policy" /><Typography sx={TYPE.body}>Finding the policy…</Typography></Box> : null}
        {findFailure ? <StatePanel variant="error" title="The policy could not be looked up" body={findFailure} /> : null}
        {proposalNote ? <Typography role="status" data-testid="plan-policy-note" sx={{ ...TYPE.body }}>{proposalNote}</Typography> : null}
        {found ? <PolicyFound answer={found} chosen={candidateId} onChoose={setCandidateId} /> : null}
      </Card>

      <Card sx={cardSx}>
        <Typography component="h3" sx={{ ...TYPE.section }}>Settings</Typography>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Filled in already; change them only if you need to.</Typography>
        <Box sx={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))", gap: 2 }}>
          <TextField size="small" type="number" label="Rules per commit or publish" value={perCommit} onChange={(e) => setPerCommit(e.target.value)} helperText="1 to 500" />
          <TextField size="small" type="number" label="First, smaller batch" value={firstBatch} onChange={(e) => setFirstBatch(e.target.value)} helperText="0 to 50; 0 means none" />
          <TextField size="small" select label="After each batch" value={afterBatch} onChange={(e) => setAfterBatch(e.target.value as "GO_ON" | "WAIT")}>
            <MenuItem value="GO_ON">Go on</MenuItem>
            <MenuItem value="WAIT">Wait for a click</MenuItem>
          </TextField>
          <TextField size="small" type="number" label="Longest wait for a commit (minutes)" value={wait} onChange={(e) => setWait(e.target.value)} helperText="15 to 60" />
          <TextField size="small" type="number" label="Stop after failed rules in a row" value={failures} onChange={(e) => setFailures(e.target.value)} helperText="1 to 50" />
          <TextField size="small" type="datetime-local" label="Start at" value={startAt} onChange={(e) => setStartAt(e.target.value)} InputLabelProps={{ shrink: true }} helperText="Empty: right after approval" />
          <TextField size="small" type="date" label="List made on" value={listMadeAt} onChange={(e) => setListMadeAt(e.target.value)} InputLabelProps={{ shrink: true }} helperText="Optional: shows traffic seen since then" />
        </Box>
        {action === "DISABLE" ? (
          <TextField size="small" label="Text added to the rule's description or comment" value={description ?? `Disabled by Overwatch job ${name}`}
            onChange={(e) => setDescription(e.target.value)} inputProps={{ maxLength: 200 }} helperText="Up to 200 characters; empty adds nothing" />
        ) : null}
        {checkPoint && Number(perCommit) > 100 ? (
          <Typography data-testid="cp-batch-note" sx={{ ...TYPE.body }}>For Check Point, more than 100 changes in one publish has not been measured here.</Typography>
        ) : null}
      </Card>

      {failure ? <StatePanel variant="error" title="The list was not checked" body={failure} /> : null}
      <Box sx={{ display: "flex", gap: 2, alignItems: "center" }}>
        <M3Button emphasis="filled" disabled={!ready || saving} onClick={() => void check()}>Check the list</M3Button>
        {saving ? <CircularProgress size={20} aria-label="Checking the list" /> : null}
        {!ready ? (
          <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
            {confirming && name.trim() !== "" ? "Waiting for the policy of the list." : "A name and at least one rule are needed."}
          </Typography>
        ) : null}
      </Box>
    </ScreenRoot>
  );
}

/** The cautions of the rules picked in the policy plan, as counts of those rules. */
function PlanCautions({ handover }: { readonly handover: RuleJobHandover }) {
  const total = handover.ruleUids.length;
  const protectedWords = handover.protectedSites === "SET" ? null
    : handover.protectedSites === "NOT_SET" ? `Protected site not set: ${plural(total, "rule")} decided without it`
    : `Whether protected sites are set is UNKNOWN for ${plural(total, "rule")}`;
  return (
    <Card sx={cardSx} data-testid="plan-cautions">
      <Typography component="h3" sx={{ ...TYPE.section }}>From the policy plan: {plural(total, "rule")} to disable</Typography>
      <Typography sx={{ ...TYPE.body }}>Confirm in the traffic log: {plural(handover.confirmInLogs, "rule")}</Typography>
      <Typography sx={{ ...TYPE.body }}>Last used close to the limit: {plural(handover.usedNearThreshold, "rule")}</Typography>
      {protectedWords ? <Typography sx={{ ...TYPE.body }}>{protectedWords}</Typography> : null}
    </Card>
  );
}

/** What the stored policies say about the list, before the job exists: the policy found, or the ones to choose from. */
function PolicyFound({ answer, chosen, onChoose }: {
  readonly answer: RuleListAnswer; readonly chosen: string | undefined; readonly onChoose: (candidateId: string) => void;
}) {
  const { counts, candidates } = answer;
  const picked = candidates.find((c) => c.candidateId === (chosen ?? answer.proposed));
  const needsChoice = !picked && (counts.FOUND_IN_SEVERAL > 0 || counts.NUMBER_NEEDS_POLICY > 0);
  const title = picked
    ? `${chosen ? "Chosen policy" : "Policy found"}: ${picked.policy}`
    : candidates.length === 0 ? "No stored policy holds these rules"
    : needsChoice ? "Choose the policy"
    : candidates.length === 1 ? `Policy found: ${candidates[0].policy}`
    : `The rules are in ${candidates.length} policies; the job gets one part for each`;
  const notes = [
    counts.NOT_FOUND > 0 ? `${counts.NOT_FOUND} lines not found` : "",
    counts.DUPLICATE_LINE > 0 ? `${counts.DUPLICATE_LINE} repeated lines` : "",
    counts.FOUND_IN_SEVERAL > 0 && !picked ? `${counts.FOUND_IN_SEVERAL} lines found more than once` : "",
    counts.NUMBER_NEEDS_POLICY > 0 ? `${counts.NUMBER_NEEDS_POLICY} rule numbers wait for a policy` : "",
  ].filter(Boolean);
  return (
    <Box data-testid="policy-found" sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
      <Typography sx={{ ...TYPE.section }}>{title}</Typography>
      {picked ? <Typography sx={{ ...TYPE.body }}>{picked.manager} / {picked.container}: {picked.lineCount} of {counts.lines} lines</Typography> : null}
      {notes.length ? <Typography sx={{ ...TYPE.body }}>{notes.join(" · ")}</Typography> : null}
      {candidates.length > 1 || (needsChoice && candidates.length > 0) ? (
        <PolicyChoice lineTotal={counts.lines} selected={chosen ?? answer.proposed}
          candidates={candidates.map((c) => ({ ...c, target: c.container }))} onChoose={onChoose} />
      ) : null}
      {answer.searched.incompletePolicies > 0 ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{answer.searched.incompletePolicies} stored policies are incomplete, so a rule may be missed in them.</Typography>
      ) : null}
    </Box>
  );
}
