import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CircularProgress from "@mui/material/CircularProgress";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import {
  cancelRuleJob, changeRuleJob, getRuleJob, getRuleRun, ruleJobExportHref, tickRuleJob, type RuleJobView, type RuleRunView,
} from "../../modules/change/api";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { StatePanel } from "../../ui-kit/States";
import { ApprovePanel } from "./ApprovePanel";
import { LockRelease } from "./LockRelease";
import { MergeOrderCard, MergeTakeBackCard } from "./MergeJobParts";
import { RunDecisions } from "./RunDecisions";
import { RunDone } from "./RunDone";
import { RunWatch } from "./RunWatch";
import { TakeBackOrder, TakeBackResult } from "./TakeBackParts";
import { ValidationLines, WriteOrder, WriteResult, isPaloAlto } from "./WriteJobParts";
import { MOVING_STATES, RUN_STATES, explain } from "./runWords";
import { CheckFigures, CheckTable, EstimateCard, PolicyChoice, ProtectedSiteWarning, StepBar, WarningTicks, cardSx } from "./RuleJobParts";
import { ACTION_WORDS, RULE_JOBS_PATH, WARN_LINES, errorText, isRefused, stateWord } from "./ruleChangeModel";

const RUN_POLL_MS = 2000;
/** The answer holds every rule, so a large job is asked less often. */
const LARGE_RUN_POLL_MS = 10_000;
/** A state that moves by itself, or an engine job still at work (the comparison of an unclear job). */
const mayMove = (run: RuleRunView) => MOVING_STATES.includes(run.state) || (run.runs ?? []).some((r) => r.status === "ACTIVE");

/**
 * The run of a job that was approved, asked again every two seconds (a large job: every ten) while it can still move. A
 * reload of the page asks the same job again, so nothing is lost with the browser.
 */
function useRun(jobId: string, wanted: boolean) {
  const [run, setRun] = useState<RuleRunView | null>(null);
  const [lost, setLost] = useState<string | null>(null);
  const [round, setRound] = useState(0);
  const moving = run === null || mayMove(run);
  useEffect(() => {
    if (!wanted) return;
    let closed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let large = false;
    const ask = async () => {
      let again = true;
      try {
        const next = await getRuleRun(jobId);
        if (closed) return;
        if (Array.isArray(next?.rules)) {
          setRun(next);
          again = mayMove(next);
          large = next.rules.length > WARN_LINES;
        }
        setLost(null);
      } catch (error) {
        if (closed) return;
        setLost(errorText(error));
      }
      if (again) timer = setTimeout(() => void ask(), large ? LARGE_RUN_POLL_MS : RUN_POLL_MS);
    };
    void ask();
    return () => { closed = true; if (timer) clearTimeout(timer); };
    // `moving` starts the polling again after a decision brought a stopped job back to life.
  }, [jobId, wanted, round, moving]);
  return { run, setRun, lost, retry: () => setRound((n) => n + 1) };
}

const STEP_OF: Readonly<Record<string, number>> = { DRAFT: 1, CHECKED: 2, DONE: 5, CANCELLED: 1 };

/** One job: the check, the approval, the live run, what a person decides and the finish. */
export function RuleJobPage({ jobId, canPrepare }: { readonly jobId: string; readonly canPrepare: boolean }) {
  const [view, setView] = useState<RuleJobView | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [actionFailure, setActionFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const load = useCallback(() => {
    setFailure(null);
    getRuleJob(jobId).then(setView, setFailure);
  }, [jobId]);
  useEffect(load, [load]);
  const { run, setRun, lost, retry } = useRun(jobId, view !== null && view.state !== "DRAFT");
  const [listShown, setListShown] = useState(false);
  const [stopAsked, setStopAsked] = useState(false);
  // The record follows the run: a new state of the job is read again.
  const runState = run?.state;
  useEffect(() => {
    if (runState && view && runState !== view.state) getRuleJob(jobId).then(setView, () => undefined);
  }, [runState]); // eslint-disable-line react-hooks/exhaustive-deps
  // The label, objects and rules of a write job and of its take back change state inside one job state, so the record is
  // read with every answer.
  useEffect(() => {
    if ((view?.action === "WRITE" || view?.action === "TAKE_BACK") && run && mayMove(run)) getRuleJob(jobId).then(setView, () => undefined);
  }, [run]); // eslint-disable-line react-hooks/exhaustive-deps

  const act = async (work: () => Promise<RuleJobView>) => {
    setBusy(true);
    setActionFailure(null);
    try {
      setView(await work());
    } catch (error) {
      setActionFailure(errorText(error));
    } finally {
      setBusy(false);
      setConfirmCancel(false);
    }
  };

  const back = <M3Button emphasis="text" onClick={() => navigateTo(RULE_JOBS_PATH)}>Back to jobs</M3Button>;

  if (failure || !view) {
    return (
      <ScreenRoot>
        <ScreenHeader title="Rule change job" subtitle="The check of one job." actions={back} />
        {!failure ? <CircularProgress aria-label="Loading the job" />
          : isRefused(failure) ? <StatePanel variant="restricted" title="This job is not open to this account" />
          : <StatePanel variant="error" title="The job could not be read" body={errorText(failure)} action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />}
      </ScreenRoot>
    );
  }

  // The run speaks for an approved job; before an approval, and after one that ended unused, the record does.
  const approved = !!run?.approval && (RUN_STATES.includes(run.state) || run.state === "CANCELLED");
  const state = approved && run ? run.state : view.state;
  const started = approved && !!run && (state !== "CANCELLED" || run.rules.length > 0);
  const cancelled = state === "CANCELLED";
  const editable = canPrepare && (state === "DRAFT" || state === "CHECKED");
  // Before the start, between batches, or as a request to stop before the next request of a running job.
  const cancellable = canPrepare && (editable || state === "APPROVED" || state === "RUNNING"
    || (state === "WAITING_FOR_PERSON" && !!run?.decisions.includes("CONTINUE")));
  const [cancelWord, confirmWord] = state === "RUNNING" ? ["Stop the job", "Yes, stop before the next request"] : ["Cancel job", "Yes, cancel this job"];
  // A job made from an earlier one carries its rules with their warnings already accepted: ticking would choose anew.
  const carried = view.items.some((i) => i.selected && i.warnings.some((w) => !view.tickedClasses.includes(w)));
  // A job that writes new rules holds an order instead of a checked list.
  const write = view.action === "WRITE";
  const order = view.write ?? null;
  // The take back of such a job holds its own order; it is never shown as a delete over a list.
  const takeBack = view.action === "TAKE_BACK";
  const list = !write && !takeBack && (!started || listShown);
  const kind = write ? (order ? order.rehearsal ? "Rehearsal" : "Real run" : "Kind of run UNKNOWN")
    : takeBack ? isPaloAlto(view) ? "Commits once" : "Publishes once"
    : `${view.settings.rulesPerCommit} rules per commit or publish`;
  return (
    <ScreenRoot screenType="list">
      <ScreenHeader title={view.name}
        subtitle={`${order?.merge ? "Merge rules" : ACTION_WORDS[view.action] ?? view.action} · ${stateWord(state)} · ${kind}`}
        actions={<>
          {back}
          {cancellable ? (
            confirmCancel
              ? <M3Button emphasis="outlined" disabled={busy} onClick={() => { setStopAsked(state === "RUNNING"); void act(() => cancelRuleJob(jobId)).then(retry); }}>{confirmWord}</M3Button>
              : <M3Button emphasis="outlined" onClick={() => setConfirmCancel(true)}>{cancelWord}</M3Button>
          ) : null}
        </>} />
      <StepBar active={STEP_OF[state] ?? 3} />
      {stopAsked && state === "RUNNING" && !actionFailure ? <Typography role="status" sx={{ ...TYPE.body }}>Stop requested. The job stops before its next request.</Typography> : null}
      {!canPrepare ? <Typography sx={{ ...TYPE.body }}>Read only: this account cannot change the job.</Typography> : null}
      {cancelled && !started ? <StatePanel variant="empty" title="This job is cancelled" body="It stays here as it was checked. Start a new job to work with these rules again." /> : null}
      {actionFailure ? <StatePanel variant="error" title="The change was not saved" body={actionFailure} action={<M3Button emphasis="outlined" onClick={load}>Reload</M3Button>} /> : null}
      {lost ? <StatePanel variant="error" title="The run could not be read" body={`${lost} The job goes on without this page.`} action={<M3Button emphasis="outlined" onClick={retry}>Retry</M3Button>} /> : null}
      {state !== "DRAFT" && state !== "CHECKED" && !run && !lost ? <CircularProgress aria-label="Loading the run" /> : null}
      {state === "CHECKED" && (run?.reason === "APPROVAL_ENDED" || run?.reason === "APPROVAL_NO_LONGER_FITS") ? <Typography role="status" sx={{ ...TYPE.body }}>{explain(run.reason).happened} {explain(run.reason).next}</Typography> : null}

      {started && run ? (
        <>
          {state === "WAITING_FOR_PERSON" || state === "UNCLEAR" ? <RunDecisions jobId={jobId} run={run} onRun={setRun} /> : null}
          {state === "DONE" || state === "STOPPED" || state === "CANCELLED"
            ? takeBack ? <TakeBackResult run={run} paloAlto={isPaloAlto(view)} />
            : write ? (order ? <WriteResult view={view} order={order} run={run} canPrepare={canPrepare} /> : null)
            : <RunDone view={view} run={run} canPrepare={canPrepare} />
            : null}
          {write && order ? <ValidationLines order={order} /> : null}
          {state === "STOPPED" && (run.decisions.includes("COMPARE") || (run.runs ?? []).some((r) => r.kind === "COMPARE" && r.status === "ACTIVE"))
            ? <RunDecisions jobId={jobId} run={run} onRun={setRun} /> : null}
          {run.lockMayStand ? <LockRelease jobId={jobId} run={run} onRun={setRun} /> : null}
          <RunWatch view={view} run={run} canExport={canPrepare} />
          {!write && !takeBack ? <Box>
            <M3Button emphasis="text" onClick={() => setListShown((v) => !v)}>{listShown ? "Hide the checked list" : "Show the checked list"}</M3Button>
          </Box> : null}
        </>
      ) : null}

      {state === "DRAFT" ? (
        <Card sx={cardSx}>
          <Typography component="h3" sx={{ ...TYPE.section }}>{view.candidates.length ? "Choose the policy" : "No rule of this list was found"}</Typography>
          {view.candidates.length ? (
            <PolicyChoice candidates={view.candidates} selected={view.chosenCandidateId} lineTotal={view.lineCount} disabled={!editable || busy}
              onChoose={(candidateId) => void act(() => changeRuleJob(jobId, { candidateId }))} />
          ) : <Typography sx={{ ...TYPE.body }}>No stored policy holds these rules. Check the list and start a new job.</Typography>}
        </Card>
      ) : null}

      {list ? <>
        <ProtectedSiteWarning view={view} canLeaveOut={editable && !started} disabled={busy}
          onLeaveOut={() => void act(() => changeRuleJob(jobId, { leaveOutProtected: true }))} />
        <CheckFigures view={view} />
        {carried ? <Typography sx={{ ...TYPE.body }}>This job holds exactly the rules the earlier job proved, with the warnings accepted there.</Typography>
          : <WarningTicks view={view} disabled={!editable || busy} onTick={(warning, ticked) => void act(() => tickRuleJob(jobId, warning, ticked))} />}
      </> : null}
      {write ? (order ? order.merge ? <MergeOrderCard order={order} merge={order.merge} />
        : <WriteOrder order={order} paloAlto={isPaloAlto(view)} />
        : <StatePanel variant="error" title="The order of this job could not be read" action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />) : null}
      {takeBack ? (view.takeBack ? view.takeBack.merge ? <MergeTakeBackCard order={view.takeBack} merge={view.takeBack.merge} />
        : <TakeBackOrder order={view.takeBack} paloAlto={isPaloAlto(view)} />
        : <StatePanel variant="error" title="The order of this job could not be read" action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />) : null}
      {state === "CHECKED" && canPrepare ? <ApprovePanel view={view} onApproved={(next) => { setRun(next); load(); }} /> : null}
      {list ? <>
        <CheckTable view={view} />
        <EstimateCard view={view} />
        <Card sx={cardSx}>
          <Typography component="h3" sx={{ ...TYPE.section }}>The list</Typography>
          {canPrepare ? (
            <Box>
              <M3Button emphasis="outlined" href={view.selectedRules > 0 ? ruleJobExportHref(jobId) : undefined} disabled={view.selectedRules === 0}>Download the list</M3Button>
            </Box>
          ) : <Typography sx={{ ...TYPE.body }}>The list holds real names, so this account cannot download it.</Typography>}
          {view.selectedRules === 0 ? <Typography sx={{ ...TYPE.body }}>No rule is selected, so there is nothing to download.</Typography> : null}
        </Card>
      </> : null}
    </ScreenRoot>
  );
}
