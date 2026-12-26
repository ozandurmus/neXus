import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CircularProgress from "@mui/material/CircularProgress";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import { cancelRuleJob, changeRuleJob, getRuleJob, ruleJobExportHref, tickRuleJob, type RuleJobView } from "../../modules/change/api";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { StatePanel } from "../../ui-kit/States";
import { CheckFigures, CheckTable, EstimateCard, PolicyChoice, StepBar, WarningTicks, cardSx } from "./RuleJobParts";
import { ACTION_WORDS, RULE_JOBS_PATH, errorText, isRefused, stateWord } from "./ruleChangeModel";

/** One job: the check and the saved list. Approval, watching and the finish join this page as parts of their own. */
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

  const cancelled = view.state === "CANCELLED";
  const editable = canPrepare && !cancelled && (view.state === "DRAFT" || view.state === "CHECKED");
  return (
    <ScreenRoot screenType="list">
      <ScreenHeader title={view.name}
        subtitle={`${ACTION_WORDS[view.action] ?? view.action} · ${stateWord(view.state)} · ${view.settings.rulesPerCommit} rules per commit or publish`}
        actions={<>
          {back}
          {editable ? (
            confirmCancel
              ? <M3Button emphasis="outlined" disabled={busy} onClick={() => void act(() => cancelRuleJob(jobId))}>Yes, cancel this job</M3Button>
              : <M3Button emphasis="outlined" onClick={() => setConfirmCancel(true)}>Cancel job</M3Button>
          ) : null}
        </>} />
      <StepBar active={1} />
      {!canPrepare ? <Typography sx={{ ...TYPE.body }}>Read only: this account cannot change the job.</Typography> : null}
      {cancelled ? <StatePanel variant="empty" title="This job is cancelled" body="It stays here as it was checked. Start a new job to work with these rules again." /> : null}
      {actionFailure ? <StatePanel variant="error" title="The change was not saved" body={actionFailure} action={<M3Button emphasis="outlined" onClick={load}>Reload</M3Button>} /> : null}

      {view.state === "DRAFT" ? (
        <Card sx={cardSx}>
          <Typography component="h3" sx={{ ...TYPE.section }}>{view.candidates.length ? "Choose the policy" : "No rule of this list was found"}</Typography>
          {view.candidates.length ? (
            <PolicyChoice candidates={view.candidates} selected={view.chosenCandidateId} lineTotal={view.lineCount} disabled={!editable || busy}
              onChoose={(candidateId) => void act(() => changeRuleJob(jobId, { candidateId }))} />
          ) : <Typography sx={{ ...TYPE.body }}>No stored policy holds these rules. Check the list and start a new job.</Typography>}
        </Card>
      ) : null}

      <CheckFigures view={view} />
      <WarningTicks view={view} disabled={!editable || busy} onTick={(warning, ticked) => void act(() => tickRuleJob(jobId, warning, ticked))} />
      <CheckTable view={view} />
      <EstimateCard view={view} />

      <Card sx={cardSx}>
        <Typography component="h3" sx={{ ...TYPE.section }}>The list</Typography>
        {canPrepare ? (
          <Box>
            <M3Button emphasis="filled" href={view.selectedRules > 0 ? ruleJobExportHref(jobId) : undefined} disabled={view.selectedRules === 0}>Download the list</M3Button>
          </Box>
        ) : <Typography sx={{ ...TYPE.body }}>The list holds real names, so this account cannot download it.</Typography>}
        {view.selectedRules === 0 ? <Typography sx={{ ...TYPE.body }}>No rule is selected, so there is nothing to download.</Typography> : null}
        <Typography sx={{ ...TYPE.body }}>Running a job from here is not available yet. The downloaded list works with the present script.</Typography>
      </Card>
    </ScreenRoot>
  );
}
