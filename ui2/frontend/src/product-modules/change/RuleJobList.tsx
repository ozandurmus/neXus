import { useCallback, useEffect, useState } from "react";
import CircularProgress from "@mui/material/CircularProgress";

import { navigateTo } from "../../app-shell/urlParams";
import { listRuleJobs, type RuleJobList as Jobs, type RuleJobSummary } from "../../modules/change/api";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { M3Button } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { StatePanel } from "../../ui-kit/States";
import { Timestamp } from "../../ui-kit/Timestamp";
import { ACTION_WORDS, RULE_JOBS_PATH, errorText, isRefused, plural, ruleJobPath, stateWord } from "./ruleChangeModel";

const PAGE = 50;

const kindWords = (j: RuleJobSummary): string => (j.merge
  ? j.action === "TAKE_BACK" ? "Take back of a merge" : "Merge rules"
  : ACTION_WORDS[j.action] ?? j.action);

const COLUMNS: ReadonlyArray<DataColumn<RuleJobSummary>> = [
  { key: "name", header: "Name", render: (j) => <a href={ruleJobPath(j.jobId)}>{j.name}</a>, title: (j) => j.name },
  // The words of a merge are longer than the column: they wrap, so they are read in full.
  { key: "action", header: "Action", width: 90, title: kindWords, render: (j) => (j.merge ? <span style={{ whiteSpace: "normal" }}>{kindWords(j)}</span> : kindWords(j)) },
  { key: "policies", header: "Policies", width: 90, render: (j) => j.partCount },
  { key: "rules", header: "Rules selected", width: 150, render: (j) => (j.action === "WRITE" || j.action === "TAKE_BACK" ? plural(j.selectedRules, "rule") : `${j.selectedRules} of ${j.lineCount} lines`) },
  { key: "state", header: "State", width: 160, render: (j) => stateWord(j.state) },
  { key: "created", header: "Prepared", width: 210, render: (j) => <Timestamp at={j.createdAt} compact /> },
];

export function RuleJobList({ canPrepare }: { readonly canPrepare: boolean }) {
  const [jobs, setJobs] = useState<Jobs | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [offset, setOffset] = useState(0);
  const load = useCallback(() => {
    setFailure(null);
    listRuleJobs().then(setJobs, setFailure);
  }, []);
  useEffect(load, [load]);

  return (
    <ScreenRoot screenType="list">
      <ScreenHeader
        title="Rule changes"
        subtitle="Paste a list of rules to disable or delete. Overwatch finds their policy and checks every rule. Nothing changes until a security administrator approves a job; nothing is installed or pushed."
        actions={canPrepare ? <>
          <M3Button emphasis="outlined" onClick={() => navigateTo(`${RULE_JOBS_PATH}/settings`)}>Settings</M3Button>
          <M3Button emphasis="filled" onClick={() => navigateTo(`${RULE_JOBS_PATH}/new`)}>New job</M3Button>
        </> : undefined}
      />
      {failure ? (
        isRefused(failure)
          ? <StatePanel variant="restricted" title="Rule change jobs are not open to this account" body="Security and operation administrators prepare rule changes." />
          : <StatePanel variant="error" title="The jobs could not be read" body={errorText(failure)} action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />
      ) : jobs === null ? (
        <CircularProgress aria-label="Loading jobs" />
      ) : jobs.jobs.length === 0 ? (
        <StatePanel variant="empty" title="No rule change job yet" titleAs="h3"
          body={canPrepare ? "Press New job and paste the rules." : "An administrator has not prepared a job yet."} />
      ) : (
        <DataTable ariaLabel="Rule change jobs" columns={COLUMNS} rows={jobs.jobs.slice(offset, offset + PAGE)} rowKey={(j) => j.jobId}
          onRowClick={(j) => navigateTo(ruleJobPath(j.jobId))}
          page={{ offset, size: PAGE, total: jobs.jobs.length, onPage: setOffset, noun: "jobs" }}
          footer={jobs.more > 0 ? `+${jobs.more} more older jobs not listed` : undefined} />
      )}
    </ScreenRoot>
  );
}
