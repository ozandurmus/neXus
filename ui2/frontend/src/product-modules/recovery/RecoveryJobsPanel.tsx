import { useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Typography from "@mui/material/Typography";

import { listJobs, type JobEventView, type JobPageView } from "../../auth/adminApi";
import { attemptWords } from "../../shared-domain/backupWords";
import { JobTranscriptDrawer } from "../../shared-domain/JobTranscriptDrawer";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { Loadable } from "../../ui-kit/Loadable";
import { Stamp } from "../../ui-kit/PresentedText";
import { StatusChip } from "../../ui-kit/M3Widgets";
import { UNKNOWN_WORD } from "../../ui-kit/format";
import { m3 } from "../../theme/m3Theme";

export const RECOVERY_JOBS_PAGE_SIZE = 25;

function targetOf(job: JobEventView): string {
  return job.device_name ?? job.target_name ?? job.target_device_id ?? UNKNOWN_WORD;
}

const COLUMNS: ReadonlyArray<DataColumn<JobEventView>> = [
  { key: "target", header: "Target", priority: 1, render: (job) => targetOf(job), title: targetOf },
  { key: "submitted", header: "Submitted", priority: 1, render: (job) => <Stamp at={job.submitted_at} compact /> },
  {
    key: "outcome", header: "Outcome", priority: 1,
    render: (job) => {
      const words = attemptWords(job.state, job.terminal_reason);
      return <StatusChip tone={words.tone} label={words.inline ? `${words.word} · ${words.inline}` : words.word} dense title={words.detail ?? undefined} />;
    },
  },
  { key: "type", header: "Job type", priority: 2, mono: true, render: (job) => job.job_type },
  {
    key: "transcript", header: "Transcript", priority: 2,
    render: (job) => <JobTranscriptDrawer jobId={job.job_id} jobType={job.job_type} submittedAt={job.submitted_at} hasTranscript={job.has_transcript} />,
  },
];

/**
 * Recovery and jobs: the backup jobs of the fleet, newest first, read from the shared jobs service filtered to backup
 * jobs (module contract section 4.5). Reading only: a backup is requested from Backup fleet, a download from its row.
 */
export function RecoveryJobsPanel() {
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<JobPageView | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let active = true;
    setResult(null);
    setFailed(false);
    listJobs({ job_type: "backup", page, page_size: RECOVERY_JOBS_PAGE_SIZE })
      .then((value) => { if (active) setResult(value); })
      .catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [page]);

  if (failed) return <Alert severity="warning">Backup jobs could not be read, so none can be claimed or ruled out.</Alert>;
  const items = result?.items ?? [];
  return (
    <Loadable loading={result === null} label="Loading backup jobs">
      <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mb: 1 }}>
        Counts backup jobs only (job type backup); ages are the age of each job's submission.
      </Typography>
      <DataTable<JobEventView>
        ariaLabel="Backup jobs"
        testId="recovery-jobs-table"
        columns={COLUMNS}
        rows={items}
        rowKey={(job) => job.job_id}
        fitColumns
        emptyText="No backup job is on record."
        page={result ? {
          offset: (page - 1) * RECOVERY_JOBS_PAGE_SIZE, size: RECOVERY_JOBS_PAGE_SIZE, total: result.total, noun: "backup jobs",
          onPage: (offset) => setPage(Math.floor(offset / RECOVERY_JOBS_PAGE_SIZE) + 1),
        } : undefined}
      />
    </Loadable>
  );
}
