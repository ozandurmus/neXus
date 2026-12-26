package com.securityexpert.nexus.ui2.worker.confirm;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.worker.backup.BackupJobExecutor;

/** V458: a job queued before the pause is rejected at claim, before any device or manager is contacted. */
class WorkerClaimLoopManagerReadsTest {

    @Test
    void aClaimedJobOfAPausedManagerIsRejectedBeforeContact() {
        JobLeaseRepository leases = mock(JobLeaseRepository.class);
        JobRecordDao jobs = mock(JobRecordDao.class);
        DeviceRepository devices = mock(DeviceRepository.class);
        BackupJobExecutor executor = mock(BackupJobExecutor.class);
        when(leases.claimNext(any(), any(), any())).thenReturn(Optional.of(new ClaimedJob("job-1", 1L)));
        when(leases.managerReadsPaused("job-1")).thenReturn(true);
        WorkerClaimLoop loop = WorkerClaimLoop.backup(leases, jobs, devices, executor, "backup-1", Duration.ofMinutes(10),
                "cp-trust", "pan-trust", Optional.empty(), false);

        assertTrue(loop.claimAndExecuteOnce());

        verify(leases).transitionState("job-1", 1L, JobState.CLAIMED, JobState.REJECTED, "system:worker",
                "job_claim_check_manager_reads", "MANAGER_READS_PAUSED");
        verifyNoInteractions(executor, devices, jobs);
    }
}
