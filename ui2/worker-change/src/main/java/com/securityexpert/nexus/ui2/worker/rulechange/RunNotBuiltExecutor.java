package com.securityexpert.nexus.ui2.worker.rulechange;

import java.util.Objects;
import java.util.function.BooleanSupplier;

import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;

/** Until the vendor runs exist: a claimed job ends REJECTED with a reason, and nothing is sent to any manager. */
final class RunNotBuiltExecutor implements RuleChangeRunExecutor {

    static final String ACTION_ID = "rule_change_run_refused";

    private final JobLeaseRepository leases;

    RunNotBuiltExecutor(JobLeaseRepository leases) {
        this.leases = Objects.requireNonNull(leases, "leases");
    }

    @Override
    public void execute(ClaimedJob job, BooleanSupplier leaseLost) {
        leases.transitionState(job.jobId(), job.leaseEpoch(), JobState.CLAIMED, JobState.REJECTED,
                ManagerCertificateTrust.ACTOR, ACTION_ID, RuleChangeRefusal.RULE_CHANGE_RUN_NOT_BUILT.name());
    }
}
