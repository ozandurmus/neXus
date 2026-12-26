package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ClosedConnection;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** The stored {@code router_command_trial} jobs, as admission asks about them. Stored state only. */
public interface RouterTrialJobs {

    /** True while any router trial, of either kind, has not ended. */
    boolean running();

    /**
     * The terminal reason of the newest trial of one router kind that was not turned away before it ran and whose
     * connection was not closed by the router ({@code ClosedConnection}); empty when there is none or it has no reason.
     */
    Optional<String> newestReason(String vendor);

    static RouterTrialJobs of(TransactionBoundary transactions) {
        String ended = java.util.Arrays.stream(JobState.values()).filter(JobState::isTerminal).map(Enum::name)
                .collect(java.util.stream.Collectors.joining(","));
        // A rejected or cancelled job contacted no router: it neither lifts nor sets the hold.
        String notRun = JobState.REJECTED.name() + "," + JobState.CANCELLED.name();
        // Nor did a trial whose connection the router closed without refusing the login: only a real login decides.
        String noLogin = ClosedConnection.BEFORE_LOGIN + "," + ClosedConnection.BEFORE_PASSWORD
                + "," + ClosedConnection.AFTER_PASSWORD;
        return new RouterTrialJobs() {
            @Override public boolean running() {
                return transactions.inTransaction(dsl -> dsl.fetchOne(
                        "select exists (select 1 from jobs where job_type = {0} "
                                + "and state <> all (string_to_array({1}, ','))) as running",
                        RouterCommandTrial.CAPABILITY, ended).get("running", Boolean.class));
            }

            @Override public Optional<String> newestReason(String vendor) {
                return transactions.inTransaction(dsl -> dsl.fetch(
                        "select j.terminal_reason as reason from jobs j join devices d on d.device_id = j.target_device_id "
                                + "where j.job_type = {0} and d.vendor_hint = {1} and j.state <> all (string_to_array({2}, ',')) "
                                + "and coalesce(j.terminal_reason, '') <> all (string_to_array({3}, ',')) "
                                + "order by j.submitted_at desc, j.job_id limit 1",
                        RouterCommandTrial.CAPABILITY, vendor, notRun, noLogin).stream().findFirst()
                        .map(row -> row.get("reason", String.class)));
            }
        };
    }
}
