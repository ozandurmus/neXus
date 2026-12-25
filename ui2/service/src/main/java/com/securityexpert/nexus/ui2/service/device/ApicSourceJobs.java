package com.securityexpert.nexus.ui2.service.device;

import java.util.HashSet;
import java.util.Set;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginRuns;

/**
 * The confirm and read jobs of the topology sources (APIC, NetScaler and F5) that have not ended yet. Stored state only.
 */
public interface ApicSourceJobs {

    /** The device ids with a confirm or read job that has not ended. */
    Set<String> runningDevices();

    /** APIC and NetScaler read jobs that have not ended, over all units of both kinds: their limit is shared. */
    int activeReads();

    /** F5 confirms and reads that have not ended, over all units: each of them sends the registered account's password. */
    int activeF5Logins();

    /** Whether an F5 confirm or read with this credential reference has not ended. */
    boolean f5LoginRunning(String credentialReferenceId);

    default boolean running(String deviceId) {
        return runningDevices().contains(deviceId);
    }

    static ApicSourceJobs of(TransactionBoundary transactions) {
        String ended = java.util.Arrays.stream(JobState.values()).filter(JobState::isTerminal).map(Enum::name)
                .collect(java.util.stream.Collectors.joining(","));
        return new ApicSourceJobs() {
            @Override public Set<String> runningDevices() {
                return new HashSet<>(transactions.inTransaction(dsl -> dsl.fetch(
                        "select target_device_id::text as id from jobs where job_type in ({0}, {1}, {2}, {3}, {4}, {5}) "
                                + "and target_device_id is not null and state <> all (string_to_array({6}, ','))",
                        ApicRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC,
                        NetscalerRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC,
                        ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP, F5BigIpRead.CAPABILITY, ended)
                        .map(row -> row.get("id", String.class))));
            }

            @Override public int activeReads() {
                return transactions.inTransaction(dsl -> dsl.fetchOne(
                        "select count(*)::int as n from jobs where job_type in ({0}, {1}) "
                                + "and state <> all (string_to_array({2}, ','))",
                        ApicRead.CAPABILITY, NetscalerRead.CAPABILITY, ended).get("n", Integer.class));
            }

            @Override public int activeF5Logins() {
                return transactions.inTransaction(dsl -> dsl.fetchOne(
                        "select count(*)::int as n from jobs where job_type in ({0}, {1}) "
                                + "and state <> all (string_to_array({2}, ','))",
                        ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP, F5BigIpRead.CAPABILITY, ended).get("n", Integer.class));
            }

            @Override public boolean f5LoginRunning(String credentialReferenceId) {
                return F5LoginRuns.of(transactions).active(credentialReferenceId, null, F5BigIpRead.LOGIN_JOB_TYPES,
                        java.util.Arrays.stream(JobState.values()).filter(state -> !state.isTerminal()).map(Enum::name)
                                .toList());
            }
        };
    }
}
