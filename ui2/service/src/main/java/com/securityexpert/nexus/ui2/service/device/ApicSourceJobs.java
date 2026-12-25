package com.securityexpert.nexus.ui2.service.device;

import java.util.HashSet;
import java.util.Set;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** The confirm and read jobs of the topology sources (APIC and NetScaler) that have not ended yet. Stored state only. */
public interface ApicSourceJobs {

    /** The device ids with a confirm or read job that has not ended. */
    Set<String> runningDevices();

    /** Read jobs that have not ended, over all units of both kinds: the limit on source runs is shared. */
    int activeReads();

    default boolean running(String deviceId) {
        return runningDevices().contains(deviceId);
    }

    static ApicSourceJobs of(TransactionBoundary transactions) {
        String ended = java.util.Arrays.stream(JobState.values()).filter(JobState::isTerminal).map(Enum::name)
                .collect(java.util.stream.Collectors.joining(","));
        return new ApicSourceJobs() {
            @Override public Set<String> runningDevices() {
                return new HashSet<>(transactions.inTransaction(dsl -> dsl.fetch(
                        "select target_device_id::text as id from jobs where job_type in ({0}, {1}, {2}, {3}) "
                                + "and target_device_id is not null and state <> all (string_to_array({4}, ','))",
                        ApicRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC,
                        NetscalerRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC, ended)
                        .map(row -> row.get("id", String.class))));
            }

            @Override public int activeReads() {
                return transactions.inTransaction(dsl -> dsl.fetchOne(
                        "select count(*)::int as n from jobs where job_type in ({0}, {1}) "
                                + "and state <> all (string_to_array({2}, ','))",
                        ApicRead.CAPABILITY, NetscalerRead.CAPABILITY, ended).get("n", Integer.class));
            }
        };
    }
}
