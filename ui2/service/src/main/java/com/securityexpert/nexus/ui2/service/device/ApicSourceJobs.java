package com.securityexpert.nexus.ui2.service.device;

import java.util.HashSet;
import java.util.Set;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginRuns;

/**
 * The confirm and read jobs of the topology sources (APIC, NetScaler, F5 and the Cisco routers) that have not ended yet.
 * Stored state only.
 */
public interface ApicSourceJobs {

    /** No job at all: for a composition without a job table. */
    ApicSourceJobs NONE = new ApicSourceJobs() {
        @Override public Set<String> runningDevices() {
            return Set.of();
        }

        @Override public int activeReads() {
            return 0;
        }

        @Override public int activeF5Logins() {
            return 0;
        }

        @Override public boolean f5LoginRunning(String credentialReferenceId) {
            return false;
        }
    };

    /** The device ids with a confirm or read job (for F5 also its SSH measurement) that has not ended. */
    Set<String> runningDevices();

    /**
     * APIC and NetScaler read jobs and Cisco router confirm and read jobs that have not ended, over all units of those kinds:
     * their limit is shared.
     */
    int activeReads();

    /**
     * F5 confirms, reads and SSH measurements that have not ended, over all units: each of them sends the registered
     * account's password.
     */
    int activeF5Logins();

    /** Whether an F5 confirm, read or SSH measurement with this credential reference has not ended. */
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
                        "select target_device_id::text as id from jobs where job_type in ({0}, {1}, {2}, {3}, {4}, {5}, {6}, "
                                + "{7}, {8}) and target_device_id is not null and state <> all (string_to_array({9}, ','))",
                        ApicRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC,
                        NetscalerRead.CAPABILITY, ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC,
                        ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP, F5BigIpRead.CAPABILITY,
                        F5BigIpSshMeasurement.CAPABILITY, CiscoRouterRead.CONFIRM_CAPABILITY, CiscoRouterRead.CAPABILITY, ended)
                        .map(row -> row.get("id", String.class))));
            }

            @Override public int activeReads() {
                return transactions.inTransaction(dsl -> dsl.fetchOne(
                        "select count(*)::int as n from jobs where job_type in ({0}, {1}, {2}, {3}) "
                                + "and state <> all (string_to_array({4}, ','))",
                        ApicRead.CAPABILITY, NetscalerRead.CAPABILITY, CiscoRouterRead.CONFIRM_CAPABILITY,
                        CiscoRouterRead.CAPABILITY, ended).get("n", Integer.class));
            }

            @Override public int activeF5Logins() {
                return transactions.inTransaction(dsl -> dsl.fetchOne(
                        "select count(*)::int as n from jobs where job_type = any(string_to_array({0}, ',')) "
                                + "and state <> all (string_to_array({1}, ','))",
                        String.join(",", F5BigIpRead.LOGIN_JOB_TYPES), ended).get("n", Integer.class));
            }

            @Override public boolean f5LoginRunning(String credentialReferenceId) {
                return F5LoginRuns.of(transactions).active(credentialReferenceId, null, F5BigIpRead.LOGIN_JOB_TYPES,
                        java.util.Arrays.stream(JobState.values()).filter(state -> !state.isTerminal()).map(Enum::name)
                                .toList());
            }
        };
    }
}
