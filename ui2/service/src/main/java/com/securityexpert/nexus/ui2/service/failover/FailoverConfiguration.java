package com.securityexpert.nexus.ui2.service.failover;

import com.securityexpert.nexus.ui2.jobs.failover.FailoverMutationSwitch;

import com.securityexpert.nexus.ui2.jobs.failover.pilot.FailoverPilotAllowlist;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Spring configuration declaring platform beans for the failover engine subsystem.
 */
@Configuration
public class FailoverConfiguration {

    @Bean
    public FailoverMutationSwitch failoverMutationSwitch() {
        return FailoverMutationSwitch.fromEnvironment();
    }

    /** Cisco ASA failover readiness switch (UI2_ASA_FAILOVER_READINESS=on), read once at startup; readiness only. */
    @Bean
    public com.securityexpert.nexus.ui2.jobs.failover.AsaFailoverReadinessSwitch asaFailoverReadinessSwitch() {
        return com.securityexpert.nexus.ui2.jobs.failover.AsaFailoverReadinessSwitch.fromEnvironment();
    }

    /** FortiGate failover readiness switch (UI2_FGT_FAILOVER_READINESS=on), read once at startup; readiness only. */
    @Bean
    public com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverReadinessSwitch fgtFailoverReadinessSwitch() {
        return com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverReadinessSwitch.fromEnvironment();
    }

    /**
     * FortiGate failover execution switch (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2): the database row of V297,
     * read on every request; changed only by a security_admin through CpFailoverService (audited).
     */
    @Bean
    public com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch fgtFailoverExecutionSwitch(
            com.securityexpert.nexus.ui2.persistence.TransactionBoundary transactionBoundary) {
        return new com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch(transactionBoundary);
    }

    @Bean
    public FailoverPilotAllowlist failoverPilotAllowlist(
            com.securityexpert.nexus.ui2.persistence.device.DeviceRepository devices) {
        return new FailoverPilotAllowlist(cluster -> {
            var members=devices.findMembersByClusterRef(cluster);
            if (members.size()!=2 || members.stream().anyMatch(m ->
                    devices.find(m.deviceId()).filter(d -> d.permitsReadCollection()).isEmpty())) return null;
            return new FailoverPilotAllowlist.PilotEnrollment(cluster,"ENROLLED",
                members.stream().map(com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord::deviceId)
                    .collect(java.util.stream.Collectors.toUnmodifiableSet()),"SERVER_RESOLVED",true);
        });
    }
}
