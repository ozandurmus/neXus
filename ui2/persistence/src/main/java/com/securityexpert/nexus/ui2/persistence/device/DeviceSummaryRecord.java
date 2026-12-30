package com.securityexpert.nexus.ui2.persistence.device;
// 14I MS-1

import java.util.Optional;

import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * One {@code GET /devices} row (adminApi.ts's {@code DeviceSummary}): a
 * device plus its observed facts, flattened -- never {@code address_ref}
 * (contract §7's sensitive-field list).
 */
public record DeviceSummaryRecord(
        String deviceId,
        String role,
        String vendorHint,
        DeviceEnrollmentState enrollmentState,
        Optional<String> observedHostname,
        Optional<String> observedModel,
        Optional<String> observedSoftwareVersion,
        Optional<String> observedHaRole,
        Optional<String> clusterMemberRef,
        Optional<String> latestJobState,
        Optional<String> latestJobType,
        Optional<String> latestJobTerminalReason,
        Optional<String> virtualSystems,
        Optional<String> managementIp,
        Optional<String> ipAddresses,
        boolean backupTarget,
        boolean haPeerUnconfirmed,
        Optional<PairClaim> haPairClaim) {

    /**
     * The stored claim this member made about its HA pair. {@code recordedAt} is when a read last recorded it, empty for a
     * claim stored before the time was kept. It dates one side's word only and decides nothing.
     */
    public record PairClaim(Optional<java.time.Instant> recordedAt) {}

    public DeviceSummaryRecord(String deviceId, String role, String vendorHint, DeviceEnrollmentState enrollmentState,
            Optional<String> observedHostname, Optional<String> observedModel, Optional<String> observedSoftwareVersion,
            Optional<String> observedHaRole, Optional<String> clusterMemberRef, Optional<String> latestJobState,
            Optional<String> latestJobType, Optional<String> latestJobTerminalReason, Optional<String> virtualSystems,
            Optional<String> managementIp, Optional<String> ipAddresses, boolean backupTarget, boolean haPeerUnconfirmed) {
        this(deviceId, role, vendorHint, enrollmentState, observedHostname, observedModel, observedSoftwareVersion,
                observedHaRole, clusterMemberRef, latestJobState, latestJobType, latestJobTerminalReason, virtualSystems,
                managementIp, ipAddresses, backupTarget, haPeerUnconfirmed, Optional.empty());
    }

    public DeviceSummaryRecord(String deviceId, String role, String vendorHint, DeviceEnrollmentState enrollmentState,
            Optional<String> observedHostname, Optional<String> observedModel, Optional<String> observedSoftwareVersion,
            Optional<String> observedHaRole, Optional<String> clusterMemberRef, Optional<String> latestJobState,
            Optional<String> latestJobType, Optional<String> latestJobTerminalReason, Optional<String> virtualSystems,
            Optional<String> managementIp, Optional<String> ipAddresses, boolean backupTarget) {
        this(deviceId, role, vendorHint, enrollmentState, observedHostname, observedModel, observedSoftwareVersion,
                observedHaRole, clusterMemberRef, latestJobState, latestJobType, latestJobTerminalReason, virtualSystems,
                managementIp, ipAddresses, backupTarget, false);
    }

    public DeviceSummaryRecord(
            String deviceId,
            String role,
            String vendorHint,
            DeviceEnrollmentState enrollmentState,
            Optional<String> observedHostname,
            Optional<String> observedModel,
            Optional<String> observedSoftwareVersion,
            Optional<String> observedHaRole,
            Optional<String> clusterMemberRef,
            Optional<String> latestJobState,
            Optional<String> latestJobType,
            Optional<String> latestJobTerminalReason,
            Optional<String> virtualSystems,
            Optional<String> managementIp,
            Optional<String> ipAddresses) {
        this(deviceId, role, vendorHint, enrollmentState, observedHostname, observedModel, observedSoftwareVersion,
                observedHaRole, clusterMemberRef, latestJobState, latestJobType, latestJobTerminalReason, virtualSystems,
                managementIp, ipAddresses, false);
    }

    public DeviceSummaryRecord(
            String deviceId,
            String role,
            String vendorHint,
            DeviceEnrollmentState enrollmentState,
            Optional<String> observedHostname,
            Optional<String> observedModel,
            Optional<String> observedSoftwareVersion,
            Optional<String> observedHaRole,
            Optional<String> clusterMemberRef,
            Optional<String> latestJobState,
            Optional<String> latestJobType,
            Optional<String> latestJobTerminalReason,
            Optional<String> virtualSystems) {
        this(
                deviceId,
                role,
                vendorHint,
                enrollmentState,
                observedHostname,
                observedModel,
                observedSoftwareVersion,
                observedHaRole,
                clusterMemberRef,
                latestJobState,
                latestJobType,
                latestJobTerminalReason,
                virtualSystems,
                Optional.empty(),
                Optional.empty());
    }

    public DeviceSummaryRecord(
            String deviceId,
            String role,
            String vendorHint,
            DeviceEnrollmentState enrollmentState,
            Optional<String> observedHostname,
            Optional<String> observedModel,
            Optional<String> observedSoftwareVersion,
            Optional<String> observedHaRole,
            Optional<String> clusterMemberRef) {
        this(
                deviceId,
                role,
                vendorHint,
                enrollmentState,
                observedHostname,
                observedModel,
                observedSoftwareVersion,
                observedHaRole,
                clusterMemberRef,
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty());
    }

    public DeviceSummaryRecord(
            String deviceId,
            String role,
            String vendorHint,
            DeviceEnrollmentState enrollmentState,
            Optional<String> observedHostname,
            Optional<String> observedModel,
            Optional<String> observedSoftwareVersion,
            Optional<String> observedHaRole,
            Optional<String> clusterMemberRef,
            Optional<String> latestJobState,
            Optional<String> latestJobType,
            Optional<String> latestJobTerminalReason) {
        this(
                deviceId,
                role,
                vendorHint,
                enrollmentState,
                observedHostname,
                observedModel,
                observedSoftwareVersion,
                observedHaRole,
                clusterMemberRef,
                latestJobState,
                latestJobType,
                latestJobTerminalReason,
                Optional.empty());
    }

    /** The same row under another cluster reference (a read-side overlay; nothing is written). */
    public DeviceSummaryRecord withClusterMemberRef(Optional<String> ref) {
        return new DeviceSummaryRecord(deviceId, role, vendorHint, enrollmentState, observedHostname, observedModel,
                observedSoftwareVersion, observedHaRole, ref, latestJobState, latestJobType, latestJobTerminalReason,
                virtualSystems, managementIp, ipAddresses, backupTarget, haPeerUnconfirmed, haPairClaim);
    }
}
