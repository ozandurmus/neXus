package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Admits one {@code cp_hitcount_retention_measurement} job for one Check Point management server (PO 2026-12-16, decision record
 * PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md D5/D6). Typed intent only: the job type and the
 * opaque device id. The domain is never sent by a client; the worker reads the one domain id from its server setting
 * {@value CpHitCountRetentionMeasurement#DOMAIN_SETTING} (empty by default, so the job is rejected before any session opens) and
 * refuses a measurement once {@value CpHitCountRetentionMeasurement#MAX_ATTEMPTS} are recorded, or once any is recorded with outcome OK (PO 2026-12-18 and 2026-12-22 addenda). The controller admits it for a security_admin only (never the aiview persona). The stored
 * projection is read through {@code GET /api/v2/diagnostics/system-log-measurements?vendor=check_point}.
 */
@Service
public final class CpHitCountRetentionMeasurementService {
    private final DeviceRepository devices;
    private final JobAdmissionService admission;

    @org.springframework.beans.factory.annotation.Autowired
    public CpHitCountRetentionMeasurementService(DeviceRepository devices, JobAdmissionService admission) {
        this.devices = devices; this.admission = admission;
    }

    public AdmissionResult submit(String deviceId, String requestId, String actor) {
        if (deviceId == null || deviceId.isBlank()) return new AdmissionResult.Refused("DEVICE_ID_INVALID", "device id required");
        String request = requestId == null ? UUID.randomUUID().toString() : requestId;
        try {
            UUID.fromString(request);
        } catch (IllegalArgumentException invalid) {
            return new AdmissionResult.Refused("INVALID_REQUEST_ID", "request ID must be a UUID");
        }
        Optional<DeviceRecord> device = devices.find(deviceId);
        if (device.isEmpty() || !CpHitCountRetentionMeasurement.VENDOR.equals(device.get().vendorHint())
                || !"management_server".equals(device.get().role())
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "ssh_exec".equals(e.transportKind())).isEmpty()) {
            return new AdmissionResult.Refused("CP_RETENTION_MEASUREMENT_TARGET_INVALID",
                    "a Check Point management server reached over SSH is required");
        }
        return admission.submit(CpHitCountRetentionMeasurement.CAPABILITY, deviceId, "cp-retention-measure:" + deviceId + ":" + request,
                actor, ActionRegistry.FMG_DIAGNOSTIC_RUN);
    }
}
