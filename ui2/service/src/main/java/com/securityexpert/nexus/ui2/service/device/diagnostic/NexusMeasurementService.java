package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Admits one {@code nexus_command_measurement} job for one Cisco NX-OS switch (PO 2026-12-16,
 * NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md). Typed intent only: the job type and the opaque device id; the rows that run are
 * the ones the server setting {@value NexusCommandMeasurement#ALLOWED_SETTING} names, never anything the client sends. The
 * controller admits it for a security_admin only (never the aiview persona). The setting is checked here so an empty setting
 * is refused at once; the worker checks it again, authoritatively, before any session opens. The projections are read through
 * {@code GET /api/v2/diagnostics/system-log-measurements?vendor=cisco_nxos}.
 */
@Service
public final class NexusMeasurementService {
    private final DeviceRepository devices;
    private final JobAdmissionService admission;
    private final NexusCommandMeasurement.Settings settings;

    @org.springframework.beans.factory.annotation.Autowired
    public NexusMeasurementService(DeviceRepository devices, JobAdmissionService admission) {
        this(devices, admission, NexusCommandMeasurement.Settings.fromEnvironment());
    }

    NexusMeasurementService(DeviceRepository devices, JobAdmissionService admission, NexusCommandMeasurement.Settings settings) {
        this.devices = devices; this.admission = admission; this.settings = settings;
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
        if (device.isEmpty() || !NexusCommandMeasurement.VENDOR.equals(device.get().vendorHint())
                || !"gateway".equals(device.get().role())
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "ssh_exec".equals(e.transportKind())).isEmpty()) {
            return new AdmissionResult.Refused("NEXUS_MEASUREMENT_TARGET_INVALID", "a Cisco NX-OS switch reached over SSH is required");
        }
        if (settings.allowedRows().isEmpty()) {
            return new AdmissionResult.Refused(settings.allowedSettingInvalid() ? "NEXUS_MEASUREMENT_SETTING_INVALID"
                    : "NEXUS_MEASUREMENT_NOT_ALLOWED", "no Nexus row is enabled by the server setting");
        }
        return admission.submitTopologyMeasurement(NexusCommandMeasurement.CAPABILITY, deviceId, "nexus-measure:" + deviceId + ":" + request, actor,
                ActionRegistry.FMG_DIAGNOSTIC_RUN);
    }
}
