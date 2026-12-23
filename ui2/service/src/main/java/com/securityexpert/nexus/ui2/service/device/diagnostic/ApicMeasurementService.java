package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Admits one {@code apic_command_measurement} job for one APIC endpoint (PO 2026-12-17,
 * ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md; same pattern as {@link NexusMeasurementService}). Typed intent only: the job type
 * and the opaque device id; the rows that run are the ones the server setting {@value ApicCommandMeasurement#ALLOWED_SETTING}
 * names, never anything the client sends. The controller admits it for a security_admin only (never the aiview persona). The
 * setting is checked here so an empty setting is refused at once; the worker checks it again, authoritatively, before any
 * contact, together with the bank-CA channel (2026-11-14 Q4), which this build does not have. The projections are read through
 * {@code GET /api/v2/diagnostics/system-log-measurements?vendor=cisco_apic}. No UI.
 */
@Service
public final class ApicMeasurementService {
    private final DeviceRepository devices;
    private final JobAdmissionService admission;
    private final ApicCommandMeasurement.Settings settings;

    @org.springframework.beans.factory.annotation.Autowired
    public ApicMeasurementService(DeviceRepository devices, JobAdmissionService admission) {
        this(devices, admission, ApicCommandMeasurement.Settings.fromEnvironment());
    }

    ApicMeasurementService(DeviceRepository devices, JobAdmissionService admission, ApicCommandMeasurement.Settings settings) {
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
        if (device.isEmpty() || !ApicCommandMeasurement.VENDOR.equals(device.get().vendorHint())
                || !ApicCommandMeasurement.DEVICE_ROLE.equals(device.get().role())
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "https".equals(e.transportKind())).isEmpty()) {
            return new AdmissionResult.Refused("APIC_MEASUREMENT_TARGET_INVALID", "an APIC endpoint reached over HTTPS is required");
        }
        if (settings.allowedRows().isEmpty()) {
            return new AdmissionResult.Refused(settings.allowedSettingInvalid() ? "APIC_MEASUREMENT_SETTING_INVALID"
                    : "APIC_MEASUREMENT_NOT_ALLOWED", "no APIC row is enabled by the server setting");
        }
        return admission.submitTopologyMeasurement(ApicCommandMeasurement.CAPABILITY, deviceId, "apic-measure:" + deviceId + ":" + request, actor,
                ActionRegistry.FMG_DIAGNOSTIC_RUN);
    }
}
