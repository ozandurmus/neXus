package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Admits one {@code citrix_adc_command_measurement} job for one Citrix ADC unit (PO 2026-12-23,
 * CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md; same pattern as {@link F5MeasurementService}). Typed intent only: the job type
 * and the opaque device id; the rows that run are the ones the server setting
 * {@value CitrixAdcCommandMeasurement#ALLOWED_SETTING} names, never anything the client sends. The controller admits it for a
 * security_admin only (never the aiview persona). The setting is checked here so an empty setting is refused at once; the worker
 * checks it again, authoritatively, before any contact; the channel trusts the endpoint's pinned certificate. The projections are
 * read through {@code GET /api/v2/diagnostics/system-log-measurements?vendor=citrix_adc}. No UI.
 */
@Service
public final class CitrixAdcMeasurementService {
    private final DeviceRepository devices;
    private final JobAdmissionService admission;
    private final CitrixAdcCommandMeasurement.Settings settings;

    @org.springframework.beans.factory.annotation.Autowired
    public CitrixAdcMeasurementService(DeviceRepository devices, JobAdmissionService admission) {
        this(devices, admission, CitrixAdcCommandMeasurement.Settings.fromEnvironment());
    }

    CitrixAdcMeasurementService(DeviceRepository devices, JobAdmissionService admission,
            CitrixAdcCommandMeasurement.Settings settings) {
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
        if (device.isEmpty() || !CitrixAdcCommandMeasurement.VENDOR.equals(device.get().vendorHint())
                || !"gateway".equals(device.get().role())
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "https".equals(e.transportKind())).isEmpty()) {
            return new AdmissionResult.Refused("CITRIX_MEASUREMENT_TARGET_INVALID",
                    "a Citrix ADC unit reached over HTTPS is required");
        }
        if (settings.allowedRows().isEmpty()) {
            return new AdmissionResult.Refused(settings.allowedSettingInvalid() ? "CITRIX_MEASUREMENT_SETTING_INVALID"
                    : "CITRIX_MEASUREMENT_NOT_ALLOWED", "no Citrix ADC row is enabled by the server setting");
        }
        return admission.submitTopologyMeasurement(CitrixAdcCommandMeasurement.CAPABILITY, deviceId,
                "citrix-measure:" + deviceId + ":" + request, actor, ActionRegistry.FMG_DIAGNOSTIC_RUN);
    }
}
