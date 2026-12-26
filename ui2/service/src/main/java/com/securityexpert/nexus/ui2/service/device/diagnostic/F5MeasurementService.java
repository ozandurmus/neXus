package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqCredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.service.device.ApicSourceJobs;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Admits one {@code f5_bigip_command_measurement} job for one F5 BIG-IP unit (PO 2026-12-17,
 * F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md; same pattern as {@link NexusMeasurementService}). Typed intent only: the job type
 * and the opaque device id; the rows that run are the ones the server setting {@value F5BigIpCommandMeasurement#ALLOWED_SETTING}
 * names, never anything the client sends. The controller admits it for a security_admin only (never the aiview persona). The
 * setting is checked here so an empty setting is refused at once; the worker checks it again, authoritatively, before any
 * contact; the channel trusts the endpoint's pinned certificate (PO 2026-12-23). The projections are read through
 * {@code GET /api/v2/diagnostics/system-log-measurements?vendor=f5_bigip}. No UI.
 *
 * <p>{@link #submitSsh} admits the SSH form, {@code f5_bigip_ssh_measurement} (PO 2026-12-24,
 * PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md) under its own server setting
 * {@value F5BigIpSshMeasurement#ALLOWED_SETTING}, and only for the unit that {@value F5BigIpSshMeasurement#DEVICE_SETTING}
 * names (PO_DECISION_RECORD_2026_12_25_F5_REGULAR_READ.md D-5). The unit may be enrolled. It follows the regular read's
 * hold and one-login rules: one run per unit and one F5 login per credential reference at a time; while the reference is held
 * after a refused login, the masked persona is refused and a security_admin starts one unit alone.</p>
 */
@Service
public final class F5MeasurementService {
    private final DeviceRepository devices;
    private final JobAdmissionService admission;
    private final F5BigIpCommandMeasurement.Settings settings;
    private final F5BigIpSshMeasurement.Settings sshSettings;

    private final ApicSourceJobs sourceJobs;
    private final CredentialFailureAlertRepository alerts;

    @org.springframework.beans.factory.annotation.Autowired
    public F5MeasurementService(DeviceRepository devices, JobAdmissionService admission, TransactionBoundary transactions) {
        this(devices, admission, F5BigIpCommandMeasurement.Settings.fromEnvironment(),
                F5BigIpSshMeasurement.Settings.fromEnvironment(), ApicSourceJobs.of(transactions),
                new JooqCredentialFailureAlertRepository(transactions));
    }

    F5MeasurementService(DeviceRepository devices, JobAdmissionService admission, F5BigIpCommandMeasurement.Settings settings) {
        this(devices, admission, settings, new F5BigIpSshMeasurement.Settings(null));
    }

    F5MeasurementService(DeviceRepository devices, JobAdmissionService admission, F5BigIpCommandMeasurement.Settings settings,
            F5BigIpSshMeasurement.Settings sshSettings) {
        this(devices, admission, settings, sshSettings, ApicSourceJobs.NONE, CredentialFailureAlertRepository.NONE);
    }

    F5MeasurementService(DeviceRepository devices, JobAdmissionService admission, F5BigIpCommandMeasurement.Settings settings,
            F5BigIpSshMeasurement.Settings sshSettings, ApicSourceJobs sourceJobs, CredentialFailureAlertRepository alerts) {
        this.devices = devices; this.admission = admission; this.settings = settings; this.sshSettings = sshSettings;
        this.sourceJobs = sourceJobs; this.alerts = alerts;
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
        if (device.isEmpty() || !F5BigIpCommandMeasurement.VENDOR.equals(device.get().vendorHint())
                || !"gateway".equals(device.get().role())
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "https".equals(e.transportKind())).isEmpty()) {
            return new AdmissionResult.Refused("F5_MEASUREMENT_TARGET_INVALID", "an F5 BIG-IP unit reached over HTTPS is required");
        }
        if (settings.allowedRows().isEmpty()) {
            return new AdmissionResult.Refused(settings.allowedSettingInvalid() ? "F5_MEASUREMENT_SETTING_INVALID"
                    : "F5_MEASUREMENT_NOT_ALLOWED", "no F5 row is enabled by the server setting");
        }
        return admission.submitTopologyMeasurement(F5BigIpCommandMeasurement.CAPABILITY, deviceId, "f5-measure:" + deviceId + ":" + request, actor,
                ActionRegistry.FMG_DIAGNOSTIC_RUN);
    }

    /** The SSH form: the one registered unit the server setting names (its HTTPS endpoint gives the address), tmsh over port 22. */
    public AdmissionResult submitSsh(String deviceId, String requestId, String actor, boolean masked) {
        if (deviceId == null || deviceId.isBlank()) return new AdmissionResult.Refused("DEVICE_ID_INVALID", "device id required");
        String request = requestId == null ? UUID.randomUUID().toString() : requestId;
        try {
            UUID.fromString(request);
        } catch (IllegalArgumentException invalid) {
            return new AdmissionResult.Refused("INVALID_REQUEST_ID", "request ID must be a UUID");
        }
        Optional<DeviceRecord> device = devices.find(deviceId);
        if (device.isEmpty() || !F5BigIpSshMeasurement.VENDOR.equals(device.get().vendorHint())
                || !"gateway".equals(device.get().role())
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "https".equals(e.transportKind())).isEmpty()) {
            return new AdmissionResult.Refused("F5_MEASUREMENT_TARGET_INVALID", "a registered F5 BIG-IP unit is required");
        }
        if (sshSettings.allowedRows().isEmpty()) {
            return new AdmissionResult.Refused(sshSettings.allowedSettingInvalid() ? "F5_SSH_MEASUREMENT_SETTING_INVALID"
                    : "F5_SSH_MEASUREMENT_NOT_ALLOWED", "no F5 SSH row is enabled by the server setting");
        }
        if (!sshSettings.permitsDevice(deviceId)) {
            return new AdmissionResult.Refused("F5_SSH_MEASUREMENT_DEVICE_NOT_NAMED", "the server setting does not name this unit");
        }
        if (sourceJobs.running(deviceId)) {
            return new AdmissionResult.Refused("RUN_ALREADY_ACTIVE", "a run on this unit has not ended");
        }
        String reference = device.get().credentialReferenceId();
        if (reference != null) {
            if (sourceJobs.f5LoginRunning(reference)) {
                return new AdmissionResult.Refused("F5_CREDENTIAL_IN_USE", "another F5 login with this account is running");
            }
            // As for the regular read: after a refused login only a person may try the account again, on one unit.
            if (alerts.hasOpenAlert(reference)) {
                if (masked) return new AdmissionResult.Refused("F5_CREDENTIAL_HOLD", "a login with this account was refused");
                if (sourceJobs.activeF5Logins() > 0) {
                    return new AdmissionResult.Refused("SOURCE_RUN_LIMIT_REACHED", "one unit at a time while the account is held");
                }
            }
        }
        return admission.submitTopologyMeasurement(F5BigIpSshMeasurement.CAPABILITY, deviceId,
                "f5-ssh-measure:" + deviceId + ":" + request, actor, ActionRegistry.FMG_DIAGNOSTIC_RUN);
    }
}
