package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Optional;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Admits one {@code router_command_trial} job for one registered Cisco IOS XR or IOS router, DRAFT or ENROLLED (PO
 * 2026-12-26, PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md). Typed intent only: the job type and the opaque device
 * id; the literals are the closed set of {@link RouterCommandTrial}. Started by hand through the diagnostics route by a
 * security_admin or the masked persona; no schedule calls this. At most one trial runs at a time (a unique index holds it in
 * the database, V456). While the newest trial of the router's kind ended with a refused login, only a security_admin starts
 * another. The results are read through {@code GET /api/v2/diagnostics/system-log-measurements?vendor=cisco_iosxr} (or
 * {@code cisco_ios}).
 */
@Service
public class RouterTrialService {
    /** The refused-login reason of the job, answered again while it holds. */
    static final String AUTH_FAILED = "AUTH_FAILED";
    static final String ALREADY_RUNNING = "ROUTER_TRIAL_ALREADY_RUNNING";

    private final DeviceRepository devices;
    private final JobAdmissionService admission;
    private final RouterTrialJobs jobs;

    @org.springframework.beans.factory.annotation.Autowired
    public RouterTrialService(DeviceRepository devices, JobAdmissionService admission, TransactionBoundary transactions) {
        this(devices, admission, RouterTrialJobs.of(transactions));
    }

    RouterTrialService(DeviceRepository devices, JobAdmissionService admission, RouterTrialJobs jobs) {
        this.devices = devices; this.admission = admission; this.jobs = jobs;
    }

    public AdmissionResult submit(String deviceId, String requestId, String actor, boolean securityAdmin) {
        if (deviceId == null || deviceId.isBlank()) return new AdmissionResult.Refused("DEVICE_ID_INVALID", "device id required");
        String request = requestId == null ? UUID.randomUUID().toString() : requestId;
        try {
            UUID.fromString(request);
        } catch (IllegalArgumentException invalid) {
            return new AdmissionResult.Refused("INVALID_REQUEST_ID", "request ID must be a UUID");
        }
        Optional<DeviceRecord> device = devices.find(deviceId);
        if (device.isEmpty() || !RouterCommandTrial.VENDORS.contains(device.get().vendorHint())
                || !RouterCommandTrial.DEVICE_ROLE.equals(device.get().role())
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "ssh_exec".equals(e.transportKind())).isEmpty()) {
            return new AdmissionResult.Refused("ROUTER_TRIAL_TARGET_INVALID", "a registered Cisco router reached over SSH is required");
        }
        if (jobs.running()) return alreadyRunning();
        if (!securityAdmin && jobs.newestReason(device.get().vendorHint()).filter(AUTH_FAILED::equals).isPresent()) {
            return new AdmissionResult.Refused(AUTH_FAILED,
                    "the newest trial of this router kind ended with a refused login; a security_admin can start the next one");
        }
        try {
            return admission.submitTopologyMeasurement(RouterCommandTrial.CAPABILITY, deviceId,
                    "router-trial:" + deviceId + ":" + request, actor, ActionRegistry.FMG_DIAGNOSTIC_RUN);
        } catch (RuntimeException refusedByDatabase) {
            // Two starts at once: the unique index lets one in.
            if (jobs.running()) return alreadyRunning();
            throw refusedByDatabase;
        }
    }

    private static AdmissionResult alreadyRunning() {
        return new AdmissionResult.Refused(ALREADY_RUNNING, "one router trial runs at a time");
    }
}
