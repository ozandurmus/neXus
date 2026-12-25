package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Map;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

import jakarta.servlet.http.HttpServletRequest;

/**
 * "Read now" on one Generic Device, by hand only (PO 2026-12-24). A switch that is still {@code DRAFT} gets the enrollment
 * confirm (identity: {@code show version} and {@code show inventory}); an enrolled one gets the regular read. The job is queued
 * for the worker: the service contacts no device. Admission applies the job window and the business-hours acknowledgement.
 * Only a Cisco NX-OS switch has a regular read today.
 */
@RestController
public final class GenericDeviceReadController {

    private final DeviceRepository devices;
    private final JobAdmissionService admission;

    public GenericDeviceReadController(DeviceRepository devices, JobAdmissionService admission) {
        this.devices = devices;
        this.admission = admission;
    }

    @PostMapping("/api/v2/generic-device-reads/{deviceId}")
    public ResponseEntity<Map<String, Object>> read(@PathVariable String deviceId, HttpServletRequest request) {
        DeviceRecord device = devices.find(deviceId).filter(d -> GenericDevices.isGeneric(d.vendorHint())).orElse(null);
        if (device == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "NOT_A_GENERIC_DEVICE"));
        }
        if (!NxosSwitchRead.VENDOR.equals(device.vendorHint())) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "NO_REGULAR_READ_FOR_THIS_KIND"));
        }
        if (device.disabled()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "DEVICE_DISABLED"));
        }
        boolean draft = device.enrollmentState() == DeviceEnrollmentState.DRAFT;
        String capability = draft ? ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS : NxosSwitchRead.CAPABILITY;
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        AdmissionResult result = admission.submit(capability, deviceId, capability + ":" + deviceId + ":" + UUID.randomUUID(),
                actor, ActionRegistry.GENERIC_DEVICE_READ_RUN);
        String outcome = draft ? "CONFIRM_REQUESTED" : "READ_REQUESTED";
        return switch (result) {
            case AdmissionResult.Admitted admitted -> accepted(outcome, admitted.jobId());
            case AdmissionResult.Deduplicated deduplicated -> accepted(outcome, deduplicated.jobId());
            case AdmissionResult.Refused refused -> ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", refused.code(), "message", refused.reason()));
        };
    }

    private static ResponseEntity<Map<String, Object>> accepted(String outcome, String jobId) {
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of("outcome", outcome, "job_id", jobId));
    }
}
