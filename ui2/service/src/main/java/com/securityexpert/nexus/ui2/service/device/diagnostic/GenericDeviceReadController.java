package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqCredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;
import com.securityexpert.nexus.ui2.service.device.ApicSourceJobs;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

import jakarta.servlet.http.HttpServletRequest;

/**
 * "Read now" on one Generic Device, by hand (PO 2026-12-24); the daily read is GenericDailyReadService. A switch that is still {@code DRAFT} gets the enrollment
 * confirm (identity: {@code show version} and {@code show inventory}); an enrolled one gets the regular read. The job is queued
 * for the worker: the service contacts no device. Admission applies the job window and the business-hours acknowledgement.
 * A Cisco APIC works the same way (SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md 3.2, 3.3 and 4.2): its confirm is a login
 * and one page of one read, and at most {@value ApicRead#MAX_CONCURRENT_RUNS} source reads run at once, one per unit. A
 * NetScaler (NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md 3 and 4.1) shares that limit: its confirm is a login, one
 * {@code nsmode} read and a logout. A {@code DRAFT} F5 BIG-IP gets its confirm (F5_REGULAR_READ_CONTRACT_2026_12_25.md 3):
 * one login with the registered account and one version command; one unit alone until one of that account's units is
 * enrolled, then at most {@value F5BigIpRead#MAX_CONCURRENT_RUNS} at once. An enrolled one gets the regular read: one unit
 * per start, refused while another F5 login of the same credential reference runs. While that reference's credential failure
 * alert is open (a login was refused) the masked persona starts no read, and a {@code security_admin} starts one unit alone:
 * the login that succeeds closes the alert (contract 4.3). While it is open a confirm starts alone too. The other kinds have
 * no read. A start that belongs to a bulk action says so ({@code run}): for an F5 it is refused while the account is held,
 * and for a unit whose own last login was refused; both can still be started one by one. A Cisco IOS XR or IOS router (PO
 * 2026-12-26) works like an F5 on refusals: a {@code DRAFT} one gets its confirm (the whole read, whose chassis serial becomes
 * the identity), an enrolled one the read; the routers share the source limit; after a refused login of a kind only a
 * {@code security_admin} starts, one router alone. The daily read takes enrolled routers too.
 */
@RestController
public final class GenericDeviceReadController {

    private final DeviceRepository devices;
    private final JobAdmissionService admission;
    private final ApicSourceJobs apicJobs;
    private final SwitchConfigRepository configurations;
    private final String approvedSwitchId;
    private final CredentialFailureAlertRepository alerts;
    private final F5LoginHistory logins;
    private RouterLoginHold routerHold = RouterLoginHold.NONE;
    private F5LoginHistory routerLogins = F5LoginHistory.NONE;

    @Autowired
    public GenericDeviceReadController(DeviceRepository devices, JobAdmissionService admission, TransactionBoundary transactions) {
        this(devices, admission, ApicSourceJobs.of(transactions), new JooqSwitchConfigRepository(transactions),
                OverwatchEnv.get(NxosSwitchConfigRead.APPROVED_DEVICE_SETTING),
                new JooqCredentialFailureAlertRepository(transactions),
                F5LoginHistory.of(transactions, F5BigIpRead.LOGIN_JOB_TYPES));
        withRouterLogins(RouterLoginHold.of(transactions, CiscoRouterRead.LOGIN_JOB_TYPES,
                Arrays.stream(JobState.values()).filter(state -> !state.isTerminal()).map(Enum::name).toList()),
                F5LoginHistory.of(transactions, CiscoRouterRead.LOGIN_JOB_TYPES));
    }

    GenericDeviceReadController withRouterLogins(RouterLoginHold hold, F5LoginHistory history) {
        this.routerHold = hold;
        this.routerLogins = history;
        return this;
    }

    GenericDeviceReadController(DeviceRepository devices, JobAdmissionService admission, ApicSourceJobs apicJobs) {
        this(devices, admission, apicJobs, null, null);
    }

    GenericDeviceReadController(DeviceRepository devices, JobAdmissionService admission, ApicSourceJobs apicJobs,
            SwitchConfigRepository configurations, String approvedSwitchId) {
        this(devices, admission, apicJobs, configurations, approvedSwitchId, CredentialFailureAlertRepository.NONE);
    }

    GenericDeviceReadController(DeviceRepository devices, JobAdmissionService admission, ApicSourceJobs apicJobs,
            SwitchConfigRepository configurations, String approvedSwitchId, CredentialFailureAlertRepository alerts) {
        this(devices, admission, apicJobs, configurations, approvedSwitchId, alerts, F5LoginHistory.NONE);
    }

    GenericDeviceReadController(DeviceRepository devices, JobAdmissionService admission, ApicSourceJobs apicJobs,
            SwitchConfigRepository configurations, String approvedSwitchId, CredentialFailureAlertRepository alerts,
            F5LoginHistory logins) {
        this.logins = logins;
        this.alerts = alerts;
        this.approvedSwitchId = approvedSwitchId;
        this.devices = devices;
        this.admission = admission;
        this.apicJobs = apicJobs;
        this.configurations = configurations;
    }

    /**
     * "Read configuration" on the switch's page (PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT): the one literal, in a
     * job of its own, by hand. Only an enrolled Cisco NX-OS switch, and only the one the approval names.
     */
    @PostMapping("/api/v2/generic-device-reads/{deviceId}/configuration")
    public ResponseEntity<Map<String, Object>> readConfiguration(@PathVariable String deviceId, HttpServletRequest request) {
        DeviceRecord device = devices.find(deviceId).filter(d -> GenericDevices.isGeneric(d.vendorHint())).orElse(null);
        if (device == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "NOT_A_GENERIC_DEVICE"));
        }
        if (!NxosSwitchConfigRead.VENDOR.equals(device.vendorHint())) return refused("NO_CONFIGURATION_READ_FOR_THIS_KIND");
        if (device.disabled()) return refused("DEVICE_DISABLED");
        if (device.enrollmentState() != DeviceEnrollmentState.ENROLLED) return refused("DEVICE_NOT_ENROLLED");
        if (!NxosSwitchConfigRead.approvedFor(approvedSwitchId, deviceId)) return refused("APPROVAL_COVERS_ONE_SWITCH");
        boolean running = configurations.lastJob(deviceId, List.of(NxosSwitchConfigRead.CAPABILITY))
                .filter(job -> !JobState.valueOf(job.state()).isTerminal()).isPresent();
        if (running) return refused("RUN_ALREADY_ACTIVE");
        return submit(NxosSwitchConfigRead.CAPABILITY, deviceId, "CONFIGURATION_READ_REQUESTED", request,
                ActionRegistry.GENERIC_DEVICE_CONFIGURATION_READ_RUN, "");
    }

    /** One unit started by a person, by itself. */
    ResponseEntity<Map<String, Object>> read(String deviceId, HttpServletRequest request) {
        return read(deviceId, null, request);
    }

    @PostMapping("/api/v2/generic-device-reads/{deviceId}")
    public ResponseEntity<Map<String, Object>> read(@PathVariable String deviceId,
            @RequestParam(name = "run", required = false) String run, HttpServletRequest request) {
        if (run != null && !F5LoginHistory.RUN_ID.matcher(run).matches()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", "INVALID_RUN"));
        }
        DeviceRecord device = devices.find(deviceId).filter(d -> GenericDevices.isGeneric(d.vendorHint())).orElse(null);
        if (device == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "NOT_A_GENERIC_DEVICE"));
        }
        boolean apic = ApicRead.VENDOR.equals(device.vendorHint());
        boolean netscaler = NetscalerRead.VENDOR.equals(device.vendorHint());
        boolean source = apic || netscaler;
        boolean draft = device.enrollmentState() == DeviceEnrollmentState.DRAFT;
        boolean f5 = F5BigIpRead.VENDOR.equals(device.vendorHint());
        boolean router = CiscoRouterRead.VENDORS.contains(device.vendorHint());
        if (!source && !f5 && !router && !NxosSwitchRead.VENDOR.equals(device.vendorHint())) {
            return refused("NO_REGULAR_READ_FOR_THIS_KIND");
        }
        if (device.disabled()) return refused("DEVICE_DISABLED");
        if (f5) {
            if (!draft && !device.enrollmentState().permitsReadCollection()) return refused("DEVICE_NOT_ENROLLED");
            if (apicJobs.running(deviceId)) return refused("RUN_ALREADY_ACTIVE");
            String reference = device.credentialReferenceId();
            boolean held = reference != null && alerts.hasOpenAlert(reference);
            // The rest of a bulk action stops at the hold and leaves a refused unit alone; a single start never does.
            if (run != null) {
                if (logins.unit(deviceId).lastLoginRefused()) return refused("F5_LOGIN_REFUSED_LAST_TIME");
                if (reference != null && alerts.isHeld(reference)) return refused("F5_CREDENTIAL_HOLD");
            }
            if (draft) {
                int limit = !held && anF5UnitHasLoggedIn(reference) ? F5BigIpRead.MAX_CONCURRENT_RUNS : 1;
                if (apicJobs.activeF5Logins() >= limit) return refused("SOURCE_RUN_LIMIT_REACHED");
            } else {
                // The account is shared: after a refused login only a person may try it again, on one unit (contract 4.3).
                if (held && PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return refused("F5_CREDENTIAL_HOLD");
                if (held && apicJobs.activeF5Logins() > 0) return refused("SOURCE_RUN_LIMIT_REACHED");
                if (apicJobs.f5LoginRunning(reference)) return refused("F5_CREDENTIAL_IN_USE");
            }
        }
        if (source) {
            if (!draft && !device.enrollmentState().permitsReadCollection()) return refused("DEVICE_NOT_ENROLLED");
            if (apicJobs.running(deviceId)) return refused("RUN_ALREADY_ACTIVE");
            if (!draft && apicJobs.activeReads() >= ApicRead.MAX_CONCURRENT_RUNS) return refused("SOURCE_RUN_LIMIT_REACHED");
        }
        if (router) {
            if (!draft && !device.enrollmentState().permitsReadCollection()) return refused("DEVICE_NOT_ENROLLED");
            if (apicJobs.running(deviceId)) return refused("RUN_ALREADY_ACTIVE");
            boolean held = routerHold.held(device.vendorHint());
            // After a refused login only a person may try the account again, on one router (decision section 2).
            if (run != null && routerLogins.unit(deviceId).lastLoginRefused()) return refused("ROUTER_LOGIN_REFUSED_LAST_TIME");
            if (held && (run != null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request))) {
                return refused("ROUTER_LOGIN_HOLD");
            }
            if (held && routerHold.active(device.vendorHint())) return refused("SOURCE_RUN_LIMIT_REACHED");
            if (apicJobs.activeReads() >= ApicRead.MAX_CONCURRENT_RUNS) return refused("SOURCE_RUN_LIMIT_REACHED");
        }
        String capability = router ? (draft ? CiscoRouterRead.CONFIRM_CAPABILITY : CiscoRouterRead.CAPABILITY)
                : f5 ? (draft ? ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP : F5BigIpRead.CAPABILITY)
                : apic ? (draft ? ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_APIC : ApicRead.CAPABILITY)
                : netscaler ? (draft ? ConfirmCapabilityIds.DEVICE_CONFIRM_CITRIX_ADC : NetscalerRead.CAPABILITY)
                : draft ? ConfirmCapabilityIds.DEVICE_CONFIRM_CISCO_NXOS : NxosSwitchRead.CAPABILITY;
        return submit(capability, deviceId, draft ? "CONFIRM_REQUESTED" : "READ_REQUESTED", request,
                ActionRegistry.GENERIC_DEVICE_READ_RUN, (f5 || router) && run != null ? ":bulk:" + run : "");
    }

    /** An enrolled F5 unit with the same credential reference: that account has already logged in. */
    private boolean anF5UnitHasLoggedIn(String credentialReferenceId) {
        return devices.listGeneric().stream()
                .filter(unit -> F5BigIpRead.VENDOR.equals(unit.vendorHint())
                        && unit.enrollmentState() == DeviceEnrollmentState.ENROLLED)
                .anyMatch(unit -> devices.find(unit.deviceId())
                        .filter(record -> Objects.equals(record.credentialReferenceId(), credentialReferenceId))
                        .isPresent());
    }

    private ResponseEntity<Map<String, Object>> submit(String capability, String deviceId, String outcome,
            HttpServletRequest request, String actionId, String runSuffix) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        AdmissionResult result = admission.submit(capability, deviceId,
                capability + ":" + deviceId + ":" + UUID.randomUUID() + runSuffix, actor, actionId);
        return switch (result) {
            case AdmissionResult.Admitted admitted -> accepted(outcome, admitted.jobId());
            case AdmissionResult.Deduplicated deduplicated -> accepted(outcome, deduplicated.jobId());
            case AdmissionResult.Refused refused -> ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", refused.code(), "message", refused.reason()));
        };
    }

    private static ResponseEntity<Map<String, Object>> refused(String code) {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", code));
    }

    private static ResponseEntity<Map<String, Object>> accepted(String outcome, String jobId) {
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of("outcome", outcome, "job_id", jobId));
    }
}
