package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.service.device.diagnostic.DiagnosticService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import org.springframework.web.server.ResponseStatusException;

/** Typed class-0 diagnostic jobs; command text never originates in a client request. */
@RestController
public final class DiagnosticController {
    private final DiagnosticService service;
    private final RbacEvaluator rbac;

    public DiagnosticController(DiagnosticService service, RbacEvaluator rbac) {
        this.service = service;
        this.rbac = rbac;
    }

    /** Cisco Nexus command measurement (PO 2026-12-16); absent in a context without it, then the typed intent is refused. */
    private NexusMeasurementService nexusMeasurement;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setNexusMeasurement(NexusMeasurementService nexusMeasurement) {
        this.nexusMeasurement = nexusMeasurement;
    }

    /** One-time Check Point hit-count retention measurement (PO 2026-12-16); absent in a context without it, then the typed intent is refused. */
    private CpHitCountRetentionMeasurementService cpRetentionMeasurement;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setCpRetentionMeasurement(CpHitCountRetentionMeasurementService cpRetentionMeasurement) {
        this.cpRetentionMeasurement = cpRetentionMeasurement;
    }

    /** F5 BIG-IP command measurement (PO 2026-12-17); absent in a context without it, then the typed intent is refused. */
    private F5MeasurementService f5Measurement;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setF5Measurement(F5MeasurementService f5Measurement) {
        this.f5Measurement = f5Measurement;
    }

    /** Cisco ACI APIC command measurement (PO 2026-12-17); absent in a context without it, then the typed intent is refused. */
    private ApicMeasurementService apicMeasurement;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setApicMeasurement(ApicMeasurementService apicMeasurement) {
        this.apicMeasurement = apicMeasurement;
    }

    /** Citrix ADC command measurement (PO 2026-12-23); absent in a context without it, then the typed intent is refused. */
    private CitrixAdcMeasurementService citrixAdcMeasurement;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setCitrixAdcMeasurement(CitrixAdcMeasurementService citrixAdcMeasurement) {
        this.citrixAdcMeasurement = citrixAdcMeasurement;
    }

    /** Cisco router command trial (PO 2026-12-26); absent in a context without it, then the typed intent is refused. */
    private RouterTrialService routerTrial;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRouterTrial(RouterTrialService routerTrial) {
        this.routerTrial = routerTrial;
    }

    /** One record for the whole answer, so the replay viewer's masking pass runs over each command set once. */
    public record TargetsBody(java.util.List<DiagnosticService.TargetOption> targets,
            java.util.List<java.util.List<Map<String, Object>>> commandSets, boolean canExecute) {
    }

    @GetMapping("/api/v2/diagnostics/targets")
    public ResponseEntity<?> targets(HttpServletRequest request) {
        requireReadAccess(request);
        var list = service.targets(isMasked(request));
        return ResponseEntity.ok(new TargetsBody(list.targets(), list.commandSets(),
                isMasked(request) || isAdministrator(request)));
    }

    @GetMapping("/api/v2/diagnostics/ports")
    public ResponseEntity<?> ports(@RequestParam("device_id") String deviceId, HttpServletRequest request) {
        requireReadAccess(request);
        return ResponseEntity.ok(Map.of("ports", service.ports(deviceId)));
    }

    @GetMapping("/api/v2/diagnostics/preview")
    public ResponseEntity<?> preview(@RequestParam("device_id") String deviceId, @RequestParam String port,
            HttpServletRequest request) {
        requireReadAccess(request);
        return service.preview(deviceId, port, isMasked(request)).<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", "DIAGNOSTIC_TARGET_UNAVAILABLE")));
    }

    public ResponseEntity<?> history(String deviceId, int page, HttpServletRequest request) {
        return history(deviceId, page, "", "", request);
    }

    @GetMapping("/api/v2/diagnostics/history")
    public ResponseEntity<?> history(@RequestParam(value="device_id",required=false) String deviceId,
            @RequestParam(value="page",defaultValue="0") int page,
            @RequestParam(value="sort",defaultValue="") String sort,
            @RequestParam(value="order",defaultValue="") String order,
            HttpServletRequest request) {
        requireReadAccess(request);
        try {
            com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao.diagnosticOrderBy(sort, order);
            var runs = (sort == null || sort.isBlank()) && (order == null || order.isBlank())
                    ? service.history(deviceId,page,isMasked(request))
                    : service.history(deviceId,page,isMasked(request),sort,order);
            return ResponseEntity.ok(Map.of("runs",runs));
        } catch (IllegalArgumentException invalid) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_QUERY"));
        }
    }

    @PostMapping("/api/v2/diagnostics")
    public ResponseEntity<?> run(@RequestBody Map<String, Object> request, HttpServletRequest servletRequest) {
        if (request.containsKey("job_type")) {
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement.CAPABILITY.equals(request.get("job_type"))) {
                return cpRetentionMeasurement(request, servletRequest);
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.CAPABILITY.equals(request.get("job_type"))
                    || com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.CAPABILITY.equals(request.get("job_type"))) {
                return f5Measurement(request, servletRequest);
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.CAPABILITY.equals(request.get("job_type"))) {
                return apicMeasurement(request, servletRequest);
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.CAPABILITY.equals(request.get("job_type"))) {
                return citrixAdcMeasurement(request, servletRequest);
            }
            if (com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.CAPABILITY.equals(request.get("job_type"))) {
                return routerTrial(request, servletRequest);
            }
            return nexusMeasurement(request, servletRequest);
        }
        if (Set.of("device_id","gate_id","parameter","request_id").containsAll(request.keySet())
                && request.get("device_id") instanceof String deviceId
                && request.get("gate_id") instanceof String gateId
                && (!request.containsKey("request_id") || request.get("request_id") instanceof String)
                && (!request.containsKey("parameter") || request.get("parameter") instanceof String)) {
            String actor=(String)servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
            String requestId = request.containsKey("request_id") ? (String)request.get("request_id")
                : java.util.UUID.randomUUID().toString();
            return admitted(isMasked(servletRequest)
                    ? service.submitRead(deviceId,gateId,(String)request.get("parameter"),requestId,actor,true)
                    : service.submitRead(deviceId,gateId,(String)request.get("parameter"),requestId,actor));
        }
        if (isMasked(servletRequest)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("code", "DIAGNOSTIC_RUN_NOT_PERMITTED"));
        }
        if (!request.keySet().equals(Set.of("device_id", "port", "request_id"))
                || !(request.get("device_id") instanceof String deviceId)
                || !(request.get("port") instanceof String port)
                || !(request.get("request_id") instanceof String requestId)) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_REQUEST"));
        }
        String actor = (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        AdmissionResult result = service.submit(deviceId, port, requestId, actor);
        return switch (result) {
            case AdmissionResult.Admitted admitted -> ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of("job_id", admitted.jobId()));
            case AdmissionResult.Deduplicated deduplicated -> ResponseEntity.status(HttpStatus.ACCEPTED)
                    .body(Map.of("job_id", deduplicated.jobId()));
            case AdmissionResult.Refused refused -> ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", refused.code()));
        };
    }

    @GetMapping("/api/v2/diagnostics/{jobId}")
    public ResponseEntity<?> result(@PathVariable String jobId, HttpServletRequest request) {
        requireReadAccess(request);
        return service.output(jobId,(String)request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE),isMasked(request)).<ResponseEntity<?>>map(body -> ResponseEntity.ok().cacheControl(org.springframework.http.CacheControl.noStore()).body(body))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("code", "NOT_FOUND")));
    }

    /**
     * Typed intent {@code {"job_type": "nexus_command_measurement", "device_id": "<opaque id>", "request_id": "<uuid>"?}}: one
     * Cisco Nexus command measurement (PO 2026-12-16, NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md). Started by a security_admin
     * only: the route admits security_admin and the aiview persona, and the aiview persona is refused here. No command, row or
     * literal is accepted from the client; the server setting decides which rows run.
     */
    private ResponseEntity<?> nexusMeasurement(Map<String, Object> request, HttpServletRequest servletRequest) {
        if (!Set.of("job_type", "device_id", "request_id").containsAll(request.keySet())
                || !(request.get("job_type") instanceof String jobType)
                || !com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.CAPABILITY.equals(jobType)
                || !(request.get("device_id") instanceof String deviceId)
                || (request.containsKey("request_id") && !(request.get("request_id") instanceof String))) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_REQUEST"));
        }
        if (isMasked(servletRequest) || !isAdministrator(servletRequest)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("code", "NEXUS_MEASUREMENT_NOT_PERMITTED"));
        }
        if (nexusMeasurement == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", "NEXUS_MEASUREMENT_UNAVAILABLE"));
        }
        String actor = (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return admitted(nexusMeasurement.submit(deviceId, (String) request.get("request_id"), actor));
    }

    /**
     * Typed intent {@code {"job_type": "apic_command_measurement", "device_id": "<opaque id>", "request_id": "<uuid>"?}}: one Cisco
     * ACI APIC request measurement (PO 2026-12-17, ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md). Started by a security_admin or
     * the aiview persona (PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS). No request, row, class, path or literal
     * is accepted from the client; the server setting decides which rows run.
     */
    private ResponseEntity<?> apicMeasurement(Map<String, Object> request, HttpServletRequest servletRequest) {
        if (!Set.of("job_type", "device_id", "request_id").containsAll(request.keySet())
                || !(request.get("device_id") instanceof String deviceId)
                || (request.containsKey("request_id") && !(request.get("request_id") instanceof String))) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_REQUEST"));
        }
        if (!isMasked(servletRequest) && !isAdministrator(servletRequest)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("code", "APIC_MEASUREMENT_NOT_PERMITTED"));
        }
        if (apicMeasurement == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", "APIC_MEASUREMENT_UNAVAILABLE"));
        }
        String actor = (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return admitted(apicMeasurement.submit(deviceId, (String) request.get("request_id"), actor));
    }

    /**
     * Typed intent {@code {"job_type": "cp_hitcount_retention_measurement", "device_id": "<opaque id>", "request_id": "<uuid>"?}}:
     * the one Check Point hit-count retention measurement (PO 2026-12-16). Started by a security_admin only: the route admits
     * security_admin and the aiview persona, and the aiview persona is refused here. No command, domain or literal is accepted from
     * the client; the one domain is the id the worker's server setting names.
     */
    private ResponseEntity<?> cpRetentionMeasurement(Map<String, Object> request, HttpServletRequest servletRequest) {
        if (!Set.of("job_type", "device_id", "request_id").containsAll(request.keySet())
                || !(request.get("device_id") instanceof String deviceId)
                || (request.containsKey("request_id") && !(request.get("request_id") instanceof String))) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_REQUEST"));
        }
        if (isMasked(servletRequest) || !isAdministrator(servletRequest)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("code", "CP_RETENTION_MEASUREMENT_NOT_PERMITTED"));
        }
        if (cpRetentionMeasurement == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", "CP_RETENTION_MEASUREMENT_UNAVAILABLE"));
        }
        String actor = (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return admitted(cpRetentionMeasurement.submit(deviceId, (String) request.get("request_id"), actor));
    }

    /**
     * Typed intent {@code {"job_type": "f5_bigip_command_measurement", "device_id": "<opaque id>", "request_id": "<uuid>"?}}: one
     * F5 BIG-IP request measurement (PO 2026-12-17, F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md). Started by a security_admin or
     * the aiview persona (PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS). No request, row, path or literal is
     * accepted from the client; the server setting decides which rows run. The job type
     * {@code f5_bigip_ssh_measurement} (PO 2026-12-24) is the SSH form, admitted the same way.
     */
    private ResponseEntity<?> f5Measurement(Map<String, Object> request, HttpServletRequest servletRequest) {
        if (!Set.of("job_type", "device_id", "request_id").containsAll(request.keySet())
                || !(request.get("device_id") instanceof String deviceId)
                || (request.containsKey("request_id") && !(request.get("request_id") instanceof String))) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_REQUEST"));
        }
        if (!isMasked(servletRequest) && !isAdministrator(servletRequest)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("code", "F5_MEASUREMENT_NOT_PERMITTED"));
        }
        if (f5Measurement == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", "F5_MEASUREMENT_UNAVAILABLE"));
        }
        String actor = (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        String requestId = (String) request.get("request_id");
        return admitted(com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.CAPABILITY.equals(request.get("job_type"))
                ? f5Measurement.submitSsh(deviceId, requestId, actor, isMasked(servletRequest))
                : f5Measurement.submit(deviceId, requestId, actor));
    }

    /**
     * Typed intent {@code {"job_type": "citrix_adc_command_measurement", "device_id": "<opaque id>", "request_id": "<uuid>"?}}:
     * one Citrix ADC request measurement (PO 2026-12-23, CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md). Started by a
     * security_admin or the aiview persona, like the F5 one; no request, row, path or literal is accepted from the client.
     */
    private ResponseEntity<?> citrixAdcMeasurement(Map<String, Object> request, HttpServletRequest servletRequest) {
        if (!Set.of("job_type", "device_id", "request_id").containsAll(request.keySet())
                || !(request.get("device_id") instanceof String deviceId)
                || (request.containsKey("request_id") && !(request.get("request_id") instanceof String))) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_REQUEST"));
        }
        if (!isMasked(servletRequest) && !isAdministrator(servletRequest)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("code", "CITRIX_MEASUREMENT_NOT_PERMITTED"));
        }
        if (citrixAdcMeasurement == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", "CITRIX_MEASUREMENT_UNAVAILABLE"));
        }
        String actor = (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return admitted(citrixAdcMeasurement.submit(deviceId, (String) request.get("request_id"), actor));
    }

    /**
     * Typed intent {@code {"job_type": "router_command_trial", "device_id": "<opaque id>", "request_id": "<uuid>"?}}: one trial
     * of the approved read commands on one Cisco router (PO 2026-12-26). Started by a security_admin or the aiview persona
     * (PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS). No command, row or literal is accepted from the client.
     */
    private ResponseEntity<?> routerTrial(Map<String, Object> request, HttpServletRequest servletRequest) {
        if (!Set.of("job_type", "device_id", "request_id").containsAll(request.keySet())
                || !(request.get("device_id") instanceof String deviceId)
                || (request.containsKey("request_id") && !(request.get("request_id") instanceof String))) {
            return ResponseEntity.badRequest().body(Map.of("code", "INVALID_DIAGNOSTIC_REQUEST"));
        }
        boolean administrator = !isMasked(servletRequest) && isAdministrator(servletRequest);
        if (!isMasked(servletRequest) && !administrator) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("code", "ROUTER_TRIAL_NOT_PERMITTED"));
        }
        if (routerTrial == null) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("code", "ROUTER_TRIAL_UNAVAILABLE"));
        }
        String actor = (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return admitted(routerTrial.submit(deviceId, (String) request.get("request_id"), actor, administrator));
    }

    private static ResponseEntity<?> admitted(AdmissionResult result) {
        return switch(result) {
            case AdmissionResult.Admitted a -> ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of("job_id",a.jobId()));
            case AdmissionResult.Deduplicated d -> ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of("job_id",d.jobId()));
            case AdmissionResult.Refused r -> ResponseEntity.status("DIAGNOSTIC_RUN_NOT_PERMITTED".equals(r.code())
                    ? HttpStatus.FORBIDDEN : HttpStatus.CONFLICT).body(Map.of("code",r.code()));
        };
    }

    private static boolean isMasked(HttpServletRequest request) {
        return PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
    }

    private boolean isAdministrator(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return actor != null && rbac.evaluate(actor, java.util.Optional.of(RoleToken.SECURITY_ADMIN),
                java.time.Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    /**
     * Module structure step 2 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4 row 8): the diagnostic reads belong to
     * every role {@code fmg_diagnostic_read} admits (security_admin, operation_admin, operator, viewer, and aiview with the
     * masked projection); running a diagnostic stays security_admin or aiview ({@code canExecute}).
     */
    private boolean holdsDiagnosticRead(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return actor != null && rbac.evaluateAny(actor,
                com.securityexpert.nexus.ui2.service.security.ActionRegistry.OPERATIONS_READ_ROLES,
                java.time.Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    private void requireReadAccess(HttpServletRequest request) {
        if (request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE) == null
                || (!isMasked(request) && !isAdministrator(request) && !holdsDiagnosticRead(request))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "DIAGNOSTIC_ACCESS_REQUIRED");
        }
    }
}
