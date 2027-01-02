package com.securityexpert.nexus.ui2.service.device;
// 14I MS-1

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonProperty;

import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.PanSystemInfoRetirement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository.BackupDisposition;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository.DeleteResult;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRow;
import com.securityexpert.nexus.ui2.service.device.DeviceAddSingleService;
import com.securityexpert.nexus.ui2.service.device.DeviceDeletionService;
import com.securityexpert.nexus.ui2.service.device.DeviceQueryService;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiCaller;

/**
 * Single-device add and its two read routes (WORKER.md "Routes" --
 * NXS-LOCAL-0158 closes the three gaps NXS-LOCAL-0157's SESSION_CLOSE
 * named). Gated by {@link GateChainInterceptor} through {@code
 * SecurityWebMvcConfig}'s route map -- this class performs no authorization
 * check of its own. Every JSON key below is exactly what {@code
 * adminApi.ts} (the fixed side of this contract) declares.
 */
@RestController
public final class DeviceRegistrationController {

    public record AddSingleRequest(
            @JsonProperty("address") String address,
            @JsonProperty("role") String role,
            @JsonProperty("vendor") String vendor,
            @JsonProperty("credential_reference_id") String credentialReferenceId,
            @JsonProperty("export_passphrase_credential_reference_id") String exportPassphraseCredentialReferenceId) {
    }

    /** One item of {@code POST /devices/add-batch}: add-single's fields (no export passphrase) plus a declared name (V401). */
    public record AddBatchItem(
            @JsonProperty("address") String address,
            @JsonProperty("role") String role,
            @JsonProperty("vendor") String vendor,
            @JsonProperty("credential_reference_id") String credentialReferenceId,
            @JsonProperty("declared_name") String declaredName,
            @JsonProperty("declared_name_source") String declaredNameSource) {
    }

    public record DeleteRequest(@JsonProperty("backup_disposition") BackupDisposition backupDisposition) {
    }

    private final DeviceAddSingleService deviceAddSingleService;
    private final DeviceDeletionService deviceDeletionService;
    private final DeviceQueryService deviceQueryService;
    private final DevicePlatformFactsRepository platformFactsRepository;
    private com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository policyInstallRepository =
            com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository.NONE;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setPolicyInstallRepository(com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository repository) {
        this.policyInstallRepository = repository;
    }

    /** The installed policy (V60): name, install time as reported and parsed, and when it was read; null when unread. */
    static void putPolicyInstall(Map<String, Object> body,
            Optional<com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall> p) {
        body.put("policy_name", p.flatMap(com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall::policyName).orElse(null));
        body.put("policy_installed_at", p.flatMap(com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall::installedAt)
                .map(Object::toString).orElse(null));
        body.put("policy_installed_at_text", p.flatMap(com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall::installedAtText)
                .orElse(null));
        body.put("policy_read_at", p.flatMap(com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall::observedAt)
                .map(Object::toString).orElse(null));
    }
    private com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheckRepository identityCheckRepository =
            com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheckRepository.NONE;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setIdentityCheckRepository(com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheckRepository repository) {
        this.identityCheckRepository = repository;
    }

    /**
     * "Identity verified" on the device header follows the worker's last pinned-identity comparison (PO decision
     * 2026-10-18, V165), never enrollment alone: VERIFIED (it matched), MISMATCH (it did not, or the recorded
     * first-contact identity is in conflict), NOT_VERIFIED (never compared, first use, or a transport with no pin).
     * Only verdict words and a time: no fingerprint, key or address.
     */
    static Map<String, Object> toIdentityCheckBody(
            com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheck check) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("state", check.state().name());
        body.put("basis", check.basis());
        body.put("first_use", check.verdict().filter("FIRST_USE"::equals).isPresent());
        body.put("checked_at", check.checkedAt().map(Object::toString).orElse(null));
        return body;
    }

    private Map<String, Object> identityCheckBody(String deviceId,
            Map<String, com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheck> all) {
        return toIdentityCheckBody(all.getOrDefault(deviceId,
                com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheck.none(deviceId)));
    }

    private com.securityexpert.nexus.ui2.service.overview.OverviewService overviewService;

    /** V401: declared names (presentation only), merged into the list and detail; never an identity. */
    private com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository declaredNameRepository =
            com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository.NONE;
    private DeviceAddBatchService deviceAddBatchService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setDeclaredNames(com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository repository,
            DeviceAddBatchService batchService) {
        this.declaredNameRepository = repository;
        this.deviceAddBatchService = batchService;
    }

    /**
     * The declared name of a device (V401), shown by the registry only while the device has no observed hostname: {@code
     * declared_name} and {@code declared_name_source} are always present as keys (null when none is declared or when the device
     * reports its own hostname), and {@code name_basis} says which name the row carries -- {@code observed}, {@code declared} or
     * {@code null} (neither). Presentation only: an observed hostname always wins, and nothing joins on the declared name. The aiview
     * projection masks {@code declared_name} like a hostname.
     */
    static void putDeclaredName(Map<String, Object> body, Optional<String> observedHostname,
            Optional<com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository.DeclaredName> declared) {
        boolean observed = observedHostname.filter(h -> !h.isBlank()).isPresent();
        boolean showDeclared = !observed && declared.isPresent();
        body.put("declared_name", showDeclared ? declared.get().name() : null);
        body.put("declared_name_source", showDeclared ? declared.get().source() : null);
        body.put("name_basis", observed ? "observed" : showDeclared ? "declared" : null);
    }

    /** V77: the onboarding flow (docs/design/DEVICE_ONBOARDING_FLOW_CONTRACT.md). */
    private com.securityexpert.nexus.ui2.persistence.device.DeviceOnboardingRepository onboardingRepository =
            com.securityexpert.nexus.ui2.persistence.device.DeviceOnboardingRepository.NONE;
    private com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService onboardingFlowService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setOnboarding(com.securityexpert.nexus.ui2.persistence.device.DeviceOnboardingRepository repository,
            com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService flowService) {
        this.onboardingRepository = repository;
        this.onboardingFlowService = flowService;
    }

    /** {@code null} for a device with no flow (enrolled before V77) -- treated as onboarded. */
    static Map<String, Object> toOnboardingBody(com.securityexpert.nexus.ui2.persistence.device.DeviceOnboarding flow) {
        if (flow == null) {
            return null;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("state", flow.state());
        body.put("step", flow.step());
        body.put("step_number", flow.stepNumber());
        body.put("step_total", 3);
        body.put("step_job_id", flow.stepJobId().orElse(null));
        body.put("reason", flow.reason().orElse(null));
        body.put("skipped", flow.skipped() == null || flow.skipped().isBlank() ? List.of()
                : List.of(flow.skipped().split(",")));
        body.put("source", flow.source());
        body.put("started_at", flow.startedAt() == null ? null : flow.startedAt().toString());
        body.put("completed_at", flow.completedAt().map(Object::toString).orElse(null));
        return body;
    }

    /** Re-admits only the step a STOPPED onboarding flow stopped at. */
    @PostMapping("/devices/{deviceId}/onboarding/retry")
    public ResponseEntity<Map<String, Object>> retryOnboarding(@PathVariable String deviceId,
            HttpServletRequest servletRequest) {
        if (onboardingFlowService == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "NOT_FOUND"));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        return switch (onboardingFlowService.retry(deviceId, actingUser(servletRequest))) {
            case com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService.RetryOutcome.Retried r -> {
                body.put("admitted", true);
                body.put("step", r.step());
                body.put("job_id", r.jobId());
                yield ResponseEntity.ok(body);
            }
            case com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService.RetryOutcome.NotFound n -> {
                body.put("error", "NOT_FOUND");
                yield ResponseEntity.status(HttpStatus.NOT_FOUND).body(body);
            }
            case com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService.RetryOutcome.NotStopped n -> {
                body.put("error", "NOT_STOPPED");
                yield ResponseEntity.status(HttpStatus.CONFLICT).body(body);
            }
            case com.securityexpert.nexus.ui2.service.device.onboarding.OnboardingFlowService.RetryOutcome.Refused r -> {
                body.put("error", "ADMISSION_REFUSED");
                body.put("code", r.code());
                body.put("reason", r.reason());
                yield ResponseEntity.status(HttpStatus.CONFLICT).body(body);
            }
        };
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setOverviewService(com.securityexpert.nexus.ui2.service.overview.OverviewService overviewService) {
        this.overviewService = overviewService;
    }

    public DeviceRegistrationController(DeviceAddSingleService deviceAddSingleService,
            DeviceDeletionService deviceDeletionService,
            DeviceQueryService deviceQueryService) {
        this(deviceAddSingleService, deviceDeletionService, deviceQueryService, DevicePlatformFactsRepository.NONE);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public DeviceRegistrationController(DeviceAddSingleService deviceAddSingleService,
            DeviceDeletionService deviceDeletionService,
            DeviceQueryService deviceQueryService,
            DevicePlatformFactsRepository platformFactsRepository) {
        this.deviceAddSingleService = deviceAddSingleService;
        this.deviceDeletionService = deviceDeletionService;
        this.deviceQueryService = deviceQueryService;
        this.platformFactsRepository = platformFactsRepository;
    }

    @PostMapping("/devices/add-single")
    public ResponseEntity<Map<String, Object>> addSingle(@RequestBody AddSingleRequest request,
            HttpServletRequest servletRequest) {
        String actorFingerprint = actingUser(servletRequest);
        DeviceAddSingleService.Outcome outcome = deviceAddSingleService.addSingle(actorFingerprint, request.role(), request.address(),
                request.vendor(), request.credentialReferenceId(),
                java.util.Optional.ofNullable(request.exportPassphraseCredentialReferenceId()));
        return switch (outcome) {
            case DeviceAddSingleService.Outcome.Admitted admitted -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("device_id", admitted.deviceId());
                body.put("job_id", admitted.jobId());
                body.put("enrollment_state", "DRAFT");
                yield ResponseEntity.ok(body);
            }
            case DeviceAddSingleService.Outcome.ValidationFailed failed -> {
                // codes only, never an address or credential (2026-09-24: refusals left no trace to diagnose from)
                java.util.logging.Logger.getLogger(DeviceRegistrationController.class.getName())
                        .info("[DEVICE_ADD] refused VALIDATION_FAILED " + failed.reasonCode());
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", "VALIDATION_FAILED");
                body.put("reason_code", failed.reasonCode());
                yield ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(body);
            }
            case DeviceAddSingleService.Outcome.AdmissionRefused refused -> {
                java.util.logging.Logger.getLogger(DeviceRegistrationController.class.getName())
                        .info("[DEVICE_ADD] refused ADMISSION_REFUSED " + refused.code());
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", "ADMISSION_REFUSED");
                body.put("code", refused.code());
                body.put("reason", refused.reason());
                yield ResponseEntity.status(HttpStatus.CONFLICT).body(body);
            }
        };
    }

    /**
     * PO 2026-12-16: many devices in one call, each with a declared name (V401), security_admin only (route gate {@code
     * device_register_batch}). At most {@link DeviceAddBatchService#MAX_ITEMS} items; each item takes the add-single path in its own
     * transaction and gets its own outcome (codes only), so a duplicate or invalid item is refused alone. 200 with the per-item
     * outcomes whenever the batch ran (even if every item was refused); 422 when the batch itself is empty or too large.
     */
    @PostMapping("/devices/add-batch")
    public ResponseEntity<Map<String, Object>> addBatch(@RequestBody(required = false) List<AddBatchItem> request,
            HttpServletRequest servletRequest) {
        if (deviceAddBatchService == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "NOT_FOUND"));
        }
        List<DeviceAddBatchService.Item> items = request == null ? List.of() : request.stream()
                .map(item -> item == null ? null : new DeviceAddBatchService.Item(item.role(), item.address(), item.vendor(),
                        item.credentialReferenceId(), item.declaredName(), item.declaredNameSource()))
                .toList();
        return switch (deviceAddBatchService.addBatch(actingUser(servletRequest), items)) {
            case DeviceAddBatchService.Outcome.BatchRefused refused -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", "VALIDATION_FAILED");
                body.put("reason_code", refused.reasonCode());
                body.put("max_items", DeviceAddBatchService.MAX_ITEMS);
                yield ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(body);
            }
            case DeviceAddBatchService.Outcome.Completed completed -> {
                List<Map<String, Object>> outcomes = completed.items().stream().map(item -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("index", item.index());
                    row.put("status", item.status());
                    row.put("device_id", item.deviceId());
                    row.put("job_id", item.jobId());
                    row.put("enrollment_state", item.deviceId() == null ? null : "DRAFT");
                    row.put("error", item.error());
                    row.put("code", item.code());
                    return row;
                }).toList();
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("requested", completed.items().size());
                body.put("registered", completed.registered());
                body.put("refused", completed.refused());
                body.put("items", outcomes);
                yield ResponseEntity.ok(body);
            }
        };
    }

    @PostMapping("/devices/{deviceId}/delete")
    public ResponseEntity<Map<String, Object>> deleteDevice(@PathVariable String deviceId,
            @RequestBody(required = false) DeleteRequest request,
            HttpServletRequest servletRequest) {
        BackupDisposition disposition = request == null ? null : request.backupDisposition();
        DeleteResult result = deviceDeletionService.deleteDevice(
                deviceId, disposition, actingUser(servletRequest), ActionRegistry.DEVICE_DELETE);
        if (result.dispositionRequired()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of(
                    "error", "BACKUP_DISPOSITION_REQUIRED",
                    "backup_artefact_count", result.backupArtefactCount()));
        }
        if (!result.deleted()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "NOT_FOUND"));
        }
        return ResponseEntity.ok(Map.of(
                "deleted", true,
                "device_id", deviceId,
                "backup_artefact_count", result.backupArtefactCount()));
    }

    @PostMapping("/devices/{deviceId}/confirm")
    public ResponseEntity<Map<String, Object>> retryConfirm(@PathVariable String deviceId,
            HttpServletRequest servletRequest) {
        String actorFingerprint = actingUser(servletRequest);
        DeviceAddSingleService.Outcome outcome = deviceAddSingleService.retryConfirm(deviceId, actorFingerprint);
        return switch (outcome) {
            case DeviceAddSingleService.Outcome.Admitted admitted -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("admitted", true);
                body.put("device_id", admitted.deviceId());
                body.put("job_id", admitted.jobId());
                yield ResponseEntity.ok(body);
            }
            case DeviceAddSingleService.Outcome.ValidationFailed failed -> {
                // codes only, never an address or credential (2026-09-24: refusals left no trace to diagnose from)
                java.util.logging.Logger.getLogger(DeviceRegistrationController.class.getName())
                        .info("[DEVICE_ADD] refused VALIDATION_FAILED " + failed.reasonCode());
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", "VALIDATION_FAILED");
                body.put("reason_code", failed.reasonCode());
                yield ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).body(body);
            }
            case DeviceAddSingleService.Outcome.AdmissionRefused refused -> {
                java.util.logging.Logger.getLogger(DeviceRegistrationController.class.getName())
                        .info("[DEVICE_ADD] refused ADMISSION_REFUSED " + refused.code());
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", "ADMISSION_REFUSED");
                body.put("code", refused.code());
                body.put("reason", refused.reason());
                yield ResponseEntity.status(HttpStatus.CONFLICT).body(body);
            }
        };
    }

    public ResponseEntity<Map<String, Object>> getDevice(String deviceId) {
        return getDevice(deviceId, vendor -> true);
    }

    /** On the read-only API port a device of a kind the account may not read is not found. */
    @GetMapping("/devices/{deviceId}")
    public ResponseEntity<Map<String, Object>> getDevice(@PathVariable String deviceId, HttpServletRequest request) {
        return getDevice(deviceId, ReadOnlyApiCaller.readableKinds(request));
    }

    private ResponseEntity<Map<String, Object>> getDevice(String deviceId, java.util.function.Predicate<String> readable) {
        DeviceQueryService.DetailOutcome outcome = deviceQueryService.deviceDetail(deviceId, readable);
        if (outcome instanceof DeviceQueryService.DetailOutcome.NotFound) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("error", "NOT_FOUND");
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(body);
        }
        DeviceQueryService.DetailOutcome.Found found = (DeviceQueryService.DetailOutcome.Found) outcome;
        Optional<DevicePlatformFacts> platformFacts = platformFactsRepository.find(deviceId);
        Map<String, Object> body = toDetailBody(found.device(), found.facts(), found.job(),
                platformFacts.flatMap(DevicePlatformFacts::platformFamily));
        putDeclaredName(body, found.facts().observedHostname(), declaredNameRepository.find(deviceId));
        putPlatformFacts(body, platformFacts);
        applyPanSystemInfoRetirement(body, found.device().vendorHint(), found.device().role());
        putPolicyInstall(body, policyInstallRepository.find(deviceId));
        body.put("identity_check", toIdentityCheckBody(identityCheckRepository.find(deviceId)
                .orElse(com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheck.none(deviceId))));
        body.put("onboarding", toOnboardingBody(onboardingRepository.find(deviceId).orElse(null)));
        return ResponseEntity.ok(body);
    }

    public ResponseEntity<Map<String, Object>> listDevices() {
        return listDevices(null);
    }

    /** {@code include=generic} adds the Generic Devices: the registry view, where they are still managed. */
    @GetMapping("/devices")
    public ResponseEntity<Map<String, Object>> listDevices(
            @org.springframework.web.bind.annotation.RequestParam(name = "include", required = false) String include) {
        Map<String, DevicePlatformFacts> platformFacts = platformFactsRepository.findAll();
        Map<String, com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall> policies = policyInstallRepository.findAll();
        Map<String, com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheck> identityChecks = identityCheckRepository.findAll();
        Map<String, com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository.DeclaredName> declaredNames =
                declaredNameRepository.findAll();
        Map<String, java.time.Instant> inventoryAt = overviewService == null ? Map.of() : overviewService.latestInventoryAll();
        Map<String, com.securityexpert.nexus.ui2.persistence.device.DeviceOnboarding> openFlows = new java.util.HashMap<>();
        onboardingRepository.findOpen().forEach(flow -> openFlows.put(flow.deviceId(), flow));
        List<Map<String, Object>> devices = ("generic".equals(include)
                ? deviceQueryService.listRegisteredDevices() : deviceQueryService.listDevices()).stream()
                .map(summary -> {
                    Map<String, Object> body = toSummaryBody(summary,
                            Optional.ofNullable(platformFacts.get(summary.deviceId())).flatMap(DevicePlatformFacts::platformFamily));
                    putPlatformFacts(body, Optional.ofNullable(platformFacts.get(summary.deviceId())));
                    applyPanSystemInfoRetirement(body, summary.vendorHint(), summary.role());
                    putPolicyInstall(body, Optional.ofNullable(policies.get(summary.deviceId())));
                    java.time.Instant inv = inventoryAt.get(summary.deviceId());
                    body.put("inventory_collected_at", inv == null ? null : inv.toString());
                    body.put("identity_check", identityCheckBody(summary.deviceId(), identityChecks));
                    body.put("onboarding", toOnboardingBody(openFlows.get(summary.deviceId())));
                    putDeclaredName(body, summary.observedHostname(), Optional.ofNullable(declaredNames.get(summary.deviceId())));
                    return body;
                })
                .toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("devices", devices);
        return ResponseEntity.ok(body);
    }

    private static String actingUser(HttpServletRequest servletRequest) {
        return (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    private static Map<String, Object> toDetailBody(DeviceRecord device, DeviceConfirmFacts facts,
            Optional<JobRow> job, Optional<String> platform) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_id", device.deviceId());
        body.put("role", device.role());
        body.put("vendor_hint", device.vendorHint());
        body.put("backup_receiver_supported", DeviceQueryService.backupReceiverSupported(
                device.vendorHint(), device.role(), facts.observedModel(), platform));
        body.put("enrollment_state", device.enrollmentState().name());
        body.put("disabled", device.disabled());
        body.put("facts", toFactsBody(facts));
        body.put("peer_follow_outcome", facts.peerFollowOutcome());
        body.put("peer_follow_reason", facts.peerFollowReason().orElse(null));
        body.put("identity_mismatch_state", facts.identityMismatchState());
        body.put("cluster_member_ref", facts.clusterMemberRef().orElse(null));
        body.put("job", job.map(DeviceRegistrationController::toJobBody).orElse(null));
        return body;
    }

    /** {@code null} until the confirm has observed at least one fact -- never an object of all-null fields. */
    private static Map<String, Object> toFactsBody(DeviceConfirmFacts facts) {
        if (facts.observedHostname().isEmpty() && facts.observedModel().isEmpty()
                && facts.observedSoftwareVersion().isEmpty() && facts.observedHaRole().isEmpty()) {
            return null;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("hostname", facts.observedHostname().orElse(null));
        body.put("model", facts.observedModel().orElse(null));
        body.put("software_version", facts.observedSoftwareVersion().orElse(null));
        body.put("ha_role", facts.observedHaRole().orElse(null));
        return body;
    }

    private static Map<String, Object> toJobBody(JobRow jobRow) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("job_id", jobRow.jobId());
        body.put("state", jobRow.state());
        body.put("outcome", jobRow.outcome());
        body.put("terminal_reason", jobRow.terminalReason());
        return body;
    }

    /**
     * Platform identity facts (V46, PLATFORM_IDENTITY_FACTS_CONTRACT §2): always present as keys so the
     * screen can say UNKNOWN; {@code serial_number} is masked for the AIView persona by the body advice.
     */
    static void putPlatformFacts(Map<String, Object> body, Optional<DevicePlatformFacts> facts) {
        body.put("serial_number", facts.flatMap(DevicePlatformFacts::serialNumber).orElse(null));
        body.put("hotfix_level", facts.flatMap(DevicePlatformFacts::hotfixLevel).orElse(null));
        body.put("platform_family", facts.flatMap(DevicePlatformFacts::platformFamily).orElse(null));
        body.put("content_versions", facts.map(DevicePlatformFacts::contentVersions).filter(m -> !m.isEmpty()).orElse(null));
        body.put("uptime_text", facts.flatMap(DevicePlatformFacts::uptimeText).orElse(null));
        body.put("platform_facts_observed_at", facts.flatMap(DevicePlatformFacts::observedAt).map(Object::toString).orElse(null));
        // Amendment A-2026-09-23 (PLATFORM_IDENTITY_FACTS_CONTRACT §2): which read produced these facts -- a read-kind
        // token such as cp_show_asset_system_cpinfo_hotfixes_uptime, never device output.
        body.put("platform_facts_source", facts.map(DevicePlatformFacts::sourceRead).orElse(null));
    }

    /**
     * PO 2026-10-21 ({@link PanSystemInfoRetirement}, {@code PanTypeVersion}): show system info is retired for a Palo Alto
     * firewall, so its platform family, content versions, uptime and hotfix are not collected -- they are withheld
     * (UNKNOWN) and {@code platform_facts_not_collected_reason} says why, once. Its serial, model and PAN-OS version come
     * from the type=version read and are shown -- except while the stored platform facts still come from the earlier
     * system-info read ({@code platform_facts_source} {@code pan_show_system_info}): that value would look current until
     * the next inventory run replaces it with the type=version one, so it is withheld until then. The hostname stays: it
     * is the device's recorded name (type=version does not return one, so it is not refreshed). Every other device
     * carries the key as {@code null}.
     */
    static void applyPanSystemInfoRetirement(Map<String, Object> body, String vendor, String role) {
        if (!PanSystemInfoRetirement.appliesTo(vendor, role)) {
            body.put("platform_facts_not_collected_reason", null);
            return;
        }
        boolean staleSystemInfo = "pan_show_system_info".equals(body.get("platform_facts_source"));
        java.util.List<String> withheldKeys = new java.util.ArrayList<>(
                java.util.List.of("hotfix_level", "platform_family", "content_versions", "uptime_text"));
        if (staleSystemInfo) {
            withheldKeys.addAll(java.util.List.of("model", "software_version", "serial_number"));
        }
        for (String key : withheldKeys) {
            if (body.containsKey(key)) {
                body.put(key, null);
            }
        }
        if (staleSystemInfo && body.get("facts") instanceof Map<?, ?> facts) {
            Map<String, Object> withheld = new LinkedHashMap<>();
            facts.forEach((key, value) -> withheld.put(String.valueOf(key), value));
            withheld.put("model", null);
            withheld.put("software_version", null);
            body.put("facts", withheld);
        }
        body.put("platform_facts_not_collected_reason", PanSystemInfoRetirement.REASON);
    }

    private static Map<String, Object> toSummaryBody(DeviceSummaryRecord summary, Optional<String> platform) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_id", summary.deviceId());
        body.put("role", summary.role());
        body.put("vendor_hint", summary.vendorHint());
        body.put("backup_receiver_supported", DeviceQueryService.backupReceiverSupported(
                summary.vendorHint(), summary.role(), summary.observedModel(), platform));
        body.put("backup_target", summary.backupTarget());
        body.put("enrollment_state", summary.enrollmentState().name());
        body.put("hostname", summary.observedHostname().orElse(null));
        body.put("model", summary.observedModel().orElse(null));
        body.put("software_version", summary.observedSoftwareVersion().orElse(null));
        body.put("ha_role", summary.observedHaRole().orElse(null));
        body.put("cluster_member_ref", summary.clusterMemberRef().orElse(null));
        body.put("ha_peer_unconfirmed", summary.haPeerUnconfirmed());
        // Present only with a stored claim; recorded_at null = the claim is older than the time column.
        summary.haPairClaim().ifPresent(claim -> body.put("ha_pair_claim",
                java.util.Collections.singletonMap("recorded_at", claim.recordedAt().map(Object::toString).orElse(null))));
        body.put("latest_job_state", summary.latestJobState().orElse(null));
        body.put("latest_job_type", summary.latestJobType().orElse(null));
        body.put("latest_job_terminal_reason", summary.latestJobTerminalReason().orElse(null));
        body.put("virtual_systems", summary.virtualSystems().orElse(null));
        body.put("management_ip", summary.managementIp().orElse(null));
        body.put("ip_addresses", summary.ipAddresses().orElse(null));
        return body;
    }
}
