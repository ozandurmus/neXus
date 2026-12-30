package com.securityexpert.nexus.ui2.service.device.configuration;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonProperty;

import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationIndexEntry;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationOverride;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRun;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRunView;
import com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationCollectService;
import com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationQueryService;
import com.securityexpert.nexus.ui2.service.privacy.AdminAccountDetailMasking;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.device.DeviceWorkspaceAffordanceEvaluator;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;

/**
 * {@code GET /devices/{id}/configuration}, {@code GET /devices/{id}/
 * configuration/text}, {@code POST /devices/{id}/configuration/collect}
 * and {@code GET /configuration} (WORKER.md "Service"). Mirrors {@code
 * service.api.InventoryController}'s own shape: hand-built {@code
 * LinkedHashMap} bodies, snake_case keys throughout, no authorization
 * check of its own ({@link GateChainInterceptor} already ran).
 */
@RestController
public final class ConfigurationController {

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ISO_INSTANT;

    /** Fixed vendor schema contexts that name a config plane rather than a customer VSYS/VDOM/domain. */
    private static final Set<String> STRUCTURAL_CONTEXTS = Set.of(
            "physical", "single", "system", "global", "shared", "deviceconfig", "network", "mgt-config", "vsys-unknown");

    private static final Pattern SAFE_CATEGORY = Pattern.compile("[a-z][a-z0-9_-]{0,39}");

    private static final List<String> PANORAMA_SOURCE_PREFIXES = List.of(
            "template-stack:", "template:", "device-group:");

    public record CollectRequest(@JsonProperty("nonce") String nonce) {
    }

    private final ConfigurationQueryService configurationQueryService;
    private final ConfigurationCollectService configurationCollectService;

    private final DeviceWorkspaceAffordanceEvaluator affordances;
    private final TopologyNamePseudonymizer names;

    public ConfigurationController(ConfigurationQueryService configurationQueryService,
            ConfigurationCollectService configurationCollectService, ActionRegistry actions,
            RbacEvaluator rbac, AuthzDecisionRepository decisions) {
        this(configurationQueryService, configurationCollectService, actions, rbac, decisions, null);
    }

    @Autowired
    public ConfigurationController(ConfigurationQueryService configurationQueryService,
            ConfigurationCollectService configurationCollectService, ActionRegistry actions,
            RbacEvaluator rbac, AuthzDecisionRepository decisions,
            TopologyNamePseudonymizer names) {
        this.configurationQueryService = configurationQueryService;
        this.configurationCollectService = configurationCollectService;
        this.affordances = new DeviceWorkspaceAffordanceEvaluator(actions, rbac, decisions);
        this.names = names;
    }

    @GetMapping("/devices/{deviceId}/configuration")
    public ResponseEntity<Map<String, Object>> getDeviceConfiguration(@PathVariable String deviceId,
            HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        if (masked && names == null) {
            throw new IllegalStateException("TopologyNamePseudonymizer required for replay viewer");
        }
        ConfigurationQueryService.DeviceConfigurationOutcome outcome =
                configurationQueryService.deviceConfiguration(deviceId);
        if (outcome instanceof ConfigurationQueryService.DeviceConfigurationOutcome.NotFound) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(notFoundBody());
        }
        ConfigurationRunView view =
                ((ConfigurationQueryService.DeviceConfigurationOutcome.Found) outcome).view();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_id", deviceId);
        var permitted = affordances.evaluate(List.of(ActionRegistry.DEVICE_CONFIGURATION_TEXT_READ),
                (String) request.getAttribute(GateChainInterceptor.SESSION_ID_ATTRIBUTE),
                actingUser(request), deviceId, Instant.now());
        body.put("text_readable", permitted.get(ActionRegistry.DEVICE_CONFIGURATION_TEXT_READ).outcome()
                == AuthzOutcome.PERMITTED);
        if (view.primaryRun().isEmpty()) {
            body.put("collected_at", null);
            body.put("vendor", null);
            body.put("read_kind", null);
            body.put("canonical_hash", null);
            body.put("change_state", null);
            body.put("change_deviation_summary", null);
            body.put("withheld_line_count", 0);
            body.put("sanitized_text_available", false);
            body.put("index", List.of());
            body.put("overrides", List.of());
        } else {
            ConfigurationRun primary = view.primaryRun().get();
            Set<String> overrideContextCategory = primary.overrides().stream()
                    .map(o -> o.context() + "\0" + o.category())
                    .collect(java.util.stream.Collectors.toSet());
            body.put("collected_at", TIMESTAMP.format(primary.collectedAt()));
            body.put("vendor", primary.vendor());
            body.put("read_kind", primary.readKind());
            body.put("canonical_hash", primary.canonicalHash());
            body.put("change_state", primary.changeState());
            body.put("change_deviation_summary",
                    primary.deviationSummary()
                            .map(summary -> toDeviationSummaryBody(primary.vendor(), summary, masked, names))
                            .orElse(null));
            body.put("withheld_line_count", primary.withheldLineCount());
            // What GET .../configuration/text would serve: the primary run's text, or -- Palo Alto, whose
            // effective-running read stores none -- the supplementary active read's text.
            body.put("sanitized_text_available", primary.sanitizedText().isPresent()
                    || view.supplementaryRuns().stream().anyMatch(run -> run.sanitizedText().isPresent()));
            body.put("index", primary.index().stream()
                    .map(entry -> toIndexBody(entry, overrideContextCategory, masked, names))
                    .toList());
            body.put("overrides", primary.overrides().stream()
                    .map(override -> toOverrideBody(override, masked, names))
                    .toList());
        }
        body.put("supplementary_runs", view.supplementaryRuns().stream()
                .map(ConfigurationController::toSupplementaryRunBody)
                .toList());
        return ResponseEntity.ok().cacheControl(org.springframework.http.CacheControl.noStore()).body(body);
    }

    @GetMapping(value = "/devices/{deviceId}/configuration/text", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> getDeviceConfigurationText(@PathVariable String deviceId) {
        Optional<String> text = configurationQueryService.sanitizedText(deviceId);
        if (text.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body("");
        }
        return ResponseEntity.ok(text.get());
    }

    @PostMapping("/devices/{deviceId}/configuration/collect")
    public ResponseEntity<Map<String, Object>> collect(@PathVariable String deviceId,
            @RequestBody(required = false) CollectRequest request, HttpServletRequest servletRequest) {
        String actorFingerprint = actingUser(servletRequest);
        Optional<String> nonce = request == null ? Optional.empty() : Optional.ofNullable(request.nonce());
        ConfigurationCollectService.Outcome outcome =
                configurationCollectService.requestCollect(deviceId, actorFingerprint, nonce);
        return switch (outcome) {
            case ConfigurationCollectService.Outcome.Admitted admitted -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("job_id", admitted.jobId());
                yield ResponseEntity.status(HttpStatus.ACCEPTED).body(body);
            }
            case ConfigurationCollectService.Outcome.DeviceNotFound notFound -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", "ADMISSION_REFUSED");
                body.put("code", "DEVICE_NOT_FOUND");
                body.put("reason", "no device row for device_id=" + deviceId);
                yield ResponseEntity.status(HttpStatus.CONFLICT).body(body);
            }
            case ConfigurationCollectService.Outcome.AdmissionRefused refused -> {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("error", "ADMISSION_REFUSED");
                body.put("code", refused.code());
                body.put("reason", refused.reason());
                yield ResponseEntity.status(HttpStatus.CONFLICT).body(body);
            }
        };
    }

    @PostMapping("/devices/configuration/collect-all")
    public ResponseEntity<Map<String, Object>> collectAll(HttpServletRequest servletRequest) {
        ConfigurationCollectService.BulkOutcome outcome =
                configurationCollectService.requestCollectAll(actingUser(servletRequest));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("enrolled_devices", outcome.enrolledDevices());
        body.put("admitted", outcome.admitted());
        body.put("refused", outcome.refused());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(body);
    }

    /**
     * ADM-01 (V287): the administrator accounts one device's stored configuration states -- safe fields only, never a
     * password, hash, key or real name. The replay viewer gets keyed {@code USR-} account tokens.
     */
    @GetMapping("/devices/{deviceId}/configuration/admin-accounts")
    public ResponseEntity<?> getDeviceAdminAccounts(@PathVariable String deviceId,
            @org.springframework.web.bind.annotation.RequestParam(required = false) String format,
            HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        if (masked && names == null) {
            throw new IllegalStateException("TopologyNamePseudonymizer required for replay viewer");
        }
        Optional<ConfigurationQueryService.DeviceAdminAccounts> found = configurationQueryService.deviceAdminAccounts(deviceId);
        if (found.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(notFoundBody());
        }
        if ("csv".equalsIgnoreCase(format)) return adminAccountsCsv(List.of(found.get()), masked);
        return ResponseEntity.ok().cacheControl(org.springframework.http.CacheControl.noStore())
                .body(toAdminAccountsBody(found.get(), masked));
    }

    /** ADM-01 (V287): every device that has stored administrator accounts, as {@link #getDeviceAdminAccounts}. */
    @GetMapping("/configuration/admin-accounts")
    public ResponseEntity<?> listAdminAccounts(
            @org.springframework.web.bind.annotation.RequestParam(required = false) String format,
            HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        if (masked && names == null) {
            throw new IllegalStateException("TopologyNamePseudonymizer required for replay viewer");
        }
        if ("csv".equalsIgnoreCase(format)) return adminAccountsCsv(configurationQueryService.allAdminAccounts(), masked);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("devices", configurationQueryService.allAdminAccounts().stream()
                .map(device -> toAdminAccountsBody(device, masked)).toList());
        return ResponseEntity.ok().cacheControl(org.springframework.http.CacheControl.noStore()).body(body);
    }

    private static final List<String> ADMIN_CSV_HEADER = List.of("device_id", "hostname", "vendor", "device_kind",
            "account_name", "role", "auth_source", "two_factor", "public_key", "password_set", "detail", "source",
            "collected_at", "enabled");

    /**
     * The CSV form of the same rows (one per account; RFC 4180, every field quoted, formula-injection guarded like every
     * report CSV). The CSV carries no {@code ResponseBodyAdvice} pass, so for the replay viewer the hostname and every name
     * are masked here, exactly as the JSON body masks them.
     */
    private ResponseEntity<String> adminAccountsCsv(List<ConfigurationQueryService.DeviceAdminAccounts> devices, boolean masked) {
        StringBuilder out = new StringBuilder();
        appendCsv(out, ADMIN_CSV_HEADER);
        for (ConfigurationQueryService.DeviceAdminAccounts device : devices) {
            String host = device.hostname().map(h -> masked
                    ? names.maskDeviceName(h, device.clusterMemberRef().orElse(null), device.deviceId()) : h).orElse("");
            for (var stored : device.accounts()) {
                var a = stored.account();
                appendCsv(out, List.of(device.deviceId(), host, device.vendor(), device.kind(),
                        masked ? names.identityTokens().user(a.accountName()) : a.accountName(),
                        masked ? names.maskText(a.role()) : a.role(), a.authSource(), a.twoFactor(), a.publicKey(),
                        a.passwordSet(), masked ? AdminAccountDetailMasking.mask(names, a.detail()) : a.detail(), stored.source(),
                        TIMESTAMP.format(stored.collectedAt()), stored.enabled()));
            }
        }
        return ResponseEntity.ok().contentType(MediaType.parseMediaType("text/csv; charset=utf-8"))
                .cacheControl(org.springframework.http.CacheControl.noStore()).body(out.toString());
    }

    private static void appendCsv(StringBuilder out, List<String> fields) {
        for (int i = 0; i < fields.size(); i++) {
            if (i > 0) out.append(',');
            out.append(com.securityexpert.nexus.ui2.service.report.CsvReportRenderer.cell(fields.get(i)));
        }
        out.append("\r\n");
    }

    private Map<String, Object> toAdminAccountsBody(ConfigurationQueryService.DeviceAdminAccounts device, boolean masked) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_id", device.deviceId());
        body.put("hostname", device.hostname().orElse(null));
        body.put("cluster_member_ref", device.clusterMemberRef().orElse(null));
        body.put("vendor", device.vendor());
        body.put("device_kind", device.kind());
        java.time.Instant newest = null;
        List<Map<String, Object>> rows = new java.util.ArrayList<>();
        for (var stored : device.accounts()) {
            var a = stored.account();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("account_name", masked ? names.identityTokens().user(a.accountName()) : a.accountName());
            row.put("role", masked ? names.maskText(a.role()) : a.role());
            row.put("auth_source", a.authSource());
            row.put("two_factor", a.twoFactor());
            row.put("public_key", a.publicKey());
            row.put("password_set", a.passwordSet());
            row.put("detail", masked ? AdminAccountDetailMasking.mask(names, a.detail()) : a.detail());
            row.put("enabled", stored.enabled());
            row.put("source", stored.source());
            row.put("collected_at", TIMESTAMP.format(stored.collectedAt()));
            rows.add(row);
            if (newest == null || stored.collectedAt().isAfter(newest)) newest = stored.collectedAt();
        }
        body.put("collected_at", newest == null ? null : TIMESTAMP.format(newest));
        body.put("accounts", rows);
        return body;
    }

    @GetMapping("/configuration")
    public ResponseEntity<Map<String, Object>> listConfigurations() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("devices", configurationQueryService.listDevices().stream()
                .map(ConfigurationController::toDeviceListBody)
                .toList());
        return ResponseEntity.ok(body);
    }

    /**
     * Masks a configuration context (VSYS, VDOM, CMA domain or custom security context) for the replay viewer while
     * preserving fixed vendor structural plane names ({@code physical}, {@code network}, {@code shared}, ...).
     */
    public static String maskContext(String context, TopologyNamePseudonymizer names) {
        if (context == null || context.isBlank() || STRUCTURAL_CONTEXTS.contains(context)) {
            return context;
        }
        return names.maskVirtualSystem(context, null);
    }

    /**
     * Masks every name segment of an override {@code element_path} while keeping its slash-delimited category shape so
     * the Configuration screen still groups rows by category. Any path without a recognized category prefix is
     * pseudonymized whole (fail closed).
     */
    public static String maskElementPath(String category, String elementPath, TopologyNamePseudonymizer names) {
        if (elementPath == null || elementPath.isBlank()) {
            return elementPath;
        }
        String namespace = policyNamespaceForCategory(category);
        String[] segments = elementPath.split("/", -1);
        if (segments.length < 2) {
            return "(unnamed)".equals(elementPath) ? elementPath : names.maskPolicyName(namespace, elementPath);
        }
        boolean validCategory = category != null && SAFE_CATEGORY.matcher(category).matches();
        StringBuilder out = new StringBuilder(elementPath.length() + 16);
        for (int i = 0; i < segments.length; i++) {
            if (i > 0) {
                out.append('/');
            }
            String seg = segments[i];
            boolean structuralPrefix = i < segments.length - 1
                    && ((i == 0 && ((validCategory && seg.equals(category)) || STRUCTURAL_CONTEXTS.contains(seg)))
                            || (i == 1 && validCategory && seg.equals(category)
                                    && (STRUCTURAL_CONTEXTS.contains(segments[0]) || segments[0].equals(category))));
            if (structuralPrefix || seg.isEmpty() || "(unnamed)".equals(seg)) {
                out.append(seg);
            } else {
                out.append(names.maskPolicyName(namespace, seg));
            }
        }
        return out.toString();
    }

    /**
     * Masks a Panorama provenance reference ({@code template:<name>}, {@code template-stack:<name>},
     * {@code device-group:<name>}) for the replay viewer while keeping the provenance kind prefix; any unrecognized
     * non-blank value is masked whole (fail closed).
     */
    public static String maskPanoramaSource(String panoramaSource, TopologyNamePseudonymizer names) {
        if (panoramaSource == null || panoramaSource.isBlank() || "shared".equals(panoramaSource)) {
            return panoramaSource;
        }
        for (String prefix : PANORAMA_SOURCE_PREFIXES) {
            if (panoramaSource.startsWith(prefix)) {
                String target = panoramaSource.substring(prefix.length());
                if (target.isBlank()) {
                    return names.maskDomainName(panoramaSource);
                }
                return prefix + names.maskDomainName(target);
            }
        }
        return names.maskDomainName(panoramaSource);
    }

    private static String policyNamespaceForCategory(String category) {
        if (category == null || category.isBlank()) {
            return "config-element";
        }
        return switch (category) {
            case "rulebase", "pre-rulebase", "post-rulebase" -> "rule";
            case "virtual-router", "logical-router" -> "vrf";
            default -> category;
        };
    }

    private static String actingUser(HttpServletRequest servletRequest) {
        return (String) servletRequest.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    private static Map<String, Object> notFoundBody() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "NOT_FOUND");
        return body;
    }

    private static Map<String, Object> toIndexBody(ConfigurationIndexEntry entry, Set<String> overrideContextCategory,
            boolean masked, TopologyNamePseudonymizer names) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("context", masked ? maskContext(entry.context(), names) : entry.context());
        body.put("section", entry.section());
        body.put("source", entry.source().orElse(null));
        body.put("entry_count", entry.entryCount());
        body.put("has_override", overrideContextCategory.contains(entry.context() + "\0" + entry.section()));
        return body;
    }

    private static Map<String, Object> toOverrideBody(ConfigurationOverride override, boolean masked,
            TopologyNamePseudonymizer names) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("context", masked ? maskContext(override.context(), names) : override.context());
        body.put("category", override.category());
        body.put("element_path", masked
                ? maskElementPath(override.category(), override.elementPath(), names)
                : override.elementPath());
        body.put("panorama_source", override.panoramaSource()
                .map(source -> masked ? maskPanoramaSource(source, names) : source)
                .orElse(null));
        return body;
    }

    private static Map<String, Object> toSupplementaryRunBody(ConfigurationRun run) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("read_kind", run.readKind());
        body.put("collected_at", TIMESTAMP.format(run.collectedAt()));
        body.put("canonical_hash", run.canonicalHash());
        body.put("change_state", run.changeState());
        return body;
    }

    private static Map<String, Object> toDeviceListBody(ConfigurationQueryService.DeviceListEntry entry) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_id", entry.deviceId());
        body.put("hostname", entry.hostname().orElse(null));
        body.put("vendor", entry.vendor());
        body.put("last_collected_at", entry.latestRun().map(run -> TIMESTAMP.format(run.collectedAt())).orElse(null));
        body.put("change_state", entry.latestRun().map(ConfigurationRun::changeState).orElse(null));
        // Design language section 2/3: the screen groups members under their cluster and judges
        // agreement by the canonical hash and the projected-setting count -- never a value.
        body.put("cluster_member_ref", entry.clusterMemberRef().orElse(null));
        body.put("canonical_hash", entry.latestRun().map(ConfigurationRun::canonicalHash).orElse(null));
        body.put("projected_settings", entry.latestRun().isPresent() ? entry.projectedSettings() : null);
        return body;
    }

    /**
     * Serializes a {@link ConfigurationDeviationSummary} as a plain map (14I DV-2).
     * Contains only the status, and per-section: context, section name, kind, and
     * integer counts. No configuration value reaches this body (AC-6).
     */
    private static Map<String, Object> toDeviationSummaryBody(String vendor,
            com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationSummary summary,
            boolean masked, TopologyNamePseudonymizer names) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", summary.status().name().toLowerCase());
        body.put("entries", summary.entries().stream().map(entry -> {
            Map<String, Object> entryBody = new LinkedHashMap<>();
            entryBody.put("context", masked ? maskContext(entry.context(), names) : entry.context());
            entryBody.put("section", entry.section());
            entryBody.put("kind", entry.kind().name().toLowerCase());
            entryBody.put("old_count", entry.oldCount());
            entryBody.put("new_count", entry.newCount());
            // The Backups screen's major category for this section (null: a minor change), so the Changes tab says
            // why the device is listed under "Active major deviations" (2026-10-23).
            entryBody.put("category", com.securityexpert.nexus.ui2.service.device.configuration.MajorDeviationRules
                    .categoryOf(vendor, entry.context(), entry.section())
                    .map(com.securityexpert.nexus.ui2.service.device.configuration.MajorDeviationRules.Category::wire)
                    .orElse(null));
            return entryBody;
        }).toList());
        return body;
    }
}
