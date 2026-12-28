package com.securityexpert.nexus.ui2.service.rulechange;

import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.service.change.ManagerName;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * The switches, write permissions and accepted manager certificates of rule change jobs
 * ({@code RULE_CHANGE_JOBS_CONTRACT} sections 3 and 8). The route gate holds the roles: security_admin and operation_admin
 * read and turn a vendor switch off; only security_admin turns it on, sets a permission or accepts a certificate. The
 * masked persona has none of these routes. Nothing here contacts a manager; every write is audited by its table.
 */
@RestController
public final class RuleChangeSettingsController {

    static final int MAX_REASON = 500;
    static final int MAX_TARGET = 255;

    private final RuleChangeSettingsRepository settings;
    private final RuleChangeLock lock;
    private final DeviceDeclaredNameRepository declaredNames;
    private final Supplier<Map<String, String>> hostnames;
    private final Supplier<Set<String>> policySources;

    @Autowired
    public RuleChangeSettingsController(TransactionBoundary transactions,
            ObjectProvider<DeviceDeclaredNameRepository> declaredNames, ObjectProvider<DeviceRepository> devices) {
        this(new RuleChangeSettingsRepository(transactions), RuleChangeLock.fromEnvironment(),
                declaredNames.getIfAvailable(() -> DeviceDeclaredNameRepository.NONE), () -> {
                    var repository = devices.getIfAvailable();
                    if (repository == null) return null;
                    var names = new HashMap<String, String>();
                    repository.listNameIdentities()
                            .forEach(d -> d.hostname().ifPresent(h -> names.put(d.deviceId(), h)));
                    return names;
                }, new PolicySnapshotRepository(transactions)::sourceIds);
    }

    public RuleChangeSettingsController(RuleChangeSettingsRepository settings, RuleChangeLock lock,
            DeviceDeclaredNameRepository declaredNames, Supplier<Map<String, String>> hostnames,
            Supplier<Set<String>> policySources) {
        this.hostnames = hostnames;
        this.policySources = policySources;
        this.settings = settings;
        this.lock = lock;
        this.declaredNames = declaredNames;
    }

    public record SwitchRequest(@JsonProperty("reason") String reason) {
    }

    public record TargetRequest(@JsonProperty("target_name") String targetName,
            @JsonProperty("allowed") Boolean allowed, @JsonProperty("reason") String reason) {
    }

    public record AccountRequest(@JsonProperty("credential_reference_id") String credentialReferenceId,
            @JsonProperty("allowed") Boolean allowed, @JsonProperty("reason") String reason) {
    }

    /** Either limit or both; the one that is not sent stays. */
    public record DailyLimitRequest(@JsonProperty("new_rules_per_day") Integer newRulesPerDay,
            @JsonProperty("new_rules_per_job") Integer newRulesPerJob) {
    }

    public record CertificateRequest(@JsonProperty("entry_id") String entryId,
            @JsonProperty("fingerprint_sha256") String fingerprintSha256) {
    }

    @GetMapping("/api/v2/rule-change-settings")
    public ResponseEntity<Map<String, Object>> read() {
        var targets = settings.targetPermissions();
        var accounts = settings.accountPermissions();
        var certificates = settings.certificates();
        var limits = settings.dailyRuleLimits();
        var jobLimits = settings.jobRuleLimits();
        var declared = declaredNames.findAll();
        var names = hostnames.get();
        // Only a manager that holds rules, or that someone already decided something about, is offered for a permission.
        Set<String> listed = new HashSet<>(policySources.get());
        targets.forEach(t -> listed.add(t.managerDeviceId()));
        accounts.forEach(a -> listed.add(a.managerDeviceId()));
        certificates.forEach(c -> listed.add(c.managerDeviceId()));
        var all = settings.managers();
        List<Map<String, Object>> managers = all.stream().filter(m -> listed.contains(m.deviceId())).map(manager -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", manager.deviceId());
            // The declared name is shown only while there is no hostname; presentation, never a join.
            String name = ManagerName.of(names, manager.deviceId(), manager.label());
            row.put("name", ManagerName.NOT_KNOWN.equals(name) && declared.containsKey(manager.deviceId())
                    ? declared.get(manager.deviceId()).name() : name);
            row.put("vendor", manager.vendor().value());
            row.put("reads_paused", settings.managerReadsPaused(manager.deviceId()));
            row.put("daily_rule_limit", limits.getOrDefault(manager.deviceId(),
                    RuleChangeSettingsRepository.DEFAULT_NEW_RULES_PER_DAY));
            row.put("job_rule_limit", jobLimits.getOrDefault(manager.deviceId(),
                    RuleChangeSettingsRepository.DEFAULT_NEW_RULES_PER_JOB));
            row.put("targets", targets.stream().filter(t -> t.managerDeviceId().equals(manager.deviceId()))
                    .map(t -> Map.<String, Object>of("target_name", t.targetName(), "allowed", t.allowed())).toList());
            row.put("accounts", accounts.stream().filter(a -> a.managerDeviceId().equals(manager.deviceId()))
                    .map(a -> Map.<String, Object>of("credential_reference_id", a.credentialReferenceId(),
                            "allowed", a.allowed())).toList());
            row.put("certificates", certificates.stream()
                    .filter(c -> c.managerDeviceId().equals(manager.deviceId()))
                    .map(c -> Map.<String, Object>of("entry_id", c.entryId(), "status", c.status(),
                            "fingerprint_sha256", c.certificate().fingerprintSha256(),
                            "subject_cn", c.certificate().subjectCn(), "issuer_cn", c.certificate().issuerCn(),
                            "not_after", c.certificate().notAfter().toString()))
                    .toList());
            return row;
        }).toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("lock_enabled", lock.enabled());
        body.put("vendors", settings.vendorSwitches().stream().map(s -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("vendor", s.vendor().value());
            row.put("enabled", s.enabled());
            row.put("reason", s.reason());
            row.put("changed_at", s.changedAt() == null ? null : s.changedAt().toString());
            return row;
        }).toList());
        body.put("managers", managers);
        body.put("managers_without_policy", all.size() - managers.size());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    /** The choice list of a job's credential: every store entry, with its permission for this manager. */
    @GetMapping("/api/v2/rule-change-settings/managers/{managerId}/accounts")
    public ResponseEntity<Map<String, Object>> accounts(@PathVariable("managerId") String managerId) {
        if (settings.manager(managerId).isEmpty()) {
            return notAManager();
        }
        List<Map<String, Object>> rows = settings.accounts().stream().map(account -> Map.<String, Object>of(
                "credential_reference_id", account.credentialReferenceId(), "name", account.displayName(),
                "kind", account.kind(),
                "allowed", settings.accountAllowed(account.credentialReferenceId(), managerId))).toList();
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("accounts", rows));
    }

    @PutMapping("/api/v2/rule-change-settings/vendors/{vendor}/on")
    public ResponseEntity<Map<String, Object>> on(@PathVariable("vendor") String vendor,
            @RequestBody SwitchRequest body, HttpServletRequest request) {
        String reason = trimmed(body.reason());
        if (reason == null) {
            return invalid("REASON_REQUIRED");
        }
        return vendorSwitch(vendor, true, reason, request);
    }

    @PutMapping("/api/v2/rule-change-settings/vendors/{vendor}/off")
    public ResponseEntity<Map<String, Object>> off(@PathVariable("vendor") String vendor,
            @RequestBody(required = false) SwitchRequest body, HttpServletRequest request) {
        return vendorSwitch(vendor, false, body == null ? null : trimmed(body.reason()), request);
    }

    private ResponseEntity<Map<String, Object>> vendorSwitch(String vendor, boolean enabled, String reason,
            HttpServletRequest request) {
        var known = RuleChangeVendor.of(vendor);
        if (known.isEmpty()) {
            return ResponseEntity.status(404).body(Map.of("error", "UNKNOWN_VENDOR"));
        }
        if (reason != null && reason.length() > MAX_REASON) {
            return invalid("REASON_TOO_LONG");
        }
        settings.setVendorSwitch(known.get(), enabled, reason, actor(request));
        return ResponseEntity.ok(Map.of("vendor", vendor, "enabled", enabled, "lock_enabled", lock.enabled()));
    }

    @PutMapping("/api/v2/rule-change-settings/managers/{managerId}/target-permission")
    public ResponseEntity<Map<String, Object>> target(@PathVariable("managerId") String managerId,
            @RequestBody TargetRequest body, HttpServletRequest request) {
        String name = body.targetName();
        if (name == null || name.isBlank() || name.length() > MAX_TARGET || body.allowed() == null) {
            return invalid("TARGET_AND_ALLOWED_REQUIRED");
        }
        String reason = trimmed(body.reason());
        if (reason != null && reason.length() > MAX_REASON) {
            return invalid("REASON_TOO_LONG");
        }
        if (settings.manager(managerId).isEmpty()) {
            return notAManager();
        }
        // The name is stored as typed: a device group or domain name is an identifier, never normalised.
        settings.setTargetPermission(managerId, name, body.allowed(), reason, actor(request));
        return ResponseEntity.ok(Map.of("allowed", body.allowed()));
    }

    @PutMapping("/api/v2/rule-change-settings/managers/{managerId}/account-permission")
    public ResponseEntity<Map<String, Object>> account(@PathVariable("managerId") String managerId,
            @RequestBody AccountRequest body, HttpServletRequest request) {
        if (body.credentialReferenceId() == null || body.credentialReferenceId().isBlank() || body.allowed() == null) {
            return invalid("CREDENTIAL_AND_ALLOWED_REQUIRED");
        }
        String reason = trimmed(body.reason());
        if (reason != null && reason.length() > MAX_REASON) {
            return invalid("REASON_TOO_LONG");
        }
        if (settings.manager(managerId).isEmpty()) {
            return notAManager();
        }
        if (!settings.accountExists(body.credentialReferenceId())) {
            return ResponseEntity.status(404).body(Map.of("error", "CREDENTIAL_NOT_FOUND"));
        }
        settings.setAccountPermission(body.credentialReferenceId(), managerId, body.allowed(), reason,
                actor(request));
        return ResponseEntity.ok(Map.of("allowed", body.allowed()));
    }

    /** How many new rules a day, and in one job, may be written to this manager. */
    @PutMapping("/api/v2/rule-change-settings/managers/{managerId}/daily-rule-limit")
    public ResponseEntity<Map<String, Object>> dailyLimit(@PathVariable("managerId") String managerId,
            @RequestBody DailyLimitRequest body, HttpServletRequest request) {
        Integer day = body.newRulesPerDay();
        Integer job = body.newRulesPerJob();
        if (day == null && job == null
                || day != null && (day < 1 || day > RuleChangeSettingsRepository.MAX_NEW_RULES_PER_DAY)
                || job != null && (job < 1 || job > RuleChangeSettingsRepository.MAX_NEW_RULES_PER_JOB)) {
            return invalid("LIMIT_OUT_OF_RANGE");
        }
        if (settings.manager(managerId).isEmpty()) {
            return notAManager();
        }
        Map<String, Object> stored = new LinkedHashMap<>();
        if (day != null) {
            settings.setDailyRuleLimit(managerId, day, actor(request));
            stored.put("new_rules_per_day", day);
        }
        if (job != null) {
            settings.setJobRuleLimit(managerId, job, actor(request));
            stored.put("new_rules_per_job", job);
        }
        return ResponseEntity.ok(stored);
    }

    /** Accepts exactly the certificate that was shown: the entry and its fingerprint. */
    @PostMapping("/api/v2/rule-change-settings/managers/{managerId}/certificate/accept")
    public ResponseEntity<Map<String, Object>> certificate(@PathVariable("managerId") String managerId,
            @RequestBody CertificateRequest body, HttpServletRequest request) {
        if (body.entryId() == null || body.fingerprintSha256() == null) {
            return invalid("ENTRY_AND_FINGERPRINT_REQUIRED");
        }
        if (settings.manager(managerId).isEmpty()) {
            return notAManager();
        }
        return settings.accept(managerId, body.entryId(), body.fingerprintSha256(), actor(request))
                ? ResponseEntity.ok(Map.of("accepted", true))
                : ResponseEntity.status(409).body(Map.of("error", "PENDING_CERTIFICATE_CHANGED"));
    }

    private static String trimmed(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    private static ResponseEntity<Map<String, Object>> invalid(String reason) {
        return ResponseEntity.status(422).body(Map.of("error", "VALIDATION_FAILED", "reason_code", reason));
    }

    private static ResponseEntity<Map<String, Object>> notAManager() {
        return ResponseEntity.status(404).body(Map.of("error", "NOT_A_MANAGEMENT_SERVER"));
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }
}
