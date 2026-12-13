package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The suppression of a finding rule on chosen devices (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3): create, list
 * and revoke. The caller (the controller) has already checked that the session holds the security_admin action and is not
 * aiview; this class checks the content. Every refusal is a closed code with a fixed sentence: nothing of the input is echoed.
 *
 * <p>Scope {@code DEVICES}: one device or a list of 1 to 20 device ids. A device id is checked for form only, never against
 * the inventory (an id that names no device suppresses nothing). Scope {@code COHORT}: the devices of one vendor and one log
 * source (design 6.4; PO record 2026-11-24 row 10: vendor and source, model family later), named by the closed words
 * {@code vendor} and {@code source_key} and no device ids; it is refused as {@code SUPPRESSION_COHORT_INVALID} when a word is
 * not a closed word and as {@code SUPPRESSION_COHORT_EMPTY} when no stored device of that vendor has coverage of that source.
 * A cohort also covers devices that join it later.</p>
 *
 * <p>Rule key: a marker id, a template id or the id of a scenario card that is derived today ({@code card.memory.dimm},
 * {@code card.disk}; stored as rule kind {@code MARKER}). A {@code card.} id that is not derived is refused as
 * {@code CARD_NOT_DERIVED}. A card raised by a severity-weight-1.0 marker is never held (see {@link LogCardSuppressions}).</p>
 */
public final class LogSuppressionService {
    private static final Pattern DEVICE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final Pattern SUPPRESSION_ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Set<String> CREATE_KEYS = Set.of("rule_key", "device_ids", "days", "reason", "scope", "vendor", "source_key");

    private final LogSuppressionRepository repository;
    private final Clock clock;

    public LogSuppressionService(LogSuppressionRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Answer create(String actorFingerprint, Map<String, Object> body) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) return refused(403, "SUPPRESSION_NOT_PERMITTED", "No authenticated session.");
        if (body == null || body.isEmpty()) return refused(400, "SUPPRESSION_INVALID", "The body must name a rule, devices, days and a reason.");
        Object scope = body.get("scope");
        boolean cohort = "COHORT".equals(scope);
        if (scope != null && !cohort && !"DEVICES".equals(scope)) {
            return refused(400, "SCOPE_NOT_SUPPORTED", "The scope is DEVICES (a list of devices) or COHORT (one vendor and one log source).");
        }
        for (String key : body.keySet()) {
            if (!CREATE_KEYS.contains(key)) return refused(400, "SUPPRESSION_INVALID", "The body holds a field that is not part of a suppression.");
        }
        if (!(body.get("rule_key") instanceof String ruleKey) || LogSuppressionRules.ruleKind(ruleKey) == null) {
            return refused(400, "SUPPRESSION_RULE_KEY_INVALID", "The rule is a marker id, a template id or a scenario card id.");
        }
        if (LogSuppressionRules.isCardKey(ruleKey) && !LogSuppressionRules.derivedCard(ruleKey)) {
            return refused(400, "CARD_NOT_DERIVED", "This scenario card is not derived yet, so there is nothing to suppress.");
        }
        if (!LogSuppressionRules.suppressible(ruleKey)) {
            return refused(409, "MARKER_NOT_SUPPRESSIBLE",
                    "A marker with severity weight 1.0 can be acknowledged but never suppressed by rule.");
        }
        Set<String> devices = new LinkedHashSet<>();
        String vendor = null;
        String sourceKey = null;
        if (cohort) {
            if (body.get("device_ids") != null) {
                return refused(400, "SUPPRESSION_INVALID", "A cohort suppression names a vendor and a log source, not devices.");
            }
            if (!(body.get("vendor") instanceof String v) || !LogSuppressionRules.validVendor(v)
                    || !(body.get("source_key") instanceof String sk) || !LogSuppressionRules.validSourceKey(sk)) {
                return refused(400, "SUPPRESSION_COHORT_INVALID", "A cohort is one vendor word and one log source key.");
            }
            vendor = v;
            sourceKey = sk;
            if (repository.cohortDevices(vendor, sourceKey) < 1) {
                return refused(409, "SUPPRESSION_COHORT_EMPTY", "No stored device of this vendor has coverage of this log source.");
            }
        } else {
            if (body.get("vendor") != null || body.get("source_key") != null) {
                return refused(400, "SUPPRESSION_INVALID", "A vendor and a log source belong to the cohort scope only.");
            }
            if (!(body.get("device_ids") instanceof List<?> raw) || raw.isEmpty()) {
                return refused(400, "SUPPRESSION_DEVICES_INVALID", "Name 1 to " + LogSuppressionRules.MAX_DEVICES + " devices.");
            }
            if (raw.size() > LogSuppressionRules.MAX_DEVICES) {
                return refused(400, "SUPPRESSION_DEVICES_TOO_MANY", "At most " + LogSuppressionRules.MAX_DEVICES + " devices per suppression.");
            }
            for (Object o : raw) {
                if (!(o instanceof String d) || !DEVICE_ID.matcher(d).matches()) {
                    return refused(400, "SUPPRESSION_DEVICES_INVALID", "A device id is not a valid opaque identifier.");
                }
                devices.add(d);
            }
        }
        if (!(body.get("days") instanceof Number n) || n.doubleValue() != Math.rint(n.doubleValue())
                || n.longValue() < 1 || n.longValue() > LogSuppressionRules.MAX_DAYS) {
            return refused(400, "SUPPRESSION_DAYS_INVALID", "The expiry is a whole number of days from 1 to " + LogSuppressionRules.MAX_DAYS + ".");
        }
        String reason = reason(body.get("reason"));
        if (reason == null) return refused(400, "SUPPRESSION_REASON_INVALID", "A reason of 1 to " + LogSuppressionRules.MAX_REASON + " characters is required.");
        Instant now = clock.instant();
        Instant expires = now.plus(Duration.ofDays(n.intValue()));
        SuppressionRow row = cohort
                ? SuppressionRow.cohort(UUID.randomUUID().toString(), LogSuppressionRules.ruleKind(ruleKey), ruleKey, vendor, sourceKey,
                        reason, actorFingerprint, now, expires, null, null, null)
                : new SuppressionRow(UUID.randomUUID().toString(), LogSuppressionRules.ruleKind(ruleKey), ruleKey,
                        new ArrayList<>(devices), reason, actorFingerprint, now, expires, null, null, null);
        return Answer.ok(single(repository.create(actorFingerprint, row), now));
    }

    public Answer list(boolean includeInactive) {
        return list(includeInactive, null, null);
    }

    /**
     * The list, and, when {@code cohortDeviceId} and {@code cohortSourceKey} are given, the cohort a suppression of that device's
     * finding would name: the device's stored vendor, the log source and how many devices the cohort has today. The device is
     * never echoed; a device whose vendor is not stored gets no cohort ({@code available} false), never a guessed one. With a
     * {@code cohortSourceKey} and no device (the template catalog row, which has a source key and no vendor) the preview reads
     * the vendor from the stored coverage of that source: exactly one stored vendor gives its cohort, none or several give
     * {@code available} false with a note, never a first-found or guessed vendor.
     */
    public Answer list(boolean includeInactive, String cohortDeviceId, String cohortSourceKey) {
        boolean sourceOnly = cohortDeviceId == null && cohortSourceKey != null;
        if (cohortDeviceId != null || cohortSourceKey != null) {
            if (!sourceOnly && (cohortDeviceId == null || !DEVICE_ID.matcher(cohortDeviceId).matches())) {
                return refused(400, "SUPPRESSION_DEVICES_INVALID", "A device id is not a valid opaque identifier.");
            }
            if (!LogSuppressionRules.validSourceKey(cohortSourceKey)) {
                return refused(400, "SUPPRESSION_COHORT_INVALID", "A cohort is one vendor word and one log source key.");
            }
        }
        Instant now = clock.instant();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (SuppressionRow r : repository.list(includeInactive, now)) rows.add(shape(r, now));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("suppressions", rows);
        body.put("include", includeInactive ? "expired" : "active");
        body.put("counts", (includeInactive ? "active, expired and revoked suppressions" : "active suppressions (not revoked, not expired)")
                + "; at most 500, newest first");
        if (cohortDeviceId != null) body.put("cohort_preview", cohortPreview(cohortDeviceId, cohortSourceKey));
        else if (sourceOnly) body.put("cohort_preview", sourceCohortPreview(cohortSourceKey));
        return Answer.ok(body);
    }

    private Map<String, Object> sourceCohortPreview(String sourceKey) {
        Map<String, Object> m = new LinkedHashMap<>();
        Map<String, Integer> vendors = new java.util.TreeMap<>();
        repository.cohortVendors(sourceKey).forEach((v, n) -> {
            if (LogSuppressionRules.validVendor(v) && n != null && n > 0) vendors.put(v, n);
        });
        if (vendors.isEmpty()) {
            m.put("available", false);
            m.put("source_key", sourceKey);
            m.put("source_words", LogSuppressionRules.sourceWords(sourceKey));
            m.put("note", "No vendor is stored for any device with coverage of this log source, so its cohort is unknown; a suppression for the cohort is not offered.");
            return m;
        }
        if (vendors.size() > 1) {
            m.put("available", false);
            m.put("source_key", sourceKey);
            m.put("source_words", LogSuppressionRules.sourceWords(sourceKey));
            m.put("note", "This log source is read from devices of more than one vendor, so a cohort cannot be named from the source alone; start the suppression from a device finding.");
            return m;
        }
        var only = vendors.entrySet().iterator().next();
        m.put("available", true);
        m.put("vendor", only.getKey());
        m.put("vendor_words", LogSuppressionRules.vendorWords(only.getKey()));
        m.put("source_key", sourceKey);
        m.put("source_words", LogSuppressionRules.sourceWords(sourceKey));
        m.put("devices", only.getValue());
        m.put("counts", "stored devices of this vendor with log coverage of this source today (any coverage state); the vendor is the only one stored for this source; devices that join later are covered too");
        return m;
    }

    private Map<String, Object> cohortPreview(String deviceId, String sourceKey) {
        Map<String, Object> m = new LinkedHashMap<>();
        Optional<String> vendor = repository.deviceVendor(deviceId).filter(LogSuppressionRules::validVendor);
        if (vendor.isEmpty()) {
            m.put("available", false);
            m.put("note", "The vendor of this device is not stored, so its cohort is unknown; a suppression for the cohort is not offered.");
            return m;
        }
        int devices = repository.cohortDevices(vendor.get(), sourceKey);
        m.put("available", devices > 0);
        m.put("vendor", vendor.get());
        m.put("vendor_words", LogSuppressionRules.vendorWords(vendor.get()));
        m.put("source_key", sourceKey);
        m.put("source_words", LogSuppressionRules.sourceWords(sourceKey));
        m.put("devices", devices);
        m.put("counts", "stored devices of this vendor with log coverage of this source today (any coverage state); devices that join later are covered too");
        if (devices < 1) m.put("note", "No stored device of this vendor has coverage of this log source.");
        return m;
    }

    public Answer revoke(String actorFingerprint, String suppressionId, Object reasonValue) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) return refused(403, "SUPPRESSION_NOT_PERMITTED", "No authenticated session.");
        if (suppressionId == null || !SUPPRESSION_ID.matcher(suppressionId).matches()) {
            return refused(400, "SUPPRESSION_ID_INVALID", "The suppression id is not a valid identifier.");
        }
        String reason = reason(reasonValue);
        if (reason == null) return refused(400, "SUPPRESSION_REASON_INVALID", "A reason of 1 to " + LogSuppressionRules.MAX_REASON + " characters is required.");
        Optional<SuppressionRow> existing = repository.find(suppressionId);
        if (existing.isEmpty()) return refused(404, "SUPPRESSION_NOT_FOUND", "No such suppression.");
        if (existing.get().revokedAt() != null) return refused(409, "SUPPRESSION_ALREADY_REVOKED", "The suppression was already revoked.");
        Instant now = clock.instant();
        Optional<SuppressionRow> revoked = repository.revoke(actorFingerprint, suppressionId, reason, now);
        if (revoked.isEmpty()) return refused(409, "SUPPRESSION_ALREADY_REVOKED", "The suppression was already revoked.");
        return Answer.ok(single(revoked.get(), now));
    }

    private static String reason(Object value) {
        if (!(value instanceof String s)) return null;
        String stripped = s.strip();
        return stripped.isEmpty() || stripped.length() > LogSuppressionRules.MAX_REASON ? null : stripped;
    }

    private static Map<String, Object> single(SuppressionRow row, Instant now) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("suppression", shape(row, now));
        return body;
    }

    static Map<String, Object> shape(SuppressionRow r, Instant now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("suppression_id", r.suppressionId());
        m.put("rule_kind", r.ruleKind());
        m.put("rule_key", r.ruleKey());
        m.put("scope", r.scope());
        m.put("device_ids", r.deviceIds());
        if (r.isCohort()) {
            m.put("cohort_vendor", r.cohortVendor());
            m.put("cohort_source_key", r.cohortSourceKey());
            m.put("cohort_label", LogSuppressionRules.cohortLabel(r.cohortVendor(), r.cohortSourceKey()));
        }
        m.put("state", r.state(now));
        m.put("reason", r.reason());
        m.put("created_by_actor_fingerprint", r.createdBy());
        m.put("created_at", r.createdAt().toString());
        m.put("expires_at", r.expiresAt().toString());
        m.put("revoked_at", r.revokedAt() == null ? null : r.revokedAt().toString());
        m.put("revoke_reason", r.revokeReason());
        return m;
    }

    private static Answer refused(int status, String code, String message) {
        return Answer.refused(status, code, message);
    }
}
