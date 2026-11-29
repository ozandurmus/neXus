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
 * <p>Scope: one device or a list of 1 to 20 device ids. The design's third scope, "the cohort", is not built: it needs a
 * cohort definition the design leaves to P2 question 10, so it is refused as {@code SCOPE_NOT_SUPPORTED}. A device id is
 * checked for form only, never against the inventory (an id that names no device suppresses nothing).</p>
 */
public final class LogSuppressionService {
    private static final Pattern DEVICE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final Pattern SUPPRESSION_ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Set<String> CREATE_KEYS = Set.of("rule_key", "device_ids", "days", "reason", "scope");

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
        if (scope != null && !"DEVICES".equals(scope)) {
            return refused(400, "SCOPE_NOT_SUPPORTED", "Only a list of devices is supported; a suppression for the cohort is not built.");
        }
        for (String key : body.keySet()) {
            if (!CREATE_KEYS.contains(key)) return refused(400, "SUPPRESSION_INVALID", "The body holds a field that is not part of a suppression.");
        }
        if (!(body.get("rule_key") instanceof String ruleKey) || LogSuppressionRules.ruleKind(ruleKey) == null) {
            return refused(400, "SUPPRESSION_RULE_KEY_INVALID", "The rule is a marker id or a template id.");
        }
        if (!LogSuppressionRules.suppressible(ruleKey)) {
            return refused(409, "MARKER_NOT_SUPPRESSIBLE",
                    "A marker with severity weight 1.0 can be acknowledged but never suppressed by rule.");
        }
        if (!(body.get("device_ids") instanceof List<?> raw) || raw.isEmpty()) {
            return refused(400, "SUPPRESSION_DEVICES_INVALID", "Name 1 to " + LogSuppressionRules.MAX_DEVICES + " devices.");
        }
        if (raw.size() > LogSuppressionRules.MAX_DEVICES) {
            return refused(400, "SUPPRESSION_DEVICES_TOO_MANY", "At most " + LogSuppressionRules.MAX_DEVICES + " devices per suppression.");
        }
        Set<String> devices = new LinkedHashSet<>();
        for (Object o : raw) {
            if (!(o instanceof String d) || !DEVICE_ID.matcher(d).matches()) {
                return refused(400, "SUPPRESSION_DEVICES_INVALID", "A device id is not a valid opaque identifier.");
            }
            devices.add(d);
        }
        if (!(body.get("days") instanceof Number n) || n.doubleValue() != Math.rint(n.doubleValue())
                || n.longValue() < 1 || n.longValue() > LogSuppressionRules.MAX_DAYS) {
            return refused(400, "SUPPRESSION_DAYS_INVALID", "The expiry is a whole number of days from 1 to " + LogSuppressionRules.MAX_DAYS + ".");
        }
        String reason = reason(body.get("reason"));
        if (reason == null) return refused(400, "SUPPRESSION_REASON_INVALID", "A reason of 1 to " + LogSuppressionRules.MAX_REASON + " characters is required.");
        Instant now = clock.instant();
        SuppressionRow row = new SuppressionRow(UUID.randomUUID().toString(), LogSuppressionRules.ruleKind(ruleKey), ruleKey,
                new ArrayList<>(devices), reason, actorFingerprint, now, now.plus(Duration.ofDays(n.intValue())), null, null, null);
        return Answer.ok(single(repository.create(actorFingerprint, row), now));
    }

    public Answer list(boolean includeInactive) {
        Instant now = clock.instant();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (SuppressionRow r : repository.list(includeInactive, now)) rows.add(shape(r, now));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("suppressions", rows);
        body.put("include", includeInactive ? "expired" : "active");
        body.put("counts", (includeInactive ? "active, expired and revoked suppressions" : "active suppressions (not revoked, not expired)")
                + "; at most 500, newest first");
        return Answer.ok(body);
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
        m.put("device_ids", r.deviceIds());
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
