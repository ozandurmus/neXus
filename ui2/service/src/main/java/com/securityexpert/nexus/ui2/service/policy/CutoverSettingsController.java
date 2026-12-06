package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.Clock;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Cutover runtime settings (PO 2026-12-02 01:00 "configurable, not constant"): how long the flow rows of a cutover
 * assessment are kept and whether the hourly retention pass runs. {@code GET} is {@code cutover_assessment_read}
 * (every role that reads cutover, the aiview persona included: the answer holds numbers and switches only);
 * {@code PUT} is {@code cutover_settings_write}, {@code role:security_admin}, never onboarding_admin and never aiview.
 * The write checks that permission again here, validates before anything is stored, and refuses with a fixed sentence
 * that names the range and never echoes the input. A value equal to the stored one is a no-op (nothing written, no audit
 * row). Raising or lowering is never refused on policy grounds (PO 2026-11-18); the screen warns before a lower value.
 */
@RestController
public final class CutoverSettingsController {
    static final String PATH = CutoverAssessmentController.BASE + "/settings";
    static final String INVALID = "CUTOVER_SETTINGS_INVALID";
    static final String DAYS_REFUSAL = "flow_retention_days must be a whole number from "
        + CutoverFlowRetention.MIN_DAYS + " to " + CutoverFlowRetention.MAX_DAYS + ".";
    static final String ENABLED_REFUSAL = "retention_enabled must be true or false.";
    static final String KEYS_REFUSAL = "Send flow_retention_days, retention_enabled or both, and no other key.";
    private static final Set<String> KEYS = Set.of("flow_retention_days", "retention_enabled");

    private final CutoverFlowRetention retention;
    private final RbacEvaluator rbac;
    private final Clock clock;

    public CutoverSettingsController(CutoverFlowRetention retention, RbacEvaluator rbac, Clock clock) {
        this.retention = retention; this.rbac = rbac; this.clock = clock;
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        return ok(view(retention.live(), mayWrite(request)));
    }

    @PutMapping(PATH)
    public ResponseEntity<Map<String, Object>> write(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request)) return refuse(403, "CUTOVER_SETTINGS_NOT_PERMITTED", "Changing the cutover settings needs the Security Admin role.", null);
        if (body == null || body.isEmpty() || !KEYS.containsAll(body.keySet())) return refuse(400, INVALID, KEYS_REFUSAL, null);
        Integer days = null; Boolean enabled = null;
        if (body.containsKey("flow_retention_days")) {
            days = wholeDays(body.get("flow_retention_days"));
            if (days == null) return refuse(400, INVALID, DAYS_REFUSAL, "flow_retention_days");
        }
        if (body.containsKey("retention_enabled")) {
            if (!(body.get("retention_enabled") instanceof Boolean flag)) return refuse(400, INVALID, ENABLED_REFUSAL, "retention_enabled");
            enabled = flag;
        }
        return ok(view(retention.update(days, enabled, actor), true));
    }

    /** The whole number within the accepted range, or null for anything else (a fraction, text, a flag, an out-of-range number). */
    static Integer wholeDays(Object value) {
        long number;
        if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte) number = ((Number) value).longValue();
        else if (value instanceof BigInteger big && big.bitLength() < 32) number = big.longValue();
        else return null;
        return number >= CutoverFlowRetention.MIN_DAYS && number <= CutoverFlowRetention.MAX_DAYS ? (int) number : null;
    }

    private Map<String, Object> view(CutoverFlowRetention.Live live, boolean canWrite) {
        var out = new LinkedHashMap<String, Object>();
        out.put("flow_retention_days", live.days());
        out.put("default_flow_retention_days", CutoverFlowRetention.DEFAULT_RETENTION_DAYS);
        out.put("min_flow_retention_days", CutoverFlowRetention.MIN_DAYS);
        out.put("max_flow_retention_days", CutoverFlowRetention.MAX_DAYS);
        out.put("retention_enabled", live.storedEnabled());
        out.put("deployment_enabled", retention.enabled());
        out.put("source", live.stored() ? "STORED" : "DEFAULT");
        out.put("updated_at", live.updatedAt() == null ? null : live.updatedAt().toString());
        out.put("can_write", canWrite);
        return out;
    }

    /** The caller may change the settings: security_admin and not the aiview persona. */
    private boolean mayWrite(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
            && rbac.evaluateAny(actor, Set.of(RoleToken.SECURITY_ADMIN), clock.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    private static ResponseEntity<Map<String, Object>> ok(Map<String, Object> body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }

    private static ResponseEntity<Map<String, Object>> refuse(int status, String code, String message, String field) {
        var body = new LinkedHashMap<String, Object>();
        body.put("error", code);
        body.put("message", message);
        if (field != null) body.put("field", field);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
