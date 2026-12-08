package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import jakarta.servlet.http.HttpServletRequest;

/**
 * The rule object usage ledger's upload limit settings (PO 2026-12-02 "configurable, not constant"): rows and decompressed bytes
 * per uploaded file. The settings are global, not per policy, so the path is the literal
 * {@code /api/v2/policy/rule-usage-ledger-settings}, which the policy routes' {@code {id}} wildcard cannot match.
 *
 * <p>{@code GET} is read like the ledger summary (it carries no policy or device data, so the masked persona reads it too).
 * {@code PUT {"max_rows": N, "max_bytes": N}} (either key optional) needs security_admin and never the masked persona; the route
 * gate admits the ledger's upload role set and this controller checks security_admin again. A value outside the measured bounds
 * or not a whole number is 400 and names the bound; the same values are a 200 no-op; the write is audited by the table's trigger.
 * A row limit above the default is stored and answered with a plain {@code warning} sentence: a warning never refuses.</p>
 */
@RestController
public final class RuleUsageLedgerSettingsController {
    static final String PATH = "/api/v2/policy/rule-usage-ledger-settings";
    private final RouLedgerSettingsService settings;
    private final RbacEvaluator rbac;

    public RuleUsageLedgerSettingsController(RouLedgerSettingsService settings, RbacEvaluator rbac) {
        this.settings = settings; this.rbac = rbac;
    }

    @GetMapping(PATH)
    public ResponseEntity<?> read(HttpServletRequest request) {
        Map<String, Object> body;
        try { body = new LinkedHashMap<>(settings.read()); }
        catch (RuntimeException unreadable) { return error(503, "SETTINGS_UNAVAILABLE: the ledger limits could not be read"); }
        body.put("can_set", canSet(request));
        return ok(body);
    }

    @PutMapping(PATH)
    public ResponseEntity<?> write(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return error(403, "MASKED_VIEW_READ_ONLY");
        if (!canSet(request)) return error(403, "SECURITY_ADMIN_REQUIRED: the ledger upload limits are set by a security_admin");
        try {
            var out = new LinkedHashMap<>(settings.set(actor(request), body));
            out.put("can_set", true);
            return ok(out);
        } catch (RouLedgerSettingsService.Refused refused) {
            return error(400, refused.code() + ": " + refused.getMessage());
        } catch (RuntimeException unavailable) {
            return error(503, "SETTINGS_UNAVAILABLE: the ledger limits could not be stored");
        }
    }

    private boolean canSet(HttpServletRequest request) {
        String actor = actor(request);
        return actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
            && rbac.evaluateAny(actor, Set.of(RoleToken.SECURITY_ADMIN), Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }
    private static String actor(HttpServletRequest request) { return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE); }
    private static ResponseEntity<?> ok(Map<String, Object> body) { return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(body)); }
    private static ResponseEntity<?> error(int code, String message) { return ResponseEntity.status(code).cacheControl(CacheControl.noStore()).body(Map.of("error", message)); }
}
