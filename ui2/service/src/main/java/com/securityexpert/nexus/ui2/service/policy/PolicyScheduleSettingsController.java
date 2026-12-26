package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Administration › Policy schedules: how many days ahead a schedule end counts as "expiring" (CLI
 * {@code policy-schedule-settings}, {@code policy-schedule-settings-set}). The read uses the policy read right
 * ({@code policy_read}); the write is {@code policy_schedule_settings_write}, {@code role:security_admin}, never the aiview
 * persona. The read answers {@code can_write} (the caller's own write permission, decided here, never in the browser); the
 * write checks the same permission again before anything is stored. A change is audited by the V360 trigger.
 *
 * <p>The V465 protected sites ride the same routes: the answer adds the locations of the IPAM list with their network
 * counts. The names are environment data, so the aiview persona gets the counts only.
 */
@RestController
public final class PolicyScheduleSettingsController {
    private final PolicyScheduleSettingsService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    private ProtectedSitesService protectedSites;

    /** The locations and counts beside the chosen protected sites; absent in unit tests of the other settings. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setProtectedSitesService(ProtectedSitesService protectedSites) {
        this.protectedSites = protectedSites;
    }

    public PolicyScheduleSettingsController(PolicyScheduleSettingsService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/policy/schedule-settings")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(present(service.view(mayWrite(request)), request));
    }

    @PutMapping("/api/v2/policy/schedule-settings")
    public ResponseEntity<Map<String, Object>> write(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request)) {
            return error(new PolicyScheduleSettingsService.Refusal(403, PolicyScheduleSettingsService.NOT_PERMITTED,
                    "Changing the policy schedule settings needs the Security Admin role.", List.of()));
        }
        var result = service.update(actor, body);
        if (!result.isOk()) return error(result.refusal());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(present(result.body(), request));
    }

    private Map<String, Object> present(Map<String, Object> view, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        List<String> chosen = view.get(PolicyScheduleSettingsService.PROTECTED_KEY) instanceof List<?> list
                ? list.stream().map(String::valueOf).toList() : List.of();
        Map<String, Object> body = new LinkedHashMap<>(view);
        boolean readable = Boolean.TRUE.equals(view.get("protected_sites_readable"));
        body.put("protected_sites_count", readable ? chosen.size() : null);
        body.put("protected_sites_masked", masked);
        if (protectedSites != null) body.putAll(protectedSites.describe(chosen, masked));
        if (masked) body.put(PolicyScheduleSettingsService.PROTECTED_KEY, List.of());
        return body;
    }

    /** The caller may change the setting: holds policy_schedule_settings_write and is not the aiview persona. */
    boolean mayWrite(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        return rbac.evaluateAny(actor, actions.find(ActionRegistry.POLICY_SCHEDULE_SETTINGS_WRITE).orElseThrow().requiredRoleTokens(),
                Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    private static ResponseEntity<Map<String, Object>> error(PolicyScheduleSettingsService.Refusal refusal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refusal.code());
        body.put("error", refusal.code());
        body.put("message", refusal.message());
        body.put("problems", refusal.problems());
        return ResponseEntity.status(HttpStatus.valueOf(refusal.status())).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
