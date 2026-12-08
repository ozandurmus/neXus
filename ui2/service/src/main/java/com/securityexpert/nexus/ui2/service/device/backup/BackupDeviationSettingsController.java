package com.securityexpert.nexus.ui2.service.device.backup;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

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
 * The Backups "major configuration changes" window setting (PO rule 2026-12-02 "configurable, not constant").
 * {@code GET /api/v2/backups/deviations/settings} is gated like the deviations read ({@code device_backup_read}) and
 * answers the stored days, the default, the bounds, the source and {@code can_set}; {@code PUT} (route action
 * {@code backup_deviation_settings_write}, security_admin, never aiview) sets {@code {"window_days": N}} with N from 1 to 30.
 * {@code settings} is a literal path segment, so it is never read as a device or run id. The write checks the same
 * permission again before anything is stored; the audit row is written by the table's trigger.
 */
@RestController
public final class BackupDeviationSettingsController {
    private final BackupDeviationSettingsService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public BackupDeviationSettingsController(BackupDeviationSettingsService service, ActionRegistry actions,
            RbacEvaluator rbac) {
        this.service = Objects.requireNonNull(service, "service");
        this.actions = Objects.requireNonNull(actions, "actions");
        this.rbac = Objects.requireNonNull(rbac, "rbac");
    }

    @GetMapping("/api/v2/backups/deviations/settings")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        BackupDeviationSettingsService.View view;
        try {
            view = service.read();
        } catch (RuntimeException e) {
            return error(new BackupDeviationSettingsService.Refusal(503, "SETTINGS_UNAVAILABLE",
                    "the Backups window setting could not be read"));
        }
        Map<String, Object> body = new LinkedHashMap<>(BackupDeviationSettingsService.describe(view));
        body.put("can_set", mayWrite(request));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @PutMapping("/api/v2/backups/deviations/settings")
    public ResponseEntity<Map<String, Object>> write(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || actor.isBlank() || !mayWrite(request)) {
            return error(new BackupDeviationSettingsService.Refusal(403, "SECURITY_ADMIN_REQUIRED",
                    "the Backups window is set by a security_admin"));
        }
        try {
            if (body == null || body.size() != 1 || !body.containsKey(BackupDeviationSettingsService.FIELD)) {
                throw new BackupDeviationSettingsService.Refusal(400, "INVALID_WINDOW_DAYS",
                        BackupDeviationSettingsService.RANGE_WORDS);
            }
            Map<String, Object> out = new LinkedHashMap<>(
                    service.set(actor, body.get(BackupDeviationSettingsService.FIELD)));
            out.put("can_set", true);
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
        } catch (BackupDeviationSettingsService.Refusal refusal) {
            return error(refusal);
        }
    }

    /** The caller may change the window: holds the write action's role (security_admin) and is not the aiview persona. */
    boolean mayWrite(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            return false;
        }
        return rbac.evaluateAny(actor, actions.find(ActionRegistry.BACKUP_DEVIATION_SETTINGS_WRITE).orElseThrow()
                .requiredRoleTokens(), Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    private static ResponseEntity<Map<String, Object>> error(BackupDeviationSettingsService.Refusal refusal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refusal.code());
        body.put("error", refusal.code());
        body.put("message", refusal.getMessage());
        return ResponseEntity.status(HttpStatus.valueOf(refusal.status())).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
