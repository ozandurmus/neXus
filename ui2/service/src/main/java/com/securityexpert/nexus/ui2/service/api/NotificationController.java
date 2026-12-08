package com.securityexpert.nexus.ui2.service.api;

import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationNotification;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationNotificationRepository;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * {@code GET /notifications} (14G CG-7d): the minimal notification surface
 * this movement adds -- no functional one existed before it (WORKER.md
 * scope note). Backs the shell badge; the Configuration screen's own
 * per-category "override" marker is served from {@code
 * ConfigurationController}'s {@code overrides} field instead, so this
 * route stays a simple recent-notifications feed.
 *
 * <p>{@code POST /notifications/read} marks rows read (action {@code notifications_mark_read}: the two administrators,
 * never aiview). The table has no user column, so the read state is one per installation: whoever marks a row read
 * marks it for everyone. A per-user state would need a migration and a Product Owner decision.</p>
 */
@RestController
public final class NotificationController {

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ISO_INSTANT;
    private static final int DEFAULT_LIMIT = 50;
    static final int MAX_IDS_PER_REQUEST = 100;

    private final ConfigurationNotificationRepository notificationRepository;
    private final TopologyNamePseudonymizer names;

    public NotificationController(ConfigurationNotificationRepository notificationRepository,
            TopologyNamePseudonymizer names) {
        this.notificationRepository = notificationRepository;
        this.names = names;
    }

    @GetMapping("/notifications")
    public ResponseEntity<Map<String, Object>> list(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("notifications", notificationRepository.listRecent(DEFAULT_LIMIT).stream()
                .map(n -> toBody(n, masked, names))
                .toList());
        return ResponseEntity.ok(body);
    }

    @PostMapping("/notifications/read")
    public ResponseEntity<Map<String, Object>> markRead(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || actor.isBlank() || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            return error(HttpStatus.FORBIDDEN, "WRONG_ROLE");
        }
        boolean all;
        List<String> ids = List.of();
        if (body == null) return error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
        for (String key : body.keySet()) {
            if (!key.equals("notification_ids") && !key.equals("all")) return error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
        }
        boolean hasIds = body.containsKey("notification_ids");
        boolean hasAll = body.containsKey("all");
        if (hasIds == hasAll) return error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
        if (hasAll) {
            if (!Boolean.TRUE.equals(body.get("all"))) return error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
            all = true;
        } else {
            all = false;
            if (!(body.get("notification_ids") instanceof List<?> raw) || raw.isEmpty()
                    || raw.size() > MAX_IDS_PER_REQUEST) {
                return error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
            }
            Set<String> seen = new HashSet<>();
            for (Object id : raw) {
                if (!(id instanceof String text) || text.isBlank() || !seen.add(text)) {
                    return error(HttpStatus.BAD_REQUEST, "INVALID_REQUEST");
                }
            }
            ids = List.copyOf(raw.stream().map(String.class::cast).toList());
        }
        var result = notificationRepository.markRead(ids, all, actor, ActionRegistry.NOTIFICATIONS_MARK_READ);
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("marked", result.marked());
        answer.put("already_read", result.alreadyRead());
        answer.put("unknown", result.unknown());
        return ResponseEntity.ok(answer);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", code);
        return ResponseEntity.status(status).body(body);
    }

    /**
     * An override path is {@code category/category/<entry name>}: the entry name is a configuration object, zone or
     * rule name the device owner chose, which the free-text pass of the masking advice only catches when the name was
     * first met on another screen. The replay viewer gets the category (a closed element name) and a keyed pseudonym of
     * the rest, so the same element reads the same everywhere and no name leaves.
     */
    static List<String> overridePaths(List<String> paths, boolean masked, TopologyNamePseudonymizer names) {
        if (!masked) return paths;
        return paths.stream().map(path -> {
            int slash = path.indexOf('/');
            String category = slash > 0 ? path.substring(0, slash) : "";
            if (!category.matches("[A-Za-z0-9_-]{1,40}")) return names.maskPolicyName("config-element", path);
            return category + "/" + names.maskPolicyName("config-element", path.substring(slash + 1));
        }).toList();
    }

    static Map<String, Object> toBody(ConfigurationNotification notification, boolean masked,
            TopologyNamePseudonymizer names) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("notification_id", notification.notificationId());
        body.put("device_id", notification.deviceId());
        body.put("run_id", notification.runId());
        body.put("kind", notification.kind());
        body.put("summary", notification.summary());
        body.put("override_paths", overridePaths(notification.overridePaths(), masked, names));
        body.put("created_at", TIMESTAMP.format(notification.createdAt()));
        body.put("read_at", notification.readAt().map(TIMESTAMP::format).orElse(null));
        return body;
    }
}
