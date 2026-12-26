package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.systemlog.SystemHealthService;

/**
 * Operations &gt; System health ({@code syslog-health}; docs/design/SYSTEM_HEALTH_SCREEN_2026_10_20.md): one read-only
 * route under the system-log read action ({@code system_log_read}: operator and above, aiview included). The body is
 * counters, state words and opaque ids; the device names it carries ({@code hostname}, {@code cluster_member_ref})
 * go through the privacy masking advice for the aiview persona like every other JSON device row.
 */
@RestController
public final class SystemHealthController {
    private final SystemHealthService service;
    private final java.util.function.LongSupplier policiesNotDelivered;

    public SystemHealthController(SystemHealthService service) {
        this(service, (java.util.function.LongSupplier) null);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public SystemHealthController(SystemHealthService service, org.springframework.beans.factory.ObjectProvider<
            com.securityexpert.nexus.ui2.service.policy.PolicyQueryService> policies) {
        this(service, () -> policies.getObject().notDeliveredCount());
    }

    SystemHealthController(SystemHealthService service, java.util.function.LongSupplier policiesNotDelivered) {
        this.service = service;
        this.policiesNotDelivered = policiesNotDelivered;
    }

    @GetMapping("/api/v2/system-logs/health")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> body = new java.util.LinkedHashMap<>(service.health(Instant.now()));
        // Stored policies their manager no longer delivers: a count only; null (never 0) when it cannot be read.
        Long withdrawn = null;
        if (policiesNotDelivered != null) {
            try {
                withdrawn = policiesNotDelivered.getAsLong();
            } catch (RuntimeException unreadable) {
                System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING,
                        "policy delivery count unreadable cause={0}", unreadable.getClass().getSimpleName());
            }
        }
        body.put("policies_not_delivered", withdrawn);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
