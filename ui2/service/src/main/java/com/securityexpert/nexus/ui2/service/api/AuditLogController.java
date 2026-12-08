package com.securityexpert.nexus.ui2.service.api;

import java.util.Map;
import java.util.UUID;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.service.audit.AuditLogQueryService;
import com.securityexpert.nexus.ui2.service.security.AuditRequestContextFilter;

/** Global, bounded audit summary. Route authorization is enforced by {@code GateChainInterceptor}. */
@RestController
public final class AuditLogController {

    private final AuditLogQueryService auditLogQueryService;

    public AuditLogController(AuditLogQueryService auditLogQueryService) {
        this.auditLogQueryService = auditLogQueryService;
    }

    /**
     * The newest audit events. {@code product_module} (one of the six module wire values) and {@code correlation_id} (a canonical
     * UUID) narrow the list (contract section 7.1); a malformed value is {@code 400}, never silently ignored, because an ignored
     * filter would show every module's rows as if they were the requested chain.
     */
    @GetMapping("/audit-logs")
    public ResponseEntity<?> recent(@RequestParam(name = "product_module", required = false) String productModule,
            @RequestParam(name = "correlation_id", required = false) String correlationId) {
        ProductModuleId module = null;
        if (productModule != null) {
            module = ProductModuleId.fromWire(productModule).orElse(null);
            if (module == null) {
                return ResponseEntity.badRequest().cacheControl(CacheControl.noStore())
                        .body(Map.of("error", "PRODUCT_MODULE_INVALID"));
            }
        }
        UUID correlation = null;
        if (correlationId != null) {
            correlation = AuditRequestContextFilter.parseCorrelationId(correlationId).orElse(null);
            if (correlation == null) {
                return ResponseEntity.badRequest().cacheControl(CacheControl.noStore())
                        .body(Map.of("error", "CORRELATION_ID_INVALID"));
            }
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(Map.of("events", auditLogQueryService.recent(module, correlation)));
    }
}
