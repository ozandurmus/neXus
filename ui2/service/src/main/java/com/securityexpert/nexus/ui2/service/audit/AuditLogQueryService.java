package com.securityexpert.nexus.ui2.service.audit;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.fasterxml.jackson.annotation.JsonProperty;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.ProductModuleId;

/** The bounded audit-log summary; snapshot JSON never leaves the database on this route. */
@Service
public final class AuditLogQueryService {

    private static final int RECENT_LIMIT = 100;

    /** {@code productModule} and {@code correlationId} are NULL for a row not caused by a request (module step 4, contract 7.1). */
    public record AuditEvent(long id, @JsonProperty("occurred_at") Instant occurredAt,
            String actor, String action, String outcome, String target,
            @JsonProperty("product_module") String productModule,
            @JsonProperty("correlation_id") String correlationId) {
    }

    private final TransactionBoundary transactionBoundary;

    public AuditLogQueryService(TransactionBoundary transactionBoundary) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
    }

    public List<AuditEvent> recent() {
        return recent(null, null);
    }

    /**
     * The newest events, optionally narrowed to one module and/or one hand-off UUID (both filters combine with AND), so one query
     * reconstructs a cross-module chain. Both values are bound parameters; the module is a member of the closed enum by type.
     */
    public List<AuditEvent> recent(ProductModuleId productModule, UUID correlationId) {
        String module = productModule == null ? null : productModule.wire();
        String correlation = correlationId == null ? null : correlationId.toString();
        return transactionBoundary.inTransaction(dsl -> dsl.fetch(
                "select audit_id, occurred_at, actor_fingerprint, action_id, operation, row_pk, product_module, correlation_id "
                        + "from audit_log where (cast({0} as text) is null or product_module = cast({0} as text)) "
                        + "and (cast({1} as text) is null or correlation_id = cast(cast({1} as text) as uuid)) "
                        + "order by occurred_at desc limit {2}", module, correlation, RECENT_LIMIT)
                .map(row -> new AuditEvent(
                        row.get("audit_id", Long.class),
                        row.get("occurred_at", Timestamp.class).toInstant(),
                        row.get("actor_fingerprint", String.class),
                        row.get("action_id", String.class),
                        row.get("operation", String.class),
                        row.get("row_pk", String.class),
                        row.get("product_module", String.class),
                        row.get("correlation_id") == null ? null : row.get("correlation_id").toString())));
    }
}
