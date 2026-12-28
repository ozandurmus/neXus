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

    /**
     * How many of the highest audit ids the unfiltered read orders by time. The margin exists because transactions commit out of
     * order: an audit id is taken at insert, so a row with a smaller id can carry a later occurred_at than a row with a larger one.
     * The live table showed at most 9.1 s of such skew among its newest 200,000 rows (measured 2026-12-28).
     */
    private static final int UNFILTERED_MARGIN = 5_000;

    private static final String COLUMNS =
            "audit_id, occurred_at, actor_fingerprint, action_id, operation, row_pk, product_module, correlation_id";
    private static final String NEWEST_FIRST = " order by occurred_at desc, audit_id desc limit ";

    // One statement per filter case, so each can use its index: the primary key, or one of the two partial indexes of V361.
    // A "? is null or column = ?" form can use none of them and read the whole table. Public for the plan test.
    public static final String UNFILTERED_SQL = "select " + COLUMNS + " from (select " + COLUMNS
            + " from audit_log order by audit_id desc limit {0}) newest" + NEWEST_FIRST + "{1}";
    public static final String MODULE_SQL = "select " + COLUMNS + " from audit_log where product_module = {0}"
            + NEWEST_FIRST + "{1}";
    public static final String CORRELATION_SQL = "select " + COLUMNS
            + " from audit_log where correlation_id = cast({0} as uuid)" + NEWEST_FIRST + "{1}";
    // The hand-off id first (a chain is a handful of rows); materialized so the module index cannot be chosen instead.
    public static final String CORRELATION_AND_MODULE_SQL = "with chain as materialized (select " + COLUMNS
            + " from audit_log where correlation_id = cast({0} as uuid)) select " + COLUMNS
            + " from chain where product_module = {1}" + NEWEST_FIRST + "{2}";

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
        String statement;
        Object[] bindings;
        if (correlation != null && module != null) {
            statement = CORRELATION_AND_MODULE_SQL;
            bindings = new Object[] {correlation, module, RECENT_LIMIT};
        } else if (correlation != null) {
            statement = CORRELATION_SQL;
            bindings = new Object[] {correlation, RECENT_LIMIT};
        } else if (module != null) {
            statement = MODULE_SQL;
            bindings = new Object[] {module, RECENT_LIMIT};
        } else {
            statement = UNFILTERED_SQL;
            bindings = new Object[] {UNFILTERED_MARGIN, RECENT_LIMIT};
        }
        return transactionBoundary.inTransaction(dsl -> dsl.fetch(statement, bindings)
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
