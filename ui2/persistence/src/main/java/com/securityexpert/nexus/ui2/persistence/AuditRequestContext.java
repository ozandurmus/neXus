package com.securityexpert.nexus.ui2.persistence;

import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;

/**
 * The module tag and the hand-off correlation ID of the request running on this thread
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 7.1, module structure step 4).
 *
 * <p>The servlet layer sets it once per request, from the route's placement in the module partition (never from client input; only the
 * UUID of {@code X-Overwatch-Correlation-Id} comes from the request, and only after it parsed as a UUID) and clears it in a
 * {@code finally}. {@link AuditedTransactionBoundary} copies it into the transaction settings {@code app.product_module} and
 * {@code app.correlation_id}, from which {@code trg_tag_audit_log_context} fills {@code audit_log}; the
 * {@code authz_decisions} insert reads it directly. A thread without a tag (a worker, a scheduler, a migration) writes NULL for both
 * columns: NULL is "no module known", never a default module.</p>
 */
public final class AuditRequestContext {

    /** The tag of one request; either part may be absent. */
    public record Tag(ProductModuleId productModule, UUID correlationId) {

        public String productModuleWire() {
            return productModule == null ? null : productModule.wire();
        }
    }

    private static final ThreadLocal<Tag> CURRENT = new ThreadLocal<>();

    private AuditRequestContext() {
    }

    /** Sets the tag of this thread's request; with both parts absent the thread carries no tag. */
    public static void set(ProductModuleId productModule, UUID correlationId) {
        if (productModule == null && correlationId == null) {
            CURRENT.remove();
        } else {
            CURRENT.set(new Tag(productModule, correlationId));
        }
    }

    public static Optional<Tag> current() {
        return Optional.ofNullable(CURRENT.get());
    }

    public static void clear() {
        CURRENT.remove();
    }
}
