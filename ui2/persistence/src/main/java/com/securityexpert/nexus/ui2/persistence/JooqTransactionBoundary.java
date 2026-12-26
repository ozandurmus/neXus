package com.securityexpert.nexus.ui2.persistence;

import java.sql.SQLException;
import java.util.Objects;
import java.util.function.Function;

import org.jooq.DSLContext;

import com.securityexpert.nexus.ui2.platform.ManagerReadsPaused;

/**
 * The concrete {@link TransactionBoundary}: one jOOQ transaction per call,
 * committed on normal return, rolled back on any exception the work throws
 * (jOOQ's own {@code transactionResult} semantics). Every mutation this
 * movement performs against an audited table runs inside exactly one call
 * to {@link #inTransaction}, wrapped by {@link AuditedTransactionBoundary}
 * so the mutation and its {@code SET LOCAL} context commit or roll back
 * together (C1 §3.5's "commit atomically or neither does").
 */
public final class JooqTransactionBoundary implements TransactionBoundary {

    private final DSLContext dsl;

    public JooqTransactionBoundary(DSLContext dsl) {
        this.dsl = Objects.requireNonNull(dsl, "dsl");
    }

    @Override
    public <T> T inTransaction(Function<DSLContext, T> work) {
        try {
            return dsl.transactionResult(configuration -> work.apply(configuration.dsl()));
        } catch (ManagerReadsPaused paused) {
            throw paused;
        } catch (RuntimeException failure) {
            if (refusedByManagerReadsGuard(failure)) {
                throw new ManagerReadsPaused(failure);
            }
            throw failure;
        }
    }

    /**
     * The V458 guard's refusal, wherever it sits in the cause chain: jOOQ's own exception, or the one Spring translates it
     * into in the service. The one place the database answer becomes {@link ManagerReadsPaused}, for every job insert.
     */
    static boolean refusedByManagerReadsGuard(Throwable failure) {
        for (Throwable t = failure; t != null && t.getCause() != t; t = t.getCause()) {
            if (t instanceof SQLException sql && ManagerReadsPaused.SQL_STATE.equals(sql.getSQLState())) {
                return true;
            }
        }
        return false;
    }
}
