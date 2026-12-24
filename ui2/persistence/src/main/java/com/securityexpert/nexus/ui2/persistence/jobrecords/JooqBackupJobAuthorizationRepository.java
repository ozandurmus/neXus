package com.securityexpert.nexus.ui2.persistence.jobrecords;

import java.util.Objects;
import java.util.Optional;

import org.jooq.impl.DSL;
import org.jooq.impl.SQLDataType;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** {@link BackupJobAuthorizationRepository} over the V-numbered table and its {@code SECURITY DEFINER} standing function. */
public final class JooqBackupJobAuthorizationRepository implements BackupJobAuthorizationRepository {

    private final TransactionBoundary transactionBoundary;

    public JooqBackupJobAuthorizationRepository(TransactionBoundary transactionBoundary) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
    }

    @Override
    public Optional<Recorded> find(String jobId) {
        return transactionBoundary.inTransaction(dsl -> dsl.fetch(
                "select a.origin, a.authority, a.binding_id, j.submitted_by_actor_fingerprint as actor "
                        + "from backup_job_authorization a join jobs j on j.job_id = a.job_id where a.job_id = {0}",
                jobId).stream().findFirst().map(r -> new Recorded(r.get("origin", String.class), r.get("actor", String.class),
                        r.get("authority", String.class), r.get("binding_id", String.class))));
    }

    @Override
    public String requesterStanding(String actorFingerprint, String authority, String bindingId) {
        return transactionBoundary.inTransaction(dsl -> dsl.fetchOne(
                "select ui2_backup_requester_standing({0}, {1}, {2}) as standing",
                DSL.val(actorFingerprint, SQLDataType.CLOB), DSL.val(authority, SQLDataType.CLOB),
                DSL.val(bindingId, SQLDataType.CLOB)).get("standing", String.class));
    }
}
