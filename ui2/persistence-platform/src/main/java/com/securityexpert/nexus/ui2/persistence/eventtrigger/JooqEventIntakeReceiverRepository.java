package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;
import org.jooq.exception.IntegrityConstraintViolationException;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link EventIntakeReceiverStore}. A write is one {@link AuditedTransactionBoundary} transaction under its action
 * id, so {@code tr_audit_event_intake_listener_setting} and {@code tr_audit_event_intake_source} record the actor and the old
 * and new values (the address, the label, the reason and the actor are tier-2 redacted by {@code audit_redaction_policy}).
 */
public final class JooqEventIntakeReceiverRepository implements EventIntakeReceiverStore {

    private static final String LISTENER_COLUMNS = "transport, port, reason, updated_by, updated_at";
    private static final String SOURCE_COLUMNS = "source_id, vendor, host(source_address) as source_address, domain_label, created_by, created_at, "
            + "manager_device_id, manager_domain_ref";
    private static final String SEEDED_OFF_REASON = "Seeded OFF at source enrollment: fail-closed default";
    private static final String REMOVED_OFF_REASON = "Switched OFF at source removal: fail-closed default";
    private static final String SOURCE_PK_CONSTRAINT = "event_intake_source_pkey";
    private static final String SOURCE_ADDRESS_CONSTRAINT = "event_intake_source_address_key";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqEventIntakeReceiverRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<ListenerRow> readListener() {
        return transactions.inTransaction(dsl -> dsl.fetchOptional(
                "select " + LISTENER_COLUMNS + " from event_intake_listener_setting where setting_id = 'LISTENER'")
                .map(JooqEventIntakeReceiverRepository::listener));
    }

    @Override
    public ListenerRow writeListener(String actorFingerprint, String transport, Integer port, String reason) {
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, LISTENER_SET_ACTION, dsl -> listener(dsl.fetchOne(
                "insert into event_intake_listener_setting (setting_id, transport, port, reason, updated_by, updated_at) "
                        + "values ('LISTENER', {0}, {1}, {2}, {3}, now()) "
                        + "on conflict (setting_id) do update set transport = excluded.transport, port = excluded.port, "
                        + "reason = excluded.reason, updated_by = excluded.updated_by, updated_at = excluded.updated_at "
                        + "returning " + LISTENER_COLUMNS,
                transport, port, reason, actorFingerprint)));
    }

    @Override
    public List<SourceRow> readSources() {
        return transactions.inTransaction(dsl -> dsl.fetch(
                "select " + SOURCE_COLUMNS + " from event_intake_source order by source_id")
                .map(JooqEventIntakeReceiverRepository::source));
    }

    @Override
    public SourceRow addSource(String actorFingerprint, String sourceId, String vendor, String sourceAddress, String domainLabel,
            String reason) {
        return addSource(actorFingerprint, sourceId, vendor, sourceAddress, domainLabel, reason, null, null);
    }

    @Override
    public SourceRow addSource(String actorFingerprint, String sourceId, String vendor, String sourceAddress, String domainLabel,
            String reason, String managerDeviceId, String managerDomainRef) {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(vendor, "vendor");
        Objects.requireNonNull(sourceAddress, "sourceAddress");
        Objects.requireNonNull(reason, "reason");
        try {
            return audited.inTransaction(actorFingerprint, SOURCE_ADD_ACTION, dsl -> {
                if (dsl.fetchOptional("select 1 from event_intake_source where source_id = {0}", sourceId).isPresent()) {
                    throw new DuplicateSourceException(DuplicateSourceException.Kind.SOURCE_ID);
                }
                if (dsl.fetchOptional("select 1 from event_intake_source where source_address = {0}::inet", sourceAddress).isPresent()) {
                    throw new DuplicateSourceException(DuplicateSourceException.Kind.SOURCE_ADDRESS);
                }
                SourceRow created = source(dsl.fetchOne(
                        "insert into event_intake_source (source_id, vendor, source_address, domain_label, reason, created_by, created_at, "
                                + "manager_device_id, manager_domain_ref) "
                                + "values ({0}, {1}, {2}::inet, {3}, {4}, {5}, now(), {6}, {7}) returning " + SOURCE_COLUMNS,
                        sourceId, vendor, sourceAddress, domainLabel, reason, actorFingerprint, managerDeviceId, managerDomainRef));
                // An enrollment always starts OFF (PO record 2026-12-02 control 8): a row left behind by an earlier enrollment of
                // the same id is turned OFF too, so a re-enrolled source never resumes a previous ON state. Nothing here sets ON.
                dsl.execute("insert into event_trigger_settings (level, setting_key, enabled, reason, updated_by, updated_at) "
                        + "values ('EVENT_SOURCE', {0}, false, {1}, {2}, now()) on conflict (level, setting_key) do update set "
                        + "enabled = false, reason = excluded.reason, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                        sourceId, SEEDED_OFF_REASON, actorFingerprint);
                return created;
            });
        } catch (IntegrityConstraintViolationException raced) {
            // A concurrent enrollment won between the check and the insert: classify by the constraint that fired.
            String message = String.valueOf(raced.getMessage());
            if (message.contains(SOURCE_ADDRESS_CONSTRAINT)) {
                throw new DuplicateSourceException(DuplicateSourceException.Kind.SOURCE_ADDRESS);
            }
            if (message.contains(SOURCE_PK_CONSTRAINT)) {
                throw new DuplicateSourceException(DuplicateSourceException.Kind.SOURCE_ID);
            }
            throw raced;
        }
    }

    @Override
    public Optional<SourceRow> bindSource(String actorFingerprint, String sourceId, String managerDeviceId, String managerDomainRef,
            String reason) {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, SOURCE_BIND_ACTION, dsl -> dsl.fetchOptional(
                "update event_intake_source set manager_device_id = {0}, manager_domain_ref = {1}, reason = {2} "
                        + "where source_id = {3} returning " + SOURCE_COLUMNS,
                managerDeviceId, managerDomainRef, reason, sourceId).map(JooqEventIntakeReceiverRepository::source));
    }

    @Override
    public boolean removeSource(String actorFingerprint, String sourceId, String reason) {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, SOURCE_REMOVE_ACTION, dsl -> {
            int updated = dsl.execute("update event_intake_source set reason = {0} where source_id = {1}", reason, sourceId);
            if (updated == 0) {
                return false;
            }
            boolean deleted = dsl.execute("delete from event_intake_source where source_id = {0}", sourceId) > 0;
            // The source's kill-switch row goes OFF in the same audited transaction; the row stays (no DELETE privilege) and an
            // absent row stays absent. Fail closed only: nothing here sets a switch ON.
            dsl.execute("update event_trigger_settings set enabled = false, reason = {0}, updated_by = {1}, updated_at = now() "
                    + "where level = 'EVENT_SOURCE' and setting_key = {2}", REMOVED_OFF_REASON, actorFingerprint, sourceId);
            return deleted;
        });
    }

    private static ListenerRow listener(Record r) {
        OffsetDateTime updatedAt = r.get("updated_at", OffsetDateTime.class);
        return new ListenerRow(r.get("transport", String.class), r.get("port", Integer.class), r.get("reason", String.class),
                r.get("updated_by", String.class), updatedAt == null ? null : updatedAt.toInstant());
    }

    private static SourceRow source(Record r) {
        OffsetDateTime createdAt = r.get("created_at", OffsetDateTime.class);
        return new SourceRow(r.get("source_id", String.class), r.get("vendor", String.class),
                r.get("source_address", String.class), r.get("domain_label", String.class),
                r.get("created_by", String.class), createdAt == null ? null : createdAt.toInstant(),
                r.get("manager_device_id", String.class), r.get("manager_domain_ref", String.class));
    }
}
