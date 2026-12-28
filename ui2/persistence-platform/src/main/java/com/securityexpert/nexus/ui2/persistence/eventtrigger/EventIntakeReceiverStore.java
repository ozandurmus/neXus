package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The {@code event_intake_listener_setting} and {@code event_intake_source} rows (V330, vendors widened by V419): the stored
 * listener setting of the direct syslog receiver and the senders enrolled for it (PO 2026-12-02 sections 2 and 2.1). Every write is one
 * audited transaction (the audit trigger records the actor; the reason, the sender address and the domain label are tier-2
 * redacted). The authorisation of the caller, the value rules and the reason's length are the service's decisions; the table
 * CHECKs and keys are the backstop.
 */
public interface EventIntakeReceiverStore {

    /** The audit action id of {@link #writeListener}. */
    String LISTENER_SET_ACTION = "event_intake_listener_set";
    /** The audit action id of {@link #addSource}. */
    String SOURCE_ADD_ACTION = "event_intake_source_add";
    /** The audit action id of {@link #removeSource}. */
    String SOURCE_REMOVE_ACTION = "event_intake_source_remove";
    /** The audit action id of {@link #bindSource}. */
    String SOURCE_BIND_ACTION = "event_intake_source_bind";

    /** The stored listener setting; {@code transport} and {@code port} are both null for an explicit "do not listen". */
    record ListenerRow(String transport, Integer port, String reason, String updatedBy, Instant updatedAt) {
    }

    /**
     * One enrolled source. {@code sourceAddress} is the stored host address text; it never leaves the service unmasked for
     * aiview. {@code managerDeviceId} and {@code managerDomainRef} are the binding (V478), both null when not bound.
     */
    record SourceRow(String sourceId, String vendor, String sourceAddress, String domainLabel, String createdBy, Instant createdAt,
            String managerDeviceId, String managerDomainRef) {
        public SourceRow(String sourceId, String vendor, String sourceAddress, String domainLabel, String createdBy, Instant createdAt) {
            this(sourceId, vendor, sourceAddress, domainLabel, createdBy, createdAt, null, null);
        }
    }

    /** Raised by {@link #addSource} when the id or the address is already enrolled. */
    final class DuplicateSourceException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        /** Which unique value collided. */
        public enum Kind {
            SOURCE_ID,
            SOURCE_ADDRESS
        }

        private final Kind kind;

        public DuplicateSourceException(Kind kind) {
            super(kind.name(), null, false, false);
            this.kind = kind;
        }

        public Kind kind() {
            return kind;
        }
    }

    /** The stored listener setting; empty when none was ever stored (the receiver then does not listen). */
    Optional<ListenerRow> readListener();

    /** Stores the listener setting ({@code transport} and {@code port} both null = do not listen) in one audited transaction. */
    ListenerRow writeListener(String actorFingerprint, String transport, Integer port, String reason);

    /** Every enrolled source, ordered by id. */
    List<SourceRow> readSources();

    /**
     * Enrolls one source and, in the same audited transaction, creates its {@code EVENT_SOURCE} kill-switch row switched OFF
     * when none exists (an existing row keeps its state).
     *
     * @throws DuplicateSourceException when the id or the address is already enrolled
     */
    SourceRow addSource(String actorFingerprint, String sourceId, String vendor, String sourceAddress, String domainLabel, String reason);

    /** {@link #addSource(String, String, String, String, String, String)} with the source's binding, in the same transaction. */
    SourceRow addSource(String actorFingerprint, String sourceId, String vendor, String sourceAddress, String domainLabel,
            String reason, String managerDeviceId, String managerDomainRef);

    /**
     * Sets or clears ({@code managerDeviceId} null) the binding of one source; the reason is written to the row, so the audit
     * log carries it. No kill-switch row changes. Empty when no such source exists.
     */
    Optional<SourceRow> bindSource(String actorFingerprint, String sourceId, String managerDeviceId, String managerDomainRef,
            String reason);

    /**
     * Removes one source (the removal reason is written to the row first, so the audit log carries it). Returns false when no
     * such source exists. The {@code EVENT_SOURCE} kill-switch row stays as it is.
     */
    boolean removeSource(String actorFingerprint, String sourceId, String reason);
}
