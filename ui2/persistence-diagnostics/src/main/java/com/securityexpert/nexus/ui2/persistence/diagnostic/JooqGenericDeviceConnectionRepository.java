package com.securityexpert.nexus.ui2.persistence.diagnostic;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;

/** jOOQ implementation over the two V438 tables. */
public final class JooqGenericDeviceConnectionRepository implements GenericDeviceConnectionRepository {

    private static final String PENDING = "exists (select 1 from generic_device_check_request r where r.device_id = d.device_id "
            + "and (c.device_id is null or r.requested_at > c.last_checked_at))";

    private static final String DUE = "select d.device_id, d.vendor_hint, e.address_ref, e.transport_kind, "
            + "clock_timestamp() as picked_at from devices d "
            + "join lateral (select address_ref, transport_kind from endpoints where device_id = d.device_id "
            + "order by created_at, endpoint_id limit 1) e on true "
            + "left join generic_device_connection c on c.device_id = d.device_id "
            + "where d.vendor_hint in " + GenericDevices.SQL_VENDORS + " and not d.disabled "
            + "and (c.device_id is null or c.last_checked_at <= clock_timestamp() - make_interval(secs => {0}) or " + PENDING + ") "
            + "order by " + PENDING + " desc, c.last_checked_at asc nulls first, d.device_id limit 1";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqGenericDeviceConnectionRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Due> nextDue() {
        return transactions.inTransaction(dsl -> dsl.fetch(DUE, (double) INTERVAL.toSeconds()).stream().findFirst()
                .map(r -> new Due(r.get("device_id", String.class), r.get("vendor_hint", String.class),
                        r.get("address_ref", String.class), r.get("transport_kind", String.class), instant(r, "picked_at"))));
    }

    @Override
    public void record(String deviceId, Result result, Instant checkedAt) {
        transactions.inTransaction(dsl -> {
            // The device may have been deleted while it was being checked.
            if (dsl.fetch("select 1 from devices where device_id = {0} for key share", deviceId).isEmpty()) return null;
            Connection next = GenericDeviceConnectionRepository.next(find(dsl, deviceId), deviceId, result, checkedAt);
            dsl.execute("insert into generic_device_connection (device_id, last_checked_at, last_result, consecutive_failures, "
                    + "connection_state, state_changed_at) values ({0}, {1}, {2}, {3}, {4}, {5}) on conflict (device_id) do update set "
                    + "last_checked_at = excluded.last_checked_at, last_result = excluded.last_result, "
                    + "consecutive_failures = excluded.consecutive_failures, connection_state = excluded.connection_state, "
                    + "state_changed_at = excluded.state_changed_at",
                    next.deviceId(), at(next.lastCheckedAt()), next.lastResult().name(), next.consecutiveFailures(),
                    next.state().name(), at(next.stateChangedAt()));
            return null;
        });
    }

    @Override
    public Map<String, Connection> connections() {
        return transactions.inTransaction(dsl -> {
            Map<String, Connection> out = new LinkedHashMap<>();
            for (Record r : dsl.fetch("select * from generic_device_connection")) {
                Connection c = connection(r);
                out.put(c.deviceId(), c);
            }
            return out;
        });
    }

    @Override
    public Set<String> pendingRequests() {
        return transactions.inTransaction(dsl -> {
            Set<String> out = new LinkedHashSet<>();
            for (Record r : dsl.fetch("select d.device_id from devices d "
                    + "left join generic_device_connection c on c.device_id = d.device_id where " + PENDING)) {
                out.add(r.get("device_id", String.class));
            }
            return out;
        });
    }

    @Override
    public boolean requestCheck(String deviceId, String actorFingerprint, String actionId) {
        return audited.inTransaction(actorFingerprint, actionId, dsl -> {
            // One waiting request per device: two quick clicks must not become two checks.
            dsl.execute("select pg_advisory_xact_lock(hashtextextended({0}, 0))", "generic-check:" + deviceId);
            if (!dsl.fetch("select 1 from devices d left join generic_device_connection c on c.device_id = d.device_id "
                    + "where d.device_id = {0} and " + PENDING, deviceId).isEmpty()) {
                return false;
            }
            dsl.execute("insert into generic_device_check_request (device_id, requested_by) values ({0}, {1})",
                    deviceId, actorFingerprint);
            return true;
        });
    }

    private static Optional<Connection> find(DSLContext dsl, String deviceId) {
        return dsl.fetch("select * from generic_device_connection where device_id = {0} for update", deviceId)
                .stream().findFirst().map(JooqGenericDeviceConnectionRepository::connection);
    }

    private static Connection connection(Record r) {
        return new Connection(r.get("device_id", String.class), instant(r, "last_checked_at"),
                Result.valueOf(r.get("last_result", String.class)), r.get("consecutive_failures", Integer.class),
                State.valueOf(r.get("connection_state", String.class)), instant(r, "state_changed_at"));
    }

    private static Instant instant(Record r, String column) {
        OffsetDateTime value = r.get(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    private static OffsetDateTime at(Instant value) {
        return OffsetDateTime.ofInstant(value, ZoneOffset.UTC);
    }
}
