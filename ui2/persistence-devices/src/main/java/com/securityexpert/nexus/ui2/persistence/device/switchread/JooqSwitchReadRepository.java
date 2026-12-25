package com.securityexpert.nexus.ui2.persistence.device.switchread;

import java.sql.Timestamp;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** {@link SwitchReadRepository} on PostgreSQL (V442). One run and its facts are written in one transaction. */
public final class JooqSwitchReadRepository implements SwitchReadRepository {

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqSwitchReadRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public void save(Run run, String actorFingerprint, String actionId) {
        audited.inTransaction(actorFingerprint, actionId, dsl -> {
            dsl.execute("insert into switch_read_run(run_id, device_id, job_id, inventory_run_id, started_at, finished_at, state) "
                    + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6})",
                    run.runId(), run.deviceId(), run.jobId(), run.inventoryRunId().orElse(null),
                    Timestamp.from(run.startedAt()), Timestamp.from(run.finishedAt()), run.state());
            for (RowOutcome row : run.rows()) {
                dsl.execute("insert into switch_read_row(run_id, row_id, outcome, reason, item_count, skipped_count, read_at) "
                        + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6})",
                        run.runId(), row.rowId(), row.outcome(), row.reason().orElse(null), row.itemCount().orElse(null),
                        row.skippedCount(), Timestamp.from(row.readAt()));
            }
            int ordinal = 0;
            for (Vrf vrf : run.vrfs()) {
                dsl.execute("insert into switch_vrf(run_id, ordinal, name, state) values ({0}, {1}, {2}, {3})",
                        run.runId(), ordinal++, vrf.name(), vrf.state());
            }
            for (Feature feature : run.features()) {
                dsl.execute("insert into switch_feature(run_id, feature, state) values ({0}, {1}, {2})",
                        run.runId(), feature.feature(), feature.state());
            }
            ordinal = 0;
            for (Vdc vdc : run.vdcs()) {
                dsl.execute("insert into switch_vdc(run_id, ordinal, vdc_id, state) values ({0}, {1}, {2}, {3})",
                        run.runId(), ordinal++, vdc.vdcId().orElse(null), vdc.state());
            }
            ordinal = 0;
            for (HsrpGroup group : run.hsrpGroups()) {
                dsl.execute("insert into switch_hsrp_group(run_id, ordinal, interface_name, group_no, ipv6, priority, preempt, "
                        + "state, virtual_address) values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8})",
                        run.runId(), ordinal++, group.interfaceName(), group.group(), group.ipv6(),
                        group.priority().orElse(null), group.preempt(), group.state(), group.virtualAddress().orElse(null));
            }
            for (RouteDetail detail : run.routeDetails()) {
                dsl.execute("insert into switch_route_detail(route_id, source, preference, next_hop_vrf, attached) "
                        + "values ({0}, {1}, {2}, {3}, {4})",
                        detail.routeId(), detail.source().orElse(null), detail.preference().orElse(null),
                        detail.nextHopVrf().orElse(null), detail.attached().orElse(null));
            }
            return null;
        });
    }

    @Override
    public Map<String, Summary> summaries(List<String> deviceIds) {
        return transactions.inTransaction(dsl -> {
            Map<String, Summary> out = new LinkedHashMap<>();
            // A handful of switches: three small indexed reads per device.
            for (String deviceId : deviceIds) summary(dsl, deviceId).ifPresent(s -> out.put(deviceId, s));
            return out;
        });
    }

    private static Optional<Summary> summary(DSLContext dsl, String deviceId) {
        List<Record> newest = dsl.fetch("select run_id, finished_at, state from switch_read_run where device_id = {0} "
                + "order by finished_at desc, run_id desc limit 1", deviceId);
        if (newest.isEmpty()) return Optional.empty();
        Record run = newest.get(0);
        List<RowOutcome> rows = dsl.fetch("select row_id, outcome, reason, item_count, skipped_count, read_at from switch_read_row "
                + "where run_id = {0} order by read_at, row_id", run.get("run_id", String.class))
                .stream().map(JooqSwitchReadRepository::row).toList();
        List<RowOutcome> classes = dsl.fetch("select distinct on (r.row_id) r.row_id, r.outcome, r.reason, r.item_count, "
                + "r.skipped_count, r.read_at from switch_read_row r join switch_read_run s on s.run_id = r.run_id "
                + "where s.device_id = {0} and r.outcome = 'OK' order by r.row_id, r.read_at desc", deviceId)
                .stream().map(JooqSwitchReadRepository::row).toList();
        Record read = dsl.fetchOne("select max(finished_at) as at from switch_read_run where device_id = {0} and state <> 'FAILED'",
                deviceId);
        Timestamp lastRead = read == null ? null : read.get("at", Timestamp.class);
        return Optional.of(new Summary(
                Optional.of(new LastRun(run.get("finished_at", Timestamp.class).toInstant(), run.get("state", String.class), rows)),
                Optional.ofNullable(lastRead).map(Timestamp::toInstant), classes));
    }

    private static RowOutcome row(Record r) {
        return new RowOutcome(r.get("row_id", String.class), r.get("outcome", String.class),
                Optional.ofNullable(r.get("reason", String.class)), Optional.ofNullable(r.get("item_count", Integer.class)),
                r.get("skipped_count", Integer.class), r.get("read_at", Timestamp.class).toInstant());
    }
}
