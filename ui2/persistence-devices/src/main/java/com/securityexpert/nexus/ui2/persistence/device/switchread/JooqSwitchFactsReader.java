package com.securityexpert.nexus.ui2.persistence.device.switchread;

import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** {@link SwitchFactsReader} on PostgreSQL. */
public final class JooqSwitchFactsReader implements SwitchFactsReader {

    private static final String DEFAULT_TABLE = "default";

    /** The run a class is shown from: its id and the inventory run that holds its interfaces and routes, if it has one. */
    private record Source(String runId, String inventoryRunId) {}

    private final TransactionBoundary transactions;

    public JooqSwitchFactsReader(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    @Override
    public Facts facts(String deviceId) {
        return transactions.inTransaction(dsl -> {
            Map<String, ClassRead> classes = new LinkedHashMap<>();
            Map<String, Source> sources = new LinkedHashMap<>();
            for (Record r : dsl.fetch("select distinct on (r.row_id) r.row_id, r.read_at, r.skipped_count, r.outcome, s.run_id, "
                    + "s.inventory_run_id from switch_read_row r join switch_read_run s on s.run_id = r.run_id "
                    + "where s.device_id = {0} and r.outcome in ('OK', 'NOT_APPLICABLE') order by r.row_id, r.read_at desc, s.run_id desc", deviceId)) {
                String row = r.get("row_id", String.class);
                classes.put(row, new ClassRead(r.get("read_at", Timestamp.class).toInstant(),
                        r.get("skipped_count", Integer.class),
                        SwitchReadRepository.ROW_NOT_APPLICABLE.equals(r.get("outcome", String.class))));
                sources.put(row, new Source(r.get("run_id", String.class), r.get("inventory_run_id", String.class)));
            }
            return new Facts(classes, vrfs(dsl, sources.get("N4")), features(dsl, sources.get("N10")),
                    hsrpGroups(dsl, sources.get("N7")), interfaces(dsl, sources.get("N5")),
                    routes(dsl, sources.get("N6"), sources.get("N8")));
        });
    }

    private static List<SwitchReadRepository.Vrf> vrfs(DSLContext dsl, Source source) {
        if (source == null) return List.of();
        return dsl.fetch("select name, state from switch_vrf where run_id = {0} order by name, ordinal", source.runId())
                .map(r -> new SwitchReadRepository.Vrf(r.get("name", String.class), r.get("state", String.class)));
    }

    private static List<SwitchReadRepository.Feature> features(DSLContext dsl, Source source) {
        if (source == null) return List.of();
        return dsl.fetch("select feature, state from switch_feature where run_id = {0} order by feature", source.runId())
                .map(r -> new SwitchReadRepository.Feature(r.get("feature", String.class), r.get("state", String.class)));
    }

    private static List<SwitchReadRepository.HsrpGroup> hsrpGroups(DSLContext dsl, Source source) {
        if (source == null) return List.of();
        return dsl.fetch("select interface_name, group_no, ipv6, priority, preempt, state, virtual_address, protocol "
                + "from switch_hsrp_group where run_id = {0} order by protocol, interface_name, group_no, ordinal", source.runId())
                .map(r -> new SwitchReadRepository.HsrpGroup(r.get("interface_name", String.class),
                        r.get("group_no", Integer.class), r.get("ipv6", Boolean.class),
                        Optional.ofNullable(r.get("priority", Integer.class)), r.get("preempt", Boolean.class),
                        r.get("state", String.class), Optional.ofNullable(r.get("virtual_address", String.class)),
                        r.get("protocol", String.class)));
    }

    private static List<Interface> interfaces(DSLContext dsl, Source source) {
        if (source == null || source.inventoryRunId() == null) return List.of();
        Map<String, List<String>> addresses = new LinkedHashMap<>();
        for (Record r : dsl.fetch("select a.interface_id, a.address from device_interface_address a join device_interface i "
                + "on i.interface_id = a.interface_id where i.run_id = {0} order by a.address", source.inventoryRunId())) {
            addresses.computeIfAbsent(r.get("interface_id", String.class), k -> new ArrayList<>())
                    .add(r.get("address", String.class));
        }
        return dsl.fetch("select interface_id, context, name, kind, state from device_interface where run_id = {0} "
                + "order by context, name, interface_id", source.inventoryRunId())
                .map(r -> new Interface(r.get("context", String.class), r.get("name", String.class),
                        r.get("kind", String.class), r.get("state", String.class),
                        addresses.getOrDefault(r.get("interface_id", String.class), List.of())));
    }

    /**
     * A switch keeps all its routes under {@code N6}. A router keeps the default table ({@code N6}) and the other tables
     * ({@code N8}) as two classes; when they come from different runs each run gives only its own part.
     */
    private static List<Route> routes(DSLContext dsl, Source main, Source other) {
        if (other == null) return routes(dsl, main);
        if (main != null && main.runId().equals(other.runId())) return routes(dsl, main);
        List<Route> out = new ArrayList<>(routes(dsl, main).stream().filter(r -> DEFAULT_TABLE.equals(r.vrf())).toList());
        routes(dsl, other).stream().filter(r -> !DEFAULT_TABLE.equals(r.vrf())).forEach(out::add);
        return out;
    }

    private static List<Route> routes(DSLContext dsl, Source source) {
        if (source == null || source.inventoryRunId() == null) return List.of();
        return dsl.fetch("select r.context, r.destination, r.next_hop, r.next_hop_kind, r.interface, r.metric, r.is_ecmp, "
                + "d.source, d.preference, d.next_hop_vrf from device_route r "
                + "left join switch_route_detail d on d.route_id = r.route_id where r.run_id = {0} "
                + "order by r.context, r.destination, r.route_id", source.inventoryRunId())
                .map(r -> new Route(r.get("context", String.class), r.get("destination", String.class),
                        r.get("next_hop", String.class), r.get("next_hop_kind", String.class),
                        r.get("interface", String.class), r.get("source", String.class), r.get("preference", Long.class),
                        r.get("metric", Long.class), r.get("next_hop_vrf", String.class), r.get("is_ecmp", Boolean.class)));
    }
}
