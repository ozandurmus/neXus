package com.securityexpert.nexus.ui2.persistence.device.inventory;

import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.jooq.DSLContext;
import org.jooq.Record;

/**
 * Writes {@code device_inventory_change} (V477, PO decision 2026-12-28): what the read just stored changed against the
 * newest earlier read of the same device. Runs inside the transaction that stores the read; set-based statements over
 * the rows of the two runs. Row ids never take part.
 *
 * <p>What was not read is never "removed". A context is compared for a kind only when both reads hold rows of that
 * kind in it (a failed command leaves a context empty and records nothing else); an address also needs its role on both
 * sides (a member address and a cluster virtual address come from different commands). Anything else gets one
 * {@code not_compared} row. A last row of a context that really is gone therefore reads "not compared", not "removed".</p>
 */
final class DeviceInventoryChangeRecorder {

    /** Where a run's interfaces came from, by its {@code not_collected} tokens. */
    private enum InterfaceSource { READ, CONFIGURATION, NONE }

    private static final String FROM_CONFIGURATION = "pan_interfaces_from_configuration";
    private static final String INTERFACE_READ_NOT_SENT = "pan_show_interface_all";
    /** Every token a writer records today (PanFirewallCommandSwitches, InventoryCapabilityExecutor). */
    private static final Set<String> KNOWN_TOKENS = Set.of(INTERFACE_READ_NOT_SENT, FROM_CONFIGURATION,
            "pan_os_12_or_later", "pan_os_version_unknown", "pan_interfaces_configuration_missing",
            "pan_interfaces_configuration_unreadable");

    /**
     * One compared kind. {@code source} selects both runs' rows ({0} earlier run, {1} this run) with {@code is_new};
     * {@code scope} is what must be present in both runs; {@code keys} identify a thing for "changed"; {@code near}
     * (may be empty) is a value column that pairs first; {@code values} are every other column.
     */
    private record Kind(String kind, String source, List<String> scope, List<String> keys, String near,
            List<String> values) {}

    private static final Kind ROUTE = new Kind("route",
            "select r.run_id = {1} as is_new, r.context, r.destination, r.next_hop, r.route_table, r.interface, "
                    + "r.protocol, r.is_active, r.is_ecmp, r.metric, r.next_hop_kind "
                    + "from device_route r where r.run_id in ({0}, {1})",
            List.of("context"), List.of("context", "destination", "next_hop"), "route_table",
            List.of("route_table", "interface", "protocol", "is_active", "is_ecmp", "metric", "next_hop_kind"));

    private static final Kind INTERFACE = new Kind("interface",
            "select i.run_id = {1} as is_new, i.context, i.name, i.parent, i.kind as interface_kind, i.state, i.vlan_id, "
                    + "i.mac_address, i.zone, i.routing_context, i.evidence_grade "
                    + "from device_interface i where i.run_id in ({0}, {1})",
            List.of("context"), List.of("context", "name"), "",
            List.of("parent", "interface_kind", "state", "vlan_id", "mac_address", "zone", "routing_context",
                    "evidence_grade"));

    private static final Kind ADDRESS = new Kind("address",
            "select i.run_id = {1} as is_new, i.context, i.name, a.address, a.family, a.role from device_interface i "
                    + "join device_interface_address a on a.interface_id = i.interface_id where i.run_id in ({0}, {1})",
            List.of("context", "role"), List.of("context", "name", "address"), "", List.of("family", "role"));

    private DeviceInventoryChangeRecorder() {
    }

    static void record(DSLContext dsl, InventoryRun run) {
        Timestamp at = Timestamp.from(run.collectedAt());
        Record previous = dsl.fetchOne("select run_id, not_collected from device_inventory_run "
                + "where device_id = {0} and run_id <> {1} and collected_at <= {2} order by collected_at desc limit 1",
                run.deviceId(), run.runId(), at);
        if (previous == null) {
            firstRead(dsl, run, at);
            return;
        }
        String previousRun = previous.get("run_id", String.class);
        String packed = previous.get("not_collected", String.class);
        Optional<InterfaceSource> before = interfaceSource(packed == null ? List.of() : List.of(packed.split(",")));
        Optional<InterfaceSource> now = interfaceSource(run.notCollected());
        // A different interface source (or a token this code does not know) also moves routes between contexts (a
        // Palo Alto route is filed under a vsys through the interfaces), so then nothing is compared.
        boolean nothing = before.isEmpty() || !before.equals(now);
        boolean interfaces = !nothing && now.orElse(InterfaceSource.NONE) != InterfaceSource.NONE;
        Object[] bind = {previousRun, run.runId(), run.deviceId(), at};
        for (Kind kind : List.of(ROUTE, INTERFACE, ADDRESS)) {
            if (kind == ROUTE ? !nothing : interfaces) {
                dsl.execute(notComparedSql(kind), bind);
                dsl.execute(differenceSql(kind), bind);
            } else {
                dsl.execute("insert into device_inventory_change(run_id, previous_run_id, device_id, recorded_at, kind, "
                        + "change) values ({1}, {0}, {2}, {3}, '" + kind.kind() + "', 'not_compared')", bind);
            }
        }
    }

    private static void firstRead(DSLContext dsl, InventoryRun run, Timestamp at) {
        List<InventoryInterface> interfaces = run.contexts().stream().flatMap(c -> c.interfaces().stream()).toList();
        dsl.execute("insert into device_inventory_change(run_id, device_id, recorded_at, change, route_count, "
                + "interface_count, ip_count) values ({0}, {1}, {2}, 'first_read', {3}, {4}, {5})",
                run.runId(), run.deviceId(), at, run.contexts().stream().mapToInt(c -> c.routes().size()).sum(),
                interfaces.size(), interfaces.stream().mapToInt(i -> i.addresses().size()).sum());
    }

    /** Empty when a token is not one this code knows: nothing may then be assumed about what was read. */
    private static Optional<InterfaceSource> interfaceSource(List<String> notCollected) {
        List<String> tokens = notCollected.stream().map(String::strip).filter(t -> !t.isEmpty()).toList();
        if (!tokens.stream().allMatch(t -> KNOWN_TOKENS.contains(t)
                || t.startsWith(InventoryRun.CP_VS_WITHOUT_INTERFACES_PREFIX))) {
            return Optional.empty();
        }
        if (tokens.contains(FROM_CONFIGURATION)) {
            return Optional.of(InterfaceSource.CONFIGURATION);
        }
        return Optional.of(tokens.contains(INTERFACE_READ_NOT_SENT) ? InterfaceSource.NONE : InterfaceSource.READ);
    }

    private static String notComparedSql(Kind kind) {
        String scope = String.join(", ", kind.scope());
        return "insert into device_inventory_change(run_id, previous_run_id, device_id, recorded_at, kind, change, "
                + scope + ") select {1}, {0}, {2}, {3}, '" + kind.kind() + "', 'not_compared', " + scope
                + " from (" + kind.source() + ") s group by " + scope
                + " having not (bool_or(is_new) and bool_or(not is_new))";
    }

    /**
     * 1. Rows equal in every column on both sides drop out, counted (a multi-path route is a multiset, whatever its
     * order). 2. The rest pairs old with new by key, first within the same {@code near} value: a pair is "changed", a row
     * without a partner "added" or "removed".
     */
    private static String differenceSql(Kind kind) {
        List<String> all = new ArrayList<>(kind.keys());
        all.addAll(kind.values());
        String columns = String.join(", ", all);
        String keys = String.join(", ", kind.keys());
        String values = String.join(", ", kind.values());
        String nearKeys = kind.near().isEmpty() ? keys : keys + ", " + kind.near();
        String nearGroup = kind.near().isEmpty() ? "" : ", case when near_pair then " + kind.near() + " end";
        String scope = String.join(", ", kind.scope());
        return "with src as (" + kind.source() + "), "
                + "scoped as (select s.*, bool_or(is_new) over w and bool_or(not is_new) over w as comparable "
                + "from src s window w as (partition by " + scope + ")), "
                + "numbered as (select s.*, row_number() over (partition by is_new, " + columns + ") as occurrence "
                + "from scoped s where comparable), "
                + "left_over as (select " + columns + ", bool_or(is_new) as is_new from numbered group by " + columns
                + ", occurrence having count(*) = 1), "
                + "near as (select l.*, row_number() over (partition by is_new, " + nearKeys + " order by " + values
                + ") as near_rank from left_over l), "
                + "met as (select n.*, count(*) over (partition by " + nearKeys + ", near_rank) = 2 as near_pair "
                + "from near n), "
                + "ranked as (select m.*, row_number() over (partition by is_new, near_pair, " + keys + " order by "
                + values + ") as far_rank from met m) "
                + "insert into device_inventory_change(run_id, previous_run_id, device_id, recorded_at, kind, change, "
                + keys + ", " + values + ", " + each(kind, v -> "previous_" + v) + ") "
                + "select {1}, {0}, {2}, {3}, '" + kind.kind() + "', "
                + "case when count(*) = 2 then 'changed' when bool_or(is_new) then 'added' else 'removed' end, "
                + keys + ", "
                + each(kind, v -> "case when bool_or(is_new) then (array_agg(" + v + ") filter (where is_new))[1] "
                        + "else (array_agg(" + v + ") filter (where not is_new))[1] end") + ", "
                + each(kind, v -> "case when count(*) = 2 then (array_agg(" + v + ") filter (where not is_new))[1] end")
                + " from ranked group by " + keys + ", near_pair" + nearGroup
                + ", case when near_pair then near_rank else far_rank end";
    }

    private static String each(Kind kind, Function<String, String> expression) {
        return kind.values().stream().map(expression).collect(Collectors.joining(", "));
    }
}
