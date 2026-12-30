package com.securityexpert.nexus.ui2.persistence.device.inventory;

import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.jooq.Result;
import org.jooq.JSONB;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link DeviceInventoryRepository} (migration V13, 14C D-4).
 * {@link #recordRun} writes the run row and every child row inside one
 * {@link AuditedTransactionBoundary} call -- a thrown exception (a
 * malformed record, a constraint violation) rolls the whole run back, so
 * no partial run is ever visible to {@link #findLatestRun}. The same
 * transaction records what the run changed ({@link DeviceInventoryChangeRecorder}).
 */
public final class JooqDeviceInventoryRepository implements DeviceInventoryRepository {

    private final TransactionBoundary transactionBoundary;
    private final AuditedTransactionBoundary auditedTransactionBoundary;

    public JooqDeviceInventoryRepository(TransactionBoundary transactionBoundary) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
        this.auditedTransactionBoundary = new AuditedTransactionBoundary(transactionBoundary);
    }

    @Override
    public void recordRun(InventoryRun run, String actorFingerprint, String actionId) {
        auditedTransactionBoundary.inTransaction(actorFingerprint, actionId, dsl -> {
            dsl.execute("insert into device_inventory_run(run_id, device_id, job_id, collected_at, context_count, virtual_systems, "
                    + "not_collected) values ({0}, {1}, {2}, {3}, {4}, {5}, {6})",
                    run.runId(), run.deviceId(), run.jobId(), Timestamp.from(run.collectedAt()), run.contextCount(),
                    run.virtualSystems().orElse(null),
                    run.notCollected().isEmpty() ? null : String.join(",", run.notCollected()));
            // V477: the INSERT audit copy of this run's interfaces, addresses and routes is skipped for a device read
            // because DeviceInventoryChangeRecorder records its differences below, in this same transaction.
            dsl.execute("set local app.inventory_change_recorded = 'on'");

            for (GridMember m : run.gridMembers()) {
                dsl.execute("insert into grid_member(member_id, run_id, host_name, vip_address, platform, hardware_type, hypervisor, "
                        + "grid_master, master_candidate, ha_enabled, ha_status, node_status, replication, disk_percent, memory_percent, "
                        + "cpu_percent, db_percent, services, health_state, health_errors, health_warnings, health_checked_at, health_messages) "
                        + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, {11}, {12}, "
                        + "{13}, {14}, {15}, {16}, {17}, {18}, {19}, {20}, {21}, {22})",
                        m.memberId(), run.runId(), m.hostName(), m.vipAddress().orElse(null), m.platform().orElse(null),
                        m.hardwareType().orElse(null), m.hypervisor().orElse(null), m.gridMaster(), m.masterCandidate(), m.haEnabled(),
                        m.haStatus().orElse(null), m.nodeStatus().orElse(null), m.replication().orElse(null),
                        m.diskPercent().orElse(null), m.memoryPercent().orElse(null), m.cpuPercent().orElse(null), m.dbPercent().orElse(null),
                        m.services().stream().map(sv -> sv.service() + "=" + sv.status()).collect(java.util.stream.Collectors.joining(",")),
                        m.health().map(GridMember.Health::state).orElse(null), m.health().map(GridMember.Health::errors).orElse(null),
                        m.health().map(GridMember.Health::warnings).orElse(null),
                        m.health().flatMap(GridMember.Health::checkedAt).orElse(null),
                        m.health().map(h -> packMessages(h.messages())).orElse(null));
            }
            if (run.gridSummary() != null) {
                InfobloxGridSummary s = run.gridSummary();
                dsl.execute("insert into infoblox_grid_summary(run_id, dns_views, dns_views_at_least, auth_zones, auth_zones_at_least, "
                        + "dhcp_networks, dhcp_networks_at_least, dhcp_ranges, dhcp_ranges_at_least, top_networks, licenses) "
                        + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10})",
                        run.runId(), s.dnsViews(), s.dnsViewsAtLeast(), s.authZones(), s.authZonesAtLeast(),
                        s.dhcpNetworks(), s.dhcpNetworksAtLeast(), s.dhcpRanges(), s.dhcpRangesAtLeast(),
                        s.topNetworksJson() == null ? null : JSONB.valueOf(s.topNetworksJson()),
                        s.licensesJson() == null ? null : JSONB.valueOf(s.licensesJson()));
            }
            for (InventoryContext context : run.contexts()) {
                for (InventoryInterface iface : context.interfaces()) {
                    dsl.execute("insert into device_interface(interface_id, run_id, context, name, parent, kind, "
                            + "state, vlan_id, mac_address, zone, routing_context, evidence_grade) "
                            + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, {11})",
                            iface.interfaceId(), run.runId(), context.context(), iface.name(),
                            iface.parent().orElse(null), iface.kind(), iface.state(), iface.vlanId().orElse(null),
                            iface.macAddress().orElse(null), iface.zone().orElse(null),
                            iface.routingContext().orElse(null), iface.evidenceGrade().orElse(null));
                    for (InventoryAddress address : iface.addresses()) {
                        dsl.execute("insert into device_interface_address(address_id, interface_id, address, "
                                + "family, role) values ({0}, {1}, {2}, {3}, {4})",
                                address.addressId(), iface.interfaceId(), address.address(), address.family(),
                                address.role());
                    }
                }
                for (InventoryRoute route : context.routes()) {
                    dsl.execute("insert into device_route(route_id, run_id, context, destination, next_hop, "
                            + "interface, protocol, route_table, is_active, is_ecmp, metric, next_hop_kind) "
                            + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, {11})",
                            route.routeId(), run.runId(), context.context(), route.destination(),
                            route.nextHop().orElse(null), route.interfaceName().orElse(null), route.protocol(),
                            route.routeTable().orElse(null), route.active().orElse(null), route.ecmp().orElse(null),
                            route.metric().orElse(null), route.nextHopKind().orElse(null));
                }
            }
            for (InventoryHaFact fact : run.haFacts()) {
                dsl.execute("insert into device_inventory_ha(ha_id, run_id, context, role, cluster_mode, source) "
                        + "values ({0}, {1}, {2}, {3}, {4}, {5})",
                        fact.haId(), run.runId(), fact.context(), fact.role(), fact.clusterMode().orElse(null),
                        fact.source());
            }
            DeviceInventoryChangeRecorder.record(dsl, run);
            return null;
        });
    }

    @Override
    public Optional<InventoryRun> findLatestRun(String deviceId) {
        return transactionBoundary.inTransaction(dsl -> {
            Result<Record> runRows = dsl.fetch("select run_id, device_id, job_id, collected_at, context_count, virtual_systems, not_collected "
                    + "from device_inventory_run where device_id = {0} order by collected_at desc limit 1", deviceId);
            return runRows.stream().findFirst().map(row -> assemble(dsl, row));
        });
    }

    @Override
    public Optional<InventoryRun> findRun(String runId) {
        return transactionBoundary.inTransaction(dsl -> dsl.fetch(
                "select run_id, device_id, job_id, collected_at, context_count, virtual_systems, not_collected "
                        + "from device_inventory_run where run_id = {0}", runId)
                .stream().findFirst().map(row -> assemble(dsl, row)));
    }

    @Override
    public boolean hasRun(String deviceId) {
        return transactionBoundary.inTransaction(dsl -> Boolean.TRUE.equals(dsl.fetchOne(
                "select exists(select 1 from device_inventory_run where device_id = {0}) as present", deviceId)
                .get("present", Boolean.class)));
    }

    @Override
    public List<InventoryHaFact> findLatestHaFacts(String deviceId) {
        return transactionBoundary.inTransaction(dsl -> dsl.fetch("""
                select h.ha_id, h.context, h.role, h.cluster_mode, h.source
                from device_inventory_ha h
                where h.run_id = (select run_id from device_inventory_run where device_id = {0}
                                  order by collected_at desc limit 1)
                """, deviceId).stream()
                .map(row -> new InventoryHaFact(row.get("ha_id", String.class), row.get("context", String.class),
                        row.get("role", String.class), Optional.ofNullable(row.get("cluster_mode", String.class)),
                        row.get("source", String.class)))
                .toList());
    }

    @Override
    public List<String> findLatestContextIds(String deviceId) {
        return transactionBoundary.inTransaction(dsl -> dsl.fetch("""
                with latest as (
                    select run_id from device_inventory_run where device_id={0}
                    order by collected_at desc limit 1
                )
                select context from device_interface where run_id in (select run_id from latest)
                union select context from device_route where run_id in (select run_id from latest)
                order by context
                """, deviceId).stream().map(row -> row.get("context", String.class)).toList());
    }

    @Override
    // The contexts of each latest run are read per run (run_id index) rather than by hashing every interface and route
    // row (2026-11-14 live: 159 ms -> 22 ms, identical rows).
    public Map<String, List<String>> findLatestContextIdsByDevice() {
        return transactionBoundary.inTransaction(dsl -> {
            Map<String, List<String>> contexts = new LinkedHashMap<>();
            dsl.fetch("""
                with latest as (
                    select distinct on (device_id) device_id,run_id from device_inventory_run
                    order by device_id,collected_at desc
                )
                select l.device_id,c.context from latest l cross join lateral (
                    select i.context from device_interface i where i.run_id=l.run_id
                    union select r.context from device_route r where r.run_id=l.run_id) c
                order by device_id,context
                """).forEach(row -> contexts.computeIfAbsent(row.get("device_id", String.class),
                        key -> new ArrayList<>()).add(row.get("context", String.class)));
            return contexts;
        });
    }

    @Override
    public List<InventoryRun> findLatestRuns(List<String> deviceIds) {
        if (deviceIds.isEmpty()) {
            return List.of();
        }
        return transactionBoundary.inTransaction(dsl -> {
            List<InventoryRun> result = new ArrayList<>();
            for (String deviceId : deviceIds) {
                Result<Record> runRows = dsl.fetch("select run_id, device_id, job_id, collected_at, context_count, virtual_systems, not_collected "
                        + "from device_inventory_run where device_id = {0} order by collected_at desc limit 1",
                        deviceId);
                runRows.stream().findFirst().map(row -> assemble(dsl, row)).ifPresent(result::add);
            }
            return List.copyOf(result);
        });
    }

    @Override
    public List<ClusterMemberRun> findClusterMemberRuns() {
        return transactionBoundary.inTransaction(dsl -> {
            Map<String, Record> runs = new LinkedHashMap<>();
            // Per device and context: [0] the cluster virtual addresses, [1] all of them.
            Map<String, Map<String, List<List<String>>>> contexts = new LinkedHashMap<>();
            dsl.fetch("""
                with latest as (
                    select r.run_id, r.device_id, r.collected_at, r.not_collected
                    from devices d cross join lateral (
                        select run_id, device_id, collected_at, not_collected from device_inventory_run x
                        where x.device_id = d.device_id order by x.collected_at desc limit 1) r
                    where lower(d.vendor_hint) like '%check%' and not d.disabled
                      and d.enrollment_state in ('ENROLLED', 'DEGRADED')
                ), addresses as (
                    select l.device_id, l.collected_at, l.not_collected, i.context, a.address, a.role
                    from latest l join device_interface i on i.run_id = l.run_id
                    join device_interface_address a on a.interface_id = i.interface_id and a.family = 'ipv4'
                )
                select * from addresses where device_id in (select device_id from addresses where role = 'cluster_virtual')
                order by device_id, context, address
                """).forEach(row -> {
                String deviceId = row.get("device_id", String.class);
                runs.putIfAbsent(deviceId, row);
                List<List<String>> addresses = contexts.computeIfAbsent(deviceId, key -> new LinkedHashMap<>())
                        .computeIfAbsent(row.get("context", String.class),
                                key -> List.of(new ArrayList<>(), new ArrayList<>()));
                String address = row.get("address", String.class);
                if (InventoryAddress.ROLE_CLUSTER_VIRTUAL.equals(row.get("role", String.class))) {
                    addresses.get(0).add(address);
                }
                addresses.get(1).add(address);
            });
            return runs.entrySet().stream().map(run -> new ClusterMemberRun(run.getKey(),
                    run.getValue().get("collected_at", Timestamp.class).toInstant(),
                    notCollected(run.getValue()).stream()
                            .anyMatch(t -> !t.startsWith(InventoryRun.CP_VS_WITHOUT_INTERFACES_PREFIX)),
                    contexts.get(run.getKey()).entrySet().stream().map(c -> new ClusterMemberRun.Context(c.getKey(),
                            c.getValue().get(0), c.getValue().get(1))).toList()))
                    .toList();
        });
    }

    @Override
    public List<RunStamp> findLatestRunStamps(List<String> deviceIds) {
        if (deviceIds.isEmpty()) {
            return List.of();
        }
        return transactionBoundary.inTransaction(dsl -> dsl.fetch(
                "select distinct on (device_id) device_id, run_id, collected_at from device_inventory_run "
                        + "where device_id in ({0}) order by device_id, collected_at desc",
                org.jooq.impl.DSL.list(deviceIds.stream().map(org.jooq.impl.DSL::val).toList())).stream()
                .map(row -> new RunStamp(row.get("device_id", String.class), row.get("run_id", String.class),
                        row.get("collected_at", Timestamp.class).toInstant()))
                .toList());
    }

    @Override
    public List<InventoryRun> findLatestRunHeaders(List<String> deviceIds) {
        if (deviceIds.isEmpty()) {
            return List.of();
        }
        return transactionBoundary.inTransaction(dsl -> dsl.fetch(
                "select distinct on (device_id) run_id, device_id, job_id, collected_at, context_count, virtual_systems "
                        + "from device_inventory_run where device_id in ({0}) order by device_id, collected_at desc",
                org.jooq.impl.DSL.list(deviceIds.stream().map(org.jooq.impl.DSL::val).toList())).stream()
                .map(row -> new InventoryRun(row.get("run_id", String.class), row.get("device_id", String.class),
                        row.get("job_id", String.class), row.get("collected_at", Timestamp.class).toInstant(),
                        row.get("context_count", Integer.class), List.of(), List.of(),
                        Optional.ofNullable(row.get("virtual_systems", String.class))))
                .toList());
    }

    private static InventoryRun assemble(DSLContext dsl, Record runRow) {
        String runId = runRow.get("run_id", String.class);

        Map<String, List<InventoryAddress>> addressesByInterfaceId = new LinkedHashMap<>();
        Result<Record> addressRows = dsl.fetch("select address_id, interface_id, address, family, role "
                + "from device_interface_address where interface_id in "
                + "(select interface_id from device_interface where run_id = {0})", runId);
        for (Record row : addressRows) {
            addressesByInterfaceId.computeIfAbsent(row.get("interface_id", String.class), key -> new ArrayList<>())
                    .add(new InventoryAddress(row.get("address_id", String.class), row.get("address", String.class),
                            row.get("family", String.class), row.get("role", String.class)));
        }

        Map<String, List<InventoryInterface>> interfacesByContext = new LinkedHashMap<>();
        Result<Record> interfaceRows = dsl.fetch("select interface_id, context, name, parent, kind, state, vlan_id, mac_address, zone, "
                + "routing_context, evidence_grade from device_interface where run_id = {0}", runId);
        for (Record row : interfaceRows) {
            String interfaceId = row.get("interface_id", String.class);
            interfacesByContext.computeIfAbsent(row.get("context", String.class), key -> new ArrayList<>())
                    .add(new InventoryInterface(interfaceId, row.get("name", String.class),
                            Optional.ofNullable(row.get("parent", String.class)), row.get("kind", String.class),
                            row.get("state", String.class),
                            addressesByInterfaceId.getOrDefault(interfaceId, List.of()),
                            Optional.ofNullable(row.get("vlan_id", Integer.class)),
                            Optional.ofNullable(row.get("mac_address", String.class)),
                            Optional.ofNullable(row.get("zone", String.class)),
                            optional(row, "routing_context", String.class), optional(row, "evidence_grade", String.class)));
        }

        Map<String, List<InventoryRoute>> routesByContext = new LinkedHashMap<>();
        Result<Record> routeRows = dsl.fetch("select route_id, context, destination, next_hop, interface, "
                + "protocol, route_table, is_active, is_ecmp, metric, next_hop_kind from device_route where run_id = {0}", runId);
        for (Record row : routeRows) {
            routesByContext.computeIfAbsent(row.get("context", String.class), key -> new ArrayList<>())
                    .add(new InventoryRoute(row.get("route_id", String.class), row.get("destination", String.class),
                            Optional.ofNullable(row.get("next_hop", String.class)),
                            Optional.ofNullable(row.get("interface", String.class)), row.get("protocol", String.class),
                            Optional.ofNullable(row.get("route_table", String.class)),
                            optional(row, "is_active", Boolean.class), optional(row, "is_ecmp", Boolean.class),
                            optional(row, "metric", Long.class), optional(row, "next_hop_kind", String.class)));
        }

        List<String> contextLabels = new ArrayList<>(interfacesByContext.keySet());
        for (String label : routesByContext.keySet()) {
            if (!contextLabels.contains(label)) {
                contextLabels.add(label);
            }
        }
        List<InventoryContext> contexts = contextLabels.stream()
                .map(label -> new InventoryContext(label, interfacesByContext.getOrDefault(label, List.of()),
                        routesByContext.getOrDefault(label, List.of())))
                .toList();

        Result<Record> haRows = dsl.fetch("select ha_id, context, role, cluster_mode, source "
                + "from device_inventory_ha where run_id = {0}", runId);
        List<InventoryHaFact> haFacts = haRows.stream()
                .map(row -> new InventoryHaFact(row.get("ha_id", String.class), row.get("context", String.class),
                        row.get("role", String.class), Optional.ofNullable(row.get("cluster_mode", String.class)),
                        row.get("source", String.class)))
                .toList();

        Optional<String> virtualSystems = runRow.field("virtual_systems") != null
                ? Optional.ofNullable(runRow.get("virtual_systems", String.class))
                : Optional.empty();

        Result<Record> memberRows = dsl.fetch("select member_id, host_name, vip_address, platform, hardware_type, hypervisor, grid_master, "
                + "master_candidate, ha_enabled, ha_status, node_status, replication, disk_percent, memory_percent, cpu_percent, db_percent, "
                + "services, health_state, health_errors, health_warnings, health_checked_at, health_messages "
                + "from grid_member where run_id = {0} order by grid_master desc, master_candidate desc, host_name", runId);
        List<GridMember> gridMembers = memberRows.stream().map(row -> new GridMember(row.get("member_id", String.class),
                row.get("host_name", String.class), Optional.ofNullable(row.get("vip_address", String.class)),
                Optional.ofNullable(row.get("platform", String.class)), Optional.ofNullable(row.get("hardware_type", String.class)),
                Optional.ofNullable(row.get("hypervisor", String.class)), Boolean.TRUE.equals(row.get("grid_master", Boolean.class)),
                Boolean.TRUE.equals(row.get("master_candidate", Boolean.class)), Boolean.TRUE.equals(row.get("ha_enabled", Boolean.class)),
                Optional.ofNullable(row.get("ha_status", String.class)), Optional.ofNullable(row.get("node_status", String.class)),
                Optional.ofNullable(row.get("replication", String.class)), Optional.ofNullable(row.get("disk_percent", Integer.class)),
                Optional.ofNullable(row.get("memory_percent", Integer.class)), Optional.ofNullable(row.get("cpu_percent", Integer.class)),
                Optional.ofNullable(row.get("db_percent", Integer.class)), parseServices(row.get("services", String.class)),
                health(row))).toList();

        Result<Record> summaryRows = dsl.fetch("select dns_views, dns_views_at_least, auth_zones, auth_zones_at_least, "
                + "dhcp_networks, dhcp_networks_at_least, dhcp_ranges, dhcp_ranges_at_least, top_networks, licenses "
                + "from infoblox_grid_summary where run_id = {0}", runId);
        InfobloxGridSummary summary = summaryRows.isEmpty() ? null : summaryRows.stream().findFirst().map(row ->
                new InfobloxGridSummary(row.get("dns_views", Integer.class), Boolean.TRUE.equals(row.get("dns_views_at_least", Boolean.class)),
                        row.get("auth_zones", Integer.class), Boolean.TRUE.equals(row.get("auth_zones_at_least", Boolean.class)),
                        row.get("dhcp_networks", Integer.class), Boolean.TRUE.equals(row.get("dhcp_networks_at_least", Boolean.class)),
                        row.get("dhcp_ranges", Integer.class), Boolean.TRUE.equals(row.get("dhcp_ranges_at_least", Boolean.class)),
                        row.get("top_networks", JSONB.class) == null ? null : row.get("top_networks", JSONB.class).data(),
                        row.get("licenses", JSONB.class) == null ? null : row.get("licenses", JSONB.class).data())).orElse(null);

        return new InventoryRun(runId, runRow.get("device_id", String.class), runRow.get("job_id", String.class),
                runRow.get("collected_at", Timestamp.class).toInstant(), runRow.get("context_count", Integer.class),
                contexts, haFacts, virtualSystems, gridMembers, summary, notCollected(runRow));
    }

    /** A V184 column: empty when the value is NULL (UNKNOWN) or the result carries no such field. */
    private static <T> Optional<T> optional(Record row, String column, Class<T> type) {
        return row.field(column) == null ? Optional.empty() : Optional.ofNullable(row.get(column, type));
    }

    /** {@code device_inventory_run.not_collected} (V171): comma-separated read-kind tokens, absent on older rows. */
    private static List<String> notCollected(Record runRow) {
        String packed = runRow.field("not_collected") != null ? runRow.get("not_collected", String.class) : null;
        if (packed == null || packed.isBlank()) {
            return List.of();
        }
        return java.util.Arrays.stream(packed.split(",")).map(String::strip).filter(t -> !t.isEmpty()).toList();
    }

    /** The health texts as one newline-separated value (V271; each text is single-line by construction); {@code null} for none. */
    static String packMessages(List<String> messages) {
        if (messages == null || messages.isEmpty()) {
            return null;
        }
        String packed = messages.stream().map(t -> t.replaceAll("[\\r\\n]+", " ").strip()).filter(t -> !t.isEmpty())
                .collect(java.util.stream.Collectors.joining("\n"));
        return packed.isEmpty() ? null : packed;
    }

    /** {@link #packMessages} back to texts. */
    static List<String> unpackMessages(String packed) {
        if (packed == null || packed.isBlank()) {
            return List.of();
        }
        return java.util.Arrays.stream(packed.split("\n")).map(String::strip).filter(t -> !t.isEmpty()).toList();
    }

    /** A V271 member health: empty when health_state is NULL (a run without the read) or not a closed state. */
    private static Optional<GridMember.Health> health(Record row) {
        String state = optional(row, "health_state", String.class).orElse(null);
        if (state == null || !GridMember.HEALTH_STATES.contains(state)) {
            return Optional.empty();
        }
        return Optional.of(new GridMember.Health(state, optional(row, "health_errors", Integer.class).orElse(0),
                optional(row, "health_warnings", Integer.class).orElse(0), optional(row, "health_checked_at", String.class),
                unpackMessages(optional(row, "health_messages", String.class).orElse(null))));
    }

    /** {@code DNS=WORKING,DHCP=INACTIVE} back to pairs; malformed items skipped. */
    static List<GridMember.ServiceStatus> parseServices(String packed) {
        if (packed == null || packed.isBlank()) {
            return List.of();
        }
        List<GridMember.ServiceStatus> out = new ArrayList<>();
        for (String item : packed.split(",")) {
            int eq = item.indexOf('=');
            if (eq > 0 && eq < item.length() - 1) {
                out.add(new GridMember.ServiceStatus(item.substring(0, eq).trim(), item.substring(eq + 1).trim()));
            }
        }
        return List.copyOf(out);
    }
}
