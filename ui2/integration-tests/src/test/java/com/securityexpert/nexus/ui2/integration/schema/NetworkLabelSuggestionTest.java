package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.jooq.DSLContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Attributes;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.ImportRow;
import com.securityexpert.nexus.ui2.persistence.ipam.JooqIpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.JooqConnectedNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.JooqLabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.service.label.LabelService;
import com.securityexpert.nexus.ui2.service.label.LabelTargets;

/**
 * Network label suggestions (V428) on PostgreSQL: only the latest inventory run of a firewall, the longest prefix,
 * virtual systems, management and link networks, a network label a person rejected, the stored source, and that routes are
 * not read. Inventory rows are temporary tables of one connection (no device, job or route evidence outside the test).
 * Synthetic values only.
 */
class NetworkLabelSuggestionTest {

    private static final String ACTOR = "actor-synthetic";
    private static final Instant NOW = Instant.parse("2026-12-24T12:00:00Z");

    private static ImportRow network(String view, String block, boolean disabled, String zone, String role, String environment) {
        return new ImportRow(view, block, disabled, null, null,
                new Attributes(zone, role, environment, null, null, null, null, null, null, null));
    }

    private static void run(DSLContext db, String runId, String deviceId, String collectedAt) {
        db.execute("insert into device_inventory_run(run_id, device_id, job_id, collected_at, context_count) "
                + "values ({0}, {1}, {0}, cast({2} as timestamptz), 1)", runId, deviceId, collectedAt);
    }

    private static void port(DSLContext db, String runId, String context, String name, String kind, String address) {
        String id = runId + "/" + context + "/" + name;
        db.execute("insert into device_interface(interface_id, run_id, context, name, kind, state) "
                + "values ({0}, {1}, {2}, {3}, {4}, 'up')", id, runId, context, name, kind);
        db.execute("insert into device_interface_address(address_id, interface_id, address, family, role) "
                + "values ({0}, {0}, {1}, {2}, 'member')", id, address, address.contains(":") ? "ipv6" : "ipv4");
    }

    @Test
    void suggestionsFollowTheConnectedNetworksOfTheLatestRun() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("label_networks");
                Connection connection = fixture.appConnection()) {
            DSLContext db = DSL.using(connection, SQLDialect.POSTGRES);
            for (String table : List.of("device_inventory_run", "device_route", "device_interface", "device_interface_address")) {
                db.execute("create temp table " + table + " (like public." + table + " including all)");
            }
            var transactions = new JooqTransactionBoundary(db);
            var labels = new JooqLabelRepository(transactions);
            var ipam = new JooqIpamNetworkRepository(transactions);
            Map<String, String> ids = labels.labels().stream()
                    .collect(Collectors.toMap(LabelRepository.Label::seedKey, LabelRepository.Label::id));
            Map<String, String> seeds = ids.entrySet().stream().collect(Collectors.toMap(Map.Entry::getValue, Map.Entry::getKey));

            ipam.apply(ACTOR, IpamNetworkRepository.SOURCE_CSV, NOW, List.of(
                    network("a", "198.51.100.0/24", false, "Intranet", "App", "Production"),
                    network("a", "198.51.100.128/25", false, "Dmz", "Db", null),
                    network("a", "192.0.2.0/27", false, null, "Management", "Production"),
                    network("a", "192.0.2.32/30", false, "Intranet", "Interface Net", null),
                    network("a", "192.0.2.64/26", false, "Public", null, null),
                    // Disabled: the block matches nothing.
                    network("a", "192.0.2.192/26", true, "Extranet", null, null),
                    // Two views of one block that disagree.
                    network("a", "192.0.2.128/26", false, null, "App", null),
                    network("b", "192.0.2.128/26", false, null, "Db", null),
                    network("a", "203.0.113.0/24", false, null, "Mf", null)), Set.of());

            run(db, "old", "d1", "2026-12-20T00:00:00Z");
            port(db, "old", "physical", "eth9", "physical", "203.0.113.5/24");
            run(db, "new", "d1", "2026-12-24T11:00:00Z");
            port(db, "new", "physical", "eth0", "physical", "192.0.2.5/27");
            port(db, "new", "physical", "eth1", "physical", "198.51.100.10/24");
            port(db, "new", "physical", "eth2", "physical", "198.51.100.200/25");
            port(db, "new", "2", "eth3", "physical", "192.0.2.70/26");
            port(db, "new", "physical", "eth4", "physical", "192.0.2.33/30");
            port(db, "new", "physical", "Sync", "physical", "192.0.2.66/26");
            port(db, "new", "physical", "lo", "loopback", "127.0.0.1/8");
            port(db, "new", "physical", "eth5", "physical", "169.254.1.1/16");
            port(db, "new", "physical", "eth6", "physical", "2001:db8::1/64");
            port(db, "new", "physical", "eth7", "physical", "192.0.2.200/26");
            port(db, "new", "physical", "eth8", "physical", "192.0.2.130/26");
            // A newer run without any interface address is not usable: "new" stays the evidence.
            run(db, "empty", "d1", "2026-12-24T11:30:00Z");
            // A firewall that only has its management interface.
            run(db, "lonely", "d2", "2026-12-24T11:00:00Z");
            port(db, "lonely", "physical", "Mgmt", "physical", "192.0.2.6/27");
            // Routes are stored and not read.
            db.execute("insert into device_route(route_id, run_id, context, destination, protocol) values "
                    + "('r-default', 'new', 'physical', '0.0.0.0/0', 'default'), "
                    + "('r-static', 'new', 'physical', '203.0.113.0/24', 'static')");

            List<LabelTargets.DeviceTarget> devices = List.of(
                    new LabelTargets.DeviceTarget("d1", "FW-TANGO-04", null, null, "checkpoint", "gateway", "192.0.2.5"),
                    new LabelTargets.DeviceTarget("d2", "FW-BRAVO-02", null, null, "checkpoint", "gateway", "192.0.2.6"));
            var targets = new LabelTargets() {
                @Override
                public List<DeviceTarget> devices() {
                    return devices;
                }

                @Override
                public PolicyTargets policies() {
                    return new PolicyTargets(List.of(), true);
                }
            };
            var service = new LabelService(labels, targets, null, null, new JooqConnectedNetworkRepository(transactions),
                    ipam::mapping, Clock.fixed(NOW, ZoneOffset.UTC));

            Map<String, Object> first = service.suggestFromNetworks(ACTOR);

            assertEquals(Set.of("d1 APP", "d1 INTRANET", "d1 PRODUCTION", "d1 DMZ", "d1 DB", "d1 INTERNET"),
                    pairs(labels, seeds));
            Map<?, ?> counts = (Map<?, ?>) first.get("networkEvidence");
            assertEquals(2, counts.get("devicesFresh"));
            assertEquals(12, counts.get("addresses"));
            assertEquals(3, counts.get("suggesting"));
            assertEquals(2, counts.get("management"));
            assertEquals(1, counts.get("linkNetwork"));
            assertEquals(1, counts.get("sync"));
            assertEquals(1, counts.get("loopback"));
            assertEquals(1, counts.get("linkLocal"));
            assertEquals(2, counts.get("noNetwork"), "the IPv6 address and the disabled block");
            assertEquals(1, counts.get("viewsDisagree"));
            assertEquals(Set.of("NETWORK_SUGGESTION"), labels.assignments().stream().map(LabelRepository.Assignment::source)
                    .collect(Collectors.toSet()));
            assertEquals(0, service.suggestFromNetworks(ACTOR).get("added"), "a second run adds nothing");

            // Approving keeps the source; a label a person rejected for the network is no longer taken from it.
            String dbNetwork = ipam.all().stream().filter(n -> n.row().block().equals("198.51.100.128/25"))
                    .findFirst().orElseThrow().id();
            service.decide(ACTOR, List.of(new LabelService.DecisionInput("DEVICE", "d1", ids.get("APP"), "APPROVE")));
            labels.reconcile(ACTOR, List.of(new LabelRepository.Suggestion(ids.get("DB"), LabelRepository.NETWORK, dbNetwork,
                    "NETWORK_ROLE", "Db")), List.of());
            labels.decideNetworkSuggestions(ACTOR, List.of(dbNetwork), ids.get("DB"), "REJECTED");

            Map<String, Object> third = service.suggestFromNetworks(ACTOR);

            assertEquals(1, third.get("withdrawn"));
            assertEquals(Set.of("d1 APP", "d1 INTRANET", "d1 PRODUCTION", "d1 DMZ", "d1 INTERNET"), pairs(labels, seeds));
            LabelRepository.Assignment approved = labels.assignments().stream()
                    .filter(a -> a.labelId().equals(ids.get("APP"))).findFirst().orElseThrow();
            assertEquals("APPROVED NETWORK_SUGGESTION", approved.state() + " " + approved.source());

            // What routes would add (not used): the static route one more network, the default route every network.
            String covered = "select count(distinct n.network_id) from ipam_network n join device_route r "
                    + "on n.block <<= network(search_inet(r.destination)) where r.route_id = {0}";
            assertEquals(1, ((Number) db.fetchValue(covered, "r-static")).intValue());
            assertEquals(9, ((Number) db.fetchValue(covered, "r-default")).intValue());
        }
    }

    private static Set<String> pairs(LabelRepository labels, Map<String, String> seeds) {
        return labels.assignments().stream().map(a -> a.targetId() + " " + seeds.get(a.labelId())).collect(Collectors.toSet());
    }
}
