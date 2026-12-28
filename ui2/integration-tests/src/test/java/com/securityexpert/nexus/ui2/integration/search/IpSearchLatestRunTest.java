package com.securityexpert.nexus.ui2.integration.search;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.service.search.IpInventorySearch;

/**
 * The IP search finds the latest run of a (device, context) only for the pairs its address matches. It answers exactly as
 * the former statement, which built that list from every stored route and interface.
 */
class IpSearchLatestRunTest {

    /** The former statements: {@link IpInventorySearch#LATEST} (unchanged) and the same search over it. */
    private static final String FORMER_ROUTES = IpInventorySearch.LATEST + """
        , matching as (
            select r.*, network(search_inet(r.destination)) as destination_network,
                masklen(network(search_inet(r.destination))) = 0 as default_fallback, l.device_id,
                row_number() over (partition by l.device_id order by masklen(network(search_inet(r.destination))) desc,
                    r.context, coalesce(r.route_table, ''), r.route_id) as device_rank
            from device_route r join latest l on r.run_id = l.run_id and r.context = l.context
            where network(search_inet(r.destination)) && network({0}::inet)
        ), hits as (
            select * from matching where {1} or masklen(destination_network) > 0 or device_rank = 1
        ), page as (
            select * from hits order by masklen(destination_network) desc, device_id, context,
                coalesce(route_table, ''), route_id limit {2} offset {3}
        )
        select p.*, (select count(*) from hits) as total from (select 1) sentinel left join page p on true
        order by masklen(p.destination_network) desc, p.device_id, p.context, coalesce(p.route_table, ''), p.route_id
        """;
    private static final String FORMER_INTERFACES = IpInventorySearch.LATEST + """
        , hits as (
            select a.address_id, a.address, i.name as interface, i.context, l.device_id
            from device_interface_address a join device_interface i using (interface_id)
            join latest l on i.run_id = l.run_id and i.context = l.context
            where network(search_inet(a.address)) && network({0}::inet)
        ), page as (
            select * from hits order by device_id, context, interface, address_id limit {1} offset {2}
        )
        select p.*, (select count(*) from hits) as total from (select 1) sentinel left join page p on true
        order by p.device_id, p.context, p.interface, p.address_id
        """;

    private static final List<String> QUERIES = List.of("192.0.2.8", "192.0.2.77", "192.0.2.0/25", "198.51.100.9",
            "203.0.113.200", "203.0.113.0/24", "2001:db8::8", "10.255.255.254", "0.0.0.0/0",
            "10.7.9.5", "10.7.0.0/16");

    private static JooqTransactionBoundary tx(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    private static List<Map<String, Object>> fetch(Ui2PostgresFixture fixture, String statement, Object... bindings) {
        return tx(fixture).inTransaction(dsl -> dsl.fetch(statement, bindings).intoMaps());
    }

    private static void assertSameAnswers(Ui2PostgresFixture fixture) {
        for (String query : QUERIES) {
            boolean cidr = query.contains("/");
            for (int[] page : new int[][] {{500, 0}, {3, 2}, {3, 100000}}) {
                for (boolean defaults : new boolean[] {cidr, !cidr}) {
                    assertEquals(fetch(fixture, FORMER_ROUTES, query, defaults, page[0], page[1]).toString(),
                            fetch(fixture, IpInventorySearch.ROUTES, query, defaults, page[0], page[1]).toString(),
                            "routes " + query + " " + defaults + " " + page[0] + "/" + page[1]);
                }
                assertEquals(fetch(fixture, FORMER_INTERFACES, query, page[0], page[1]).toString(),
                        fetch(fixture, IpInventorySearch.INTERFACES, query, page[0], page[1]).toString(),
                        "interfaces " + query + " " + page[0] + "/" + page[1]);
            }
        }
    }

    /**
     * The hand-built cases, then a regular history. dev-a: a context that left the newest run keeps its older run; a context
     * whose newest run holds it only as an interface hides the older routes; two runs at the same time are told apart by
     * run id. dev-b holds only default and unreadable routes. dev-g is a generic device and never listed. A run without any
     * row changes nothing.
     */
    private static void seedCases(Statement st) throws SQLException {
        st.execute("insert into devices(device_id, vendor_hint, registration_source, role, credential_reference_id, "
                + "is_test_target, disabled, identity_mismatch_state, peer_follow_outcome, enrollment_state) values "
                + "('dev-a', 'check_point', 'manual', 'gateway', 'c', true, false, 'NONE', 'NONE', 'ENROLLED'), "
                + "('dev-b', 'palo_alto', 'manual', 'gateway', 'c', true, false, 'NONE', 'NONE', 'ENROLLED'), "
                + "('dev-g', 'cisco_nxos', 'manual', 'gateway', 'c', true, false, 'NONE', 'NONE', 'ENROLLED')");
        st.execute("insert into device_inventory_run(run_id, device_id, job_id, collected_at, context_count) values "
                + "('a1', 'dev-a', 'j', '2030-01-01', 2), ('a2', 'dev-a', 'j', '2030-01-02', 2), "
                + "('a3', 'dev-a', 'j', '2030-01-03', 1), ('a4', 'dev-a', 'j', '2030-01-03', 1), "
                + "('a5', 'dev-a', 'j', '2030-01-04', 0), ('b1', 'dev-b', 'j', '2030-01-01', 1), "
                + "('g1', 'dev-g', 'j', '2030-01-01', 1)");
        st.execute("insert into device_route(route_id, run_id, context, destination, protocol, route_table) values "
                + "('r01', 'a1', 'only-old', '192.0.2.0/24', 'static', 't'), ('r02', 'a1', 'ctx', '192.0.2.8/32', 'host', null), "
                + "('r03', 'a2', 'ctx', '192.0.2.0/28', 'static', null), ('r04', 'a2', 'hidden', '192.0.2.0/26', 'static', null), "
                + "('r05', 'a3', 'ctx', '192.0.2.0/27', 'static', null), ('r06', 'a4', 'ctx', '192.0.2.8/29', 'static', null), "
                + "('r07', 'a4', 'ctx', '2001:db8::/64', 'static', null), ('r08', 'b1', 'ctx', '0.0.0.0/0', 'default', null), "
                + "('r09', 'b1', 'ctx', 'unsupported', 'unknown', null), ('r10', 'g1', 'ctx', '192.0.2.0/24', 'static', null), "
                + "('r11', 'a4', 'tie', '203.0.113.0/24', 'static', null), ('r12', 'a3', 'tie', '203.0.113.0/24', 'static', null)");
        st.execute("insert into device_interface(interface_id, run_id, context, name, kind, state) values "
                + "('i1', 'a1', 'ctx', 'eth0', 'physical', 'up'), ('i2', 'a4', 'ctx', 'eth0', 'physical', 'up'), "
                + "('i3', 'a3', 'hidden', 'eth1', 'physical', 'up'), ('i4', 'a1', 'only-old', 'eth2', 'physical', 'up'), "
                + "('i5', 'g1', 'ctx', 'eth0', 'physical', 'up'), ('i6', 'a2', 'ctx', 'eth3', 'physical', 'up')");
        st.execute("insert into device_interface_address(address_id, interface_id, address, family, role) values "
                + "('d1', 'i1', '192.0.2.8/24', 'ipv4', 'member'), ('d2', 'i2', '192.0.2.77/24', 'ipv4', 'member'), "
                + "('d3', 'i3', '198.51.100.9/24', 'ipv4', 'member'), ('d4', 'i4', '198.51.100.9/24', 'ipv4', 'member'), "
                + "('d5', 'i5', '192.0.2.8/24', 'ipv4', 'member'), ('d6', 'i2', '2001:db8::8/64', 'ipv6', 'member'), "
                + "('d7', 'i6', '192.0.2.8/24', 'ipv4', 'member')");
    }

    private static void seedHistory(Statement st, int devices, int runsPerDevice, int routesPerRun) throws SQLException {
        int runs = devices * runsPerDevice;
        st.execute("insert into devices(device_id, vendor_hint, registration_source, role, credential_reference_id, "
                + "is_test_target, disabled, identity_mismatch_state, peer_follow_outcome, enrollment_state) "
                + "select 'h-' || i, 'fortinet', 'manual', 'gateway', 'c', true, false, 'NONE', 'NONE', 'ENROLLED' from generate_series(0, " + (devices - 1) + ") i");
        st.execute("insert into device_inventory_run(run_id, device_id, job_id, collected_at, context_count) "
                + "select 'hr-' || i, 'h-' || (i % " + devices + "), 'j', timestamptz '2030-02-01' + ((i / " + devices
                + ") / 2) * interval '1 day', 2 from generate_series(0, " + (runs - 1) + ") i");
        // Context c-2 is missing from every third run; the routes' prefixes repeat over the history.
        st.execute("insert into device_route(route_id, run_id, context, destination, protocol) "
                + "select 'h-' || i || '-' || n, 'hr-' || i, 'c-' || (case when i % 3 = 0 then 1 else 1 + n % 2 end), "
                + "case when n = 0 then '0.0.0.0/0' when n % 17 = 1 then '192.0.2.' || (i % 4 * 64) || '/26' "
                + "else '10.' || (i % 250) || '.' || (n % 250) || '.0/24' end, 'static' "
                + "from generate_series(0, " + (runs - 1) + ") i cross join generate_series(0, " + (routesPerRun - 1) + ") n");
        st.execute("insert into device_interface(interface_id, run_id, context, name, kind, state) "
                + "select 'h-' || i || '-' || n, 'hr-' || i, 'c-' || (1 + (i + n) % 2), 'eth' || n, 'physical', 'up' "
                + "from generate_series(0, " + (runs - 1) + ") i cross join generate_series(0, 24) n");
        st.execute("insert into device_interface_address(address_id, interface_id, address, family, role) "
                + "select interface_id, interface_id, '10.' || (h % 50) || '.' || (h / 50 % 20) || '.5/24', 'ipv4', "
                + "'member' from (select interface_id, abs(hashtext(interface_id) % 100000) as h from device_interface "
                + "where interface_id like 'h-%') x");
    }

    private static void seed(Ui2PostgresFixture fixture, boolean cases, int devices, int runsPerDevice, int routesPerRun)
            throws SQLException {
        try (Connection db = fixture.adminDatabaseConnection(); Statement st = db.createStatement()) {
            st.execute("set session_replication_role = replica");
            if (cases) seedCases(st);
            seedHistory(st, devices, runsPerDevice, routesPerRun);
            st.execute("analyze");
        }
    }

    @Test
    void emptyTablesAnswerAsTheFormerStatement() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ip_latest_empty")) {
            assertSameAnswers(fixture);
        }
    }

    @Test
    void everyCaseAnswersAsTheFormerStatement() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ip_latest_same")) {
            seed(fixture, true, 7, 9, 36);
            assertSameAnswers(fixture);
        }
    }

    @Test
    void onlyTheLatestRunOfAContextIsListed() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ip_latest_cases")) {
            seed(fixture, true, 7, 9, 36);
            String interfaces = fetch(fixture, IpInventorySearch.INTERFACES, "192.0.2.8", 500, 0).toString();
            assertFalse(interfaces.contains("d1") || interfaces.contains("d7"), "an older run of a context is not listed");
            String routes = fetch(fixture, IpInventorySearch.ROUTES, "192.0.2.8", true, 500, 0).toString();
            assertTrue(routes.contains("r01") && routes.contains("r06") && routes.contains("r08"), routes);
            assertFalse(routes.contains("r02") || routes.contains("r04") || routes.contains("r05") || routes.contains("r10"),
                    routes);
        }
    }

    @Test
    void aRouteSearchReadsFewOfTheStoredRows() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ip_latest_routes")) {
            seed(fixture, false, 100, 20, 200);
            assertReadsFew(fixture, IpInventorySearch.ROUTES, "10.7.9.1", false, 50, 0);
        }
    }

    @Test
    void anInterfaceSearchReadsFewOfTheStoredRows() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ip_latest_interfaces")) {
            seed(fixture, false, 100, 20, 200);
            assertReadsFew(fixture, IpInventorySearch.INTERFACES, "10.7.9.5", 50, 0);
        }
    }

    @Test
    void aRouteSearchUsesTheDestinationIndex() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ip_latest_plan")) {
            seed(fixture, false, 100, 20, 200);
            String plan = tx(fixture).inTransaction(dsl -> {
                dsl.execute("set local enable_seqscan = off");
                return dsl.fetch("explain " + IpInventorySearch.ROUTES, "10.7.9.1", false, 50, 0).stream()
                        .map(r -> r.get(0, String.class)).collect(Collectors.joining("\n"));
            });
            assertTrue(plan.contains("idx_device_route_destination_network"), plan);
            assertFalse(plan.contains("Seq Scan on device_route"), plan);
        }
    }

    /**
     * The history holds 400,000 routes and 50,000 interfaces; the latest run of each device holds a twentieth of them. A
     * search may read the latest runs' rows of a matched context, never the whole history of either table.
     */
    private static void assertReadsFew(Ui2PostgresFixture fixture, String statement, Object... bindings) throws Exception {
        String json = tx(fixture).inTransaction(dsl -> dsl.fetch("explain (analyze, buffers, format json) " + statement, bindings)
                .get(0).get(0).toString());
        long routes = read(new ObjectMapper().readTree(json).get(0).get("Plan"), "device_route");
        long interfaces = read(new ObjectMapper().readTree(json).get(0).get("Plan"), "device_interface");
        if (routes >= 40_000) throw new TooManyRoutesRead(routes + " " + json);
        if (interfaces >= 10_000) throw new TooManyInterfacesRead(interfaces + " " + json);
    }

    static final class TooManyRoutesRead extends AssertionError {
        TooManyRoutesRead(String message) {
            super(message);
        }
    }

    static final class TooManyInterfacesRead extends AssertionError {
        TooManyInterfacesRead(String message) {
            super(message);
        }
    }

    private static long read(JsonNode node, String table) {
        long total = 0;
        if (table.equals(node.path("Relation Name").asText())) {
            total += (node.path("Actual Rows").asLong() + node.path("Rows Removed by Filter").asLong())
                    * node.path("Actual Loops").asLong();
        }
        for (JsonNode child : node.path("Plans")) total += read(child, table);
        return total;
    }
}
