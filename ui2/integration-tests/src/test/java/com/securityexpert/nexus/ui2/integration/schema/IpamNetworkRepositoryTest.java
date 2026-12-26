package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Attributes;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Field;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Filter;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.ImportRow;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Mapping;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Network;
import com.securityexpert.nexus.ui2.persistence.ipam.JooqIpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.JooqLabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;

/**
 * The IPAM network list (V425) on PostgreSQL: an import that marks and never deletes, a person's value that survives it,
 * the filters, count-only audit, and network label suggestions beside the device ones. Synthetic values only.
 */
class IpamNetworkRepositoryTest {

    private static final String ACTOR = "actor-synthetic";
    private static final String VIEW = "view-synthetic";
    private static final Instant FIRST = Instant.parse("2026-12-23T10:00:00Z");

    private static TransactionBoundary transactions(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    private static ImportRow row(String block, String zone, String role, String comment) {
        return new ImportRow(VIEW, block, false, null, comment,
                new Attributes(zone, role, "Test", null, null, null, null, null, null, null));
    }

    private static int count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    private static Network byBlock(IpamNetworkRepository repository, String block) {
        return repository.all().stream().filter(n -> n.row().block().equals(block)).findFirst().orElseThrow();
    }

    @Test
    void theRevisionMovesWithAnImportAndWithAPersonsEnvironment() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_revision")) {
            fixture.runFlyway();
            var repository = new JooqIpamNetworkRepository(transactions(fixture));
            String empty = repository.revision();
            repository.apply(ACTOR, IpamNetworkRepository.SOURCE_CSV, FIRST, List.of(row("192.0.2.0/25", "Dmz", "Db", null)), Set.of());
            String imported = repository.revision();
            assertNotEquals(empty, imported);
            assertEquals(imported, repository.revision(), "stable while nothing changes");
            var id = byBlock(repository, "192.0.2.0/25").id();
            repository.assign(ACTOR, Filter.ofIds(List.of(id)), Field.ENVIRONMENT, "Test", 1, FIRST.plusSeconds(30));
            String assigned = repository.revision();
            assertNotEquals(imported, assigned);
            repository.assign(ACTOR, Filter.ofIds(List.of(id)), Field.ENVIRONMENT, null, 1, FIRST.plusSeconds(60));
            assertNotEquals(assigned, repository.revision(), "removing the value moves it too");
        }
    }

    @Test
    void aLaterImportMarksWhatItNoLongerHoldsAndKeepsAPersonsValue() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_import")) {
            fixture.runFlyway();
            var repository = new JooqIpamNetworkRepository(transactions(fixture));
            var web = row("192.0.2.0/25", "10.0.0.0", "Db", "synthetic db segment");
            var other = row("192.0.2.128/25", "Dmz", null, null);
            var refused = row("198.51.100.0/24", "Intranet", "App", null);
            repository.apply(ACTOR, IpamNetworkRepository.SOURCE_CSV, FIRST, List.of(web, other, refused), Set.of());

            Network stored = byBlock(repository, "192.0.2.0/25");
            assertNull(stored.effectiveZone(), "the unconfirmed zone value reads as no zone");
            assertEquals("10.0.0.0", stored.row().attributes().zone(), "the IPAM value itself is kept");
            assertEquals("Db", stored.effectiveRole());

            assertEquals(1, repository.assign(ACTOR, Filter.ofIds(List.of(stored.id())), Field.ZONE, "Intranet", 1, FIRST));
            assertEquals(1, repository.assign(ACTOR, Filter.ofIds(List.of(stored.id())), Field.ROLE, "App", 2, FIRST),
                    "a count other than the confirmed one writes nothing");
            assertEquals("Db", byBlock(repository, "192.0.2.0/25").effectiveRole());

            // The second file: one block gone, one present only as a refused row.
            var alsoSeen = Set.of(new IpamNetworkRepository.BlockKey(VIEW, "198.51.100.0/24"));
            repository.apply(ACTOR, IpamNetworkRepository.SOURCE_CSV, FIRST.plusSeconds(60), List.of(web), alsoSeen);
            assertEquals("MISSING", byBlock(repository, "192.0.2.128/25").state());
            assertEquals("ACTIVE", byBlock(repository, "198.51.100.0/24").state());
            stored = byBlock(repository, "192.0.2.0/25");
            assertEquals("Intranet", stored.effectiveZone(), "a person's value survives the import");
            assertEquals(ACTOR, stored.zone().by());
            assertNotNull(stored.zone().at());

            repository.apply(ACTOR, IpamNetworkRepository.SOURCE_CSV, FIRST.plusSeconds(120), List.of(web, other), alsoSeen);
            assertEquals("ACTIVE", byBlock(repository, "192.0.2.128/25").state());

            assertEquals(1, repository.assign(ACTOR, Filter.ofIds(List.of(stored.id())), Field.ZONE, null, 1, FIRST));
            stored = byBlock(repository, "192.0.2.0/25");
            assertNull(stored.effectiveZone());
            assertEquals(ACTOR, stored.zone().by(), "who removed it stays recorded");

            try (var db = fixture.migrateConnection()) {
                assertEquals(3, count(db, "select count(*) from ipam_network"));
                assertTrue(count(db, "select count(*) from audit_log where table_name = 'ipam_network'") > 0);
                assertEquals(0, count(db, "select count(*) from audit_log where table_name = 'ipam_network' and "
                        + "(row_pk <> 'batch' or after_state::text like '%192.0.2.%' or after_state::text like '%synthetic db%' "
                        + "or after_state::text like '%Intranet%')"), "audit rows hold counts and the source only");
                try (var st = db.createStatement()) {
                    st.execute("set app.actor_fingerprint = '" + ACTOR + "'");
                    st.execute("set app.action_id = 'ipam_delete_probe'");
                    SQLException kept = assertThrows(SQLException.class, () -> st.execute("delete from ipam_network"));
                    assertTrue(kept.getMessage().contains("IPAM_NETWORK_KEPT"), kept.getMessage());
                }
            }
        }
    }

    @Test
    void theFiltersMatchTextValuesAndEmpty() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_filters")) {
            fixture.runFlyway();
            var repository = new JooqIpamNetworkRepository(transactions(fixture));
            repository.apply(ACTOR, IpamNetworkRepository.SOURCE_CSV, FIRST, List.of(
                    row("192.0.2.0/26", "Intranet", "Db", "rate 100% synthetic"),
                    row("192.0.2.64/26", null, "App", "other"),
                    row("192.0.2.128/26", "10.0.0.0", null, null)), Set.of());

            assertEquals(3, repository.page(Filter.ALL, 0, 2).total());
            assertEquals(2, repository.page(Filter.ALL, 0, 2).rows().size());
            assertEquals(2, repository.ids(filter(null, IpamNetworkRepository.EMPTY, null)).size());
            assertEquals(1, repository.ids(filter("100%", null, null)).size(), "a wildcard in the text is literal");
            assertEquals(0, repository.ids(filter("_ther", null, null)).size());
            assertEquals(1, repository.ids(filter(null, null, IpamNetworkRepository.EMPTY)).size());
            assertEquals(2, repository.facets().zones().get(null));
            assertEquals(3, repository.facets().states().get("ACTIVE"));
        }
    }

    private static Filter filter(String description, String zone, String role) {
        return new Filter(null, null, description, zone, role, null, null, false, null, null);
    }

    @Test
    void theMappingIsSeededAsDataAndAValueIsMatchedInAnyCase() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_mapping")) {
            fixture.runFlyway();
            var repository = new JooqIpamNetworkRepository(transactions(fixture));
            Map<String, String> ids = seededLabels(new JooqLabelRepository(transactions(fixture)));

            assertEquals(13, repository.mapping().size());
            repository.saveMapping(ACTOR, List.of(new Mapping(Field.ROLE, "db", ids.get("APP")),
                    new Mapping(Field.ROLE, "Web", ids.get("APP"))));
            assertEquals(14, repository.mapping().size());
            assertEquals(ids.get("APP"), repository.mapping().stream()
                    .filter(m -> m.attribute() == Field.ROLE && m.value().equals("Db")).findFirst().orElseThrow().labelId());
        }
    }

    @Test
    void networkSuggestionsStayBesideTheDeviceOnesAndFollowARemovedLabel() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("ipam_labels")) {
            fixture.runFlyway();
            var repository = new JooqIpamNetworkRepository(transactions(fixture));
            var labels = new JooqLabelRepository(transactions(fixture));
            Map<String, String> ids = seededLabels(labels);
            repository.apply(ACTOR, IpamNetworkRepository.SOURCE_CSV, FIRST,
                    List.of(row("192.0.2.0/25", "Dmz", "Db", null)), Set.of());
            String network = repository.all().get(0).id();

            labels.reconcile(ACTOR, List.of(
                    new LabelRepository.Suggestion(ids.get("DB"), LabelRepository.NETWORK, network, "NETWORK_ROLE", "Db"),
                    new LabelRepository.Suggestion(ids.get("DMZ"), LabelRepository.NETWORK, network, "NETWORK_ZONE", "Dmz"),
                    new LabelRepository.Suggestion(ids.get("DB"), LabelRepository.DEVICE, "device-1", "DEVICE_NAME", "db")),
                    List.of());

            assertEquals(1, labels.assignments().size(), "the firewall and policy read holds no network");
            assertEquals(2, labels.networkAssignments().size());
            assertEquals(2, labels.networkAssignments(List.of(network)).size());
            assertTrue(labels.networkAssignments().stream().allMatch(a -> a.source().equals("NETWORK_VALUE")));
            assertEquals(1, repository.page(suggested("any"), 0, 10).total());
            assertEquals(1, labels.decideNetworkSuggestions(ACTOR, List.of(network), ids.get("DB"), "APPROVED"));
            assertEquals(Map.of(ids.get("DB"), 1), labels.networkApprovedCounts());

            assertTrue(labels.retireLabel(ACTOR, ids.get("DMZ")));
            assertEquals(1, labels.networkAssignments().size(), "a removed label's suggestion is left out");
            assertEquals(0, repository.page(suggested(ids.get("DMZ")), 0, 10).total());
            assertEquals(0, labels.decideNetworkSuggestions(ACTOR, List.of(network), null, "APPROVED"));
            assertTrue(labels.restoreLabel(ACTOR, ids.get("DMZ")));

            labels.reconcile(ACTOR, List.of(), labels.networkAssignments().stream().map(LabelRepository.Assignment::id).toList());
            assertEquals(List.of("APPROVED"), labels.networkAssignments().stream().map(LabelRepository.Assignment::state).toList(),
                    "only an undecided suggestion is dropped");
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("set app.actor_fingerprint = '" + ACTOR + "'");
                st.execute("set app.action_id = 'ipam_delete_probe'");
                SQLException kept = assertThrows(SQLException.class, () -> st.execute("delete from ipam_network_label"));
                assertTrue(kept.getMessage().contains("IPAM_NETWORK_LABEL_KEPT"), kept.getMessage());
                assertEquals(0, count(db, "select count(*) from audit_log where table_name = 'ipam_network_label' "
                        + "and row_pk <> 'batch'"));
            }
        }
    }

    private static Map<String, String> seededLabels(LabelRepository labels) {
        return labels.labels().stream().filter(l -> l.seedKey() != null)
                .collect(Collectors.toMap(LabelRepository.Label::seedKey, LabelRepository.Label::id));
    }

    private static Filter suggested(String label) {
        return new Filter(null, null, null, null, null, null, null, false, label, null);
    }
}
