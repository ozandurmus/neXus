package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.label.JooqLabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Facts;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Written;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jooq.ExecuteContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.impl.DefaultConfiguration;
import org.jooq.impl.DefaultExecuteListener;
import org.jooq.impl.DefaultExecuteListenerProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S5 fleet overview on a real PostgreSQL 16 (count storage contract section 10 "S5 -- fleet overview" and section 11 row
 * S4-14, the fleet half): 1,000 synthetic packages, one read. It asserts the number of SQL statements (never wall time), that every
 * statement reads only {@code policy_snapshot} (never its document column), the two count tables and, through the query-service seam,
 * the two threshold settings, and that the query service the thresholds come from runs no statement at all (a spy on its database boundary: no snapshot document load, no hygiene or insight analysis). No migration.
 * Synthetic names only.
 */
class PolicyInsightFleetPostgresTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String ACTOR = "synthetic-actor", ACTION = "policy_collect_publish";
    static final int PACKAGES = 1000;
    static final Instant FIRST = Instant.parse("2026-12-09T06:00:00Z"), SECOND = Instant.parse("2026-12-10T06:00:00Z");
    /** The tables the fleet read may name; the settings table is read through the query service seam, not by these statements. */
    static final Set<String> ALLOWED_TABLES = Set.of("policy_snapshot", "policy_insight_count_collection", "policy_insight_count", "policy_schedule_settings");
    static final Pattern TABLE = Pattern.compile("(?i)\\b(?:from|join)\\s+([a-z_][a-z0-9_]*)");
    /** The bare snapshot document column: not {@code policy_snapshot}, not {@code snapshot_collected_at}, not a JSON key. */
    static final Pattern DOCUMENT_COLUMN = Pattern.compile("(?i)(?<![a-z0-9_>'\"])snapshot(?![a-z0-9_'\"])");

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary plain, spied;
    /** The statements of the fleet reader's own boundary, and of the one the query service sits on (it must stay silent: no analysis, no document). */
    private static final List<String> SQL = Collections.synchronizedList(new ArrayList<>());
    private static final List<String> QUERY_SQL = Collections.synchronizedList(new ArrayList<>());
    private static PolicyQueryService query;

    private static TransactionBoundary recording(List<String> sink) {
        var configuration = new DefaultConfiguration().set(fixture.appDataSource()).set(SQLDialect.POSTGRES)
            .set(new DefaultExecuteListenerProvider(new DefaultExecuteListener() {
                @Override public void executeStart(ExecuteContext ctx) { sink.add(ctx.sql()); }
            }));
        return new JooqTransactionBoundary(DSL.using(configuration));
    }

    @BeforeAll static void seed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_insight_fleet");
        plain = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        spied = recording(SQL);
        query = new PolicyQueryService(recording(QUERY_SQL), JSON, new TopologyNamePseudonymizer(new byte[32]));
        var snapshots = new PolicySnapshotRepository(plain);
        var counts = new PolicyInsightCountRepository(plain);
        for (int i = 0; i < PACKAGES; i++) {
            String id = id(i);
            boolean older = i >= 10 && i < 20;
            save(snapshots, id, older ? FIRST : SECOND);
            if (i < 10) assertEquals(Written.WRITTEN, counts.write(new Header(null, id, SECOND, "mgr-s5", "dom-s5", "CP", "NOT_COUNTED", "COLLECTION_INCOMPLETE",
                180, 14, null, PolicyInsightCounts.DEFINITION_VERSION, null), List.of()));
            else if (i >= 20 && i < 30) continue;
            else assertEquals(Written.WRITTEN, counts.write(counted(id, older ? FIRST : SECOND), rows(i)));
            if (older) save(snapshots, id, SECOND);
        }
    }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    static String id(int i) { return String.format("policy-s5-%04d", i); }
    /** The count of the Shadowed card the package carries: 1 to 7 (never 0, so a FINDING row is valid). */
    static int shadowed(int i) { return 1 + i % 7; }
    static void save(PolicySnapshotRepository snapshots, String id, Instant at) throws Exception {
        var metadata = new PolicySnapshot.Metadata(id, "mgr-s5", "MGR-PLANTED-S5", i(id) % 2 == 0 ? "CP" : "PAN", "dom-s5-" + i(id) % 40, "DOM-PLANTED-S5", "PKG-PLANTED-S5-" + id,
            at.toString(), null, List.of());
        var snapshot = new PolicySnapshot(metadata, List.of(), Map.of(), List.of());
        assertTrue(snapshots.save(new PolicySnapshotRepository.Stored(id, at.toString(), JSON.writeValueAsString(metadata), JSON.writeValueAsString(snapshot)), ACTOR, ACTION));
    }
    static int i(String id) { return Integer.parseInt(id.substring(id.lastIndexOf('-') + 1)); }
    static Header counted(String id, Instant at) {
        return new Header(null, id, at, "mgr-s5", "dom-s5", "CP", "COUNTED", null, 180, 14, LocalDate.parse(at.toString().substring(0, 10)), PolicyInsightCounts.DEFINITION_VERSION,
            new Facts(3, 0, 0, 0, 0, 0, 2, 1, 0, 2, 0));
    }
    static List<CountRow> rows(int i) { return List.of(new CountRow("FINDING", "I1", "PROVEN", "REDUNDANT", "NONE", "NONE", shadowed(i))); }

    /** The reader as production wires it: its own boundary for the count tables, the query service only as the source of the two thresholds. */
    static PolicyInsightFleetReader reader() {
        return new PolicyInsightFleetReader(new PolicyInsightCountRepository(spied), PolicyInsightCountReader.Settings.of(query));
    }
    JsonNode read(String queue, int page, int size) { return JSON.valueToTree(reader().read(queue, page, size).body()); }

    /** The label filter over the real tables: approved packages only, in totals and rows; another vendor's package is narrowed too. */
    @Test void anApprovedLabelNarrowsTheFleetToItsPackages() {
        var labels = new JooqLabelRepository(plain);
        String dmz = labels.labels().stream().filter(l -> "DMZ".equals(l.seedKey())).findFirst().orElseThrow().id();
        labels.decide(ACTOR, List.of(new LabelRepository.Decision(dmz, LabelRepository.POLICY, id(40), LabelRepository.APPROVED),
            new LabelRepository.Decision(dmz, LabelRepository.POLICY, id(41), LabelRepository.APPROVED)));
        // The approved read asks the stored labels only, never the firewall or policy lists.
        var noTargets = new com.securityexpert.nexus.ui2.service.label.LabelTargets() {
            @Override public List<DeviceTarget> devices() { throw new AssertionError("not read"); }
            @Override public PolicyTargets policies() { throw new AssertionError("not read"); }
        };
        var service = new com.securityexpert.nexus.ui2.service.label.LabelService(labels, noTargets, null, null);
        var chosen = new PolicyLabelFilter(service, plain).choose(dmz, false).orElseThrow();
        JsonNode body = JSON.valueToTree(reader().read("shadowed", 0, 50, chosen).body());
        assertEquals(2, body.path("total").asInt());
        assertEquals(2, body.path("packages").size());
        assertEquals(0, body.path("notCovered").size());
    }

    @Test void s4_14_fleetHalf_aThousandPackagesAreAnsweredInAConstantNumberOfStatementsOverOnlyTheStoredTables() {
        SQL.clear(); QUERY_SQL.clear();
        var body = read("shadowed", 0, 50);
        var first = new ArrayList<>(SQL);
        assertEquals(5, first.size(), "package list, newest header, newest counted header, count rows, other vendors: " + first);
        assertEquals(PACKAGES, body.path("total").asInt());
        assertEquals(50, body.path("listed").asInt());
        assertEquals(PACKAGES - 50, body.path("moreCount").asInt());

        // Another queue, another page, a different page size: the same number of statements (a constant, not one per package).
        SQL.clear();
        read("unused", 7, 200);
        assertEquals(5, SQL.size());

        // Every statement names only the allowed tables and never the snapshot document column.
        for (String sql : first) {
            Matcher tables = TABLE.matcher(sql);
            boolean any = false;
            while (tables.find()) { any = true; assertTrue(ALLOWED_TABLES.contains(tables.group(1).toLowerCase(Locale.ROOT)), tables.group(1) + " in: " + sql); }
            assertTrue(any, sql);
            assertFalse(DOCUMENT_COLUMN.matcher(sql).find(), "the snapshot document column is read: " + sql);
            if (sql.toLowerCase(Locale.ROOT).contains("from policy_snapshot")) assertTrue(sql.contains("metadata->>"), "policy_snapshot is read through metadata only: " + sql);
        }
        // The query service the thresholds came from ran no statement at all: no snapshot document was loaded, no hygiene or insight analysis
        // (each of them starts from a stored snapshot) and no existence check.
        assertEquals(List.of(), new ArrayList<>(QUERY_SQL), "the fleet read went through the query service beyond the thresholds");
    }

    @Test void s5_theStatusWordsAndTheOrderOverTheRealTables() {
        var all = new ArrayList<JsonNode>();
        for (int page = 0; page < PACKAGES / 200; page++) read("shadowed", page, 200).path("packages").forEach(all::add);
        assertEquals(PACKAGES, all.size());
        var body = read("shadowed", 0, 1);
        var counts = body.path("statusCounts");
        assertEquals(PACKAGES - 30, counts.path("CURRENT").asInt(-1));
        assertEquals(10, counts.path("OLDER_COLLECTION").asInt(-1));
        assertEquals(10, counts.path("LAST_COLLECTION_INCOMPLETE").asInt(-1));
        assertEquals(10, counts.path("NOT_COUNTED_YET").asInt(-1));
        assertEquals(0, counts.path("COUNT_FAILED").asInt(-1));
        // Counted packages first by count descending then policy id; the 20 without a counted collection last, by policy id, never as zero.
        int previous = Integer.MAX_VALUE; String previousId = ""; boolean seenNull = false;
        for (var row : all) {
            JsonNode card = null;
            for (var c : row.path("cards")) if (c.path("findingQueue").asText().equals("shadowed")) card = c;
            assertNotNull(card);
            String id = row.path("policyId").asText();
            if (card.path("count").isNull()) {
                if (!seenNull) { seenNull = true; previousId = ""; }
                assertTrue(previousId.compareTo(id) < 0, "nulls by policy id");
                previousId = id;
                assertTrue(row.path("snapshotCollectedAt").isNull(), id);
                continue;
            }
            assertFalse(seenNull, "a counted package after an uncounted one: " + id);
            int count = card.path("count").asInt();
            int index = Integer.parseInt(id.substring(id.lastIndexOf('-') + 1));
            assertEquals(shadowed(index), count, id);
            assertTrue(count <= previous, id);
            if (count == previous) assertTrue(previousId.compareTo(id) < 0, "ties by policy id");
            previous = count; previousId = id;
        }
        assertEquals(20, all.stream().filter(r -> r.path("snapshotCollectedAt").isNull()).count());
        // An older collection says so: its numbers are of FIRST while the package's collection is SECOND.
        var older = all.stream().filter(r -> r.path("policyId").asText().equals(id(12))).findFirst().orElseThrow();
        assertEquals("OLDER_COLLECTION", older.path("countStatus").asText());
        assertEquals(FIRST.toString(), older.path("snapshotCollectedAt").asText());
        assertEquals(SECOND.toString(), older.path("collectedAt").asText());
    }

    @Test void s5_theMaskedProjectionOfTheRealAnswerHoldsNoPlantedName() {
        var raw = reader().read("shadowed", 0, 200).body();
        assertTrue(JSON.valueToTree(raw).toString().contains("PLANTED"));
        var masked = PolicyPrivacy.mask(raw, "", new TopologyNamePseudonymizer(new byte[32]), new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]));
        assertFalse(JSON.valueToTree(masked).toString().contains("PLANTED"));
    }
}
