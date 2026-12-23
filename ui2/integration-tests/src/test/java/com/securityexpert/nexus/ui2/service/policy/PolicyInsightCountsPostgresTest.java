package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Facts;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Written;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S4 insight counts (V411; docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_2026_12_16.md, FROZEN -- PO APPROVED
 * 2026-12-17) on a real PostgreSQL 16, through the real repositories, the writer, the query service and the read: S4-1 (shape and dry
 * run), S4-2 (grants), S4-3 (no text), S4-4 and S4-16 (no planted name in the tables or the audit log; count-only audit), S4-7, S4-8
 * (two writers, one header), S4-11 (earlier headers stay), S4-13 (cascade, nothing else deletes), S4-14 (the read touches stored rows
 * only) and the stored-versus-live type totals of one package. Synthetic names only; every time is a fixed ISO string.
 */
class PolicyInsightCountsPostgresTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String ACTOR = "synthetic-actor", ACTION = "policy_collect_publish";
    static final List<String> PLANTED = List.of("PKG-PLANTED-S4", "MGR-PLANTED-S4", "DOM-PLANTED-S4", "RULE-PLANTED-S4", "SECTION-PLANTED-S4");
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_insight_counts");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    // ------------------------------------------------------------------ builders and helpers

    static String policyId() { return "policy-s4-" + UUID.randomUUID().toString().substring(0, 8); }
    static PolicySnapshot.Cell any() { return new PolicySnapshot.Cell(List.of("any"), false); }
    static PolicySnapshot snapshot(String policy, String collectedAt, List<PolicySnapshot.CollectionFailure> failures) {
        var metadata = new PolicySnapshot.Metadata(policy, "mgr-s4", "MGR-PLANTED-S4", "CP", "dom-s4", "DOM-PLANTED-S4", "PKG-PLANTED-S4", collectedAt, null,
            List.of(new PolicySnapshot.Target("dev-s4", "FW-TANGO-04", "", "IN_SYNC")));
        var rules = List.of(
            new PolicySnapshot.Rule("rule-1", "uuid-s4-1", 1, "RULE-PLANTED-S4-1", true, any(), any(), any(), any(), "Accept", "Log", "", Map.of()),
            // fully shadowed by rule 1 (same action): an I1 finding
            new PolicySnapshot.Rule("rule-2", "uuid-s4-2", 2, "RULE-PLANTED-S4-2", true, any(), any(), any(), any(), "Accept", "Log", "", Map.of()),
            new PolicySnapshot.Rule("rule-3", "uuid-s4-3", 3, "RULE-PLANTED-S4-3", false, any(), any(), any(), any(), "Drop", "Log", "", Map.of()));
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("sec-1", "SECTION-PLANTED-S4", "CP access layer", null, rules)), Map.of(), failures);
    }
    static void save(PolicySnapshot snapshot) throws Exception {
        assertTrue(new PolicySnapshotRepository(tx).save(new PolicySnapshotRepository.Stored(snapshot.metadata().id(), snapshot.metadata().collectedAt(),
            JSON.writeValueAsString(snapshot.metadata()), JSON.writeValueAsString(snapshot)), ACTOR, ACTION));
    }
    /** The read's whole non-table input: the thresholds and existence (it holds no query service: S4-14 by construction). */
    static PolicyInsightCountReader.Settings settings() {
        return new PolicyInsightCountReader.Settings() {
            @Override public int unusedDays() { return 180; }
            @Override public int expiringHorizonDays() { return 14; }
            @Override public boolean exists(String policyId) { return false; }
        };
    }
    static PolicyQueryService query() { return new PolicyQueryService(tx, JSON, new TopologyNamePseudonymizer(new byte[32])); }
    /** Runs the writer until every due package of the database is handled (other tests' packages included), at most 200 ticks. */
    static void drain(PolicyInsightCountWriter writer) {
        for (int i = 0; i < 200; i++) if (writer.runOnce() == PolicyInsightCountWriter.Outcome.IDLE) return;
        fail("the writer did not settle");
    }
    static List<String> strings(Connection db, String sql, Object... params) throws SQLException {
        try (PreparedStatement s = db.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) s.setObject(i + 1, params[i]);
            try (ResultSet r = s.executeQuery()) { var out = new ArrayList<String>(); while (r.next()) out.add(r.getString(1)); return out; }
        }
    }
    static List<String> iterable(Iterator<String> names) { var out = new ArrayList<String>(); names.forEachRemaining(out::add); return out; }
    static long count(Connection db, String sql, Object... params) throws SQLException { return Long.parseLong(strings(db, sql, params).get(0)); }
    static void context(Connection db) throws SQLException {
        try (Statement s = db.createStatement()) {
            s.execute("select set_config('app.actor_fingerprint', 'synthetic-actor', false), set_config('app.action_id', 'policy_collect_publish', false)");
        }
    }
    static String failure(Connection db, String sql) {
        try (Statement s = db.createStatement()) { s.execute(sql); }
        catch (SQLException expected) { return expected.getSQLState() + " " + expected.getMessage(); }
        throw new AssertionError("expected a failure: " + sql);
    }
    static Facts facts() { return new Facts(3, 0, 0, 0, 0, 0, 2, 1, 0, 2, 0); }
    static Header counted(String policy, Instant at) {
        return new Header(null, policy, at, "mgr-s4", "dom-s4", "CP", "COUNTED", null, 180, 14, LocalDate.parse(at.toString().substring(0, 10)), PolicyInsightCounts.DEFINITION_VERSION, facts());
    }
    static List<CountRow> rows() {
        List<CountRow> out = new ArrayList<>();
        for (String t : List.of("I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I11", "I12", "I13", "I14"))
            out.add(new CountRow("TYPE_TOTAL", t, "NONE", "NONE", "NONE", "NONE", t.equals("I1") ? 1 : 0));
        out.add(new CountRow("FINDING", "I1", "PROVEN", "REDUNDANT", "NONE", "NONE", 1));
        out.add(new CountRow("NOT_EVALUABLE", "I11", "NOT_EVALUABLE", "NONE", "OBJECT_INVENTORY_NOT_COLLECTED", "PACKAGE", null));
        out.add(new CountRow("ADVISORY", "NONE", "NONE", "NONE", "POLICY_HITS_UNAVAILABLE", "NONE", 1));
        return out;
    }

    // ------------------------------------------------------------------ S4-1: the shape, the dry run

    @Test void s4_1_theMigrationCreatesExactlyTheTwoTablesTheirKeysIndexesAndTriggersAndRunsTwiceInOneRolledBackTransaction() throws Exception {
        try (Connection db = fixture.migrateConnection()) {
            assertEquals(new TreeSet<>(Set.of("policy_insight_count_collection", "policy_insight_count")),
                new TreeSet<>(strings(db, "select table_name from information_schema.tables where table_schema = 'public' and table_name like 'policy_insight_count%'")));
            assertEquals(new TreeSet<>(Set.of("policy_insight_count_collection_pkey", "policy_insight_count_collection_key", "policy_insight_count_collection_policy_time")),
                new TreeSet<>(strings(db, "select indexname from pg_indexes where tablename = 'policy_insight_count_collection'")));
            assertEquals(List.of("policy_insight_count_pkey"), strings(db, "select indexname from pg_indexes where tablename = 'policy_insight_count'"));
            assertTrue(strings(db, "select pg_get_indexdef(indexrelid) from pg_index where indrelid = 'policy_insight_count_collection'::regclass "
                + "and indexrelid = 'policy_insight_count_collection_key'::regclass").get(0)
                .contains("(policy_id, snapshot_collected_at, unused_days, expiring_horizon_days, definition_version)"));
            assertEquals(new TreeSet<>(Set.of("policy_insight_count_collection_immutable", "tr_audit_policy_insight_count_collection")),
                new TreeSet<>(strings(db, "select tgname from pg_trigger where tgrelid = 'policy_insight_count_collection'::regclass and not tgisinternal")));
            assertEquals(List.of("policy_insight_count_immutable"),
                strings(db, "select tgname from pg_trigger where tgrelid = 'policy_insight_count'::regclass and not tgisinternal"));
            // Both foreign keys cascade (rule-history parity): from the snapshot to the header, from the header to its rows.
            assertEquals(List.of("c", "c"), strings(db, "select confdeltype::text from pg_constraint where contype = 'f' "
                + "and conrelid in ('policy_insight_count_collection'::regclass, 'policy_insight_count'::regclass) order by conname"));
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V411__policy_insight_counts.sql"));
            db.setAutoCommit(false);
            try (Statement s = db.createStatement()) {
                s.execute(sql);
                s.execute(sql);
                assertEquals(0L, count(db, "select count(*) from policy_insight_count_collection where policy_id = 'never-written'"));
            } finally {
                db.rollback();
                db.setAutoCommit(true);
            }
        }
    }

    // ------------------------------------------------------------------ S4-2: grants

    @Test void s4_2_theServiceRoleMayReadAndAppendOnlyAndNoOtherModuleRoleMayTouchTheTables() throws Exception {
        try (Connection db = fixture.adminDatabaseConnection()) {
            for (String table : List.of("policy_insight_count_collection", "policy_insight_count")) {
                for (String role : Ui2PostgresFixture.MODULE_ROLES) {
                    for (String privilege : List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")) {
                        boolean expected = role.equals("ui2_service") && (privilege.equals("SELECT") || privilege.equals("INSERT"));
                        assertEquals(String.valueOf(expected), strings(db, "select has_table_privilege(?, ?, ?)::text", role, "public." + table, privilege).get(0),
                            role + " " + privilege + " " + table);
                    }
                }
                for (String privilege : List.of("SELECT", "INSERT")) assertEquals("true", strings(db, "select has_table_privilege('ui2_app', ?, ?)::text", "public." + table, privilege).get(0));
                for (String privilege : List.of("UPDATE", "DELETE")) assertEquals("false", strings(db, "select has_table_privilege('ui2_app', ?, ?)::text", "public." + table, privilege).get(0));
            }
        }
    }

    // ------------------------------------------------------------------ S4-3: counts and closed words only

    static final Map<String, List<String>> CLOSED_COLUMNS = Map.of(
        "vendor", PolicyInsightCountRepository.VENDORS, "count_state", PolicyInsightCountRepository.COUNT_STATES,
        "not_counted_reason", PolicyInsightCountRepository.NOT_COUNTED_REASONS, "row_kind", PolicyInsightCountRepository.ROW_KINDS,
        "insight_type", PolicyInsightCountRepository.INSIGHT_TYPES, "evidence_grade", PolicyInsightCountRepository.GRADES,
        "sub_kind", PolicyInsightCountRepository.SUB_KINDS, "reason", PolicyInsightCountRepository.REASONS, "scope", PolicyInsightCountRepository.SCOPES);
    static final Set<String> OPAQUE_REFS = Set.of("policy_id", "source_id", "container_id");

    @Test void s4_3_everyTextColumnIsAnOpaqueRefOrAClosedWordListEqualToItsJavaConstantAndNoJsonOrByteColumnExists() throws Exception {
        try (Connection db = fixture.migrateConnection()) {
            List<String> problems = new ArrayList<>();
            Set<String> seenClosed = new TreeSet<>();
            for (String table : List.of("policy_insight_count_collection", "policy_insight_count")) {
                try (PreparedStatement s = db.prepareStatement("select column_name, data_type from information_schema.columns where table_schema = 'public' and table_name = ?")) {
                    s.setString(1, table);
                    try (ResultSet r = s.executeQuery()) {
                        while (r.next()) {
                            String column = r.getString(1), type = r.getString(2);
                            if (Set.of("json", "jsonb", "bytea").contains(type)) { problems.add(table + "." + column + " is " + type); continue; }
                            if (!Set.of("text", "character varying", "character").contains(type)) continue;
                            if (OPAQUE_REFS.contains(column)) continue;
                            var expected = CLOSED_COLUMNS.get(column);
                            if (expected == null) { problems.add(table + "." + column + " is free text"); continue; }
                            var words = checkWords(db, table, column);
                            if (!new TreeSet<>(words).equals(new TreeSet<>(expected))) problems.add(table + "." + column + " CHECK " + words + " != Java " + expected);
                            seenClosed.add(column);
                        }
                    }
                }
            }
            assertEquals(List.of(), problems);
            assertEquals(new TreeSet<>(CLOSED_COLUMNS.keySet()), seenClosed, "every closed-word column is checked");
        }
    }

    /** The words of the column's own CHECK constraint (the column-level one PostgreSQL names {@code <table>_<column>_check}). */
    static List<String> checkWords(Connection db, String table, String column) throws SQLException {
        var defs = strings(db, "select pg_get_constraintdef(oid) from pg_constraint where conrelid = ?::regclass and contype = 'c' and conname = ?",
            table, table + "_" + column + "_check");
        assertEquals(1, defs.size(), table + "." + column + " has one column CHECK");
        List<String> words = new ArrayList<>();
        Matcher m = Pattern.compile("'([^']*)'::text").matcher(defs.get(0));
        while (m.find()) words.add(m.group(1));
        return words;
    }

    // ------------------------------------------------------------------ S4-7, S4-4, S4-16, S4-14: the writer and the read end to end

    @Test void endToEnd_theWriterCountsARuleCompleteCollectionTheReadServesItAndNoNameReachesTheTablesOrTheAuditLog() throws Exception {
        String policy = policyId();
        var snapshot = snapshot(policy, "2026-12-10T06:00:00Z", List.of(new PolicySnapshot.CollectionFailure("hits", "POLICY_HITS_UNAVAILABLE")));
        save(snapshot);
        var query = query();
        drain(new PolicyInsightCountWriter(tx, query, new PolicyBackgroundLock()));
        var repository = new PolicyInsightCountRepository(tx);
        var headers = repository.headers(policy, PolicyInsightCounts.DEFINITION_VERSION, null, 10);
        assertEquals(1, headers.size());
        var h = headers.get(0);
        assertEquals("COUNTED", h.countState());
        assertEquals(Instant.parse("2026-12-10T06:00:00Z"), h.snapshotCollectedAt());
        assertEquals(LocalDate.parse("2026-12-10"), h.ledgerDay());
        assertEquals(2, h.facts().securityRulesEnabled()); assertEquals(1, h.facts().disabledRules());
        assertEquals(3, h.facts().rulesAccess(), "rule counts by rulebase");
        var rows = repository.rows(List.of(h.id())).get(h.id());
        // Stored totals equal the live Insights tab's type totals of the same collection (the real-environment check in miniature).
        var live = JSON.valueToTree(query.insights(query.find(policy).orElseThrow(), 0, "", "", 180).body());
        for (String type : PolicyInsights.TYPES) {
            var total = rows.stream().filter(r -> r.rowKind().equals("TYPE_TOTAL") && r.insightType().equals(type)).findFirst().orElseThrow();
            if (total.itemCount() == null) {
                // Package-wide not evaluable and nothing found: UNKNOWN (null) in storage, 0 in the live byType map, and the reason is stored.
                assertEquals(0, live.path("byType").path(type).asInt(), type);
                assertTrue(rows.stream().anyMatch(r -> r.rowKind().equals("NOT_EVALUABLE") && r.insightType().equals(type) && r.scope().equals("PACKAGE")), type);
            } else assertEquals(live.path("byType").path(type).asInt(), total.itemCount().intValue(), type);
        }
        assertTrue(rows.stream().anyMatch(r -> r.rowKind().equals("ADVISORY") && r.reason().equals("POLICY_HITS_UNAVAILABLE")));

        // The read: stored rows only (S4-14: no analysis, no snapshot document), status CURRENT, the cards derived from the rows.
        var answer = JSON.valueToTree(new PolicyInsightCountReader(repository, settings()).read(policy, null, 50).orElseThrow().body());
        assertEquals("CURRENT", answer.path("countStatus").asText());
        assertEquals(1, answer.path("collections").size());
        assertEquals(6, answer.path("collections").get(0).path("cards").size());
        assertTrue(new PolicyInsightCountReader(repository, settings()).read("policy-s4-absent", null, 50).isEmpty(), "an unknown package is 404");

        try (Connection db = fixture.migrateConnection()) {
            String stored = String.join("\n", strings(db, "select row_to_json(c)::text from policy_insight_count_collection c where policy_id = ?", policy))
                + String.join("\n", strings(db, "select row_to_json(r)::text from policy_insight_count r join policy_insight_count_collection c "
                    + "using (count_collection_id) where c.policy_id = ?", policy));
            String audit = String.join("\n", strings(db, "select coalesce(after_state::text, '') || coalesce(before_state::text, '') from audit_log "
                + "where table_name in ('policy_insight_count_collection', 'policy_insight_count') and row_pk = ?", policy));
            for (String name : PLANTED) {
                assertFalse(stored.contains(name), name + " in the count tables");
                assertFalse(audit.contains(name), name + " in the audit log");
            }
            // S4-16: one count-only audit row for the header insert, under the writer's actor and action; nothing for the count rows.
            var auditRows = strings(db, "select after_state::text from audit_log where table_name = 'policy_insight_count_collection' and row_pk = ?", policy);
            assertEquals(1, auditRows.size());
            var after = JSON.readTree(auditRows.get(0));
            assertEquals(Set.of("rows", "policy_id", "count_state"), new TreeSet<>(iterable(after.fieldNames())));
            assertEquals(1, after.path("rows").asInt()); assertEquals(policy, after.path("policy_id").asText());
            assertEquals("COUNTED", after.path("count_state").asText());
            assertEquals(List.of(PolicyInsightCountRepository.WRITE_ACTOR + "|" + PolicyInsightCountRepository.WRITE_ACTION),
                strings(db, "select actor_fingerprint || '|' || action_id from audit_log where table_name = 'policy_insight_count_collection' and row_pk = ?", policy));
        }
    }

    @Test void s4_7_aLostLayerGetsANotCountedHeaderWithNoCountsAndANewerCompleteCollectionIsCountedBesideIt() throws Exception {
        String policy = policyId();
        save(snapshot(policy, "2026-12-11T06:00:00Z", List.of(new PolicySnapshot.CollectionFailure("layer-9", "TimedOut"))));
        var query = query();
        var writer = new PolicyInsightCountWriter(tx, query, new PolicyBackgroundLock());
        drain(writer);
        var repository = new PolicyInsightCountRepository(tx);
        var first = repository.headers(policy, PolicyInsightCounts.DEFINITION_VERSION, null, 10);
        assertEquals(1, first.size());
        assertEquals("NOT_COUNTED", first.get(0).countState()); assertEquals("COLLECTION_INCOMPLETE", first.get(0).notCountedReason());
        assertNull(first.get(0).facts()); assertNull(first.get(0).ledgerDay());
        assertEquals(Map.of(), repository.rows(List.of(first.get(0).id())), "no counts at all");
        assertEquals("LAST_COLLECTION_INCOMPLETE", JSON.valueToTree(new PolicyInsightCountReader(repository, settings()).read(policy, null, 50)
            .orElseThrow().body()).path("countStatus").asText());
        save(snapshot(policy, "2026-12-11T12:00:00Z", List.of()));
        drain(writer);
        var both = repository.headers(policy, PolicyInsightCounts.DEFINITION_VERSION, null, 10);
        assertEquals(List.of("COUNTED", "NOT_COUNTED"), both.stream().map(Header::countState).toList(), "S4-11: the earlier header stays");
        assertEquals("CURRENT", JSON.valueToTree(new PolicyInsightCountReader(repository, settings()).read(policy, null, 50)
            .orElseThrow().body()).path("countStatus").asText());
        // Paging: one per page, newest first, with the cursor of the last one.
        var page = JSON.valueToTree(new PolicyInsightCountReader(repository, settings()).read(policy, null, 1).orElseThrow().body());
        assertTrue(page.path("moreEarlier").asBoolean());
        var next = JSON.valueToTree(new PolicyInsightCountReader(repository, settings()).read(policy, Instant.parse(page.path("nextBefore").asText()), 1).orElseThrow().body());
        assertEquals("NOT_COUNTED", next.path("collections").get(0).path("countState").asText());
        assertFalse(next.path("moreEarlier").asBoolean());
    }

    // ------------------------------------------------------------------ S4-8: two writers, one header; write-once

    @Test void s4_8_twoWritersReleasedByABarrierLeaveOneHeaderAndOneRowSet() throws Exception {
        String policy = policyId();
        save(snapshot(policy, "2026-12-12T06:00:00Z", List.of()));
        var at = Instant.parse("2026-12-12T06:00:00Z");
        var barrier = new CyclicBarrier(2);
        var executor = Executors.newFixedThreadPool(2);
        try {
            Callable<Written> write = () -> { barrier.await(30, TimeUnit.SECONDS); return new PolicyInsightCountRepository(tx).write(counted(policy, at), rows()); };
            var a = executor.submit(write); var b = executor.submit(write);
            var outcomes = new TreeSet<>(List.of(a.get(60, TimeUnit.SECONDS), b.get(60, TimeUnit.SECONDS)));
            assertEquals(new TreeSet<>(List.of(Written.WRITTEN, Written.ALREADY_COUNTED)), outcomes);
        } finally { executor.shutdownNow(); }
        try (Connection db = fixture.migrateConnection()) {
            assertEquals(1L, count(db, "select count(*) from policy_insight_count_collection where policy_id = ?", policy));
            assertEquals((long) rows().size(), count(db, "select count(*) from policy_insight_count r join policy_insight_count_collection c using (count_collection_id) where c.policy_id = ?", policy));
        }
        assertEquals(Written.ALREADY_COUNTED, new PolicyInsightCountRepository(tx).write(counted(policy, at), rows()), "a re-tick writes nothing");
        assertEquals(Written.SNAPSHOT_CHANGED, new PolicyInsightCountRepository(tx).write(counted(policy, at.minusSeconds(1)), rows()),
            "a collection that is no longer the stored one writes nothing");
        try (Connection db = fixture.appConnection()) {
            context(db);
            // The runtime role holds neither UPDATE nor DELETE: refused by the grant before any trigger.
            assertTrue(failure(db, "update policy_insight_count_collection set unused_days = 90 where policy_id = '" + policy + "'").startsWith("42501"));
            assertTrue(failure(db, "delete from policy_insight_count_collection where policy_id = '" + policy + "'").startsWith("42501"), "no runtime delete");
        }
        try (Connection db = fixture.migrateConnection()) {
            context(db);
            // Even the table owner cannot rewrite a stored count: the write-once trigger refuses every UPDATE.
            assertTrue(failure(db, "update policy_insight_count_collection set unused_days = 90 where policy_id = '" + policy + "'").contains("policy_insight_count_immutable"));
            assertTrue(failure(db, "update policy_insight_count set item_count = 0").contains("policy_insight_count_immutable"));
        }
    }

    @Test void theChecksRefuseACountedHeaderWithoutFactsANotCountedOneWithFactsAndAZeroFinding() throws Exception {
        String policy = policyId();
        save(snapshot(policy, "2026-12-13T06:00:00Z", List.of()));
        var at = Instant.parse("2026-12-13T06:00:00Z");
        var repository = new PolicyInsightCountRepository(tx);
        assertThrows(RuntimeException.class, () -> repository.write(new Header(null, policy, at, null, null, "CP", "COUNTED", null, 180, 14, null, PolicyInsightCounts.DEFINITION_VERSION, null), List.of()));
        assertThrows(RuntimeException.class, () -> repository.write(new Header(null, policy, at, null, null, "CP", "NOT_COUNTED", "ENGINE_FAILED", 180, 14,
            LocalDate.parse("2026-12-13"), PolicyInsightCounts.DEFINITION_VERSION, facts()), List.of()));
        assertThrows(RuntimeException.class, () -> repository.write(counted(policy, at),
            List.of(new CountRow("FINDING", "I1", "PROVEN", "REDUNDANT", "NONE", "NONE", 0))));
        assertThrows(RuntimeException.class, () -> repository.write(counted(policy, at),
            List.of(new CountRow("NOT_EVALUABLE", "I1", "NOT_EVALUABLE", "NONE", "a free sentence", "RULES", 2))));
        try (Connection db = fixture.migrateConnection()) {
            assertEquals(0L, count(db, "select count(*) from policy_insight_count_collection where policy_id = ?", policy), "all or nothing");
        }
    }

    // ------------------------------------------------------------------ S4-13: retention as rule history

    @Test void s4_13_deletingThePackageCascadesItsHeadersAndRowsAndNothingElseDeletes() throws Exception {
        String policy = policyId();
        save(snapshot(policy, "2026-12-14T06:00:00Z", List.of()));
        assertEquals(Written.WRITTEN, new PolicyInsightCountRepository(tx).write(counted(policy, Instant.parse("2026-12-14T06:00:00Z")), rows()));
        try (Connection db = fixture.migrateConnection()) {
            assertEquals(0L, count(db, "select count(*) from pg_proc where proname ilike '%insight_count%' and proname ilike '%prune%'"), "no janitor");
            context(db);
            try (PreparedStatement s = db.prepareStatement("delete from policy_snapshot where policy_id = ?")) { s.setString(1, policy); s.executeUpdate(); }
            assertEquals(0L, count(db, "select count(*) from policy_insight_count_collection where policy_id = ?", policy));
            assertEquals(0L, count(db, "select count(*) from policy_insight_count r where not exists (select 1 from policy_insight_count_collection c "
                + "where c.count_collection_id = r.count_collection_id)"));
        }
    }
}
