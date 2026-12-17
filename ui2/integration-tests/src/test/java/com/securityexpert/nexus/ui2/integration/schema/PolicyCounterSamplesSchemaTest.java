package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLWarning;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S7, counter samples (V406; docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md, FROZEN),
 * acceptance rows CS-1 to CS-12, CS-17, CS-19, CS-20, CS-21 and CS-23 against a real PostgreSQL 16. Synthetic data only
 * (FW-TANGO-04 style names); every time is a fixed ISO string, never the clock. A test that publishes a snapshot does so as the
 * application role with the audit context set, exactly as the policy publisher's transaction does.
 */
class PolicyCounterSamplesSchemaTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static Ui2PostgresFixture fixture;

    @BeforeAll static void migrate() { fixture = Ui2PostgresFixture.createAndMigrate("policy_counter_samples"); }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    // ------------------------------------------------------------------ builders

    static Map<String, Object> hits(Object hits, String first, String last, String collectedAt) {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("hits", hits); h.put("firstHit", first); h.put("lastHit", last); h.put("source", "mds"); h.put("collectedAt", collectedAt);
        h.put("level", "low"); h.put("firewalls", List.of());
        return h;
    }
    static Map<String, Object> rule(String uuid, String name, Map<String, Object> hitCounts) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("id", "id-" + name.hashCode() + "-" + (uuid == null ? "n" : uuid)); r.put("uuid", uuid == null ? "" : uuid); r.put("name", name);
        r.put("number", 1); r.put("enabled", true);
        for (String cell : List.of("source", "destination", "service", "application")) r.put(cell, Map.of("refs", List.of(), "negated", false));
        r.put("action", "Accept"); r.put("log", "Log"); r.put("comment", ""); r.put("extras", Map.of());
        if (hitCounts != null) r.put("hitCounts", hitCounts);
        return r;
    }
    @SafeVarargs static Map<String, Object> section(String name, Map<String, Object>... rules) {
        return Map.of("source", "CP access layer", "name", name, "rules", List.of(rules));
    }
    @SafeVarargs static String snapshot(List<Map<String, Object>> failures, Map<String, Object>... sections) throws Exception {
        return JSON.writeValueAsString(Map.of("sections", List.of(sections), "objects", Map.of(), "failures", failures));
    }
    @SafeVarargs static String snapshot(Map<String, Object>... sections) throws Exception { return snapshot(List.of(), sections); }
    static String metadata(String vendor) throws Exception {
        return JSON.writeValueAsString(Map.of("vendor", vendor, "targets", List.of(
            Map.of("deviceId", "dev-1", "name", "FW-TANGO-04", "context", "", "syncStatus", "IN_SYNC"),
            Map.of("deviceId", "dev-2", "name", "FW-TANGO-05", "context", "", "syncStatus", "IN_SYNC"))));
    }

    // ------------------------------------------------------------------ JDBC helpers

    static void context(Connection db) throws SQLException {
        try (Statement s = db.createStatement()) {
            s.execute("select set_config('app.actor_fingerprint', 'synthetic-actor', false), set_config('app.action_id', 'policy_collect_publish', false)");
        }
    }
    static void sampling(Connection db, boolean on) throws SQLException {
        try (Statement s = db.createStatement()) { s.execute("select set_config('app.policy_counter_samples', '" + (on ? "on" : "") + "', false)"); }
    }
    /** Publishes one snapshot the way the policy publisher does (upsert that replaces only with a strictly newer collected_at). */
    static void publish(Connection db, String policy, String collectedAt, String snapshotJson) throws Exception {
        try (PreparedStatement s = db.prepareStatement("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values (?, ?::timestamptz, ?::jsonb, ?::jsonb) "
                + "on conflict (policy_id) do update set collected_at = excluded.collected_at, metadata = excluded.metadata, snapshot = excluded.snapshot "
                + "where policy_snapshot.collected_at < excluded.collected_at")) {
            s.setString(1, policy); s.setString(2, collectedAt); s.setString(3, metadata("CP")); s.setString(4, snapshotJson);
            s.executeUpdate();
            // The server's notices of a statement (RAISE WARNING in a trigger) are reported on that statement, not on the connection.
            lastPublishWarning = s.getWarnings();
        }
    }
    /** The warning chain of the statement of the latest {@link #publish}; null when the database raised none. */
    static volatile SQLWarning lastPublishWarning;
    static List<String> strings(Connection db, String sql, Object... params) throws SQLException {
        try (PreparedStatement s = db.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) s.setObject(i + 1, params[i]);
            try (ResultSet r = s.executeQuery()) {
                List<String> out = new ArrayList<>();
                while (r.next()) out.add(r.getString(1));
                return out;
            }
        }
    }
    static long count(Connection db, String sql, Object... params) throws SQLException { return Long.parseLong(strings(db, sql, params).get(0)); }
    static long samples(Connection db, String policy) throws SQLException { return count(db, "select count(*) from policy_counter_sample where policy_id = ?", policy); }
    static long collections(Connection db, String policy) throws SQLException { return count(db, "select count(*) from policy_counter_collection where policy_id = ?", policy); }
    static List<String> markers(Connection db, String policy) throws SQLException {
        return strings(db, "select marker from policy_counter_sample where policy_id = ? order by evidence_at, rule_key", policy);
    }
    static String t(int day, int hour, int minute) { return String.format("2026-12-%02dT%02d:%02d:00Z", day, hour, minute); }

    /** One rule evolving across collections: publishes it with the given counter at the given evidence time (also the snapshot's own time). */
    static void publishOne(Connection db, String policy, String evidence, Object hits, String first, String last) throws Exception {
        publish(db, policy, evidence, snapshot(section("Network", rule("uuid-cs-1", "FW-TANGO-04-RULE-1", hits(hits, first, last, evidence)))));
    }
    static String[] expectFailure(Connection db, String sql) {
        try (Statement s = db.createStatement()) { s.execute(sql); }
        catch (SQLException expected) { return new String[] {expected.getSQLState(), String.valueOf(expected.getMessage())}; }
        throw new AssertionError("expected a failure: " + sql);
    }

    // ------------------------------------------------------------------ CS-1: the shape, and nothing else

    @Test void cs1_theMigrationCreatesExactlyTheTwoTablesTheirChecksIndexesAndTriggersAndNothingElse() throws Exception {
        try (Connection db = fixture.migrateConnection()) {
            assertEquals(new TreeSet<>(Set.of("policy_counter_collection", "policy_counter_sample")),
                new TreeSet<>(strings(db, "select table_name from information_schema.tables where table_schema = 'public' and table_name like 'policy_counter_%'")));
            assertEquals(new TreeSet<>(Set.of("policy_id", "rule_key", "target_ref", "evidence_at", "hits", "last_hit", "first_hit", "marker", "collection_id")),
                new TreeSet<>(strings(db, "select column_name from information_schema.columns where table_name = 'policy_counter_sample'")));
            assertEquals(new TreeSet<>(Set.of("collection_id", "policy_id", "snapshot_collected_at", "evidence_at", "recorded_at", "outcome", "reason", "targets_expected", "sample_count")),
                new TreeSet<>(strings(db, "select column_name from information_schema.columns where table_name = 'policy_counter_collection'")));
            // The primary key of contract section 2 and the two further indexes (one on the foreign key, one on recorded_at for the pruner).
            assertTrue(strings(db, "select pg_get_indexdef(indexrelid) from pg_index where indrelid = 'policy_counter_sample'::regclass and indisprimary").get(0)
                .contains("(policy_id, rule_key, target_ref, evidence_at)"));
            assertEquals(new TreeSet<>(Set.of("policy_counter_sample_pkey", "policy_counter_sample_collection")),
                new TreeSet<>(strings(db, "select indexname from pg_indexes where tablename = 'policy_counter_sample'")));
            assertEquals(new TreeSet<>(Set.of("policy_counter_collection_pkey", "policy_counter_collection_snapshot_key", "policy_counter_collection_recorded")),
                new TreeSet<>(strings(db, "select indexname from pg_indexes where tablename = 'policy_counter_collection'")));
            assertTrue(strings(db, "select pg_get_indexdef(indexrelid) from pg_index where indrelid = 'policy_counter_collection'::regclass and indisunique and not indisprimary")
                .get(0).contains("(policy_id, snapshot_collected_at)"));
            // No foreign key to policy_snapshot (question 9); the samples reference their collection and nothing else.
            assertEquals(0, count(db, "select count(*) from pg_constraint where contype = 'f' and confrelid = 'policy_snapshot'::regclass "
                + "and conrelid in ('policy_counter_collection'::regclass, 'policy_counter_sample'::regclass)"));
            assertEquals(1, count(db, "select count(*) from pg_constraint where contype = 'f' and conrelid = 'policy_counter_sample'::regclass "
                + "and confrelid = 'policy_counter_collection'::regclass"));
            // The triggers: refuse update, guard delete, count-only audit, on both tables; the hook sits beside the history capture.
            for (String table : List.of("policy_counter_sample", "policy_counter_collection")) {
                assertEquals(new TreeSet<>(Set.of(table.equals("policy_counter_sample") ? "policy_counter_sample_immutable" : "policy_counter_collection_immutable",
                        table.equals("policy_counter_sample") ? "policy_counter_sample_delete_guard" : "policy_counter_collection_delete_guard",
                        "tr_audit_" + table, "tr_audit_" + table + "_delete")),
                    new TreeSet<>(strings(db, "select tgname from pg_trigger where tgrelid = '" + table + "'::regclass and not tgisinternal")), table);
                // Statement-level only (tgtype bit 1 is the row flag): no per-row audit of millions of rows.
                assertEquals(0, count(db, "select count(*) from pg_trigger where tgrelid = '" + table + "'::regclass and not tgisinternal and (tgtype & 1) = 1"), table);
            }
            Set<String> onSnapshot = new TreeSet<>(strings(db, "select tgname from pg_trigger where tgrelid = 'policy_snapshot'::regclass and not tgisinternal"));
            assertTrue(onSnapshot.contains("policy_counter_sample_capture") && onSnapshot.contains("policy_rule_history_capture"), onSnapshot.toString());
            // The classification of the two digest columns.
            assertEquals(2, count(db, "select count(*) from audit_redaction_policy where table_name = 'policy_counter_sample' and column_name in ('rule_key', 'target_ref')"));
            // Additive and device-free: the migration text names no gate row, route, capability or device command.
            String sql = Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V406__policy_counter_samples.sql")).toLowerCase();
            for (String forbidden : List.of("gate_registry", "insert into jobs", "alter table policy_snapshot", "drop table", "command_template"))
                assertFalse(sql.contains(forbidden), forbidden);
        }
    }

    @Test void cs1_theChecksRefuseEveryShapeOutsideTheClosedSets() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db);
            String ok = "insert into policy_counter_collection(policy_id, snapshot_collected_at, evidence_at, outcome, reason, targets_expected, sample_count) values ";
            try (Statement s = db.createStatement()) { s.execute(ok + "('policy-cs1', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'SAMPLED', null, 1, 0)"); }
            for (String bad : List.of(
                    "('policy-cs1', '2026-12-01T01:00:00Z', null, 'MAYBE', null, null, 0)",
                    "('policy-cs1', '2026-12-01T02:00:00Z', null, 'NOT_SAMPLED', 'FREE TEXT FW-TANGO-04', null, 0)",
                    "('policy-cs1', '2026-12-01T03:00:00Z', null, 'NOT_SAMPLED', null, null, 0)",
                    "('policy-cs1', '2026-12-01T04:00:00Z', '2026-12-01T04:00:00Z', 'SAMPLED', 'DAILY_CAP', 1, 0)",
                    "('policy-cs1', '2026-12-01T05:00:00Z', null, 'NOT_SAMPLED', 'DAILY_CAP', null, 3)",
                    "('policy-cs1', '2026-12-01T06:00:00Z', null, 'NOT_SAMPLED', 'DAILY_CAP', 1, 0)",
                    "('policy-cs1', '2026-12-01T07:00:00Z', null, 'NOT_SAMPLED', 'DAILY_CAP', null, -1)")) {
                String[] failure = expectFailure(db, ok + bad);
                assertEquals("23514", failure[0], bad + " -> " + failure[1]);
            }
            long id = count(db, "select collection_id from policy_counter_collection where policy_id = 'policy-cs1'");
            String sample = "insert into policy_counter_sample(policy_id, rule_key, target_ref, evidence_at, hits, marker, collection_id) values ";
            String key = "decode(repeat('ab', 32), 'hex')";
            try (Statement s = db.createStatement()) { s.execute(sample + "('policy-cs1', " + key + ", " + key + ", '2026-12-01T00:00:00Z', 1, 'FIRST_SAMPLE', " + id + ")"); }
            for (String bad : List.of(
                    "('policy-cs1', decode(repeat('ab', 31), 'hex'), " + key + ", '2026-12-01T01:00:00Z', 1, 'FIRST_SAMPLE', " + id + ")",
                    "('policy-cs1', " + key + ", decode(repeat('ab', 33), 'hex'), '2026-12-01T01:00:00Z', 1, 'FIRST_SAMPLE', " + id + ")",
                    "('policy-cs1', " + key + ", " + key + ", '2026-12-01T01:00:00Z', -1, 'FIRST_SAMPLE', " + id + ")",
                    "('policy-cs1', " + key + ", " + key + ", '2026-12-01T01:00:00Z', 1, 'RESET_OBSERVED', " + id + ")")) {
                String[] failure = expectFailure(db, sample + bad);
                assertEquals("23514", failure[0], bad + " -> " + failure[1]);
            }
            String[] noCollection = expectFailure(db, sample + "('policy-cs1', " + key + ", " + key + ", '2026-12-01T09:00:00Z', 1, 'FIRST_SAMPLE', 999999999)");
            assertEquals("23503", noCollection[0], "a sample needs its collection row");
            String[] duplicate = expectFailure(db, sample + "('policy-cs1', " + key + ", " + key + ", '2026-12-01T00:00:00Z', 2, 'CONTINUES', " + id + ")");
            assertEquals("23505", duplicate[0], "the primary key is the idempotency key");
        }
    }

    // ------------------------------------------------------------------ CS-2: append-only

    @Test void cs2_theApplicationRoleCannotUpdateEitherTable() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            publishOne(db, "policy-cs2", t(1, 10, 0), 5, null, null);
            assertEquals(1, samples(db, "policy-cs2"));
            // ui2_app holds no UPDATE privilege at all: the refusal is a privilege error, before any trigger.
            assertEquals("42501", expectFailure(db, "update policy_counter_sample set hits = 0")[0]);
            assertEquals("42501", expectFailure(db, "update policy_counter_collection set sample_count = 0")[0]);
            assertEquals(5, count(db, "select hits from policy_counter_sample where policy_id = 'policy-cs2'"));
        }
    }

    @Test void cs2_theTriggerRefusesAnUpdateEvenForTheOwnerAndTheSuperuser() throws Exception {
        try (Connection app = fixture.appConnection()) {
            context(app); sampling(app, true);
            publishOne(app, "policy-cs2b", t(1, 10, 0), 5, null, null);
        }
        for (Connection db : List.of(fixture.migrateConnection(), fixture.adminDatabaseConnection())) {
            try (db) {
                for (String sql : List.of("update policy_counter_sample set hits = 9 where policy_id = 'policy-cs2b'",
                        "update policy_counter_collection set sample_count = 9 where policy_id = 'policy-cs2b'",
                        "update policy_counter_sample set hits = 9 where false")) {
                    String[] failure = expectFailure(db, sql);
                    assertTrue(failure[1].contains("policy_counter_sample_immutable"), sql + " -> " + failure[1]);
                }
                assertEquals(5, count(db, "select hits from policy_counter_sample where policy_id = 'policy-cs2b'"));
            }
        }
    }

    @Test void cs2_aDeleteIsRefusedUnlessTheTransactionCarriesThePrunersActionAndActor() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            publishOne(db, "policy-cs2c", t(1, 10, 0), 5, null, null);
            publishOne(db, "policy-cs2c", t(1, 16, 0), 6, null, null);
            assertEquals(2, samples(db, "policy-cs2c"));
            // The publisher's own context is not the pruner's.
            for (String sql : List.of("delete from policy_counter_sample where policy_id = 'policy-cs2c'", "delete from policy_counter_collection where policy_id = 'policy-cs2c'")) {
                assertTrue(expectFailure(db, sql)[1].contains("policy_counter_sample_delete_refused"), sql);
            }
            // The right action with the wrong actor, and the right actor with the wrong action, are refused too.
            try (Statement s = db.createStatement()) { s.execute("select set_config('app.actor_fingerprint', 'synthetic-actor', false), set_config('app.action_id', 'policy_counter_sample_prune', false)"); }
            assertTrue(expectFailure(db, "delete from policy_counter_sample where policy_id = 'policy-cs2c'")[1].contains("policy_counter_sample_delete_refused"));
            try (Statement s = db.createStatement()) { s.execute("select set_config('app.actor_fingerprint', 'system:policy-counter-sample-retention', false), set_config('app.action_id', 'policy_collect_publish', false)"); }
            assertTrue(expectFailure(db, "delete from policy_counter_sample where policy_id = 'policy-cs2c'")[1].contains("policy_counter_sample_delete_refused"));
            assertEquals(2, samples(db, "policy-cs2c"));
            // The pruner's context removes the samples first and then the collections (the foreign key refuses the other order).
            try (Statement s = db.createStatement()) { s.execute("select set_config('app.actor_fingerprint', 'system:policy-counter-sample-retention', false), set_config('app.action_id', 'policy_counter_sample_prune', false)"); }
            assertEquals("23503", expectFailure(db, "delete from policy_counter_collection where policy_id = 'policy-cs2c'")[0]);
            try (Statement s = db.createStatement()) {
                assertEquals(2, s.executeUpdate("delete from policy_counter_sample where policy_id = 'policy-cs2c'"));
                assertEquals(2, s.executeUpdate("delete from policy_counter_collection where policy_id = 'policy-cs2c'"));
            }
            // Each statement wrote one count-only audit row.
            assertEquals(1, count(db, "select count(*) from audit_log where table_name = 'policy_counter_sample' and row_pk = 'policy-cs2c' and operation = 'DELETE' "
                + "and action_id = 'policy_counter_sample_prune' and (before_state->>'rows')::int = 2"));
        }
    }

    @Test void cs2_theRolesHoldExactlyTheDocumentedPrivileges() throws Exception {
        try (Connection db = fixture.migrateConnection()) {
            for (String table : List.of("policy_counter_sample", "policy_counter_collection")) {
                assertTrue(privilege(db, "ui2_app", table, "SELECT") && privilege(db, "ui2_app", table, "INSERT") && privilege(db, "ui2_app", table, "DELETE"), table);
                assertFalse(privilege(db, "ui2_app", table, "UPDATE"), table);
                assertFalse(privilege(db, "ui2_app", table, "TRUNCATE"), table);
                if (strings(db, "select 1 from pg_roles where rolname = 'ui2_service'").isEmpty()) continue;
                assertTrue(privilege(db, "ui2_service", table, "SELECT") && privilege(db, "ui2_service", table, "DELETE"), table);
                assertFalse(privilege(db, "ui2_service", table, "UPDATE") || privilege(db, "ui2_service", table, "INSERT"), table);
            }
        }
    }
    private static boolean privilege(Connection db, String role, String table, String privilege) throws SQLException {
        return strings(db, "select has_table_privilege('" + role + "', '" + table + "', '" + privilege + "')").get(0).startsWith("t");
    }

    // ------------------------------------------------------------------ CS-3 and CS-4: no rule text; the key is the history key's digest

    @Test void cs3_noRuleTextReachesAnySampleColumnTheAuditLogOrAWarning() throws Exception {
        String tag = "x" + Long.toHexString(System.nanoTime() & 0xffffffL);
        String name = "FW-TANGO-04-PLANT-" + tag + "-name", comment = "FW-TANGO-04-PLANT-" + tag + "-comment", sectionName = "FW-TANGO-04-PLANT-" + tag + "-section",
            uuid = "plant-" + tag + "-uuid", object = "FW-TANGO-04-PLANT-" + tag + "-object";
        Map<String, Object> planted = rule(uuid, name, hits(7, "2026-01-01T00:00:00Z", "2026-11-30T00:00:00Z", t(2, 8, 0)));
        planted.put("comment", comment);
        Map<String, Object> unnamed = rule(null, name + "-nouuid", hits(3, null, null, t(2, 8, 0)));
        String snap = JSON.writeValueAsString(Map.of("sections", List.of(section(sectionName, planted, unnamed)), "failures", List.of(),
            "objects", Map.of("obj-1", Map.of("name", object))));
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            publish(db, "policy-cs3", t(2, 8, 0), snap);
            assertEquals(2, samples(db, "policy-cs3"));
            String dump = String.join(" ", strings(db, "select t::text from policy_counter_sample t where policy_id = 'policy-cs3'"))
                + String.join(" ", strings(db, "select t::text from policy_counter_collection t where policy_id = 'policy-cs3'"))
                + String.join(" ", strings(db, "select a::text from audit_log a where table_name like 'policy_counter_%' and row_pk = 'policy-cs3'"));
            for (String secret : List.of(name, comment, sectionName, uuid, object, tag)) assertFalse(dump.contains(secret), secret);
            SQLWarning warning = lastPublishWarning;
            assertNull(warning, "a clean sampling raises no warning");
            // Every column is a number, a time, a fixed-length digest or a closed token.
            assertEquals(Set.of("bigint", "bytea", "text", "integer", "smallint", "timestamp with time zone"),
                new TreeSet<>(strings(db, "select distinct data_type from information_schema.columns where table_name in ('policy_counter_sample', 'policy_counter_collection')")));
            assertEquals(0, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs3' and (length(rule_key) <> 32 or length(target_ref) <> 32 "
                + "or marker not in ('FIRST_SAMPLE','CONTINUES','HITS_DECREASED','LAST_HIT_BACKWARDS','FIRST_HIT_FORWARD','REAPPEARED','LAST_HIT_IN_FUTURE'))"));
            // The statement audit is one count-only row per policy and statement.
            assertEquals(1, count(db, "select count(*) from audit_log where table_name = 'policy_counter_sample' and row_pk = 'policy-cs3' and operation = 'INSERT' "
                + "and (after_state->>'rows')::int = 2 and actor_fingerprint = 'synthetic-actor' and action_id = 'policy_collect_publish'"));
            assertEquals(1, count(db, "select count(*) from audit_log where table_name = 'policy_counter_collection' and row_pk = 'policy-cs3' and operation = 'INSERT' and (after_state->>'rows')::int = 1"));
        }
    }

    @Test void cs4_theRuleKeyIsTheSha256OfTheHistoryRuleKeyAndNothingIsNormalised() throws Exception {
        String uuidRule = "uuid-cs4", plain = "FW-TANGO-04-RULE-A";
        // Three name-based rules (no uuid) whose names differ only by case or whitespace, and one uuid rule.
        String snap = snapshot(section("Network", rule(uuidRule, "FW-TANGO-04-RULE-U", hits(1, null, null, t(3, 8, 0))),
            rule(null, plain, hits(1, null, null, t(3, 8, 0))), rule(null, plain.toLowerCase(), hits(1, null, null, t(3, 8, 0))),
            rule(null, plain + " ", hits(1, null, null, t(3, 8, 0)))));
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            publish(db, "policy-cs4", t(3, 8, 0), snap);
            assertEquals(4, samples(db, "policy-cs4"));
            assertEquals(4, count(db, "select count(distinct rule_key) from policy_counter_sample where policy_id = 'policy-cs4'"), "no case or whitespace normalisation");
            // Every stored key is the digest of exactly the key fn_policy_history_rules returns for the same snapshot.
            assertEquals(4, count(db, "select count(*) from fn_policy_history_rules((select snapshot from policy_snapshot where policy_id = 'policy-cs4')) h "
                + "join policy_counter_sample s on s.policy_id = 'policy-cs4' and s.rule_key = sha256(convert_to(h.rule_key, 'UTF8'))"));
            assertEquals(1, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs4' and rule_key = sha256(convert_to('uuid:" + uuidRule + "', 'UTF8'))"));
            assertEquals(1, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs4' "
                + "and rule_key = sha256(convert_to('name:[\"CP access layer\", \"Network\", \"" + plain + " \"]', 'UTF8'))"));
        }
    }

    // ------------------------------------------------------------------ CS-5 to CS-7: failed reads, unreadable counters, genuine zeros

    @Test void cs5_aFailedHitReadOrAnIncompleteSnapshotWritesOneNotSampledRowAndNeverAZero() throws Exception {
        Map<String, Object> pending = Map.of("layerRef", "layer-1", "reason", "COLLECTION_PENDING", "layerName", "Network", "offset", 0);
        Map<String, Object> hitsFailed = Map.of("layerRef", "", "reason", "POLICY_HITS_UNAVAILABLE", "layerName", "", "offset", 0);
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            // 1: the hit read failed: every rule has null counters and the snapshot says so.
            publish(db, "policy-cs5", t(4, 8, 0), snapshot(List.of(hitsFailed), section("Network", rule("uuid-cs5", "FW-TANGO-04-RULE-1", null))));
            // 2: a lost layer: counters exist, but the snapshot is incomplete.
            publish(db, "policy-cs5", t(4, 9, 0), snapshot(List.of(pending), section("Network", rule("uuid-cs5", "FW-TANGO-04-RULE-1", hits(4, null, null, t(4, 9, 0))))));
            // 3: no failure recorded, yet no rule carries a counter at all.
            publish(db, "policy-cs5", t(4, 10, 0), snapshot(section("Network", rule("uuid-cs5", "FW-TANGO-04-RULE-1", null))));
            assertEquals(List.of("HITS_NOT_COLLECTED", "SNAPSHOT_INCOMPLETE", "HITS_NOT_COLLECTED"),
                strings(db, "select reason from policy_counter_collection where policy_id = 'policy-cs5' and outcome = 'NOT_SAMPLED' and sample_count = 0 "
                    + "and evidence_at is null and targets_expected is null order by snapshot_collected_at"));
            assertEquals(3, collections(db, "policy-cs5"));
            assertEquals(0, samples(db, "policy-cs5"));
            assertEquals(0, count(db, "select count(*) from policy_counter_sample where hits = 0 and policy_id = 'policy-cs5'"), "a zero is never written for a collection that failed");
        }
    }

    @Test void cs6_cs7_anUnreadableCounterWritesNoRowWhileAGenuineZeroIsStoredAsZero() throws Exception {
        String snap = snapshot(section("Network",
            rule("uuid-ok", "FW-TANGO-04-RULE-OK", hits(5, null, null, t(5, 8, 0))),
            rule("uuid-zero", "FW-TANGO-04-RULE-ZERO", hits(0, null, null, t(5, 8, 0))),
            rule("uuid-null", "FW-TANGO-04-RULE-NULL", hits(null, null, null, t(5, 8, 0))),
            rule("uuid-text", "FW-TANGO-04-RULE-TEXT", hits("12x", null, null, t(5, 8, 0))),
            rule("uuid-string", "FW-TANGO-04-RULE-STRING", hits("12", null, null, t(5, 8, 0))),
            rule("uuid-big", "FW-TANGO-04-RULE-BIG", hits(new java.math.BigInteger("99999999999999999999"), null, null, t(5, 8, 0))),
            rule("uuid-edge", "FW-TANGO-04-RULE-EDGE", hits(Long.MAX_VALUE, null, null, t(5, 8, 0))),
            rule("uuid-negative", "FW-TANGO-04-RULE-NEG", hits(-1, null, null, t(5, 8, 0))),
            rule("uuid-nocounter", "FW-TANGO-04-RULE-NONE", null),
            rule("uuid-notime", "FW-TANGO-04-RULE-NOTIME", hits(6, null, null, "not-a-time"))));
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            publish(db, "policy-cs6", t(5, 8, 0), snap);
            assertEquals(3, samples(db, "policy-cs6"), "only the readable counters: 5, 0 and the largest bigint");
            assertEquals(List.of("0", "5", String.valueOf(Long.MAX_VALUE)), strings(db, "select hits::text from policy_counter_sample where policy_id = 'policy-cs6' order by hits"));
            assertEquals(1, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs6' and hits = 0"), "the genuine zero is a row");
            assertEquals(1, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs6' and rule_key = sha256(convert_to('uuid:uuid-zero', 'UTF8')) and hits = 0"));
            assertEquals(0, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs6' and rule_key = sha256(convert_to('uuid:uuid-null', 'UTF8'))"),
                "an unreadable counter is the absent row, distinguishable from the zero");
            assertEquals(List.of("SAMPLED"), strings(db, "select outcome from policy_counter_collection where policy_id = 'policy-cs6'"));
            assertEquals(3, count(db, "select sample_count from policy_counter_collection where policy_id = 'policy-cs6'"));
            assertEquals(2, count(db, "select targets_expected from policy_counter_collection where policy_id = 'policy-cs6'"));
        }
    }

    // ------------------------------------------------------------------ CS-8: two writers

    @Test @ScaledTimeout(120) void cs8_twoWritersOfTheSameCollectionLeaveOneCollectionAndOneSetOfSamples() throws Exception {
        String snap = snapshot(section("Network", rule("uuid-a", "FW-TANGO-04-RULE-A", hits(1, null, null, t(6, 8, 0))), rule("uuid-b", "FW-TANGO-04-RULE-B", hits(2, null, null, t(6, 8, 0)))));
        String call = "select fn_policy_counter_record('policy-cs8', ?::jsonb, ?::jsonb, '" + t(6, 8, 0) + "'::timestamptz)";
        String meta = metadata("CP");
        try (Connection first = fixture.migrateConnection(); Connection second = fixture.migrateConnection(); Connection watcher = fixture.adminConnection()) {
            for (Connection c : List.of(first, second)) {
                context(c);
                c.setAutoCommit(false);
            }
            Long firstId;
            try (PreparedStatement s = first.prepareStatement(call)) {
                s.setString(1, meta); s.setString(2, snap);
                try (ResultSet r = s.executeQuery()) { r.next(); firstId = r.getLong(1); assertFalse(r.wasNull()); }
            }
            // The second writer starts while the first has not committed: it must wait on the unique key, then do nothing.
            CompletableFuture<Object> later = CompletableFuture.supplyAsync(() -> {
                try (PreparedStatement s = second.prepareStatement(call)) {
                    s.setString(1, meta); s.setString(2, snap);
                    try (ResultSet r = s.executeQuery()) { r.next(); long id = r.getLong(1); return r.wasNull() ? "NOTHING" : (Object) id; }
                } catch (SQLException failure) { return failure; }
            });
            long deadline = System.nanoTime() + TestTimeouts.scaled(Duration.ofSeconds(30)).toNanos();
            while (System.nanoTime() < deadline && !later.isDone()
                    && count(watcher, "select count(*) from pg_stat_activity where wait_event_type = 'Lock' and datname = ?", fixture.databaseName()) == 0) {
                Thread.sleep(50);
            }
            first.commit();
            Object result = later.get(TestTimeouts.scaled(Duration.ofSeconds(60)).toSeconds(), TimeUnit.SECONDS);
            second.commit();
            assertEquals("NOTHING", result, "the second writer writes nothing and does not fail: " + result);
            assertNotNull(firstId);
        }
        try (Connection db = fixture.appConnection()) {
            assertEquals(1, collections(db, "policy-cs8"));
            assertEquals(2, samples(db, "policy-cs8"));
            assertEquals(2, count(db, "select sample_count from policy_counter_collection where policy_id = 'policy-cs8'"));
        }
    }

    // ------------------------------------------------------------------ CS-9: reused evidence

    @Test void cs9_reusedEvidenceAddsNoDuplicateSamplesAndANoLaterEvidenceCollectionIsNotSampled() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            // Collection 1: both rules read at 10:00.
            publish(db, "policy-cs9", t(7, 10, 0), snapshot(section("Network", rule("uuid-r1", "FW-TANGO-04-RULE-1", hits(1, null, null, t(7, 10, 0))),
                rule("uuid-r2", "FW-TANGO-04-RULE-2", hits(1, null, null, t(7, 10, 0))))));
            // Collection 2: rule 1's domain was reused (its evidence time is still 10:00); rule 2 was read afresh at 16:00.
            publish(db, "policy-cs9", t(7, 16, 0), snapshot(section("Network", rule("uuid-r1", "FW-TANGO-04-RULE-1", hits(1, null, null, t(7, 10, 0))),
                rule("uuid-r2", "FW-TANGO-04-RULE-2", hits(1, null, null, t(7, 16, 0))))));
            assertEquals(3, samples(db, "policy-cs9"), "rule 1 is not sampled twice for the unchanged evidence time");
            assertEquals(1, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs9' and rule_key = sha256(convert_to('uuid:uuid-r1', 'UTF8'))"));
            // Collection 3: both read afresh; rule 1 was absent from collection 2, so it comes back as REAPPEARED, rule 2 continues.
            publish(db, "policy-cs9", t(7, 22, 0), snapshot(section("Network", rule("uuid-r1", "FW-TANGO-04-RULE-1", hits(1, null, null, t(7, 22, 0))),
                rule("uuid-r2", "FW-TANGO-04-RULE-2", hits(1, null, null, t(7, 22, 0))))));
            assertEquals("REAPPEARED", strings(db, "select marker from policy_counter_sample where policy_id = 'policy-cs9' and evidence_at = '" + t(7, 22, 0)
                + "'::timestamptz and rule_key = sha256(convert_to('uuid:uuid-r1', 'UTF8'))").get(0));
            assertEquals("CONTINUES", strings(db, "select marker from policy_counter_sample where policy_id = 'policy-cs9' and evidence_at = '" + t(7, 22, 0)
                + "'::timestamptz and rule_key = sha256(convert_to('uuid:uuid-r2', 'UTF8'))").get(0));
            // Collection 4: every domain reused: the evidence is not later than the newest recorded, so nothing is sampled.
            publish(db, "policy-cs9", t(8, 4, 0), snapshot(section("Network", rule("uuid-r1", "FW-TANGO-04-RULE-1", hits(1, null, null, t(7, 22, 0))),
                rule("uuid-r2", "FW-TANGO-04-RULE-2", hits(1, null, null, t(7, 22, 0))))));
            assertEquals(5, samples(db, "policy-cs9"));
            assertEquals(List.of("CLOCK_NOT_MONOTONIC"), strings(db, "select reason from policy_counter_collection where policy_id = 'policy-cs9' and outcome = 'NOT_SAMPLED'"));
        }
    }

    // ------------------------------------------------------------------ CS-10, CS-11: markers

    @Test void cs10_everyBreakingChangeIsItsOwnMarker() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            String first = "2026-01-01T00:00:00Z";
            publishOne(db, "policy-cs10", t(1, 0, 0), 10, first, "2026-11-30T00:00:00Z");   // FIRST_SAMPLE
            publishOne(db, "policy-cs10", t(1, 6, 0), 12, first, "2026-12-01T00:00:00Z");   // CONTINUES
            publishOne(db, "policy-cs10", t(1, 12, 0), 3, first, "2026-12-01T05:00:00Z");   // hits lower
            publishOne(db, "policy-cs10", t(1, 18, 0), 3, first, "2026-12-01T04:00:00Z");   // last hit earlier
            publishOne(db, "policy-cs10", t(2, 0, 0), 9, "2026-02-01T00:00:00Z", "2026-12-01T20:00:00Z"); // first hit later, hits grew
            publishOne(db, "policy-cs10", t(2, 6, 0), 9, "2026-02-01T00:00:00Z", null);      // last hit present before, null now
            publishOne(db, "policy-cs10", t(2, 12, 0), 9, "2026-02-01T00:00:00Z", null);     // nothing changed
            assertEquals(List.of("FIRST_SAMPLE", "CONTINUES", "HITS_DECREASED", "LAST_HIT_BACKWARDS", "FIRST_HIT_FORWARD", "LAST_HIT_BACKWARDS", "CONTINUES"),
                markers(db, "policy-cs10"));
            // The raw facts stay in the row, so a marker can be recomputed without losing evidence.
            assertEquals(List.of("10", "12", "3", "3", "9", "9", "9"), strings(db, "select hits::text from policy_counter_sample where policy_id = 'policy-cs10' order by evidence_at"));
        }
    }

    @Test void cs11_aReturningKeyIsReappearedARenamedRuleStartsANewUnlinkedSeriesAndAMovedUuidRuleContinues() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            // The anchor rule keeps every collection SAMPLED. The uuid rule is absent (no counter) from collection 2 and returns in 3.
            String policy = "policy-cs11";
            publish(db, policy, t(9, 0, 0), snapshot(section("Network", rule("uuid-anchor", "FW-TANGO-04-ANCHOR", hits(1, null, null, t(9, 0, 0))),
                rule("uuid-gone", "FW-TANGO-04-GONE", hits(1, null, null, t(9, 0, 0))), rule(null, "FW-TANGO-04-OLDNAME", hits(1, null, null, t(9, 0, 0))),
                rule("uuid-moved", "FW-TANGO-04-MOVED", hits(1, null, null, t(9, 0, 0))))));
            publish(db, policy, t(9, 6, 0), snapshot(section("Network", rule("uuid-anchor", "FW-TANGO-04-ANCHOR", hits(1, null, null, t(9, 6, 0))),
                rule("uuid-gone", "FW-TANGO-04-GONE", hits(null, null, null, t(9, 6, 0))), rule(null, "FW-TANGO-04-NEWNAME", hits(1, null, null, t(9, 6, 0))),
                rule("uuid-moved", "FW-TANGO-04-MOVED", hits(1, null, null, t(9, 6, 0))))));
            publish(db, policy, t(9, 12, 0), snapshot(section("Network", rule("uuid-anchor", "FW-TANGO-04-ANCHOR", hits(1, null, null, t(9, 12, 0))),
                rule("uuid-gone", "FW-TANGO-04-GONE", hits(1, null, null, t(9, 12, 0)))),
                section("DMZ", rule(null, "FW-TANGO-04-NEWNAME", hits(1, null, null, t(9, 12, 0))), rule("uuid-moved", "FW-TANGO-04-MOVED", hits(1, null, null, t(9, 12, 0))))));
            String sql = "select marker from policy_counter_sample where policy_id = '" + policy + "' and rule_key = ";
            String gone = "sha256(convert_to('uuid:uuid-gone', 'UTF8')) order by evidence_at";
            assertEquals(List.of("FIRST_SAMPLE", "REAPPEARED"), strings(db, sql + gone));
            String moved = "sha256(convert_to('uuid:uuid-moved', 'UTF8')) order by evidence_at";
            assertEquals(List.of("FIRST_SAMPLE", "CONTINUES", "CONTINUES"), strings(db, sql + moved), "a uuid rule keeps its key across a section move");
            // A name-based key changes with the rule name (and with its section): the old key stops, the new keys start, and nothing links them.
            String oldName = "sha256(convert_to('name:[\"CP access layer\", \"Network\", \"FW-TANGO-04-OLDNAME\"]', 'UTF8')) order by evidence_at";
            String newName = "sha256(convert_to('name:[\"CP access layer\", \"Network\", \"FW-TANGO-04-NEWNAME\"]', 'UTF8')) order by evidence_at";
            String newNameMoved = "sha256(convert_to('name:[\"CP access layer\", \"DMZ\", \"FW-TANGO-04-NEWNAME\"]', 'UTF8')) order by evidence_at";
            assertEquals(List.of("FIRST_SAMPLE"), strings(db, sql + oldName));
            assertEquals(List.of("FIRST_SAMPLE"), strings(db, sql + newName));
            assertEquals(List.of("FIRST_SAMPLE"), strings(db, sql + newNameMoved));
        }
    }

    // ------------------------------------------------------------------ CS-12 (Check Point part): one management-reported target

    @Test void cs12_aCheckPointRuleHasOneManagementTargetEvenWhenThePolicyHasSeveralInstallTargets() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            publishOne(db, "policy-cs12", t(10, 0, 0), 4, null, null);
            publishOne(db, "policy-cs12", t(10, 6, 0), 4, null, null);
            assertEquals(1, count(db, "select count(distinct target_ref) from policy_counter_sample where policy_id = 'policy-cs12'"));
            assertEquals(2, count(db, "select count(*) from policy_counter_sample where policy_id = 'policy-cs12' and target_ref = sha256(convert_to('mds', 'UTF8'))"));
            assertEquals(2, count(db, "select max(targets_expected) from policy_counter_collection where policy_id = 'policy-cs12'"), "the install targets are a header fact, never summed or split in storage");
        }
    }

    // ------------------------------------------------------------------ CS-17: a fault in the sampling step never costs the publication

    @Test void cs17_aFaultInTheSamplingStepRollsBackItsOwnWritesOnlyAndTheNextCollectionSamplesNormally() throws Exception {
        String tag = "x" + Long.toHexString(System.nanoTime() & 0xffffffL);
        String planted = "FW-TANGO-04-FAULT-" + tag;
        try (Connection db = fixture.appConnection()) {
            sampling(db, true);
            // No audit context in this session: the statement audit of the sample tables raises inside the sampling step.
            publish(db, "policy-cs17", t(11, 0, 0), snapshot(section("Network", rule("uuid-" + tag, planted, hits(3, null, null, t(11, 0, 0))))));
            assertEquals(1, count(db, "select count(*) from policy_snapshot where policy_id = 'policy-cs17' and collected_at = '" + t(11, 0, 0) + "'::timestamptz"),
                "the snapshot is published");
            assertEquals(0, collections(db, "policy-cs17"), "the sampling step's own writes, collection row included, are rolled back");
            assertEquals(0, samples(db, "policy-cs17"));
            SQLWarning warning = lastPublishWarning;
            assertNotNull(warning, "the fault is reported");
            assertTrue(warning.getMessage().contains("policy counter sampling failed (SQLSTATE"), warning.getMessage());
            for (SQLWarning w = warning; w != null; w = w.getNextWarning()) {
                assertFalse(w.getMessage().contains(planted) || w.getMessage().contains(tag), "a warning names a SQLSTATE, never a value");
            }
            lastPublishWarning = null;
            // The next collection samples normally once the context is there.
            context(db);
            publish(db, "policy-cs17", t(11, 6, 0), snapshot(section("Network", rule("uuid-" + tag, planted, hits(3, null, null, t(11, 6, 0))))));
            assertEquals(1, collections(db, "policy-cs17"));
            assertEquals(List.of("FIRST_SAMPLE"), markers(db, "policy-cs17"));
            assertEquals(1, count(db, "select count(*) from policy_snapshot where policy_id = 'policy-cs17' and collected_at = '" + t(11, 6, 0) + "'::timestamptz"));
        }
    }

    // ------------------------------------------------------------------ CS-19, CS-21: clock and daily cap

    @Test void cs19_aCollectionNotLaterThanTheNewestIsNotSampledAndAFutureLastHitBreaksTheWindow() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            String policy = "policy-cs19";
            publish(db, policy, t(12, 10, 0), snapshot(section("Network", rule("uuid-clock", "FW-TANGO-04-RULE-1", hits(1, null, null, t(12, 10, 0))))));
            // The snapshot is newer, the evidence is older (a wall clock stepped back): not sampled.
            publish(db, policy, t(12, 11, 0), snapshot(section("Network", rule("uuid-clock", "FW-TANGO-04-RULE-1", hits(1, null, null, t(12, 9, 0))))));
            // Equal evidence time is not later either.
            publish(db, policy, t(12, 11, 30), snapshot(section("Network", rule("uuid-clock", "FW-TANGO-04-RULE-1", hits(1, null, null, t(12, 10, 0))))));
            assertEquals(List.of("CLOCK_NOT_MONOTONIC", "CLOCK_NOT_MONOTONIC"), strings(db, "select reason from policy_counter_collection where policy_id = '" + policy
                + "' and outcome = 'NOT_SAMPLED' order by snapshot_collected_at"));
            assertEquals(1, samples(db, policy));
            // A last hit 10 minutes after the evidence: stored as read, marked, window broken.
            publish(db, policy, t(12, 12, 0), snapshot(section("Network", rule("uuid-clock", "FW-TANGO-04-RULE-1", hits(1, null, t(12, 12, 10), t(12, 12, 0))))));
            // A last hit 4 minutes after the evidence is inside the tolerated skew.
            publish(db, policy, t(12, 18, 0), snapshot(section("Network", rule("uuid-clock", "FW-TANGO-04-RULE-1", hits(1, null, t(12, 18, 4), t(12, 18, 0))))));
            assertEquals(List.of("FIRST_SAMPLE", "LAST_HIT_IN_FUTURE", "CONTINUES"), markers(db, policy));
            assertEquals(1, count(db, "select count(*) from policy_counter_sample where policy_id = '" + policy + "' and marker = 'LAST_HIT_IN_FUTURE' and last_hit = '" + t(12, 12, 10) + "'::timestamptz"),
                "the row is stored as read");
        }
    }

    @Test void cs20_withoutTheSwitchNoRowIsWritten() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db);
            publishOne(db, "policy-cs20", t(13, 0, 0), 4, null, null);   // the session never said 'on': the default
            sampling(db, false);
            publishOne(db, "policy-cs20", t(13, 6, 0), 4, null, null);   // an empty word never switches it on
            assertEquals(0, collections(db, "policy-cs20"));
            assertEquals(0, samples(db, "policy-cs20"));
            try (Statement s = db.createStatement()) { s.execute("select set_config('app.policy_counter_samples', 'yes', false)"); }
            publishOne(db, "policy-cs20", t(13, 12, 0), 4, null, null);  // only the exact word 'on' does
            assertEquals(0, collections(db, "policy-cs20"));
            sampling(db, true);
            publishOne(db, "policy-cs20", t(13, 18, 0), 4, null, null);
            assertEquals(1, collections(db, "policy-cs20"));
        }
    }

    @Test void cs21_theTwentyFifthSampledCollectionOfAUtcDayIsNotSampledAndTheNextDayIsFresh() throws Exception {
        try (Connection db = fixture.appConnection()) {
            context(db); sampling(db, true);
            String policy = "policy-cs21";
            Instant base = Instant.parse("2026-12-02T00:00:00Z");
            for (int i = 0; i < 26; i++) {
                String at = base.plus(Duration.ofMinutes(30L * i)).toString();
                publish(db, policy, at, snapshot(section("Network", rule("uuid-cap", "FW-TANGO-04-RULE-1", hits(1, null, null, at)))));
            }
            assertEquals(24, count(db, "select count(*) from policy_counter_collection where policy_id = '" + policy + "' and outcome = 'SAMPLED'"));
            assertEquals(List.of("DAILY_CAP", "DAILY_CAP"), strings(db, "select reason from policy_counter_collection where policy_id = '" + policy
                + "' and outcome = 'NOT_SAMPLED' order by snapshot_collected_at"));
            assertEquals(24, samples(db, policy));
            publish(db, policy, "2026-12-03T00:00:00Z", snapshot(section("Network", rule("uuid-cap", "FW-TANGO-04-RULE-1", hits(1, null, null, "2026-12-03T00:00:00Z")))));
            assertEquals(25, count(db, "select count(*) from policy_counter_collection where policy_id = '" + policy + "' and outcome = 'SAMPLED'"), "the cap is per UTC day");
        }
    }

    // ------------------------------------------------------------------ CS-23: sizing at the 16,500-rule scale

    @Test @ScaledTimeout(300) void cs23_oneCollectionOfSixteenThousandFiveHundredRulesIsWrittenWithinTheBudgetAndTheRowSizesAreRecorded() throws Exception {
        int rules = 16_500;
        Duration budget = Duration.ofSeconds(25);
        String policy = "policy-cs23";
        long writeNanos = 0, steadyNanos = 0;
        try (Connection db = fixture.migrateConnection()) {
            context(db);
            for (int collection = 0; collection < 4; collection++) {
                String at = t(14, 6 * collection, 0);
                String snap = bulkSnapshot(rules, at, collection);
                long started = System.nanoTime();
                try (PreparedStatement s = db.prepareStatement("select fn_policy_counter_record(?, ?::jsonb, ?::jsonb, ?::timestamptz)")) {
                    s.setString(1, policy); s.setString(2, metadata("CP")); s.setString(3, snap); s.setString(4, at);
                    try (ResultSet r = s.executeQuery()) { assertTrue(r.next()); assertTrue(r.getLong(1) > 0); }
                }
                long took = System.nanoTime() - started;
                if (collection == 0) writeNanos = took; else steadyNanos = Math.max(steadyNanos, took);
            }
            assertEquals((long) rules * 4, samples(db, policy));
            assertEquals(4, collections(db, policy));
            assertEquals(rules, count(db, "select count(*) from policy_counter_sample where policy_id = '" + policy + "' and marker = 'FIRST_SAMPLE'"));
            assertEquals((long) rules * 3, count(db, "select count(*) from policy_counter_sample where policy_id = '" + policy + "' and marker = 'CONTINUES'"));
            // Measured sizes (bytes) of the 66,000 rows just written: heap, the two indexes, and the per-row total.
            long total = rules * 4L;
            long heap = count(db, "select pg_relation_size('policy_counter_sample')");
            long indexes = count(db, "select pg_indexes_size('policy_counter_sample')");
            long perRow = (heap + indexes) / total;
            System.out.println("CS-23 sizing (synthetic, " + rules + " rules, 4 collections): first collection " + TimeUnit.NANOSECONDS.toMillis(writeNanos)
                + " ms, steady collection (max) " + TimeUnit.NANOSECONDS.toMillis(steadyNanos) + " ms, heap " + heap + " B, indexes " + indexes
                + " B, rows " + total + ", heap per row " + heap / total + " B, index per row " + indexes / total + " B, total per row " + perRow + " B");
            assertTrue(Duration.ofNanos(writeNanos).compareTo(TestTimeouts.scaled(budget)) < 0, "first collection of " + rules + " rules: " + writeNanos / 1_000_000 + " ms");
            assertTrue(Duration.ofNanos(steadyNanos).compareTo(TestTimeouts.scaled(budget)) < 0, "a following collection of " + rules + " rules: " + steadyNanos / 1_000_000 + " ms");
            // The contract's estimate was about 350 bytes a row; a measured value above the ceiling means the estimates of section 2 are wrong.
            assertTrue(perRow <= 520, "bytes per sample row (heap plus indexes): " + perRow);
        }
    }

    /** A Check Point snapshot of {@code rules} rules, each with a counter read at {@code at}; hits grow with the collection index. */
    private static String bulkSnapshot(int rules, String at, int collection) {
        StringBuilder out = new StringBuilder(rules * 340 + 64).append("{\"sections\":[{\"source\":\"CP access layer\",\"name\":\"Network\",\"rules\":[");
        for (int i = 0; i < rules; i++) {
            if (i > 0) out.append(',');
            out.append("{\"id\":\"id-").append(i).append("\",\"uuid\":\"11111111-2222-4333-8444-").append(String.format("%012d", i))
                .append("\",\"name\":\"FW-TANGO-04-RULE-").append(i).append("\",\"number\":").append(i + 1).append(",\"enabled\":true,")
                .append("\"source\":{\"refs\":[],\"negated\":false},\"destination\":{\"refs\":[],\"negated\":false},\"service\":{\"refs\":[],\"negated\":false},")
                .append("\"application\":{\"refs\":[],\"negated\":false},\"action\":\"Accept\",\"log\":\"Log\",\"comment\":\"\",\"extras\":{},")
                .append("\"hitCounts\":{\"hits\":").append(i * 10L + collection).append(",\"firstHit\":\"2026-01-01T00:00:00Z\",\"lastHit\":\"2026-12-01T00:00:00Z\",")
                .append("\"source\":\"mds\",\"collectedAt\":\"").append(at).append("\",\"level\":\"low\",\"firewalls\":[]}}");
        }
        return out.append("]}],\"objects\":{},\"failures\":[]}").toString();
    }
}
