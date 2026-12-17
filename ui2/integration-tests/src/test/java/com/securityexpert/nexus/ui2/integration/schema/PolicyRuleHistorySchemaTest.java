package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import org.junit.jupiter.api.Test;
import java.sql.Connection;

class PolicyRuleHistorySchemaTest {
    private String rule(String id, int position, String service, boolean enabled) {
        return "{\"id\":\"" + id + "\",\"uuid\":\"" + id + "\",\"name\":\"OBJ-RULE-01\",\"number\":" + position
            + ",\"enabled\":" + enabled + ",\"source\":{\"refs\":[],\"negated\":false},\"destination\":{\"refs\":[],\"negated\":false},\"service\":{\"refs\":[\"" + service
            + "\"],\"negated\":false},\"application\":{\"refs\":[],\"negated\":false},\"action\":\"Accept\",\"log\":\"Log\",\"comment\":\"\",\"extras\":{}}";
    }
    private void save(Connection db, int revision, String rules, boolean partial) throws Exception {
        String snapshot = "{\"sections\":[{\"source\":\"Shared\",\"name\":\"Pre rules\",\"rules\":[" + rules + "]}],\"objects\":{\"s1\":{\"name\":\"OBJ-SERVICE-01\"},\"s2\":{\"name\":\"OBJ-SERVICE-02\"}},\"failures\":" + (partial ? "[{}]" : "[]") + "}";
        try (var statement = db.prepareStatement("insert into policy_snapshot values ('policy-1', ?::timestamptz, '{}'::jsonb, ?::jsonb) "
                + "on conflict (policy_id) do update set collected_at=excluded.collected_at, snapshot=excluded.snapshot "
                + "where policy_snapshot.collected_at < excluded.collected_at")) {
            statement.setString(1, "2026-10-02T" + String.format("%02d", revision) + ":00:00Z"); statement.setString(2, snapshot); statement.executeUpdate();
        }
    }
    private int count(Connection db) throws Exception {
        try (var statement = db.createStatement(); var rows = statement.executeQuery("select count(*) from policy_rule_history")) {
            rows.next(); return rows.getInt(1);
        }
    }
    private int count(Connection db, String where) throws Exception {
        try (var statement = db.createStatement(); var rows = statement.executeQuery("select count(*) from policy_rule_history where " + where)) {
            rows.next(); return rows.getInt(1);
        }
    }
    private void saveSections(Connection db, int revision, String sections) throws Exception {
        String snapshot = "{\"sections\":[" + sections + "],\"objects\":{\"s1\":{\"name\":\"OBJ-SERVICE-01\"}},\"failures\":[]}";
        try (var statement = db.prepareStatement("insert into policy_snapshot values ('policy-1', ?::timestamptz, '{}'::jsonb, ?::jsonb) "
                + "on conflict (policy_id) do update set collected_at=excluded.collected_at, snapshot=excluded.snapshot "
                + "where policy_snapshot.collected_at < excluded.collected_at")) {
            statement.setString(1, "2026-10-02T" + String.format("%02d", revision) + ":00:00Z"); statement.setString(2, snapshot); statement.executeUpdate();
        }
    }
    private String section(String name, String rules) {
        return "{\"source\":\"Shared\",\"name\":\"" + name + "\",\"rules\":[" + rules + "]}";
    }
    @Test void v149MarksInitialCaptureAndRecordsReordersButNotRenumberingAlone() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_renumber")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", 1, "s1", true) + "," + rule("r2", 2, "s1", true) + "," + rule("r3", 3, "s1", true), false);
                assertEquals(3, count(db)); assertEquals(3, count(db, "initial_capture and change_type='added'"));
                // An insertion at the top renumbers every rule below it; only the inserted rule is a change.
                save(db, 2, rule("r0", 1, "s1", true) + "," + rule("r1", 2, "s1", true) + "," + rule("r2", 3, "s1", true) + "," + rule("r3", 4, "s1", true), false);
                assertEquals(4, count(db)); assertEquals(1, count(db, "not initial_capture and change_type='added' and rule_key='uuid:r0'"));
                // A removal renumbers the rules below it; only the removed rule is a change.
                save(db, 3, rule("r0", 1, "s1", true) + "," + rule("r2", 2, "s1", true) + "," + rule("r3", 3, "s1", true), false);
                assertEquals(5, count(db)); assertEquals(1, count(db, "change_type='removed' and rule_key='uuid:r1'"));
                assertEquals(0, count(db, "change_type='modified'"));
                // A real reorder changes the rules' relative order and is recorded with the number diff.
                save(db, 4, rule("r0", 1, "s1", true) + "," + rule("r3", 2, "s1", true) + "," + rule("r2", 3, "s1", true), false);
                assertEquals(7, count(db));
                assertEquals(2, count(db, "change_type='modified' and changes = jsonb_build_array(jsonb_build_object('field','number','before',"
                    + "case rule_key when 'uuid:r2' then 2 else 3 end,'after',case rule_key when 'uuid:r2' then 3 else 2 end))"));
                // Renumbered and changed in another field: the number change is kept alongside.
                save(db, 5, rule("r3", 1, "s1", true) + "," + rule("r2", 2, "s1", false), false);
                assertEquals(9, count(db)); // r0 removed, r2 modified
                assertEquals(1, count(db, "change_type='modified' and rule_key='uuid:r2' and collected_at='2026-10-02T05:00:00Z' "
                    + "and changes @> '[{\"field\":\"number\"},{\"field\":\"enabled\"}]'"));
                assertEquals(0, count(db, "collected_at='2026-10-02T05:00:00Z' and rule_key='uuid:r3'"));
                // Moving a rule to another section is a change of that rule only; the section it left keeps its order.
                saveSections(db, 6, section("Layer A", rule("r0", 1, "s1", true)) + "," + section("Layer B", rule("r2", 2, "s1", true) + "," + rule("r3", 3, "s1", true)));
                int before = count(db);
                saveSections(db, 7, section("Layer A", rule("r0", 1, "s1", true) + "," + rule("r3", 2, "s1", true)) + "," + section("Layer B", rule("r2", 3, "s1", true)));
                assertEquals(before + 1, count(db));
                assertEquals(1, count(db, "collected_at='2026-10-02T07:00:00Z' and rule_key='uuid:r3' and changes @> '[{\"field\":\"section\"}]'"));
                assertEquals(3, count(db, "initial_capture"));
                // Backfill: forget the marker, re-run V150 twice (idempotent) and get the same first batch back.
                try (var statement = db.createStatement()) { statement.executeUpdate("update policy_rule_history set initial_capture=false"); }
            }
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                String v149 = migration("V150__policy_history_initial_capture_and_renumbering.sql");
                db.setAutoCommit(false);
                statement.execute(v149); statement.execute(v149);
                db.commit();
            }
            try (var db = fixture.appConnection()) {
                assertEquals(3, count(db, "initial_capture"));
                assertEquals(3, count(db, "initial_capture and collected_at='2026-10-02T01:00:00Z'"));
            }
        }
    }
    @Test void applicationRoleRecordsAddsRemovalsFieldDiffsMovesAndIgnoresPartialOrOlderSnapshots() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_rule_history")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", 1, "s1", true), false);
                assertEquals(1, count(db));
                save(db, 2, "", true); assertEquals(1, count(db));
                save(db, 3, rule("r1", 2, "s2", false) + "," + rule("r2", 1, "s1", true), false);
                assertEquals(3, count(db));
                try (var query = db.createStatement(); var rows = query.executeQuery("select changes::text from policy_rule_history where change_type='modified'")) {
                    assertTrue(rows.next()); String diff = rows.getString(1);
                    assertTrue(diff.contains("service")); assertTrue(diff.contains("OBJ-SERVICE-02"));
                    assertTrue(diff.contains("number")); assertTrue(diff.contains("enabled"));
                }
                save(db, 4, rule("r1", 2, "s2", false), false); assertEquals(4, count(db));
                save(db, 3, "", false); assertEquals(4, count(db));
                save(db, 5, rule("r1", 2, "s2", false), false); assertEquals(4, count(db));
                String counted = rule("r1", 2, "s2", false);
                counted = counted.substring(0, counted.length() - 1) + ",\"hitCounts\":{\"hits\":5,\"lastHit\":\"2026-07-01T00:00:00Z\"}}";
                save(db, 6, counted, false); assertEquals(4, count(db));
                try (var query = db.createStatement(); var rows = query.executeQuery("select changed_on, changed_by from policy_rule_history where change_type='removed'")) {
                    assertTrue(rows.next()); assertNull(rows.getString(1)); assertNull(rows.getString(2));
                }
            }
        }
    }
    @Test void nameFallbackIsFlaggedAndRepeatedOpaqueIdsAreNotJoinedByGuessing() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_fallback")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", 1, "s1", true).replace("\"uuid\":\"r1\"", "\"uuid\":\"\""), false);
                try (var query = db.createStatement(); var rows = query.executeQuery("select identity_fallback from policy_rule_history")) {
                    assertTrue(rows.next()); assertTrue(rows.getBoolean(1));
                }
                save(db, 2, rule("r2", 1, "s1", true) + "," + rule("r2", 2, "s1", true), false);
                assertEquals(2, count(db)); // Unique fallback removal only; duplicated UUID is excluded.
            }
        }
    }
    @Test @org.junit.jupiter.api.Timeout(60)
    void synthetic3500RulePackageHasBoundedCheckpointAndHistoryWrites() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_bulk")) {
            fixture.runFlyway();
            long buildStarted = System.nanoTime();
            var rules = new java.util.ArrayList<String>();
            var objects = new java.util.ArrayList<String>();
            for (int i = 0; i < 3500; i++) {
                rules.add(rule("rule-" + i, i + 1, "object-" + i, true));
                objects.add("\"object-" + i + "\":{\"name\":\"OBJ-SERVICE-" + i + "\",\"description\":\"" + "synthetic ".repeat(30) + "\"}");
            }
            String body = "{\"sections\":[{\"source\":\"Shared\",\"name\":\"Layer\",\"rules\":[" + String.join(",", rules)
                + "]}],\"objects\":{" + String.join(",", objects) + "},\"failures\":[]}";
            long buildNanos = System.nanoTime() - buildStarted;
            var tx = new com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary(org.jooq.impl.DSL.using(fixture.appDataSource(), org.jooq.SQLDialect.POSTGRES));
            // Each real database statement has a bound too: timeout failures must not hang CI.
            com.securityexpert.nexus.ui2.persistence.TransactionBoundary bounded = new com.securityexpert.nexus.ui2.persistence.TransactionBoundary() {
                @Override public <T> T inTransaction(java.util.function.Function<org.jooq.DSLContext, T> work) {
                    return tx.inTransaction(db -> { db.execute("SET LOCAL statement_timeout='15s'"); return work.apply(db); });
                }
            };
            var repository = new com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository(bounded);
            // Measure the original trigger with the same package, with a five-second ceiling.
            // A timeout is a lower bound, not a completed legacy measurement.
            String legacy;
            try (var resource = getClass().getResourceAsStream("/db/migration/V120__policy_rule_history.sql")) {
                assertNotNull(resource);
                legacy = new String(resource.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            }
            legacy = legacy.substring(legacy.indexOf("CREATE FUNCTION fn_capture_policy_rule_history()"),
                legacy.indexOf("CREATE TRIGGER policy_rule_history_capture"))
                .replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION");
            long legacyNanos; boolean legacyTimedOut = false;
            try (var migration = fixture.migrateConnection(); var statement = migration.createStatement()) {
                statement.execute(legacy);
            }
            long legacyStarted = System.nanoTime();
            try (var db = fixture.appConnection()) {
                try (var statement = db.createStatement()) { statement.execute("SET statement_timeout='5s'"); }
                try (var statement = db.prepareStatement("insert into policy_snapshot values ('legacy-policy', '2026-10-02T00:00:00Z', '{}'::jsonb, ?::jsonb)")) {
                    statement.setString(1, body); statement.executeUpdate();
                } catch (java.sql.SQLException timeout) {
                    if (!"57014".equals(timeout.getSQLState())) throw timeout;
                    legacyTimedOut = true;
                }
                legacyNanos = System.nanoTime() - legacyStarted;
                try (var statement = db.createStatement()) { statement.executeUpdate("delete from policy_snapshot where policy_id='legacy-policy'"); }
            } finally {
                // Restore the current capture (V150 supersedes V132's function) before measuring it.
                try (var resource = getClass().getResourceAsStream("/db/migration/V132__policy_history_bounded_memory.sql");
                     var migration = fixture.migrateConnection(); var statement = migration.createStatement()) {
                    assertNotNull(resource);
                    statement.execute(new String(resource.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
                    statement.execute(migration("V150__policy_history_initial_capture_and_renumbering.sql"));
                    // V403 supersedes V150's function (ledger, gap-only skip); the file is repeatable.
                    statement.execute(migration(LEDGER_MIGRATION));
                }
            }
            String partial = body.replace("\"failures\":[]", "\"failures\":[{}]");
            long checkpointStarted = System.nanoTime();
            repository.save(new com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.Stored(
                "policy-1", "2026-10-02T01:00:00Z", "{}", partial), "synthetic-actor", "policy_collect_checkpoint");
            long checkpointNanos = System.nanoTime() - checkpointStarted;
            try (var db = fixture.appConnection()) { assertEquals(0, count(db)); }
            long historyStarted = System.nanoTime();
            repository.save(new com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.Stored(
                "policy-1", "2026-10-02T02:00:00Z", "{}", body), "synthetic-actor", "policy_collect_publish");
            long historyNanos = System.nanoTime() - historyStarted;
            try (var db = fixture.appConnection()) { assertEquals(3500, count(db)); }
            long unchangedStarted = System.nanoTime();
            repository.save(new com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.Stored(
                "policy-1", "2026-10-02T03:00:00Z", "{}", body), "synthetic-actor", "policy_collect_publish");
            long unchangedNanos = System.nanoTime() - unchangedStarted;
            try (var db = fixture.appConnection()) { assertEquals(3500, count(db)); }
            long limit = java.time.Duration.ofSeconds(15).toNanos();
            assertTrue(buildNanos < limit); assertTrue(checkpointNanos < limit);
            assertTrue(historyNanos < limit); assertTrue(unchangedNanos < limit);
            assertTrue(historyNanos < legacyNanos, "Bulk history must improve on the original trigger's measured time or timeout lower bound");
            System.out.printf("Synthetic policy rules=3500 buildMs=%d jsonbCheckpointMs=%d legacyHistoryMs=%d legacyTimedOut=%s historyMs=%d unchangedMs=%d%n",
                buildNanos / 1_000_000, checkpointNanos / 1_000_000, legacyNanos / 1_000_000, legacyTimedOut,
                historyNanos / 1_000_000, unchangedNanos / 1_000_000);
        }
    }


    // ---------------------------------------------------------------- V403: capture ledger and gap-only capture (contract 10.1)

    private static final String LEDGER_MIGRATION = "V403__policy_capture_ledger.sql";

    private void saveDoc(Connection db, String policy, int hour, String sections, String failures) throws Exception {
        String snapshot = "{\"sections\":[" + sections + "],\"objects\":{\"s1\":{\"name\":\"OBJ-SERVICE-01\"},\"s2\":{\"name\":\"OBJ-SERVICE-02\"}},"
            + "\"failures\":[" + failures + "]}";
        try (var statement = db.prepareStatement("insert into policy_snapshot values (?, ?::timestamptz, '{}'::jsonb, ?::jsonb) "
                + "on conflict (policy_id) do update set collected_at=excluded.collected_at, snapshot=excluded.snapshot "
                + "where policy_snapshot.collected_at < excluded.collected_at")) {
            statement.setString(1, policy); statement.setString(2, at(hour)); statement.setString(3, snapshot); statement.executeUpdate();
        }
    }

    private static String at(int hour) {
        return "2026-10-02T" + String.format("%02d", hour) + ":00:00Z";
    }

    private static String scalar(Connection db, String sql) throws Exception {
        try (var statement = db.createStatement(); var rows = statement.executeQuery(sql)) {
            return rows.next() ? rows.getString(1) : null;
        }
    }

    /** outcome|previous_baseline_at (UTC hour or -)|rows_written|reasons of each ledger row of one policy, oldest first. */
    private static java.util.List<String> ledger(Connection db, String policy) throws Exception {
        var out = new java.util.ArrayList<String>();
        try (var statement = db.prepareStatement("select outcome || '|' || coalesce(to_char(previous_baseline_at at time zone 'UTC', 'HH24'), '-') "
                + "|| '|' || rows_written || '|' || coalesce(array_to_string(failure_reasons, ','), '-') from policy_capture_ledger "
                + "where policy_id = ? order by capture_id")) {
            statement.setString(1, policy);
            try (var rows = statement.executeQuery()) { while (rows.next()) out.add(rows.getString(1)); }
        }
        return out;
    }

    private static String cpSection(String source, String name, String rules) {
        return "{\"source\":\"" + source + "\",\"name\":\"" + name + "\",\"rules\":[" + rules + "]}";
    }

    @Test void v403WritesOneLedgerRowPerInvocationIncludingTheSkipAndTheBaselineTime() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_capture_ledger")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", 1, "s1", true), false);
                assertEquals("1", scalar(db, "select count(*) from policy_capture_ledger"));
                assertEquals("01", scalar(db, "select to_char(collected_at at time zone 'UTC', 'HH24') from policy_rule_history_baseline "
                    + "where policy_id='policy-1'"), "the baseline time is written with the baseline");
                save(db, 2, "", true); // a failure without a reason is a real gap: skipped and ledgered
                save(db, 3, rule("r1", 2, "s2", false) + "," + rule("r2", 1, "s1", true), false);
                save(db, 4, rule("r1", 2, "s2", false) + "," + rule("r2", 1, "s1", true), false); // unchanged
                save(db, 3, rule("r1", 1, "s1", true), false); // older: refused by the upsert, so no invocation
                assertEquals(java.util.List.of("FIRST_CAPTURE|-|1|-", "SKIPPED_FAILURES|-|0|UNCLASSIFIED", "DIFFED|01|2|-", "DIFFED|03|0|-"),
                    ledger(db, "policy-1"), "the diffed capture names the baseline it was compared with; the skip left it in place");
                assertEquals("04", scalar(db, "select to_char(collected_at at time zone 'UTC', 'HH24') from policy_rule_history_baseline"));
                assertEquals("0", scalar(db, "select count(*) from policy_rule_history where collected_at = '" + at(2) + "'"));
                // the chain: each DIFFED row's previous baseline is the prior baseline-writing row's collection time
                assertEquals("0", scalar(db, "select count(*) from (select outcome, previous_baseline_at, lag(collected_at) over (order by capture_id) "
                    + "as prior from policy_capture_ledger where outcome <> 'SKIPPED_FAILURES') c where outcome = 'DIFFED' and previous_baseline_at <> prior"));
                // the application role reads the ledger but cannot write it; the trigger writes it as the schema owner
                try (var statement = db.createStatement()) {
                    assertThrows(java.sql.SQLException.class, () -> statement.executeUpdate(
                        "insert into policy_capture_ledger(policy_id, collected_at, outcome, rows_written) values ('x', now(), 'DIFFED', 0)"));
                }
            }
        }
    }

    @Test void v403CountsAmbiguousKeysAndStoresOnlyUuidKeys() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_capture_ledger_ambiguous")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                String fallback = rule("f", 3, "s1", true).replace("\"uuid\":\"f\"", "\"uuid\":\"\"");
                String rules = rule("r1", 1, "s1", true) + "," + rule("r1", 2, "s1", true) + "," + fallback + "," + fallback + "," + rule("r3", 4, "s1", true);
                save(db, 1, rules, false);
                assertEquals("FIRST_CAPTURE|0|2|{uuid:r1}", scalar(db, "select outcome || '|' || ambiguous_keys_before || '|' || ambiguous_keys_after "
                    + "|| '|' || ambiguous_uuid_keys::text from policy_capture_ledger"));
                assertEquals("1", scalar(db, "select count(*) from policy_rule_history"), "only the unique key is recorded");
                save(db, 2, rules.replace("\"number\":4,\"enabled\":true", "\"number\":4,\"enabled\":false"), false);
                assertEquals("DIFFED|2|2|1|{uuid:r1}", scalar(db, "select outcome || '|' || ambiguous_keys_before || '|' || ambiguous_keys_after "
                    + "|| '|' || rows_written || '|' || ambiguous_uuid_keys::text from policy_capture_ledger order by capture_id desc limit 1"));
                assertEquals("0", scalar(db, "select count(*) from policy_capture_ledger, unnest(ambiguous_uuid_keys) k where k not like 'uuid:%'"),
                    "a name: key carries a rule name and is never stored");
                assertFalse(scalar(db, "select string_agg(coalesce(ambiguous_uuid_keys::text, ''), ' ') from policy_capture_ledger").contains("OBJ-RULE-01"));
            }
        }
    }

    @Test void v403AdvisoryFailuresNoLongerBlockAccessRuleHistoryButARuleGapStillSkips() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_capture_ledger_gap")) {
            fixture.runFlyway();
            String natUnknown = "{\"layerRef\":\"l-nat\",\"reason\":\"VENDOR_NAME_NOT_UNIQUE\",\"layerName\":\"NAT\",\"offset\":0}";
            String nat = cpSection("CP NAT rulebase", "NAT", rule("n1", 1, "s1", true));
            try (var db = fixture.appConnection()) {
                saveDoc(db, "policy-cp", 1, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)) + "," + nat, "");
                // NAT VENDOR_NAME_NOT_UNIQUE (an explicit UNKNOWN part): the access rule change is recorded now, the missing NAT
                // rules are not recorded as removed
                saveDoc(db, "policy-cp", 2, cpSection("CP access layer", "Network", rule("r1", 1, "s1", false)), natUnknown);
                assertEquals("1", scalar(db, "select count(*) from policy_rule_history where collected_at = '" + at(2) + "'"));
                assertEquals("uuid:r1|modified", scalar(db, "select rule_key || '|' || change_type from policy_rule_history where collected_at = '" + at(2) + "'"));
                // NAT readable again: not recorded as added, because the baseline did not have it
                saveDoc(db, "policy-cp", 3, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)) + "," + nat, "");
                assertEquals("uuid:r1", scalar(db, "select string_agg(rule_key, ',') from policy_rule_history where collected_at = '" + at(3) + "'"));
                // both documents have NAT: a NAT change is recorded again
                saveDoc(db, "policy-cp", 4, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)) + ","
                    + cpSection("CP NAT rulebase", "NAT", rule("n1", 1, "s2", true)), "");
                assertEquals("uuid:n1", scalar(db, "select string_agg(rule_key, ',') from policy_rule_history where collected_at = '" + at(4) + "'"));
                // advisory: hit counters unavailable
                saveDoc(db, "policy-cp", 5, cpSection("CP access layer", "Network", rule("r1", 1, "s2", true)) + ","
                    + cpSection("CP NAT rulebase", "NAT", rule("n1", 1, "s2", true)), "{\"layerRef\":\"l-1\",\"reason\":\"POLICY_HITS_UNAVAILABLE\"}");
                assertEquals("1", scalar(db, "select count(*) from policy_rule_history where collected_at = '" + at(5) + "'"));
                // a rule-list gap (a layer still being collected) skips, as before, and is ledgered with its reason codes;
                // free text in a reason is never stored
                saveDoc(db, "policy-cp", 6, cpSection("CP access layer", "Network", rule("r1", 1, "s1", false)),
                    "{\"layerRef\":\"l-1\",\"reason\":\"COLLECTION_PENDING\",\"layerName\":\"Network\"},"
                    + "{\"layerRef\":\"l-2\",\"reason\":\"timeout talking to 192.0.2.10\"}");
                assertEquals("0", scalar(db, "select count(*) from policy_rule_history where collected_at = '" + at(6) + "'"));
                assertEquals(java.util.List.of("FIRST_CAPTURE|-|2|-", "DIFFED|01|1|NAT_PART_NOT_COMPARED,VENDOR_NAME_NOT_UNIQUE",
                        "DIFFED|02|1|NAT_PART_NOT_COMPARED", "DIFFED|03|1|-", "DIFFED|04|1|POLICY_HITS_UNAVAILABLE",
                        "SKIPPED_FAILURES|-|0|COLLECTION_PENDING,UNCLASSIFIED"),
                    ledger(db, "policy-cp"));
                assertFalse(scalar(db, "select string_agg(array_to_string(failure_reasons, ','), ' ') from policy_capture_ledger").contains("192.0.2.10"));
                assertEquals("05", scalar(db, "select to_char(collected_at at time zone 'UTC', 'HH24') from policy_rule_history_baseline where policy_id='policy-cp'"),
                    "the skipped snapshot is not the baseline");
            }
        }
    }

    @Test void v403BackfillsTheBaselineTimeOnlyFromAnEqualDocumentAndTheFirstCaptureAfterItRecordsNothing() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_capture_ledger_upgrade")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("395").load().migrate();
            try (var db = fixture.migrateConnection()) {
                // before V403: the V150 trigger. Policy A's baseline is its snapshot; policy B's last snapshot had a failure
                // (skipped), so its baseline is an older document.
                saveDoc(db, "policy-a", 1, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)), "");
                saveDoc(db, "policy-b", 1, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)), "");
                saveDoc(db, "policy-b", 2, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)),
                    "{\"layerRef\":\"l-1\",\"reason\":\"POLICY_HITS_UNAVAILABLE\"}");
                assertEquals("2", scalar(db, "select count(*) from policy_rule_history"));
            }
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                assertEquals("01", scalar(db, "select to_char(collected_at at time zone 'UTC', 'HH24') from policy_rule_history_baseline where policy_id='policy-a'"));
                assertNull(scalar(db, "select collected_at from policy_rule_history_baseline where policy_id='policy-b'"),
                    "documents differ: UNKNOWN, never the closest snapshot");
                assertEquals("0", scalar(db, "select count(*) from policy_capture_ledger"), "the migration writes no ledger row");
                // the first capture after the migration of an unchanged policy writes zero history rows
                saveDoc(db, "policy-a", 3, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)), "");
                saveDoc(db, "policy-b", 3, cpSection("CP access layer", "Network", rule("r1", 1, "s1", true)), "");
                assertEquals("2", scalar(db, "select count(*) from policy_rule_history"));
                assertEquals(java.util.List.of("DIFFED|01|0|-"), ledger(db, "policy-a"), "exact previous baseline time");
                assertEquals(java.util.List.of("DIFFED|-|0|-"), ledger(db, "policy-b"), "previous baseline time UNKNOWN");
                assertEquals("03", scalar(db, "select to_char(collected_at at time zone 'UTC', 'HH24') from policy_rule_history_baseline where policy_id='policy-b'"));
            }
            // repeatable: the file twice inside one rolled-back transaction changes nothing
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var statement = db.createStatement()) {
                    statement.execute(migration(LEDGER_MIGRATION));
                    statement.execute(migration(LEDGER_MIGRATION));
                    assertEquals("2", scalar(db, "select count(*) from policy_capture_ledger"));
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
                assertEquals("yes", scalar(db, "select case when prosecdef then 'yes' else 'no' end from pg_proc where proname = 'fn_capture_policy_rule_history'"));
                String config = scalar(db, "select array_to_string(proconfig, ';') from pg_proc where proname = 'fn_capture_policy_rule_history'");
                assertTrue(config.contains("search_path=pg_catalog, public") && config.contains("work_mem=4MB") && config.contains("hash_mem_multiplier=1"),
                    "V261 SECURITY DEFINER setup and the V132 work_mem bounds are kept: " + config);
            }
        }
    }

    // ---------------------------------------------------------------- V405: last modifier and rule context (contract 10.2 and 10.4)

    private static final String CONTEXT_MIGRATION = "V405__policy_history_last_modifier_and_context.sql";

    private static String ctxRule(String id, int position, String service, String modified, String modifier) {
        return "{\"id\":\"" + id + "\",\"uuid\":\"" + id + "\",\"name\":\"OBJ-RULE-" + id + "\",\"number\":" + position + ",\"enabled\":true,"
            + "\"source\":{\"refs\":[],\"negated\":false},\"destination\":{\"refs\":[],\"negated\":false},"
            + "\"service\":{\"refs\":[\"" + service + "\"],\"negated\":false},\"application\":{\"refs\":[],\"negated\":false},"
            + "\"action\":\"Accept\",\"log\":\"Log\",\"comment\":\"\","
            + "\"extras\":{\"layer-name\":[\"Network\"],\"last-modified\":[\"" + modified + "\"],\"last-modifier\":[\"" + modifier + "\"]}}";
    }

    private static String ctxSection(String ref, String rules) {
        return "{\"id\":\"" + ref + "\",\"source\":\"CP access layer\",\"name\":\"Network\",\"parentRuleId\":\"parent-syn-1\",\"rules\":[" + rules + "]}";
    }

    /** change_type|before_changed_on|before_changed_by|changed_on|changed_by|layer_ref|container|section_name|parent_rule_id|layer_name of one row. */
    private static String contextRow(Connection db, String where) throws Exception {
        return scalar(db, "select concat_ws('|', change_type, coalesce(before_changed_on, '-'), coalesce(before_changed_by, '-'), coalesce(changed_on, '-'), "
            + "coalesce(changed_by, '-'), coalesce(layer_ref, '-'), coalesce(container, '-'), coalesce(section_name, '-'), coalesce(parent_rule_id, '-'), "
            + "coalesce(layer_name, '-')) from policy_rule_history where " + where);
    }

    @Test void v404RecordsTheLastModifierBeforeTheChangeAndTheRuleContextOnEveryHistoryRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_modifier_context")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                // Stamps are kept exactly as the vendor gave them: an offset without a colon, a value with surrounding blanks.
                String r1v1 = ctxRule("r1", 1, "s1", "2026-10-01T08:00:00+0300", " ADMIN-A ");
                String r2v1 = ctxRule("r2", 2, "s1", "2026-10-01T09:00:00Z", "ADMIN-B");
                saveDoc(db, "policy-1", 1, ctxSection("sec-ref-1", r1v1 + "," + r2v1), "");
                assertEquals(2, count(db));
                // an added row: no before side, the context from the rule
                assertEquals("added|-|-|2026-10-01T08:00:00+0300| ADMIN-A |sec-ref-1|CP access layer|Network|parent-syn-1|Network",
                    contextRow(db, "rule_key='uuid:r1' and change_type='added'"));
                assertEquals("added|-|-|2026-10-01T09:00:00Z|ADMIN-B|sec-ref-1|CP access layer|Network|parent-syn-1|Network",
                    contextRow(db, "rule_key='uuid:r2' and change_type='added'"));

                // r1 modified (service, stamp), r2 removed; the section reference changed in the same document
                String r1v2 = ctxRule("r1", 1, "s2", "2026-10-02T01:30:00Z", "ADMIN-C");
                saveDoc(db, "policy-1", 2, ctxSection("sec-ref-2", r1v2), "");
                assertEquals(4, count(db));
                assertEquals("modified|2026-10-01T08:00:00+0300| ADMIN-A |2026-10-02T01:30:00Z|ADMIN-C|sec-ref-2|CP access layer|Network|parent-syn-1|Network",
                    contextRow(db, "rule_key='uuid:r1' and change_type='modified'"), "the before-stamp of a modified row, the context from the after side");
                assertEquals("removed|2026-10-01T09:00:00Z|ADMIN-B|-|-|sec-ref-1|CP access layer|Network|parent-syn-1|Network",
                    contextRow(db, "rule_key='uuid:r2' and change_type='removed'"), "the last modifier before removal, the context from the before side");

                // The context is outside the diffed rule document: a changed section reference alone is no change.
                saveDoc(db, "policy-1", 3, ctxSection("sec-ref-3", r1v2), "");
                assertEquals(4, count(db), "context never makes a modified row");
                assertEquals("0", scalar(db, "select count(*) from policy_rule_history where changes::text like '%sec-ref%'"), "the section reference is never part of a stored diff");

                // A rule added later records its context too.
                saveDoc(db, "policy-1", 4, ctxSection("sec-ref-3", r1v2 + "," + ctxRule("r3", 2, "s1", "2026-10-03T00:00:00Z", "ADMIN-D")), "");
                assertEquals("added|-|-|2026-10-03T00:00:00Z|ADMIN-D|sec-ref-3|CP access layer|Network|parent-syn-1|Network",
                    contextRow(db, "rule_key='uuid:r3'"));
                assertEquals("0", scalar(db, "select count(*) from policy_rule_history where change_type = 'added' and (before_changed_on is not null or before_changed_by is not null)"));
                // V403's ledger behaviour is unchanged: one row per invocation, DIFFED against the previous baseline, rows written counted.
                assertEquals(java.util.List.of("FIRST_CAPTURE|-|2|-", "DIFFED|01|2|-", "DIFFED|02|0|-", "DIFFED|03|1|-"), ledger(db, "policy-1"));
            }
        }
    }

    @Test void v404ARuleWithoutAStampOrASectionReferenceRecordsNullsNotGuesses() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_modifier_context_nulls")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", 1, "s1", true), false); // no section id, no stamps, no layer name
                save(db, 2, "", false);
                assertEquals("removed|-|-|-|-|-|Shared|Pre rules|-|-", contextRow(db, "rule_key='uuid:r1' and change_type='removed'"));
                assertEquals("added|-|-|-|-|-|Shared|Pre rules|-|-", contextRow(db, "rule_key='uuid:r1' and change_type='added'"));
            }
        }
    }

    @Test void v404TheFirstCaptureAfterTheMigrationOfAnUnchangedPolicyWritesZeroRowsAndOlderRowsStayNull() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_modifier_context_upgrade")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("403").load().migrate();
            String r1 = ctxRule("r1", 1, "s1", "2026-10-01T08:00:00Z", "ADMIN-A");
            String r2 = ctxRule("r2", 2, "s1", "2026-10-01T09:00:00Z", "ADMIN-B");
            try (var db = fixture.migrateConnection()) {
                // before V405: V403's trigger, no context columns exist
                saveDoc(db, "policy-1", 1, ctxSection("sec-ref-1", r1 + "," + r2), "");
                saveDoc(db, "policy-1", 2, ctxSection("sec-ref-1", r1), "");
                assertEquals("3", scalar(db, "select count(*) from policy_rule_history"));
            }
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                assertEquals("3", scalar(db, "select count(*) from policy_rule_history where before_changed_on is null and before_changed_by is null "
                    + "and layer_ref is null and container is null and section_name is null and parent_rule_id is null and layer_name is null"),
                    "rows written before V405 stay NULL = not recorded");
                // the first capture after the migration of an unchanged policy writes zero history rows
                saveDoc(db, "policy-1", 3, ctxSection("sec-ref-1", r1), "");
                assertEquals("3", scalar(db, "select count(*) from policy_rule_history"), "no spurious modified row from the new context columns");
                assertEquals("0", scalar(db, "select count(*) from policy_rule_history where collected_at = '" + at(3) + "'"));
                assertEquals(java.util.List.of("FIRST_CAPTURE|-|2|-", "DIFFED|01|1|-", "DIFFED|02|0|-"), ledger(db, "policy-1"), "V403's ledger behaviour is unchanged");
                // the next real change is recorded in full, the before-stamp read from the baseline written before V405
                String r1v2 = ctxRule("r1", 1, "s2", "2026-10-04T00:00:00Z", "ADMIN-C");
                saveDoc(db, "policy-1", 4, ctxSection("sec-ref-1", r1v2), "");
                assertEquals("modified|2026-10-01T08:00:00Z|ADMIN-A|2026-10-04T00:00:00Z|ADMIN-C|sec-ref-1|CP access layer|Network|parent-syn-1|Network",
                    contextRow(db, "collected_at = '" + at(4) + "'"));
            }
            // repeatable: the file twice inside one rolled-back transaction changes nothing, the V261 and V132 setup is kept
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var statement = db.createStatement()) {
                    statement.execute(migration(CONTEXT_MIGRATION));
                    statement.execute(migration(CONTEXT_MIGRATION));
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
                assertEquals("yes", scalar(db, "select case when prosecdef then 'yes' else 'no' end from pg_proc where proname = 'fn_capture_policy_rule_history'"));
                String config = scalar(db, "select array_to_string(proconfig, ';') from pg_proc where proname = 'fn_capture_policy_rule_history'");
                assertTrue(config.contains("search_path=pg_catalog, public") && config.contains("work_mem=4MB") && config.contains("hash_mem_multiplier=1"),
                    "V261 SECURITY DEFINER setup and the V132 work_mem bounds are kept: " + config);
            }
        }
    }

    private String migration(String name) throws Exception {
        try (var resource = getClass().getResourceAsStream("/db/migration/" + name)) {
            assertNotNull(resource);
            return new String(resource.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    private java.util.List<String> historyScenario(Connection db) throws Exception {
        String initial = rule("opaque-001", 1, "s1", true).replace("\"extras\":{}",
            "\"extras\":{\"time\":[\"s2\",\"s1\"],\"vpn\":[\"missing\"],"
            + "\"last-modified\":[\"synthetic-time-1\"],\"last-modifier\":[\"synthetic-editor\"]}");
        String fallback = rule("fallback", 2, "missing", true).replace("\"uuid\":\"fallback\"", "\"uuid\":\"\"");
        save(db, 1, initial + "," + fallback, false);
        save(db, 2, "", true);
        String modified = initial.replace("\"number\":1", "\"number\":3").replace("\"enabled\":true", "\"enabled\":false");
        save(db, 3, modified + "," + fallback, false);
        String countersOnly = modified.substring(0, modified.length() - 1) + ",\"hitCounts\":{\"hits\":99}}";
        save(db, 4, countersOnly + "," + fallback, false);
        // Object names and parent context are configuration history, unlike counters/editor metadata.
        try (var statement = db.createStatement()) {
            statement.executeUpdate("update policy_snapshot set collected_at='2026-10-02T05:00:00Z', "
                + "snapshot=jsonb_set(jsonb_set(snapshot, '{objects,s1,name}', '\"OBJ-RENAMED\"'), "
                + "'{sections,0,parentRuleId}', '\"synthetic-parent\"') where policy_id='policy-1'");
        }
        save(db, 6, modified + "," + modified + "," + fallback, false); // Ambiguous UUID is excluded.
        save(db, 7, modified, false); // Previous duplicate remains excluded; fallback is removed.
        save(db, 8, initial, false);
        save(db, 7, "", false); // Older publication cannot advance the baseline.
        save(db, 9, "", true);
        save(db, 10, "", false);
        var result = new java.util.ArrayList<String>();
        try (var statement = db.createStatement(); var rows = statement.executeQuery(
                "select (to_jsonb(h) - 'revision_id')::text from policy_rule_history h order by collected_at, rule_key")) {
            while (rows.next()) result.add(rows.getString(1));
        }
        return result;
    }

    @Test void boundedCaptureMatchesV122HistoryExactly() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_equivalence")) {
            fixture.runFlyway();
            String original = migration("V120__policy_rule_history.sql");
            original = original.substring(original.indexOf("CREATE FUNCTION fn_policy_history_rules("),
                original.indexOf("CREATE FUNCTION fn_policy_history_fields("))
                .replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION");
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                statement.execute(original);
                statement.execute(migration("V122__policy_history_bulk_capture.sql"));
            }
            java.util.List<String> expected;
            try (var db = fixture.appConnection()) {
                expected = historyScenario(db);
                assertFalse(expected.isEmpty());
                try (var statement = db.createStatement()) { statement.executeUpdate("delete from policy_snapshot"); }
            }
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                statement.execute(migration("V132__policy_history_bounded_memory.sql"));
            }
            try (var db = fixture.appConnection()) {
                assertEquals(expected, historyScenario(db));
            }
        }
    }

    @Test @org.junit.jupiter.api.Timeout(180)
    void synthetic16000RuleSnapshotOver27MbPreservesHistoryAndRollback() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_large")) {
            fixture.runFlyway();
            var rules = new java.util.ArrayList<String>();
            var objects = new java.util.ArrayList<String>();
            for (int i = 0; i < 16000; i++) {
                rules.add(rule("rule-" + i, i + 1, "object-" + i, true));
                objects.add("\"object-" + i + "\":{\"name\":\"OBJ-SERVICE-" + i
                    + "\",\"description\":\"" + "synthetic ".repeat(160) + "\"}");
            }
            String body = "{\"sections\":[{\"source\":\"Shared\",\"name\":\"Layer\",\"rules\":["
                + String.join(",", rules) + "]}],\"objects\":{" + String.join(",", objects) + "},\"failures\":[]}";
            assertTrue(body.getBytes(java.nio.charset.StandardCharsets.UTF_8).length >= 27_000_000);
            try (var connection = fixture.appConnection()) {
                var db = org.jooq.impl.DSL.using(connection, org.jooq.SQLDialect.POSTGRES);
                db.execute("SET statement_timeout='45s'");
                db.execute("SET work_mem='4MB'");
                var repository = new com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository(
                    new com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary(db));
                for (int revision = 1; revision <= 2; revision++) {
                    repository.save(new com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.Stored(
                        "policy-1", "2026-10-02T0" + revision + ":00:00Z", "{}", body),
                        "synthetic-actor", "policy_collect_publish");
                    assertEquals(16000, count(connection)); // Unchanged second publication adds nothing.
                }
                // A single changed rule in another full-size publication creates exactly one revision.
                String modified = body.replace("\"uuid\":\"rule-0\",\"name\":\"OBJ-RULE-01\",\"number\":1,\"enabled\":true",
                    "\"uuid\":\"rule-0\",\"name\":\"OBJ-RULE-01\",\"number\":1,\"enabled\":false");
                assertNotEquals(body, modified);
                repository.save(new com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.Stored(
                    "policy-1", "2026-10-02T03:00:00Z", "{}", modified), "synthetic-actor", "policy_collect_publish");
                assertEquals(16001, count(connection));
                assertTrue(db.fetchOne("select changes = '[{\"field\":\"enabled\",\"before\":true,\"after\":false}]'::jsonb "
                    + "from policy_rule_history where change_type='modified'").get(0, Boolean.class));
                connection.setAutoCommit(false);
                try {
                    db.execute("update policy_snapshot set snapshot='{\"sections\":[],\"objects\":{},\"failures\":[]}'::jsonb");
                    assertEquals(32001, count(connection));
                } finally {
                    connection.rollback();
                    connection.setAutoCommit(true);
                }
                assertEquals(16001, count(connection));
                assertTrue(db.fetchOne("select b.snapshot = p.snapshot from policy_rule_history_baseline b "
                    + "join policy_snapshot p using(policy_id)").get(0, Boolean.class));
                assertEquals(0, db.fetchOne("select count(*)::int from pg_class where relnamespace=pg_my_temp_schema() "
                    + "and relname like 'policy_json_%'").get(0, Integer.class));
            }
        }
    }

}
