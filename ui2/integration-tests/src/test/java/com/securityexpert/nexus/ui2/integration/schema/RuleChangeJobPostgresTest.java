package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.zip.ZipInputStream;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobApi;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** V463: a rule change job keeps its checked list; digest, ticks, settings ranges, export, masking and audit. */
class RuleChangeJobPostgresTest {

    private static final String ACTOR = "synthetic-actor";
    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    void aJobKeepsItsCheckedListAndItsDigestFollowsWhatIsSelected() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_job")) {
            storePolicy(fixture);
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var snapshots = new PolicySnapshotRepository(tx);
            var service = new RuleChangeJobService(new RuleChangeJobRepository(tx), new PolicyRuleIndexRepository(tx),
                    () -> snapshots.delivery().entrySet().stream()
                            .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().status())),
                    id -> snapshots.find(id).map(RuleChangeJobPostgresTest::parse),
                    new TopologyNamePseudonymizer(new byte[32]));
            List<String> lines = List.of("uid-web", "uid-drop", "uid-caller", "uid-off", "no-such-rule", "uid-web");

            var job = service.create(new RuleChangeJobApi.JobRequest("job-name-secret", "DISABLE", lines, null, "2026-12-01",
                    null), ACTOR);

            assertEquals("CHECKED", job.state());
            assertEquals(List.of("WILL_CHANGE", "NEEDS_A_LOOK", "NEEDS_A_LOOK", "ALREADY_DISABLED", "NOT_FOUND",
                    "DUPLICATE_LINE"), job.items().stream().map(RuleChangeJobApi.ItemView::result).toList());
            assertEquals(List.of("BLOCKING", "TRAFFIC_SINCE_LIST"), job.items().get(1).warnings());
            assertEquals(List.of("OPENS_INLINE_LAYER"), job.items().get(2).warnings());
            assertEquals(1, job.selectedRules());
            assertEquals(500, job.settings().rulesPerCommit());
            assertEquals("NOT_MEASURED_YET", job.estimate().checkPoint());

            // A ticked class only affects rules whose every warning is ticked.
            var blocking = service.tick(job.jobId(), new RuleChangeJobApi.TickRequest("BLOCKING", true), ACTOR);
            assertEquals(1, blocking.selectedRules());
            var both = service.tick(job.jobId(), new RuleChangeJobApi.TickRequest("TRAFFIC_SINCE_LIST", true), ACTOR);
            assertEquals(List.of(true, true, false, false, false, false),
                    both.items().stream().map(RuleChangeJobApi.ItemView::selected).toList());
            assertNotEquals(job.digest(), both.digest());
            assertEquals(java.util.Set.of("mgr"), snapshots.sourceIds(), "the managers a policy was collected from");
            assertEquals("manager-one", job.parts().get(0).manager(), "without a device directory the stored name stands");
            var back = service.tick(job.jobId(), new RuleChangeJobApi.TickRequest("BLOCKING", false), ACTOR);
            assertEquals(job.digest(), back.digest());

            // The digest follows the settings and the order of the list.
            var smaller = service.change(job.jobId(), request(null, settings(10)), ACTOR);
            assertNotEquals(job.digest(), smaller.digest());
            assertEquals(job.digest(), service.change(job.jobId(), request(null, settings(500)), ACTOR).digest());
            var two = service.change(job.jobId(), request(List.of("uid-web", "uid-db"), null), ACTOR);
            var swapped = service.change(job.jobId(), request(List.of("uid-db", "uid-web"), null), ACTOR);
            assertEquals(List.of(), two.tickedClasses(), "a new list starts with its risky rules left out");
            assertNotEquals(two.digest(), swapped.digest());

            var refused = assertThrows(RuntimeException.class,
                    () -> service.change(job.jobId(), request(null, settings(501)), ACTOR));
            assertEquals("SETTING_OUT_OF_RANGE", refused.getMessage());

            String sheet = text(service.export(job.jobId(), ACTOR));
            for (String word : List.of("Domain", "Policy Package", "Rule UID", "domain-one", "package-one", "uid-db")) {
                assertTrue(sheet.contains(word), word);
            }

            String masked = JSON.writeValueAsString(service.read(job.jobId(), true));
            for (String raw : List.of("job-name-secret", "allow-web", "domain-one", "package-one", "object-host",
                    "Disabled by Overwatch")) {
                assertFalse(masked.contains(raw), raw);
            }
            assertTrue(masked.contains("uid-web"));

            // A rule inside an inline layer opened from the package's own layer is changed like any rule: the run proves
            // the inline layer by the one rule that opens it (2026-12-28).
            var inner = service.create(new RuleChangeJobApi.JobRequest("synthetic-inline", "DISABLE",
                    List.of("uid-inner"), null, null, null), ACTOR);
            assertEquals("CHECKED", inner.state());
            assertEquals(1, inner.selectedRules());
            var item = inner.items().get(0);
            assertEquals(List.of("uid-inner", "WILL_CHANGE"), List.of(item.text(), item.result()));
            assertEquals(null, item.reason());

            // One level only: a rule of an inline layer opened from another inline layer is named before any approval.
            var deep = service.create(new RuleChangeJobApi.JobRequest("synthetic-nested", "DISABLE",
                    List.of("uid-deep"), null, null, null), ACTOR);
            assertEquals("DRAFT", deep.state());
            assertEquals(0, deep.selectedRules());
            var nested = deep.items().get(0);
            assertEquals(List.of("uid-deep", "OUT_OF_SCOPE", "CP_NESTED_INLINE_LAYER_RULE"),
                    List.of(nested.text(), nested.result(), nested.reason()));

            assertEquals("CANCELLED", service.cancel(job.jobId(), ACTOR).state());
            var cancelled = assertThrows(RuntimeException.class,
                    () -> service.change(job.jobId(), request(null, settings(5)), ACTOR));
            assertEquals("JOB_CANCELLED", cancelled.getMessage());

            try (var db = fixture.migrateConnection()) {
                for (String action : List.of("rule_change_job_create", "rule_change_job_update", "rule_change_job_tick",
                        "rule_change_job_cancel", "rule_change_job_export")) {
                    assertTrue(Ui2Rows.count(db, "select count(*) from audit_log where action_id = '" + action + "'") >= 1,
                            action);
                }
                assertEquals(0L, Ui2Rows.count(db, "select count(*) from audit_log where after_state::text like "
                        + "'%job-name-secret%'"), "the job name never reaches the audit log");
            }
        }
    }

    /** PO 2026-12-28: a large list is not refused. The technical ceiling goes through the search and the chunked inserts. */
    @Test
    void aListAtTheCeilingIsStoredAndReadWhole() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_job_large")) {
            storePolicy(fixture);
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var snapshots = new PolicySnapshotRepository(tx);
            var service = new RuleChangeJobService(new RuleChangeJobRepository(tx), new PolicyRuleIndexRepository(tx),
                    () -> snapshots.delivery().entrySet().stream()
                            .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().status())),
                    id -> snapshots.find(id).map(RuleChangeJobPostgresTest::parse),
                    new TopologyNamePseudonymizer(new byte[32]));
            List<String> lines = java.util.stream.IntStream.range(0, 50_000)
                    .mapToObj(n -> n == 49_999 ? "uid-web" : "no-such-rule-" + n).toList();

            var job = service.create(new RuleChangeJobApi.JobRequest("synthetic-large", "DISABLE", lines, null, null,
                    null), ACTOR);

            assertEquals(50_000, job.lineCount());
            assertEquals(50_000, job.items().size());
            assertEquals("uid-web", job.items().get(49_999).text());
            assertEquals(1, job.selectedRules());
            assertEquals(50_000, service.tick(job.jobId(), new RuleChangeJobApi.TickRequest("BLOCKING", true), ACTOR)
                    .items().size(), "the list is written again over itself");
        }
    }

    private static RuleChangeJobApi.SettingsRequest settings(int rulesPerCommit) {
        return new RuleChangeJobApi.SettingsRequest(null, rulesPerCommit, null, null, null, null, null);
    }

    private static RuleChangeJobApi.JobRequest request(List<String> lines, RuleChangeJobApi.SettingsRequest settings) {
        return new RuleChangeJobApi.JobRequest(null, null, lines, null, null, settings);
    }

    static PolicySnapshot parse(String json) {
        try {
            return JSON.readValue(json, PolicySnapshot.class);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String text(byte[] workbook) throws IOException {
        var out = new StringBuilder();
        try (var zip = new ZipInputStream(new ByteArrayInputStream(workbook))) {
            while (zip.getNextEntry() != null) out.append(new String(zip.readAllBytes(), StandardCharsets.UTF_8));
        }
        return out.toString();
    }

    /**
     * One Check Point package: two allow rules, a blocking rule with recent traffic, an inline-layer caller with one rule
     * and a caller of a second, nested inline layer inside, a disabled rule.
     */
    static void storePolicy(Ui2PostgresFixture fixture) throws Exception {
        String metadata = "{\"id\":\"cp-1\",\"sourceId\":\"mgr\",\"sourceName\":\"manager-one\",\"vendor\":\"CP\","
                + "\"containerId\":\"d1\",\"containerName\":\"domain-one\",\"name\":\"package-one\","
                + "\"collectedAt\":\"2026-12-26T06:00:00Z\",\"targets\":[]}";
        String rules = String.join(",", rule("uid-web", "allow-web", true, "Accept", "{}", "null"),
                rule("uid-drop", "block-telnet", true, "Drop", "{}",
                        "{\"hits\":4,\"lastHit\":\"2026-12-20T10:00:00Z\",\"firewalls\":[]}"),
                rule("uid-caller", "to-inline", true, "Inner Layer", "{\"inline-layer\":[\"inner\"]}", "null"),
                rule("uid-off", "old-rule", false, "Accept", "{}", "null"),
                rule("uid-db", "allow-db", true, "Accept", "{}", "null"));
        String snapshot = "{\"metadata\":" + metadata + ",\"sections\":[{\"id\":\"s1\",\"name\":\"Network\","
                + "\"source\":\"CP access layer\",\"rules\":[" + rules + "]},{\"id\":\"s2\",\"name\":\"Inner\","
                + "\"source\":\"CP access layer\",\"parentRuleId\":\"uid-caller\",\"rules\":["
                + rule("uid-inner", "inner-web", true, "Accept", "{}", "null") + ","
                + rule("uid-inner-caller", "to-deeper", true, "Inner Layer", "{\"inline-layer\":[\"deeper\"]}", "null")
                + "]},{\"id\":\"s3\",\"name\":\"Deeper\",\"source\":\"CP access layer\","
                + "\"parentRuleId\":\"uid-inner-caller\",\"rules\":["
                + rule("uid-deep", "deep-web", true, "Accept", "{}", "null") + "]}],\"objects\":{"
                + object("o1", "object-host", "host", "RESOLVED") + ","
                + object("o2", "Policy Targets", "unresolved", "UNSUPPORTED") + ","
                + object("o3", "ANY", "any", "RESOLVED") + "},\"failures\":[]}";
        try (var db = fixture.migrateConnection(); var statement = db.prepareStatement(
                "insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values "
                        + "('cp-1', '2026-12-26T06:00:00Z'::timestamptz, ?::jsonb, ?::jsonb)")) {
            statement.setString(1, metadata);
            statement.setString(2, snapshot);
            statement.executeUpdate();
        }
    }

    private static String object(String id, String name, String type, String status) {
        return "\"" + id + "\":{\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"type\":\"" + type
                + "\",\"members\":[],\"values\":[],\"status\":\"" + status + "\"}";
    }

    private static String rule(String uid, String name, boolean enabled, String action, String extras, String hits) {
        // Track, install-on and time as the collector keeps them: without them a rule cannot be compared.
        String placed = "\"track-accounting\":[\"false\"],\"track-alert\":[\"none\"],\"track-per-connection\":[\"true\"],"
                + "\"track-per-session\":[\"false\"],\"install-on\":[\"o2\"],\"time\":[\"o3\"]";
        String all = "{}".equals(extras) ? "{" + placed + "}" : "{" + placed + "," + extras.substring(1);
        String cell = "{\"refs\":[\"o1\"],\"negated\":false}";
        return "{\"id\":\"" + uid + "\",\"uuid\":\"" + uid + "\",\"number\":1,\"name\":\"" + name + "\",\"enabled\":" + enabled
                + ",\"source\":" + cell + ",\"destination\":" + cell + ",\"service\":" + cell + ",\"application\":" + cell
                + ",\"action\":\"" + action + "\",\"log\":\"Log\",\"comment\":\"\",\"extras\":" + all + ",\"hitCounts\":" + hits
                + "}";
    }
}
