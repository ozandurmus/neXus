package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleActivityRepository;

/** The comment and UID search over the stored snapshots, with the runtime account. */
class PolicyRuleActivityPostgresTest {

    private static final String WORD = "daraltilmis";

    @Test
    void commentsAreSearchedWithTurkishLettersFoldedAndPlainWildcards() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_activity")) {
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                // The history triggers expect well formed documents; the search must not depend on that.
                statement.execute("alter table policy_snapshot disable trigger user");
                store(db, "cp-1", "CP", section(
                        rule("uid-1", 1, "\"ISIK Şube erişimi\"", "false", "{\"hits\":0}"),
                        rule("uid-2", 2, "\"ışık şube 100% a_b c\\\\d\"", "true",
                                "{\"hits\":7,\"lastHit\":\"2026-12-20T10:00:00Z\"}"),
                        rule("uid-3", 3, "\"IŞIK ŞUBE DARALTILMIŞ\"", "true", "null"),
                        rule("uid-4", 4, "null", "true", "null"),
                        "{\"id\":\"uid-5\",\"number\":5}",
                        rule("uid-6", 6, "42", "true", "null"),
                        rule("uid-7", 7, "{\"text\":\"isik sube\"}", "true", "null"),
                        "\"isik sube\"",
                        "{\"id\":\"uid-8\",\"number\":\"8\",\"enabled\":\"yes\",\"comment\":\"isik sube odd\","
                                + "\"hitCounts\":{\"hits\":\"3\"}}"));
                store(db, "pan-1", "PAN", section(rule("uid-p", 1, "\"İşık Sube\"", "true", "\"odd\"")));
                store(db, "asa-1", "ASA", section(rule("uid-a", 1, "\"isik sube\"", "true", "null")));
                store(db, "odd-1", "CP", "{\"name\":\"isik sube\"}");
                store(db, "odd-2", "CP", "[\"isik sube\",{\"name\":\"S\",\"rules\":\"isik sube\"}]");
            }
            var repository = new PolicyRuleActivityRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));

            var found = repository.search("IşIk ŞUBE", WORD, 100);
            assertEquals(List.of("uid-1", "uid-2", "uid-8", "uid-p"),
                    found.rules().stream().map(PolicyRuleActivityRepository.Rule::ruleId).toList());
            assertEquals(1, found.excluded());
            assertEquals(4, found.total());
            assertEquals(List.of("cp-1", "pan-1"),
                    found.policies().stream().map(PolicyRuleActivityRepository.Policy::policyId).toList());
            var policy = found.policies().get(0);
            assertEquals("domain-one", policy.containerName());
            assertEquals("2026-12-26T06:00:00Z", policy.collectedAt());

            var disabled = found.rules().get(0);
            assertEquals(Boolean.FALSE, disabled.enabled());
            assertEquals(0L, disabled.hits());
            assertNull(disabled.lastHit());
            assertEquals("S", disabled.section());
            assertEquals("2026-12-20T10:00:00Z", found.rules().get(1).lastHit());
            var odd = found.rules().get(2);
            assertNull(odd.number());
            assertNull(odd.enabled());
            assertNull(odd.hits());
            assertNull(found.rules().get(3).hits());

            for (String plain : new String[] {"100%", "a_b", "c\\d"}) {
                assertEquals(1, repository.search(plain, WORD, 100).total(), plain);
            }
            assertEquals(0, repository.search("e%s", WORD, 100).total());
            assertEquals(0, repository.search("s_be", WORD, 100).total());

            var narrowed = repository.search("daraltılmış", WORD, 100);
            assertEquals(1, narrowed.excluded());
            assertEquals(0, narrowed.total());
            assertEquals(List.of(), narrowed.rules());
            assertEquals(List.of(), narrowed.policies());

            // Over the limit the enabled rules stay (uid-2, uid-p), then the unknown one (uid-8), the disabled one last.
            var capped = repository.search("isik", WORD, 2);
            assertEquals(List.of("uid-2", "uid-p"),
                    capped.rules().stream().map(PolicyRuleActivityRepository.Rule::ruleId).toList());
            assertEquals(List.of("uid-2", "uid-8", "uid-p"), repository.search("isik", WORD, 3).rules().stream()
                    .map(PolicyRuleActivityRepository.Rule::ruleId).toList());
            assertEquals(4, capped.total());
            assertEquals(1, capped.excluded());
        }
    }

    @Test
    void aUidOrItsStartFindsTheRuleInEveryPolicy() throws Exception {
        String uid = "aaaaaaaa-2222-4333-8444-555555555555", narrowed = "bbbbbbbb-2222-4333-8444-555555555555";
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_activity_uid")) {
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                statement.execute("alter table policy_snapshot disable trigger user");
                store(db, "cp-1", "CP", section(
                        rule(uid, 1, "null", "false", "null"),
                        rule(narrowed, 2, "\"daraltilmis\"", "true", "null"),
                        rule("uid-3", 3, "\"replaces " + uid + "\"", "true", "null"),
                        rule("uid-4", 4, "\"ticket 11111111\"", "true", "null"),
                        "{\"id\":\"r5\",\"uuid\":12345678,\"comment\":42}"));
                store(db, "pan-1", "PAN", section(rule(uid, 1, "42", "true", "null")));
                store(db, "asa-1", "ASA", section(rule(uid, 1, "null", "true", "null")));
            }
            var repository = new PolicyRuleActivityRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));

            // The full UID in upper case: both policies, and the rule whose comment holds it; no other vendor.
            var full = repository.search(uid.toUpperCase(Locale.ROOT), WORD, 100);
            assertEquals(List.of(uid, "uid-3", uid),
                    full.rules().stream().map(PolicyRuleActivityRepository.Rule::ruleId).toList());
            assertEquals(3, full.total());
            assertEquals(0, full.excluded());
            assertNull(full.rules().get(0).comment());
            assertNull(full.rules().get(2).comment());
            assertEquals(List.of("cp-1", "pan-1"),
                    full.policies().stream().map(PolicyRuleActivityRepository.Policy::policyId).toList());

            assertEquals(3, repository.search("aaaaaaaa-", WORD, 100).total());
            // Over the limit the rules found by UID stay, also a disabled one.
            assertEquals(List.of(uid, uid), repository.search("aaaaaaaa-", WORD, 2).rules().stream()
                    .map(PolicyRuleActivityRepository.Rule::ruleId).toList());
            // Without the dash it is comment text only.
            assertEquals(List.of("uid-3"), repository.search("aaaaaaaa", WORD, 100).rules().stream()
                    .map(PolicyRuleActivityRepository.Rule::ruleId).toList());
            assertEquals(0, repository.search("bbbbbbbb", WORD, 100).total());

            var asked = repository.search("bbbbbbbb-2222", WORD, 100);
            assertEquals(List.of(narrowed), asked.rules().stream().map(PolicyRuleActivityRepository.Rule::ruleId).toList());
            assertEquals(1, asked.total());
            assertEquals(0, asked.excluded());
        }
    }

    private static String rule(String uid, int number, String comment, String enabled, String hitCounts) {
        return "{\"id\":\"" + uid + "\",\"uuid\":\"" + uid + "\",\"number\":" + number + ",\"name\":\"rule-" + number
                + "\",\"enabled\":" + enabled + ",\"action\":\"Accept\",\"comment\":" + comment + ",\"hitCounts\":"
                + hitCounts + "}";
    }

    private static String section(String... rules) {
        return "[{\"name\":\"S\",\"source\":\"CP access layer\",\"rules\":[" + String.join(",", rules) + "]}]";
    }

    private static void store(Connection db, String id, String vendor, String sections) throws SQLException {
        try (var statement = db.prepareStatement("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) "
                + "values (?, '2026-12-26T06:00:00Z'::timestamptz, ?::jsonb, ?::jsonb)")) {
            statement.setString(1, id);
            statement.setString(2, "{\"id\":\"" + id + "\",\"vendor\":\"" + vendor
                    + "\",\"containerName\":\"domain-one\",\"name\":\"" + id + "\"}");
            statement.setString(3, "{\"sections\":" + sections + ",\"objects\":{},\"failures\":[]}");
            statement.executeUpdate();
        }
    }
}
