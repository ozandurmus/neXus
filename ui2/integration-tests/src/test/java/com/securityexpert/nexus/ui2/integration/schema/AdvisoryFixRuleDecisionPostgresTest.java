package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredFixRuleDecision;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredJumboStatement;
import com.securityexpert.nexus.ui2.persistence.advisory.JooqAdvisoryRepository;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.JumboFix;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.ProductRule;
import com.securityexpert.nexus.ui2.service.advisorystore.FixRuleProposals;

/**
 * The decision table of a proposed Check Point fix rule (V281, contract A.9) on PostgreSQL: insert-only (a guard refuses UPDATE
 * and DELETE), the latest decision whose take and line hash equal the stored proposal wins, a changed line or take makes the
 * proposal pending again and the old row stays as history, every insert is audited with the note and the actor redacted, and
 * the migration runs twice inside one rolled-back transaction. Synthetic values only.
 */
class AdvisoryFixRuleDecisionPostgresTest {

    private static final String ADVISORY = "checkpoint:CVE-2026-90002";
    private static final String GATEWAY = "checkpoint:gaia-gateway";
    private static final String LINE = "UPDATE: A component was updated to fix CVE-2026-90002.";

    private static StoredFixRuleDecision decision(String id, String hash, int take, String verdict, String note) {
        return new StoredFixRuleDecision(id, 0, ADVISORY, GATEWAY, "R81.20", take, hash, verdict, "a1b2c3d4e5f6", note, Instant.now());
    }

    private static StoredJumboStatement statement(int take, String evidence) {
        return new StoredJumboStatement("R81.20", take, "CVE-2026-90002", "FIX", "Gaia OS", null, evidence,
                "https://sc1.checkpoint.com/documents/Jumbo_HFA/R81.20/Jumbo/Jumbo_Maintrain/R81.20/All_Resolved_Issues.html", "0".repeat(64));
    }

    private static Map<String, List<ProductRule>> rules(int take) {
        return Map.of(GATEWAY, List.of(new ProductRule(GATEWAY, "R81.20",
                List.of(new JumboFix("R81.20 Jumbo Take " + take, false, "FIX_RULE_UNCONFIRMED")), null)));
    }

    private static FixRuleProposals.State state(List<StoredFixRuleDecision> decisions, List<StoredJumboStatement> statements, int take) {
        return FixRuleProposals.of(ADVISORY, List.of("CVE-2026-90002"), rules(take), new FixRuleProposals.Context(statements, decisions))
                .getFirst().state();
    }

    @Test
    void decisionsAreInsertOnlyLatestWinsAndBoundToTheTakeAndTheLine() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("fix_rule_decision")) {
            fixture.runFlyway();
            var repository = new JooqAdvisoryRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String hash = FixRuleProposals.lineSha256(List.of(LINE));
            String otherHash = FixRuleProposals.lineSha256(List.of("UPDATE: A bundled component was updated to fix CVE-2026-90002."));
            assertEquals(List.of(), repository.fixRuleDecisions());

            repository.insertFixRuleDecision(decision("d-0001-aaaa", hash, 166, "CONFIRMED", "Checked against the vendor line"));
            repository.insertFixRuleDecision(decision("d-0002-aaaa", hash, 166, "REJECTED", null));
            repository.insertFixRuleDecision(decision("d-0003-aaaa", otherHash, 166, "CONFIRMED", null));
            repository.insertFixRuleDecision(decision("d-0004-aaaa", hash, 170, "CONFIRMED", null));
            var stored = repository.fixRuleDecisions();
            assertEquals(List.of("d-0001-aaaa", "d-0002-aaaa", "d-0003-aaaa", "d-0004-aaaa"), stored.stream().map(StoredFixRuleDecision::decisionId).toList(),
                    "oldest first, history included");
            assertTrue(stored.get(0).decisionSeq() < stored.get(1).decisionSeq() && stored.get(1).decisionSeq() < stored.get(3).decisionSeq());
            assertEquals("Checked against the vendor line", stored.get(0).note());

            // the line as stored now is LINE: the latest decision for take 166 and that line is the REJECTED one
            assertEquals(FixRuleProposals.State.REJECTED, state(stored, List.of(statement(166, LINE)), 166));
            // the vendor line changed to the other wording: only the decision given for that wording applies
            assertEquals(FixRuleProposals.State.CONFIRMED,
                    state(stored, List.of(statement(166, "UPDATE: A bundled component was updated to fix CVE-2026-90002.")), 166));
            // a line nobody decided on, or no stored line at all: pending again
            assertEquals(FixRuleProposals.State.PENDING, state(stored, List.of(statement(166, "UPDATE: Something else for CVE-2026-90002.")), 166));
            assertEquals(FixRuleProposals.State.PENDING, state(stored, List.of(), 166));
            // the take changed to one with another decision on the same hash: decided only for the take it names
            assertEquals(FixRuleProposals.State.CONFIRMED, state(stored, List.of(statement(170, LINE)), 170));
            assertEquals(FixRuleProposals.State.PENDING, state(stored, List.of(statement(175, LINE)), 175));

            // insert-only: the guard refuses an update and a delete, whoever asks
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                var update = assertThrows(SQLException.class, () -> st.execute("update advisory_fix_rule_decision set decision = 'CONFIRMED' where decision_id = 'd-0002-aaaa'"));
                assertTrue(update.getMessage().contains("FIX_RULE_DECISION_IMMUTABLE"), update.getMessage());
                var delete = assertThrows(SQLException.class, () -> st.execute("delete from advisory_fix_rule_decision"));
                assertTrue(delete.getMessage().contains("FIX_RULE_DECISION_IMMUTABLE"), delete.getMessage());
            }
            try (var db = fixture.appDataSource().getConnection(); var st = db.createStatement()) {
                assertThrows(SQLException.class, () -> st.execute("delete from advisory_fix_rule_decision"), "ui2_app holds no DELETE privilege");
                assertThrows(SQLException.class, () -> st.execute("update advisory_fix_rule_decision set note = null"), "ui2_app holds no UPDATE privilege");
            }
            assertEquals(4, repository.fixRuleDecisions().size());
        }
    }

    @Test
    void everyInsertIsAuditedWithTheNoteAndTheActorRedactedAndTheTableRefusesOutOfRangeValues() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("fix_rule_decision_audit")) {
            fixture.runFlyway();
            var repository = new JooqAdvisoryRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String hash = FixRuleProposals.lineSha256(List.of(LINE));
            repository.insertFixRuleDecision(decision("d-0001-aaaa", hash, 166, "CONFIRMED", "private operator remark"));
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select after_state::text from audit_log where table_name = 'advisory_fix_rule_decision' "
                            + "and operation = 'INSERT' and action_id = 'advisory_fix_rule_decide'")) {
                assertTrue(rs.next(), "the decision is audited under the route's action id");
                String after = rs.getString(1);
                assertFalse(after.contains("private operator remark"), "operator free text never reaches the audit log in clear");
                assertFalse(after.contains("a1b2c3d4e5f6"), "the actor is redacted in the audit log");
                assertTrue(after.contains(hash), "the line hash, take and decision are audited in full");
                assertTrue(after.contains("CONFIRMED"));
                assertFalse(rs.next());
            }
            // bad closed values never reach the table
            assertThrows(RuntimeException.class, () -> repository.insertFixRuleDecision(decision("d-0002-aaaa", hash, 166, "MAYBE", null)));
            assertThrows(RuntimeException.class, () -> repository.insertFixRuleDecision(decision("d-0003-aaaa", "ABC", 166, "CONFIRMED", null)));
            assertThrows(RuntimeException.class, () -> repository.insertFixRuleDecision(decision("d-0004-aaaa", hash, 0, "CONFIRMED", null)));
            assertThrows(RuntimeException.class, () -> repository.insertFixRuleDecision(decision("d-0005-aaaa", hash, 166, "CONFIRMED", "x".repeat(501))));
            assertEquals(1, repository.fixRuleDecisions().size());
        }
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("fix_rule_decision_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V281__advisory_fix_rule_decision.sql"));
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }
}
