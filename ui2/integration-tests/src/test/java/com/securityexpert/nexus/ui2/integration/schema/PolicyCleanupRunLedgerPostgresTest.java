package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.JooqPolicyCleanupRunRepository;
import com.securityexpert.nexus.ui2.persistence.policy.JooqPolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.Run;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.RunRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.StepRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.HeaderRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ObservedItem;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalFixtures;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService;

/**
 * The cleanup run ledger of V413 (POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md sections 3 and 16 step 7) on
 * PostgreSQL 16: the migration applies twice; a run and its step chain go through the real repository; one approval per stage;
 * steps are append-only, a closed run is write-once, nothing is deleted; the audit row holds no actor in clear; the three
 * cleanup settings round-trip. Synthetic values only.
 */
class PolicyCleanupRunLedgerPostgresTest {
    private static final String ACTOR = "actor-cleanup-secret-fp";
    private static final Instant AT = Instant.parse("2026-12-08T09:00:00Z");
    private static final String DIGEST = "0123456789abcdef".repeat(4);

    private static RunRow header(String runId, String flow, int threshold) {
        return new RunRow(runId, UUID.randomUUID().toString(), flow, PolicyProposalFixtures.POLICY_ID, "source-1", "container-1",
                "CP", threshold, 7, AT, true, DIGEST, null, PolicyCleanupRunRepository.OPEN, null, ACTOR, AT, AT, null, null);
    }

    private static StepRow step(String runId, String kind, Integer stage, String proposalId, String sha) {
        return new StepRow(UUID.randomUUID().toString(), runId, 0, kind, stage, proposalId, sha == null ? null : UUID.randomUUID().toString(), sha,
                sha == null ? null : AT, sha == null ? null : AT.plusSeconds(3600), null, "{\"candidates\":1}", ACTOR, AT);
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_cleanup_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V413__policy_cleanup_run.sql"));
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

    @Test
    void aRunAndItsChainGoThroughTheRealRepositoryAndTheGuardsHold() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_cleanup_ledger")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repo = new JooqPolicyCleanupRunRepository(tx);
            var proposals = new PolicyProposalService(new JooqPolicyProposalRepository(tx),
                    id -> Optional.of(PolicyProposalFixtures.snapshot()), Clock.fixed(AT, ZoneOffset.UTC));
            var approved = proposals.proposeAndApprove(ACTOR, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
            assertTrue(approved.isOk(), () -> String.valueOf(approved.refusal()));
            String proposalId = (String) approved.body().get("proposalId");

            String runId = UUID.randomUUID().toString();
            Run created = repo.create(ACTOR, header(runId, "UNUSED", 90),
                    List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, null)));
            assertEquals(1, created.steps().size());
            assertEquals(List.of(), repo.awaitingRunIds());

            Run staged = repo.append(ACTOR, runId, List.of(step(runId, PolicyCleanupRunRepository.KIND_ACTION, 1, proposalId, null)),
                    PolicyCleanupRunRepository.STAGE_APPROVED, null, AT).orElseThrow();
            assertEquals(List.of(1, 2), staged.steps().stream().map(StepRow::seq).toList());
            assertEquals(List.of(runId), repo.awaitingRunIds());
            assertEquals(runId, repo.findByProposal(proposalId).orElseThrow().header().runId());
            assertEquals(1, repo.list(PolicyProposalFixtures.POLICY_ID).size());
            assertTrue(repo.append(ACTOR, runId, List.of(step(runId, PolicyCleanupRunRepository.KIND_ACTION, 1, proposalId, null)),
                    null, null, AT).isEmpty(), "one approval per stage");
            assertTrue(repo.append(ACTOR, runId, List.of(step(runId, PolicyCleanupRunRepository.KIND_REPORT, 1, proposalId, DIGEST)),
                    null, null, AT).isPresent());

            Run closed = repo.append(ACTOR, runId, List.of(step(runId, PolicyCleanupRunRepository.KIND_CLOSE, null, null, null)),
                    PolicyCleanupRunRepository.CLOSED_PARTIAL, "closed before every change was seen", AT).orElseThrow();
            assertEquals(PolicyCleanupRunRepository.CLOSED_PARTIAL, closed.header().state());
            assertEquals(ACTOR, closed.header().closedBy());
            assertTrue(repo.append(ACTOR, runId, List.of(step(runId, PolicyCleanupRunRepository.KIND_OBSERVATION, 1, proposalId, null)),
                    null, null, AT).isEmpty(), "a closed run takes no more steps");
            assertTrue(repo.append(ACTOR, runId,
                    List.of(step(runId, PolicyCleanupRunRepository.KIND_FINAL_REPORT, 1, proposalId, DIGEST)), null, null, AT)
                    .isPresent(), "the final report is added after closing");

            // An unused run below the 90-day floor is refused by the table itself.
            String low = UUID.randomUUID().toString();
            assertThrows(RuntimeException.class, () -> repo.create(ACTOR, header(low, "UNUSED", 30),
                    List.of(step(low, PolicyCleanupRunRepository.KIND_SCOPE, null, null, null))));

            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                for (String sql : List.of("delete from policy_cleanup_run_step", "update policy_cleanup_run_step set actor = 'x'",
                        "delete from policy_cleanup_run", "update policy_cleanup_run set state = 'OPEN'",
                        "update policy_cleanup_run set threshold_days = 365")) {
                    assertThrows(SQLException.class, () -> st.execute(sql), sql);
                }
                try (ResultSet rs = st.executeQuery(
                        // The row snapshots only: the actor_fingerprint column of audit_log itself names the actor by design.
                        "select coalesce(string_agg(coalesce(before_state::text, '') || coalesce(after_state::text, ''), ' '), '') "
                                + "from audit_log where table_name = 'policy_cleanup_run'")) {
                    rs.next();
                    String audit = rs.getString(1);
                    assertFalse(audit.isEmpty(), "the header writes are audited");
                    assertFalse(audit.contains(ACTOR), "no actor in clear");
                    assertFalse(audit.contains("closed before every change"), "no free text in clear");
                }
            }
        }
    }

    @Test
    void theTimedAndShadowedFlowsAreStored() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_cleanup_flows")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repo = new JooqPolicyCleanupRunRepository(tx);
            for (String flow : List.of("TIMED", "SHADOWED")) {
                String runId = UUID.randomUUID().toString();
                Run created = repo.create(ACTOR, header(runId, flow, 14),
                        List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, null)));
                assertEquals(flow, created.header().flow());
            }
            String unknown = UUID.randomUUID().toString();
            assertThrows(RuntimeException.class, () -> repo.create(ACTOR, header(unknown, "OTHER", 14),
                    List.of(step(unknown, PolicyCleanupRunRepository.KIND_SCOPE, null, null, null))));
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory()
                            .resolve("V414__policy_cleanup_run_timed_shadowed_flows.sql"));
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    @Test
    void theConsolidationFlowIsStoredAndItsMigrationRepeats() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_cleanup_consolidation")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repo = new JooqPolicyCleanupRunRepository(tx);
            String runId = UUID.randomUUID().toString();
            Run created = repo.create(ACTOR, header(runId, "CONSOLIDATION", 1),
                    List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, null)));
            assertEquals("CONSOLIDATION", created.header().flow());
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory()
                            .resolve("V415__policy_cleanup_run_consolidation_flow.sql"));
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    @Test
    void theObjectFlowsAndObjectDecisionsAreStoredAndTheMigrationRepeats() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_cleanup_objects")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repo = new JooqPolicyCleanupRunRepository(tx);
            for (String flow : List.of("UNUSED_OBJECTS", "DUPLICATE_OBJECTS")) {
                String runId = UUID.randomUUID().toString();
                Run created = repo.create(ACTOR, header(runId, flow, 1),
                        List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, null)));
                assertEquals(flow, created.header().flow());
            }

            var ledger = new JooqPolicyProposalRepository(tx);
            String proposalId = UUID.randomUUID().toString();
            ItemRow replace = objectItem(proposalId, 1, "CONSOLIDATE_OBJECT", "object:canonical");
            ItemRow remove = objectItem(proposalId, 2, "REMOVE_OBJECT", null);
            var approved = ledger.createApproved(ACTOR, objectHeader(proposalId), List.of(replace, remove), p -> DIGEST, AT);
            assertEquals(PolicyProposalRepository.APPROVED, approved.header().state());
            var observed = ledger.recordObservation(ACTOR, proposalId, PolicyProposalRepository.OBSERVED_PARTIAL,
                    List.of(new ObservedItem(replace.itemId(), PolicyProposalRepository.REPLACE_OBSERVED, AT.plusSeconds(60)),
                            new ObservedItem(remove.itemId(), PolicyProposalRepository.ITEM_PENDING, null)),
                    AT.plusSeconds(60), AT.plusSeconds(60)).orElseThrow();
            assertEquals(PolicyProposalRepository.REPLACE_OBSERVED, observed.items().get(0).itemObservation());

            // A replacement without its canonical object is refused by the table itself.
            String other = UUID.randomUUID().toString();
            assertThrows(RuntimeException.class, () -> ledger.createApproved(ACTOR, objectHeader(other),
                    List.of(objectItem(other, 1, "CONSOLIDATE_OBJECT", null)), p -> DIGEST, AT));

            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory()
                            .resolve("V416__policy_cleanup_run_object_flows.sql"));
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    @Test
    void theLogFlowsAndMemberDecisionsAreStoredAndTheMigrationRepeats() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_cleanup_logs")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repo = new JooqPolicyCleanupRunRepository(tx);
            for (String flow : List.of("LOG_FINDINGS", "NARROWING")) {
                String runId = UUID.randomUUID().toString();
                Run created = repo.create(ACTOR, header(runId, flow, 1),
                        List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, null)));
                assertEquals(flow, created.header().flow());
            }

            var ledger = new JooqPolicyProposalRepository(tx);
            String proposalId = UUID.randomUUID().toString();
            var approved = ledger.createApproved(ACTOR, objectHeader(proposalId),
                    List.of(broadItem(proposalId, 1, "I13", "REMOVE_MEMBER"), broadItem(proposalId, 2, "I14", "NARROW_RULE")),
                    p -> DIGEST, AT);
            assertEquals(PolicyProposalRepository.APPROVED, approved.header().state());

            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory()
                            .resolve("V417__policy_cleanup_run_log_flows.sql"));
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    private static ItemRow broadItem(String proposalId, int order, String insightType, String option) {
        return new ItemRow(UUID.randomUUID().toString(), proposalId, order, "rule:synthetic-" + order, "synthetic-" + order, "",
                false, order, "OBJ-RULE-0" + order, "", 1, DIGEST, DIGEST, false, "broad", insightType, "SUPPORTED",
                List.of("CLEANUP_LOG_FINDINGS"), option, null, null, null, "BEHAVIOUR_MAY_CHANGE", List.of(), null,
                PolicyProposalRepository.ITEM_PENDING, null);
    }

    private static HeaderRow objectHeader(String proposalId) {
        return new HeaderRow(proposalId, UUID.randomUUID().toString(), "object-scope-1", "source-1", "container-1", "CP",
                "Synthetic object cleanup", null, null, AT, true, DIGEST, null, false, "NOT_PROVEN", PolicyProposalRepository.DRAFT,
                PolicyProposalRepository.NOT_APPLICABLE, null, ACTOR, AT, null, null, null, null, null, null, null, null, null, null);
    }

    private static ItemRow objectItem(String proposalId, int order, String option, String targetKey) {
        return new ItemRow(UUID.randomUUID().toString(), proposalId, order, "object:synthetic-" + order, "synthetic-" + order, "",
                false, order, "FW-TANGO-0" + order, "", 1, DIGEST, DIGEST, false, "objects",
                "REMOVE_OBJECT".equals(option) ? "I11" : "I12", "PROVEN", List.of("UNUSED_OBJECTS"), option, targetKey,
                targetKey == null ? null : DIGEST, null, "NO_BEHAVIOUR_CHANGE", List.of(), null,
                PolicyProposalRepository.ITEM_PENDING, null);
    }

    @Test
    void theCleanupSettingsRoundTripAndDefault() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_cleanup_settings")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repo = new PolicyScheduleSettingsRepository(tx);
            repo.write(ACTOR, 14, 180, 24, 7, 200,
                    new PolicyScheduleSettingsRepository.CleanupValues(14, false, 365));
            var stored = repo.read();
            assertEquals(14, stored.cleanup().waitDays());
            assertEquals(false, stored.cleanup().disabledEnabled());
            assertEquals(365, stored.cleanup().disabledDays());
            repo.write(ACTOR, 30, 180, 24, 7, 200);
            assertEquals(365, repo.read().cleanup().disabledDays(), "an unnamed cleanup setting is left as it is");
        }
    }
}
