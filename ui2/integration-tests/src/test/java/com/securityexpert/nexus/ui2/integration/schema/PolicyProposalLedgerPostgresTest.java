package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.JooqPolicyProposalRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalFixtures;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;

/**
 * The proposal ledger of V344 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4, lane R-4) on PostgreSQL 16: the migration
 * applies twice in one rolled-back transaction; the lifecycle runs through the real repository and service; the guard triggers refuse
 * every delete, every edit of an approved, rejected or withdrawn proposal, an edit of a submitted one, an illegal transition, an
 * item change outside DRAFT and any change of the append-only event ledger; a rule changed in a later collection refuses the approval
 * with 409 and leaves the proposal untouched; the transition is audited with the proposal's correlation id and holds no actor or free
 * text in clear. Synthetic values only.
 */
class PolicyProposalLedgerPostgresTest {
    private static final String ALICE = "actor-alice-secret-fp";
    private static final String BOB = "actor-bob-secret-fp";

    private record Env(Ui2PostgresFixture fixture, JooqPolicyProposalRepository repo, PolicyProposalService service,
            AtomicReference<PolicySnapshot> stored) {
        static Env of(Ui2PostgresFixture fixture) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var repo = new JooqPolicyProposalRepository(tx);
            var stored = new AtomicReference<>(PolicyProposalFixtures.snapshot());
            var service = new PolicyProposalService(repo, id -> PolicyProposalFixtures.POLICY_ID.equals(id)
                    ? Optional.ofNullable(stored.get()) : Optional.empty(), Clock.fixed(Instant.parse("2026-12-08T09:00:00Z"), ZoneOffset.UTC));
            return new Env(fixture, repo, service, stored);
        }

        Map<String, Object> created() {
            Answer answer = service.create(ALICE, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
            assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
            return answer.body();
        }

        Map<String, Object> approved() {
            Answer answer = service.proposeAndApprove(BOB, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
            assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
            return answer.body();
        }
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V344__policy_change_proposal_ledger.sql"));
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
    void theLifecycleRunsThroughTheRealRepositoryWithItsLedgerEventsInOrder() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_lifecycle")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            var view = env.created();
            String id = (String) view.get("proposalId");
            assertEquals("DRAFT", view.get("proposalState"));
            assertEquals(3, ((List<?>) view.get("items")).size());
            assertTrue(env.service().submit(ALICE, false, id).isOk());
            String digest = (String) env.service().get(id).body().get("proposalDigest");
            assertEquals(true, env.service().get(id).body().get("digestPinned"));
            var approved = env.service().approve(BOB, id, Map.of("expectedProposalDigest", digest));
            assertTrue(approved.isOk(), () -> String.valueOf(approved.refusal()));
            assertEquals("APPROVED", approved.body().get("proposalState"));
            assertEquals("WAITING_COLLECTION", approved.body().get("observationState"));
            List<String> events = new ArrayList<>();
            for (var event : env.repo().events(id)) events.add(event.eventType());
            assertEquals(List.of("CREATED", "SUBMITTED", "APPROVED"), events);
            var stored = env.repo().find(id).orElseThrow();
            assertEquals(digest, stored.header().proposalDigestHex());
            assertEquals(3, stored.items().size());
            assertEquals(List.of("DISABLED_DAYS:120", "COLLECTION_COMPLETE"), stored.items().get(0).evidenceCodes());
            assertEquals(List.of("TOUCHES_PERMISSIVE_RULE"), stored.items().get(0).policyWarnings());
            // the one-click form stores and approves in one transaction, with both events
            var oneClick = env.approved();
            List<String> oneEvents = new ArrayList<>();
            for (var event : env.repo().events((String) oneClick.get("proposalId"))) oneEvents.add(event.eventType());
            assertEquals(List.of("CREATED", "APPROVED"), oneEvents);
            assertEquals(2, env.repo().list(PolicyProposalFixtures.POLICY_ID, 10).size());
        }
    }

    @Test
    void aRuleChangedWhileReviewingRefusesTheApprovalWith409AndLeavesTheProposalUntouched() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_drift")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            var view = env.created();
            String id = (String) view.get("proposalId");
            String digest = (String) view.get("proposalDigest");
            env.stored().set(PolicyProposalFixtures.snapshot("2026-12-08T08:00:00Z", "192.0.2.77", "Accept"));
            var refused = env.service().approve(BOB, id, Map.of("expectedProposalDigest", digest));
            assertFalse(refused.isOk());
            assertEquals(409, refused.refusal().status());
            assertEquals("RULE_CHANGED_WHILE_REVIEWING", refused.refusal().code());
            assertEquals(1, refused.refusal().drifted().size());
            assertEquals("OBJECTS_CHANGED", refused.refusal().drifted().get(0).get("driftReason"));
            var stored = env.repo().find(id).orElseThrow();
            assertEquals("DRAFT", stored.header().state());
            assertEquals(1, env.repo().events(id).size(), "a refusal appends no event");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_change_proposal' and operation = 'UPDATE'")) {
                rs.next();
                assertEquals(0, rs.getInt(1), "a refusal writes no audit row of a transition");
            }
            // the one-click form refuses a stale view the same way
            Map<String, Object> body = PolicyProposalFixtures.body();
            @SuppressWarnings("unchecked")
            var item = (Map<String, Object>) ((List<?>) body.get("items")).get(0);
            item.put("expectedRuleHash", "2".repeat(64));
            assertEquals("RULE_CHANGED_WHILE_REVIEWING", env.service().proposeAndApprove(BOB, PolicyProposalFixtures.POLICY_ID, body).refusal().code());
            assertEquals(1, env.repo().list(PolicyProposalFixtures.POLICY_ID, 10).size());
            // cloning re-pins to the latest snapshot, and that draft approves
            var clone = env.service().clone(BOB, id);
            assertTrue(clone.isOk());
            assertTrue(env.service().approve(BOB, (String) clone.body().get("proposalId"),
                    Map.of("expectedProposalDigest", (String) clone.body().get("proposalDigest"))).isOk());
        }
    }

    @Test
    void theGuardTriggersRefuseEveryChangeOfAnApprovedProposalAndOfTheLedger() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_guards")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            String id = (String) env.approved().get("proposalId");
            try (var db = fixture.migrateConnection()) {
                assertGuard(db, "update policy_change_proposal set title = 'Changed after approval'", "POLICY_PROPOSAL_APPROVED_IMMUTABLE");
                assertGuard(db, "update policy_change_proposal set approved_by = 'someone-else'", "POLICY_PROPOSAL_APPROVED_IMMUTABLE");
                assertGuard(db, "update policy_change_proposal set proposal_digest = decode(repeat('ab', 32), 'hex')", "POLICY_PROPOSAL_APPROVED_IMMUTABLE");
                assertGuard(db, "update policy_change_proposal set state = 'WITHDRAWN', withdrawn_by = 'x', withdrawn_at = now()", "POLICY_PROPOSAL_APPROVED_IMMUTABLE");
                assertGuard(db, "update policy_change_proposal set correlation_id = gen_random_uuid()", "POLICY_PROPOSAL_IMMUTABLE");
                assertGuard(db, "delete from policy_change_proposal", "POLICY_PROPOSAL_IMMUTABLE");
                assertGuard(db, "truncate policy_change_proposal cascade", "POLICY_PROPOSAL_EVENT_APPEND_ONLY");
                assertGuard(db, "update policy_change_proposal_item set option_kind = 'DISABLE_RULE'", "POLICY_PROPOSAL_ITEMS_FROZEN");
                assertGuard(db, "update policy_change_proposal_item set rule_hash = decode(repeat('cd', 32), 'hex')", "POLICY_PROPOSAL_ITEMS_FROZEN");
                assertGuard(db, "delete from policy_change_proposal_item", "POLICY_PROPOSAL_ITEMS_FROZEN");
                assertGuard(db, "insert into policy_change_proposal_item(item_id, proposal_id, step_order, rule_key, rule_id, identity_fallback, "
                        + "stored_rule_number, stored_rule_name, section_id, rule_hash, objects_hash_unknown, finding_queue, insight_type, "
                        + "evidence_grade, option_kind, change_effect) select gen_random_uuid(), proposal_id, 99, 'uuid:extra', 'rule-99', false, 99, "
                        + "'RULE-99', 's', decode(repeat('ab', 32), 'hex'), true, 'expired', 'I9', 'PROVEN', 'DISABLE_RULE', 'BEHAVIOUR_MAY_CHANGE' "
                        + "from policy_change_proposal", "POLICY_PROPOSAL_ITEMS_FROZEN");
                assertGuard(db, "update policy_change_proposal_item set item_observation = 'BOGUS'", "item_observation");
                assertGuard(db, "truncate policy_change_proposal_item", "POLICY_PROPOSAL_EVENT_APPEND_ONLY");
                assertGuard(db, "update policy_change_proposal_event set actor = 'forged'", "POLICY_PROPOSAL_EVENT_APPEND_ONLY");
                assertGuard(db, "delete from policy_change_proposal_event", "POLICY_PROPOSAL_EVENT_APPEND_ONLY");
                assertGuard(db, "truncate policy_change_proposal_event", "POLICY_PROPOSAL_EVENT_APPEND_ONLY");
                // the passive observation projection of R-7 may still move its own columns
                try (Statement st = db.createStatement()) {
                    st.execute("select set_config('app.actor_fingerprint', 'observer', false), set_config('app.action_id', 'policy_proposal_observe', false)");
                    assertEquals(1, st.executeUpdate("update policy_change_proposal set observation_state = 'OBSERVED_PARTIAL' where proposal_id = '" + id + "'"));
                    assertEquals(3, st.executeUpdate("update policy_change_proposal_item set item_observation = 'DISABLE_OBSERVED', observed_at = now() "
                            + "where proposal_id = '" + id + "'"));
                }
            }
            // the application role may not delete anything of the ledger
            try (Connection app = fixture.appDataSource().getConnection(); var st = app.createStatement()) {
                for (String table : new String[] {"policy_change_proposal", "policy_change_proposal_event"}) {
                    var e = assertThrows(SQLException.class, () -> st.execute("delete from " + table));
                    assertTrue(e.getMessage().contains("permission denied"), e.getMessage());
                }
            }
        }
    }

    @Test
    void theStatesOfRejectedWithdrawnAndSubmittedProposalsAreFrozenAndTransitionsAreLegalOnly() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_states")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            String rejected = (String) env.created().get("proposalId");
            assertTrue(env.service().submit(ALICE, false, rejected).isOk());
            assertTrue(env.service().reject(BOB, rejected, Map.of("reason", "The scope is too wide for one window.")).isOk());
            String withdrawn = (String) env.created().get("proposalId");
            assertTrue(env.service().withdraw(ALICE, false, withdrawn).isOk());
            String submitted = (String) env.created().get("proposalId");
            assertTrue(env.service().submit(ALICE, false, submitted).isOk());
            String draft = (String) env.created().get("proposalId");
            try (var db = fixture.migrateConnection()) {
                for (String id : new String[] {rejected, withdrawn}) {
                    assertGuard(db, "update policy_change_proposal set title = 'Reopened' where proposal_id = '" + id + "'", "POLICY_PROPOSAL_IMMUTABLE");
                    assertGuard(db, "update policy_change_proposal set state = 'DRAFT', rejected_by = null, rejected_at = null, rejection_reason = null, "
                            + "withdrawn_by = null, withdrawn_at = null where proposal_id = '" + id + "'", "POLICY_PROPOSAL_IMMUTABLE");
                    assertGuard(db, "update policy_change_proposal_item set option_kind = 'DISABLE_RULE' where proposal_id = '" + id + "'", "POLICY_PROPOSAL_ITEMS_FROZEN");
                }
                assertGuard(db, "update policy_change_proposal set title = 'Edited while submitted' where proposal_id = '" + submitted + "'", "POLICY_PROPOSAL_SUBMITTED_FROZEN");
                assertGuard(db, "update policy_change_proposal_item set option_kind = 'DISABLE_RULE' where proposal_id = '" + submitted + "'", "POLICY_PROPOSAL_ITEMS_FROZEN");
                assertGuard(db, "update policy_change_proposal set proposal_digest = decode(repeat('ab', 32), 'hex') where proposal_id = '" + submitted + "'", "POLICY_PROPOSAL_SUBMITTED_FROZEN");
                assertGuard(db, "update policy_change_proposal set state = 'REJECTED', rejected_by = 'x', rejected_at = now(), "
                        + "rejection_reason = 'A reason of ten characters' where proposal_id = '" + draft + "'", "POLICY_PROPOSAL_ILLEGAL_TRANSITION");
                assertGuard(db, "update policy_change_proposal set state = 'SUBMITTED' where proposal_id = '" + draft + "'", "policy_change_proposal_submitted_has_pin");
                assertGuard(db, "update policy_change_proposal set state = 'APPROVED', approved_by = 'x', approved_at = now(), "
                        + "proposal_digest = decode(repeat('ab', 32), 'hex') where proposal_id = '" + draft + "'", "policy_change_proposal_observation_only_when_approved");
            }
        }
    }

    @Test
    void theTableConstraintsRefuseAnAddressInEvidenceAKeepWithoutReasonAndAReorderWithoutTarget() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_constraints")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            String id = (String) env.created().get("proposalId");
            try (var db = fixture.migrateConnection()) {
                String insert = "insert into policy_change_proposal_item(item_id, proposal_id, step_order, rule_key, rule_id, identity_fallback, "
                        + "stored_rule_number, stored_rule_name, section_id, rule_hash, objects_hash_unknown, finding_queue, insight_type, "
                        + "evidence_grade, evidence_codes_json, option_kind, change_effect, decision_reason, target_rule_key, target_rule_hash) "
                        + "values (gen_random_uuid(), '" + id + "', %d, 'uuid:extra-%d', 'rule-x', false, 9, 'RULE-X', 's', decode(repeat('ab', 32), 'hex'), true, "
                        + "'expired', 'I9', 'PROVEN', '%s'::jsonb, '%s', 'BEHAVIOUR_MAY_CHANGE', %s, %s, %s)";
                assertGuard(db, String.format(insert, 50, 50, "[\"SRC_192.0.2.10\"]", "DELETE_RULE", "null", "null", "null"), "evidence_codes_json");
                assertGuard(db, String.format(insert, 51, 51, "{}", "DELETE_RULE", "null", "null", "null"), "evidence_codes_json");
                assertGuard(db, String.format(insert, 52, 52, "[]", "KEEP_WITH_REASON", "'short'", "null", "null"), "keep_reason");
                assertGuard(db, String.format(insert, 53, 53, "[]", "REORDER_RULE", "null", "null", "null"), "item_target");
                assertGuard(db, String.format(insert, 54, 54, "[]", "DELETE_RULE", "null", "'uuid:other'", "decode(repeat('ab', 32), 'hex')"), "item_target");
                assertGuard(db, String.format(insert, 1, 55, "[]", "DELETE_RULE", "null", "null", "null"), "item_step");
                try (Statement st = db.createStatement()) {
                    st.execute("select set_config('app.actor_fingerprint', 'a', false), set_config('app.action_id', 'b', false)");
                    assertEquals(1, st.executeUpdate(String.format(insert, 60, 60, "[\"DISABLED_DAYS:120\"]", "KEEP_WITH_REASON",
                            "'a reason of ten or more characters'", "null", "null")));
                }
                assertGuard(db, "insert into policy_change_proposal_item(item_id, proposal_id, step_order, rule_key, rule_id, identity_fallback, "
                        + "stored_rule_number, stored_rule_name, section_id, rule_hash, objects_hash_unknown, finding_queue, insight_type, "
                        + "evidence_grade, option_kind, change_effect) select gen_random_uuid(), proposal_id, 70, rule_key, 'rule-x', false, 9, 'R', 's', "
                        + "rule_hash, true, 'expired', 'I9', 'PROVEN', 'DELETE_RULE', 'BEHAVIOUR_MAY_CHANGE' from policy_change_proposal_item "
                        + "where step_order = 1 limit 1", "one_decision_per_rule");
                assertGuard(db, "update policy_change_proposal set vendor = 'ASA'", "POLICY_PROPOSAL_IMMUTABLE");
                assertGuard(db, "insert into policy_change_proposal(proposal_id, correlation_id, policy_id, source_id, container_id, vendor, title, "
                        + "snapshot_collected_at, snapshot_complete, snapshot_sha256, package_equivalence, state, created_by) values (gen_random_uuid(), "
                        + "gen_random_uuid(), 'p', 's', 'c', 'ASA', 'T', now(), true, decode(repeat('ab', 32), 'hex'), 'CHANGES', 'DRAFT', 'a')", "vendor");
                assertGuard(db, "update policy_change_proposal set title = repeat('x', 121)", "title");
                assertGuard(db, "update policy_change_proposal set change_ticket_ref = 'has space'", "change_ticket_ref");
                assertGuard(db, "update policy_change_proposal set product_module = 'inventory'", "POLICY_PROPOSAL_IMMUTABLE");
            }
        }
    }

    @Test
    void aNarrowingPlanIsLongerThanAReason() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_plan_text")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            String id = (String) env.created().get("proposalId");
            try (var db = fixture.migrateConnection()) {
                String insert = "insert into policy_change_proposal_item(item_id, proposal_id, step_order, rule_key, rule_id, identity_fallback, "
                        + "stored_rule_number, stored_rule_name, section_id, rule_hash, objects_hash_unknown, finding_queue, insight_type, "
                        + "evidence_grade, option_kind, change_effect, decision_reason) values (gen_random_uuid(), '" + id + "', %d, 'uuid:extra-%d', "
                        + "'rule-x', false, 9, 'RULE-X', 's', decode(repeat('ab', 32), 'hex'), true, 'expired', 'I9', 'PROVEN', '%s', "
                        + "'BEHAVIOUR_MAY_CHANGE', repeat('x', %d))";
                try (Statement st = db.createStatement()) {
                    st.execute("select set_config('app.actor_fingerprint', 'a', false), set_config('app.action_id', 'b', false)");
                    assertEquals(1, st.executeUpdate(String.format(insert, 50, 50, "NARROW_RULE", 100_000)));
                }
                String check = "policy_change_proposal_item_decision_reason_length";
                assertGuard(db, String.format(insert, 51, 51, "NARROW_RULE", 500_001), check);
                assertGuard(db, String.format(insert, 52, 52, "DISABLE_RULE", 2_001), check);
                // the keep_reason CHECK of V344 refuses it too; PostgreSQL checks by name and reports the length CHECK first
                assertGuard(db, String.format(insert, 53, 53, "KEEP_WITH_REASON", 2_001), check);
            }
        }
    }

    @Test
    void theTransitionsAreAuditedWithTheCorrelationIdAndHoldNoActorOrFreeTextInClear() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_audit")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            var view = env.created();
            String id = (String) view.get("proposalId");
            String correlation = (String) view.get("correlationId");
            assertTrue(env.service().submit(ALICE, false, id).isOk());
            String digest = (String) env.service().get(id).body().get("proposalDigest");
            assertTrue(env.service().approve(BOB, id, Map.of("expectedProposalDigest", digest)).isOk());
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select operation, action_id, correlation_run_id, after_state::text from audit_log "
                            + "where table_name = 'policy_change_proposal' order by audit_id")) {
                List<String> rows = new ArrayList<>();
                while (rs.next()) {
                    rows.add(rs.getString(1) + ":" + rs.getString(2));
                    assertEquals(correlation, rs.getString(3), "every audit row of the proposal carries its correlation id");
                    String after = rs.getString(4);
                    assertTrue(after.contains("\"product_module\": \"policy\""), after);
                    assertTrue(after.contains(correlation), "the row snapshot holds the correlation id");
                    for (String secret : new String[] {ALICE, BOB, "Quarterly cleanup", "CHG-2026-0042", "Disabled and expired"}) {
                        assertFalse(after.contains(secret), "never in clear in the audit log: " + secret);
                    }
                }
                assertEquals(List.of("INSERT:policy_proposal_write", "UPDATE:policy_proposal_write", "UPDATE:policy_proposal_approve"), rows);
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from policy_change_proposal_event where product_module = 'policy' and correlation_id = '"
                            + correlation + "'")) {
                rs.next();
                assertEquals(3, rs.getInt(1));
            }
        }
    }

    @Test
    void anApprovedProposalNeverReachesTheAuditLogWithItsItemsOrNamesAndTheHashesAreBytesOfThirtyTwo() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_bytes")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            String id = (String) env.approved().get("proposalId");
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select octet_length(proposal_digest), octet_length(snapshot_sha256) from policy_change_proposal "
                            + "where proposal_id = '" + id + "'")) {
                assertTrue(rs.next());
                assertEquals(32, rs.getInt(1));
                assertEquals(32, rs.getInt(2));
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select distinct octet_length(rule_hash), octet_length(objects_hash) from policy_change_proposal_item")) {
                assertTrue(rs.next());
                assertEquals(32, rs.getInt(1));
                assertEquals(32, rs.getInt(2));
                assertFalse(rs.next());
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'policy_change_proposal_item'")) {
                rs.next();
                assertEquals(0, rs.getInt(1), "items are written in the audited transaction of their header, never separately audited");
            }
            assertNotNull(id);
        }
    }

    @Test
    void passivePostCollectionObservationUpdatesApprovedProposalsThroughV344GuardsAndNeverConcludesRemovalOnIncompleteSnapshots() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_observation")) {
            fixture.runFlyway();
            var env = Env.of(fixture);
            Map<String, Object> body = PolicyProposalFixtures.body();
            List<Object> withKeep = new ArrayList<>((List<?>) body.get("items"));
            withKeep.add(PolicyProposalFixtures.item("rule-4", "broad", "I6", "INDICATED", "KEEP_WITH_REASON", "RETENTION_NOTE",
                    null, "Retained catch-all drop rule for quarterly audit."));
            body.put("items", withKeep);

            Answer approved = env.service().proposeAndApprove(BOB, PolicyProposalFixtures.POLICY_ID, body);
            assertTrue(approved.isOk(), () -> String.valueOf(approved.refusal()));
            String id = (String) approved.body().get("proposalId");
            String correlation = (String) approved.body().get("correlationId");

            // 1. Incomplete post-approval snapshot with rule-2 absent: must NOT mark REMOVAL_OBSERVED or append OBSERVATION_RECORDED.
            PolicySnapshot base = PolicyProposalFixtures.snapshot();
            PolicySnapshot.Metadata m1 = new PolicySnapshot.Metadata(PolicyProposalFixtures.POLICY_ID, "src-01", "MGR-BRAVO-01", "CP",
                    "dom-01", "DOM-ALPHA-01", "PKG-ALPHA-01", "2026-12-08T10:00:00Z", null, List.of());
            PolicySnapshot incomplete = new PolicySnapshot(
                    m1,
                    List.of(new PolicySnapshot.Section("sec-1", "Access Layer", "CP access layer", null, List.of(
                            PolicyProposalFixtures.rule(1, "RULE-ALPHA-01", false, "host-a", "Accept"),
                            PolicyProposalFixtures.rule(3, "RULE-ALPHA-03", true, "net-a", "Drop"),
                            PolicyProposalFixtures.rule(4, "RULE-ALPHA-04", true, "any", "Drop")))),
                    base.objects(),
                    List.of(new PolicySnapshot.CollectionFailure("layer-1", "TIMEOUT")));
            env.stored().set(incomplete);
            assertEquals(0, env.service().observeCompletedCollections());
            assertEquals("WAITING_COLLECTION", env.repo().find(id).orElseThrow().header().observationState());
            assertEquals(2, env.repo().events(id).size());

            // 2. Complete post-approval snapshot: rule-2 deleted, rule-1 disabled, rule-3 promoted above rule-1, rule-4 unchanged.
            PolicySnapshot.Rule promotedThree = new PolicySnapshot.Rule("rule-3", "00000000-0000-4000-8000-000000000003", 1,
                    "RULE-ALPHA-03", true, new PolicySnapshot.Cell(List.of("net-a"), false),
                    new PolicySnapshot.Cell(List.of("net-a"), false), new PolicySnapshot.Cell(List.of("svc-https"), false),
                    new PolicySnapshot.Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
            PolicySnapshot.Rule disabledOne = new PolicySnapshot.Rule("rule-1", "00000000-0000-4000-8000-000000000001", 2,
                    "RULE-ALPHA-01", false, new PolicySnapshot.Cell(List.of("host-a"), false),
                    new PolicySnapshot.Cell(List.of("net-a"), false), new PolicySnapshot.Cell(List.of("svc-https"), false),
                    new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
            PolicySnapshot.Rule keptFour = new PolicySnapshot.Rule("rule-4", "00000000-0000-4000-8000-000000000004", 3,
                    "RULE-ALPHA-04", true, new PolicySnapshot.Cell(List.of("any"), false),
                    new PolicySnapshot.Cell(List.of("net-a"), false), new PolicySnapshot.Cell(List.of("svc-https"), false),
                    new PolicySnapshot.Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
            PolicySnapshot.Metadata m2 = new PolicySnapshot.Metadata(PolicyProposalFixtures.POLICY_ID, "src-01", "MGR-BRAVO-01", "CP",
                    "dom-01", "DOM-ALPHA-01", "PKG-ALPHA-01", "2026-12-08T11:00:00Z", null, List.of());
            PolicySnapshot complete = new PolicySnapshot(
                    m2,
                    List.of(new PolicySnapshot.Section("sec-1", "Access Layer", "CP access layer", null,
                            List.of(promotedThree, disabledOne, keptFour))),
                    base.objects());
            env.stored().set(complete);
            assertEquals(1, env.service().observeCompletedCollections());

            var afterComplete = env.repo().find(id).orElseThrow();
            assertEquals("OBSERVED_COMPLETE", afterComplete.header().observationState());
            assertEquals(List.of("REMOVAL_OBSERVED", "DISABLE_OBSERVED", "REORDER_OBSERVED", "KEPT_VALID"),
                    afterComplete.items().stream().map(i -> i.itemObservation()).toList());
            for (var item : afterComplete.items()) {
                assertEquals(Instant.parse("2026-12-08T11:00:00Z"), item.observedAt());
            }

            // 3. Subsequent complete snapshot where rule-4's action changes -> KEPT_INVALIDATED & STALE_SNAPSHOT.
            PolicySnapshot.Rule modifiedFour = new PolicySnapshot.Rule("rule-4", "00000000-0000-4000-8000-000000000004", 3,
                    "RULE-ALPHA-04", true, new PolicySnapshot.Cell(List.of("any"), false),
                    new PolicySnapshot.Cell(List.of("net-a"), false), new PolicySnapshot.Cell(List.of("svc-https"), false),
                    new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
            PolicySnapshot.Metadata m3 = new PolicySnapshot.Metadata(PolicyProposalFixtures.POLICY_ID, "src-01", "MGR-BRAVO-01", "CP",
                    "dom-01", "DOM-ALPHA-01", "PKG-ALPHA-01", "2026-12-08T12:00:00Z", null, List.of());
            PolicySnapshot invalidated = new PolicySnapshot(
                    m3,
                    List.of(new PolicySnapshot.Section("sec-1", "Access Layer", "CP access layer", null,
                            List.of(promotedThree, disabledOne, modifiedFour))),
                    base.objects());
            env.stored().set(invalidated);
            assertEquals(1, env.service().observeCompletedCollections());

            var afterInvalidated = env.repo().find(id).orElseThrow();
            assertEquals("STALE_SNAPSHOT", afterInvalidated.header().observationState());
            assertEquals(List.of("REMOVAL_OBSERVED", "DISABLE_OBSERVED", "REORDER_OBSERVED", "KEPT_INVALIDATED"),
                    afterInvalidated.items().stream().map(i -> i.itemObservation()).toList());

            List<String> eventTypes = env.repo().events(id).stream().map(e -> e.eventType()).toList();
            assertEquals(List.of("CREATED", "APPROVED", "OBSERVATION_RECORDED", "OBSERVATION_RECORDED"), eventTypes);
            var lastEvent = env.repo().events(id).get(3);
            assertEquals(Instant.parse("2026-12-08T12:00:00Z"), lastEvent.snapshotCollectedAt());
            assertEquals(PolicyProposalService.OBSERVE_ACTOR, lastEvent.actor());

            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select action_id, correlation_run_id, after_state::text from audit_log "
                            + "where table_name = 'policy_change_proposal' and action_id = 'policy_proposal_observe' order by audit_id")) {
                int count = 0;
                while (rs.next()) {
                    count++;
                    assertEquals("policy_proposal_observe", rs.getString(1));
                    assertEquals(correlation, rs.getString(2));
                    String after = rs.getString(3);
                    for (String secret : new String[] {ALICE, BOB, "Quarterly cleanup", "Retained catch-all"}) {
                        assertFalse(after.contains(secret), "audit_log must never leak free text or actor: " + secret);
                    }
                }
                assertEquals(2, count, "one audited transition per recorded observation update");
            }
        }
    }

    @Test
    void s12MergeProposalObservesCreatedObservedAndDisableObservedThroughPostgresLedgerWithZeroMigrations() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_proposal_s12_merge_observation")) {
            fixture.runFlyway();
            var env = Env.of(fixture);

            Map<String, PolicySnapshot.PolicyObject> objects = new java.util.LinkedHashMap<>(PolicyProposalFixtures.objects("192.0.2.10"));
            objects.put("host-b", new PolicySnapshot.PolicyObject("host-b", "OBJ-HOST-02", "host",
                    List.of(), List.of("ipv4-address: 192.0.2.11"), "RESOLVED"));
            PolicySnapshot.Rule memberA = new PolicySnapshot.Rule("rule-10", "00000000-0000-4000-8000-000000000010", 1,
                    "RULE-ALPHA-10", true, new PolicySnapshot.Cell(List.of("host-a"), false),
                    new PolicySnapshot.Cell(List.of("net-a"), false), new PolicySnapshot.Cell(List.of("svc-https"), false),
                    new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "CHG-3001",
                    Map.of("layer-name", List.of("LAYER-ACCESS-01")));
            PolicySnapshot.Rule memberB = new PolicySnapshot.Rule("rule-11", "00000000-0000-4000-8000-000000000011", 2,
                    "RULE-ALPHA-11", true, new PolicySnapshot.Cell(List.of("host-b"), false),
                    new PolicySnapshot.Cell(List.of("net-a"), false), new PolicySnapshot.Cell(List.of("svc-https"), false),
                    new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "CHG-3002",
                    Map.of("layer-name", List.of("LAYER-ACCESS-01")));
            PolicySnapshot.Metadata m0 = new PolicySnapshot.Metadata(PolicyProposalFixtures.POLICY_ID, "src-01",
                    "MGR-BRAVO-01", "CP", "dom-01", "DOM-ALPHA-01", "PKG-ALPHA-01",
                    PolicyProposalFixtures.COLLECTED_AT, null, List.of());
            env.stored().set(new PolicySnapshot(m0,
                    List.of(new PolicySnapshot.Section("sec-1", "Access Layer", "CP access layer", null, List.of(memberA, memberB))),
                    objects));

            Map<String, Object> mergeItem = PolicyProposalFixtures.item(
                    "rule-10", "reorder", "I5", "PROVEN", "MERGE_RULES", "NO_BEHAVIOUR_CHANGE", "rule-11", null);
            mergeItem.put("differingCell", "source");
            Map<String, Object> body = PolicyProposalFixtures.body();
            body.put("packageEquivalence", "EQUIVALENT");
            body.put("items", List.of(mergeItem));

            Answer approved = env.service().proposeAndApprove(BOB, PolicyProposalFixtures.POLICY_ID, body);
            assertTrue(approved.isOk(), () -> String.valueOf(approved.refusal()));
            String id = (String) approved.body().get("proposalId");

            PolicySnapshot.Rule created = new PolicySnapshot.Rule("rule-99", "00000000-0000-4000-8000-000000000099", 1,
                    "RULE-ALPHA-10 RULE-ALPHA-11", true,
                    new PolicySnapshot.Cell(List.of("host-a", "host-b"), false),
                    new PolicySnapshot.Cell(List.of("net-a"), false), new PolicySnapshot.Cell(List.of("svc-https"), false),
                    new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "CHG-3001 CHG-3002",
                    Map.of("layer-name", List.of("LAYER-ACCESS-01")));
            PolicySnapshot.Rule disabledA = new PolicySnapshot.Rule("rule-10", memberA.uuid(), 2, memberA.name(), false,
                    memberA.source(), memberA.destination(), memberA.service(), memberA.application(),
                    memberA.action(), memberA.log(), memberA.comment(), memberA.extras());
            PolicySnapshot.Rule disabledB = new PolicySnapshot.Rule("rule-11", memberB.uuid(), 3, memberB.name(), false,
                    memberB.source(), memberB.destination(), memberB.service(), memberB.application(),
                    memberB.action(), memberB.log(), memberB.comment(), memberB.extras());
            PolicySnapshot.Metadata m1 = new PolicySnapshot.Metadata(PolicyProposalFixtures.POLICY_ID, "src-01",
                    "MGR-BRAVO-01", "CP", "dom-01", "DOM-ALPHA-01", "PKG-ALPHA-01",
                    "2026-12-08T11:00:00Z", null, List.of());
            env.stored().set(new PolicySnapshot(m1,
                    List.of(new PolicySnapshot.Section("sec-1-shifted", "Access Layer", "CP access layer", null,
                            List.of(created, disabledA, disabledB))),
                    objects));

            assertEquals(1, env.service().observeCompletedCollections());
            var stored = env.repo().find(id).orElseThrow();
            assertEquals("OBSERVED_COMPLETE", stored.header().observationState());
            assertEquals("MERGE_OBSERVED", stored.items().get(0).itemObservation());

            Map<String, Object> detail = env.service().get(id).body();
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> items = (List<Map<String, Object>>) detail.get("items");
            @SuppressWarnings("unchecked")
            Map<String, Object> mergeObs = (Map<String, Object>) items.get(0).get("mergeObservation");
            assertNotNull(mergeObs);
            assertEquals("CREATED_OBSERVED", mergeObs.get("newRuleObservation"));
            assertEquals("uuid:00000000-0000-4000-8000-000000000099", mergeObs.get("createdRuleKey"));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> members = (List<Map<String, Object>>) mergeObs.get("memberObservations");
            assertEquals(List.of("DISABLE_OBSERVED", "DISABLE_OBSERVED"),
                    members.stream().map(m -> m.get("memberObservation")).toList());
        }
    }

    private static void assertGuard(Connection db, String sql, String code) {
        try (var st = db.createStatement()) {
            var e = assertThrows(SQLException.class, () -> st.execute(sql), sql);
            assertTrue(e.getMessage().contains(code), e.getMessage() + " for " + sql);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}
