package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.policy.PanRehearsalFacts;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobApi;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeRunService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** V474 on a real PostgreSQL 16 ({@code RULE_CHANGE_JOBS_CONTRACT_V2} sections 2, 4 and 5): the stored write job. */
class RuleChangeWritePostgresTest {

    private static final String ACTOR = "synthetic-actor";

    @Test
    void aStoredWriteJobKeepsItsOrderAndCannotBeApprovedUnreadOrRewritten() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_write")) {
            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var records = new RuleChangeJobRepository(app);
            var settings = new RuleChangeSettingsRepository(app);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app), Map::of,
                    id -> java.util.Optional.empty(), new TopologyNamePseudonymizer(new byte[32]));
            var run = new RuleChangeRunService(jobs, records, new RuleChangeRunRepository(app), settings, null,
                    packages -> List.of(), null, new JobWindowPolicy(Clock.systemUTC(), 360), new RuleChangeLock(true));

            String id = UUID.randomUUID().toString();
            create(records, id, false);
            var lines = List.of("rule_change_c1", "rule_change_w3", "rule_change_w8");

            var stored = records.findWrite(id).orElseThrow();
            assertEquals(List.of("rule_change_c1", "rule_change_w3", "rule_change_w8"), stored.header().requestLines());
            assertEquals(List.of("PLANNED", "PLANNED", "SKIPPED"), stored.items().stream()
                    .map(RuleChangeJobRepository.WriteItem::state).toList());
            assertEquals(1, records.count(), "a write job is listed with the other jobs");
            assertEquals(List.of(id), records.list(10).stream().map(RuleChangeJobRepository.Job::jobId).toList());
            assertTrue(records.rehearsal("mgr-1", "layer-net", lines, plan(false, 1)).isEmpty());

            var preview = run.preview(id, null);
            assertTrue(preview.blockers().contains("REHEARSAL_REQUIRED"), preview.blockers().toString());
            assertEquals(stored.header().requestLines(), preview.requestLines());
            assertEquals(1, preview.ruleCount() - 1);
            // The job of this test stores no order, so there is nothing an approval could be compared with.
            refused("CANNOT_BE_COMPARED", () -> run.approve(id,
                    new RuleChangeJobApi.ApproveRequest("a".repeat(64), 2, "none", true, null), ACTOR));
            refused("WRITE_JOB", () -> jobs.change(id,
                    new RuleChangeJobApi.JobRequest(null, null, null, null, null, null), ACTOR));

            denied(fixture, "update rule_change_job set action = 'DISABLE' where job_id = '" + id + "'");
            denied(fixture, "update rule_change_job set rehearsal = true where job_id = '" + id + "'");
            denied(fixture, "update rule_change_write set label_text = 'other' where job_id = '" + id + "'");
            denied(fixture, "update rule_change_write_item set name = 'other' where job_id = '" + id + "' and seq = 1");
            denied(fixture, "update rule_change_write_item set state = 'PROVEN' where job_id = '" + id + "' and seq = 1");

            // The day's count: rules of jobs that publish, once a request for them was begun.
            Instant before = Instant.now().minus(1, ChronoUnit.HOURS);
            assertEquals(0, records.newRulesWritten("mgr-1", before));
            String rehearsal = UUID.randomUUID().toString();
            create(records, rehearsal, true);
            allowed(fixture, "update rule_change_write_item set state = 'INTENT' where seq = 2");
            assertEquals(1, records.newRulesWritten("mgr-1", before));
            assertEquals(0, records.newRulesWritten("mgr-2", before));

            assertEquals(RuleChangeSettingsRepository.DEFAULT_NEW_RULES_PER_DAY, settings.dailyRuleLimit("mgr-1"));
            settings.setDailyRuleLimit("mgr-1", 5, ACTOR);
            settings.setDailyRuleLimit("mgr-1", 7, ACTOR);
            assertEquals(7, settings.dailyRuleLimit("mgr-1"));
            assertEquals(Map.of("mgr-1", 7), settings.dailyRuleLimits());

            // The largest step of one job: 3 until set, beside the day limit and independent of it.
            assertEquals(RuleChangeSettingsRepository.DEFAULT_NEW_RULES_PER_JOB, settings.jobRuleLimit("mgr-1"));
            settings.setJobRuleLimit("mgr-1", 10, ACTOR);
            settings.setJobRuleLimit("mgr-2", 4, ACTOR);
            assertEquals(10, settings.jobRuleLimit("mgr-1"));
            assertEquals(7, settings.dailyRuleLimit("mgr-1"));
            assertEquals(RuleChangeSettingsRepository.DEFAULT_NEW_RULES_PER_DAY, settings.dailyRuleLimit("mgr-2"));
            // The numbers only warn: no ceiling but the integer column itself; zero is still no number.
            settings.setJobRuleLimit("mgr-2", 101, ACTOR);
            settings.setDailyRuleLimit("mgr-2", 10_001, ACTOR);
            assertEquals(101, settings.jobRuleLimit("mgr-2"));
            assertEquals(10_001, settings.dailyRuleLimit("mgr-2"));
            denied(fixture, "update rule_change_daily_limit set new_rules_per_job = 0");
            denied(fixture, "update rule_change_daily_limit set new_rules_per_day = 0");

            // Only a rehearsal of the same order that ended DONE, on this manager, in the last 7 days.
            assertTrue(records.rehearsal("mgr-1", "layer-net", lines, plan(false, 1)).isEmpty());
            ended(fixture, rehearsal);
            assertTrue(records.rehearsal("mgr-1", "layer-net", lines, plan(false, 1)).isPresent());
            assertTrue(records.rehearsal("mgr-2", "layer-net", lines, plan(false, 1)).isEmpty());
            assertTrue(records.rehearsal("mgr-1", "layer-other", lines, plan(false, 1)).isEmpty());
            assertTrue(records.rehearsal("mgr-1", "layer-net", List.of("rule_change_c1"), plan(false, 1)).isEmpty());
            assertTrue(records.rehearsal("mgr-1", "layer-net", lines, plan(false, 2)).isEmpty());
            aged(fixture, rehearsal, 6);
            assertTrue(records.rehearsal("mgr-1", "layer-net", lines, plan(false, 1)).isPresent());
            aged(fixture, rehearsal, 8);
            assertTrue(records.rehearsal("mgr-1", "layer-net", lines, plan(false, 1)).isEmpty());

            records.cancel(id, ACTOR);
            assertEquals("CANCELLED", records.find(id).orElseThrow().job().state());

            // No refusal by a number (V496): an order of more than 100 changes is stored.
            String large = UUID.randomUUID().toString();
            create(records, large, false, 150);
            assertEquals(150, records.findWrite(large).orElseThrow().header().changeCount());
        }
    }

    private static void create(RuleChangeJobRepository records, String id, boolean rehearsal) {
        create(records, id, rehearsal, 2);
    }

    private static void create(RuleChangeJobRepository records, String id, boolean rehearsal, int changes) {
        String at = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        var job = new RuleChangeJobRepository.Job(id, "Write rules OCO123456", "WRITE", "CHECKED", 1, null, null, List.of(),
                0, 100, "", "GO_ON", 30, 1, null, "a".repeat(64), 0, 2, 1, "[]", at, at, at, null);
        var part = new RuleChangeJobRepository.Part(1, "policy-1", "CP", "mgr-1", "manager", "domain-one", "standard", at,
                true, "UNKNOWN");
        var header = new RuleChangeJobRepository.WriteHeader("OCO123456", "EXACT", "layer-net", "uid-anchor", "wide-rule",
                "b".repeat(64), "TO-NARROW", changes, List.of("rule_change_c1", "rule_change_w3", "rule_change_w8"),
                plan(rehearsal, 1));
        var items = List.of(
                new RuleChangeJobRepository.WriteItem(1, "OBJECT", "H_192.0.2.10", "W3",
                        "{\"name\":\"H_192.0.2.10\",\"ip-address\":\"192.0.2.10\"}", "PLANNED", null),
                new RuleChangeJobRepository.WriteItem(2, "RULE", "OCO-1", "W8", "{\"name\":\"OCO-1\"}", "PLANNED", null),
                new RuleChangeJobRepository.WriteItem(3, "RULE", "OCO-0", null, null, "SKIPPED", "ALREADY_THERE"));
        records.createWrite(job, part, new RuleChangeJobRepository.Write(rehearsal, header, items), ACTOR);
    }

    /** A stored plan as far as the rehearsal of the same order looks at it; no approval can read this one. */
    private static String plan(boolean rehearsal, int order) {
        return "{\"settings\":{\"rehearsal\":\"" + rehearsal + "\",\"level\":\"EXACT\"},\"write\":{\"order\":"
                + order + "}}";
    }

    private static void aged(Ui2PostgresFixture fixture, String jobId, int days) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.rule_change");
            statement.execute("alter table rule_change_job disable trigger rule_change_job_guard");
            assertEquals(1, statement.executeUpdate("update rule_change_job set updated_at = now() - interval '"
                    + days + " days' where job_id = '" + jobId + "'"));
            statement.execute("alter table rule_change_job enable trigger rule_change_job_guard");
            db.commit();
        }
    }

    /** As if a rehearsal had ended: the job guard would want a real approval and run, which this job does not have. */
    private static void ended(Ui2PostgresFixture fixture, String jobId) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.rule_change");
            statement.execute("alter table rule_change_job disable trigger rule_change_job_guard");
            assertEquals(1, statement.executeUpdate("update rule_change_job set state = 'DONE', "
                    + "state_reason = 'REHEARSAL_NOT_PUBLISHED', manager_device_id = 'mgr-1' where job_id = '" + jobId + "'"));
            statement.execute("alter table rule_change_job enable trigger rule_change_job_guard");
            db.commit();
        }
    }

    private static void refused(String code, Runnable work) {
        assertEquals(code, assertThrows(RuntimeException.class, work::run).getMessage());
    }

    /** As the table owner, so it is the guard that refuses and not a missing right. */
    private static void denied(Ui2PostgresFixture fixture, String sql) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.rule_change");
            assertThrows(SQLException.class, () -> statement.executeUpdate(sql), sql);
            db.rollback();
        }
    }

    @Test
    void anApprovedRehearsalIsQueuedAndTheChangeRoleRecordsItsRun() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_write_run")) {
            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var records = new RuleChangeJobRepository(app);
            var runs = new RuleChangeRunRepository(app);
            var names = new TopologyNamePseudonymizer(new byte[32]);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app), Map::of,
                    id -> java.util.Optional.empty(), names);
            var service = new RuleChangeRunService(jobs, records, runs, new RuleChangeSettingsRepository(app), null,
                    packages -> List.of(), names, new JobWindowPolicy(Clock.systemUTC(), 360), new RuleChangeLock(true));
            String credential = credential(fixture);

            var write = new RuleChangeDigest.Write("mgr-1", "domain-one", "OCO123456", "uid-anchor", "b".repeat(64),
                    List.of(new RuleChangeDigest.NewRule("OCO-1", "uid-anchor", "OCO123456", List.of("new:H_192.0.2.10"),
                            List.of("same:net"), List.of("same:https"), "Accept", List.of(), List.of())),
                    List.of(new RuleChangeDigest.WriteObject("host", "H_192.0.2.10", "192.0.2.10", null)), "OCO123456",
                    null, List.of(), 2);
            var order = new LinkedHashMap<String, String>();
            order.put("rehearsal", "true");
            order.put("level", "EXACT");
            var lines = List.of("rule_change_c1", "rule_change_w3", "rule_change_w8");
            String plan = new ObjectMapper().writeValueAsString(Map.of("settings", order, "write", write,
                    "plan", Map.of("rules", List.of(Map.of("notWider", Map.of("state", "INSIDE"))))));
            String digest = RuleChangeDigest.write(null, order, lines, write);
            String id = UUID.randomUUID().toString();
            String at = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
            records.createWrite(new RuleChangeJobRepository.Job(id, "Write rules OCO123456", "WRITE", "CHECKED", 1, null,
                    null, List.of(), 0, 100, "", "GO_ON", 30, 1, null, digest, 0, 1, 1, "[]", at, at, at, null),
                    new RuleChangeJobRepository.Part(1, "policy-1", "CP", "mgr-1", "manager", "domain-one", "standard",
                            at, true, "UNKNOWN"),
                    new RuleChangeJobRepository.Write(true, new RuleChangeJobRepository.WriteHeader("OCO123456",
                            "EXACT", "layer-net", "uid-anchor", "wide-rule", "b".repeat(64), "OCO123456", 2, lines,
                            plan), List.of(
                                    new RuleChangeJobRepository.WriteItem(1, "OBJECT", "H_192.0.2.10", "W3",
                                            "{}", "PLANNED", null),
                                    new RuleChangeJobRepository.WriteItem(2, "RULE", "OCO-1", "W8", "{}", "PLANNED",
                                            null),
                                    new RuleChangeJobRepository.WriteItem(3, "OBJECT", "H_192.0.2.11", "W3", "{}",
                                            "PLANNED", null))),
                    ACTOR);

            refused("COUNT_DOES_NOT_MATCH", () -> service.approve(id,
                    new RuleChangeJobApi.ApproveRequest(digest, 2, credential, true, null), ACTOR));
            var approved = service.approve(id,
                    new RuleChangeJobApi.ApproveRequest(digest, 1, credential, true, null), ACTOR);
            assertEquals("APPROVED", approved.state());
            assertEquals(3, approved.rules().size(), "the label, objects and rules of a write stand as its rules");

            // The live view is asked by the engine job's id: there the masked view replaces every name.
            var live = new JobLiveEventRepository(app);
            assertTrue(live.ruleChangeJob(approved.engineJobId()));
            assertFalse(live.ruleChangeJob(id), "the stored job is not an engine job");
            live.append(approved.engineJobId(), "note", null, null, null, null, null, "first note");
            live.append(approved.engineJobId(), "warning", null, null, null, null, null, "no note");
            live.append(approved.engineJobId(), "note", null, null, null, null, null, "second note");
            assertEquals(java.util.List.of("first note", "second note"), records.liveNotes(id),
                    "the notes of the stored job are those of its engine job");
            assertEquals(java.util.List.of("second note"), records.liveNotes(id, "second "));
            var change = new RuleChangeRunRepository(changeLogin(fixture));
            assertTrue(change.approvalOfEngineJob(approved.engineJobId()).orElseThrow().open());
            var read = change.writeOrder(id).orElseThrow();
            assertTrue(read.rehearsal());
            assertEquals("mgr-1", read.managerId());
            assertEquals("domain-one", read.target());
            assertTrue(change.moveJob(id, "APPROVED", "RUNNING", "STARTED", "system:rule_change"));
            change.setBatch(id, 1, "WRITING");
            long row = change.intent(id, 1, "item-1", "OBJECT_CREATE", false, 0, "c".repeat(64));
            change.intent(id, 1, "item-9", "RULE_COMMENT", false, 0, "d".repeat(64));
            assertTrue(row > 0);
            change.setWriteItem(id, 1, "INTENT", "", null);
            change.setWriteItem(id, 1, "WRITTEN", "", "uid-made");
            change.setWriteItem(id, 1, "TAKEN_BACK", "DISCARDED", null);
            change.setWriteItem(id, 2, "SKIPPED", "ALREADY_THERE", null);
            change.setWriteItem(id, 2, "PROVEN", "ALREADY_THERE", null);
            assertEquals("uid-made", change.writeItems(id).get(0).managerUid(), "a later state keeps the UID");
            assertThrows(RuntimeException.class, () -> change.setWriteItem(id, 1, "PROVEN", "", null));
            change.reuseWriteItem(id, 3, "REUSED_BY_ADDRESS", "uid-existing", "existing-host");
            assertEquals("existing-host", service.run(id, false).rules().get(2).usedName());
            assertFalse(service.run(id, true).rules().toString().contains("existing-host"));
            change.rehearsalFact(id, "T7", "LOCK_SEEN_BY_OTHERS", "LOCKED_BY_OTHER_SESSION");
            change.rehearsalFact(id, "T7", "LOCK_SEEN_BY_OTHERS", "UNLOCKED");
            assertEquals(0, change.newRulesSince("mgr-1", Instant.now().minus(1, ChronoUnit.HOURS)),
                    "a rehearsal does not count");
            assertTrue(change.dailyRuleLimit("mgr-1").isEmpty());
            assertTrue(change.jobRuleLimit("mgr-1").isEmpty());
            assertTrue(change.rehearsalOf(id).isEmpty());
            assertTrue(change.moveJob(id, "RUNNING", "DONE", "REHEARSAL_NOT_PUBLISHED", "system:rule_change"));
            var seen = change.rehearsalOf(id).orElseThrow();
            assertEquals("LOCKED_BY_OTHER_SESSION", seen.facts().get("T7 LOCK_SEEN_BY_OTHERS"), "the first record wins");
            assertEquals(java.util.Set.of("H_192.0.2.11"), seen.reusedObjects());
            assertEquals(seen, records.rehearsal("mgr-1", "layer-net", lines, plan).orElseThrow());
            try (Connection db = fixture.migrateConnection()) {
                assertEquals(1L, Ui2Rows.count(db, "select count(*) from rule_change_rehearsal_fact "
                        + "where value = 'LOCKED_BY_OTHER_SESSION'"));
            }
        }
    }

    /** V494: a Panorama write job is stored, approved for the Palo Alto queue and keeps its own ledger steps. */
    @Test
    void aPanoramaRehearsalBecomesTheRealRunAndIsTakenBackAndKeepsItsSteps() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_write_pan")) {
            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var records = new RuleChangeJobRepository(app);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app), Map::of,
                    id -> java.util.Optional.empty(), new TopologyNamePseudonymizer(new byte[32]));
            var service = new RuleChangeRunService(jobs, records, new RuleChangeRunRepository(app),
                    new RuleChangeSettingsRepository(app), null, packages -> List.of(), null,
                    new JobWindowPolicy(Clock.systemUTC(), 360), new RuleChangeLock(true));
            String credential = credential(fixture);

            var write = new RuleChangeDigest.Write("mgr-pan", "DG-TANGO", "OCO123456", "uid-anchor", "b".repeat(64),
                    List.of(new RuleChangeDigest.NewRule("OCO-1", "uid-anchor", "OCO123456", List.of("new:H_192.0.2.10"),
                            List.of("same:net"), List.of("same:https"), "allow", List.of(), List.of())),
                    List.of(new RuleChangeDigest.WriteObject("host", "H_192.0.2.10", "192.0.2.10", null)), "OCO123456",
                    null, List.of(), 2, RuleChangeDigest.scopes(List.of("DG-TANGO"), List.of()));
            var order = new LinkedHashMap<String, String>();
            order.put("rehearsal", "true");
            order.put("level", "EXACT");
            var lines = RuleChangeRequestLines.panWrite(List.of("A1", "A4", "A6"), true);
            String plan = new ObjectMapper().writeValueAsString(Map.of("settings", order, "write", write,
                    "plan", new ObjectMapper().readTree("""
                            {"policyCollectedAt":"2026-12-28T06:00:00Z","objectsCollectedAt":"2026-12-28T06:00:00Z",
                            "rules":[{"state":"TO_WRITE","name":"OCO-1","comment":"OCO123456","action":"allow",
                            "track":[],"installOn":[],"source":[],"destination":[],"service":[],
                            "place":{"anchorUid":"uid-anchor","number":7,"name":"wide-rule","layer":"Pre rules"},
                            "existing":null,"notWider":{"state":"INSIDE","cell":null,"reason":"","verdict":"INSIDE"}}],
                            "labels":[{"anchorUid":"uid-anchor","number":7,"name":"wide-rule","comment":"OCO123456",
                            "changed":true}],
                            "newObjects":[{"name":"H_192.0.2.10","type":"host","value":"192.0.2.10"}],
                            "warnings":[],"refusals":[],
                            "notWider":{"state":"INSIDE","inside":1,"wider":0,"cannotTell":0}}
                            """)));
            String digest = RuleChangeDigest.write(null, order, lines, write);
            String id = UUID.randomUUID().toString();
            String at = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
            records.createWrite(new RuleChangeJobRepository.Job(id, "Write rules OCO123456", "WRITE", "CHECKED", 1, null,
                    null, List.of(), 0, 100, "", "GO_ON", 30, 1, null, digest, 0, 1, 1, "[]", at, at, at, null),
                    new RuleChangeJobRepository.Part(1, "policy-pan", "PAN", "mgr-pan", "manager", "DG-TANGO",
                            "DG-TANGO", at, true, "UNKNOWN"),
                    new RuleChangeJobRepository.Write(true, new RuleChangeJobRepository.WriteHeader("OCO123456",
                            "EXACT", "Pre rules", "uid-anchor", "wide-rule", "b".repeat(64), "OCO123456", 3, lines,
                            plan), List.of(
                                    new RuleChangeJobRepository.WriteItem(1, "LABEL", "wide-rule", "A6", "{}",
                                            "PLANNED", null),
                                    new RuleChangeJobRepository.WriteItem(2, "OBJECT", "H_192.0.2.10", "A1", "{}",
                                            "PLANNED", null),
                                    new RuleChangeJobRepository.WriteItem(3, "RULE", "OCO-1", "A4", "{}", "PLANNED",
                                            null))),
                    ACTOR);

            var approved = service.approve(id,
                    new RuleChangeJobApi.ApproveRequest(digest, 1, credential, true, null), ACTOR);

            assertEquals("APPROVED", approved.state());
            var change = new RuleChangeRunRepository(changeLogin(fixture));
            assertEquals("PAN", change.writeOrder(id).orElseThrow().vendor());
            assertTrue(change.moveJob(id, "APPROVED", "RUNNING", "STARTED", "system:rule_change"));
            change.setBatch(id, 1, "WRITING");
            for (String step : List.of("OBJECT_CREATE", "OBJECT_DELETE", "VALIDATE", "REVERT")) {
                assertTrue(change.intent(id, 1, "item-" + step, step, false, 0, "c".repeat(64)) > 0, step);
            }
            assertTrue(change.moveJob(id, "RUNNING", "DONE", "REHEARSAL_NOT_PUBLISHED", "system:rule_change"));
            assertTrue(change.rehearsalOf(id).isPresent());

            // PO 2027-01-01: that finished job becomes the real run, also when a person accepted the validation warning.
            PanRehearsalFacts.needed(write).forEach(fact -> change.rehearsalFact(id, fact.test(), fact.fact(),
                    fact.equals(PanRehearsalFacts.VALIDATED) ? PanRehearsalFacts.WARNED_ACCEPTED : "YES"));
            String real = service.followUp(id, new RuleChangeJobApi.FollowUpRequest("REAL_RUN", null), ACTOR).jobId();
            assertEquals("DONE", change.job(id).orElseThrow().state(), "the rehearsal stays as it ended");
            assertEquals(RuleChangeRequestLines.panWrite(List.of("A1", "A4", "A6"), false),
                    change.writeOrder(real).orElseThrow().requestLines());
            assertTrue(change.rehearsalOf(real).isPresent(), "the change program finds the rehearsal of the real run");
            assertEquals("APPROVED", service.approve(real, new RuleChangeJobApi.ApproveRequest(
                    service.preview(real, null).digest(), 1, credential, true, null), ACTOR).state());
            assertTrue(change.moveJob(real, "APPROVED", "RUNNING", "STARTED", "system:rule_change"));
            change.setBatch(real, 1, "WRITING");
            assertTrue(change.intent(real, 1, "commit", "COMMIT", false, 0, "c".repeat(64)) > 0);
            for (int seq = 1; seq <= 3; seq++) {
                for (String state : List.of("INTENT", "WRITTEN", "PROVEN")) {
                    change.setWriteItem(real, seq, state, "", seq == 3 && "PROVEN".equals(state) ? "uid-new" : null);
                }
            }
            assertTrue(change.moveJob(real, "RUNNING", "DONE", "PUBLISHED_NOT_INSTALLED", "system:rule_change"));

            // Its take back names the rule by the UUID it runs with and leaves the object, which has none.
            String back = service.followUp(real, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), ACTOR).jobId();
            assertEquals("APPROVED", service.approve(back, new RuleChangeJobApi.ApproveRequest(
                    service.preview(back, null).digest(), 1, credential, true, "not wanted"), ACTOR).state());
            var taken = change.writeOrder(back).orElseThrow();
            assertEquals("PAN", taken.vendor());
            assertEquals(RuleChangeRequestLines.panTakeBack(false), taken.requestLines());
            assertEquals(List.of("OBJECT SKIPPED", "RULE PLANNED"), taken.items().stream()
                    .map(item -> item.kind() + " " + item.state()).toList());
            assertEquals("uid-new", taken.items().get(1).managerUid());
        }
    }

    /** Contract V2 section 5: the take back is a delete job with its own order, tied to the write job it comes from. */
    @Test
    void theTakeBackOfAPublishedJobIsStoredApprovedAndLeavesTheDayCountAsItWas() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_take_back")) {
            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var records = new RuleChangeJobRepository(app);
            var runs = new RuleChangeRunRepository(app);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app), Map::of,
                    id -> java.util.Optional.empty(), new TopologyNamePseudonymizer(new byte[32]));
            var service = new RuleChangeRunService(jobs, records, runs, new RuleChangeSettingsRepository(app), null,
                    packages -> List.of(), null, new JobWindowPolicy(Clock.systemUTC(), 360), new RuleChangeLock(true));
            String credential = credential(fixture);

            var write = new RuleChangeDigest.Write("mgr-1", "domain-one", "OCO123456", "uid-anchor", "b".repeat(64),
                    List.of(new RuleChangeDigest.NewRule("OCO-1", "uid-anchor", "OCO123456", List.of("same:net"),
                            List.of("same:net"), List.of("same:https"), "Accept", List.of(), List.of())),
                    List.of(), "TO-NARROW", "TO-NARROW", List.of(), 2);
            var order = RuleChangeDigest.writeSettings("false", "EXACT");
            var lines = List.of("rule_change_c1", "rule_change_w8", "rule_change_w9");
            String plan = new ObjectMapper().writeValueAsString(Map.of("settings", order, "write", write));
            String source = UUID.randomUUID().toString();
            String at = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
            records.createWrite(new RuleChangeJobRepository.Job(source, "Write rules OCO123456", "WRITE", "CHECKED", 1,
                    null, null, List.of(), 0, 100, "", "GO_ON", 30, 1, null,
                    RuleChangeDigest.write(null, order, lines, write), 0, 1, 1, "[]", at, at, at, null),
                    new RuleChangeJobRepository.Part(1, "policy-1", "CP", "mgr-1", "manager", "domain-one", "standard",
                            at, true, "UNKNOWN"),
                    new RuleChangeJobRepository.Write(false, new RuleChangeJobRepository.WriteHeader("OCO123456",
                            "EXACT", "layer-net", "uid-anchor", "wide-rule", "b".repeat(64), "TO-NARROW", 2, lines,
                            plan), List.of(
                                    new RuleChangeJobRepository.WriteItem(1, "LABEL", "wide-rule", "W9", "{}",
                                            "PLANNED", null),
                                    new RuleChangeJobRepository.WriteItem(2, "RULE", "OCO-1", "W8", "{}", "PLANNED",
                                            null))),
                    ACTOR);
            for (String state : List.of("INTENT", "PROVEN")) {
                allowed(fixture, "update rule_change_write_item set state = '" + state + "' where job_id = '" + source
                        + "'");
            }
            allowed(fixture, "update rule_change_write_item set manager_uid = 'uid-rule' where job_id = '" + source
                    + "' and seq = 2");
            published(fixture, source);
            Instant before = Instant.now().minus(1, ChronoUnit.HOURS);
            assertEquals(1, records.newRulesWritten("mgr-1", before));

            var made = service.followUp(source, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), ACTOR);
            assertEquals("TAKE_BACK", made.action());
            String back = made.jobId();
            assertEquals(java.util.Set.of(back), records.takeBackJobIds());
            assertEquals(java.util.Set.of(), records.mergeJobIds(), "no job here merges rules");
            assertEquals(List.of("TAKE_BACK", "WRITE"), jobs.list(false).jobs().stream()
                    .map(RuleChangeJobApi.JobSummary::action).sorted().toList());
            assertEquals(source, runs.job(back).orElseThrow().sourceJobId());
            assertEquals("uid-rule", runs.writeItems(back).get(1).managerUid());
            refused("WRITE_JOB", () -> jobs.change(back,
                    new RuleChangeJobApi.JobRequest(null, null, null, null, null, null), ACTOR));
            var preview = service.preview(back, null);
            refused("REASON_REQUIRED", () -> service.approve(back,
                    new RuleChangeJobApi.ApproveRequest(preview.digest(), 1, credential, true, null), ACTOR));
            var approved = service.approve(back,
                    new RuleChangeJobApi.ApproveRequest(preview.digest(), 1, credential, true, "not wanted"), ACTOR);
            assertEquals("APPROVED", approved.state());

            // The change program marks what it removed; the rule still counts on the day it was written.
            var change = new RuleChangeRunRepository(changeLogin(fixture));
            assertTrue(change.moveJob(back, "APPROVED", "RUNNING", "STARTED", "system:rule_change"));
            change.setWriteItem(back, 2, "INTENT", "", null);
            assertEquals(1, change.newRulesSince("mgr-1", before), "the take back's own row does not count");
            change.takenBack(source, 2, "REMOVED_BY_TAKE_BACK");
            assertEquals("TAKEN_BACK", change.writeItems(source).get(1).state());
            assertEquals("uid-rule", change.writeItems(source).get(1).managerUid());
            assertEquals(1, change.newRulesSince("mgr-1", before));
            change.takenBack(source, 2, "AGAIN");
            assertEquals("REMOVED_BY_TAKE_BACK", change.writeItems(source).get(1).note());
        }
    }

    /** V506: a merge job keeps its old rules as items, and its take back enables the ones it disabled. */
    @Test
    void aMergeJobIsStoredWithItsOldRulesAndTakenBack() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_merge")) {
            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var records = new RuleChangeJobRepository(app);
            var runs = new RuleChangeRunRepository(app);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app), Map::of,
                    id -> java.util.Optional.empty(), new TopologyNamePseudonymizer(new byte[32]));
            var service = new RuleChangeRunService(jobs, records, runs, new RuleChangeSettingsRepository(app), null,
                    packages -> List.of(), null, new JobWindowPolicy(Clock.systemUTC(), 360), new RuleChangeLock(true));
            String credential = credential(fixture);

            var write = new RuleChangeDigest.Write("mgr-1", "domain-one", "OCO123456", "uid-first", "b".repeat(64),
                    List.of(new RuleChangeDigest.NewRule("OCO-1", "uid-first", "OCO123456", List.of("same:one", "same:two"),
                            List.of("same:net"), List.of("same:https"), "Accept", List.of(), List.of())),
                    List.of(), "text", null, List.of(), 3, List.of(), new RuleChangeDigest.Merge("source", List.of(
                            new RuleChangeDigest.OldRule("uid-first", "wide-one", "b".repeat(64), "text"),
                            new RuleChangeDigest.OldRule("uid-second", "wide-two", "c".repeat(64), "kept text")),
                            List.of()));
            var order = RuleChangeDigest.writeSettings("false", "EXACT");
            var lines = RuleChangeRequestLines.merge();
            String plan = new ObjectMapper().writeValueAsString(Map.of("settings", order, "write", write));
            String source = UUID.randomUUID().toString();
            String at = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
            records.createWrite(new RuleChangeJobRepository.Job(source, "Merge rules OCO123456", "WRITE", "CHECKED", 1,
                    null, null, List.of(), 0, 100, "", "GO_ON", 30, 1, null,
                    RuleChangeDigest.write(null, order, lines, write), 0, 3, 1, "[]", at, at, at, null),
                    new RuleChangeJobRepository.Part(1, "policy-1", "CP", "mgr-1", "manager", "domain-one", "standard",
                            at, true, "UNKNOWN"),
                    new RuleChangeJobRepository.Write(false, new RuleChangeJobRepository.WriteHeader("OCO123456",
                            "EXACT", "layer-net", "uid-first", "wide-one", "b".repeat(64), "text", 3, lines, plan),
                            List.of(new RuleChangeJobRepository.WriteItem(1, "RULE", "OCO-1", "W8", "{}", "PLANNED", null),
                                    new RuleChangeJobRepository.WriteItem(2, "OLD_RULE", "wide-one", "C3", "{}", "PLANNED",
                                            null),
                                    new RuleChangeJobRepository.WriteItem(3, "OLD_RULE", "wide-two", "C3", "{}", "PLANNED",
                                            null))),
                    ACTOR);
            denied(fixture, "insert into rule_change_write_item(job_id, seq, kind, name, state) values ('" + source
                    + "', 9, 'OTHER', 'x', 'PLANNED')");
            for (String state : List.of("INTENT", "PROVEN")) {
                allowed(fixture, "update rule_change_write_item set state = '" + state + "' where job_id = '" + source
                        + "'");
            }
            for (var uid : Map.of(1, "uid-merged", 2, "uid-first", 3, "uid-second").entrySet()) {
                allowed(fixture, "update rule_change_write_item set manager_uid = '" + uid.getValue() + "' where job_id = '"
                        + source + "' and seq = " + uid.getKey());
            }
            published(fixture, source);
            Instant before = Instant.now().minus(1, ChronoUnit.HOURS);
            assertEquals(1, records.newRulesWritten("mgr-1", before), "only the merged rule is a new one");

            var made = service.followUp(source, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), ACTOR);
            assertEquals("TAKE_BACK", made.action());
            String back = made.jobId();
            assertEquals(List.of("uid-merged", "uid-first", "uid-second"), runs.writeItems(back).stream()
                    .map(RuleChangeRunRepository.WriteItem::managerUid).toList());
            assertEquals(RuleChangeRequestLines.mergeTakeBack(), records.findWrite(back).orElseThrow().header()
                    .requestLines());
            assertEquals(java.util.Set.of(source, back), records.mergeJobIds());
            assertEquals(List.of(Boolean.TRUE, Boolean.TRUE), jobs.list(false).jobs().stream()
                    .map(RuleChangeJobApi.JobSummary::merge).toList());
            var preview = service.preview(back, null);
            assertEquals(3, preview.ruleCount());
            refused("COUNT_DOES_NOT_MATCH", () -> service.approve(back,
                    new RuleChangeJobApi.ApproveRequest(preview.digest(), 1, credential, true, "not wanted"), ACTOR));
            assertEquals("APPROVED", service.approve(back,
                    new RuleChangeJobApi.ApproveRequest(preview.digest(), 3, credential, true, "not wanted"), ACTOR).state());

            var change = new RuleChangeRunRepository(changeLogin(fixture));
            assertTrue(change.moveJob(back, "APPROVED", "RUNNING", "STARTED", "system:rule_change"));
            change.setWriteItem(back, 2, "INTENT", "", null);
            change.setWriteItem(back, 2, "WRITTEN", "", null);
            change.setWriteItem(back, 2, "PROVEN", "ENABLED_AGAIN", null);
            change.takenBack(source, 1, "REMOVED_BY_TAKE_BACK");
            change.takenBack(source, 2, "ENABLED_BY_TAKE_BACK");
            assertEquals(List.of("TAKEN_BACK", "TAKEN_BACK", "PROVEN"), change.writeItems(source).stream()
                    .map(RuleChangeRunRepository.WriteItem::state).toList());
            assertEquals(1, change.newRulesSince("mgr-1", before));
        }
    }

    /** As if a real run had ended: this job has no run of its own here. */
    private static void published(Ui2PostgresFixture fixture, String jobId) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.rule_change");
            statement.execute("alter table rule_change_job disable trigger rule_change_job_guard");
            assertEquals(1, statement.executeUpdate("update rule_change_job set state = 'DONE', "
                    + "state_reason = 'PUBLISHED_NOT_INSTALLED', manager_device_id = 'mgr-1' where job_id = '" + jobId
                    + "'"));
            statement.execute("alter table rule_change_job enable trigger rule_change_job_guard");
            db.commit();
        }
    }

    private static String credential(Ui2PostgresFixture fixture) throws SQLException {
        String credential = UUID.randomUUID().toString();
        String reference = Ui2Rows.opaqueId("cred");
        try (Connection db = fixture.appConnection()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "credential_create");
            try (var insert = db.prepareStatement("insert into credentials (credential_id, display_name, kind, "
                    + "username, encrypted_secret, envelope_key_id, created_by_actor_fingerprint) "
                    + "values (?, 'Synthetic', 'api_password', 'synthetic-user', ?, 'fixture-key', 'fixture-actor')")) {
                insert.setString(1, credential);
                insert.setBytes(2, random(16));
                insert.executeUpdate();
            }
            try (var insert = db.prepareStatement("insert into credential_references(credential_reference_id, purpose, "
                    + "backend_pointer) values (?, 'harness', ?)")) {
                insert.setString(1, reference);
                insert.setString(2, credential);
                insert.executeUpdate();
            }
            db.commit();
        }
        return reference;
    }

    private static TransactionBoundary changeLogin(Ui2PostgresFixture fixture) throws SQLException {
        String password = "t" + HexFormat.of().formatHex(random(18));
        try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
            st.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ui2_change') THEN "
                    + "CREATE ROLE ui2_change NOLOGIN; END IF; END $$");
            st.execute("ALTER ROLE ui2_change LOGIN PASSWORD '" + password + "'");
        }
        try (Connection migrate = fixture.migrateConnection(); Statement st = migrate.createStatement()) {
            st.execute("SELECT ui2_apply_change_role_grants()");
        }
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setUrl(fixture.databaseJdbcUrl());
        source.setUser("ui2_change");
        source.setPassword(password);
        return new JooqTransactionBoundary(DSL.using(source, SQLDialect.POSTGRES));
    }

    private static byte[] random(int size) {
        byte[] bytes = new byte[size];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    /** As the table owner: the service has no right to move an item; the change program does. */
    private static void allowed(Ui2PostgresFixture fixture, String sql) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.rule_change");
            assertTrue(statement.executeUpdate(sql) > 0, sql);
            db.commit();
        }
    }
}
