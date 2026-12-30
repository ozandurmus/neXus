package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.jobs.lease.PersistenceJobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeCopyStore;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.runtime.ModuleRuntimeRepository;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobApi;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeRunService;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * V466 on a real PostgreSQL 16 ({@code RULE_CHANGE_JOBS_CONTRACT} sections 4 to 6): approval by the service, the run's
 * run's repositories logged in as {@code ui2_change}. The change program's adapter over them is not driven here: this
 * module may not depend on a worker module.
 */
class RuleChangeRunPostgresTest {

    private static final String ACTOR = "synthetic-actor";
    private static final String ROLE = "ui2_change";
    private static final String RUNNER = "system:rule_change";

    /** Inside and outside 08:00-20:00 GMT+3 on a Monday. */
    private static final Instant DAY = Instant.parse("2026-12-28T09:00:00Z");
    private static final Instant NIGHT = Instant.parse("2026-12-28T20:00:00Z");

    @Test
    void anApprovedJobRunsOnceAndNothingElseRuns() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_run")) {
            RuleChangeJobPostgresTest.storePolicy(fixture);
            // A collected Check Point policy names its access layers; the run finds a layer's package by the layer UID.
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                statement.executeUpdate("update policy_snapshot set snapshot = jsonb_set(snapshot, '{metadata,layerEnds}', "
                        + "'[{\"layerUid\":\"layer-net\",\"action\":\"drop\",\"sectionIds\":[\"s1\"]}]'::jsonb)");
            }
            transitionsAreTheSameInTheDatabase(fixture);

            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            TransactionBoundary change = changeLogin(fixture);
            var cipher = ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(random(32)));
            var records = new RuleChangeJobRepository(app);
            var runs = new RuleChangeRunRepository(app);
            var snapshots = new PolicySnapshotRepository(app);
            var names = new TopologyNamePseudonymizer(new byte[32]);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app),
                    () -> snapshots.delivery().entrySet().stream()
                            .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().status())),
                    id -> snapshots.find(id).map(RuleChangeJobPostgresTest::parse), names);
            var copies = new RuleChangeCopyStore(app, cipher);
            var day = service(jobs, records, runs, app, copies, names, DAY);
            var night = service(jobs, records, runs, app, copies, names, NIGHT);
            var run = new RuleChangeRunRepository(change);
            var runCopies = new RuleChangeCopyStore(change, cipher);
            String credential = credential(fixture);

            var job = jobs.create(request("first", "uid-web", "uid-db"), ACTOR);
            String id = job.jobId();

            blockersAreTheServersOwnReading(app, night, jobs, id, credential);

            refused("COUNT_DOES_NOT_MATCH", () -> night.approve(id, approve(job, 3, credential), ACTOR));
            refused("CREDENTIAL_NOT_FOUND", () -> night.approve(id, approve(job, 2, "none"), ACTOR));
            refused("CHANGED_MEANWHILE", () -> night.approve(id,
                    new RuleChangeJobApi.ApproveRequest("0".repeat(64), 2, credential, false, null), ACTOR));
            refused("BUSINESS_HOURS_CONFIRM_REQUIRED", () -> day.approve(id, approve(job, 2, credential), ACTOR));
            // No approval, no run: the database does not let a checked job start.
            denied(fixture, "update rule_change_job set state = 'RUNNING' where job_id = '" + id + "'");

            // An approval whose digest no longer fits (made over another list of request lines) does not run.
            String earlier = UUID.randomUUID().toString();
            var unchanged = runs.job(id).orElseThrow();
            assertEquals(RuleChangeRunRepository.Approved.DONE, runs.approve(unchanged,
                    new RuleChangeRunRepository.NewApproval(UUID.randomUUID().toString(), "0".repeat(64), 2, credential,
                            null, false, earlier), runs.plan(unchanged), ACTOR));
            assertTrue(run.giveBack(earlier, RUNNER));
            assertEquals("CHECKED", run.job(id).orElseThrow().state());
            assertEquals("APPROVAL_NO_LONGER_FITS", run.job(id).orElseThrow().stateReason());
            assertFalse(open(run, earlier));
            assertFalse(run.giveBack(earlier, RUNNER));
            // Its queued engine job is ended, out of the way of the claim below.
            endEngineJob(fixture, earlier);

            // A changed setting after the approval ends it.
            var first = night.approve(id, approve(job, 2, credential), ACTOR);
            assertEquals("APPROVED", first.state());
            assertTrue(open(run, first.engineJobId()));
            denied(fixture, "update rule_change_item set content_digest = '" + "b".repeat(64) + "' where job_id = '" + id + "'");
            var changed = jobs.change(id, new RuleChangeJobApi.JobRequest(null, null, null, null, null,
                    new RuleChangeJobApi.SettingsRequest(null, 1, null, null, null, null, null)), ACTOR);
            assertEquals("CHECKED", changed.state());
            assertFalse(open(run, first.engineJobId()));
            assertFalse(run.moveJob(id, "APPROVED", "RUNNING", "STARTED", RUNNER));

            var approved = night.approve(id, approve(changed, 2, credential), ACTOR);
            String engineJob = approved.engineJobId();
            assertTrue(open(run, engineJob));
            assertEquals(List.of(1, 2), run.rules(id).stream().map(RuleChangeRunRepository.RunRule::batch).toList());

            // Two jobs at once on one manager.
            var other = jobs.create(request("second", "uid-web"), ACTOR);
            refused("MANAGER_BUSY", () -> night.approve(other.jobId(), approve(other, 1, credential), ACTOR));

            var runtime = new ModuleRuntimeRepository(change);
            String worker = "change-" + UUID.randomUUID();
            assertTrue(runtime.heartbeat("change", worker));
            var leases = new JooqJobLeaseDao(change, new JobWindowPolicy(Clock.fixed(NIGHT, ZoneOffset.UTC), 360));
            // The run of the ended approval is still queued and older: the program claims it, finds no approval, rejects it.
            var stale = leases.claimNext(worker, List.of("rule_change_cp"), Duration.ofSeconds(60)).orElseThrow();
            assertEquals(first.engineJobId(), stale.jobId(), "a rule change is claimed outside the collection windows");
            assertFalse(open(run, stale.jobId()));
            assertTrue(leases.transitionState(stale.jobId(), stale.leaseEpoch(), "CLAIMED", "REJECTED", "system:worker",
                    "job_claim", "RULE_CHANGE_NOT_APPROVED"));
            var claimed = new PersistenceJobLeaseRepository(leases)
                    .claimNext(worker, List.of("rule_change_cp"), Duration.ofSeconds(60)).orElseThrow();
            assertEquals(engineJob, claimed.jobId());

            // The ledger takes nothing before the run has used the approval.
            assertThrows(RuntimeException.class, () -> intent(run, id, "c"));
            assertTrue(run.moveJob(id, "APPROVED", "RUNNING", "STARTED", RUNNER));
            assertFalse(run.moveJob(id, "APPROVED", "RUNNING", "STARTED", RUNNER));
            denied(fixture, "update rule_change_approval set used_at = null where job_id = '" + id + "'");
            assertTrue(run.approvalOfEngineJob(engineJob).orElseThrow().used());

            ledgerRowsAreOnce(fixture, run, id);
            statesAndForbiddenMoves(fixture, run, id);
            copiesAreEncryptedOnceAndReadIsAudited(fixture, runCopies, night, id);

            // An unclear job blocks the manager until a person settles it with a reason.
            assertTrue(run.moveJob(id, "RUNNING", "UNCLEAR", "STOPPED", RUNNER));
            refused("MANAGER_BUSY", () -> night.approve(other.jobId(), approve(other, 1, credential), ACTOR));
            denied(fixture, "update rule_change_job set state = 'STOPPED' where job_id = '" + id + "'");
            // The read-only comparison is a decision of the unclear job and one engine job; settling comes after it.
            assertEquals(List.of("COMPARE"), night.run(id, false).decisions());
            refused("DECISION_NOT_POSSIBLE", () -> night.decide(id,
                    new RuleChangeJobApi.DecisionRequest("SETTLE_UNCLEAR", "compared on the manager", false), ACTOR));
            var comparing = night.decide(id, new RuleChangeJobApi.DecisionRequest("COMPARE", null, false), ACTOR);
            // The view names the newest engine job and keeps the earlier ones.
            String comparison = decisionEngineJob(fixture, id);
            assertEquals(comparison, comparing.engineJobId());
            assertEquals(List.of(earlier, first.engineJobId(), engineJob, comparison),
                    comparing.runs().stream().map(RuleChangeJobApi.EngineRunView::engineJobId).toList());
            assertEquals("ACTIVE", comparing.runs().get(3).status());
            assertEquals(List.of(), comparing.decisions());
            assertEquals("COMPARE", run.decisionOfEngineJob(decisionEngineJob(fixture, id)).orElseThrow());
            assertEquals("COMPARE", run.takeDecision(id, RUNNER).orElseThrow());
            var rule = run.rules(id).get(0);
            assertEquals("layer-net", rule.layerOrOwner());
            assertEquals(Map.of("layer-net", List.of("package-one")), run.packagesOfLayers(id, rule.target()));
            endEngineJob(fixture, comparison);
            assertEquals(List.of("COMPARE", "SETTLE_UNCLEAR"), night.run(id, false).decisions());
            refused("REASON_REQUIRED", () -> night.decide(id,
                    new RuleChangeJobApi.DecisionRequest("SETTLE_UNCLEAR", null, false), ACTOR));
            assertEquals("STOPPED", night.decide(id,
                    new RuleChangeJobApi.DecisionRequest("SETTLE_UNCLEAR", "compared on the manager", false), ACTOR).state());

            followUpNeedsProvenRulesAndAReason(night, id, credential);

            // A decision is one engine job and is taken once.
            night.approve(other.jobId(), approve(other, 1, credential), ACTOR);
            assertTrue(run.moveJob(other.jobId(), "APPROVED", "RUNNING", "STARTED", RUNNER));
            run.setBatch(other.jobId(), 1, "WRITING");
            aValidationWarningIsAnsweredToTheRunningRun(run, records, night, day, other.jobId());
            run.setBatch(other.jobId(), 1, "STOPPED");
            assertTrue(run.moveJob(other.jobId(), "RUNNING", "WAITING_FOR_PERSON", "STOPPED", RUNNER));
            refused("DECISION_NOT_POSSIBLE", () -> night.decide(other.jobId(),
                    new RuleChangeJobApi.DecisionRequest("CONTINUE", null, false), ACTOR));
            night.decide(other.jobId(), new RuleChangeJobApi.DecisionRequest("TAKE_BACK", null, false), ACTOR);
            refused("DECISION_PENDING", () -> night.decide(other.jobId(),
                    new RuleChangeJobApi.DecisionRequest("COMMIT_AGAIN", null, false), ACTOR));
            String takeBack = decisionEngineJob(fixture, other.jobId());
            assertEquals("TAKE_BACK", run.takeDecision(other.jobId(), RUNNER).orElseThrow());
            assertTrue(run.takeDecision(other.jobId(), RUNNER).isEmpty());

            aCancelledEngineJobIsSeenByItsHolderAndAfterwards(fixture, new PersistenceJobLeaseRepository(leases),
                    claimed.jobId(), claimed.leaseEpoch());
            anEngineJobLeftExecutingIsFoundByItsRunOutLeaseAndEnded(fixture, run, leases, worker);
            aWaitingJobCanBeDecidedAfterItsDecisionsRunDied(fixture, run, night, leases, worker, other.jobId(), takeBack);
        }
    }

    @Test
    void aSettledDisableJobIsComparedAgainAndOffersOnlyWhatWasProven() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_settled")) {
            RuleChangeJobPostgresTest.storePolicy(fixture);
            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            TransactionBoundary change = changeLogin(fixture);
            var records = new RuleChangeJobRepository(app);
            var runs = new RuleChangeRunRepository(app);
            var snapshots = new PolicySnapshotRepository(app);
            var names = new TopologyNamePseudonymizer(new byte[32]);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app),
                    () -> snapshots.delivery().entrySet().stream()
                            .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().status())),
                    id -> snapshots.find(id).map(RuleChangeJobPostgresTest::parse), names);
            var copies = new RuleChangeCopyStore(app, ArtefactStoreCipher.fromBase64Key(
                    Base64.getEncoder().encodeToString(random(32))));
            var night = service(jobs, records, runs, app, copies, names, NIGHT);
            var run = new RuleChangeRunRepository(change);
            String credential = credential(fixture);
            var job = jobs.create(request("lost end", "uid-web", "uid-db"), ACTOR);
            String id = job.jobId();
            night.approve(id, approve(job, 2, credential), ACTOR);
            assertTrue(run.moveJob(id, "APPROVED", "RUNNING", "STARTED", RUNNER));
            for (var rule : run.rules(id)) {
                run.setBatch(id, rule.batch(), "WRITING");
                run.setRule(id, rule.batch(), rule.uid(), "UNCLEAR", "NO_CLEAR_ANSWER");
                run.setBatch(id, rule.batch(), "UNCLEAR");
            }
            assertTrue(run.moveJob(id, "RUNNING", "UNCLEAR", "STOPPED", RUNNER));

            // A comparison without a result (as before this change), then settled: nothing is proven or offered.
            night.decide(id, new RuleChangeJobApi.DecisionRequest("COMPARE", null, false), ACTOR);
            endEngineJob(fixture, decisionEngineJob(fixture, id));
            assertEquals("COMPARE", run.takeDecision(id, RUNNER).orElseThrow());
            assertEquals("STOPPED", night.decide(id,
                    new RuleChangeJobApi.DecisionRequest("SETTLE_UNCLEAR", "compared on the manager", false), ACTOR)
                    .state());
            refused("NO_PROVEN_RULE", () -> night.followUp(id,
                    new RuleChangeJobApi.FollowUpRequest("ENABLE", "again"), ACTOR));
            assertEquals(List.of("COMPARE"), night.run(id, false).decisions());

            // The second comparison: the job stays stopped and does not hold its manager.
            var comparing = night.decide(id, new RuleChangeJobApi.DecisionRequest("COMPARE", null, false), ACTOR);
            assertEquals("STOPPED", comparing.state());
            assertEquals(List.of(), comparing.decisions());
            var other = jobs.create(request("other", "uid-web"), ACTOR);
            assertEquals("APPROVED", night.approve(other.jobId(), approve(other, 1, credential), ACTOR).state());
            assertEquals("COMPARE", run.takeDecision(id, RUNNER).orElseThrow());

            // What the change program writes for one rule seen as wanted and one that differs.
            var found = run.rules(id);
            run.setRule(id, found.get(0).batch(), found.get(0).uid(), "PROVEN", "COMPARE_WANTED_STATE");
            run.provenDigest(id, found.get(0).batch(), found.get(0).uid(), "e".repeat(64));
            run.setRule(id, found.get(1).batch(), found.get(1).uid(), "UNCLEAR", "COMPARE_NEITHER");
            endEngineJob(fixture, comparing.engineJobId());
            assertEquals("STOPPED", run.job(id).orElseThrow().state());

            var enable = night.followUp(id, new RuleChangeJobApi.FollowUpRequest("ENABLE", "again"), ACTOR);
            assertEquals(1, enable.selectedRules(), "the rule that differs is not offered");
            // No commit is recorded, so a delete of what the comparison proved still needs a reason.
            var delete = night.followUp(id, new RuleChangeJobApi.FollowUpRequest("DELETE", "delete"), ACTOR);
            assertEquals("NOT_PROVEN_ON_FIREWALL", night.preview(delete.jobId(), null).reasonCode());
        }
    }

    @Test
    void theLockAnEndedJobLeftIsReleasedByOneAuditedDecisionAndOneKindOfLedgerRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_release")) {
            RuleChangeJobPostgresTest.storePolicy(fixture);
            TransactionBoundary app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            TransactionBoundary change = changeLogin(fixture);
            var records = new RuleChangeJobRepository(app);
            var runs = new RuleChangeRunRepository(app);
            var snapshots = new PolicySnapshotRepository(app);
            var names = new TopologyNamePseudonymizer(new byte[32]);
            var jobs = new RuleChangeJobService(records, new PolicyRuleIndexRepository(app),
                    () -> snapshots.delivery().entrySet().stream()
                            .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().status())),
                    id -> snapshots.find(id).map(RuleChangeJobPostgresTest::parse), names);
            var copies = new RuleChangeCopyStore(app, ArtefactStoreCipher.fromBase64Key(
                    Base64.getEncoder().encodeToString(random(32))));
            var day = service(jobs, records, runs, app, copies, names, DAY);
            var night = service(jobs, records, runs, app, copies, names, NIGHT);
            var run = new RuleChangeRunRepository(change);
            String credential = credential(fixture);
            var job = jobs.create(request("lock left", "uid-web"), ACTOR);
            String id = job.jobId();
            night.approve(id, approve(job, 1, credential), ACTOR);
            endEngineJob(fixture, night.run(id, false).engineJobId());
            assertTrue(run.moveJob(id, "APPROVED", "RUNNING", "STARTED", RUNNER));
            run.complete(run.intent(id, 1, "", "LOCK_ADD", false, 0, "a".repeat(64)), "ACCEPTED", "");
            var other = jobs.create(request("other", "uid-db"), ACTOR);
            // The synthetic policy is a Check Point one; the release is Palo Alto's, so this job's part says so.
            try (Connection db = fixture.adminDatabaseConnection(); Statement st = db.createStatement()) {
                st.execute("set session_replication_role = replica");
                assertEquals(1, st.executeUpdate("update rule_change_part set vendor = 'PAN' where job_id = '" + id + "'"));
            }
            assertFalse(night.run(id, false).lockMayStand(), "a running job is not ended");
            var release = new RuleChangeJobApi.DecisionRequest("RELEASE_LOCK", "commits are refused there", false);
            refused("DECISION_NOT_POSSIBLE", () -> night.decide(id, release, ACTOR));
            run.setBatch(id, 1, "WRITING");
            run.setBatch(id, 1, "STOPPED");
            assertTrue(run.moveJob(id, "RUNNING", "STOPPED", "STOPPED", RUNNER));
            assertTrue(night.run(id, false).lockMayStand());
            assertEquals(List.of(), night.run(id, false).decisions(), "the offered decisions stay as they were");
            // An ended job records no removal unless a person asked for it.
            assertThrows(RuntimeException.class, () -> run.intent(id, 1, "", "LOCK_REMOVE", false, 1, "b".repeat(64)));

            refused("REASON_REQUIRED", () -> night.decide(id,
                    new RuleChangeJobApi.DecisionRequest("RELEASE_LOCK", null, false), ACTOR));
            refused("BUSINESS_HOURS_CONFIRM_REQUIRED", () -> day.decide(id, release, ACTOR));
            night.approve(other.jobId(), approve(other, 1, credential), ACTOR);
            endEngineJob(fixture, night.run(other.jobId(), false).engineJobId());
            assertTrue(run.moveJob(other.jobId(), "APPROVED", "RUNNING", "STARTED", RUNNER));
            assertTrue(run.anotherJobAtWork(id));
            refused("MANAGER_BUSY", () -> night.decide(id, release, ACTOR));
            assertTrue(run.moveJob(other.jobId(), "RUNNING", "STOPPED", "STOPPED", RUNNER));
            assertFalse(run.anotherJobAtWork(id));

            night.decide(id, release, ACTOR);
            refused("DECISION_PENDING", () -> night.decide(id, release, ACTOR));
            assertEquals("STOPPED", run.job(id).orElseThrow().state());
            String engineJob = decisionEngineJob(fixture, id);
            assertEquals("RELEASE_LOCK", run.decisionOfEngineJob(engineJob).orElseThrow());
            var runtime = new ModuleRuntimeRepository(change);
            String worker = "change-" + UUID.randomUUID();
            assertTrue(runtime.heartbeat("change", worker));
            var leases = new JooqJobLeaseDao(change, new JobWindowPolicy(Clock.fixed(NIGHT, ZoneOffset.UTC), 360));
            assertEquals(engineJob, leases.claimNext(worker, List.of("rule_change_pan"), Duration.ofSeconds(60))
                    .orElseThrow().jobId());
            assertEquals("RELEASE_LOCK", run.takeDecision(id, RUNNER).orElseThrow());

            // Nothing but the removal of the lock, and only of a batch whose add was accepted.
            for (String step : List.of("LOCK_ADD", "RULE_DISABLE", "COMMIT")) {
                assertThrows(RuntimeException.class, () -> run.intent(id, 1, "", step, false, 1, "c".repeat(64)), step);
            }
            assertThrows(RuntimeException.class, () -> run.intent(id, 2, "", "LOCK_REMOVE", false, 1, "c".repeat(64)));
            run.complete(run.intent(id, 1, "", "LOCK_REMOVE", false, 1, "d".repeat(64)), "ACCEPTED", "");

            assertFalse(night.run(id, false).lockMayStand());
            refused("DECISION_NOT_POSSIBLE", () -> night.decide(id, release, ACTOR));
            try (var db = fixture.migrateConnection()) {
                assertTrue(Ui2Rows.count(db,
                        "select count(*) from audit_log where action_id = 'rule_change_job_decide'") >= 1L);
            }
        }
    }

    private static void blockersAreTheServersOwnReading(TransactionBoundary app, RuleChangeRunService service,
            RuleChangeJobService jobs, String id, String credential) {
        // Nothing is switched on or permitted yet; the manager of the synthetic policy is not registered.
        assertEquals(List.of("VENDOR_SWITCH_OFF", "TARGET_NOT_PERMITTED", "NOT_A_MANAGEMENT_SERVER"),
                service.preview(id, credential).blockers());
        var settings = new RuleChangeSettingsRepository(app);
        settings.setVendorSwitch(RuleChangeVendor.CHECK_POINT, true, "synthetic window", ACTOR);
        settings.setTargetPermission("mgr", "d1", true, null, ACTOR);
        assertFalse(service.preview(id, null).blockers().contains("VENDOR_SWITCH_OFF"));
        assertEquals("CHECKED", jobs.read(id, false).state(), "a preview changes nothing");
    }

    private static void endEngineJob(Ui2PostgresFixture fixture, String engineJobId) throws SQLException {
        try (Connection db = fixture.appConnection()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.end");
            try (Statement st = db.createStatement()) {
                assertEquals(1, st.executeUpdate("update jobs set state = 'CANCELLED', cancel_requested = true "
                        + "where job_id = '" + engineJobId + "'"));
            }
            db.commit();
        }
    }

    private static boolean open(RuleChangeRunRepository run, String engineJobId) {
        return run.approvalOfEngineJob(engineJobId).orElseThrow().open();
    }

    private static long intent(RuleChangeRunRepository run, String id, String digit) {
        return run.intent(id, 1, "uid-web", "RULE_DISABLE", false, 0, digit.repeat(64));
    }

    private static void ledgerRowsAreOnce(Ui2PostgresFixture fixture, RuleChangeRunRepository run, String id)
            throws SQLException {
        long notSent = intent(run, id, "c");
        assertThrows(RuntimeException.class, () -> intent(run, id, "c"), "open row");
        run.complete(notSent, "NOT_SENT", "");
        long sent = intent(run, id, "c");
        run.complete(sent, "ACCEPTED", "");
        assertThrows(RuntimeException.class, () -> intent(run, id, "d"), "a sent request is never recorded again");
        assertThrows(RuntimeException.class, () -> run.complete(sent, "REFUSED", ""));
        assertEquals(2, run.requests(id).size());
        denied(fixture, "update rule_change_request set outcome = 'NOT_SENT' where row_id = " + sent);
        denied(fixture, "delete from rule_change_request where row_id = " + sent);
    }

    private static void statesAndForbiddenMoves(Ui2PostgresFixture fixture, RuleChangeRunRepository run, String id)
            throws SQLException {
        run.setBatch(id, 1, "WRITING");
        run.setRule(id, 1, "uid-web", "INTENT", "");
        run.setRule(id, 1, "uid-web", "WRITTEN", "");
        run.setRule(id, 1, "uid-web", "PROVEN", "");
        run.provenDigest(id, 1, "uid-web", "e".repeat(64));
        assertThrows(RuntimeException.class, () -> run.setRule(id, 1, "uid-web", "PLANNED", ""));
        run.setBatch(id, 1, "DONE");
        assertThrows(RuntimeException.class, () -> run.setBatch(id, 1, "WRITING"));
        denied(fixture, "update rule_change_job set state = 'APPROVED' where job_id = '" + id + "'");
        denied(fixture, "update rule_change_job set digest = '" + "f".repeat(64) + "' where job_id = '" + id + "'");
        denied(fixture, "delete from rule_change_rule where job_id = '" + id + "'");
    }

    private static void copiesAreEncryptedOnceAndReadIsAudited(Ui2PostgresFixture fixture, RuleChangeCopyStore run,
            RuleChangeRunService service, String id) throws SQLException {
        String content = "<entry>synthetic-copy-marker</entry>";
        var stored = new RuleChangeCopyStore.Stored(List.of(new RuleChangeCopyStore.Copy("uid-web", "allow-web",
                "access", 0, content, null, null, "below")), List.of(new RuleChangeCopyStore.Baseline("access",
                        List.of(new RuleChangeCopyStore.Seen("uid-web", "allow-web", "d")), List.of())));
        run.store(id, 1, stored);
        assertThrows(RuntimeException.class, () -> run.store(id, 1, stored));
        assertEquals(stored, run.read(id, 1).orElseThrow());
        try (var db = fixture.migrateConnection(); var rows = db.createStatement()
                .executeQuery("select ciphertext from rule_change_copy")) {
            assertTrue(rows.next());
            assertFalse(new String(rows.getBytes(1), StandardCharsets.ISO_8859_1).contains("synthetic-copy-marker"));
        }
        assertEquals(1, service.copies(id).copies().size());
        assertEquals(content, service.copy(id, 1, "uid-web", ACTOR).content());
        try (var db = fixture.migrateConnection()) {
            assertEquals(1L, Ui2Rows.count(db,
                    "select count(*) from audit_log where action_id = 'rule_change_copy_read'"));
            assertEquals(0L, Ui2Rows.count(db,
                    "select count(*) from audit_log where after_state::text like '%synthetic-copy-marker%'"));
        }
    }

    /** The run that asks is still going: its answer is a decision row no engine job runs, taken once by the change role. */
    private static void aValidationWarningIsAnsweredToTheRunningRun(RuleChangeRunRepository run,
            RuleChangeJobRepository records, RuleChangeRunService night, RuleChangeRunService day, String jobId) {
        assertTrue(run.moveJob(jobId, "RUNNING", "WAITING_FOR_PERSON",
                RuleChangeTransitions.WAITING_FOR_VALIDATION_ANSWER, RUNNER));
        assertEquals(List.of("VALIDATION_GO_ON", "VALIDATION_TAKE_BACK"), night.run(jobId, false).decisions());
        refused("REASON_REQUIRED", () -> night.decide(jobId,
                new RuleChangeJobApi.DecisionRequest("VALIDATION_GO_ON", null, false), ACTOR));
        var goOn = new RuleChangeJobApi.DecisionRequest("VALIDATION_GO_ON", "the warning is known", false);
        refused("BUSINESS_HOURS_CONFIRM_REQUIRED", () -> day.decide(jobId, goOn, ACTOR));
        assertEquals(List.of(), night.decide(jobId, goOn, ACTOR).decisions());
        refused("DECISION_NOT_POSSIBLE", () -> night.decide(jobId,
                new RuleChangeJobApi.DecisionRequest("VALIDATION_TAKE_BACK", "too late", false), ACTOR));
        assertTrue(run.takeDecision(jobId, RUNNER).isEmpty(), "the answer is not a decision for a new run");
        var answer = run.takeValidationAnswer(jobId, RUNNER).orElseThrow();
        assertTrue(answer.goOn());
        assertEquals("the warning is known", answer.reason());
        assertTrue(run.takeValidationAnswer(jobId, RUNNER).isEmpty());
        assertEquals("the warning is known", records.validationAnswer(jobId).orElseThrow().reason());
        assertTrue(run.moveJob(jobId, "WAITING_FOR_PERSON", "RUNNING", "STARTED", RUNNER));
    }

    private static String decisionEngineJob(Ui2PostgresFixture fixture, String jobId) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                var row = st.executeQuery("select engine_job_id from rule_change_decision where job_id = '" + jobId
                        + "' and taken_at is null")) {
            assertTrue(row.next());
            return row.getString(1);
        }
    }

    /** A process that died between the two engine state changes: the change login finds its job and may end it. */
    private static void anEngineJobLeftExecutingIsFoundByItsRunOutLeaseAndEnded(Ui2PostgresFixture fixture,
            RuleChangeRunRepository run, JooqJobLeaseDao leases, String worker) throws SQLException {
        var dead = leases.claimNext(worker, List.of("rule_change_cp"), Duration.ofSeconds(60)).orElseThrow();
        assertTrue(leases.transitionState(dead.jobId(), dead.leaseEpoch(), "CLAIMED", "EXECUTING", "system:worker",
                "rule_change_run"));
        assertEquals(List.of(), run.leftExecuting(), "a process that holds its lease is not touched");
        assertFalse(run.endLeftExecuting(dead.jobId(), dead.leaseEpoch(), "COMPLETED", "DONE", RUNNER));
        endLease(fixture, dead.jobId());

        var left = run.leftExecuting();

        assertEquals(List.of(dead.jobId()),
                left.stream().map(RuleChangeRunRepository.LeftEngineJob::engineJobId).toList());
        assertEquals(dead.leaseEpoch(), left.get(0).leaseEpoch());
        assertFalse(run.endLeftExecuting(dead.jobId(), dead.leaseEpoch() + 1, "COMPLETED", "DONE", RUNNER));
        assertTrue(run.endLeftExecuting(dead.jobId(), dead.leaseEpoch(), "COMPLETED", "DONE", RUNNER));
        assertFalse(run.endLeftExecuting(dead.jobId(), dead.leaseEpoch(), "FAILED", "STOPPED", RUNNER));
        assertEquals(List.of(), run.leftExecuting());
        try (Connection db = fixture.migrateConnection()) {
            assertEquals(1L, Ui2Rows.count(db, "select count(*) from jobs where job_id = '" + dead.jobId()
                    + "' and state = 'COMPLETED' and outcome = 'COMPLETED' and terminal_reason = 'DONE' "
                    + "and finished_at is not null"));
        }
    }

    /**
     * The program died between the two engine state changes of a decision's run: while the engine job stays
     * {@code EXECUTING} the page takes the decision for one on its way. Once it is ended, a decision is claimed again.
     */
    private static void aWaitingJobCanBeDecidedAfterItsDecisionsRunDied(Ui2PostgresFixture fixture,
            RuleChangeRunRepository run, RuleChangeRunService service, JooqJobLeaseDao leases, String worker,
            String jobId, String engineJobId) throws SQLException {
        claimEngineJob(leases, worker, engineJobId, "EXECUTING");
        assertEquals(List.of(), run.leftExecuting(), "a process that holds its lease is not touched");
        assertEquals("ACTIVE", lastRun(service.run(jobId, false)).status());
        endLease(fixture, engineJobId);
        var left = run.leftExecuting();
        assertEquals(List.of(engineJobId),
                left.stream().map(RuleChangeRunRepository.LeftEngineJob::engineJobId).toList());
        assertEquals("TAKE_BACK", left.get(0).kind());
        assertEquals("WAITING_FOR_PERSON", left.get(0).jobState());
        var batches = run.batches(jobId);
        var requests = run.requests(jobId);

        assertTrue(run.endLeftExecuting(engineJobId, left.get(0).leaseEpoch(), "COMPLETED", "WAITING_FOR_PERSON",
                RUNNER));
        assertFalse(run.endLeftExecuting(engineJobId, left.get(0).leaseEpoch(), "COMPLETED", "WAITING_FOR_PERSON",
                RUNNER));

        var view = service.run(jobId, false);
        assertEquals("WAITING_FOR_PERSON", view.state());
        assertEquals("COMPLETED", lastRun(view).status());
        assertEquals(List.of("COMMIT_AGAIN", "TAKE_BACK"), view.decisions());
        assertEquals(batches, run.batches(jobId));
        assertEquals(requests, run.requests(jobId));

        service.decide(jobId, new RuleChangeJobApi.DecisionRequest("COMMIT_AGAIN", null, false), ACTOR);
        claimEngineJob(leases, worker, decisionEngineJob(fixture, jobId), "CLAIMED");
        assertEquals("COMMIT_AGAIN", run.takeDecision(jobId, RUNNER).orElseThrow());
        assertTrue(run.moveJob(jobId, "WAITING_FOR_PERSON", "RUNNING", "DECIDED", RUNNER));
    }

    /** Claims until {@code engineJobId} comes, ending the older queued ones, and leaves it in {@code state}. */
    private static void claimEngineJob(JooqJobLeaseDao leases, String worker, String engineJobId, String state) {
        for (int i = 0; i < 10; i++) {
            var next = leases.claimNext(worker, List.of("rule_change_cp"), Duration.ofSeconds(60)).orElseThrow();
            if (next.jobId().equals(engineJobId)) {
                if (!"CLAIMED".equals(state)) {
                    assertTrue(leases.transitionState(next.jobId(), next.leaseEpoch(), "CLAIMED", state,
                            "system:worker", "rule_change_run"));
                }
                return;
            }
            assertTrue(leases.transitionState(next.jobId(), next.leaseEpoch(), "CLAIMED", "REJECTED", "system:worker",
                    "job_claim", "RULE_CHANGE_NOT_APPROVED"));
        }
        throw new AssertionError("the engine job was never claimed");
    }

    private static RuleChangeJobApi.EngineRunView lastRun(RuleChangeJobApi.RunView view) {
        return view.runs().get(view.runs().size() - 1);
    }

    private static void endLease(Ui2PostgresFixture fixture, String engineJobId) throws SQLException {
        try (Connection db = fixture.appConnection()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.lease_end");
            try (Statement st = db.createStatement()) {
                assertEquals(1, st.executeUpdate("update jobs set lease_expires_at = now() - interval '1 second' "
                        + "where job_id = '" + engineJobId + "'"));
            }
            db.commit();
        }
    }

    private static void aCancelledEngineJobIsSeenByItsHolderAndAfterwards(Ui2PostgresFixture fixture,
            PersistenceJobLeaseRepository leases, String engineJobId, long leaseEpoch) throws SQLException {
        assertFalse(leases.cancelledByRequest(engineJobId, leaseEpoch));
        try (Connection db = fixture.appConnection()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.cancel");
            try (Statement st = db.createStatement()) {
                assertEquals(1, st.executeUpdate("update jobs set state = 'CANCELLED', cancel_requested = true, "
                        + "lease_expires_at = now() - interval '1 second' where job_id = '" + engineJobId + "'"));
            }
            db.commit();
        }
        assertTrue(leases.cancelledByRequest(engineJobId, leaseEpoch));
        assertTrue(leases.findCancelledAfterClaim(List.of("rule_change_cp")).stream()
                .anyMatch(found -> found.jobId().equals(engineJobId)));
    }

    private static void followUpNeedsProvenRulesAndAReason(RuleChangeRunService service, String source,
            String credential) {
        var delete = service.followUp(source, new RuleChangeJobApi.FollowUpRequest("DELETE", "delete them"), ACTOR);
        assertEquals("CHECKED", delete.state());
        assertEquals(1, delete.selectedRules(), "exactly the proven rules");
        var preview = service.preview(delete.jobId(), null);
        assertEquals("NOT_PROVEN_ON_FIREWALL", preview.reasonCode());
        assertEquals(0, preview.rulesWithoutDigest());
        refused("REASON_REQUIRED", () -> service.approve(delete.jobId(), approve(delete, 1, credential), ACTOR));
        var approved = service.approve(delete.jobId(), new RuleChangeJobApi.ApproveRequest(delete.digest(), 1,
                credential, false, "agreed with the policy owner"), ACTOR);
        assertEquals("APPROVED", approved.state());
        assertEquals("CANCELLED", service.cancel(delete.jobId(), ACTOR).state());
    }

    private static void transitionsAreTheSameInTheDatabase(Ui2PostgresFixture fixture) throws SQLException {
        Map<String, Map<String, java.util.Set<String>>> tables = Map.of("job", RuleChangeTransitions.JOB, "batch",
                RuleChangeTransitions.BATCH, "rule", RuleChangeTransitions.RULE);
        try (var db = fixture.migrateConnection(); var query = db.prepareStatement(
                "select ui2_rule_change_transition_allowed(?, ?, ?)")) {
            for (var table : tables.entrySet()) {
                for (String from : table.getValue().keySet()) {
                    for (String to : table.getValue().keySet()) {
                        query.setString(1, table.getKey());
                        query.setString(2, from);
                        query.setString(3, to);
                        try (var row = query.executeQuery()) {
                            assertTrue(row.next());
                            assertEquals(RuleChangeTransitions.allowed(table.getValue(), from, to), row.getBoolean(1),
                                    table.getKey() + " " + from + " -> " + to);
                        }
                    }
                }
            }
        }
    }

    private static RuleChangeRunService service(RuleChangeJobService jobs, RuleChangeJobRepository records,
            RuleChangeRunRepository runs, TransactionBoundary app, RuleChangeCopyStore copies,
            TopologyNamePseudonymizer names, Instant now) {
        return new RuleChangeRunService(jobs, records, runs, new RuleChangeSettingsRepository(app), copies,
                packages -> List.of(), names, new JobWindowPolicy(Clock.fixed(now, ZoneOffset.UTC), 360),
                new RuleChangeLock(true));
    }

    private static RuleChangeJobApi.JobRequest request(String name, String... lines) {
        return new RuleChangeJobApi.JobRequest(name, "DISABLE", List.of(lines), null, null,
                new RuleChangeJobApi.SettingsRequest(1, null, null, null, null, null, null));
    }

    private static RuleChangeJobApi.ApproveRequest approve(RuleChangeJobApi.JobView job, int count, String credential) {
        return new RuleChangeJobApi.ApproveRequest(job.digest(), count, credential, false, null);
    }

    private static void refused(String code, Runnable work) {
        assertEquals(code, assertThrows(RuntimeException.class, work::run).getMessage());
    }

    private static void denied(Ui2PostgresFixture fixture, String sql) throws SQLException {
        try (Connection db = fixture.appConnection(); Statement statement = db.createStatement()) {
            db.setAutoCommit(false);
            Ui2Rows.setAuditContext(db, ACTOR, "fixture.rule_change");
            assertThrows(SQLException.class, () -> statement.executeUpdate(sql), sql);
            db.rollback();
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
            st.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + ROLE + "') THEN "
                    + "CREATE ROLE " + ROLE + " NOLOGIN; END IF; END $$");
            st.execute("ALTER ROLE " + ROLE + " LOGIN PASSWORD '" + password + "'");
        }
        try (Connection migrate = fixture.migrateConnection(); Statement st = migrate.createStatement()) {
            st.execute("SELECT ui2_apply_change_role_grants()");
        }
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setUrl(fixture.databaseJdbcUrl());
        source.setUser(ROLE);
        source.setPassword(password);
        return new JooqTransactionBoundary(DSL.using(source, SQLDialect.POSTGRES));
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
}
