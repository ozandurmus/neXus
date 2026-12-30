package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;

/**
 * The job that writes new rules against the simulated management server ({@code RULE_CHANGE_JOBS_CONTRACT_V2} sections 4
 * and 6): the rehearsal, the publish, every stop, lost answers and a process that dies at any ledger row.
 */
class CpWriteRunTest extends CpWriteFixture {

    // ---- the rehearsal and the publish ----------------------------------------------------------------------------

    @Test
    void aRehearsalDoesEverythingUpToThePublishThenDiscardsAndRecordsWhatItSaw() {
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(ApprovedJobs.REHEARSAL_DONE, lastReason());
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        untouched();
        states(job, RuleStatus.TAKEN_BACK);
        assertEquals(List.of(RuleChangeRequestKind.CP_SET_COMMENT, RuleChangeRequestKind.CP_ADD_HOST,
                RuleChangeRequestKind.CP_ADD_RANGE, RuleChangeRequestKind.CP_ADD_TCP,
                RuleChangeRequestKind.CP_ADD_NETWORK, RuleChangeRequestKind.CP_ADD_UDP, RuleChangeRequestKind.CP_ADD,
                RuleChangeRequestKind.CP_ADD, RuleChangeRequestKind.CP_DISCARD),
                changing().stream().map(SimulatedManager.Request::kind).toList());
        assertEquals(changing().size(), records.rows("job-1").size());
        Map.of("T1 NAME_SEARCH_ANSWERED", "YES", "T4 HOST_READ_BACK_SAME", "YES", "T4 ADDRESS_RANGE_READ_BACK_SAME",
                "YES", "T5 SERVICE_UDP_MATCH_FOR_ANY_FALSE", "YES", "T6 PLACED_ABOVE", "YES", "T6 COMMENT_KEPT", "YES",
                "T7 LOCK_SEEN_BY_OTHERS", "LOCKED_BY_OTHER_SESSION", "T8 OWN_SESSIONS", "1", "T9 DISCARDED_CHANGES", "8",
                "T9 OBJECTS_GONE", "YES")
                .forEach((fact, value) -> assertEquals(value, records.facts.get("job-1 " + fact), fact));
        records.facts.keySet().forEach(fact -> assertFalse(fact.contains("tango"), fact));
    }

    @Test
    void aRealRunIsOnePublishProvenInANewSessionAndNothingIsInstalled() {
        records.rehearsed.add(MANAGER);
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(ApprovedJobs.PUBLISHED, lastReason());
        assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(0, count(RuleChangeRequestKind.CP_DISCARD));
        assertEquals(List.of("rule-above", FIRST, SECOND, "rule-wide", "rule-below"), names());
        CheckPointSimulator.Rule old = running("rule-wide");
        assertEquals(LABEL, old.comments());
        assertEquals(List.of(sourceNet), old.source());
        assertEquals(List.of(destinationNet), running(FIRST).destination());
        assertEquals(List.of(https, uid("tcp-8443-new")), running(FIRST).service());
        assertEquals(List.of(uid("host-tango-10")), running(SECOND).source());
        assertEquals(false, manager.publishedObject("udp-53-new").get("match-for-any"));
        states(job, RuleStatus.PROVEN);
        assertTrue(records.facts.isEmpty(), "facts are recorded by a rehearsal only");
        String added = changing().stream().filter(r -> r.kind() == RuleChangeRequestKind.CP_ADD).findFirst()
                .orElseThrow().body();
        assertTrue(added.contains("\"action\":\"Accept\""), added);
        assertFalse(added.contains("\"time\"") || added.contains("\"vpn\""), added);
    }

    @Test
    void theSameOrderTwiceWritesNothingTheSecondTime() {
        records.rehearsed.add(MANAGER);
        Plan plan = plan();
        ApprovedJob first = job("job-1", false, plan);
        ApprovedJob second = job("job-2", false, plan);
        assertEquals(JobStatus.DONE, run(first));
        int changed = changing().size();

        assertEquals(JobStatus.DONE, run(second));

        assertEquals(ApprovedJobs.ALREADY_THERE, lastReason());
        assertEquals(changed, changing().size());
        assertEquals(RuleStatus.PROVEN, records.item("job-2", 7).state());
        assertEquals("ALREADY_THERE", records.item("job-2", 8).note());
        assertEquals(RuleStatus.SKIPPED, records.item("job-2", 2).state());
        assertEquals(RuleStatus.SKIPPED, records.item("job-2", 1).state());
    }

    @Test
    void anExistingHostWithTheAddressIsUsedAndNotCreatedAgain() {
        String existing = manager.host("existing-10", "192.0.2.10");
        records.rehearsed.add(MANAGER);
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(0, count(RuleChangeRequestKind.CP_ADD_HOST));
        assertEquals(List.of(existing), running(SECOND).source());
        assertEquals("REUSED_BY_ADDRESS", records.item("job-1", 2).note());
        assertEquals(RuleStatus.SKIPPED, records.item("job-1", 2).state());
        assertEquals(existing, records.item("job-1", 2).managerUid());
        assertEquals("existing-10", records.usedNames.get("job-1/2"), "the job page names what was used instead");
    }

    // ---- the stops before anything is changed ---------------------------------------------------------------------

    /** What changes on the manager or in the records after the approval, and the reason the job stops with. */
    private enum Before {
        NO_REHEARSAL("REHEARSAL_REQUIRED"),
        EARLIER_SESSION("EARLIER_SESSION_HOLDS_CHANGES"), LOCKED("LOCKED_BY_ANOTHER_SESSION"),
        CHANGED_RULE("OLD_RULE_CHANGED"), OTHER_RULE_ABOVE("PLAN_CHANGED"), NAME_TAKEN("NAME_TAKEN"),
        WIDER("WOULD_BE_WIDER_SOURCE"), NO_GATE_ROW("GATE_ROW_MISSING");

        private final String reason;

        Before(String reason) {
            this.reason = reason;
        }
    }

    @ParameterizedTest
    @EnumSource(Before.class)
    void aStopBeforeTheFirstChangeSendsNothingThatChanges(Before stop) {
        records.rehearsed.add(MANAGER);
        Plan plan = plan();
        if (stop == Before.WIDER) {
            plan.objects.set(0, new RuleChangeDigest.WriteObject("host", "host-tango-10", "203.0.113.10", null));
        }
        ApprovedJob job = job("job-1", false, plan);
        switch (stop) {
            case NO_REHEARSAL -> records.rehearsed.clear();
            case EARLIER_SESSION -> manager.administrator(ACCOUNT, DOMAIN).set(layer, above, true, "left behind");
            case LOCKED -> assertTrue(manager.administrator("other-admin", DOMAIN).lock(anchor));
            case CHANGED_RULE -> manager.references(layer, anchor, "service", https);
            case OTHER_RULE_ABOVE -> manager.comment(layer, above, "see " + NUMBER);
            case NAME_TAKEN -> manager.host("host-tango-10", "192.0.2.99");
            case NO_GATE_ROW -> missingRows.add(RuleChangeRequestLine.W8);
            case WIDER -> {
            }
        }

        assertEquals(JobStatus.STOPPED, run(job));

        if (stop != Before.NO_GATE_ROW) {
            assertEquals(stop.reason, lastReason());
        }
        assertTrue(changing().isEmpty(), changing().toString());
        assertTrue(records.rows("job-1").isEmpty());
    }

    @Test
    void aMemberAddedToAReusedGroupSinceTheApprovalMakesTheNewRuleWider() {
        String inside = manager.host("host-inside", "192.0.2.77");
        String group = manager.group("grp-narrow", "group", inside);
        Plan plan = plan();
        plan.rules.set(1, rule(SECOND, List.of("uid:" + group), List.of("new:net-juliet-28"),
                List.of("new:udp-53-new")));
        ApprovedJob job = job("job-1", true, plan);
        manager.edit(group, "members", List.of(inside, manager.host("host-outside", "203.0.113.9")));

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("WOULD_BE_WIDER_SOURCE", lastReason());
        assertTrue(changing().isEmpty());
    }

    @Test
    void anObjectThatCannotBeReadAsAnAddressStopsTheJob() {
        String dynamic = manager.object("dynamic-tango", "dynamic-object");
        manager.references(layer, anchor, "source", dynamic);
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("CANNOT_BE_PROVEN_SOURCE", lastReason());
        assertTrue(changing().isEmpty());
    }

    // ---- the stops after a change: everything is discarded --------------------------------------------------------

    private enum After {
        WARNED_OBJECT("MANAGER_WARNED"), WARNED_RULE("MANAGER_WARNED"),
        REFUSED_RULE("REFUSED_generic_err_invalid_parameter"),
        PUBLISH_REFUSED("PUBLISH_REFUSED_generic_err_invalid_parameter"), PUBLISH_FAILED("PUBLISH_FAILED");

        private final String reason;

        After(String reason) {
            this.reason = reason;
        }
    }

    @ParameterizedTest
    @EnumSource(After.class)
    void aWarningARefusalOrAFailedPublishDiscardsEverything(After stop) {
        records.rehearsed.add(MANAGER);
        SimFault refused = SimFault.errorCode("generic_err_invalid_parameter", "synthetic");
        switch (stop) {
            case WARNED_OBJECT -> manager.warnCreationOf("range-tango");
            case WARNED_RULE -> manager.warnCreationOf(SECOND);
            case REFUSED_RULE -> manager.fault(RuleChangeRequestKind.CP_ADD, 2, refused);
            case PUBLISH_REFUSED -> manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, refused);
            case PUBLISH_FAILED -> manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.jobFails());
        }
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(stop.reason, lastReason());
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        untouched();
        assertTrue(IntStream.rangeClosed(1, 8).mapToObj(seq -> records.item("job-1", seq).state())
                .noneMatch(state -> state == RuleStatus.WRITTEN || state == RuleStatus.PROVEN
                        || state == RuleStatus.INTENT));
    }

    /** An answer that complains only in {@code blocking-errors} is a warned answer like any other. */
    @ParameterizedTest
    @ValueSource(strings = { "object", "rule", "comment" })
    void anAnswerWithOnlyBlockingErrorsPublishesNothing(String change) {
        records.rehearsed.add(MANAGER);
        switch (change) {
            case "object" -> manager.warnCreationOf("range-tango", "blocking-errors");
            case "rule" -> manager.warnCreationOf(SECOND, "blocking-errors");
            default -> manager.warnChangeOf(anchor, "blocking-errors");
        }
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("MANAGER_WARNED", lastReason());
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        untouched();
    }

    @Test
    void aCommentTheManagerCutsFailsTheProofAndIsDiscarded() {
        manager.close();
        world(new CpBehaviour(CpBehaviour.Comment.LONGER_CUT, LABEL.length(),
                CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY));
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("PROOF_NEW_RULE_DIFFERS", lastReason());
        assertEquals("NO", records.facts.get("job-1 T6 COMMENT_KEPT"));
        untouched();
    }

    @Test
    void aSwitchTurnedOffAfterAChangeSendsNothingMoreAndEndsUnclear() {
        manager.beforeRequest(RuleChangeRequestKind.CP_ADD, 1, () -> vendorOn = false);
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals(1, count(RuleChangeRequestKind.CP_ADD));
        assertEquals(0, count(RuleChangeRequestKind.CP_DISCARD));
    }

    @Test
    void aCancelledJobDiscardsWhatItsSessionHolds() {
        manager.beforeRequest(RuleChangeRequestKind.CP_ADD, 1, leases::cancel);
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.CANCELLED, run(job));

        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        untouched();
    }

    // ---- lost answers ---------------------------------------------------------------------------------------------

    /** The lost answer may have held a warning, so a label a read settles is never published. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aLostAnswerOfTheLabelIsSentOnceAndDiscarded(boolean rehearsal) {
        records.rehearsed.add(MANAGER);
        manager.fault(RuleChangeRequestKind.CP_SET_COMMENT, 1, SimFault.lostAfter());
        ApprovedJob job = job("job-1", rehearsal, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("LABEL_ANSWER_LOST", lastReason());
        assertEquals(List.of(RuleChangeRequestKind.CP_SET_COMMENT, RuleChangeRequestKind.CP_DISCARD),
                changing().stream().map(SimulatedManager.Request::kind).toList());
        assertEquals(RuleStatus.TAKEN_BACK, records.item("job-1", 1).state());
        untouched();
    }

    /** The lost answer may have held a warning, so a creation a read settles is never published. */
    @ParameterizedTest
    @EnumSource(value = RuleChangeRequestKind.class, names = {"CP_ADD_HOST", "CP_ADD_NETWORK", "CP_ADD_TCP",
            "CP_ADD"})
    void aCreationWhoseAnswerWasLostIsSentOnceAndDiscarded(RuleChangeRequestKind kind) {
        records.rehearsed.add(MANAGER);
        manager.fault(kind, 1, SimFault.lostAfter());
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("CREATION_ANSWER_LOST", lastReason());
        assertEquals(1, count(kind));
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        untouched();
    }

    // ---- what a real run needs from its rehearsal and the settings ------------------------------------------------

    @Test
    void theFactsARehearsalRecordsOpenNothingForTheSameOrder() {
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.DONE, run(job));

        Map<String, String> seen = records.facts.entrySet().stream().collect(Collectors.toMap(
                fact -> fact.getKey().substring("job-1 ".length()), Map.Entry::getValue));
        assertEquals(List.of(), RehearsalProof.open(job.write().orElseThrow().order(),
                new RehearsalProof.Rehearsal(seen, Set.of())));
    }

    @ParameterizedTest
    @CsvSource({"T7 LOCK_SEEN_BY_OTHERS,UNLOCKED", "T7 LOCK_SEEN_BY_OTHERS,NOT_SEEN", "T7 LOCK_SEEN_BY_OTHERS,UNKNOWN",
            "T8 SESSIONS_UNDERSTOOD,NO", "T6 UNSENT_VPN_IS_ANY,NO", "T5 SERVICE_UDP_MATCH_FOR_ANY_FALSE,NO",
            "T2 READ_GROUP,NO", "T9 OBJECTS_GONE,", "T4 HOST_READ_BACK_SAME,"})
    void aRealRunWithAnOpenRehearsalFactSendsNothing(String fact, String value) {
        records.rehearsed.add(MANAGER);
        if (value == null) {
            records.rehearsalFacts.remove(fact);
        } else {
            records.rehearsalFacts.put(fact, value);
        }
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("REHEARSAL_FACT_OPEN", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    @Test
    void anObjectTheRehearsalFoundIsNotCreatedByTheRealRun() {
        records.rehearsed.add(MANAGER);
        records.rehearsalReused.add("host-tango-10");
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("OBJECT_NOT_REHEARSED", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    /** No refusal by a number: above the day number and the job number the real run warns and publishes. */
    @Test
    void theDayNumberAndTheJobNumberWarnAndTheRealRunGoesOn() {
        records.rehearsed.add(MANAGER);
        records.dayLimit = 1;
        records.jobLimit = 1;

        assertEquals(JobStatus.DONE, run(job("job-1", false, plan())));

        assertEquals(ApprovedJobs.PUBLISHED, lastReason());
        assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));
        String window = String.join("\n", said);
        assertTrue(window.contains("the day number of 1 new rules is passed"), window);
        assertTrue(window.contains("the number of 1 new rules one job writes on this manager is passed"), window);
    }

    // ---- shapes that are not understood ---------------------------------------------------------------------------

    @Test
    void aListOfSessionsWithoutATotalIsNotNoSession() {
        records.rehearsed.add(MANAGER);
        manager.answerSessionsWithoutTotal();
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("NO_CLEAR_ANSWER_TO_A_READ", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    /** The manager writes the account its own way; the sign-in says which session is ours. */
    @ParameterizedTest
    @ValueSource(strings = {"SVC-Change", "tango\\svc-change"})
    void anEarlierSessionIsSeenUnderTheNameTheManagerReportsTheAccountBy(String reported) {
        records.rehearsed.add(MANAGER);
        manager.reportAccountAs(ACCOUNT, reported);
        manager.administrator(ACCOUNT, DOMAIN).set(layer, above, true, "left behind");
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("EARLIER_SESSION_HOLDS_CHANGES", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    @Test
    void anOwnSessionThatCannotBeToldApartStopsTheJob() {
        records.rehearsed.add(MANAGER);
        manager.reportAccountAs(ACCOUNT, "tango\\svc-change");
        manager.signInWithoutSessionUid();
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("OWN_SESSION_NOT_TOLD_APART", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"vpn", "content", "source-negate", "destination-negate", "service-negate",
            "content-negate"})
    void aMissingFlagOfTheNarrowedRuleIsNotUnrestricted(String field) {
        records.rehearsed.add(MANAGER);
        ApprovedJob job = job("job-1", false, plan());
        manager.omitFromRule(anchor, field);

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("OLD_RULE_CONDITION_NOT_SHOWN", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    @Test
    void aNegatedSourceThatEveryNewRuleReplacesIsWrittenWithoutTheNot() {
        records.rehearsed.add(MANAGER);
        String excluded = manager.network("net-excluded", "203.0.113.0", 24);
        manager.references(layer, anchor, "source", excluded);
        manager.negate(layer, anchor, "source");
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.DONE, run(job), records.reasons::toString);

        assertEquals(List.of("rule-above", FIRST, SECOND, "rule-wide", "rule-below"), names());
        assertEquals(List.of(uid("host-tango-10")), running(SECOND).source());
        assertEquals(List.of(excluded), running("rule-wide").source());
        changing().stream().filter(request -> request.kind() == RuleChangeRequestKind.CP_ADD)
                .forEach(request -> assertFalse(request.body().contains("negate"), request.body()));
    }

    @Test
    void aNewRuleWithAnExcludedAddressIsNeverWritten() {
        records.rehearsed.add(MANAGER);
        manager.negate(layer, anchor, "source");
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("WOULD_BE_WIDER_SOURCE", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    /** The first new rule keeps the destination; a negated service or content is never compared. */
    @ParameterizedTest
    @ValueSource(strings = {"destination", "service", "content"})
    void aNotThatStaysOrCannotBeComparedStopsTheJob(String column) {
        records.rehearsed.add(MANAGER);
        manager.negate(layer, anchor, column);
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("OLD_RULE_NEGATED", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    @Test
    void aNotSetAfterTheApprovalStopsTheJob() {
        records.rehearsed.add(MANAGER);
        ApprovedJob job = job("job-1", false, plan());
        manager.negate(layer, anchor, "source");

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("OLD_RULE_CHANGED", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    private static Stream<Arguments> notPlainServices() {
        return Stream.of(Arguments.of("protocol", Map.of("name", "synthetic")), Arguments.of("source-port", 1024L),
                Arguments.of("match-by-protocol-signature", true),
                Arguments.of("protocol-signature", Map.of("name", "synthetic")),
                Arguments.of("synthetic-matching-field", "x"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("notPlainServices")
    void aServiceThatIsNotAPlainPortStopsTheJob(String field, Object value) {
        records.rehearsed.add(MANAGER);
        manager.edit(https, field, value);
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("CANNOT_BE_PROVEN_SERVICE", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    // ---- an existing service with a protocol handler that the plan chose (Product Owner 2026-12-30) ---------------

    /** The narrowed rule holds these services; the chosen one stands on tcp 443 with a handler, as a predefined one does. */
    private String handled(String... oldServices) {
        String handled = manager.service("https", "service-tcp", "443");
        manager.edit(handled, "protocol", "HTTPS");
        manager.edit(handled, "match-by-protocol-signature", false);
        manager.references(layer, anchor, "service",
                oldServices.length == 0 ? new String[] {manager.service("svc-wide", "service-tcp", "1-9000")}
                        : oldServices);
        return handled;
    }

    private static RuleChangeDigest.WriteObject chosen(String uid) {
        return new RuleChangeDigest.WriteObject("service-tcp", "https", "443", uid);
    }

    /** One rule with the chosen service and a new one. */
    private Plan chosenPlan(String handled) {
        Plan plan = new Plan();
        plan.objects.add(object("host", "host-tango-10", "192.0.2.10"));
        plan.objects.add(object("service-tcp", "tcp-8443-new", "8443"));
        plan.objects.add(chosen(handled));
        plan.rules.add(rule(FIRST, List.of("new:host-tango-10"), List.of("same:net-juliet"),
                List.of("uid:" + handled, "new:tcp-8443-new")));
        return plan;
    }

    private RehearsalProof.Rehearsal seen(String jobId) {
        return new RehearsalProof.Rehearsal(records.facts.entrySet().stream()
                .filter(fact -> fact.getKey().startsWith(jobId + " ")).collect(Collectors.toMap(
                        fact -> fact.getKey().substring(jobId.length() + 1), Map.Entry::getValue)), Set.of());
    }

    @Test
    void aRehearsalWithAChosenServiceCreatesOnlyTheNewOneAndOpensTheRealRun() {
        String handled = handled();
        ApprovedJob job = job("job-1", true, chosenPlan(handled));

        assertEquals(JobStatus.DONE, run(job), records.reasons::toString);

        assertEquals(1, count(RuleChangeRequestKind.CP_ADD_TCP));
        assertEquals(List.of(), RehearsalProof.open(job.write().orElseThrow().order(), seen("job-1")));
        assertEquals(handled, uid("https"));
        untouched();
    }

    @Test
    void aPublishedJobUsesTheChosenServiceAndTheSameOrderIsThenAlreadyThere() {
        records.rehearsed.add(MANAGER);
        String handled = handled();
        ApprovedJob first = job("job-1", false, chosenPlan(handled));
        ApprovedJob second = job("job-2", false, chosenPlan(handled));

        assertEquals(JobStatus.DONE, run(first), records.reasons::toString);

        assertEquals(ApprovedJobs.PUBLISHED, lastReason());
        assertEquals(List.of(handled, uid("tcp-8443-new")), running(FIRST).service());
        states(first, RuleStatus.PROVEN);
        assertEquals(1, count(RuleChangeRequestKind.CP_ADD_TCP));
        int changed = changing().size();

        assertEquals(JobStatus.DONE, run(second));

        assertEquals(ApprovedJobs.ALREADY_THERE, lastReason());
        assertEquals(changed, changing().size());
    }

    /** Also under an old rule with service Any, where the proof of the ports alone would not see it. */
    @ParameterizedTest
    @CsvSource({"source-port,1024,false", "source-port,1024,true", "port,444,false", "port,444,true"})
    void aChosenServiceThatIsNoLongerAsPlannedStopsTheJob(String field, String value, boolean any) {
        records.rehearsed.add(MANAGER);
        String handled = any ? handled(uid("Any")) : handled();
        ApprovedJob job = job("job-1", false, chosenPlan(handled));
        manager.edit(handled, field, value);

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("PLAN_CHANGED", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"match-by-protocol-signature", "synthetic-matching-field"})
    void aChosenServiceThatMatchesByMoreThanItsPortIsNotProven(String field) {
        records.rehearsed.add(MANAGER);
        String handled = handled();
        ApprovedJob job = job("job-1", false, chosenPlan(handled));
        manager.edit(handled, field, true);

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("CANNOT_BE_PROVEN_SERVICE", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    @Test
    void aChosenServiceOutsideTheOldRuleIsWider() {
        records.rehearsed.add(MANAGER);
        ApprovedJob job = job("job-1", false, chosenPlan(handled(alternative)));

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("WOULD_BE_WIDER_SERVICE", lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
    }

    /** The old rule's other service cannot be read as a port, and need not be: the chosen one is in the old rule itself. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aChosenServiceTheOldRuleHoldsItselfIsInside(boolean inGroup) {
        String other = manager.service("syslog", "service-udp", "514");
        manager.edit(other, "protocol", "SYSLOG");
        String handled = handled();
        manager.references(layer, anchor, "service", other,
                inGroup ? manager.group("grp-web", "service-group", handled) : handled);
        Plan plan = chosenPlan(handled);
        plan.objects.remove(1);
        plan.rules.set(0, rule(FIRST, List.of("new:host-tango-10"), List.of("same:net-juliet"),
                List.of("uid:" + handled)));
        ApprovedJob job = job("job-1", true, plan);

        assertEquals(JobStatus.DONE, run(job), records.reasons::toString);

        assertEquals(List.of(), RehearsalProof.open(job.write().orElseThrow().order(), seen("job-1")));
        untouched();
    }

    @Test
    void aChosenServiceThatChangesDuringTheRunFailsTheProof() {
        records.rehearsed.add(MANAGER);
        String handled = handled();
        ApprovedJob job = job("job-1", false, chosenPlan(handled));
        manager.beforeRequest(RuleChangeRequestKind.CP_ADD, 1, () -> manager.edit(handled, "source-port", "1024"));

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("PROOF_OBJECT_DIFFERS", lastReason());
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        untouched();
    }

    // ---- the manager's own text -----------------------------------------------------------------------------------

    @Test
    void whatTheManagerSaidToARefusedObjectIsKeptWithItsItem() {
        manager.refusalsAlsoSay("warnings", "a synthetic service uses the port");
        manager.fault(RuleChangeRequestKind.CP_ADD_TCP, 1,
                SimFault.errorCode("err_validation_failed", "Validation failed\nwith 1 warning"));
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("REFUSED_err_validation_failed", lastReason());
        assertEquals("REFUSED_err_validation_failed", records.item("job-1", 4).note());
        List<String> words = said.stream().filter(line -> line.contains(RuleChangeLiveLines.MANAGER_REFUSAL)).toList();
        assertEquals(1, words.size(), said::toString);
        assertTrue(words.get(0).contains(RuleChangeLiveLines.refusal("item-4",
                "Validation failed with 1 warning; warnings: a synthetic service uses the port")), words::toString);
        untouched();
    }

    @Test
    void aRefusedSignInKeepsItsCodeOnly() {
        // The approval signed in once before the run.
        ApprovedJob job = job("job-1", true, plan());
        manager.fault(RuleChangeRequestKind.CP_LOGIN, 2, SimFault.errorCode("err_login_failed", "synthetic sign-in text"));

        assertEquals(JobStatus.STOPPED, run(job));

        assertFalse(String.join("\n", said).contains("synthetic sign-in text"), said::toString);
    }

    @Test
    void theFieldsThatMatchNothingLeaveAServicePlain() {
        records.rehearsed.add(MANAGER);
        manager.edit(https, "match-by-protocol-signature", false);
        manager.edit(https, "session-timeout", 3600L);
        manager.edit(https, "aggressive-aging", Map.of("enable", true));
        manager.edit(https, "comments", "synthetic");
        ApprovedJob job = job("job-1", false, plan());

        assertEquals(JobStatus.DONE, run(job));
    }

    @ParameterizedTest
    @EnumSource(value = RuleChangeRequestKind.class, names = {"CP_SET_COMMENT", "CP_ADD_HOST", "CP_ADD"})
    void aLostRequestNoReadShowsIsUnclearAndDiscarded(RuleChangeRequestKind kind) {
        manager.fault(kind, 1, SimFault.lostBefore());
        ApprovedJob job = job("job-1", true, plan());

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals(1, count(kind));
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        untouched();
    }

    private enum Unproven {
        ANSWER_LOST("PUBLISH_UNCLEAR"), PARTLY("PUBLISH_PARTIAL"), NO_END("PUBLISH_END_NOT_SEEN"),
        NOT_READ_BACK("PUBLISHED_STATE_NOT_PROVEN");

        private final String reason;

        Unproven(String reason) {
            this.reason = reason;
        }
    }

    @ParameterizedTest
    @EnumSource(Unproven.class)
    void aPublishThatIsNotProvenIsNeverRepeatedOrDiscarded(Unproven how) {
        records.rehearsed.add(MANAGER);
        switch (how) {
            case ANSWER_LOST -> manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.lostAfter());
            case PARTLY -> manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.jobPartly());
            case NO_END -> manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.jobNeverEnds());
            case NOT_READ_BACK -> manager.fault(RuleChangeRequestKind.CP_LOGIN, 3,
                    SimFault.errorCode("err_login_failed", "synthetic"));
        }
        // The approval signed in once before the run.
        ApprovedJob job = job("job-1", false, plan(), Duration.ofSeconds(2));

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals(how.reason, lastReason());
        assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(0, count(RuleChangeRequestKind.CP_DISCARD));
        states(job, RuleStatus.UNCLEAR);
    }

    @Test
    void aComparisonOfAnUnclearJobOnlyReads() {
        records.rehearsed.add(MANAGER);
        manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.lostAfter());
        ApprovedJob job = job("job-1", false, plan());
        assertEquals(JobStatus.UNCLEAR, run(job));
        manager.finishTasks();
        int changed = changing().size();

        records.decide("job-1", Decision.COMPARE);
        execute("engine-" + engineJobs);

        assertEquals(changed, changing().size());
        assertEquals("COMPARE_WANTED_STATE", records.item("job-1", 7).note());
        assertEquals("COMPARE_WANTED_STATE", records.item("job-1", 1).note());
    }

    // ---- a process that dies --------------------------------------------------------------------------------------

    /** The label, five objects, two rules and the discard or the publish. */
    static Stream<Arguments> ledgerRows() {
        return Stream.of(true, false).flatMap(rehearsal -> IntStream.rangeClosed(1, 9).boxed()
                .flatMap(row -> Stream.of(InMemoryRunRecords.Kill.values())
                        .map(kill -> Arguments.of(rehearsal, row, kill))));
    }

    @ParameterizedTest(name = "rehearsal {0} row {1} {2}")
    @MethodSource("ledgerRows")
    void aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven(boolean rehearsal, int row,
            InMemoryRunRecords.Kill kill) {
        records.rehearsed.add(MANAGER);
        ApprovedJob job = job("job-1", rehearsal, plan());
        records.approve("engine-9", job);
        records.killAt(row, kill);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute("engine-9"));
        int sent = changing().size();
        assertEquals(row - (kill == InMemoryRunRecords.Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST ? 1 : 0), sent);
        manager.finishTasks();

        execute("engine-9");

        assertEquals(sent, changing().size(), "the restart sends nothing that changes");
        JobStatus status = records.job("job-1");
        boolean published = count(RuleChangeRequestKind.CP_PUBLISH) == 1;
        // Only an accepted publish or discard leaves something a read can prove.
        boolean provable = row == 9 && kill == InMemoryRunRecords.Kill.AFTER_THE_COMPLETION;
        assertEquals(provable ? rehearsal ? JobStatus.STOPPED : JobStatus.DONE : JobStatus.UNCLEAR, status);
        if (!published) {
            assertEquals(List.of("rule-above", "rule-wide", "rule-below"), names());
        }
        for (int seq = 1; seq <= 8; seq++) {
            RuleStatus state = records.item("job-1", seq).state();
            assertFalse(state == RuleStatus.PROVEN && status != JobStatus.DONE, "proven without proof: " + seq);
            assertFalse(state == RuleStatus.TAKEN_BACK && !(rehearsal && provable), "taken back unproven: " + seq);
        }
    }
}
