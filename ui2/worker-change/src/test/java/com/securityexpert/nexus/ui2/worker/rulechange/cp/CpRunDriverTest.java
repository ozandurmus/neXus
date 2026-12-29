package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.EngineLeases;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.ManagerCertificateTrust;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Action;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedRule;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Settings;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger.Step;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleChangeRun;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.BatchStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.LeftExecuting;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;

/**
 * The Check Point run against the simulated management server, contract section 10 item 2. The gate rows, the switches
 * and the job records exist in this test only.
 */
class CpRunDriverTest {

    private static final String DOMAIN = "DOM-TANGO";
    private static final String OTHER_DOMAIN = "DOM-JULIET";
    private static final String ACCOUNT = "svc-change";
    private static final String PASSWORD = "p-" + UUID.randomUUID();
    private static final CpBehaviour BEHAVIOUR = new CpBehaviour(CpBehaviour.Comment.ANY_LENGTH, 40,
            CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY);

    private CheckPointSimulator manager;
    private InMemoryRunRecords records;
    private EngineLeases leases;
    private String layer;
    private String otherLayer;
    private List<String> rules;
    private final Set<RuleChangeRequestLine> missingRows = new LinkedHashSet<>();
    private volatile boolean vendorOn = true;
    private String account = ACCOUNT;
    private String pinned;
    private int engineJobs;
    /** The text of every note of the live view. */
    private final List<String> notes = new ArrayList<>();
    /** What the job's records say: the packages a layer's rules were listed under. */
    private List<String> packageNames = List.of("Standard");
    /** The inline layer of a test that has one. */
    private String innerLayer;

    @BeforeEach
    void start() {
        manager = new CheckPointSimulator(BEHAVIOUR);
        manager.keepConnections();
        manager.account(ACCOUNT, PASSWORD, true);
        manager.account("svc-read", PASSWORD, false);
        manager.account("other-admin", PASSWORD, true);
        layer = manager.layer(DOMAIN, "Network");
        manager.policyPackage(DOMAIN, "Standard", layer);
        rules = Stream.of("rule-a", "rule-b", "rule-c", "rule-d", "rule-e")
                .map(name -> manager.rule(layer, "Servers", name)).toList();
        otherLayer = manager.layer(OTHER_DOMAIN, "Network");
        manager.policyPackage(OTHER_DOMAIN, "Standard", otherLayer);
        manager.rule(otherLayer, null, "rule-z");
        records = new InMemoryRunRecords();
        leases = new EngineLeases();
        pinned = manager.certificate().fingerprintSha256();
        vendorOn = true;
        account = ACCOUNT;
        packageNames = List.of("Standard");
        missingRows.clear();
    }

    @AfterEach
    void noRequestOutsideTheContract() {
        manager.close();
    }

    private void again() {
        manager.close();
        start();
    }

    // ---- the four changes -----------------------------------------------------------------------------------------

    @Test
    void aDisableIsOnePublishProvenInANewSessionAndItsLedgerRowsAreTheRequestsSent() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(List.of(true, false, false, true, true), enabled());
        assertEquals("Disabled by job-1", manager.running(layer).get(1).comments());
        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
        assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(0, count(RuleChangeRequestKind.CP_DISCARD));
        assertEquals(changing().stream().map(r -> sha256(r.body())).toList(),
                records.rows("job-1").stream().map(ChangeLedger.Row::requestSha256).toList(),
                "one row per changing request, in the order sent");
        List<SimulatedManager.Request> afterPublish = manager.requests()
                .subList(manager.kinds().indexOf(RuleChangeRequestKind.CP_PUBLISH) + 1, manager.requests().size());
        SimulatedManager.Request proof = afterPublish.stream()
                .filter(r -> r.kind() == RuleChangeRequestKind.CP_SHOW_RULE).findFirst().orElseThrow();
        assertNotEquals(changing().get(0).headers().get("x-chkp-sid"), proof.headers().get("x-chkp-sid"));
        assertEquals(JobState.COMPLETED, leases.state);
        assertEquals(List.of("STARTED", "BATCH_COMMITTED", "FINISHED"), records.notices);
    }

    @Test
    void enableAgainReturnsTheOldStateAndTheOldComment() {
        manager.comment(layer, rules.get(1), "kept");
        run(job("job-1", Action.DISABLE, 1, 2));
        assertEquals("kept Disabled by job-1", manager.running(layer).get(1).comments());
        ApprovedJob enable = jobFrom("job-2", Action.ENABLE, "job-1", 1, 2);

        assertEquals(JobStatus.DONE, run(enable));

        assertEquals(List.of(true, true, true, true, true), enabled());
        assertEquals("kept", manager.running(layer).get(1).comments());
        assertEquals("", manager.running(layer).get(2).comments());
        statuses(enable, RuleStatus.PROVEN, RuleStatus.PROVEN);
    }

    @Test
    void aDeleteAndACreateAgainPutEveryRuleBackToItsPlace() {
        run(job("job-1", Action.DISABLE, 1, 2, 4));
        List<CheckPointSimulator.Rule> before = manager.running(layer);
        ApprovedJob delete = jobFrom("job-2", Action.DELETE, "job-1", 1, 2, 4);

        assertEquals(JobStatus.DONE, run(delete));
        assertEquals(List.of("rule-a", "rule-d"), names());

        ApprovedJob create = new ApprovedJob("job-3", Action.CREATE, RuleChangeVendor.CHECK_POINT, "manager-1",
                "credential-1", delete.settings(), Optional.of("job-2"), delete.batches());
        assertEquals(JobStatus.DONE, run(create));

        assertEquals(List.of("rule-a", "rule-b", "rule-c", "rule-d", "rule-e"), names());
        assertEquals(before.stream().map(CpRunDriverTest::content).toList(),
                manager.running(layer).stream().map(CpRunDriverTest::content).toList());
        statuses(create, RuleStatus.PROVEN, RuleStatus.PROVEN, RuleStatus.PROVEN);
    }

    @Test
    void theComparisonOfAnUnclearJobReportsWhatStandsAndDecidesNothing() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.lostAfter());
        assertEquals(JobStatus.UNCLEAR, run(job));
        int changes = changing().size();

        records.decide("job-1", com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision.COMPARE);
        execute("engine-1");

        assertEquals(JobStatus.UNCLEAR, records.job("job-1"));
        assertEquals("COMPARE_WANTED_STATE", records.note("job-1", 1, rules.get(1)));
        assertEquals("COMPARE_WANTED_STATE", records.note("job-1", 1, rules.get(2)));
        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
        assertEquals(changes, changing().size(), "reads only");
        assertEquals(JobState.COMPLETED, leases.state);
    }

    @Test
    void aDisableWithALostEndIsComparedSettledAndEnabledAgainFromWhatWasRead() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.lostAfter());
        assertEquals(JobStatus.UNCLEAR, run(job));
        records.decide("job-1", com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision.COMPARE);
        execute("engine-1");
        assertTrue(records.moveJob("job-1", JobStatus.UNCLEAR, JobStatus.STOPPED, "SETTLED"));
        manager.finishTasks();

        // What the follow-up job is approved with: the digests the comparison recorded, not a new read.
        List<ApprovedRule> proven = job.batches().get(0).rules().stream().map(rule -> new ApprovedRule(rule.uid(),
                rule.name(), rule.rulebase(), records.proven.get(rule.uid()))).toList();
        ApprovedJob enable = new ApprovedJob("job-2", Action.ENABLE, RuleChangeVendor.CHECK_POINT, "manager-1",
                "credential-1", new Settings(Optional.empty(), false, job.settings().commitWait(), 5),
                Optional.of("job-1"), List.of(new ApprovedBatch(1, DOMAIN, proven)));

        assertEquals(JobStatus.DONE, run(enable));

        assertEquals(List.of(true, true, true, true, true), enabled());
        statuses(enable, RuleStatus.PROVEN, RuleStatus.PROVEN);
    }

    @Test
    void aPublishedChangeThatCouldNotBeReadIsFoundByTheComparison() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        // The approval above signed in already: the run's write sign-in is the next one, its proof sign-in the one after.
        long logins = count(RuleChangeRequestKind.CP_LOGIN);
        long logouts = count(RuleChangeRequestKind.CP_LOGOUT);
        manager.fault(RuleChangeRequestKind.CP_LOGIN, (int) logins + 2,
                SimFault.errorCode("generic_err_invalid_parameter", "no"));
        assertEquals(JobStatus.UNCLEAR, run(job));
        assertEquals(List.of(), manager.unfiredFaults());
        assertEquals(List.of(true, false, false, true, true), enabled());
        statuses(job, RuleStatus.UNCLEAR, RuleStatus.UNCLEAR);
        assertEquals("PUBLISHED_STATE_NOT_READ", lastReason());
        assertEquals(logouts + 1, count(RuleChangeRequestKind.CP_LOGOUT), "no sign-out without a session");
        int changes = changing().size();

        records.decide("job-1", com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision.COMPARE);
        execute("engine-1");

        assertEquals("COMPARE_WANTED_STATE", records.note("job-1", 1, rules.get(1)));
        assertEquals("COMPARE_WANTED_STATE", records.note("job-1", 1, rules.get(2)));
        assertEquals(changes, changing().size(), "reads only");
        // A comparison that ended is what makes the service offer "settle".
        assertEquals(JobState.COMPLETED, leases.state);
    }

    @Test
    void aRuleSomebodyEditedAfterAnUnclearPublishIsNeitherWantedNorEarlier() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.lostAfter());
        assertEquals(JobStatus.UNCLEAR, run(job));
        // The publish whose answer was lost goes on; our lock is free when it ends.
        manager.finishTasks();
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        assertTrue(other.set(layer, rules.get(1), false, "edited"));
        other.publish();

        records.decide("job-1", com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision.COMPARE);
        execute("engine-1");

        assertEquals("COMPARE_NEITHER", records.note("job-1", 1, rules.get(1)));
        assertEquals("COMPARE_WANTED_STATE", records.note("job-1", 1, rules.get(2)));
        statuses(job, RuleStatus.UNCLEAR, RuleStatus.PROVEN);
        assertFalse(records.proven.containsKey(rules.get(1)));
        assertTrue(records.proven.containsKey(rules.get(2)));
    }

    // ---- a large job (PO 2026-12-28: warned about, not refused) ----------------------------------------------------

    @Test
    void aJobOfMoreThanTwoThousandRulesRunsInItsBatchesAndARefusalInTheMiddleSkipsOnlyThatRule() {
        List<String> uids = IntStream.rangeClosed(1, 2_001)
                .mapToObj(n -> manager.rule(layer, "Servers", "bulk-" + n)).toList();
        CpRuleChangeClient client = client(DOMAIN, gates(Set.of()), () -> true);
        CpSession session = client.login(ACCOUNT, PASSWORD.toCharArray(), "approval", "approval", true)
                .accepted().orElseThrow();
        List<ApprovedRule> approved = IntStream.range(0, uids.size()).mapToObj(n -> new ApprovedRule(uids.get(n),
                "bulk-" + (n + 1), layer, client.showAccessRule(session, layer, uids.get(n)).accepted()
                        .flatMap(CpRule::comparisonDigest).orElseThrow())).toList();
        client.logout(session);
        List<ApprovedBatch> batches = IntStream.range(0, 5).mapToObj(b -> new ApprovedBatch(b + 1, DOMAIN,
                approved.subList(b * 500, Math.min(approved.size(), (b + 1) * 500)))).toList();
        ApprovedJob job = new ApprovedJob("job-1", Action.DISABLE, RuleChangeVendor.CHECK_POINT, "manager-1",
                "credential-1", new Settings(Optional.of("Disabled by job-1"), false,
                        TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                Optional.empty(), batches);
        manager.fault(RuleChangeRequestKind.CP_DISABLE, 1_201,
                SimFault.errorCode("generic_err_invalid_parameter", "no"));

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(5, count(RuleChangeRequestKind.CP_PUBLISH), "one publish per batch");
        assertEquals(0, count(RuleChangeRequestKind.CP_DISCARD));
        for (ApprovedBatch batch : batches) {
            assertEquals(BatchStatus.DONE, records.batch("job-1", batch.number()));
            for (ApprovedRule rule : batch.rules()) {
                assertEquals(rule.name().equals("bulk-1201") ? RuleStatus.REFUSED : RuleStatus.PROVEN,
                        records.rule("job-1", batch.number(), rule.uid()), rule.name());
            }
        }
        assertEquals(2_000, manager.running(layer).stream().filter(rule -> !rule.enabled()).count());
    }

    /**
     * Speed note 2026-12-29 (RULE_CHANGE_JOBS_SPEED_2026_12_29.md): a disable of 50 rules in five layers of one policy
     * package sends exactly these requests. Before that note the package was read once per layer (5); now once (1). Every
     * per-rule read, write and proof of contract section 6.2 is still there: three reads and one write per rule.
     */
    @Test
    void aDisableOfFiftyRulesInFiveLayersOfOnePackageReadsThePackageOnce() {
        List<String> layers = IntStream.rangeClosed(1, 5).mapToObj(n -> manager.layer(DOMAIN, "Speed-" + n)).toList();
        manager.policyPackage(DOMAIN, "Standard", Stream.concat(Stream.of(layer), layers.stream())
                .toArray(String[]::new));
        List<ApprovedRule> approved = new ArrayList<>();
        for (int l = 0; l < layers.size(); l++) {
            for (int n = 1; n <= 10; n++) {
                String name = "speed-" + (l + 1) + "-" + n;
                approved.add(approval(DOMAIN, layers.get(l), manager.rule(layers.get(l), "Servers", name), name));
            }
        }
        ApprovedJob job = new ApprovedJob("job-1", Action.DISABLE, RuleChangeVendor.CHECK_POINT, "manager-1",
                "credential-1", new Settings(Optional.of("Disabled by job-1"), false,
                        TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                Optional.empty(), List.of(new ApprovedBatch(1, DOMAIN, approved)));
        int before = manager.requests().size();

        assertEquals(JobStatus.DONE, run(job));

        Map<RuleChangeRequestKind, Long> sent = manager.kinds().subList(before, manager.kinds().size()).stream()
                .filter(kind -> kind != RuleChangeRequestKind.CP_SHOW_TASK)
                .collect(Collectors.groupingBy(kind -> kind, Collectors.counting()));
        assertEquals(Map.of(RuleChangeRequestKind.CP_LOGIN, 2L, RuleChangeRequestKind.CP_LOGOUT, 2L,
                RuleChangeRequestKind.CP_SHOW_PACKAGE, 1L, RuleChangeRequestKind.CP_SHOW_RULEBASE, 5L,
                RuleChangeRequestKind.CP_SHOW_RULE, 150L, RuleChangeRequestKind.CP_DISABLE, 50L,
                RuleChangeRequestKind.CP_PUBLISH, 1L), sent);
        assertEquals(211L, sent.values().stream().mapToLong(Long::longValue).sum(),
                "215 before the speed note: one package read per layer");
        for (ApprovedRule rule : approved) {
            assertEquals(RuleStatus.PROVEN, records.rule("job-1", 1, rule.uid()), rule.name());
        }
        for (String uid : layers) {
            assertTrue(manager.running(uid).stream().noneMatch(CheckPointSimulator.Rule::enabled));
        }
    }

    // ---- what is skipped ------------------------------------------------------------------------------------------

    @Test
    void aLockedAChangedAndAReplacedRuleAreSkippedByName() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2, 3, 4);
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        other.delete(layer, rules.get(2));
        other.set(layer, rules.get(3), true, "edited");
        other.set(layer, rules.get(3), false, "edited");
        other.publish();
        manager.rule(layer, "Servers", "rule-c");
        CheckPointSimulator.Administrator holder = manager.administrator("other-admin", DOMAIN);
        holder.lock(rules.get(1));

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.SKIPPED, RuleStatus.SKIPPED, RuleStatus.SKIPPED, RuleStatus.PROVEN);
        assertEquals("LOCKED_BY_ANOTHER_SESSION", records.note("job-1", 1, rules.get(1)));
        assertEquals("NOT_FOUND", records.note("job-1", 1, rules.get(2)));
        assertEquals("ALREADY_DISABLED", records.note("job-1", 1, rules.get(3)));
    }

    @Test
    void aRuleChangedWhileTheJobHoldsOtherRulesIsSkipped() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.afterRequest(numberOf(job, RuleChangeRequestKind.CP_DISABLE, 1), () -> {
            CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
            other.set(layer, rules.get(2), true, "edited meanwhile");
            other.publish();
        });

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.PROVEN, RuleStatus.SKIPPED);
        assertEquals("CHANGED_SINCE_APPROVAL", records.note("job-1", 1, rules.get(2)));
    }

    @Test
    void aRuleWhoseTrackInstallOnOrTimeChangedAfterTheApprovalIsSkipped() {
        ApprovedJob job = job("job-1", Action.DISABLE, 0, 1, 2, 3, 4);
        manager.track(layer, rules.get(0), "accounting", true);
        manager.track(layer, rules.get(1), "type", "None");
        manager.references(layer, rules.get(2), "install-on", manager.object("gw-tango", "simple-gateway"));
        manager.references(layer, rules.get(3), "time", manager.object("time-tango", "time"));

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.SKIPPED, RuleStatus.SKIPPED, RuleStatus.SKIPPED, RuleStatus.SKIPPED,
                RuleStatus.PROVEN);
        for (int index = 0; index < 4; index++) {
            assertEquals("CHANGED_SINCE_APPROVAL", records.note("job-1", 1, rules.get(index)), "rule " + index);
        }
        assertEquals(List.of(true, true, true, true, false), enabled());
    }

    // ---- the policy package of a layer ----------------------------------------------------------------------------

    @Test
    void aPackageNameTheManagerDoesNotHaveStopsBeforeAnyChange() {
        stopsBeforeAnyChange(List.of("Gone"), "PACKAGE_NOT_ON_MANAGER");
    }

    @Test
    void aPackageThatDoesNotHoldTheLayerStopsBeforeAnyChange() {
        manager.policyPackage(DOMAIN, "Other", manager.layer(DOMAIN, "Other"));
        stopsBeforeAnyChange(List.of("Other"), "LAYER_NOT_IN_PACKAGE");
    }

    @Test
    void aLayerListedUnderTwoPackagesStopsBeforeAnyChange() {
        manager.policyPackage(DOMAIN, "Second", layer);
        stopsBeforeAnyChange(List.of("Standard", "Second"), "LAYER_IN_SEVERAL_PACKAGES");
    }

    @Test
    void aLayerListedUnderNoPackageStopsBeforeAnyChange() {
        stopsBeforeAnyChange(List.of(), "PACKAGE_NOT_KNOWN");
    }

    private void stopsBeforeAnyChange(List<String> listedUnder, String reason) {
        ApprovedJob job = job("job-1", Action.DISABLE, 1);
        packageNames = listedUnder;

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(reason, lastReason());
        assertEquals(List.of(), changing());
        assertEquals(List.of(true, true, true, true, true), enabled());
    }

    // ---- a rule inside an inline layer -----------------------------------------------------------------------------

    @Test
    void aRuleInAnInlineLayerIsDisabledAndEnabledAgainAfterTheOneRuleThatOpensItProvesTheLayer() {
        List<String> inner = inlineLayer(2);
        ApprovedJob disable = innerJob("job-1", Action.DISABLE, Optional.empty(), inner.get(1));

        assertEquals(JobStatus.DONE, run(disable));

        assertEquals(List.of(true, false, true), innerEnabled());
        assertEquals("Disabled by job-1", manager.running(innerLayer).get(1).comments());
        assertEquals(List.of(true, true, true, true, true), enabled(), "the ordered layer is not touched");
        statuses(disable, RuleStatus.PROVEN);
        assertEquals(List.of(innerLayer), changing().stream()
                .filter(r -> r.kind() == RuleChangeRequestKind.CP_DISABLE).map(r -> r.params().get("layer")).toList());
        assertEquals(List.of(layer, innerLayer), manager.requests().stream()
                .filter(r -> r.kind() == RuleChangeRequestKind.CP_SHOW_RULEBASE).map(r -> r.params().get("uid"))
                .distinct().toList(), "the package's own layer first, then the inline layer");
        assertEquals(1, count(RuleChangeRequestKind.CP_SHOW_PACKAGE));
        assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));

        ApprovedJob enable = innerJob("job-2", Action.ENABLE, Optional.of("job-1"), inner.get(1));
        assertEquals(JobStatus.DONE, run(enable));
        assertEquals(List.of(true, true, true), innerEnabled());
        assertEquals("", manager.running(innerLayer).get(1).comments());
    }

    @Test
    void aRuleInAnInlineLayerIsDeletedAndCreatedAgainInItsPlace() {
        List<String> inner = inlineLayer(2);
        run(innerJob("job-1", Action.DISABLE, Optional.empty(), inner.get(1)));
        List<CheckPointSimulator.Rule> before = manager.running(innerLayer);
        ApprovedJob delete = innerJob("job-2", Action.DELETE, Optional.of("job-1"), inner.get(1));

        assertEquals(JobStatus.DONE, run(delete));
        assertEquals(List.of("inner-a", "inner-c"), manager.running(innerLayer).stream()
                .map(CheckPointSimulator.Rule::name).toList());
        assertEquals(List.of(innerLayer), changing().stream()
                .filter(r -> r.kind() == RuleChangeRequestKind.CP_DELETE).map(r -> r.params().get("layer")).toList());

        ApprovedJob create = new ApprovedJob("job-3", Action.CREATE, RuleChangeVendor.CHECK_POINT, "manager-1",
                "credential-1", delete.settings(), Optional.of("job-2"), delete.batches());
        assertEquals(JobStatus.DONE, run(create));
        assertEquals(before.stream().map(CpRunDriverTest::content).toList(),
                manager.running(innerLayer).stream().map(CpRunDriverTest::content).toList());
        statuses(create, RuleStatus.PROVEN);
    }

    @Test
    void anInlineLayerNoRuleOfThePackageOpensStopsBeforeAnyChange() {
        List<String> inner = inlineLayer(-1);

        assertEquals(JobStatus.STOPPED, run(innerJob("job-1", Action.DISABLE, Optional.empty(), inner.get(0))));

        assertEquals("LAYER_NOT_IN_PACKAGE", lastReason());
        assertEquals("STOPPED:LAYER_NOT_IN_PACKAGE", leases.reason);
        assertEquals(List.of(), changing());
        assertEquals(List.of(true, true, true), innerEnabled());
    }

    @Test
    void anInlineLayerOpenedByTwoRulesOfThePackageStopsBeforeAnyChange() {
        List<String> inner = inlineLayer(2);
        manager.inlineLayer(layer, rules.get(3), innerLayer);

        assertEquals(JobStatus.STOPPED, run(innerJob("job-1", Action.DISABLE, Optional.empty(), inner.get(0))));

        assertEquals("INLINE_LAYER_CALLER_SEVERAL", lastReason());
        assertEquals(JobState.FAILED, leases.state);
        assertEquals("STOPPED:INLINE_LAYER_CALLER_SEVERAL", leases.reason);
        assertEquals(List.of(), changing());
        assertEquals(List.of(true, true, true), innerEnabled());
    }

    @Test
    void anInlineLayerOpenedFromAnotherInlineLayerStopsBeforeAnyChange() {
        List<String> inner = inlineLayer(2);
        String nested = manager.layer(DOMAIN, "Nested");
        String deep = manager.rule(nested, null, "deep-a");
        manager.inlineLayer(innerLayer, inner.get(0), nested);
        ApprovedJob job = new ApprovedJob("job-1", Action.DISABLE, RuleChangeVendor.CHECK_POINT, "manager-1",
                "credential-1", new Settings(Optional.of("Disabled by job-1"), false,
                        TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                Optional.empty(), List.of(new ApprovedBatch(1, DOMAIN, List.of(approval(DOMAIN, nested, deep, "deep-a")))));

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("LAYER_NOT_IN_PACKAGE", lastReason());
        assertEquals(List.of(), changing());
        assertTrue(manager.running(nested).get(0).enabled());
    }

    @Test
    void theRuleThatOpensAnInlineLayerIsNeverDeleted() {
        inlineLayer(2);
        ApprovedJob delete = job("job-1", Action.DELETE, 2);

        assertEquals(JobStatus.DONE, run(delete));

        statuses(delete, RuleStatus.SKIPPED);
        assertEquals("OPENS_AN_INLINE_LAYER", records.note("job-1", 1, rules.get(2)));
        assertEquals(0, count(RuleChangeRequestKind.CP_DELETE));
        assertEquals(List.of("rule-a", "rule-b", "rule-c", "rule-d", "rule-e"), names());
    }

    /** An inline layer of three rules, opened by the rule at {@code callerIndex} of the package's layer (none if negative). */
    private List<String> inlineLayer(int callerIndex) {
        innerLayer = manager.layer(DOMAIN, "Inner");
        List<String> inner = Stream.of("inner-a", "inner-b", "inner-c")
                .map(name -> manager.rule(innerLayer, "Inner servers", name)).toList();
        if (callerIndex >= 0) {
            manager.inlineLayer(layer, rules.get(callerIndex), innerLayer);
        }
        return inner;
    }

    private ApprovedJob innerJob(String jobId, Action action, Optional<String> source, String ruleUid) {
        String name = manager.running(innerLayer).stream().filter(r -> r.uid().equals(ruleUid)).findFirst()
                .map(CheckPointSimulator.Rule::name).orElseThrow();
        return new ApprovedJob(jobId, action, RuleChangeVendor.CHECK_POINT, "manager-1", "credential-1",
                new Settings(action == Action.DISABLE ? Optional.of("Disabled by " + jobId) : Optional.empty(), false,
                        TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                source, List.of(new ApprovedBatch(1, DOMAIN, List.of(approval(DOMAIN, innerLayer, ruleUid, name)))));
    }

    private List<Boolean> innerEnabled() {
        return manager.running(innerLayer).stream().map(CheckPointSimulator.Rule::enabled).toList();
    }

    // ---- an engine job a dead process left behind -----------------------------------------------------------------

    @Test
    void anEngineJobLeftExecutingByADeadProcessIsEndedFromTheStoredStateWithoutARequest() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1);
        records.approve("engine-1", job);
        leases.diesBeforeTheEnd = true;
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute("engine-1"));
        assertEquals(JobState.EXECUTING, leases.state);
        assertEquals(JobStatus.DONE, records.job("job-1"));
        int sent = manager.requests().size();
        records.leftExecuting.add(new LeftExecuting("engine-1", 1, records.job("job-1"), false, "DONE", false));

        executor().settleLeftExecuting();

        assertEquals("COMPLETED DONE:DONE", records.ended.get("engine-1"));
        assertEquals(sent, manager.requests().size());
    }

    @ParameterizedTest
    @EnumSource(JobStatus.class)
    void onlyAnEndedOrWaitingRuleChangeJobEndsAnEngineJobLeftExecuting(JobStatus status) {
        String expected = switch (status) {
            case DONE -> "COMPLETED DONE:SOME_CODE";
            case UNCLEAR -> "OUTCOME_UNKNOWN UNCLEAR";
            case STOPPED, CANCELLED -> "FAILED " + status.name() + ":SOME_CODE";
            case WAITING_FOR_PERSON -> "COMPLETED WAITING_FOR_PERSON:SOME_CODE";
            case DRAFT, CHECKED, APPROVED, RUNNING -> null;
        };
        records.leftExecuting.add(new LeftExecuting("engine-1", 1, status, false, "SOME_CODE", false));

        executor().settleLeftExecuting();

        assertEquals(expected, records.ended.get("engine-1"));
        assertEquals(List.of(), manager.requests());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "STOPPED            | MANAGER_WARNED       | true  | FAILED STOPPED:MANAGER_WARNED",
            "STOPPED            | PLAN_CHANGED         | false | FAILED STOPPED:PLAN_CHANGED",
            "STOPPED            | TAKEN_BACK           | true  | COMPLETED TAKEN_BACK",
            "STOPPED            | not a code word      | false | FAILED STOPPED",
            "WAITING_FOR_PERSON | CANDIDATE_DIFFERS    | true  | FAILED STOPPED:CANDIDATE_DIFFERS",
            "WAITING_FOR_PERSON | NOTHING_TO_TAKE_BACK | true  | COMPLETED WAITING_FOR_PERSON:NOTHING_TO_TAKE_BACK",
            "UNCLEAR            | PUBLISH_UNCLEAR      | true  | OUTCOME_UNKNOWN UNCLEAR"})
    void anEngineJobSettledLaterSaysWhy(JobStatus status, String code, boolean takeBack, String expected) {
        records.leftExecuting.add(new LeftExecuting("engine-1", 1, status, false, code, takeBack));

        executor().settleLeftExecuting();

        assertEquals(expected, records.ended.get("engine-1"));
    }

    @Test
    void aComparisonLeftExecutingIsEndedAsFailed() {
        records.leftExecuting.add(new LeftExecuting("engine-1", 1, JobStatus.UNCLEAR, true, "SOME_CODE", false));

        executor().settleLeftExecuting();

        assertEquals("FAILED COMPARE_END_NOT_STORED", records.ended.get("engine-1"));
    }

    @Test
    void aLockThatAppearsBetweenOurReadAndOurWriteIsARefusalOfThatRuleOnly() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.beforeRequest(numberOf(job, RuleChangeRequestKind.CP_DISABLE, 1),
                () -> manager.administrator("other-admin", DOMAIN).lock(rules.get(1)));

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.REFUSED, RuleStatus.PROVEN);
        assertEquals("REFUSED_generic_err_object_locked", records.note("job-1", 1, rules.get(1)));
        assertTrue(manager.running(layer).get(1).enabled());
    }

    @Test
    void aRuleThatWasEnabledAgainIsNotDeleted() {
        run(job("job-1", Action.DISABLE, 1));
        ApprovedJob delete = jobFrom("job-2", Action.DELETE, "job-1", 1);
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        other.set(layer, rules.get(1), true, "Disabled by job-1");
        other.publish();

        assertEquals(JobStatus.DONE, run(delete));

        statuses(delete, RuleStatus.SKIPPED);
        assertEquals("ENABLED_AGAIN", records.note("job-2", 1, rules.get(1)));
        assertEquals(0, count(RuleChangeRequestKind.CP_DELETE));
    }

    // ---- refusals -------------------------------------------------------------------------------------------------

    @Test
    void withoutAGateRowNothingIsSentAtAll() {
        for (RuleChangeRequestLine line : List.of(RuleChangeRequestLine.C1, RuleChangeRequestLine.C2,
                RuleChangeRequestLine.C3, RuleChangeRequestLine.C7)) {
            again();
            ApprovedJob job = job("job-1", Action.DISABLE, 1);
            int before = manager.requests().size();
            missingRows.add(line);

            assertEquals(JobStatus.STOPPED, run(job), line.name());

            assertEquals(before, manager.requests().size(), line.name());
            assertEquals("COMMAND_GATE_UNAVAILABLE", lastReason());
        }
    }

    @Test
    void anAccountWithoutWriteRightChangesNothing() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        account = "svc-read";

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.REFUSED, RuleStatus.REFUSED);
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(List.of(true, true, true, true, true), enabled());
    }

    @Test
    void tooManyRefusedInARowDiscardOurOwnSessionOnly() {
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        other.set(layer, rules.get(4), false, "the other one's work");
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        ApprovedJob strict = new ApprovedJob(job.jobId(), job.action(), job.vendor(), job.managerDeviceId(),
                job.credentialReferenceId(), new Settings(job.settings().text(), false, job.settings().commitWait(), 1),
                job.sourceJobId(), job.batches());
        manager.fault(RuleChangeRequestKind.CP_DISABLE, 2, SimFault.errorCode("generic_err_invalid_parameter", "no"));

        assertEquals(JobStatus.STOPPED, run(strict));

        statuses(strict, RuleStatus.TAKEN_BACK, RuleStatus.REFUSED);
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertFalse(manager.locked(rules.get(1)), "our lock is gone");
        assertTrue(manager.locked(rules.get(4)), "the other administrator keeps his");
        assertFalse(manager.candidate(layer).get(4).enabled(), "and his unpublished change");
        assertTrue(manager.candidate(layer).get(1).enabled());
    }

    @ParameterizedTest
    @ValueSource(strings = { "warnings", "errors", "blocking-errors" })
    void aWarnedDeleteRefusesThatRuleAndPublishesNothing(String list) {
        ApprovedJob job = job("job-1", Action.DELETE, 1, 2);
        manager.warnChangeOf(rules.get(2), list);

        assertEquals(JobStatus.STOPPED, run(job));

        statuses(job, RuleStatus.TAKEN_BACK, RuleStatus.REFUSED);
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(List.of("rule-a", "rule-b", "rule-c", "rule-d", "rule-e"), names());
        assertEquals(manager.running(layer), manager.candidate(layer));
    }

    /** Disable, enable again, delete and create again: the second rule's change is accepted with a complaint. */
    @ParameterizedTest
    @EnumSource(value = Scenario.class, names = {"DISABLE", "ENABLE", "DELETE", "CREATE"})
    void aWarnedChangeOfAnyKindIsRefusedDiscardedAndNeverPublished(Scenario scenario) {
        Prepared prepared = prepared(scenario);
        RuleChangeRequestKind kind = write(scenario);
        int already = (int) count(kind);
        long publishes = count(RuleChangeRequestKind.CP_PUBLISH);
        if (scenario == Scenario.CREATE) {
            manager.warnCreationOf("rule-c");
        } else {
            manager.warnChangeOf(rules.get(2), "warnings");
        }

        execute(prepared.engine());

        assertEquals(JobStatus.STOPPED, records.job("job-1"));
        assertEquals("MANAGER_WARNED", lastReason());
        statuses(prepared.job(), RuleStatus.TAKEN_BACK, RuleStatus.REFUSED);
        assertEquals(already + 2, count(kind));
        assertEquals(publishes, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        assertEquals(prepared.before(), manager.running(layer));
        assertEquals(prepared.before(), manager.candidate(layer));
        String warning = scenario == Scenario.CREATE ? "simulated warning" : "simulated change warning";
        assertTrue(notes.contains(RuleChangeLiveLines.MANAGER_WARNING + "warnings: " + warning), notes.toString());
    }

    // ---- lost answers ---------------------------------------------------------------------------------------------

    @Test
    void aLostAnswerAfterTheChangeIsProvenByAReadAndNeverSentAgain() {
        for (Action action : List.of(Action.DISABLE, Action.DELETE)) {
            again();
            ApprovedJob job = job("job-1", action, 1, 2);
            manager.fault(action == Action.DISABLE ? RuleChangeRequestKind.CP_DISABLE
                    : RuleChangeRequestKind.CP_DELETE, 1, SimFault.lostAfter());

            assertEquals(JobStatus.DONE, run(job), action.name());

            statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
            assertEquals(2, changing().size() - 1, "two rules and one publish");
        }
    }

    @Test
    void anUnclearRuleIsDiscardedAndStopsTheJobBeforeAnyPublish() {
        for (SimFault fault : List.of(SimFault.lostBefore(), SimFault.httpError(500))) {
            again();
            ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
            manager.fault(RuleChangeRequestKind.CP_DISABLE, 2, fault);

            assertEquals(JobStatus.UNCLEAR, run(job));

            statuses(job, RuleStatus.TAKEN_BACK, RuleStatus.UNCLEAR);
            assertEquals(2, count(RuleChangeRequestKind.CP_DISABLE));
            assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
            assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
            assertEquals(manager.running(layer), manager.candidate(layer));
            assertEquals(JobState.OUTCOME_UNKNOWN, leases.state);
        }
    }

    @ParameterizedTest
    @EnumSource(value = Scenario.class, names = {"DISABLE", "ENABLE", "DELETE", "CREATE"})
    void anAnswerLostAfterAnyRuleWriteIsProvenByAReadWhereAReadCan(Scenario scenario) {
        Prepared prepared = prepared(scenario);
        RuleChangeRequestKind kind = write(scenario);
        int already = (int) count(kind);
        int changes = changing().size();
        manager.fault(kind, already + 1, SimFault.lostAfter());

        execute(prepared.engine());

        if (scenario == Scenario.CREATE) {
            // The UID of a created rule comes with the answer only.
            nothingPublishedAndNothingLeft(prepared, kind, already);
        } else {
            assertEquals(JobStatus.DONE, records.job("job-1"));
            statuses(prepared.job(), RuleStatus.PROVEN, RuleStatus.PROVEN);
            assertEquals(changes + 3, changing().size(), "two rules and one publish");
        }
    }

    @ParameterizedTest
    @EnumSource(value = Scenario.class, names = {"DISABLE", "ENABLE", "DELETE", "CREATE"})
    void anAnswerLostBeforeAnyRuleWriteStaysUnclearAndOurSessionIsDiscarded(Scenario scenario) {
        Prepared prepared = prepared(scenario);
        RuleChangeRequestKind kind = write(scenario);
        int already = (int) count(kind);
        manager.fault(kind, already + 1, SimFault.lostBefore());

        execute(prepared.engine());

        nothingPublishedAndNothingLeft(prepared, kind, already);
    }

    private void nothingPublishedAndNothingLeft(Prepared prepared, RuleChangeRequestKind kind, int already) {
        assertEquals(JobStatus.UNCLEAR, records.job("job-1"));
        assertEquals(RuleStatus.UNCLEAR, records.rule("job-1", 1, rules.get(1)));
        assertEquals(already + 1, count(kind), "never sent again, and nothing for the next rule");
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        assertFalse(records.rows("job-1").stream().anyMatch(r -> r.key().step() == Step.COMMIT));
        assertEquals(prepared.before(), manager.running(layer));
        assertEquals(prepared.before(), manager.candidate(layer));
    }

    @Test
    void aDiscardWithoutAnAnswerIsUnclearAndNeverSentAgain() {
        for (SimFault fault : List.of(SimFault.lostBefore(), SimFault.lostAfter())) {
            again();
            ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
            manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.jobFails());
            manager.fault(RuleChangeRequestKind.CP_DISCARD, 1, fault);

            assertEquals(JobStatus.UNCLEAR, run(job), fault.type().name());

            assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
            statuses(job, RuleStatus.WRITTEN, RuleStatus.WRITTEN);
            assertEquals(BatchStatus.UNCLEAR, records.batch("job-1", 1));
            assertEquals(List.of(true, true, true, true, true), enabled());
        }
    }

    // ---- the publish ----------------------------------------------------------------------------------------------

    @Test
    void aFailedPublishIsDiscardedAndProvenGone() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.jobFails());

        assertEquals(JobStatus.STOPPED, run(job));

        statuses(job, RuleStatus.TAKEN_BACK, RuleStatus.TAKEN_BACK);
        assertEquals("PUBLISH_FAILED", lastReason());
        assertEquals(manager.running(layer), manager.candidate(layer));
        assertEquals(BatchStatus.STOPPED, records.batch("job-1", 1));
    }

    @Test
    void aPublishWithoutAClearEndStopsEveryFollowingDomain() {
        for (SimFault fault : List.of(SimFault.jobPartly(), SimFault.jobNeverEnds(), SimFault.lostBefore(),
                SimFault.lostAfter())) {
            again();
            ApprovedJob two = twoDomains(Duration.ofSeconds(1));
            manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, fault);

            assertEquals(JobStatus.UNCLEAR, run(two), fault.type().name());

            assertEquals(RuleStatus.UNCLEAR, records.rule("job-1", 1, rules.get(1)));
            assertEquals(BatchStatus.PLANNED, records.batch("job-1", 2));
            assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));
            assertEquals(0, count(RuleChangeRequestKind.CP_DISCARD));
        }
    }

    @Test
    void eachDomainIsItsOwnPartWithItsOwnPublish() {
        assertEquals(JobStatus.DONE, run(twoDomains(Duration.ofSeconds(60))));

        assertEquals(2, count(RuleChangeRequestKind.CP_PUBLISH));
        assertFalse(manager.running(otherLayer).get(0).enabled());
    }

    // ---- stopped in the middle ------------------------------------------------------------------------------------

    @Test
    void aPublishThatWasSentIsFollowedToItsEndWithTheSwitchOff() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.afterRequest(numberOf(job, RuleChangeRequestKind.CP_PUBLISH, 1), () -> vendorOn = false);

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
    }

    @Test
    void aSwitchTurnedOffStopsBeforeTheNextRequest() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        int first = numberOf(job, RuleChangeRequestKind.CP_DISABLE, 1);
        manager.afterRequest(first, () -> vendorOn = false);

        assertEquals(JobStatus.UNCLEAR, run(job), "our unpublished change stays in our session");

        assertEquals(first, manager.requests().size());
        assertEquals("VENDOR_SWITCH_OFF", lastReason());
        assertTrue(manager.locked(rules.get(1)));
    }

    @Test
    void aCancellationBetweenTwoWritesDiscardsAndEndsCancelled() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.afterRequest(numberOf(job, RuleChangeRequestKind.CP_DISABLE, 1), leases::cancel);

        assertEquals(JobStatus.CANCELLED, run(job));

        statuses(job, RuleStatus.TAKEN_BACK, RuleStatus.PLANNED);
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        assertEquals(manager.running(layer), manager.candidate(layer));
    }

    @Test
    void aCancellationWithAnUnansweredRequestEndsUnclear() {
        for (RuleChangeRequestKind kind : List.of(RuleChangeRequestKind.CP_DISABLE,
                RuleChangeRequestKind.CP_PUBLISH)) {
            again();
            ApprovedJob job = job("job-1", Action.DISABLE, 1);
            int number = numberOf(job, kind, 1);
            manager.fault(number, SimFault.lostAfter());
            manager.beforeRequest(number, leases::cancel);

            assertEquals(JobStatus.UNCLEAR, run(job), kind.name());
        }
    }

    @Test
    void aChangedCertificateEndsTheRunBeforeAnythingElseIsSent() {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        int first = numberOf(job, RuleChangeRequestKind.CP_DISABLE, 1);
        manager.afterRequest(first, manager::presentOtherCertificate);

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals(first, manager.requests().size());
    }

    // ---- the connections of a run ---------------------------------------------------------------------------------

    @Test
    void theConnectionsOfARunEndWithIt() throws InterruptedException {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        allConnectionsEnd();
        int opened = manager.connectionsOpened();
        int sent = manager.requests().size();

        assertEquals(JobStatus.DONE, run(job));

        allConnectionsEnd();
        assertTrue(manager.connectionsOpened() - opened < manager.requests().size() - sent);
    }

    @Test
    void theConnectionsOfARunThatStopsEndWithIt() throws InterruptedException {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.jobFails());

        assertNotEquals(JobStatus.DONE, run(job));

        allConnectionsEnd();
    }

    @Test
    void theConnectionsOfARunThatDiesByAnExceptionEndWithIt() throws InterruptedException {
        ApprovedJob job = job("job-1", Action.DISABLE, 1, 2);
        records.killAt(1, InMemoryRunRecords.Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST);

        assertThrows(InMemoryRunRecords.Killed.class, () -> run(job));

        allConnectionsEnd();
    }

    /** Far shorter than the JDK keeps an idle connection, so only a closed client passes. */
    private void allConnectionsEnd() throws InterruptedException {
        long until = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (manager.connectionsOpen() > 0 && System.nanoTime() < until) {
            Thread.sleep(20);
        }
        assertEquals(0, manager.connectionsOpen());
    }

    // ---- a person's decision --------------------------------------------------------------------------------------

    /** Check Point locks nothing that waits for a person: take back only compares, commit again never publishes. */
    @Test
    void takeBackAfterARestartOnlyComparesAndCommitAgainNeverPublishes() {
        for (Decision decision : List.of(Decision.TAKE_BACK, Decision.COMMIT_AGAIN)) {
            Prepared prepared = prepared(Scenario.DISABLE);
            records.killAt(1, InMemoryRunRecords.Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST);
            assertThrows(InMemoryRunRecords.Killed.class, () -> execute(prepared.engine()));
            execute(prepared.engine());
            assertEquals(JobStatus.WAITING_FOR_PERSON, records.job("job-1"));
            int changes = changing().size();

            records.decide("job-1", decision);
            execute(prepared.engine());

            assertEquals(decision == Decision.TAKE_BACK ? JobStatus.STOPPED : JobStatus.UNCLEAR, records.job("job-1"));
            assertEquals(decision == Decision.TAKE_BACK ? "TAKEN_BACK" : "BATCH_SESSION_IS_GONE", lastReason());
            assertEquals(changes, changing().size(), "nothing that changes is sent");
            assertEquals(prepared.before(), manager.running(layer));
            assertEquals(decision == Decision.TAKE_BACK ? JobState.COMPLETED : JobState.OUTCOME_UNKNOWN,
                    leases.state);
            assertEquals(decision == Decision.TAKE_BACK ? "TAKEN_BACK" : "UNCLEAR", leases.reason);
        }
    }

    // ---- crash at every ledger row --------------------------------------------------------------------------------

    /** A run that writes ledger rows: its action and every row it writes, in order. */
    private enum Scenario {
        DISABLE(Action.DISABLE, Step.RULE_DISABLE, Step.RULE_DISABLE, Step.COMMIT),
        ENABLE(Action.ENABLE, Step.RULE_ENABLE, Step.RULE_ENABLE, Step.COMMIT),
        DELETE(Action.DELETE, Step.RULE_DELETE, Step.RULE_DELETE, Step.COMMIT),
        CREATE(Action.CREATE, Step.RULE_CREATE, Step.RULE_CREATE, Step.COMMIT),
        FAILED_PUBLISH(Action.DISABLE, Step.RULE_DISABLE, Step.RULE_DISABLE, Step.COMMIT, Step.LOCK_REMOVE),
        TWO_DOMAINS(Action.DISABLE, Step.RULE_DISABLE, Step.COMMIT, Step.RULE_DISABLE, Step.COMMIT);

        private final Action action;
        private final List<Step> rows;

        Scenario(Action action, Step... rows) {
            this.action = action;
            this.rows = List.of(rows);
        }
    }

    /**
     * @param engine the engine job whose next execution is the run of the scenario
     * @param before the published rules of the first domain before the job changed anything
     */
    private record Prepared(ApprovedJob job, String engine, List<CheckPointSimulator.Rule> before) {
    }

    /** A fresh manager and records, brought up to the run of the scenario. */
    private Prepared prepared(Scenario scenario) {
        again();
        ApprovedJob job = switch (scenario) {
            case DISABLE -> job("job-1", Action.DISABLE, 1, 2);
            case DELETE -> job("job-1", Action.DELETE, 1, 2);
            case ENABLE -> {
                assertEquals(JobStatus.DONE, run(job("job-0", Action.DISABLE, 1, 2)));
                yield jobFrom("job-1", Action.ENABLE, "job-0", 1, 2);
            }
            case CREATE -> {
                ApprovedJob delete = job("job-0", Action.DELETE, 1, 2);
                assertEquals(JobStatus.DONE, run(delete));
                yield new ApprovedJob("job-1", Action.CREATE, RuleChangeVendor.CHECK_POINT, "manager-1",
                        "credential-1", delete.settings(), Optional.of("job-0"), delete.batches());
            }
            case FAILED_PUBLISH -> {
                manager.fault(RuleChangeRequestKind.CP_PUBLISH, 1, SimFault.jobFails());
                yield job("job-1", Action.DISABLE, 1, 2);
            }
            case TWO_DOMAINS -> twoDomains(TestTimeouts.scaled(Duration.ofSeconds(60)));
        };
        List<CheckPointSimulator.Rule> before = manager.running(layer);
        String engine = "engine-" + ++engineJobs;
        records.approve(engine, job);
        return new Prepared(job, engine, before);
    }

    private static RuleChangeRequestKind write(Scenario scenario) {
        return switch (scenario.action) {
            case DISABLE -> RuleChangeRequestKind.CP_DISABLE;
            case ENABLE -> RuleChangeRequestKind.CP_ENABLE;
            case DELETE -> RuleChangeRequestKind.CP_DELETE;
            case CREATE -> RuleChangeRequestKind.CP_ADD;
            case WRITE, TAKE_BACK -> throw new IllegalStateException("no scenario of this test writes new rules");
        };
    }

    /** Row 0 is the run without a crash: it shows that the rows listed for the scenario are all there are. */
    static Stream<Arguments> ledgerRows() {
        return Stream.of(Scenario.values()).flatMap(scenario -> Stream.concat(
                Stream.of(Arguments.of(scenario, 0, null)),
                IntStream.rangeClosed(1, scenario.rows.size()).boxed().flatMap(row -> Stream
                        .of(InMemoryRunRecords.Kill.values()).map(kill -> Arguments.of(scenario, row, kill)))));
    }

    @ParameterizedTest(name = "{0} row {1} {2}")
    @MethodSource("ledgerRows")
    void aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven(Scenario scenario, int row,
            InMemoryRunRecords.Kill kill) {
        Prepared prepared = prepared(scenario);
        int written = records.rows("job-1").size();
        int before = changing().size();
        if (row == 0) {
            execute(prepared.engine());
            assertEquals(scenario.rows, records.rows("job-1").stream().skip(written).map(r -> r.key().step()).toList());
            return;
        }
        records.killAt(row, kill);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute(prepared.engine()));
        int sent = changing().size();
        assertEquals(before + row - (kill == InMemoryRunRecords.Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST ? 1 : 0), sent);
        manager.finishTasks();

        execute(prepared.engine());

        assertEquals(sent, changing().size(), "the restart sends nothing that changes");
        JobStatus status = records.job("job-1");
        assertTrue(status == JobStatus.WAITING_FOR_PERSON || status == JobStatus.UNCLEAR, status.name());
        for (ApprovedBatch batch : prepared.job().batches()) {
            for (ApprovedRule rule : batch.rules()) {
                RuleStatus state = records.rule("job-1", batch.number(), rule.uid());
                String published = batch.number() == 1 ? layer : otherLayer;
                Optional<CheckPointSimulator.Rule> now = manager.running(published).stream()
                        .filter(r -> r.name().equals(rule.name())).findFirst();
                if (status == JobStatus.WAITING_FOR_PERSON) {
                    assertTrue(state != RuleStatus.UNCLEAR, rule.name());
                }
                if (records.batch("job-1", batch.number()) == BatchStatus.DONE) {
                    assertEquals(RuleStatus.PROVEN, state, rule.name());
                }
                if (state == RuleStatus.PROVEN) {
                    assertTrue(switch (scenario.action) {
                        case DISABLE -> now.map(r -> !r.enabled()).orElse(false);
                        case ENABLE -> now.map(CheckPointSimulator.Rule::enabled).orElse(false);
                        case DELETE -> now.isEmpty();
                        case CREATE -> now.isPresent();
                        case WRITE, TAKE_BACK -> false;
                    }, rule.name() + " proven without proof");
                }
                if (state == RuleStatus.TAKEN_BACK && batch.number() == 1) {
                    assertEquals(prepared.before().stream().filter(r -> r.name().equals(rule.name()))
                            .map(CpRunDriverTest::content).toList(),
                            now.stream().map(CpRunDriverTest::content).toList(), rule.name());
                }
            }
        }
    }

    // ---- helpers --------------------------------------------------------------------------------------------------

    private ApprovedJob job(String jobId, Action action, int... indexes) {
        return approved(jobId, action, Optional.empty(), indexes);
    }

    private ApprovedJob jobFrom(String jobId, Action action, String source, int... indexes) {
        return approved(jobId, action, Optional.of(source), indexes);
    }

    /** The approval as a person would give it now: each rule with the digest the client reads for it. */
    private ApprovedJob approved(String jobId, Action action, Optional<String> source, int... indexes) {
        List<ApprovedRule> approved = new ArrayList<>();
        for (int index : indexes) {
            approved.add(approval(DOMAIN, layer, rules.get(index), "rule-" + (char) ('a' + index)));
        }
        return new ApprovedJob(jobId, action, RuleChangeVendor.CHECK_POINT, "manager-1", "credential-1",
                new Settings(action == Action.DISABLE ? Optional.of("Disabled by " + jobId) : Optional.empty(), false,
                        TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                source, List.of(new ApprovedBatch(1, DOMAIN, approved)));
    }

    private ApprovedJob twoDomains(Duration commitWait) {
        String last = manager.running(otherLayer).get(0).uid();
        return new ApprovedJob("job-1", Action.DISABLE, RuleChangeVendor.CHECK_POINT, "manager-1", "credential-1",
                new Settings(Optional.empty(), false, commitWait, 5), Optional.empty(),
                List.of(new ApprovedBatch(1, DOMAIN, List.of(approval(DOMAIN, layer, rules.get(1), "rule-b"))),
                        new ApprovedBatch(2, OTHER_DOMAIN,
                                List.of(approval(OTHER_DOMAIN, otherLayer, last, "rule-z")))));
    }

    private ApprovedRule approval(String domain, String layerUid, String ruleUid, String name) {
        CpRuleChangeClient client = client(domain, gates(Set.of()), () -> true);
        CpSession session = client.login(ACCOUNT, PASSWORD.toCharArray(), "approval", "approval", true)
                .accepted().orElseThrow();
        String digest = client.showAccessRule(session, layerUid, ruleUid).accepted()
                .flatMap(CpRule::comparisonDigest).orElse("gone");
        client.logout(session);
        client.close();
        return new ApprovedRule(ruleUid, name, layerUid, digest);
    }

    private static GateRegistryPort gates(Set<RuleChangeRequestLine> missing) {
        return (CanonicalCommandKey key) -> Stream.of(RuleChangeRequestLine.values())
                .filter(line -> !missing.contains(line) && line.gateId().equals(key.commandKey()))
                .map(line -> new GateRow(line.gateId(), line.vendor().value(), line.platformRoleScope(),
                        RuleChangeRequestLine.SHELL_CONTEXT, line.transportKind(), line.gateId(), line.actionClass(),
                        SignOffState.SIGNED_OFF, 60, "none", "test", "test", "test", "test", List.of(), "test"))
                .collect(Collectors.toList());
    }

    private RuleChangeRequestGate gate(GateRegistryPort gates, java.util.function.BooleanSupplier on) {
        return new RuleChangeRequestGate(new RuleChangeLock(true), new RuleChangeRequestGate.Switches() {
            @Override
            public boolean vendorEnabled(RuleChangeVendor vendor) {
                return on.getAsBoolean();
            }

            @Override
            public boolean managerReadsPaused(String managerDeviceId) {
                return false;
            }

            @Override
            public boolean targetAllowed(String managerDeviceId, String targetName) {
                return true;
            }

            @Override
            public boolean accountAllowed(String credentialReferenceId, String managerDeviceId) {
                return true;
            }
        }, gates);
    }

    private CpRuleChangeClient client(String domain, GateRegistryPort gates, java.util.function.BooleanSupplier on) {
        ManagerCertificateTrust trust = new ManagerCertificateTrust((id, shown, actor) ->
                pinned.equals(shown.fingerprintSha256()) ? Acceptance.ACCEPTED : Acceptance.CHANGED);
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(30));
        return new CpRuleChangeClient(gate(gates, on),
                trust, new RuleChangeRequestGate.Scope(RuleChangeVendor.CHECK_POINT, "manager-1", domain,
                        "credential-1"),
                manager.host(), manager.port(), new CpRuleChangeClient.Timeouts(bound, bound, bound), time -> {
                });
    }

    private RuleChangeRun executor() {
        GateRegistryPort gates = gates(missingRows);
        CpConnector connector = (job, domain) -> new CpConnector.Connection(client(domain, gates, () -> vendorOn),
                account, PASSWORD.toCharArray(), layerUid -> packageNames);
        return new RuleChangeRun(leases, gate(gates, () -> vendorOn), records, records, records, records,
                List.of(new CpRunDriver(connector)), id -> event -> {
                    if (event.detail() != null) {
                        notes.add(event.detail());
                    }
                }, new RunFrame.Pace(Duration.ofMillis(20), Duration.ofMillis(200)));
    }

    private JobStatus run(ApprovedJob job) {
        String engine = "engine-" + ++engineJobs;
        records.approve(engine, job);
        execute(engine);
        return records.job(job.jobId());
    }

    private void execute(String engineJobId) {
        leases.state = JobState.CLAIMED;
        leases.cancelled = false;
        executor().execute(new ClaimedJob(engineJobId, 1), () -> leases.cancelled);
    }

    /**
     * The number this request will have in the run of {@code job}, which starts next: sign-in, package, rulebase, one read
     * per rule, then per rule a read and a write, then the publish.
     */
    private int numberOf(ApprovedJob job, RuleChangeRequestKind kind, int occurrence) {
        int reads = job.batches().get(0).rules().size();
        int base = manager.requests().size() + 3 + reads;
        if (kind == RuleChangeRequestKind.CP_DISABLE) {
            return base + 2 * occurrence;
        }
        assertEquals(RuleChangeRequestKind.CP_PUBLISH, kind);
        return base + 2 * reads + 1;
    }

    private List<Boolean> enabled() {
        return manager.running(layer).stream().map(CheckPointSimulator.Rule::enabled).toList();
    }

    private List<String> names() {
        return manager.running(layer).stream().map(CheckPointSimulator.Rule::name).toList();
    }

    private static List<Object> content(CheckPointSimulator.Rule rule) {
        return List.of(rule.enabled(), rule.comments(), rule.source(), rule.destination(), rule.service(),
                rule.action(), String.valueOf(rule.section()));
    }

    private List<SimulatedManager.Request> changing() {
        return manager.requests().stream().filter(r -> r.kind().changes()).toList();
    }

    private long count(RuleChangeRequestKind kind) {
        return manager.kinds().stream().filter(kind::equals).count();
    }

    private String lastReason() {
        return records.reasons.get(records.reasons.size() - 1);
    }

    private void statuses(ApprovedJob job, RuleStatus... expected) {
        assertEquals(List.of(expected), job.batches().get(0).rules().stream()
                .map(rule -> records.rule(job.jobId(), 1, rule.uid())).toList());
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
