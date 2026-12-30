package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.EngineLeases;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.ManagerCertificateTrust;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Action;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Settings;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.WriteItem;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.WriteOrder;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleChangeRun;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;

/**
 * The simulated management server, the gate, the stores in memory and an approved write job, for the tests of the write
 * job and of its take back. The gate rows, the switches and the job records exist in these tests only.
 */
abstract class CpWriteFixture {

    static final String DOMAIN = "DOM-TANGO";
    static final String ACCOUNT = "svc-change";
    static final String PASSWORD = "p-" + UUID.randomUUID();
    static final String MANAGER = "manager-1";
    static final String NUMBER = "CHG-4711";
    static final String LABEL = NUMBER + " narrowed";
    static final String FIRST = "narrow-1";
    static final String SECOND = "narrow-2";
    static final CpBehaviour BEHAVIOUR = new CpBehaviour(CpBehaviour.Comment.ANY_LENGTH, 40,
            CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY);

    CheckPointSimulator manager;
    InMemoryRunRecords records;
    EngineLeases leases;
    String layer;
    String above;
    String anchor;
    String sourceNet;
    String destinationNet;
    String https;
    String alternative;
    String dns;
    final Set<RuleChangeRequestLine> missingRows = new LinkedHashSet<>();
    final List<String> said = java.util.Collections.synchronizedList(new ArrayList<>());
    volatile boolean vendorOn = true;
    String pinned;
    int engineJobs;

    @BeforeEach
    void start() {
        world(BEHAVIOUR);
    }

    void world(CpBehaviour behaviour) {
        manager = new CheckPointSimulator(behaviour);
        manager.keepConnections();
        manager.account(ACCOUNT, PASSWORD, true);
        manager.account("other-admin", PASSWORD, true);
        layer = manager.layer(DOMAIN, "Network");
        manager.policyPackage(DOMAIN, "Standard", layer);
        above = manager.rule(layer, "Servers", "rule-above");
        anchor = manager.rule(layer, "Servers", "rule-wide");
        manager.rule(layer, "Servers", "rule-below");
        sourceNet = manager.network("net-tango", "192.0.2.0", 24);
        destinationNet = manager.network("net-juliet", "198.51.100.0", 24);
        https = manager.service("svc-https", "service-tcp", "443");
        alternative = manager.service("svc-alternative", "service-tcp", "8443");
        dns = manager.service("svc-dns", "service-udp", "53");
        manager.references(layer, anchor, "source", sourceNet);
        manager.references(layer, anchor, "destination", destinationNet);
        manager.references(layer, anchor, "service", https, alternative, dns);
        records = new InMemoryRunRecords();
        leases = new EngineLeases();
        pinned = manager.certificate().fingerprintSha256();
        vendorOn = true;
        missingRows.clear();
    }

    @AfterEach
    void noRequestOutsideTheContract() {
        manager.close();
    }

    // ---- helpers --------------------------------------------------------------------------------------------------

    static final class Plan {
        final List<RuleChangeDigest.WriteObject> objects = new ArrayList<>();
        final List<RuleChangeDigest.NewRule> rules = new ArrayList<>();
    }

    static RuleChangeDigest.NewRule rule(String name, List<String> source, List<String> destination,
            List<String> service) {
        return new RuleChangeDigest.NewRule(name, "above", NUMBER + " part " + name, source, destination, service,
                "Accept", List.of(), List.of());
    }

    static RuleChangeDigest.WriteObject object(String type, String name, String value) {
        return new RuleChangeDigest.WriteObject(type, name, value, null);
    }

    /** Five new objects, one of each kind, and two new rules. */
    Plan plan() {
        Plan plan = new Plan();
        plan.objects.add(object("host", "host-tango-10", "192.0.2.10"));
        plan.objects.add(object("address-range", "range-tango", "192.0.2.20-192.0.2.29"));
        plan.objects.add(object("service-tcp", "tcp-8443-new", "8443"));
        plan.objects.add(object("network", "net-juliet-28", "198.51.100.16/28"));
        plan.objects.add(object("service-udp", "udp-53-new", "53"));
        plan.rules.add(rule(FIRST, List.of("new:host-tango-10", "new:range-tango"), List.of("same:net-juliet"),
                List.of("uid:" + https, "new:tcp-8443-new")));
        plan.rules.add(rule(SECOND, List.of("new:host-tango-10"), List.of("new:net-juliet-28"),
                List.of("new:udp-53-new")));
        return plan;
    }

    ApprovedJob job(String jobId, boolean rehearsal, Plan plan) {
        return job(jobId, rehearsal, plan, Duration.ofSeconds(60));
    }

    /** The approval as a person would give it now: the narrowed rule with the digest the client reads for it. */
    ApprovedJob job(String jobId, boolean rehearsal, Plan plan, Duration commitWait) {
        CpRuleChangeClient client = client(gates(Set.of()), () -> true);
        CpSession session = client.login(ACCOUNT, PASSWORD.toCharArray(), "approval", "approval", true)
                .accepted().orElseThrow();
        String digest = client.showAccessRule(session, layer, anchor).accepted()
                .flatMap(CpRule::comparisonDigest).orElseThrow();
        client.logout(session);

        List<WriteItem> items = new ArrayList<>();
        items.add(new WriteItem(1, "LABEL", "rule-wide"));
        List<RuleChangeDigest.WriteObject> created = plan.objects.stream().filter(o -> o.reusedUid() == null).toList();
        created.forEach(object -> items.add(new WriteItem(items.size() + 1, "OBJECT", object.name())));
        plan.rules.forEach(rule -> items.add(new WriteItem(items.size() + 1, "RULE", rule.name())));
        RuleChangeDigest.Write order = new RuleChangeDigest.Write(MANAGER, DOMAIN, NUMBER, anchor, digest, plan.rules,
                plan.objects, LABEL, LABEL, List.of(), created.size() + plan.rules.size() + 1);
        List<RuleChangeRequestLine> lines = Stream.of(RuleChangeRequestLine.values())
                .filter(line -> line.vendor() == RuleChangeVendor.CHECK_POINT)
                .filter(line -> line.name().startsWith("W") || List.of("C1", "C2", "C7").contains(line.name()))
                .toList();
        return new ApprovedJob(jobId, Action.WRITE, RuleChangeVendor.CHECK_POINT, MANAGER, "credential-1",
                new Settings(Optional.empty(), false, TestTimeouts.scaled(commitWait), 5), Optional.empty(),
                List.of(new ApprovedBatch(1, DOMAIN, List.of())),
                Optional.of(new WriteOrder(rehearsal, layer, "Standard", "rule-wide", lines, order, items)));
    }

    static GateRegistryPort gates(Set<RuleChangeRequestLine> missing) {
        return (CanonicalCommandKey key) -> Stream.of(RuleChangeRequestLine.values())
                .filter(line -> !missing.contains(line) && line.gateId().equals(key.commandKey()))
                .map(line -> new GateRow(line.gateId(), line.vendor().value(), line.platformRoleScope(),
                        RuleChangeRequestLine.SHELL_CONTEXT, line.transportKind(), line.gateId(), line.actionClass(),
                        SignOffState.SIGNED_OFF, 60, "none", "test", "test", "test", "test", List.of(), "test"))
                .collect(Collectors.toList());
    }

    RuleChangeRequestGate gate(GateRegistryPort gates, java.util.function.BooleanSupplier on) {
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

    CpRuleChangeClient client(GateRegistryPort gates, java.util.function.BooleanSupplier on) {
        ManagerCertificateTrust trust = new ManagerCertificateTrust((id, shown, actor) ->
                pinned.equals(shown.fingerprintSha256()) ? Acceptance.ACCEPTED : Acceptance.CHANGED);
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(30));
        return new CpRuleChangeClient(gate(gates, on), trust,
                new RuleChangeRequestGate.Scope(RuleChangeVendor.CHECK_POINT, MANAGER, DOMAIN, "credential-1"),
                manager.host(), manager.port(), new CpRuleChangeClient.Timeouts(bound, bound, bound), time -> {
                });
    }

    RuleChangeRun executor() {
        GateRegistryPort gates = gates(missingRows);
        CpConnector connector = (job, domain) -> new CpConnector.Connection(client(gates, () -> vendorOn), ACCOUNT,
                PASSWORD.toCharArray(), layerUid -> List.of("Standard"));
        return new RuleChangeRun(leases, gate(gates, () -> vendorOn), records, records, records, records,
                List.of(new CpRunDriver(connector, records)), id -> event -> said.add(event.toString()),
                new RunFrame.Pace(Duration.ofMillis(20), Duration.ofMillis(200)));
    }

    JobStatus run(ApprovedJob job) {
        String engine = "engine-" + ++engineJobs;
        records.approve(engine, job);
        execute(engine);
        return records.job(job.jobId());
    }

    void execute(String engineJobId) {
        leases.state = JobState.CLAIMED;
        leases.cancelled = false;
        executor().execute(new ClaimedJob(engineJobId, 1), () -> leases.cancelled);
    }

    List<String> names() {
        return manager.running(layer).stream().map(CheckPointSimulator.Rule::name).toList();
    }

    CheckPointSimulator.Rule running(String name) {
        return manager.running(layer).stream().filter(rule -> name.equals(rule.name())).findFirst().orElseThrow();
    }

    String uid(String objectName) {
        return String.valueOf(manager.publishedObject(objectName).get("uid"));
    }

    /** No new rule or object is published or left in a session, and the narrowed rule is as it was and free. */
    void untouched() {
        assertEquals(List.of("rule-above", "rule-wide", "rule-below"), names());
        assertEquals(3, manager.candidate(layer).size());
        assertEquals("", running("rule-wide").comments());
        assertFalse(manager.locked(anchor));
        assertNull(manager.publishedObject("tcp-8443-new"));
    }

    List<SimulatedManager.Request> changing() {
        return manager.requests().stream().filter(r -> r.kind().changes()).toList();
    }

    long count(RuleChangeRequestKind kind) {
        return manager.kinds().stream().filter(kind::equals).count();
    }

    String lastReason() {
        return records.reasons.get(records.reasons.size() - 1);
    }

    /** The state of the label and of every new object and rule of the plan of {@link #plan()}. */
    void states(ApprovedJob job, RuleStatus expected) {
        job.write().orElseThrow().items().forEach(item -> assertEquals(expected,
                records.item(job.jobId(), item.seq()).state(), "item " + item.seq()));
    }
}
