package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects;
import com.securityexpert.nexus.ui2.platform.policyedit.Place;
import com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.PanScopeInventory;
import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicyXml;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobApi;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeRunService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeWriteService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanoramaSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.worker.rulechange.DatabaseRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.rulechange.WriteJobStores;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleChangeRun;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;

/**
 * A Palo Alto write job from end to end, with the switch of the product as it is shipped: the service makes the job from
 * the stored policy and takes its approval, the change program runs it against the simulated Panorama, and the service
 * reads it back (docs/design/PO_DECISION_RECORD_2027_01_01_PAN_REAL_RUN_ON.md).
 */
class PanRuleWritingEndToEndTest {

    private static final String MANAGER = "manager-1";
    private static final String PARENT = "DG-ROMEO";
    private static final String DG = "DG-TANGO";
    private static final String CHILD = "DG-SIERRA";
    private static final Map<String, String> PARENTS = Map.of(PARENT, "", DG, PARENT, CHILD, DG);
    private static final String OLD = "rule-wide";
    private static final String OLD_TEXT = "old text";
    private static final String ACCOUNT = "svc-change";
    private static final String PASSWORD = "p-" + UUID.randomUUID();
    private static final String CREDENTIAL = "credential-1";
    private static final String PERSON = "synthetic-person";
    /** 01:00 in Istanbul: outside business hours. */
    private static final Instant NOW = Instant.parse("2027-01-01T22:00:00Z");
    private static final String AT = NOW.minusSeconds(3600).toString();

    private final PanoramaSimulator panorama = new PanoramaSimulator(new PanBehaviour(
            PanBehaviour.LockStops.OTHER_ACCOUNTS_EDITS, PanBehaviour.CommitCarries.OWN_CHANGES_ONLY,
            PanBehaviour.RecreatedUuid.NEW, PanBehaviour.ChangeSummary.DEVICE_GROUPS_AND_ADMINISTRATORS,
            PanBehaviour.CandidateMarks.CHANGE_ATTRIBUTES, 1024));
    private final WriteJobStores stores = new WriteJobStores(MANAGER, DG, CREDENTIAL, NOW);
    private final RuleChangeWriteService write = new RuleChangeWriteService(stores.jobs, stores.settings, Map::of,
            Clock.fixed(NOW, ZoneOffset.UTC));
    private final RuleChangeJobService jobs = new RuleChangeJobService(stores.jobs,
            mock(PolicyRuleIndexRepository.class), Map::of, id -> Optional.empty(),
            new TopologyNamePseudonymizer(new byte[32]));
    private final RuleChangeRunService service = new RuleChangeRunService(jobs, stores.jobs, stores.runs, stores.settings,
            null, packages -> List.of(), new TopologyNamePseudonymizer(new byte[32]),
            new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 360), new RuleChangeLock(true));
    /** The jobs whose validation warning a person accepted, in order. */
    private final List<String> asked = new ArrayList<>();
    /** The object entries of the device group as the collector stored them. */
    private final Map<String, String> objects = new LinkedHashMap<>();
    private String anchor;

    @BeforeEach
    void estate() {
        panorama.account(ACCOUNT, PASSWORD, true);
        panorama.deviceGroup(PARENT);
        panorama.deviceGroup(DG, PARENT);
        panorama.deviceGroup(CHILD, DG);
        object("address", "NET-USERS", "<ip-netmask>198.51.100.0/24</ip-netmask>");
        object("address", "NET-SERVERS", "<ip-netmask>192.0.2.0/24</ip-netmask>");
        object("service", "SVC-LOW", "<protocol><tcp><port>1-1024</port></tcp></protocol>");
        panorama.rule(DG, PanoramaSimulator.PRE, "rule-above");
        anchor = panorama.rule(DG, PanoramaSimulator.PRE, OLD, "<from><member>zone-a</member></from>"
                + "<to><member>zone-b</member></to><source><member>NET-USERS</member></source>"
                + "<destination><member>NET-SERVERS</member></destination><service><member>SVC-LOW</member></service>"
                + "<application><member>any</member></application><action>allow</action><log-end>yes</log-end>"
                + "<description>" + OLD_TEXT + "</description>");
        panorama.rule(DG, PanoramaSimulator.PRE, "rule-below");
        stores.whenAsked = jobId -> {
            asked.add(jobId);
            assertTrue(service.run(jobId, false).decisions().contains("VALIDATION_GO_ON"));
            service.decide(jobId, new RuleChangeJobApi.DecisionRequest("VALIDATION_GO_ON", "the warning is known", null),
                    PERSON);
        };
    }

    @AfterEach
    void stop() {
        panorama.close();
    }

    @Test
    void theFinishedRehearsalBecomesTheRealRunThatCommitsWithoutAPushAndIsTakenBack() {
        List<PanoramaSimulator.Rule> before = running();
        panorama.validationWarns("something to look at");

        // Before a rehearsal there is no real run.
        assertEquals("REHEARSAL_REQUIRED", create(false).body().get("code"));

        // The rehearsal: everything is written and taken back; a person accepted the warning of the validation.
        String rehearsal = made(create(true));
        var ended = approveAndRun(rehearsal, null);
        assertEquals("DONE", ended.state(), ended.toString());
        assertEquals("REHEARSAL_NOT_PUBLISHED", ended.reason());
        assertEquals(List.of(rehearsal), asked);
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(before, running());
        assertEquals(before, panorama.candidate(DG, PanoramaSimulator.PRE));
        var page = jobs.read(rehearsal, false).write();
        assertTrue(page.realRunAllowed(), page.realRunBlockedBy().toString());
        assertEquals(1, page.rehearsalFacts().stream().filter(fact -> fact.acceptedBy() != null).count(),
                "the page still says that the validation was accepted, not clean");

        // "Make the real run" on that finished job: a new job of the same order; the rehearsal stays as it ended.
        String real = service.followUp(rehearsal, new RuleChangeJobApi.FollowUpRequest("REAL_RUN", null), PERSON).jobId();
        assertNotEquals(rehearsal, real);
        verify(stores.jobs, never()).cancel(anyString(), anyString());
        assertEquals("DONE", service.run(rehearsal, false).state());
        var lines = service.preview(real, CREDENTIAL).requestLines();
        assertEquals("rule_change_p9", lines.get(lines.size() - 1), "the commit is among the approved lines");

        var committed = approveAndRun(real, null);
        assertEquals("DONE", committed.state(), committed.toString());
        assertEquals("PUBLISHED_NOT_INSTALLED", committed.reason());
        assertEquals(List.of(rehearsal, real), asked, "the real run asks again");
        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT));
        assertTrue(committed.rules().stream().allMatch(row -> "PROVEN".equals(row.state())),
                committed.rules().toString());
        String rule = committed.rules().stream().filter(row -> "RULE".equals(row.kind())).findFirst().orElseThrow()
                .name();
        assertEquals(List.of("rule-above", rule, OLD, "rule-below"), names());
        assertEquals(OLD_TEXT + " TO-NARROW", running().get(2).text("description"));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertEquals(running(), panorama.candidate(DG, PanoramaSimulator.PRE), "nothing of the job is left uncommitted");

        // The take back of that job.
        var written = panorama.candidateObjects(DG, "address").keySet();
        String back = service.followUp(real, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), PERSON).jobId();
        var returned = approveAndRun(back, "not wanted");
        assertEquals("DONE", returned.state(), returned.toString());
        assertEquals("PUBLISHED_NOT_INSTALLED", returned.reason());
        assertEquals(before, running());
        assertEquals(before, panorama.candidate(DG, PanoramaSimulator.PRE));
        assertEquals(2, count(RuleChangeRequestKind.PAN_COMMIT), "the real run and its take back");
        assertEquals(written, panorama.candidateObjects(DG, "address").keySet(), "objects stay");
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        Map<String, String> states = service.run(real, false).rules().stream().collect(Collectors.toMap(
                RuleChangeJobApi.RuleStateView::kind, RuleChangeJobApi.RuleStateView::state, (one, other) -> one));
        assertEquals(Map.of("LABEL", "TAKEN_BACK", "OBJECT", "PROVEN", "RULE", "TAKEN_BACK"), states);
        assertEquals("NO_CREATED_RULE", assertThrows(RuntimeException.class, () -> service.followUp(real,
                new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), PERSON)).getMessage());
    }

    // ---- the job ------------------------------------------------------------------------------------------------

    private RuleChangeJobApi.RunView approveAndRun(String jobId, String reason) {
        var preview = service.preview(jobId, CREDENTIAL);
        assertFalse(preview.blockers().stream().anyMatch(code -> code.startsWith("REHEARSAL_")),
                preview.blockers().toString());
        var approved = service.approve(jobId, new RuleChangeJobApi.ApproveRequest(preview.digest(), preview.ruleCount(),
                CREDENTIAL, false, reason), PERSON);
        assertEquals("APPROVED", approved.state());
        execute(approved.engineJobId());
        return service.run(jobId, false);
    }

    private static String made(RuleWriteJobs.Answer answer) {
        assertEquals(201, answer.status(), answer.body()::toString);
        return (String) answer.body().get("jobId");
    }

    private RuleWriteJobs.Answer create(boolean rehearsal) {
        PolicySnapshot snapshot = snapshot();
        PolicySnapshot.Rule old = snapshot.sections().stream().flatMap(section -> section.rules().stream())
                .filter(rule -> anchor.equals(rule.uuid())).findFirst().orElseThrow();
        String digest = RuleComparison.digest(StoredRuleContent.of(snapshot, old).orElseThrow());
        assertEquals(PanRule.fromStoredCopy(running().get(1).xml(), 0).comparisonDigest().orElseThrow(), digest,
                "the stored policy reads as the rule on Panorama does");
        var order = new EditOrder(MANAGER, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", "OCO123456", PERSON, Optional.empty()), List.of(
                        new EditOperation.AddRule(new Place(anchor, digest),
                                List.of(new CellTerm.Address("198.51.100.10")),
                                List.of(new CellTerm.Address("192.0.2.10")),
                                List.of(new CellTerm.Port(CellTerm.Protocol.TCP, 443)), Optional.empty()),
                        new EditOperation.SetComment(anchor, digest, EditOperation.CommentKind.LABEL, "narrowed")));
        return write.createPanorama(order, snapshot, objects(), NameFormats.DEFAULTS, Map.of("narrowed", "TO-NARROW"),
                new RuleWriteJobs.Settings(null, "EXACT", rehearsal, PERSON));
    }

    // ---- the Panorama and what is stored of it ------------------------------------------------------------------

    private void object(String container, String name, String fields) {
        panorama.object(DG, container, name, fields);
        objects.merge(container, "<entry name='" + name + "'>" + fields + "</entry>", String::concat);
    }

    private List<PanoramaSimulator.Rule> running() {
        return panorama.running(DG, PanoramaSimulator.PRE);
    }

    private List<String> names() {
        return running().stream().map(PanoramaSimulator.Rule::name).toList();
    }

    private long count(RuleChangeRequestKind kind) {
        return panorama.kinds().stream().filter(kind::equals).count();
    }

    private Element config() {
        String group = objects.entrySet().stream().map(container -> "<" + container.getKey() + ">" + container.getValue()
                + "</" + container.getKey() + ">").collect(Collectors.joining())
                + "<pre-rulebase><security><rules>" + running().stream().map(PanoramaSimulator.Rule::xml)
                        .collect(Collectors.joining()) + "</rules></security></pre-rulebase>";
        return PolicyXml.parse("<config><shared/><devices><entry name='localhost.localdomain'><device-group>"
                + "<entry name='" + PARENT + "'/><entry name='" + DG + "'>" + group + "</entry><entry name='" + CHILD
                + "'/></device-group></entry></devices></config>").getDocumentElement();
    }

    private static String ref(String group) {
        return PolicySnapshot.ref(MANAGER, "device-group", group);
    }

    private PolicySnapshot snapshot() {
        var metadata = new PolicySnapshot.Metadata(PolicySnapshot.ref(ref(DG), "policy"), MANAGER, "manager", "PAN",
                ref(DG), DG, DG, AT, "", List.of());
        return new PanoramaPolicyMapper().mapUnverifiedPrecedence(metadata, config(), DG, PARENTS);
    }

    private PanoramaObjects objects() {
        Element config = config();
        var mapper = new PanoramaPolicyMapper();
        String shared = PanScopeInventory.sharedRef(MANAGER);
        List<PanoramaObjects.Scope> scopes = new ArrayList<>();
        scopes.add(new PanoramaObjects.Scope(shared, null, "Shared", true, AT, true,
                mapper.scopeItems(MANAGER, shared, PolicyXml.selectRelative(config, "shared").get(0))));
        for (Element group : PolicyXml.selectRelative(config, "devices/entry/device-group/entry")) {
            String name = group.getAttribute("name");
            String parent = PARENTS.get(name);
            scopes.add(new PanoramaObjects.Scope(ref(name), parent.isEmpty() ? shared : ref(parent), name, false, AT, true,
                    mapper.scopeItems(MANAGER, ref(name), group)));
        }
        return new PanoramaObjects(scopes, true);
    }

    // ---- the change program -------------------------------------------------------------------------------------

    private void execute(String engineJobId) {
        JobLeaseRepository leases = mock(JobLeaseRepository.class);
        when(leases.heartbeat(anyString(), anyLong(), any())).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), any(), any())).thenReturn(true);
        GateRegistryPort gates = key -> Stream.of(RuleChangeRequestLine.values())
                .filter(line -> line.vendor() == RuleChangeVendor.PALO_ALTO)
                .filter(line -> PanRequestLine.valueOf(line.name()).gateKey().equals(key))
                .map(line -> new GateRow(line.gateId(), "palo_alto", "panorama", "not_applicable", "PAN_XML_API",
                        line.gateId(), line.actionClass(), SignOffState.SIGNED_OFF, 60, "none", "none", "none", "none",
                        "none", List.of(), "test"))
                .toList();
        RuleChangeRequestGate gate = new RuleChangeRequestGate(new RuleChangeLock(true),
                new RuleChangeRequestGate.Switches() {
                    @Override
                    public boolean vendorEnabled(RuleChangeVendor vendor) {
                        return true;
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
        String pinned = panorama.certificate().fingerprintSha256();
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(30));
        PanConnector connector = (job, on) -> new PanConnector.Connection(
                new PanRuleChangeClient(panorama.host(), panorama.port(), gates, on,
                        certificate -> pinned.equals(certificate.fingerprintSha256()) ? Acceptance.ACCEPTED
                                : Acceptance.CHANGED,
                        new PanRuleChangeClient.Times(bound, bound, bound, List.of()), time -> {
                        }),
                ACCOUNT, PASSWORD.toCharArray());
        DatabaseRunRecords records = new DatabaseRunRecords(stores.runs, stores.copies);
        new RuleChangeRun(leases, gate, records, records, records, records,
                List.of(new PanRunDriver(connector, records)), id -> event -> {
                }, new RunFrame.Pace(Duration.ofMillis(20), Duration.ofMillis(200)))
                .execute(new ClaimedJob(engineJobId, 1), () -> false);
    }
}
