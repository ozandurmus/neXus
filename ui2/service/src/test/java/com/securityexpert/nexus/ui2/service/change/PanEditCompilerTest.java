package com.securityexpert.nexus.ui2.service.change;

import static com.securityexpert.nexus.ui2.service.change.EditPlan.EntryState.FOUND;
import static com.securityexpert.nexus.ui2.service.change.EditPlan.EntryState.NEW;
import static com.securityexpert.nexus.ui2.service.change.EditPlan.EntryState.SAME;
import static com.securityexpert.nexus.ui2.service.change.PanFixture.ANCHOR;
import static com.securityexpert.nexus.ui2.service.change.PanFixture.CHILD;
import static com.securityexpert.nexus.ui2.service.change.PanFixture.GROUP;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.Place;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/** RULE_WRITING_PALO_ALTO_REQUESTS sections 1 and 3: the plan made from a stored Panorama policy; nothing is sent. */
class PanEditCompilerTest {

    private static final String REQUEST = "OCO123456";
    private static final CellTerm SAME_CELL = new CellTerm.Same();
    private static final CellTerm CLIENT = new CellTerm.Address("198.51.100.10");
    private static final CellTerm SERVER = new CellTerm.Address("192.0.2.10");
    private static final CellTerm HTTPS = new CellTerm.Port(CellTerm.Protocol.TCP, 443);

    private final PanFixture panorama = new PanFixture();

    private static String digest(PolicySnapshot snapshot, String uid) {
        for (var section : snapshot.sections()) {
            for (var rule : section.rules()) {
                if (uid.equals(rule.uuid())) {
                    return StoredRuleContent.of(snapshot, rule).map(RuleComparison::digest).orElse("unreadable");
                }
            }
        }
        return "missing";
    }

    private EditPlan plan(PolicySnapshot snapshot, String uid, Optional<LocalDate> end, CellTerm source,
            CellTerm destination, CellTerm service) {
        String digest = digest(snapshot, uid);
        var order = new EditOrder(PanFixture.SOURCE, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person-1", Optional.empty()),
                List.of(new EditOperation.AddRule(new Place(uid, digest), List.of(source), List.of(destination),
                                List.of(service), end),
                        new EditOperation.SetComment(uid, digest, EditOperation.CommentKind.LABEL, "narrowed")));
        return PanEditCompiler.compile(order, snapshot, panorama.objects(), NameFormats.DEFAULTS,
                Map.of("narrowed", "TO-NARROW"));
    }

    private EditPlan plan(CellTerm source, CellTerm destination, CellTerm service) {
        return plan(panorama.snapshot(), ANCHOR, Optional.empty(), source, destination, service);
    }

    private EditPlan plan() {
        return plan(CLIENT, SERVER, HTTPS);
    }

    private static List<String> codes(List<EditPlan.Notice> notices) {
        return notices.stream().map(EditPlan.Notice::code).toList();
    }

    private static EditPlan.Notice notice(List<EditPlan.Notice> notices, String code) {
        return notices.stream().filter(n -> n.code().equals(code)).findFirst()
                .orElseThrow(() -> new AssertionError(code + " in " + notices));
    }

    private static void assertRefused(String code, EditPlan plan) {
        assertEquals(List.of(code), codes(plan.refusals()), plan.refusals()::toString);
        assertTrue(plan.rules().isEmpty(), plan.rules()::toString);
        assertTrue(plan.newObjects().isEmpty());
        assertTrue(!plan.refusals().get(0).text().isBlank());
    }

    @Test
    void newAddressesInTheGroupAndTheSharedServiceAreReused() {
        var plan = plan();

        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        var rule = plan.rules().get(0);
        assertEquals(EditPlan.RuleState.TO_WRITE, rule.state());
        assertEquals("OCO-11111111-1", rule.name());
        assertEquals(REQUEST, rule.comment());
        assertEquals("allow", rule.action());
        assertEquals(new EditPlan.Place(ANCHOR, 1, "wide-rule", "Pre rules"), rule.place());
        assertEquals(NEW, rule.source().get(0).state());
        assertEquals("H_198.51.100.10", rule.source().get(0).name());
        assertEquals(FOUND, rule.service().get(0).state());
        assertEquals("SVC-HTTPS", rule.service().get(0).name());
        assertEquals("INSIDE", rule.notWider().state());
        assertEquals(List.of(new EditPlan.NewObject("H_198.51.100.10", "host", "198.51.100.10"),
                new EditPlan.NewObject("H_192.0.2.10", "host", "192.0.2.10")), plan.newObjects());
        assertEquals(List.of(new EditPlan.Label(ANCHOR, 1, "wide-rule", "old text TO-NARROW", true)), plan.labels());
        assertEquals(List.of("SERVICE_SETTINGS_NOT_COMPARED", "LOCAL_OBJECTS_NOT_SEEN"), codes(plan.warnings()));
        assertEquals(PanFixture.AT, plan.objectsCollectedAt());
    }

    @Test
    void anAddressOfSharedWithTheValueIsReusedAndASameCellIsTheOldOne() {
        panorama.address("Shared", "OBJ-SERVER", "192.0.2.10");

        var rule = plan(SAME_CELL, SERVER, SAME_CELL).rules().get(0);

        assertEquals(SAME, rule.source().get(0).state());
        assertEquals(List.of("NET-USERS"), rule.source().get(0).anchorObjects());
        assertEquals(FOUND, rule.destination().get(0).state());
        assertEquals("OBJ-SERVER", rule.destination().get(0).name());
        assertEquals("INSIDE", rule.notWider().state());
    }

    @Test
    void aRuleOfThePostRulebaseIsPlannedInIt() {
        panorama.phase = "post-rulebase";

        var plan = plan();

        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        assertEquals("Post rules", plan.rules().get(0).place().layer());
    }

    @Test
    void aNewNameThatAGroupBelowHoldsIsTaken() {
        panorama.address(CHILD, "H_198.51.100.10", "198.51.100.99");

        var plan = plan();

        assertEquals(List.of("NAME_TAKEN"), codes(plan.refusals()));
        assertTrue(plan.refusals().get(0).text().contains("device group " + CHILD), plan.refusals().get(0).text());
        assertTrue(plan.rules().isEmpty());
        assertTrue(plan.newObjects().isEmpty());
    }

    @Test
    void aNewNameMustBeFreeBelowEvenWithTheSameValueButASiblingDoesNotCount() {
        panorama.address("DG-BRAVO", "H_198.51.100.10", "198.51.100.99");
        assertTrue(plan().refusals().isEmpty());

        panorama.address(CHILD, "H_192.0.2.10", "192.0.2.10/32");
        assertEquals(List.of("NAME_TAKEN"), codes(plan().refusals()));
    }

    @Test
    void anExistingObjectWhoseNameAGroupBelowOverridesIsNotUsed() {
        panorama.tcp(CHILD, "SVC-HTTPS", "8443");

        var plan = plan();

        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        assertEquals(NEW, plan.rules().get(0).service().get(0).state());
        assertEquals("TCP443", plan.rules().get(0).service().get(0).name());
        assertTrue(notice(plan.warnings(), "OBJECT_NOT_USED").text().contains("SVC-HTTPS"));
    }

    @Test
    void anOldNameThatAGroupBelowDefinesNarrowerCannotBeProven() {
        panorama.address(CHILD, "NET-SERVERS", "192.0.2.128/28");

        var plan = plan();

        assertEquals(List.of("NOT_PROVEN"), codes(plan.refusals()));
        assertEquals(EditPlan.RuleState.CANNOT_TELL, plan.rules().get(0).state());
        assertEquals("CANNOT_TELL", plan.rules().get(0).notWider().state());
        assertEquals("destination", plan.rules().get(0).notWider().cell());
        assertTrue(notice(plan.warnings(), "NAME_DIFFERS").text().contains("NET-SERVERS"));
        assertTrue(plan.newObjects().isEmpty());
        assertTrue(plan.labels().isEmpty());

        // The same name in a cell that is taken over unchanged widens nothing.
        assertTrue(plan(CLIENT, SAME_CELL, HTTPS).refusals().isEmpty());
    }

    @Test
    void aRuleWiderThanTheOldOneIsRefused() {
        var plan = plan(CLIENT, new CellTerm.Address("203.0.113.10"), HTTPS);

        assertEquals(List.of("WIDER_THAN_OLD_RULE"), codes(plan.refusals()));
        assertEquals("WIDER", plan.rules().get(0).notWider().state());
        assertTrue(plan.newObjects().isEmpty());
    }

    @Test
    void theAnchorMustBeAnEnabledPlainAllowRule() {
        panorama.ruleExtra = "<disabled>yes</disabled>";
        assertRefused("ANCHOR_DISABLED", plan());

        panorama.ruleExtra = "";
        panorama.action = "deny";
        assertRefused("ANCHOR_NOT_ALLOW", plan());

        panorama.action = "allow";
        panorama.ruleExtra = "<schedule>SCH-NIGHT</schedule>";
        assertRefused("ANCHOR_HAS_SCHEDULE", plan());
    }

    @Test
    void aNegatedSourceOrDestinationTakesNewRulesOutsideWhatItExcludes() {
        var outside = new CellTerm.Address("203.0.113.10");
        panorama.ruleExtra = "<negate-source>yes</negate-source>";
        var plan = plan(outside, SERVER, HTTPS);
        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        assertEquals("INSIDE", plan.rules().get(0).notWider().state());
        for (CellTerm excluded : List.of(CLIENT, new CellTerm.Network("198.51.0.0", 16))) {
            var wider = plan(excluded, SERVER, HTTPS);
            assertEquals(List.of("WIDER_THAN_OLD_RULE"), codes(wider.refusals()));
            assertEquals("source", wider.rules().get(0).notWider().cell());
            assertTrue(wider.newObjects().isEmpty());
        }
        assertRefused("ANCHOR_NEGATED", plan(SAME_CELL, SERVER, HTTPS));
        assertTrue(plan(outside, SAME_CELL, HTTPS).refusals().isEmpty(), "a cell that is not negated may stay");

        panorama.ruleExtra = "<negate-destination>yes</negate-destination>";
        assertTrue(plan(CLIENT, outside, HTTPS).refusals().isEmpty());
        assertEquals(List.of("WIDER_THAN_OLD_RULE"), codes(plan().refusals()));
    }

    @Test
    void anExcludedObjectThatCannotBeProvenIsRefused() {
        var outside = new CellTerm.Address("203.0.113.10");
        panorama.ruleExtra = "<negate-destination>yes</negate-destination>";
        panorama.address(CHILD, "NET-SERVERS", "203.0.113.0/24");
        assertEquals(List.of("NOT_PROVEN"), codes(plan(CLIENT, outside, HTTPS).refusals()));

        panorama.object("Shared", "address-group", "GRP-DYNAMIC", "<dynamic><filter>'tag-a'</filter></dynamic>");
        panorama.destination = List.of("GRP-DYNAMIC");
        assertRefused("ANCHOR_HAS_DYNAMIC_GROUP", plan(CLIENT, outside, HTTPS));
    }

    @Test
    void anAnchorCellThatCannotBeReadIsRefused() {
        panorama.object("Shared", "address-group", "GRP-DYNAMIC", "<dynamic><filter>'tag-a'</filter></dynamic>")
                .object("Shared", "external-list", "EDL-ONE", "<type><ip><url>https://edl.example.invalid/list</url></ip></type>")
                .object("Shared", "region", "REG-ONE", "<address><member>192.0.2.0/24</member></address>")
                .object(GROUP, "address", "OBJ-NAME", "<fqdn>host.example.invalid</fqdn>")
                .object(GROUP, "address-group", "GRP-OUTER", "<static><member>GRP-DYNAMIC</member></static>");
        var expected = Map.of("GRP-DYNAMIC", "ANCHOR_HAS_DYNAMIC_GROUP", "GRP-OUTER", "ANCHOR_HAS_DYNAMIC_GROUP",
                "EDL-ONE", "ANCHOR_HAS_EXTERNAL_LIST", "REG-ONE", "ANCHOR_HAS_REGION", "OBJ-NAME", "ANCHOR_CELL_UNREADABLE",
                "TR", "ANCHOR_CELL_UNREADABLE");
        expected.forEach((name, code) -> {
            panorama.destination = List.of("NET-SERVERS", name);
            assertRefused(code, plan(CLIENT, SAME_CELL, HTTPS));
        });
    }

    @Test
    void applicationDefaultIsNotNarrowedButStaysWhenTheServiceIsTheOldOne() {
        panorama.service = List.of("application-default");

        assertRefused("APPLICATION_DEFAULT", plan());

        var plan = plan(CLIENT, SERVER, SAME_CELL);
        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        assertEquals(List.of("application-default"), plan.rules().get(0).service().get(0).anchorObjects());
    }

    @Test
    void sharedParentAndNatRulesAreRefused() {
        String shared = "22222222-0000-4000-8000-000000000002", nat = "33333333-0000-4000-8000-000000000003";
        panorama.rules("Shared", "pre-rulebase/security",
                PanFixture.rule(shared, "shared-rule", List.of("any"), List.of("any"), List.of("any"), "allow", "", ""));
        panorama.rules(GROUP, "pre-rulebase/nat", "<entry name='nat-rule' uuid='" + nat + "'><source><member>any</member>"
                + "</source><destination><member>any</member></destination><service>any</service></entry>");
        var group = panorama.snapshot();

        assertRefused("ANCHOR_IS_SHARED", plan(group, shared, Optional.empty(), CLIENT, SERVER, HTTPS));
        assertRefused("ANCHOR_IS_NAT", plan(group, nat, Optional.empty(), CLIENT, SERVER, HTTPS));
        assertRefused("ANCHOR_OF_ANOTHER_GROUP",
                plan(panorama.snapshot(CHILD), ANCHOR, Optional.empty(), CLIENT, SERVER, HTTPS));
        assertRefused("END_NOT_YET",
                plan(group, ANCHOR, Optional.of(LocalDate.of(2027, 6, 1)), CLIENT, SERVER, HTTPS));
    }

    @Test
    void whatTheStoredDataCannotTellIsRefusedInWords() {
        panorama.lastReadWhole = false;
        assertRefused("CHILD_GROUPS_NOT_KNOWN", plan());

        panorama.lastReadWhole = true;
        panorama.unreadScope = CHILD;
        assertRefused("SCOPE_NOT_READ", plan());

        panorama.unreadScope = null;
        panorama.oldScope = "Shared";
        assertRefused("SCOPE_TOO_OLD", plan());

        var snapshot = panorama.snapshot();
        String digest = digest(snapshot, ANCHOR);
        var order = new EditOrder(PanFixture.SOURCE, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person-1", Optional.empty()),
                List.of(new EditOperation.AddRule(new Place(ANCHOR, digest), List.of(CLIENT), List.of(SERVER),
                        List.of(HTTPS), Optional.empty())));
        assertRefused("OBJECTS_NOT_STORED", PanEditCompiler.compile(order, snapshot, null, NameFormats.DEFAULTS, Map.of()));
    }

    @Test
    void aRuleNameThatStandsIsSkippedAndAStandingRuleIsNotPlannedAgain() {
        panorama.rules(GROUP, "pre-rulebase/security", PanFixture.rule("44444444-0000-4000-8000-000000000004",
                "OCO-11111111-1", List.of("NET-USERS"), List.of("any"), List.of("SVC-LOW"), "allow", "other", ""));
        assertEquals("OCO-11111111-2", plan().rules().get(0).name());

        panorama.rules(GROUP, "pre-rulebase/security", PanFixture.rule("55555555-0000-4000-8000-000000000005", "standing",
                List.of("NET-USERS"), List.of("NET-SERVERS"), List.of("SVC-HTTPS"), "allow", REQUEST, ""));
        var rule = plan(SAME_CELL, SAME_CELL, HTTPS).rules().get(0);
        assertEquals(EditPlan.RuleState.ALREADY_THERE, rule.state());
        assertEquals("standing", rule.name());
        assertEquals("INSIDE", rule.notWider().state());
    }

    @Test
    void aLabelThatDoesNotFitIsNamedAndNotWritten() {
        panorama.description = "x".repeat(1020);

        var plan = plan();

        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        assertTrue(plan.labels().isEmpty());
        assertTrue(notice(plan.warnings(), "LABEL_DOES_NOT_FIT").text().contains("wide-rule"));
    }
}
