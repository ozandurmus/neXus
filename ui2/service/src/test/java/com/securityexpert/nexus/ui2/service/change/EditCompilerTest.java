package com.securityexpert.nexus.ui2.service.change;

import static com.securityexpert.nexus.ui2.service.change.EditPlan.EntryState.CANNOT_TELL;
import static com.securityexpert.nexus.ui2.service.change.EditPlan.EntryState.FOUND;
import static com.securityexpert.nexus.ui2.service.change.EditPlan.EntryState.NEW;
import static com.securityexpert.nexus.ui2.service.change.EditPlan.EntryState.SAME;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.Place;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/** PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE section 2: the plan made from a stored Check Point policy. */
class EditCompilerTest {

    private static final String POLICY = "policy-1", SOURCE = "mgr-1", DOMAIN = "domain-1";
    private static final String AT = "2026-12-27T06:00:00Z", LISTED_AT = "2026-12-27T05:00:00Z";
    private static final String ANCHOR = "11111111-0000-4000-8000-000000000001";
    private static final String REQUEST = "OCO123456";
    private static final CellTerm SAME_CELL = new CellTerm.Same();
    private static final CellTerm CLIENT = new CellTerm.Address("198.51.100.10");
    private static final CellTerm SERVER = new CellTerm.Address("192.0.2.10");
    private static final CellTerm HTTPS = new CellTerm.Port(CellTerm.Protocol.TCP, 443);
    private static final List<String> LISTS = List.of("hosts", "networks", "address-ranges", "services-tcp", "services-udp");

    // ---- fixture ----

    private final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
    private final List<CpObjectInventory.Item> items = new ArrayList<>();
    private final List<PolicySnapshot.Rule> above = new ArrayList<>();
    private final Map<String, List<String>> extras = new LinkedHashMap<>();
    private String vendor = "CP", containerName = "domain-one", listedAt = LISTED_AT, action = "Accept";
    private Boolean enabled = true;
    private boolean negatedSource, negatedDestination, negatedService;
    private List<String> oldService = List.of("svc-low");
    private String sectionSource = "CP access layer", parentRule;
    private String incompleteList;

    EditCompilerTest() {
        object("any", "ANY", "any");
        object("targets", "Policy Targets", "gateway");
        listed("net-users", "net-users", "network", "subnet4: 198.51.100.0", "mask-length4: 24");
        listed("net-servers", "net-servers", "network", "subnet4: 192.0.2.0", "mask-length4: 24");
        listed("svc-low", "low-ports", "service-tcp", "port: 1-1024");
        object("net-users", "net-users", "address", "subnet4: 198.51.100.0", "mask-length4: 24");
        object("net-servers", "net-servers", "address", "subnet4: 192.0.2.0", "mask-length4: 24");
        object("svc-low", "low-ports", "service", "protocol: tcp", "port: 1-1024");
        extras.put("install-on", List.of(ref("targets")));
        extras.put("time", List.of(ref("any")));
        extras.put("vpn", List.of(ref("any")));
        extras.put("content", List.of(ref("any")));
        extras.put("layer-name", List.of("Network"));
        for (String setting : List.of("accounting", "alert", "per-connection", "per-session")) {
            extras.put("track-" + setting, List.of("false"));
        }
    }

    private static String ref(String uid) {
        return PolicySnapshot.ref(POLICY, "object", uid);
    }

    private void object(String uid, String name, String type, String... values) {
        objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), name, type, List.of(), List.of(values), "RESOLVED"));
    }

    private void listed(String uid, String name, String type, String... values) {
        items.add(new CpObjectInventory.Item(PolicySnapshot.ref(SOURCE, DOMAIN, "object", uid), uid, name, type,
                List.of(), List.of(values), null, List.of()));
    }

    private void host(String uid, String name, String address) {
        listed(uid, name, "host", "ipv4-address: " + address);
    }

    private PolicySnapshot.Rule rule(String uid, int number, String name, List<String> source, List<String> destination,
            List<String> service, String comment, String ruleAction, Boolean on, Map<String, List<String>> own) {
        return new PolicySnapshot.Rule("rule-" + uid, uid, number, name, on,
                new PolicySnapshot.Cell(source.stream().map(EditCompilerTest::ref).toList(), negatedSource && uid.equals(ANCHOR)),
                new PolicySnapshot.Cell(destination.stream().map(EditCompilerTest::ref).toList(),
                        negatedDestination && uid.equals(ANCHOR)),
                new PolicySnapshot.Cell(service.stream().map(EditCompilerTest::ref).toList(),
                        negatedService && uid.equals(ANCHOR)),
                new PolicySnapshot.Cell(List.of(), false), ruleAction, "Log", comment, own);
    }

    private PolicySnapshot.Rule anchorRule() {
        return rule(ANCHOR, 7, "wide-rule", List.of("net-users"), List.of("net-servers"), oldService, "old text",
                action, enabled, extras);
    }

    private PolicySnapshot snapshot() {
        List<PolicySnapshot.Rule> rules = new ArrayList<>(above);
        rules.add(anchorRule());
        var metadata = new PolicySnapshot.Metadata(POLICY, SOURCE, "manager", vendor, DOMAIN, containerName, "standard", AT,
                "artefact", List.of());
        return new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("section-1", "Network", sectionSource, parentRule, rules)), objects);
    }

    private List<CpObjectInventory> lists() {
        List<CpObjectInventory> lists = new ArrayList<>();
        for (String type : LISTS) {
            String itemType = type.equals("hosts") ? "host" : type.equals("networks") ? "network"
                    : type.equals("address-ranges") ? "address-range"
                    : type.equals("services-tcp") ? "service-tcp" : "service-udp";
            lists.add(new CpObjectInventory(SOURCE, DOMAIN, type, listedAt,
                    type.equals(incompleteList) ? "TYPE_INCOMPLETE" : "RESOLVED", "",
                    items.stream().filter(i -> i.type().equals(itemType)).toList(), 1, 0));
        }
        lists.add(new CpObjectInventory(SOURCE, DOMAIN, "gateways-and-servers", listedAt, "RESOLVED", "",
                items.stream().filter(i -> i.type().equals("simple-gateway")).toList(), 1, 0));
        return lists;
    }

    private String digest() {
        var snapshot = snapshot();
        var rules = snapshot.sections().get(0).rules();
        return StoredRuleContent.of(snapshot, rules.get(rules.size() - 1)).map(RuleComparison::digest).orElse("unreadable");
    }

    private EditOperation.AddRule add(String digest, CellTerm source, CellTerm destination, CellTerm... service) {
        return new EditOperation.AddRule(new Place(ANCHOR, digest), List.of(source), List.of(destination), List.of(service),
                Optional.empty());
    }

    private EditOperation.AddRule add(CellTerm source, CellTerm destination, CellTerm... service) {
        return add(digest(), source, destination, service);
    }

    private static EditOrder order(EditOperation... operations) {
        return new EditOrder(SOURCE, DOMAIN, EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person-1", Optional.empty()), List.of(operations));
    }

    private EditPlan plan(EditOperation... operations) {
        return EditCompiler.compile(order(operations), snapshot(), lists(), NameFormats.DEFAULTS,
                Map.of("narrowed", "TO-NARROW"));
    }

    private EditPlan plan() {
        return plan(add(CLIENT, SERVER, HTTPS));
    }

    private static List<String> codes(List<EditPlan.Notice> notices) {
        return notices.stream().map(EditPlan.Notice::code).toList();
    }

    private void assertRefused(String code) {
        var plan = plan();
        assertEquals(List.of(code), codes(plan.refusals()));
        assertTrue(plan.rules().isEmpty());
        assertTrue(plan.newObjects().isEmpty());
        assertFalse(plan.refusals().get(0).text().isBlank());
    }

    // ---- the plan ----

    @Test
    void newObjectsNamesCommentPlaceAndLabelComeFromTheAnchorAndTheFormats() {
        var digest = digest();
        var plan = plan(add(digest, CLIENT, SERVER, HTTPS),
                new EditOperation.SetComment(ANCHOR, digest, EditOperation.CommentKind.LABEL, "narrowed"));

        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        var rule = plan.rules().get(0);
        assertEquals(EditPlan.RuleState.TO_WRITE, rule.state());
        assertEquals("OCO-11111111-1", rule.name());
        assertEquals(REQUEST, rule.comment());
        assertEquals("Accept", rule.action());
        assertEquals("type=Log", rule.track().get(0));
        assertEquals(List.of("Policy Targets"), rule.installOn());
        assertEquals(new EditPlan.Place(ANCHOR, 7, "wide-rule", "Network"), rule.place());
        assertEquals(NEW, rule.source().get(0).state());
        assertEquals("H_198.51.100.10", rule.source().get(0).name());
        assertEquals("H_192.0.2.10", rule.destination().get(0).name());
        assertEquals("TCP443", rule.service().get(0).name());
        assertNull(rule.service().get(0).uid());
        assertEquals(List.of("H_198.51.100.10", "H_192.0.2.10", "TCP443"),
                plan.newObjects().stream().map(EditPlan.NewObject::name).toList());
        assertEquals(new EditPlan.Label(ANCHOR, 7, "wide-rule", "old text TO-NARROW", true), plan.labels().get(0));
        assertEquals(AT, plan.policyCollectedAt());
        assertEquals(LISTED_AT, plan.objectsCollectedAt());
    }

    @Test
    void anObjectIsFoundByItsValueAndTypeAndNeverByItsName() {
        host("h1", "some-client", "198.51.100.10");
        // The wanted name of another value's object, and a network of one address, are not the host.
        listed("n1", "H_192.0.2.99", "network", "subnet4: 192.0.2.10", "mask-length4: 32");
        listed("s1", "https", "service-tcp", "port: 443");

        var rule = plan().rules().get(0);

        assertEquals(FOUND, rule.source().get(0).state());
        assertEquals("some-client", rule.source().get(0).name());
        assertEquals("h1", rule.source().get(0).uid());
        assertEquals("host", rule.source().get(0).type());
        assertEquals(NEW, rule.destination().get(0).state());
        assertEquals("https", rule.service().get(0).name());
        assertEquals("s1", rule.service().get(0).uid());
    }

    @Test
    void ofSeveralWithOneValueTheFormatNameComesFirstThenTheAlphabet() {
        host("h1", "zulu", "198.51.100.10");
        host("h2", "bravo", "198.51.100.10");
        host("h3", "H_192.0.2.10", "192.0.2.10");
        host("h4", "alpha", "192.0.2.10");

        var rule = plan().rules().get(0);

        assertEquals("bravo", rule.source().get(0).name());
        assertEquals(List.of(new EditPlan.Other("zulu", "h1")), rule.source().get(0).others());
        assertEquals("H_192.0.2.10", rule.destination().get(0).name());
        assertEquals(List.of(new EditPlan.Other("alpha", "h4")), rule.destination().get(0).others());
    }

    @Test
    void networksRangesAndUdpPortsAreMatchedOnTheirWholeValue() {
        listed("n1", "dotted", "network", "subnet4: 192.0.2.128", "subnet-mask: 255.255.255.128");
        listed("r1", "pool", "address-range", "ipv4-address-first: 198.51.100.20", "ipv4-address-last: 198.51.100.29");
        listed("s1", "dns", "service-udp", "port: 53");

        var rule = plan(add(new CellTerm.Range("198.51.100.20", "198.51.100.29"), new CellTerm.Network("192.0.2.128", 25),
                new CellTerm.Port(CellTerm.Protocol.UDP, 53), new CellTerm.Port(CellTerm.Protocol.TCP, 8000, 8010)))
                .rules().get(0);

        assertEquals("pool", rule.source().get(0).name());
        assertEquals("dotted", rule.destination().get(0).name());
        // TCP before UDP, whatever order the order gave.
        assertEquals("TCP8000-8010", rule.service().get(0).name());
        assertEquals(NEW, rule.service().get(0).state());
        assertEquals("dns", rule.service().get(1).name());
    }

    @Test
    void aServiceWithASourcePortAndAHostWithASecondFamilyAreNotEqual() {
        listed("s1", "special", "service-tcp", "port: 443", "source-port: 1000");
        listed("s2", "special-handled", "service-tcp", "port: 443", "source-port: 1000", "protocol: HTTPS");
        listed("h1", "dual", "host", "ipv4-address: 192.0.2.10", "ipv6-address: 2001:db8::1");

        var plan = plan();
        var rule = plan.rules().get(0);

        assertEquals(NEW, rule.service().get(0).state());
        assertEquals(NEW, rule.destination().get(0).state());
        assertEquals("Not used, as they carry a source port: special, special-handled. The manager may refuse a second "
                + "service on tcp 443.", text(plan, "SERVICE_NOT_USED"));
    }

    // ---- an existing service with a protocol handler (Product Owner 2026-12-30) ----

    private static final CellTerm SYSLOG = new CellTerm.Port(CellTerm.Protocol.UDP, 514);

    private static String text(EditPlan plan, String code) {
        var texts = plan.warnings().stream().filter(w -> w.code().equals(code)).map(EditPlan.Notice::text).toList();
        assertEquals(1, texts.size(), plan.warnings()::toString);
        return texts.get(0);
    }

    @Test
    void ofSixServicesOnThePortTheUsualOneIsChosenAndNoneIsMade() {
        for (String name : List.of("Zulu", "HTTPS", "alpha", "https", "https_proxy", "bravo")) {
            listed("s-" + name, name, "service-tcp", "port: 443", "protocol: HTTPS");
        }
        listed("s-source", "special", "service-tcp", "port: 443", "source-port: 1000");

        var plan = plan();
        var entry = plan.rules().get(0).service().get(0);

        assertEquals(FOUND, entry.state());
        assertEquals("https", entry.name());
        assertEquals("s-https", entry.uid());
        assertEquals("HTTPS", entry.handler());
        assertEquals(List.of("alpha", "bravo", "HTTPS", "https_proxy", "Zulu"),
                entry.others().stream().map(EditPlan.Other::name).toList());
        assertEquals(inside(), plan.rules().get(0).notWider());
        assertEquals(List.of("host", "host"), plan.newObjects().stream().map(EditPlan.NewObject::type).toList());
        assertEquals("For tcp 443 the existing service https is used. It has the protocol handler HTTPS, which can also "
                + "let through the extra connections that belong to its protocol.", text(plan, "SERVICE_WITH_HANDLER"));
        assertEquals("Not used, as they carry a source port: special.", text(plan, "SERVICE_NOT_USED"));
        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
    }

    @Test
    void withoutAUsualNameTheFirstByNameIsChosenAndAPlainServiceComesBeforeAll() {
        listed("s1", "zulu", "service-tcp", "port: 443", "protocol: HTTPS");
        listed("s2", "bravo", "service-tcp", "port: 443", "protocol: HTTPS");
        assertEquals("bravo", plan().rules().get(0).service().get(0).name());

        listed("s3", "zz-plain", "service-tcp", "port: 443");
        listed("s4", "https", "service-tcp", "port: 443", "protocol: HTTPS");
        var plan = plan();

        assertEquals("zz-plain", plan.rules().get(0).service().get(0).name());
        assertNull(plan.rules().get(0).service().get(0).handler());
        assertEquals("Not used, as they carry a source port or a protocol handler: bravo, https, zulu.",
                text(plan, "SERVICE_NOT_USED"));
        assertFalse(codes(plan.warnings()).contains("SERVICE_WITH_HANDLER"));
    }

    @Test
    void aRangeThatHoldsThePortAndTheOtherProtocolAreNotChosen() {
        listed("s1", "web-range", "service-tcp", "port: 440-450", "protocol: HTTPS");
        listed("s2", "quic", "service-udp", "port: 443", "protocol: QUIC");

        var plan = plan();

        assertEquals(NEW, plan.rules().get(0).service().get(0).state());
        assertTrue(plan.warnings().isEmpty(), plan.warnings()::toString);
    }

    @Test
    void theOnlyServiceOnUdp514IsUsedUnderAnOldRuleWithAnyService() {
        oldService = List.of("any");
        listed("s1", "syslog", "service-udp", "port: 514", "protocol: SYSLOG");

        var plan = plan(add(CLIENT, SERVER, SYSLOG));

        assertEquals("s1", plan.rules().get(0).service().get(0).uid());
        assertEquals(inside(), plan.rules().get(0).notWider());
    }

    /** What the old rule holds cannot be read as a port; the same service on both sides is inside all the same. */
    @Test
    void theSameServiceInTheOldRuleIsInsideAlsoInAGroup() {
        listed("s1", "syslog", "service-udp", "port: 514", "protocol: SYSLOG");
        object("s1", "syslog", "service", "protocol: udp", "port: 514", "exp: synthetic");
        objects.put(ref("grp"), new PolicySnapshot.PolicyObject(ref("grp"), "grp-log", "service-group",
                List.of(ref("s1")), List.of(), "RESOLVED"));
        for (String held : List.of("s1", "grp")) {
            oldService = List.of(held);

            var plan = plan(add(CLIENT, SERVER, SYSLOG));

            assertEquals(inside(), plan.rules().get(0).notWider(), held);
        }
        // Another service of the same rule is still compared.
        assertEquals("CANNOT_TELL", plan(add(CLIENT, SERVER, SYSLOG, HTTPS)).rules().get(0).notWider().state());
    }

    @Test
    void aChosenServiceOutsideTheOldRuleIsWider() {
        listed("s1", "syslog", "service-udp", "port: 514", "protocol: SYSLOG");

        var plan = plan(add(CLIENT, SERVER, SYSLOG));

        assertEquals(List.of("WIDER_THAN_OLD_RULE"), codes(plan.refusals()));
        assertEquals("WIDER", plan.rules().get(0).notWider().state());
    }

    @Test
    void aStandingRuleWithTheChosenServiceIsAlreadyThere() {
        listed("s-https", "https", "service-tcp", "port: 443", "protocol: HTTPS");
        host("h-client", "client", "198.51.100.10");
        host("h-server", "server", "192.0.2.10");
        standing("u-1", 6, REQUEST);

        assertEquals(EditPlan.RuleState.ALREADY_THERE, plan().rules().get(0).state());
    }

    @Test
    void withAnIncompleteListNothingIsCalledNewButAListedObjectIsStillFound() {
        incompleteList = "hosts";
        host("h1", "client", "198.51.100.10");

        var plan = plan();
        var rule = plan.rules().get(0);

        assertEquals(EditPlan.RuleState.CANNOT_TELL, rule.state());
        assertEquals(FOUND, rule.source().get(0).state());
        assertEquals(CANNOT_TELL, rule.destination().get(0).state());
        assertEquals("H_192.0.2.10", rule.destination().get(0).name());
        assertEquals(NEW, rule.service().get(0).state());
        assertEquals(List.of("TCP443"), plan.newObjects().stream().map(EditPlan.NewObject::name).toList());
        assertEquals(List.of("OBJECT_LIST_INCOMPLETE"), codes(plan.warnings()));
    }

    @Test
    void anOldOrMissingListProvesNoAbsence() {
        listedAt = "2026-12-20T05:00:00Z";
        assertEquals(CANNOT_TELL, plan().rules().get(0).source().get(0).state());

        var none = EditCompiler.compile(order(add(CLIENT, SERVER, HTTPS)), snapshot(), List.of(), NameFormats.DEFAULTS,
                Map.of());
        assertEquals(CANNOT_TELL, none.rules().get(0).service().get(0).state());
        assertTrue(none.newObjects().isEmpty());
        assertNull(none.objectsCollectedAt());
    }

    @Test
    void anObjectThatOnlyThePolicyHoldsIsNotCalledNew() {
        object("h9", "fresh-client", "address", "ipv4-address: 198.51.100.10");

        var entry = plan().rules().get(0).source().get(0);

        assertEquals(CANNOT_TELL, entry.state());
        assertTrue(entry.why().contains("fresh-client"));
    }

    @Test
    void aNameTakenByAnotherValueRefusesTheRuleAndNoSecondNameIsChosen() {
        host("h1", "H_192.0.2.10", "192.0.2.11");

        var plan = plan(add(CLIENT, SERVER, HTTPS));

        assertEquals(List.of("NAME_TAKEN"), codes(plan.refusals()));
        assertEquals("H_192.0.2.10", plan.refusals().get(0).subject());
        assertTrue(plan.rules().isEmpty());
        assertTrue(plan.newObjects().isEmpty());
    }

    @Test
    void anyOtherObjectTypeAlsoTakesAName() {
        listed("g1", "TCP443", "simple-gateway", "ipv4-address: 192.0.2.1");

        assertRefused("NAME_TAKEN");
    }

    @Test
    void twoNewValuesDoNotShareOneName() {
        var formats = new NameFormats("H", "N_{network}s{mask}", "{protocol}{port}", "{protocol}{port}-{portEnd}",
                "R_{address}-{addressEnd}", "OCO-{ruleUidStart}-{n}");

        var plan = EditCompiler.compile(order(add(CLIENT, SERVER, HTTPS)), snapshot(), lists(), formats, Map.of());

        assertEquals(List.of("NAME_TAKEN"), codes(plan.refusals()));
        assertTrue(plan.rules().isEmpty());
    }

    @Test
    void sameIsTheAnchorsOwnCellAndNewObjectsAreListedOnce() {
        var plan = plan(add(SAME_CELL, SERVER, HTTPS), add(CLIENT, SERVER, HTTPS));

        assertEquals(SAME, plan.rules().get(0).source().get(0).state());
        assertEquals(List.of("net-users"), plan.rules().get(0).source().get(0).anchorObjects());
        assertEquals(List.of("OCO-11111111-1", "OCO-11111111-2"),
                plan.rules().stream().map(EditPlan.RulePlan::name).toList());
        assertEquals(List.of("H_192.0.2.10", "TCP443", "H_198.51.100.10"),
                plan.newObjects().stream().map(EditPlan.NewObject::name).toList());
    }

    @Test
    void thePlanDoesNotDependOnTheOrderOfTheListsOrOfTheTerms() {
        host("h1", "zulu", "198.51.100.10");
        host("h2", "bravo", "198.51.100.10");
        var digest = digest();
        var first = plan(new EditOperation.AddRule(new Place(ANCHOR, digest), List.of(CLIENT),
                List.of(SERVER, new CellTerm.Address("192.0.2.9")), List.of(HTTPS), Optional.empty()));
        Collections.reverse(items);
        var second = plan(new EditOperation.AddRule(new Place(ANCHOR, digest), List.of(CLIENT),
                List.of(new CellTerm.Address("192.0.2.9"), SERVER, SERVER), List.of(HTTPS), Optional.empty()));

        assertEquals(first, second);
        assertEquals(List.of("H_192.0.2.9", "H_192.0.2.10"),
                first.rules().get(0).destination().stream().map(EditPlan.Entry::name).toList());
    }

    // ---- already there ----

    private void standing(String uid, int number, String comment) {
        object("h-client", "client", "address", "ipv4-address: 198.51.100.10");
        object("h-server", "server", "address", "ipv4-address: 192.0.2.10");
        object("s-https", "https", "service", "protocol: tcp", "port: 443");
        above.add(rule(uid, number, "standing-" + number, List.of("h-client"), List.of("h-server"), List.of("s-https"),
                comment, "Accept", true, extras));
    }

    @Test
    void aRuleStandingDirectlyAboveWithTheSameCellsAndRequestNumberIsAlreadyThere() {
        host("h-client", "client", "198.51.100.10");
        host("h-server", "server", "192.0.2.10");
        listed("s-https", "https", "service-tcp", "port: 443");
        standing("u-1", 6, "ticket " + REQUEST);

        var plan = plan(add(CLIENT, SERVER, HTTPS), add(CLIENT, SERVER, HTTPS));

        assertEquals(EditPlan.RuleState.ALREADY_THERE, plan.rules().get(0).state());
        assertEquals(new EditPlan.Existing("u-1", 6, "standing-6"), plan.rules().get(0).existing());
        // One standing rule answers for one planned rule.
        assertEquals(EditPlan.RuleState.TO_WRITE, plan.rules().get(1).state());
        assertTrue(plan.newObjects().isEmpty());
    }

    @Test
    void anotherRequestNumberOrARuleInBetweenIsNotAlreadyThere() {
        standing("u-1", 5, REQUEST);
        standing("u-2", 6, "OCO999999");

        assertEquals(EditPlan.RuleState.CANNOT_TELL, plan().rules().get(0).state());
        assertNull(plan().rules().get(0).existing());

        above.remove(1);
        assertEquals(EditPlan.RuleState.ALREADY_THERE, plan().rules().get(0).state());
    }

    // ---- not wider than the anchor ----

    private static EditPlan.Proof inside() {
        return new EditPlan.Proof("INSIDE", null, "Every part of the new rule is inside the old rule.", "INSIDE");
    }

    @Test
    void everyPlannedRuleAndThePlanSayWhetherTheyAreInsideTheAnchor() {
        var plan = plan(add(CLIENT, SERVER, HTTPS), add(SAME_CELL, SERVER, HTTPS));

        assertEquals(List.of(inside(), inside()), plan.rules().stream().map(EditPlan.RulePlan::notWider).toList());
        assertEquals(new EditPlan.Total("INSIDE", 2, 0, 0), plan.notWider());
    }

    @Test
    void aWiderRuleIsRefusedAndBringsNoObjectAndNoLabel() {
        var digest = digest();
        var plan = plan(add(digest, new CellTerm.Address("203.0.113.7"), SERVER, HTTPS),
                new EditOperation.SetComment(ANCHOR, digest, EditOperation.CommentKind.LABEL, "narrowed"));

        var proof = plan.rules().get(0).notWider();
        assertEquals("WIDER", proof.state());
        assertEquals("source", proof.cell());
        assertFalse(proof.reason().contains("203.0.113"), proof.reason());
        assertEquals(List.of(new EditPlan.Notice("WIDER_THAN_OLD_RULE", "OCO-11111111-1", proof.reason())), plan.refusals());
        assertTrue(plan.newObjects().isEmpty());
        assertTrue(plan.labels().isEmpty());
        assertEquals(new EditPlan.Total("WIDER", 0, 1, 0), plan.notWider());
    }

    @Test
    void anExistingObjectWhoseNameFitsButWhoseStoredValueIsWiderIsNotBelieved() {
        // The object list says one host of this name and value; the policy holds a network under the same UID.
        host("h1", "H_192.0.2.10", "192.0.2.10");
        object("h1", "H_192.0.2.10", "address", "subnet4: 203.0.113.0", "mask-length4: 24");

        var plan = plan();

        assertEquals(FOUND, plan.rules().get(0).destination().get(0).state());
        assertEquals("WIDER", plan.rules().get(0).notWider().state());
        assertEquals("destination", plan.rules().get(0).notWider().cell());
        assertEquals(List.of("WIDER_THAN_OLD_RULE"), codes(plan.refusals()));
    }

    @Test
    void anAnchorGroupIsOpenedAndAMissingMemberCannotBeProven() {
        object("users-a", "users-a", "address", "subnet4: 198.51.100.0", "mask-length4: 25");
        objects.put(ref("net-users"), new PolicySnapshot.PolicyObject(ref("net-users"), "net-users", "group",
                List.of(ref("users-a")), List.of(), "RESOLVED"));
        assertEquals(inside(), plan().rules().get(0).notWider());

        objects.put(ref("net-users"), new PolicySnapshot.PolicyObject(ref("net-users"), "net-users", "group",
                List.of(ref("users-a"), ref("gone")), List.of(), "RESOLVED"));
        var plan = plan();
        assertEquals("CANNOT_TELL", plan.rules().get(0).notWider().state());
        assertEquals("source", plan.rules().get(0).notWider().cell());
        assertTrue(plan.refusals().isEmpty());
        assertEquals(new EditPlan.Total("CANNOT_TELL", 0, 0, 1), plan.notWider());
    }

    @Test
    void anUndecidedEntryCannotBeProvenAndAPlanWithoutRulesIsNotCalledInside() {
        incompleteList = "hosts";
        assertEquals("CANNOT_TELL", plan().rules().get(0).notWider().state());

        action = "Drop";
        assertEquals(new EditPlan.Total("CANNOT_TELL", 0, 0, 0), plan().notWider());
    }

    @Test
    void aStandingRuleWithAnotherTrackIsNotCalledInside() {
        standing("u-1", 6, REQUEST);
        assertEquals(inside(), plan().rules().get(0).notWider());

        var own = new LinkedHashMap<>(extras);
        own.put("track-alert", List.of("true"));
        var rule = above.remove(0);
        above.add(new PolicySnapshot.Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), true, rule.source(),
                rule.destination(), rule.service(), rule.application(), rule.action(), rule.log(), rule.comment(), own));
        var plan = plan();
        assertEquals(EditPlan.RuleState.ALREADY_THERE, plan.rules().get(0).state());
        assertEquals("CANNOT_TELL", plan.rules().get(0).notWider().state());
        assertEquals("other", plan.rules().get(0).notWider().cell());
    }

    // ---- refusals ----

    @Test
    void otherVendorsAreNotBuilt() {
        for (String other : List.of("PAN", "ASA", "FGT")) {
            vendor = other;
            var plan = plan(add("digest", CLIENT, SERVER, HTTPS));
            assertEquals(List.of("VENDOR_NOT_YET"), codes(plan.refusals()));
            assertTrue(plan.rules().isEmpty());
        }
    }

    @Test
    void theGlobalDomainAndAnotherDomainsPolicyAreRefused() {
        containerName = "Global";
        assertRefused("GLOBAL_DOMAIN");

        containerName = "domain-one";
        var other = new EditOrder("mgr-2", DOMAIN, EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person-1", Optional.empty()), List.of(add(CLIENT, SERVER, HTTPS)));
        var plan = EditCompiler.compile(other, snapshot(), lists(), NameFormats.DEFAULTS, Map.of());
        assertEquals(List.of("NOT_THIS_POLICY"), codes(plan.refusals()));
    }

    @Test
    void theAnchorMustExistWithTheDigestOfTheOrder() {
        var digest = digest();
        var missing = plan(new EditOperation.AddRule(new Place("22222222-gone", digest), List.of(CLIENT), List.of(SERVER),
                List.of(HTTPS), Optional.empty()));
        assertEquals(List.of("ANCHOR_NOT_FOUND"), codes(missing.refusals()));

        action = "Drop";
        assertEquals(List.of("ANCHOR_CHANGED"), codes(plan(add(digest, CLIENT, SERVER, HTTPS)).refusals()));
    }

    @Test
    void anAnchorThatCannotBeReadWholeIsRefused() {
        extras.remove("install-on");

        assertRefused("ANCHOR_CANNOT_BE_COMPARED");
    }

    @Test
    void aDisabledAnchorIsRefused() {
        enabled = false;

        assertRefused("ANCHOR_DISABLED");
    }

    @Test
    void aBlockingAnchorIsRefused() {
        action = "Drop";

        assertRefused("ANCHOR_NOT_ACCEPT");
    }

    @Test
    void anAnchorThatOpensAnInlineLayerOrSitsInOneIsRefused() {
        parentRule = "rule-parent";
        assertRefused("ANCHOR_NOT_IN_ACCESS_LAYER");

        parentRule = null;
        sectionSource = "CP other layer";
        assertRefused("ANCHOR_NOT_IN_ACCESS_LAYER");

        sectionSource = "CP access layer";
        object("layer", "inner", "unresolved");
        extras.put("inline-layer", List.of(ref("layer")));
        assertRefused("ANCHOR_OPENS_INLINE_LAYER");
    }

    @Test
    void aNegatedServiceIsRefused() {
        negatedService = true;

        assertRefused("ANCHOR_NEGATED");
    }

    @Test
    void aNegatedSourceOrDestinationTakesNewRulesOutsideWhatItExcludes() {
        var outside = new CellTerm.Address("203.0.113.10");
        negatedSource = true;
        var plan = plan(add(outside, SERVER, HTTPS));
        assertTrue(plan.refusals().isEmpty(), plan.refusals()::toString);
        assertEquals("INSIDE", plan.rules().get(0).notWider().state());
        assertEquals("H_203.0.113.10", plan.rules().get(0).source().get(0).name());

        // CLIENT is in the excluded network, and so is a part of a wider one.
        for (CellTerm excluded : List.of(CLIENT, new CellTerm.Network("198.51.0.0", 16))) {
            var wider = plan(add(excluded, SERVER, HTTPS));
            assertEquals(List.of("WIDER_THAN_OLD_RULE"), codes(wider.refusals()));
            assertEquals("source", wider.rules().get(0).notWider().cell());
            assertTrue(wider.newObjects().isEmpty());
        }

        negatedSource = false;
        negatedDestination = true;
        assertEquals("INSIDE", plan(add(CLIENT, outside, HTTPS)).rules().get(0).notWider().state());
        assertEquals(List.of("WIDER_THAN_OLD_RULE"), codes(plan().refusals()));
    }

    @Test
    void aNewRuleDoesNotKeepANegatedCell() {
        negatedSource = true;
        var plan = plan(add(new CellTerm.Same(), SERVER, HTTPS));

        assertEquals(List.of("ANCHOR_NEGATED"), codes(plan.refusals()));
        assertTrue(plan.rules().isEmpty());
        // A cell that is not negated may stay as it is.
        assertTrue(plan(add(new CellTerm.Address("203.0.113.10"), new CellTerm.Same(), HTTPS)).refusals().isEmpty());
    }

    @Test
    void anExcludedObjectThatCannotBeReadIsNotProven() {
        negatedSource = true;
        object("net-users", "net-users", "dynamic-object");

        assertEquals("CANNOT_TELL", plan(add(new CellTerm.Address("203.0.113.10"), SERVER, HTTPS)).rules().get(0)
                .notWider().state());
    }

    @Test
    void aContentVpnOrTimeConditionIsRefused() {
        object("data", "card-numbers", "unresolved");
        object("community", "partners", "unresolved");
        object("hours", "office-hours", "time");
        for (var condition : List.of(Map.entry("content", "data"), Map.entry("vpn", "community"), Map.entry("time", "hours"))) {
            extras.put(condition.getKey(), List.of(ref(condition.getValue())));
            assertRefused("ANCHOR_HAS_" + condition.getKey().toUpperCase(java.util.Locale.ROOT));
            extras.put(condition.getKey(), List.of(ref("any")));
        }
    }

    @Test
    void anEndDateIsNotPlannedAndNotDropped() {
        var plan = plan(new EditOperation.AddRule(new Place(ANCHOR, digest()), List.of(CLIENT), List.of(SERVER),
                List.of(HTTPS), Optional.of(LocalDate.parse("2027-06-30"))));

        assertEquals(List.of("END_NOT_YET"), codes(plan.refusals()));
        assertTrue(plan.rules().isEmpty());
    }

    @Test
    void anUnknownLabelIsRefusedAndALabelAlreadyThereIsNotWrittenAgain() {
        var digest = digest();
        var unknown = plan(add(digest, CLIENT, SERVER, HTTPS),
                new EditOperation.SetComment(ANCHOR, digest, EditOperation.CommentKind.LABEL, "other"));
        assertEquals(List.of("UNKNOWN_LABEL"), codes(unknown.refusals()));
        assertTrue(unknown.labels().isEmpty());

        var there = EditCompiler.compile(order(add(digest, CLIENT, SERVER, HTTPS),
                new EditOperation.SetComment(ANCHOR, digest, EditOperation.CommentKind.LABEL, "narrowed")), snapshot(),
                lists(), NameFormats.DEFAULTS, Map.of("narrowed", "text"));
        assertFalse(there.labels().get(0).changed());
        assertEquals("old text", there.labels().get(0).comment());
    }

    @Test
    void noLabelWithoutARuleAboveIt() {
        host("h1", "H_192.0.2.10", "192.0.2.11");
        var digest = digest();

        var plan = plan(add(digest, CLIENT, SERVER, HTTPS),
                new EditOperation.SetComment(ANCHOR, digest, EditOperation.CommentKind.LABEL, "narrowed"));

        assertTrue(plan.labels().isEmpty());
        assertTrue(codes(plan.warnings()).contains("LABEL_WITHOUT_RULE"));
    }
}
