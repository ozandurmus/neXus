package com.securityexpert.nexus.ui2.persistence.policy;

import static com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.ObjectKind.OBJECT;
import static com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.ObjectKind.RULE;
import static com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Operation.ADD;
import static com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Operation.DELETE;
import static com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Operation.MODIFY;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Answer;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Change;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.NotDetermined;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.ObjectKind;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Operation;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Read;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Reason;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Session;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.StoredPolicy;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/** Made-up domain; documents are the stored form of {@link PolicySnapshot}, object ids as the Check Point mapper builds them. */
class CpChangedPoliciesTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    /** One made-up stored policy: rules by uid with the object uids they use. */
    private static final class Policy {
        final String id;
        private final List<PolicySnapshot.Rule> access = new ArrayList<>(), nat = new ArrayList<>();
        private final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        private final List<PolicySnapshot.CollectionFailure> failures = new ArrayList<>();
        private String vendor = "CP";

        Policy(String id) { this.id = id; }

        String ref(String uid) { return PolicySnapshot.ref(id, "object", uid); }

        Policy object(String uid, String type, String status, List<String> values, String... members) {
            objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), "name-" + uid, type,
                    java.util.Arrays.stream(members).map(this::ref).toList(), values, status));
            return this;
        }
        Policy host(String uid) { return object(uid, "address", "RESOLVED", List.of()); }
        Policy group(String uid, String... members) { return object(uid, "group", "RESOLVED", List.of(), members); }

        private PolicySnapshot.Rule rule(String uid, Map<String, List<String>> extras, String... sources) {
            var empty = new PolicySnapshot.Cell(List.of(), false);
            var source = new PolicySnapshot.Cell(java.util.Arrays.stream(sources).map(this::ref).toList(), false);
            for (String object : sources) if (!objects.containsKey(ref(object))) host(object);
            return new PolicySnapshot.Rule(PolicySnapshot.ref(id, uid), uid, 1, "rule", true, source, empty, empty, empty,
                    "Accept", "Log", "", extras);
        }
        Policy rule(String uid, String... sources) { access.add(rule(uid, Map.of("layer-name", List.of("Layer")), sources)); return this; }
        Policy natRule(String uid, String translated) {
            if (!objects.containsKey(ref(translated))) host(translated);
            nat.add(rule(uid, Map.of("translated-source", List.of(ref(translated)))));
            return this;
        }
        Policy failure(String reason, String layer) { failures.add(new PolicySnapshot.CollectionFailure("layer", reason, layer, 0)); return this; }

        String document() {
            var metadata = new PolicySnapshot.Metadata(id, "source-1", "MDS", vendor, "domain-1", "Domain", "Package",
                    "2026-12-28T00:00:00Z", "", List.of());
            var sections = List.of(new PolicySnapshot.Section("s-" + id, "Access", "CP access layer", null, access),
                    new PolicySnapshot.Section("n-" + id, "NAT", "CP NAT rulebase", null, nat));
            try { return JSON.writeValueAsString(new PolicySnapshot(metadata, sections, objects, failures)); }
            catch (JsonProcessingException e) { throw new IllegalStateException(e); }
        }
        StoredPolicy stored() { return raw(id, this::document); }
    }

    private static StoredPolicy raw(String id, Supplier<String> document) {
        return new StoredPolicy(id, () -> Optional.ofNullable(document.get()));
    }

    private static Change change(Operation operation, ObjectKind kind, String uid) { return new Change(operation, kind, uid); }

    private static Answer answer(List<Policy> domain, Change... changes) {
        return CpChangedPolicies.calculate(new Session(List.of(changes), false), domain.stream().map(Policy::stored).toList());
    }

    private static Answer read(String... ids) { return new Read(List.of(ids)); }
    private static Answer not(Reason reason) { return new NotDetermined(reason); }

    @Test void aChangedOrDeletedRuleGivesEveryPolicyThatHoldsIt() {
        var domain = List.of(new Policy("p1").rule("shared", "h1").rule("own", "h1"), new Policy("p2").rule("shared", "h1"),
                new Policy("p3").rule("other", "h1"));
        assertEquals(read("p1"), answer(domain, change(MODIFY, RULE, "own")));
        assertEquals(read("p1", "p2"), answer(domain, change(DELETE, RULE, "shared")));
    }

    @Test void aSharedLayerRuleIsNotCappedByThePolicyCount() {
        var domain = new ArrayList<Policy>();
        for (int i = 1; i <= 5; i++) domain.add(new Policy("p" + i).rule("shared", "h1"));
        assertEquals(read("p1", "p2", "p3", "p4", "p5"), answer(domain, change(MODIFY, RULE, "shared")));
    }

    @Test void aUidThatNoPolicyStoresIsNotDetermined() {
        var domain = List.of(new Policy("p1").rule("abc-1", "h1"));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(ADD, RULE, "new-rule")));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(MODIFY, OBJECT, "new-object")));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(MODIFY, RULE, " ")));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(MODIFY, RULE, null)));
    }

    @Test void uidsAreComparedExactly() {
        var domain = List.of(new Policy("p1").rule("abc-1", "host-a"));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(MODIFY, RULE, "ABC-1")));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(MODIFY, RULE, " abc-1")));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(MODIFY, OBJECT, "HOST-A")));
        assertEquals(read("p1"), answer(domain, change(MODIFY, OBJECT, "host-a")));
    }

    @Test void anObjectIsFoundThroughNestedGroupsThatContainEachOther() {
        var domain = List.of(
                new Policy("p1").host("h9").group("inner", "h9", "outer").group("outer", "inner").rule("r1", "outer"),
                new Policy("p2").rule("r2", "h1"));
        assertEquals(read("p1"), answer(domain, change(MODIFY, OBJECT, "h9")));
        assertEquals(read("p1"), answer(domain, change(MODIFY, OBJECT, "inner")));
    }

    @Test void anObjectIsFoundThroughNatRulesExclusionsAndAccessRoles() {
        var policy = new Policy("p1").host("in").host("out").host("net");
        policy.object("excl", "group", "UNSUPPORTED", List.of("include: " + policy.ref("in"), "except: " + policy.ref("out")))
                .object("role", "access-role", "DYNAMIC", List.of("networks: " + policy.ref("net")))
                .rule("r1", "excl", "role").natRule("n1", "nat-host");
        var domain = List.of(policy, new Policy("p2").rule("r2", "h1"));
        for (String uid : List.of("in", "out", "net", "nat-host"))
            assertEquals(read("p1"), answer(domain, change(MODIFY, OBJECT, uid)), uid);
    }

    @Test void aNatOnlyChangeGivesThePolicyOfTheNatRule() {
        var domain = List.of(new Policy("p1").rule("r1", "h1"), new Policy("p2").natRule("n2", "h2"));
        assertEquals(read("p2"), answer(domain, change(MODIFY, RULE, "n2")));
    }

    @Test void anObjectInMoreThanThreePoliciesTouchesMany() {
        var domain = new ArrayList<Policy>();
        for (int i = 1; i <= 3; i++) domain.add(new Policy("p" + i).rule("r" + i, "busy"));
        assertEquals(read("p1", "p2", "p3"), answer(domain, change(MODIFY, OBJECT, "busy")));
        domain.add(new Policy("p4").rule("r4", "busy"));
        assertEquals(not(Reason.TOUCHES_MANY), answer(domain, change(MODIFY, OBJECT, "busy")));
    }

    @Test void anObjectThatIsStoredButUsedByNoRuleIsNotDetermined() {
        var domain = List.of(new Policy("p1").host("idle").rule("r1", "h1"));
        assertEquals(not(Reason.USED_BY_NO_RULE), answer(domain, change(MODIFY, OBJECT, "idle")));
    }

    @Test void aPolicyWhoseRulesUseSomethingOfUnknownContentCountsAsUsingAnyObject() {
        var user = new Policy("p1").rule("r1", "h1");
        List<Policy> unknown = List.of(
                new Policy("p2").object("g", "group", "UNRESOLVED", List.of()).rule("r", "g"),
                new Policy("p2").object("g", "unresolved", "UNRESOLVED", List.of()).rule("r", "g"),
                new Policy("p2").object("g", "group", "UNSUPPORTED", List.of()).rule("r", "g"),
                new Policy("p2").object("g", "access-role", "DYNAMIC", List.of()).rule("r", "g"),
                new Policy("p2").object("g", "time-group", "RESOLVED", List.of()).rule("r", "g"),
                new Policy("p2").rule("r", "h2").failure(PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "NAT"));
        for (Policy other : unknown)
            assertEquals(read("p1", "p2"), answer(List.of(user, other), change(MODIFY, OBJECT, "h1")));
        // Unknown content that no rule uses hides nothing.
        var unused = new Policy("p2").object("g", "group", "UNRESOLVED", List.of()).rule("r", "h2");
        assertEquals(read("p1"), answer(List.of(user, unused), change(MODIFY, OBJECT, "h1")));
        // It does not make a uid stored.
        assertEquals(not(Reason.UID_NOT_STORED), answer(List.of(user, unknown.get(0)), change(MODIFY, OBJECT, "nowhere")));
    }

    @Test void sessionsThatCannotBeNarrowedHaveTheirOwnReason() {
        var domain = List.of(new Policy("p1").rule("r1", "h1").stored());
        var known = change(MODIFY, RULE, "r1");
        assertEquals(not(Reason.NO_CHANGES_SEEN), CpChangedPolicies.calculate(new Session(List.of(), false), domain));
        assertEquals(not(Reason.TOO_MANY), CpChangedPolicies.calculate(new Session(List.of(known), true), domain));
        assertEquals(not(Reason.OTHER_CHANGE), CpChangedPolicies.calculate(
                new Session(List.of(known, change(MODIFY, ObjectKind.OTHER, "x")), false), domain));
        assertEquals(not(Reason.OTHER_CHANGE), CpChangedPolicies.calculate(
                new Session(List.of(change(Operation.OTHER, RULE, "nowhere")), false), domain));
        assertEquals(not(Reason.NO_STORED_POLICY), CpChangedPolicies.calculate(new Session(List.of(known), false), List.of()));
    }

    @Test void oneUnusableSnapshotMakesTheDomainNotDetermined() {
        var good = new Policy("p1").rule("r1", "h1");
        var other = new Policy("p2").rule("r2", "h1");
        var foreign = new Policy("p2").rule("r2", "h1");
        foreign.vendor = "PAN";
        List<StoredPolicy> broken = List.of(
                raw("p2", () -> null),
                raw("p2", () -> "not a document"),
                raw("p2", () -> "{}"),
                raw("p2", () -> other.document().substring(0, other.document().length() / 2)),
                raw("p2", good::document), // another policy's document
                foreign.stored(),
                new Policy("p2").rule("r2", "h1").failure("COLLECTION_PENDING", "NAT").stored(),
                new Policy("p2").rule("r2", "h1").failure("POLICY_TIMEOUT", "Layer").stored());
        for (StoredPolicy policy : broken)
            assertEquals(not(Reason.SNAPSHOT_UNUSABLE), CpChangedPolicies.calculate(
                    new Session(List.of(change(MODIFY, RULE, "r1")), false), List.of(good.stored(), policy)));
        var advisory = new Policy("p2").rule("r2", "h1").failure("POLICY_HITS_UNAVAILABLE", "Layer");
        assertEquals(read("p1"), answer(List.of(good, advisory), change(MODIFY, RULE, "r1")));
    }

    @Test void aMixedSessionIsTheUnionAndOneUnknownChangeSpoilsIt() {
        var domain = List.of(new Policy("p1").rule("r1", "h1"), new Policy("p2").rule("r2", "h2"),
                new Policy("p3").natRule("n3", "h3"));
        var rule = change(MODIFY, RULE, "r1");
        var object = change(MODIFY, OBJECT, "h2");
        var nat = change(DELETE, RULE, "n3");
        assertEquals(read("p1", "p2", "p3"), answer(domain, nat, object, rule, rule));
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, rule, object, change(ADD, RULE, "new")));
    }

    @Test void anUnlistedOperationIsNarrowedOnlyWhenTheStoredUidsNameOnePolicy() {
        var domain = List.of(new Policy("p1").rule("r1", "h1").rule("r2", "h1"), new Policy("p2").rule("r3", "h1"),
                new Policy("p3").rule("shared", "h1"), new Policy("p4").rule("shared", "h1"));
        var added = change(Operation.OTHER, RULE, "new-rule");
        assertEquals(read("p1"), answer(domain, added, change(MODIFY, RULE, "r1"), change(MODIFY, RULE, "r2")));
        assertEquals(read("p1"), answer(domain, change(Operation.OTHER, RULE, "r2")));
        // A new rule named only by the measured word is taken the same way once another change carries an unlisted one.
        assertEquals(read("p1"), answer(domain, added, change(MODIFY, RULE, "other-new"), change(MODIFY, RULE, "r1")));
        // No stored uid, stored uids in two policies, or a shared layer: it cannot be told.
        assertEquals(not(Reason.OTHER_CHANGE), answer(domain, added));
        assertEquals(not(Reason.OTHER_CHANGE), answer(domain, added, change(MODIFY, RULE, "r1"), change(MODIFY, RULE, "r3")));
        assertEquals(not(Reason.OTHER_CHANGE), answer(domain, added, change(MODIFY, RULE, "shared")));
        // An object, or anything that is no access rule, keeps it open.
        assertEquals(not(Reason.OTHER_CHANGE), answer(domain, change(MODIFY, RULE, "r1"), change(Operation.OTHER, OBJECT, "h1")));
        assertEquals(not(Reason.OTHER_CHANGE),
                answer(domain, change(MODIFY, RULE, "r1"), change(Operation.OTHER, ObjectKind.OTHER, "x")));
        // Without an unlisted operation a missing uid stays undetermined.
        assertEquals(not(Reason.UID_NOT_STORED), answer(domain, change(MODIFY, RULE, "r1"), change(MODIFY, RULE, "gone")));
    }

    @Test void aReadIsNeverEmpty() {
        assertThrows(IllegalArgumentException.class, () -> new Read(List.of()));
    }

    /** 38,000 rules in four policies; documents are built only when asked for, so no two are held at once. */
    @Test void aLargeDomainIsCalculatedOnePolicyAtATime() {
        var domain = new ArrayList<StoredPolicy>();
        for (int p = 1; p <= 4; p++) {
            int number = p;
            domain.add(raw("p" + p, () -> large(number, 9_500).document()));
        }
        var session = new Session(List.of(change(MODIFY, RULE, "p3-r9499"), change(MODIFY, OBJECT, "p2-h17")), false);
        assertEquals(read("p2", "p3"), CpChangedPolicies.calculate(session, domain));
    }

    private static Policy large(int number, int rules) {
        var policy = new Policy("p" + number);
        for (int g = 0; g < 200; g++) {
            var members = new String[20];
            for (int m = 0; m < members.length; m++) {
                members[m] = "p" + number + "-h" + (g * 20 + m);
                policy.host(members[m]);
            }
            policy.group("p" + number + "-g" + g, members);
        }
        for (int r = 0; r < rules; r++)
            policy.rule("p" + number + "-r" + r, "p" + number + "-g" + (r % 200), "p" + number + "-h" + (r % 4_000));
        return policy;
    }
}
