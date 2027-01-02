package com.securityexpert.nexus.ui2.persistence.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Answer;
import com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.NotDetermined;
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
import java.util.Set;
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

        Policy host(String uid) {
            objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), "name-" + uid, "address", List.of(), List.of(), "RESOLVED"));
            return this;
        }

        Policy group(String uid, String... members) {
            objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), "name-" + uid, "group",
                    java.util.Arrays.stream(members).map(this::ref).toList(), List.of(), "RESOLVED"));
            return this;
        }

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

    private static final Set<String> NONE = Set.of();

    private static Answer answer(List<Policy> domain, Set<String> rules, Set<String> others) {
        return CpChangedPolicies.calculate(new Session(rules, others, false), domain.stream().map(Policy::stored).toList());
    }

    private static Answer read(String... ids) { return new Read(List.of(ids), Map.of()); }
    private static Answer not(Reason reason) { return new NotDetermined(reason); }

    @Test void aChangedRuleGivesEveryPolicyThatHoldsIt() {
        var domain = List.of(new Policy("p1").rule("shared", "h1").rule("own", "h1"), new Policy("p2").rule("shared", "h1"),
                new Policy("p3").rule("other", "h1"));
        assertEquals(read("p1"), answer(domain, Set.of("own"), NONE));
        assertEquals(read("p1", "p2"), answer(domain, Set.of("shared"), NONE), "a shared layer");
    }

    @Test void aSharedLayerRuleIsNotCappedByThePolicyCount() {
        var domain = new ArrayList<Policy>();
        for (int i = 1; i <= 5; i++) domain.add(new Policy("p" + i).rule("shared", "h1"));
        assertEquals(read("p1", "p2", "p3", "p4", "p5"), answer(domain, Set.of("shared"), NONE));
    }

    @Test void newRulesAndObjectsBesideAChangedRuleDoNotStopTheGroup() {
        var domain = List.of(new Policy("p1").rule("r1", "h1"), new Policy("p2").rule("r2", "h2"), new Policy("p3").rule("r3", "h3"));
        assertEquals(read("p1"), answer(domain, Set.of("r1", "new-rule"), Set.of("new-object")));
        assertEquals(read("p1", "p2"), answer(domain, Set.of("r1", "r2", "new-rule"), Set.of("new-object")));
    }

    @Test void aGroupWithoutAStoredRuleIsNotDetermined() {
        var domain = List.of(new Policy("p1").host("h1").rule("abc-1", "h1").natRule("n1", "h1"));
        assertEquals(not(Reason.NO_STORED_RULE), answer(domain, Set.of("new-rule"), NONE));
        assertEquals(not(Reason.NO_STORED_RULE), answer(domain, NONE, Set.of("new-object", "h1", "n1")));
        assertEquals(not(Reason.NO_STORED_RULE), answer(domain, Set.of("new-rule"), Set.of("h1")));
    }

    @Test void uidsAreComparedExactly() {
        var domain = List.of(new Policy("p1").rule("abc-1", "host-a"), new Policy("p2").rule("r2", "host-a"));
        assertEquals(not(Reason.NO_STORED_RULE), answer(domain, Set.of("ABC-1", " abc-1"), NONE));
        assertEquals(read("p1"), answer(domain, Set.of("abc-1"), Set.of("HOST-A")));
    }

    @Test void aStoredChangedObjectNamesTheOtherPoliciesButAddsNoneToTheList() {
        var domain = List.of(new Policy("p1").rule("r1", "busy"), new Policy("p2").rule("r2", "busy"),
                new Policy("p3").natRule("n3", "h3"), new Policy("p4").rule("r4", "h4"));
        assertEquals(new Read(List.of("p1"), Map.of("p2", List.of("busy"), "p3", List.of("n3"))),
                answer(domain, Set.of("r1"), Set.of("busy", "n3", "new-object")));
        assertEquals(read("p1", "p2"), answer(domain, Set.of("r1", "r2"), Set.of("busy")), "both are read anyway");
    }

    @Test void groupsThatCannotBeNarrowedHaveTheirOwnReason() {
        var domain = List.of(new Policy("p1").rule("r1", "h1").stored());
        assertEquals(not(Reason.NO_CHANGES_SEEN), CpChangedPolicies.calculate(new Session(NONE, NONE, false), domain));
        assertEquals(not(Reason.TOO_MANY), CpChangedPolicies.calculate(new Session(Set.of("r1"), NONE, true), domain));
        assertEquals(not(Reason.NO_STORED_POLICY), CpChangedPolicies.calculate(new Session(Set.of("r1"), NONE, false), List.of()));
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
                    new Session(Set.of("r1"), NONE, false), List.of(good.stored(), policy)));
        var advisory = new Policy("p2").rule("r2", "h1").failure("POLICY_HITS_UNAVAILABLE", "Layer")
                .failure(PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "NAT");
        assertEquals(read("p1"), answer(List.of(good, advisory), Set.of("r1"), NONE));
    }

    @Test void aReadIsNeverEmpty() {
        assertThrows(IllegalArgumentException.class, () -> new Read(List.of(), Map.of()));
    }

    /** 38,000 rules in four policies; documents are built only when asked for, so no two are held at once. */
    @Test void aLargeDomainIsCalculatedOnePolicyAtATime() {
        var domain = new ArrayList<StoredPolicy>();
        for (int p = 1; p <= 4; p++) {
            int number = p;
            domain.add(raw("p" + p, () -> large(number, 9_500).document()));
        }
        var session = new Session(Set.of("p3-r9499"), Set.of("p2-h17"), false);
        assertEquals(new Read(List.of("p3"), Map.of("p2", List.of("p2-h17"))), CpChangedPolicies.calculate(session, domain));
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
