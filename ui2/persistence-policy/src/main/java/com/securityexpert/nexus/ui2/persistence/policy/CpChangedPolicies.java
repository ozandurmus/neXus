package com.securityexpert.nexus.ui2.persistence.policy;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.io.IOException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Supplier;

/**
 * Which stored policies of one Check Point domain must be read after a published session, from the changed uids alone.
 * A pure calculation: it starts nothing, asks no device and opens no transaction; the caller supplies the stored documents.
 * Authority: {@code docs/design/PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md}, addendum of 2027-01-01.
 *
 * <p>The answer is either a non-empty list of policy ids or one closed reason why it is not determined; it is never
 * "nothing to read". Uids are compared exactly as stored.
 *
 * <p><b>The rule.</b> The list is every policy that holds a changed access rule. An access rule uid that no policy stores is
 * then taken to be a new rule of those policies. The messages name no layer and no package, so this is an inference: a new rule
 * of another policy is left to the scheduled read. A change of anything else (an object, a NAT rule) neither stops the
 * calculation nor adds a policy; the policies outside the list that hold such a uid are named apart, for information only.
 *
 * <p>Documents are asked for one at a time and walked token by token, one rule at a time; after a document only the matched
 * changed uids are kept, so the memory of a calculation is that of its largest single policy.
 */
public final class CpChangedPolicies {
    /**
     * The changes of one published group: the vendor's opaque uids, unaltered, of access rules and of everything else;
     * {@code tooMany} says the caller could not keep all of them.
     */
    public record Session(Set<String> ruleUids, Set<String> otherUids, boolean tooMany) {
        public Session {
            ruleUids = Set.copyOf(ruleUids);
            otherUids = Set.copyOf(otherUids);
        }
    }
    /** One stored policy of the domain; an empty document is a policy with no usable snapshot. */
    public record StoredPolicy(String policyId, Supplier<Optional<String>> document) {}

    public enum Reason {
        /** The group had more changes than the caller kept. */
        TOO_MANY,
        /** No change was seen for the group. */
        NO_CHANGES_SEEN,
        /** No policy of the domain is stored. */
        NO_STORED_POLICY,
        /** A policy of the domain has no stored document, an unreadable one, or one with missing rules. */
        SNAPSHOT_UNUSABLE,
        /** No changed access rule is stored: the group holds only new rules, only objects, or both. */
        NO_STORED_RULE
    }

    public sealed interface Answer permits Read, NotDetermined {}
    /**
     * @param policyIds the policies to read, sorted by id, never empty
     * @param othersElsewhere policy id outside the list to the changed uids it stores that are no access rule; no reason to read it
     */
    public record Read(List<String> policyIds, Map<String, List<String>> othersElsewhere) implements Answer {
        public Read {
            policyIds = List.copyOf(policyIds);
            othersElsewhere = Map.copyOf(othersElsewhere);
            if (policyIds.isEmpty()) throw new IllegalArgumentException("CP_CHANGED_POLICIES_EMPTY_READ");
        }
    }
    public record NotDetermined(Reason reason) implements Answer {}

    private static final ObjectMapper JSON = new ObjectMapper();

    private CpChangedPolicies() {}

    /**
     * {@code domain} is every policy of one Check Point domain (one management source and container) that the manager still
     * delivers, including those without a stored snapshot (empty document). A supplier's own failure (database) is not
     * caught: the caller then has no answer and starts nothing.
     */
    public static Answer calculate(Session session, List<StoredPolicy> domain) {
        if (session.tooMany()) return not(Reason.TOO_MANY);
        if (session.ruleUids().isEmpty() && session.otherUids().isEmpty()) return not(Reason.NO_CHANGES_SEEN);
        if (domain.isEmpty()) return not(Reason.NO_STORED_POLICY);
        if (session.ruleUids().isEmpty()) return not(Reason.NO_STORED_RULE);
        Set<String> read = new TreeSet<>();
        Map<String, List<String>> elsewhere = new TreeMap<>();
        for (StoredPolicy policy : domain) {
            Held held = policy.document().get().map(document -> read(policy.policyId(), document, session)).orElse(null);
            if (held == null) return not(Reason.SNAPSHOT_UNUSABLE);
            if (held.rule()) read.add(policy.policyId());
            else if (!held.others().isEmpty()) elsewhere.put(policy.policyId(), List.copyOf(held.others()));
        }
        return read.isEmpty() ? not(Reason.NO_STORED_RULE) : new Read(List.copyOf(read), elsewhere);
    }

    private static Answer not(Reason reason) { return new NotDetermined(reason); }

    /** Whether one policy holds a changed access rule, and the other changed uids it stores. */
    private record Held(boolean rule, Set<String> others) {}

    /** Null when the document is not a usable snapshot of this Check Point policy. */
    private static Held read(String policyId, String document, Session session) {
        // A stored object keeps the vendor uid only inside its hashed id, so the changed uid is hashed the same way.
        Map<String, String> targets = new HashMap<>();
        for (String uid : session.otherUids()) targets.put(PolicySnapshot.ref(policyId, "object", uid), uid);
        Set<String> rules = new HashSet<>(), others = new TreeSet<>();
        boolean metadata = false, sections = false, objects = false;
        try (JsonParser parser = JSON.getFactory().createParser(document)) {
            expect(parser.nextToken(), JsonToken.START_OBJECT);
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String field = parser.currentName();
                JsonToken value = parser.nextToken();
                switch (field) {
                    case "metadata" -> {
                        JsonNode meta = parser.readValueAsTree();
                        if (!policyId.equals(meta.path("id").asText()) || !"CP".equals(meta.path("vendor").asText())) return null;
                        metadata = true;
                    }
                    case "sections" -> {
                        expect(value, JsonToken.START_ARRAY);
                        sections(parser, session, rules, others);
                        sections = true;
                    }
                    case "objects" -> {
                        expect(value, JsonToken.START_OBJECT);
                        while (parser.nextToken() == JsonToken.FIELD_NAME) {
                            String uid = targets.get(parser.currentName());
                            if (uid != null) others.add(uid);
                            expect(parser.nextToken(), JsonToken.START_OBJECT);
                            parser.skipChildren();
                        }
                        expect(parser.currentToken(), JsonToken.END_OBJECT);
                        objects = true;
                    }
                    case "failures" -> {
                        JsonNode failures = parser.readValueAsTree();
                        for (JsonNode f : failures) {
                            var failure = new PolicySnapshot.CollectionFailure(f.path("layerRef").asText(), f.path("reason").asText(),
                                    f.path("layerName").asText(), f.path("offset").asInt());
                            if (!PolicySnapshot.unknownPart(failure)
                                    && !PolicySnapshot.ADVISORY_REASONS.contains(failure.reason())) return null;
                        }
                    }
                    default -> parser.skipChildren();
                }
            }
            expect(parser.currentToken(), JsonToken.END_OBJECT);
        } catch (IOException | IllegalArgumentException unreadable) {
            return null;
        }
        return metadata && sections && objects ? new Held(!rules.isEmpty(), others) : null;
    }

    private static void sections(JsonParser parser, Session session, Set<String> rules, Set<String> others) throws IOException {
        while (parser.nextToken() == JsonToken.START_OBJECT) {
            boolean listed = false;
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String field = parser.currentName();
                JsonToken value = parser.nextToken();
                if (!field.equals("rules")) { parser.skipChildren(); continue; }
                expect(value, JsonToken.START_ARRAY);
                while (parser.nextToken() == JsonToken.START_OBJECT) {
                    JsonNode rule = parser.readValueAsTree();
                    String uid = rule.path("uuid").asText();
                    if (session.ruleUids().contains(uid)) rules.add(uid);
                    if (session.otherUids().contains(uid)) others.add(uid); // a NAT rule
                }
                expect(parser.currentToken(), JsonToken.END_ARRAY);
                listed = true;
            }
            expect(parser.currentToken(), JsonToken.END_OBJECT);
            if (!listed) throw new IllegalArgumentException("CP_CHANGED_POLICIES_SECTION");
        }
        expect(parser.currentToken(), JsonToken.END_ARRAY);
    }

    private static void expect(JsonToken actual, JsonToken wanted) {
        if (actual != wanted) throw new IllegalArgumentException("CP_CHANGED_POLICIES_DOCUMENT");
    }
}
