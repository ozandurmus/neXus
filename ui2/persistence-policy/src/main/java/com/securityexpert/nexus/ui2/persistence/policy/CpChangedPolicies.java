package com.securityexpert.nexus.ui2.persistence.policy;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;

/**
 * Which stored policies of one Check Point domain must be read after a published session, from the changed uids alone.
 * A pure calculation: it starts nothing, asks no device and opens no transaction; the caller supplies the stored documents.
 * Guidance: {@code docs/design/POLICY_READ_ONLY_WHAT_CHANGED_CONTRACT_DRAFT_2026_12_28.md} section 2.3 (DRAFT).
 *
 * <p>The answer is either a non-empty list of policy ids or one closed reason why it is not determined; it is never
 * "nothing to read". One undetermined change makes the whole answer undetermined. Uids are compared exactly as stored.
 *
 * <p><b>Unlisted operation words</b> (only "Modify Rule" is measured; every other word is {@link Operation#OTHER}). A session
 * with such a change is narrowed only when every change is an access rule, at least one uid is stored and all stored uids lie
 * in one and the same policy; an access rule uid that no policy stores is then taken to be a new rule of that policy. The
 * messages name no layer and no package, so this is an inference: a new rule of another policy is left to the scheduled read.
 *
 * <p>Documents are asked for one at a time and walked token by token, one rule or object at a time; after a document only
 * the matched changed uids are kept, so the memory of a calculation is that of its largest single policy.
 */
public final class CpChangedPolicies {
    /** An object or group change used by more policies than this is not narrowed. */
    public static final int MAX_POLICIES_PER_OBJECT = 3;

    public enum Operation { ADD, MODIFY, DELETE, OTHER }
    /** {@code RULE}: an access or NAT rule. {@code OBJECT}: an object or group. Anything else is {@code OTHER}. */
    public enum ObjectKind { RULE, OBJECT, OTHER }
    /** One change of a published session: two closed words and the vendor's opaque uid, unaltered. */
    public record Change(Operation operation, ObjectKind kind, String uid) {}
    /** The changes of one published session; {@code tooMany} says the caller could not keep all of them. */
    public record Session(List<Change> changes, boolean tooMany) {
        public Session { changes = changes == null ? List.of() : List.copyOf(changes); }
    }
    /** One stored policy of the domain; an empty document is a policy with no usable snapshot. */
    public record StoredPolicy(String policyId, Supplier<Optional<String>> document) {}

    public enum Reason {
        /** The session had more changes than the caller kept. */
        TOO_MANY,
        /** No change was seen for the session. */
        NO_CHANGES_SEEN,
        /** A change with an object type this calculation does not handle, or an unlisted operation that cannot be narrowed. */
        OTHER_CHANGE,
        /** No policy of the domain is stored. */
        NO_STORED_POLICY,
        /** A policy of the domain has no stored document, an unreadable one, or one with missing rules. */
        SNAPSHOT_UNUSABLE,
        /** A changed uid is in no stored policy, for example a new rule. */
        UID_NOT_STORED,
        /** A changed object is stored, but no rule of any policy is proven to use it. */
        USED_BY_NO_RULE,
        /** A changed object or group touches more than {@link #MAX_POLICIES_PER_OBJECT} policies. */
        TOUCHES_MANY
    }

    public sealed interface Answer permits Read, NotDetermined {}
    /** The policies to read, sorted by id, never empty. */
    public record Read(List<String> policyIds) implements Answer {
        public Read {
            policyIds = List.copyOf(policyIds);
            if (policyIds.isEmpty()) throw new IllegalArgumentException("CP_CHANGED_POLICIES_EMPTY_READ");
        }
    }
    public record NotDetermined(Reason reason) implements Answer {}

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final List<String> CELLS = List.of("source", "destination", "service", "application");
    /** The value prefixes under which an object refers to another object (group with exclusion, access role). */
    private static final List<String> VALUE_REFS = List.of("include: ", "except: ", "networks: ");
    /** The length of {@link PolicySnapshot#ref}: an extras or value text of another length is no object reference. */
    private static final int REF_LENGTH = 36;

    private CpChangedPolicies() {}

    /**
     * {@code domain} is every policy of one Check Point domain (one management source and container) that the manager still
     * delivers, including those without a stored snapshot (empty document). A supplier's own failure (database) is not
     * caught: the caller then has no answer and starts nothing.
     */
    public static Answer calculate(Session session, List<StoredPolicy> domain) {
        if (session.tooMany()) return not(Reason.TOO_MANY);
        if (session.changes().isEmpty()) return not(Reason.NO_CHANGES_SEEN);
        Set<String> ruleUids = new HashSet<>(), objectUids = new HashSet<>();
        boolean rulesOnly = session.changes().stream().allMatch(c -> c.kind() == ObjectKind.RULE);
        boolean unlisted = session.changes().stream().anyMatch(c -> c.operation() == null || c.operation() == Operation.OTHER);
        if (unlisted && !rulesOnly) return not(Reason.OTHER_CHANGE);
        for (Change change : session.changes()) {
            if (change.kind() == null || change.kind() == ObjectKind.OTHER) return not(Reason.OTHER_CHANGE);
            if (change.uid() == null || change.uid().isBlank()) return not(Reason.UID_NOT_STORED);
            (change.kind() == ObjectKind.RULE ? ruleUids : objectUids).add(change.uid());
        }
        if (domain.isEmpty()) return not(Reason.NO_STORED_POLICY);
        Map<String, Held> policies = new HashMap<>();
        for (StoredPolicy policy : domain) {
            Optional<String> document = policy.document().get();
            Held held = document.isEmpty() ? null : read(policy.policyId(), document.get(), ruleUids, objectUids);
            if (held == null) return not(Reason.SNAPSHOT_UNUSABLE);
            policies.put(policy.policyId(), held);
        }
        Set<String> read = new TreeSet<>();
        for (Change change : session.changes()) {
            List<String> touched = new ArrayList<>();
            boolean stored = false;
            for (var policy : policies.entrySet()) {
                Held held = policy.getValue();
                if (change.kind() == ObjectKind.RULE) {
                    if (held.rules().contains(change.uid())) touched.add(policy.getKey());
                } else {
                    stored |= held.storedObjects().contains(change.uid());
                    if (held.usedObjects().contains(change.uid()) || held.unknownMembers()) touched.add(policy.getKey());
                }
            }
            if (change.kind() == ObjectKind.RULE) {
                if (touched.isEmpty() && !unlisted) return not(Reason.UID_NOT_STORED);
            } else {
                if (!stored) return not(Reason.UID_NOT_STORED);
                if (touched.isEmpty()) return not(Reason.USED_BY_NO_RULE);
                if (touched.size() > MAX_POLICIES_PER_OBJECT) return not(Reason.TOUCHES_MANY);
            }
            read.addAll(touched);
        }
        // With an unlisted operation the stored uids must name exactly one policy; none or several leaves it open.
        if (unlisted && read.size() != 1) return not(Reason.OTHER_CHANGE);
        return new Read(List.copyOf(read));
    }

    private static Answer not(Reason reason) { return new NotDetermined(reason); }

    /**
     * What one policy holds of the changed uids. {@code unknownMembers}: the rules use something whose content is not
     * stored (a group without known members, an unresolved reference, an unread NAT rulebase), so it may hold any object.
     */
    private record Held(Set<String> rules, Set<String> storedObjects, Set<String> usedObjects, boolean unknownMembers) {}

    /** The parts of one object that the walk over "what do the rules use" needs. */
    private record Node(List<String> refs, boolean unknown) {}

    /** Null when the document is not a usable snapshot of this Check Point policy. */
    private static Held read(String policyId, String document, Set<String> ruleUids, Set<String> objectUids) {
        // A stored object keeps the vendor uid only inside its hashed id, so the changed uid is hashed the same way.
        Map<String, String> targets = new HashMap<>();
        for (String uid : objectUids) targets.put(PolicySnapshot.ref(policyId, "object", uid), uid);
        Set<String> rules = new HashSet<>(), refs = new HashSet<>();
        Map<String, Node> objects = new HashMap<>();
        boolean metadata = false, sections = false, objectMap = false, natUnknown = false;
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
                        sections(parser, ruleUids, rules, targets.isEmpty() ? null : refs);
                        sections = true;
                    }
                    case "objects" -> {
                        expect(value, JsonToken.START_OBJECT);
                        while (parser.nextToken() == JsonToken.FIELD_NAME) {
                            String id = parser.currentName();
                            expect(parser.nextToken(), JsonToken.START_OBJECT);
                            if (targets.isEmpty()) parser.skipChildren();
                            else objects.put(id, node(parser.readValueAsTree()));
                        }
                        expect(parser.currentToken(), JsonToken.END_OBJECT);
                        objectMap = true;
                    }
                    case "failures" -> {
                        JsonNode failures = parser.readValueAsTree();
                        for (JsonNode f : failures) {
                            var failure = new PolicySnapshot.CollectionFailure(f.path("layerRef").asText(), f.path("reason").asText(),
                                    f.path("layerName").asText(), f.path("offset").asInt());
                            if (PolicySnapshot.unknownPart(failure)) natUnknown = true;
                            else if (!PolicySnapshot.ADVISORY_REASONS.contains(failure.reason())) return null;
                        }
                    }
                    default -> parser.skipChildren();
                }
            }
            expect(parser.currentToken(), JsonToken.END_OBJECT);
        } catch (IOException | IllegalArgumentException unreadable) {
            return null;
        }
        if (!metadata || !sections || !objectMap) return null;
        Set<String> stored = new HashSet<>(), used = new HashSet<>();
        targets.forEach((id, uid) -> { if (objects.containsKey(id)) stored.add(uid); });
        boolean unknown = natUnknown;
        Set<String> seen = new HashSet<>();
        ArrayDeque<String> open = new ArrayDeque<>(refs);
        while (!open.isEmpty()) {
            String id = open.pop();
            if (!seen.add(id)) continue; // groups may contain each other
            String uid = targets.get(id);
            if (uid != null) used.add(uid);
            Node node = objects.get(id);
            if (node == null) continue;
            unknown |= node.unknown();
            open.addAll(node.refs());
        }
        return new Held(rules, stored, used, unknown);
    }

    /** Walks the sections; {@code refs} is null when no object changed and the rules' references are not needed. */
    private static void sections(JsonParser parser, Set<String> ruleUids, Set<String> rules, Set<String> refs) throws IOException {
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
                    if (ruleUids.contains(uid)) rules.add(uid);
                    if (refs == null) continue;
                    for (String cell : CELLS) for (JsonNode ref : rule.path(cell).path("refs")) refs.add(ref.asText());
                    // Extras mix object references (install-on, time, translated-source, ...) with plain texts; only a text of
                    // a reference's length can name an object, and one that names none leads nowhere.
                    for (JsonNode list : rule.path("extras")) for (JsonNode text : list)
                        if (text.asText().length() == REF_LENGTH) refs.add(text.asText());
                }
                expect(parser.currentToken(), JsonToken.END_ARRAY);
                listed = true;
            }
            expect(parser.currentToken(), JsonToken.END_OBJECT);
            if (!listed) throw new IllegalArgumentException("CP_CHANGED_POLICIES_SECTION");
        }
        expect(parser.currentToken(), JsonToken.END_ARRAY);
    }

    private static Node node(JsonNode object) {
        List<String> refs = new ArrayList<>();
        for (JsonNode member : object.path("members")) refs.add(member.asText());
        boolean include = false, except = false, networks = false;
        for (JsonNode value : object.path("values")) {
            String text = value.asText();
            include |= text.startsWith("include: ");
            except |= text.startsWith("except: ");
            networks |= text.startsWith("networks: ");
            for (String prefix : VALUE_REFS)
                if (text.startsWith(prefix) && text.length() == prefix.length() + REF_LENGTH) refs.add(text.substring(prefix.length()));
        }
        String type = object.path("type").asText(), status = object.path("status").asText();
        boolean unknown = status.equals("UNRESOLVED")
                // A group with exclusion is the only unsupported "group"; without both operands its content is not stored.
                || type.equals("group") && status.equals("UNSUPPORTED") && !(include && except)
                || type.equals("access-role") && !networks
                // These group kinds are not marked unresolved when a read gave no member list, so an empty one proves nothing.
                || (type.equals("time-group") || type.equals("application-group")) && refs.isEmpty();
        return new Node(refs, unknown);
    }

    private static void expect(JsonToken actual, JsonToken wanted) {
        if (actual != wanted) throw new IllegalArgumentException("CP_CHANGED_POLICIES_DOCUMENT");
    }
}
