package com.securityexpert.nexus.ui2.service.zonematrix;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Rule identity key of a Cisco ASA access-control entry (ACE), contract Amendment 2026-11-30 A.1 Q3.
 *
 * <p>An ACE has no vendor identifier. Its identity is an engineering fingerprint of three parts: the ACL name, a
 * canonical SHA-256 digest of the ACE's resolved content and an occurrence index among identical ACEs of the same ACL.
 * The key is compared exactly and is never read as a vendor identity (identity law). Inserting or moving an ACE keeps
 * every key, because neither the position nor the section it is bound in is part of it; editing an ACE changes the
 * digest, so the old finding resolves as "rule changed" and a new one opens.</p>
 *
 * <p>The digest covers what decides a match: the action, the enabled state, and the resolved source, destination and
 * service content (object names are not part of it, their content is), plus the {@code time}, {@code user} and
 * {@code security-group} constraints. It leaves out the position, the rule name (which carries the position), the log
 * option, the remarks and the binding (interface, direction), none of which changes what the ACE matches. An ACE the
 * parser did not read has no readable content; it is digested as unread, so identical unread ACEs of one ACL are told
 * apart by occurrence only.</p>
 *
 * <p>Pure: reads only the given snapshot.</p>
 */
public final class ZoneMatrixAsaRuleKey {
    private ZoneMatrixAsaRuleKey() {}

    private static final String KEY_PREFIX = "asa-ace/";
    private static final int DEPTH_LIMIT = 32;

    /** The key of every ACE of every {@code access-group} section of {@code snapshot}, by rule id. */
    public static Map<String, String> keysByRuleId(PolicySnapshot snapshot) {
        Map<String, String> keys = new HashMap<>();
        for (Section section : snapshot.sections()) {
            if (!ZoneMatrixPolicyBridge.ASA_ACCESS_GROUP_SOURCE.equals(section.source())) continue;
            Map<String, Integer> seen = new HashMap<>();
            for (Rule rule : section.rules()) {
                String acl = aclName(rule);
                String digest = digest(snapshot, rule);
                int occurrence = seen.merge(acl + "\u0000" + digest, 1, Integer::sum) - 1;
                keys.put(rule.id(), key(acl, digest, occurrence));
            }
        }
        return Collections.unmodifiableMap(keys);
    }

    /**
     * The key of one ACE from its three parts: {@code asa-ace/<ACL reference>/<identity>}. Each part of the identity is
     * length-prefixed, so no part can run into another; the ACL reference is the same length-prefixed digest of the ACL
     * name alone (never the name), so the finding lifecycle can tell which ACL a key belongs to (Q3: an edited ACE
     * resolves the old finding as "rule changed") without parsing the identity.
     */
    public static String key(String aclName, String digest, int occurrence) {
        return KEY_PREFIX + PolicySnapshot.ref(aclName) + "/" + PolicySnapshot.ref(aclName, digest, String.valueOf(occurrence));
    }

    /** True when {@code ruleUid} is an ASA ACE key built by {@link #key}. */
    public static boolean isKey(String ruleUid) {
        return aclRefOf(ruleUid) != null;
    }

    /** The opaque ACL reference of an ASA ACE key, or {@code null} when {@code ruleUid} is not one. */
    public static String aclRefOf(String ruleUid) {
        if (ruleUid == null || !ruleUid.startsWith(KEY_PREFIX)) return null;
        int slash = ruleUid.indexOf('/', KEY_PREFIX.length());
        if (slash <= KEY_PREFIX.length() || slash == ruleUid.length() - 1) return null;
        return ruleUid.substring(KEY_PREFIX.length(), slash);
    }

    /** The snapshot with each {@code access-group} ACE carrying its key where the engine reads the rule identifier. */
    public static PolicySnapshot withKeys(PolicySnapshot snapshot) {
        Map<String, String> keys = keysByRuleId(snapshot);
        if (keys.isEmpty()) return snapshot;
        List<Section> sections = new ArrayList<>(snapshot.sections().size());
        for (Section section : snapshot.sections()) {
            if (!ZoneMatrixPolicyBridge.ASA_ACCESS_GROUP_SOURCE.equals(section.source())) {
                sections.add(section);
                continue;
            }
            List<Rule> rules = new ArrayList<>(section.rules().size());
            for (Rule r : section.rules()) {
                rules.add(new Rule(r.id(), keys.get(r.id()), r.number(), r.name(), r.enabled(), r.source(),
                        r.destination(), r.service(), r.application(), r.action(), r.log(), r.comment(), r.extras(),
                        r.hitCounts()));
            }
            sections.add(new Section(section.id(), section.name(), section.source(), section.parentRuleId(), rules));
        }
        return new PolicySnapshot(snapshot.metadata(), sections, snapshot.objects(), snapshot.failures());
    }

    /** Canonical digest (SHA-256, hex) of the resolved content of one ACE. */
    public static String digest(PolicySnapshot snapshot, Rule rule) {
        StringBuilder text = new StringBuilder();
        text.append("action=").append(rule.action()).append('\n');
        text.append("enabled=").append(rule.enabled()).append('\n');
        boolean unparsed = rule.extras().containsKey("asa-unparsed");
        text.append("unparsed=").append(unparsed).append('\n');
        if (!unparsed) {
            text.append("src=").append(cell(snapshot, rule.source())).append('\n');
            text.append("dst=").append(cell(snapshot, rule.destination())).append('\n');
            text.append("svc=").append(cell(snapshot, rule.service())).append('\n');
        }
        for (String extra : List.of("time", "user", "security-group")) {
            List<String> values = new ArrayList<>(rule.extras().getOrDefault(extra, List.of()));
            Collections.sort(values);
            text.append(extra).append('=').append(values).append('\n');
        }
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(text.toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is a required JDK algorithm", impossible);
        }
    }

    private static String aclName(Rule rule) {
        List<String> acl = rule.extras().getOrDefault("asa-acl", List.of());
        return acl.size() == 1 ? acl.get(0) : "";
    }

    private static String cell(PolicySnapshot snapshot, Cell cell) {
        List<String> parts = new ArrayList<>(cell.refs().size());
        for (String ref : cell.refs()) parts.add(object(snapshot.objects(), ref, 0, new java.util.HashSet<>()));
        Collections.sort(parts);
        return (cell.negated() ? "!" : "") + parts;
    }

    /** Content of one object: its type, status and values, with group members expanded; its name only when it is all there is. */
    private static String object(Map<String, PolicyObject> objects, String id, int depth, Set<String> path) {
        PolicyObject o = objects.get(id);
        if (o == null) return "missing";
        if (depth > DEPTH_LIMIT || !path.add(id)) return "cycle";
        try {
            List<String> values = new ArrayList<>(o.values());
            Collections.sort(values);
            List<String> members = new ArrayList<>(o.members().size());
            for (String member : o.members()) members.add(object(objects, member, depth + 1, path));
            Collections.sort(members);
            StringBuilder out = new StringBuilder(o.type()).append('|').append(o.status());
            if (!values.isEmpty()) out.append("|v=").append(values);
            if (!o.members().isEmpty()) out.append("|m=").append(members);
            // An object with neither values nor members (an unresolved or unsupported reference, any6) is its name.
            if (values.isEmpty() && o.members().isEmpty() && !"any".equals(o.type())) out.append("|n=").append(o.name());
            return out.toString();
        } finally {
            path.remove(id);
        }
    }
}
