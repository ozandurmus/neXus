package com.securityexpert.nexus.ui2.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The digest an approval of a rule change job binds (docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 5); the content
 * digest of one rule comes from {@link RuleComparison}. SHA-256 over length-prefixed parts, so no two different inputs read the same; no
 * value is case-folded, reordered or otherwise normalised. Every later step that compares a rule or a job uses this class.
 */
public final class RuleChangeDigest {

    /** One rule of the job, in job order. */
    public record Rule(String managerId, String target, String uid, String name, String layerOrOwner, String contentDigest) {
    }

    /**
     * One new rule of a write (contract V2 section 5). A cell entry says what stands there: the UID of a reused object,
     * the name of a new one, or a name of the narrowed rule's own cell.
     */
    public record NewRule(String name, String above, String comment, List<String> source, List<String> destination,
            List<String> service, String action, List<String> track, List<String> installOn) {
    }

    /**
     * An object of a write: a new one has type, name and value; a reused one has its UID. A reused object of a Panorama
     * write, and a Check Point service that was chosen with its protocol handler, have all four: the run compares the
     * object with the type and value the plan saw.
     */
    public record WriteObject(String type, String name, String value, String reusedUid) {
    }

    /** An old rule of a merge, in policy order; {@code comment} is the whole comment it gets when it is disabled. */
    public record OldRule(String uid, String name, String contentDigest, String comment) {
    }

    /**
     * What makes a write a merge (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md section 3): the write has one new rule,
     * above the first of these old rules, and disables all of them.
     *
     * @param unionCell the one cell of the new rule that holds the objects of all old rules: source, destination or service;
     *                  the others are those of the first old rule
     * @param between   the UIDs of the enabled rules between the first and the last old rule, in policy order
     */
    public record Merge(String unionCell, List<OldRule> oldRules, List<String> between) {
        public Merge {
            oldRules = List.copyOf(oldRules);
            between = List.copyOf(between);
        }
    }

    /**
     * What a job that writes new rules would do. {@code changes}: new objects, new rules, a changed label and disabled
     * old rules. {@code scopes}: on Panorama the device groups the plan read, as {@link #scopes(List, Collection)} writes
     * them; empty on Check Point. {@code merge}: null unless the write is a merge; {@code anchorUid} is then the first
     * old rule.
     */
    public record Write(String managerId, String target, String requestNumber, String anchorUid, String anchorDigest,
            List<NewRule> rules, List<WriteObject> objects, String labelText, String anchorComment,
            List<String> alreadyThere, int changes, List<String> scopes, Merge merge) {
        public Write {
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
        }

        public Write(String managerId, String target, String requestNumber, String anchorUid, String anchorDigest,
                List<NewRule> rules, List<WriteObject> objects, String labelText, String anchorComment,
                List<String> alreadyThere, int changes, List<String> scopes) {
            this(managerId, target, requestNumber, anchorUid, anchorDigest, rules, objects, labelText, anchorComment,
                    alreadyThere, changes, scopes, null);
        }

        public Write(String managerId, String target, String requestNumber, String anchorUid, String anchorDigest,
                List<NewRule> rules, List<WriteObject> objects, String labelText, String anchorComment,
                List<String> alreadyThere, int changes) {
            this(managerId, target, requestNumber, anchorUid, anchorDigest, rules, objects, labelText, anchorComment,
                    alreadyThere, changes, List.of());
        }

        /** The rules the order touches: the new ones and, in a merge, the old ones it disables. */
        public int touchedRules() {
            return rules.size() + (merge == null ? 0 : merge.oldRules().size());
        }
    }

    /**
     * The device groups of a Panorama plan in one writing: the group's line from the top, the group last, then the groups
     * below it sorted by name. The plan and the run write them the same way, so a changed hierarchy is seen.
     */
    public static List<String> scopes(List<String> line, Collection<String> below) {
        List<String> scopes = new ArrayList<>();
        line.forEach(group -> scopes.add("line:" + group));
        below.stream().sorted().forEach(group -> scopes.add("below:" + group));
        return List.copyOf(scopes);
    }

    /** A rule a write job created, by the UID recorded when it was proven. */
    public record CreatedRule(String uid, String name) {
    }

    /**
     * What the take back of a finished write job would do. {@code sourceDigest} is the approved record of that job;
     * {@code writtenComment} is what it wrote into the old rule, null when it wrote none. {@code merge}: the merge part of
     * that job's order when it was a merge, else null; its old rules are enabled again.
     */
    public record TakeBack(String managerId, String target, String sourceJobId, String sourceDigest, String anchorUid,
            String writtenComment, List<CreatedRule> rules, Merge merge) {

        public TakeBack(String managerId, String target, String sourceJobId, String sourceDigest, String anchorUid,
                String writtenComment, List<CreatedRule> rules) {
            this(managerId, target, sourceJobId, sourceDigest, anchorUid, writtenComment, rules, null);
        }

        /** The rules the order touches: those it removes and, for a merge, those it enables again. */
        public int touchedRules() {
            return rules.size() + (merge == null ? 0 : merge.oldRules().size());
        }
    }

    private RuleChangeDigest() {
    }

    /**
     * The settings the digest of a write covers, in their one fixed order: making the job, approving it and the change
     * program's check all take them from here.
     */
    public static Map<String, String> writeSettings(String rehearsal, String level) {
        Map<String, String> settings = new LinkedHashMap<>();
        settings.put("rehearsal", rehearsal);
        settings.put("level", level);
        return settings;
    }

    /** The approval digest of a write: action, target, credential reference, settings, request lines and the write. */
    public static String write(String credentialReference, Map<String, String> settings, List<String> requestLines,
            Write write) {
        MessageDigest digest = sha256();
        put(digest, "job", "WRITE", credentialReference, Integer.toString(settings.size()));
        settings.forEach((key, value) -> put(digest, key, value));
        list(digest, requestLines);
        put(digest, write.managerId(), write.target(), write.requestNumber(), write.anchorUid(), write.anchorDigest(),
                write.labelText(), write.anchorComment(), Integer.toString(write.changes()));
        list(digest, write.alreadyThere());
        put(digest, Integer.toString(write.rules().size()));
        for (NewRule rule : write.rules()) {
            put(digest, rule.name(), rule.above(), rule.comment(), rule.action());
            list(digest, rule.source());
            list(digest, rule.destination());
            list(digest, rule.service());
            list(digest, rule.track());
            list(digest, rule.installOn());
        }
        put(digest, Integer.toString(write.objects().size()));
        for (WriteObject object : write.objects()) {
            put(digest, object.type(), object.name(), object.value(), object.reusedUid());
        }
        // Only a Panorama write names scopes; a Check Point digest is what it was.
        if (!write.scopes().isEmpty()) {
            list(digest, write.scopes());
        }
        merge(digest, write.merge());
        return HexFormat.of().formatHex(digest.digest());
    }

    /** The approval digest of a take back: action, credential reference, request lines and what is removed. */
    public static String takeBack(String credentialReference, List<String> requestLines, TakeBack takeBack) {
        MessageDigest digest = sha256();
        put(digest, "job", "TAKE_BACK", credentialReference);
        list(digest, requestLines);
        put(digest, takeBack.managerId(), takeBack.target(), takeBack.sourceJobId(), takeBack.sourceDigest(),
                takeBack.anchorUid(), takeBack.writtenComment(), Integer.toString(takeBack.rules().size()));
        takeBack.rules().forEach(rule -> put(digest, rule.uid(), rule.name()));
        merge(digest, takeBack.merge());
        return HexFormat.of().formatHex(digest.digest());
    }

    /** Only a merge has this part; the digest of every other order is what it was. */
    private static void merge(MessageDigest digest, Merge merge) {
        if (merge == null) {
            return;
        }
        put(digest, "merge", merge.unionCell(), Integer.toString(merge.oldRules().size()));
        merge.oldRules().forEach(rule -> put(digest, rule.uid(), rule.name(), rule.contentDigest(), rule.comment()));
        list(digest, merge.between());
    }

    private static void list(MessageDigest digest, List<String> values) {
        put(digest, Integer.toString(values.size()));
        values.forEach(value -> put(digest, value));
    }

    /**
     * In the contract's order: action, manager and target (with each rule, since a job may span policies), credential
     * reference, settings, the approved request lines, and per rule UID, name, layer or owner group and content digest.
     *
     * @param credentialReference null until the account choice exists
     * @param settings            in a fixed order (the caller's map must iterate in it)
     * @param requestLines        empty until requests are built
     */
    public static String job(String action, String credentialReference, Map<String, String> settings,
            List<String> requestLines, List<Rule> rules) {
        MessageDigest digest = sha256();
        put(digest, "job", action, credentialReference, Integer.toString(settings.size()));
        settings.forEach((key, value) -> put(digest, key, value));
        put(digest, Integer.toString(requestLines.size()));
        requestLines.forEach(line -> put(digest, line));
        put(digest, Integer.toString(rules.size()));
        for (Rule rule : rules) {
            put(digest, rule.managerId(), rule.target(), rule.uid(), rule.name(), rule.layerOrOwner(), rule.contentDigest());
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /** A null part is written as {@code -}, so it never equals an empty one. */
    private static void put(MessageDigest digest, String... parts) {
        for (String part : parts) {
            if (part == null) {
                digest.update((byte) '-');
                continue;
            }
            byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
            digest.update((bytes.length + ":").getBytes(StandardCharsets.US_ASCII));
            digest.update(bytes);
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
