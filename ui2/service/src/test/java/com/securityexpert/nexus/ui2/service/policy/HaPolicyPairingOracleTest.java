package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.InventoryProvenance;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/**
 * Seeded metamorphic oracle for the HA pair policy comparison ({@link HaPolicyPairing}, canonical hash HAPOL1; PO
 * decision record 2026-11-14 decision 6, design 2026-11-14 section 5.1). The class javadoc of HaPolicyPairing is the SPEC
 * for what to perturb (excluded fields must not matter) and what to mutate (included fields must matter); the checks
 * compare outcomes only and never recompute the digest. The data model below is a plain, mutable description of a policy
 * from which snapshots are built with member-specific device-derived ids; every number is synthetic.
 *
 * <p>Four parts per seed: (1) invariance under excluded fields, (2) sensitivity to every included field, (3) framing
 * collisions, (4) order of checks, context sets, member swap, vendor mixing. Non-vacuity floors are asserted.</p>
 */
class HaPolicyPairingOracleTest {
    static final long[] SEEDS = {20261129L, 7L, 424242L};
    static final int PAIRS = 2000;
    static final String A = "dev-fw-tango-04", B = "dev-fw-tango-05";
    static final String OBJ = "\u0001obj:";   // marks a reference to an object of the model (never a literal prefix)
    static final String DANGLING = "\u0001dangling-parent";

    // ------------------------------------------------------------------ the model

    static final class ObjSpec {
        String key, name, type, status; PolicySchedule schedule; List<String> values = new ArrayList<>(), members = new ArrayList<>();
        ObjSpec copy() {
            var o = new ObjSpec(); o.key = key; o.name = name; o.type = type; o.status = status; o.schedule = schedule;
            o.values = new ArrayList<>(values); o.members = new ArrayList<>(members); return o;
        }
    }

    static final class CellSpec {
        List<String> refs = new ArrayList<>(); boolean negated; boolean nullCell;
        CellSpec copy() { var c = new CellSpec(); c.refs = new ArrayList<>(refs); c.negated = negated; c.nullCell = nullCell; return c; }
    }

    static final class RuleSpec {
        String key, name, uuid, action, log, comment; Boolean enabled = true; int numberShift;
        CellSpec[] cells = {new CellSpec(), new CellSpec(), new CellSpec(), new CellSpec()};
        TreeMap<String, List<String>> extras = new TreeMap<>();
        RuleSpec copy() {
            var r = new RuleSpec(); r.key = key; r.name = name; r.uuid = uuid; r.action = action; r.log = log; r.comment = comment;
            r.enabled = enabled; r.numberShift = numberShift;
            for (int i = 0; i < 4; i++) r.cells[i] = cells[i].copy();
            extras.forEach((k, v) -> r.extras.put(k, new ArrayList<>(v)));
            return r;
        }
    }

    static final class SecSpec {
        String name, source, parentKey; List<RuleSpec> rules = new ArrayList<>();
        SecSpec copy() {
            var s = new SecSpec(); s.name = name; s.source = source; s.parentKey = parentKey;
            for (RuleSpec r : rules) s.rules.add(r.copy());
            return s;
        }
    }

    static final class Content {
        String vendor, metaName, container; List<SecSpec> sections = new ArrayList<>(); Map<String, ObjSpec> objects = new LinkedHashMap<>();
        boolean nonAdvisoryFailure; int next;
        Content copy() {
            var c = new Content(); c.vendor = vendor; c.metaName = metaName; c.container = container; c.nonAdvisoryFailure = nonAdvisoryFailure; c.next = next;
            for (SecSpec s : sections) c.sections.add(s.copy());
            objects.forEach((k, v) -> c.objects.put(k, v.copy()));
            return c;
        }
        List<RuleSpec> flat() { List<RuleSpec> all = new ArrayList<>(); for (SecSpec s : sections) all.addAll(s.rules); return all; }
        /** The objects a rule cell or extras value reaches, directly or through members (independent of the hash). */
        TreeSet<String> reachable() {
            TreeSet<String> seen = new TreeSet<>(); List<String> todo = new ArrayList<>();
            for (RuleSpec r : flat()) {
                for (CellSpec c : r.cells) todo.addAll(c.refs);
                r.extras.values().forEach(todo::addAll);
            }
            while (!todo.isEmpty()) {
                String ref = todo.remove(todo.size() - 1);
                if (!ref.startsWith(OBJ)) continue;
                String key = ref.substring(OBJ.length());
                if (objects.containsKey(key) && seen.add(key)) todo.addAll(objects.get(key).members);
            }
            return seen;
        }
    }

    /** Length-framed raw description of a model: two models are the same policy iff their descriptions are equal. */
    static String describe(Content c) {
        StringBuilder out = new StringBuilder();
        q(out, c.vendor); q(out, c.metaName); q(out, c.container);
        TreeSet<String> reach = c.reachable();
        for (SecSpec s : c.sections) {
            out.append("S"); q(out, s.name); q(out, s.source); q(out, s.parentKey == null ? null : positionOf(c, s.parentKey));
            for (RuleSpec r : s.rules) {
                out.append("R"); q(out, r.name); q(out, r.uuid); q(out, String.valueOf(r.enabled)); q(out, r.action); q(out, r.log); q(out, r.comment);
                out.append(r.numberShift);
                for (CellSpec cell : r.cells) {
                    out.append(cell.nullCell ? "N" : "C" + cell.negated + cell.refs.size());
                    for (String ref : cell.refs) q(out, objectOrLiteral(c, ref, reach));
                }
                r.extras.forEach((k, v) -> { out.append("X"); q(out, k); v.forEach(x -> q(out, objectOrLiteral(c, x, reach))); out.append(";"); });
            }
        }
        return out.toString();
    }

    private static String objectOrLiteral(Content c, String ref, TreeSet<String> reach) {
        return describeRef(c, ref, new java.util.HashSet<>());
    }

    /** Recursive content description of a reference; a cycle is cut with the object name, like the contract's CYCLE marker. */
    private static String describeRef(Content c, String ref, java.util.Set<String> path) {
        if (!ref.startsWith(OBJ)) return "L" + ref;
        String key = ref.substring(OBJ.length()); ObjSpec o = c.objects.get(key);
        if (o == null) return "L" + ref;
        if (!path.add(key)) return "CYCLE" + o.name;
        StringBuilder b = new StringBuilder("O");
        q(b, o.name); q(b, o.type); q(b, o.status); q(b, String.valueOf(o.schedule)); b.append(o.values.size()); o.values.forEach(v -> q(b, v));
        b.append("|").append(o.members.size()); o.members.forEach(m -> q(b, describeRef(c, m, path)));
        path.remove(key);
        return b.toString();
    }

    private static String positionOf(Content c, String ruleKey) {
        for (int s = 0; s < c.sections.size(); s++)
            for (int r = 0; r < c.sections.get(s).rules.size(); r++) if (c.sections.get(s).rules.get(r).key.equals(ruleKey)) return s + "/" + r;
        return "UNRESOLVED";
    }

    private static void q(StringBuilder out, String s) {
        if (s == null) { out.append("~"); return; }
        out.append(s.length()).append('<').append(s).append('>');
    }

    // ------------------------------------------------------------------ building snapshots (member-specific ids)

    static final class Build {
        String snapSalt = "0", secSalt = "0", ruleSalt = "0", objSalt = "0";
        String device = A, sourceName = "FW-TANGO-04", containerId, collectedAt = "2026-11-20T10:00:00Z", artefactRef = "art-0";
        int targets, provenance, hits, advisory, unrefAdd;
        Build(String device) { this.device = device; }
        Build copy() {
            var b = new Build(device); b.snapSalt = snapSalt; b.secSalt = secSalt; b.ruleSalt = ruleSalt; b.objSalt = objSalt; b.sourceName = sourceName;
            b.containerId = containerId; b.collectedAt = collectedAt; b.artefactRef = artefactRef; b.targets = targets; b.provenance = provenance;
            b.hits = hits; b.advisory = advisory; b.unrefAdd = unrefAdd; return b;
        }
    }

    static PolicySnapshot build(Content c, Build b) {
        String sid = PolicySnapshot.ref("snap", b.snapSalt, c.vendor);
        Map<String, String> objectIds = new LinkedHashMap<>();
        for (String key : c.objects.keySet()) objectIds.put(key, PolicySnapshot.ref(sid, "obj", b.objSalt, key));
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        for (ObjSpec o : c.objects.values()) {
            String id = objectIds.get(o.key);
            objects.put(id, new PolicyObject(id, o.name, o.type, o.members.stream().map(m -> mapRef(m, objectIds)).toList(), o.values, o.status, o.schedule));
        }
        for (int i = 0; i < b.unrefAdd; i++) {
            String id = PolicySnapshot.ref(sid, "unref", b.objSalt, Integer.toString(i));
            String other = PolicySnapshot.ref(sid, "unref", b.objSalt, Integer.toString(i + 1));
            objects.put(id, new PolicyObject(id, "UNREF-" + i, "group", List.of(other, "198.51.100." + i), List.of("v" + i), "RESOLVED"));
        }
        Map<String, String> ruleIds = new LinkedHashMap<>();
        for (RuleSpec r : c.flat()) ruleIds.put(r.key, PolicySnapshot.ref(sid, "rule", b.ruleSalt, r.key));
        List<Section> sections = new ArrayList<>(); int number = 0, sectionIndex = 0;
        for (SecSpec s : c.sections) {
            List<Rule> rules = new ArrayList<>();
            for (RuleSpec r : s.rules) {
                number++;
                Cell[] cells = new Cell[4];
                for (int i = 0; i < 4; i++) cells[i] = r.cells[i].nullCell ? null : new Cell(r.cells[i].refs.stream().map(x -> mapRef(x, objectIds)).toList(), r.cells[i].negated);
                Map<String, List<String>> extras = new LinkedHashMap<>();
                r.extras.forEach((k, v) -> extras.put(k, v.stream().map(x -> mapRef(x, objectIds)).toList()));
                HitCounts counts = switch (b.hits) {
                    case 0 -> null;
                    case 1 -> new HitCounts((long) number * 7, null, null, "device", b.collectedAt, null, List.of());
                    default -> new HitCounts(null, "2026-01-0" + (1 + number % 9) + "T00:00:00Z", "2026-02-02T00:00:00Z", "device", b.collectedAt, "high",
                            List.of(new PolicySnapshot.FirewallHits(b.device, "ctx", 5L, null, null, null, null, b.collectedAt)));
                };
                rules.add(new Rule(ruleIds.get(r.key), r.uuid, number + r.numberShift, r.name, r.enabled, cells[0], cells[1], cells[2], cells[3],
                        r.action, r.log, r.comment, extras, counts));
            }
            String parent = s.parentKey == null ? null : s.parentKey.equals(DANGLING) ? PolicySnapshot.ref(sid, "no-such-rule", b.ruleSalt) : ruleIds.get(s.parentKey);
            sections.add(new Section(PolicySnapshot.ref(sid, "section", b.secSalt, Integer.toString(sectionIndex++)), s.name, s.source, parent, rules));
        }
        List<Target> targets = switch (b.targets) {
            case 0 -> List.of();
            case 1 -> List.of(new Target(b.device, "FW-TANGO " + b.device, "", "IN_SYNC"));
            default -> List.of(new Target(b.device, "FW-BRAVO " + b.targets, "VDOM-" + b.targets, "OUT_OF_SYNC"), new Target("x" + b.targets, "n", "c", "UNKNOWN"));
        };
        List<CollectionFailure> failures = new ArrayList<>();
        if (b.advisory % 2 == 1) failures.add(new CollectionFailure("layer", "POLICY_HITS_UNAVAILABLE"));
        if (b.advisory >= 2) failures.add(new CollectionFailure("layer", "POLICY_DB_INVENTORY_WRITE_FAILED"));
        if (c.nonAdvisoryFailure) failures.add(new CollectionFailure("layer", "ASA_UNSUPPORTED_MODE", "transparent", 0));
        var metadata = new Metadata(sid, b.device, b.sourceName, c.vendor, b.containerId == null ? PolicySnapshot.ref(b.device, String.valueOf(c.container)) : b.containerId,
                c.container, c.metaName, b.collectedAt, b.artefactRef, targets, b.provenance == 0 ? null : new InventoryProvenance(b.provenance, "2026-11-0" + b.provenance + "T00:00:00Z"));
        return new PolicySnapshot(metadata, sections, objects, failures);
    }

    private static String mapRef(String ref, Map<String, String> objectIds) {
        if (!ref.startsWith(OBJ)) return ref;
        String id = objectIds.get(ref.substring(OBJ.length()));
        return id == null ? ref : id;
    }

    // ------------------------------------------------------------------ generator

    static final String[] WORDS = {"ALPHA", "BRAVO", "Charlie", "delta", "Echo-9", "foxtrot", "GOLF", "hotel", "India", "Juliet"};
    static final String[] ACTIONS = {"permit", "deny", "accept", "drop", "reject"};
    static final String[] EXTRA_KEYS = {"from", "to", "user", "schedule", "acl", "direction", "nat-src", "nat-dst", "application-set", "profile"};
    static final String[] FRAGMENTS = {"ab", "c", "a", "bc", "3:abc", "~", "UNRESOLVED", "CYCLE", "L", "O", "S", "R", "D", "X", "C", "END", "true",
            "false", "12", "é", "日本", "😀", "ß", "", "0:", ":", "1", "2", "7:", "~~", "N", "T", " "};

    static String word(Random r) { return WORDS[r.nextInt(WORDS.length)] + (r.nextInt(5) == 0 ? "-é" : ""); }

    static Content generate(Random r, String vendor, String container) {
        Content c = new Content(); c.vendor = vendor; c.container = container;
        c.metaName = vendor.equals("ASA") ? "ASA access rules" : "FGT firewall policy";
        int objects = 3 + r.nextInt(8);
        for (int i = 0; i < objects; i++) {
            ObjSpec o = new ObjSpec(); o.key = "o" + i; o.name = "OBJ-" + i + "-" + word(r);
            switch (r.nextInt(4)) {
                case 0 -> { o.type = "host"; o.values.add("198.51.100." + (1 + r.nextInt(200)) + "/32"); }
                case 1 -> { o.type = "network"; o.values.add("192.0.2." + 16 * r.nextInt(8) + "/28"); if (r.nextBoolean()) o.values.add("mask-" + r.nextInt(30)); }
                case 2 -> { o.type = "service"; o.values.add("tcp/" + (1 + r.nextInt(9000))); if (r.nextBoolean()) o.values.add("udp/" + r.nextInt(500)); }
                default -> {
                    o.type = "group";
                    for (int m = 0, n = r.nextInt(4); m < n; m++) {
                        if (i > 0 && r.nextInt(3) != 0) o.members.add(OBJ + "o" + r.nextInt(i)); else o.members.add("192.0.2." + r.nextInt(250));
                    }
                }
            }
            o.status = r.nextInt(6) == 0 ? "UNRESOLVED" : "RESOLVED";
            if (r.nextInt(5) == 0) o.schedule = new PolicySchedule("recurring", null, null,
                    List.of(new PolicySchedule.Window(List.of(1 + r.nextInt(5)), List.of(), "0" + r.nextInt(9) + ":00", "1" + r.nextInt(9) + ":30")), "UTC", r.nextBoolean());
            c.objects.put(o.key, o);
        }
        if (r.nextInt(7) == 0) addCycle(c, r);
        int sections = 1 + r.nextInt(4);
        for (int s = 0; s < sections; s++) {
            SecSpec sec = new SecSpec(); sec.name = "ACL-" + word(r) + "-" + s; sec.source = vendor.equals("ASA") ? "ASA access-group" : "FGT firewall policy";
            for (int n = 1 + r.nextInt(12); n > 0; n--) sec.rules.add(genRule(r, c));
            c.sections.add(sec);
        }
        List<RuleSpec> rules = c.flat();
        for (SecSpec sec : c.sections) if (r.nextInt(3) == 0) sec.parentKey = r.nextInt(8) == 0 ? DANGLING : rules.get(r.nextInt(rules.size())).key;
        // objects no rule references (their content must never matter)
        for (int u = r.nextInt(4); u > 0; u--) {
            ObjSpec o = new ObjSpec(); o.key = "u" + c.next++; o.name = "UNUSED-" + o.key + "-" + word(r); o.type = "group"; o.status = "RESOLVED";
            o.values.add("203.0.113." + r.nextInt(250));
            if (r.nextBoolean() && !c.objects.isEmpty()) o.members.add(OBJ + c.objects.keySet().iterator().next());
            o.members.add(OBJ + o.key);
            c.objects.put(o.key, o);
        }
        return c;
    }

    record Cycle(String entry, ObjSpec backFrom, ObjSpec backTo) {}

    /** A reference cycle: a group of groups that names itself or an earlier group back (self, 2-cycle or 3-cycle). */
    static Cycle addCycle(Content c, Random r) {
        ObjSpec first = new ObjSpec(), second = new ObjSpec(), third = new ObjSpec();
        first.key = "cy" + c.next++; second.key = "cy" + c.next++; third.key = "cy" + c.next++;
        for (ObjSpec o : List.of(first, second, third)) { o.name = "CYC-" + o.key + "-" + word(r); o.type = "group"; o.status = "RESOLVED"; o.values.add("198.51.100." + r.nextInt(200)); }
        first.members.add(OBJ + second.key);
        Cycle cycle;
        switch (r.nextInt(3)) {
            case 0 -> { second.members.add(OBJ + first.key); cycle = new Cycle(first.key, second, first); }
            case 1 -> { second.members.add(OBJ + third.key); third.members.add(OBJ + first.key); cycle = new Cycle(first.key, third, first); }
            default -> { second.members.add(OBJ + second.key); second.members.add("198.51.100.9"); cycle = new Cycle(first.key, second, second); }
        }
        c.objects.put(first.key, first); c.objects.put(second.key, second); c.objects.put(third.key, third);
        return cycle;
    }

    static RuleSpec genRule(Random r, Content c) {
        RuleSpec rule = new RuleSpec(); rule.key = "r" + c.next++; rule.name = "RULE-" + word(r) + (r.nextInt(4) == 0 ? " " + r.nextInt(100) : "");
        rule.uuid = r.nextInt(3) == 0 ? "00000000-0000-4000-8000-" + String.format("%012d", r.nextInt(1_000_000)) : null;
        rule.enabled = r.nextInt(10) == 0 ? null : r.nextInt(8) != 0;
        rule.action = ACTIONS[r.nextInt(ACTIONS.length)]; rule.log = r.nextInt(3) == 0 ? null : r.nextBoolean() ? "log" : "nolog";
        rule.comment = r.nextInt(3) == 0 ? null : r.nextInt(3) == 0 ? "" : "synthetic comment " + r.nextInt(50);
        List<String> keys = new ArrayList<>(c.objects.keySet());
        for (int i = 0; i < 4; i++) {
            CellSpec cell = rule.cells[i]; cell.negated = r.nextInt(6) == 0;
            int refs = i == 3 ? (r.nextInt(3) == 0 ? 1 + r.nextInt(2) : 0) : r.nextInt(4);
            for (int n = 0; n < refs; n++) cell.refs.add(r.nextInt(3) != 0 && !keys.isEmpty() ? OBJ + keys.get(r.nextInt(keys.size())) : i == 2 ? "tcp/" + (1 + r.nextInt(9000)) : "192.0.2." + r.nextInt(250));
            if (cell.refs.size() > 1 && new java.util.HashSet<>(cell.refs).size() < cell.refs.size()) cell.refs = new ArrayList<>(new java.util.LinkedHashSet<>(cell.refs));
        }
        for (int n = r.nextInt(5); n > 0; n--) {
            String key = EXTRA_KEYS[r.nextInt(EXTRA_KEYS.length)]; List<String> values = new ArrayList<>();
            for (int v = 1 + r.nextInt(3); v > 0; v--) values.add(r.nextInt(5) == 0 && !keys.isEmpty() ? OBJ + keys.get(r.nextInt(keys.size())) : "value-" + r.nextInt(40));
            rule.extras.put(key, new ArrayList<>(new java.util.LinkedHashSet<>(values)));
        }
        return rule;
    }

    // ------------------------------------------------------------------ part 1: excluded perturbations

    interface Perturb { boolean apply(Content c, Build b, Random r); }

    static Map<String, Perturb> perturbations() {
        Map<String, Perturb> m = new LinkedHashMap<>();
        m.put("SNAPSHOT_ID", (c, b, r) -> { b.snapSalt = "p" + r.nextInt(); return true; });
        m.put("SECTION_ID", (c, b, r) -> { b.secSalt = "p" + r.nextInt(); return true; });
        m.put("RULE_ID", (c, b, r) -> { b.ruleSalt = "p" + r.nextInt(); return true; });
        m.put("OBJECT_ID", (c, b, r) -> { b.objSalt = "p" + r.nextInt(); return true; });
        m.put("SOURCE_NAME", (c, b, r) -> { b.sourceName = "FW-OTHER-" + r.nextInt(1000); return true; });
        m.put("CONTAINER_ID", (c, b, r) -> { b.containerId = "container-" + r.nextInt(); return true; });
        m.put("COLLECTED_AT", (c, b, r) -> { b.collectedAt = "2026-1" + r.nextInt(2) + "-1" + r.nextInt(9) + "T0" + r.nextInt(9) + ":00:00Z"; return true; });
        m.put("ARTEFACT_REF", (c, b, r) -> { b.artefactRef = "art-" + r.nextInt(); return true; });
        m.put("TARGETS", (c, b, r) -> { b.targets = 1 + r.nextInt(3); return true; });
        m.put("INVENTORY_PROVENANCE", (c, b, r) -> { b.provenance = 1 + r.nextInt(5); return true; });
        m.put("HIT_COUNTERS", (c, b, r) -> { b.hits = 1 + r.nextInt(2); return true; });
        m.put("ADVISORY_FAILURES", (c, b, r) -> { b.advisory = 1 + r.nextInt(3); return true; });
        m.put("UNREFERENCED_OBJECT_ADDED", (c, b, r) -> { b.unrefAdd = 1 + r.nextInt(3); return true; });
        m.put("UNREFERENCED_OBJECT_EDITED", (c, b, r) -> {
            TreeSet<String> reach = c.reachable(); List<ObjSpec> unref = c.objects.values().stream().filter(o -> !reach.contains(o.key)).toList();
            if (unref.isEmpty()) return false;
            ObjSpec o = unref.get(r.nextInt(unref.size())); o.name += "-edited"; o.type = "network"; o.values.add("x"); o.members.add("y"); o.status = "UNRESOLVED";
            return true;
        });
        m.put("UNREFERENCED_OBJECT_REMOVED", (c, b, r) -> {
            TreeSet<String> reach = c.reachable(); List<ObjSpec> unref = c.objects.values().stream().filter(o -> !reach.contains(o.key)).toList();
            if (unref.isEmpty()) return false;
            c.objects.remove(unref.get(r.nextInt(unref.size())).key); return true;
        });
        return m;
    }

    // ------------------------------------------------------------------ part 2: included mutations

    enum Expect { DIVERGENT, MISSING, CONTEXT_DIFFERS, COLLECTION_FAILURES }

    record Mutation(String name, Expect expect, Mutator mutator) {}
    interface Mutator { boolean apply(Content c, Random r); }

    static RuleSpec anyRule(Content c, Random r, java.util.function.Predicate<RuleSpec> p) {
        List<RuleSpec> candidates = c.flat().stream().filter(p).toList();
        return candidates.isEmpty() ? null : candidates.get(r.nextInt(candidates.size()));
    }
    static ObjSpec anyObject(Content c, Random r, java.util.function.Predicate<ObjSpec> p) {
        TreeSet<String> reach = c.reachable();
        List<ObjSpec> candidates = c.objects.values().stream().filter(o -> reach.contains(o.key)).filter(p).toList();
        return candidates.isEmpty() ? null : candidates.get(r.nextInt(candidates.size()));
    }
    static String flipCase(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (Character.isUpperCase(ch)) return s.substring(0, i) + Character.toLowerCase(ch) + s.substring(i + 1);
            if (Character.isLowerCase(ch)) return s.substring(0, i) + Character.toUpperCase(ch) + s.substring(i + 1);
        }
        return null;
    }
    /** Swaps two list entries that differ (by the given identity); false when none differ. */
    static <T> boolean swapDifferent(List<T> list, Random r, java.util.function.Function<T, String> id) {
        List<int[]> pairs = new ArrayList<>();
        for (int i = 0; i < list.size(); i++) for (int j = i + 1; j < list.size(); j++) if (!id.apply(list.get(i)).equals(id.apply(list.get(j)))) pairs.add(new int[] {i, j});
        if (pairs.isEmpty()) return false;
        int[] p = pairs.get(r.nextInt(pairs.size())); Collections.swap(list, p[0], p[1]); return true;
    }

    static List<Mutation> mutations() {
        List<Mutation> m = new ArrayList<>();
        // rule scalars
        for (String field : List.of("name", "uuid", "action", "log", "comment")) {
            m.add(new Mutation("RULE_" + field.toUpperCase() + "_CHANGE", Expect.DIVERGENT, (c, r) -> {
                RuleSpec rule = anyRule(c, r, x -> true); if (rule == null) return false;
                switch (field) {
                    case "name" -> rule.name += "-m";
                    case "uuid" -> rule.uuid = rule.uuid == null ? "uuid-m" : rule.uuid + "m";
                    case "action" -> rule.action = rule.action + "-m";
                    case "log" -> rule.log = rule.log == null ? "log" : rule.log + "-m";
                    default -> rule.comment = rule.comment == null || rule.comment.isEmpty() ? "comment-m" : rule.comment + "-m";
                }
                return true;
            }));
        }
        m.add(new Mutation("RULE_ENABLED_CHANGE", Expect.DIVERGENT, (c, r) -> {
            RuleSpec rule = anyRule(c, r, x -> true); if (rule == null) return false;
            rule.enabled = rule.enabled == null ? Boolean.TRUE : rule.enabled ? Boolean.FALSE : r.nextBoolean() ? null : Boolean.TRUE; return true;
        }));
        m.add(new Mutation("RULE_NUMBER_CHANGE", Expect.DIVERGENT, (c, r) -> { RuleSpec rule = anyRule(c, r, x -> true); if (rule == null) return false; rule.numberShift += 1; return true; }));
        m.add(new Mutation("RULE_NAME_CASE", Expect.DIVERGENT, (c, r) -> { RuleSpec rule = anyRule(c, r, x -> flipCase(x.name) != null); if (rule == null) return false; rule.name = flipCase(rule.name); return true; }));
        m.add(new Mutation("RULE_NAME_TRAILING_BLANK", Expect.DIVERGENT, (c, r) -> { RuleSpec rule = anyRule(c, r, x -> true); if (rule == null) return false; rule.name += " "; return true; }));
        m.add(new Mutation("RULE_NAME_LEADING_BLANK", Expect.DIVERGENT, (c, r) -> { RuleSpec rule = anyRule(c, r, x -> true); if (rule == null) return false; rule.name = " " + rule.name; return true; }));
        // the four cells
        String[] cellNames = {"SOURCE", "DESTINATION", "SERVICE", "APPLICATION"};
        for (int ci = 0; ci < 4; ci++) {
            final int cell = ci;
            m.add(new Mutation("CELL_" + cellNames[ci] + "_REF_CHANGE", Expect.DIVERGENT, (c, r) -> {
                RuleSpec rule = anyRule(c, r, x -> !x.cells[cell].refs.isEmpty()); if (rule == null) return false;
                List<String> refs = rule.cells[cell].refs; int i = r.nextInt(refs.size()); refs.set(i, refs.get(i) + "-m"); return true;
            }));
            m.add(new Mutation("CELL_" + cellNames[ci] + "_REF_ORDER", Expect.DIVERGENT, (c, r) -> {
                List<RuleSpec> with = c.flat().stream().filter(x -> x.cells[cell].refs.size() > 1).toList(); if (with.isEmpty()) return false;
                return swapDifferent(with.get(r.nextInt(with.size())).cells[cell].refs, r, x -> x);
            }));
            m.add(new Mutation("CELL_" + cellNames[ci] + "_NEGATED", Expect.DIVERGENT, (c, r) -> { RuleSpec rule = anyRule(c, r, x -> !x.cells[cell].nullCell); if (rule == null) return false; rule.cells[cell].negated ^= true; return true; }));
            m.add(new Mutation("CELL_" + cellNames[ci] + "_REF_ADDED", Expect.DIVERGENT, (c, r) -> { RuleSpec rule = anyRule(c, r, x -> !x.cells[cell].nullCell); if (rule == null) return false; rule.cells[cell].refs.add("added-" + r.nextInt(1000)); return true; }));
            m.add(new Mutation("CELL_" + cellNames[ci] + "_REF_REMOVED", Expect.DIVERGENT, (c, r) -> {
                RuleSpec rule = anyRule(c, r, x -> !x.cells[cell].refs.isEmpty()); if (rule == null) return false;
                rule.cells[cell].refs.remove(r.nextInt(rule.cells[cell].refs.size())); return true;
            }));
        }
        // extras
        m.add(new Mutation("EXTRAS_VALUE_CHANGE", Expect.DIVERGENT, (c, r) -> {
            RuleSpec rule = anyRule(c, r, x -> x.extras.values().stream().anyMatch(v -> !v.isEmpty())); if (rule == null) return false;
            List<List<String>> lists = rule.extras.values().stream().filter(v -> !v.isEmpty()).toList(); List<String> v = lists.get(r.nextInt(lists.size()));
            int i = r.nextInt(v.size()); v.set(i, v.get(i) + "-m"); return true;
        }));
        m.add(new Mutation("EXTRAS_KEY_RENAMED", Expect.DIVERGENT, (c, r) -> {
            RuleSpec rule = anyRule(c, r, x -> !x.extras.isEmpty()); if (rule == null) return false;
            List<String> keys = new ArrayList<>(rule.extras.keySet()); String key = keys.get(r.nextInt(keys.size())); rule.extras.put(key + "-m", rule.extras.remove(key)); return true;
        }));
        m.add(new Mutation("EXTRAS_KEY_ADDED", Expect.DIVERGENT, (c, r) -> {
            RuleSpec rule = anyRule(c, r, x -> true); if (rule == null) return false; rule.extras.put("added-key", new ArrayList<>(List.of("value-new"))); return true;
        }));
        m.add(new Mutation("EXTRAS_KEY_REMOVED", Expect.DIVERGENT, (c, r) -> {
            RuleSpec rule = anyRule(c, r, x -> !x.extras.isEmpty()); if (rule == null) return false;
            List<String> keys = new ArrayList<>(rule.extras.keySet()); rule.extras.remove(keys.get(r.nextInt(keys.size()))); return true;
        }));
        m.add(new Mutation("EXTRAS_VALUE_ORDER", Expect.DIVERGENT, (c, r) -> {
            List<RuleSpec> with = c.flat().stream().filter(x -> x.extras.values().stream().anyMatch(v -> v.size() > 1)).toList(); if (with.isEmpty()) return false;
            RuleSpec rule = with.get(r.nextInt(with.size()));
            List<List<String>> lists = rule.extras.values().stream().filter(v -> v.size() > 1).toList(); return swapDifferent(lists.get(r.nextInt(lists.size())), r, x -> x);
        }));
        m.add(new Mutation("EXTRAS_VALUE_ADDED", Expect.DIVERGENT, (c, r) -> {
            RuleSpec rule = anyRule(c, r, x -> !x.extras.isEmpty()); if (rule == null) return false;
            List<List<String>> lists = new ArrayList<>(rule.extras.values()); lists.get(r.nextInt(lists.size())).add("value-added"); return true;
        }));
        m.add(new Mutation("EXTRAS_VALUE_REMOVED", Expect.DIVERGENT, (c, r) -> {
            RuleSpec rule = anyRule(c, r, x -> x.extras.values().stream().anyMatch(v -> !v.isEmpty())); if (rule == null) return false;
            List<List<String>> lists = rule.extras.values().stream().filter(v -> !v.isEmpty()).toList(); List<String> v = lists.get(r.nextInt(lists.size())); v.remove(r.nextInt(v.size())); return true;
        }));
        // objects (only those a rule reaches: an unreferenced object is excluded by contract)
        m.add(new Mutation("OBJECT_NAME_CHANGE", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> true); if (o == null) return false; o.name += "-m"; return true; }));
        m.add(new Mutation("OBJECT_NAME_CASE", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> flipCase(x.name) != null); if (o == null) return false; o.name = flipCase(o.name); return true; }));
        m.add(new Mutation("OBJECT_NAME_TRAILING_BLANK", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> true); if (o == null) return false; o.name += " "; return true; }));
        m.add(new Mutation("OBJECT_TYPE_CHANGE", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> true); if (o == null) return false; o.type += "-m"; return true; }));
        m.add(new Mutation("OBJECT_STATUS_CHANGE", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> true); if (o == null) return false; o.status = o.status.equals("RESOLVED") ? "UNRESOLVED" : "RESOLVED"; return true; }));
        m.add(new Mutation("OBJECT_SCHEDULE_CHANGE", Expect.DIVERGENT, (c, r) -> {
            ObjSpec o = anyObject(c, r, x -> true); if (o == null) return false;
            o.schedule = o.schedule == null ? new PolicySchedule("one-time", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", List.of(), "UTC", true)
                    : r.nextBoolean() ? null : new PolicySchedule(o.schedule.kind(), o.schedule.start(), o.schedule.end(), o.schedule.windows(), o.schedule.timezone(), !o.schedule.timezoneKnown());
            return true;
        }));
        m.add(new Mutation("OBJECT_VALUE_CHANGE", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> !x.values.isEmpty()); if (o == null) return false; int i = r.nextInt(o.values.size()); o.values.set(i, o.values.get(i) + "-m"); return true; }));
        m.add(new Mutation("OBJECT_VALUE_ADDED", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> true); if (o == null) return false; o.values.add("value-added"); return true; }));
        m.add(new Mutation("OBJECT_VALUE_REMOVED", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> !x.values.isEmpty()); if (o == null) return false; o.values.remove(r.nextInt(o.values.size())); return true; }));
        m.add(new Mutation("OBJECT_VALUE_ORDER", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> x.values.size() > 1); if (o == null) return false; return swapDifferent(o.values, r, x -> x); }));
        m.add(new Mutation("OBJECT_MEMBER_CHANGE", Expect.DIVERGENT, (c, r) -> {
            ObjSpec o = anyObject(c, r, x -> !x.members.isEmpty()); if (o == null) return false; o.members.set(r.nextInt(o.members.size()), "member-changed"); return true;
        }));
        m.add(new Mutation("OBJECT_MEMBER_ADDED", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> true); if (o == null) return false; o.members.add("member-added"); return true; }));
        m.add(new Mutation("OBJECT_MEMBER_REMOVED", Expect.DIVERGENT, (c, r) -> { ObjSpec o = anyObject(c, r, x -> !x.members.isEmpty()); if (o == null) return false; o.members.remove(r.nextInt(o.members.size())); return true; }));
        m.add(new Mutation("OBJECT_MEMBER_ORDER", Expect.DIVERGENT, (c, r) -> {
            // members compared by their resolved content: swap only members whose model identity differs
            ObjSpec o = anyObject(c, r, x -> x.members.size() > 1); if (o == null) return false; return swapDifferent(o.members, r, x -> x.startsWith(OBJ) ? "O" + c.objects.get(x.substring(OBJ.length())).name : "L" + x);
        }));
        // sections and rule order
        m.add(new Mutation("SECTION_NAME_CHANGE", Expect.DIVERGENT, (c, r) -> { c.sections.get(r.nextInt(c.sections.size())).name += "-m"; return true; }));
        m.add(new Mutation("SECTION_NAME_CASE", Expect.DIVERGENT, (c, r) -> { SecSpec s = c.sections.get(r.nextInt(c.sections.size())); String f = flipCase(s.name); if (f == null) return false; s.name = f; return true; }));
        m.add(new Mutation("SECTION_NAME_TRAILING_BLANK", Expect.DIVERGENT, (c, r) -> { c.sections.get(r.nextInt(c.sections.size())).name += " "; return true; }));
        m.add(new Mutation("SECTION_SOURCE_CHANGE", Expect.DIVERGENT, (c, r) -> { c.sections.get(r.nextInt(c.sections.size())).source += "-m"; return true; }));
        m.add(new Mutation("SECTION_ORDER", Expect.DIVERGENT, (c, r) -> swapDifferent(c.sections, r, s -> describe(single(c, s)))));
        m.add(new Mutation("RULE_ORDER", Expect.DIVERGENT, (c, r) -> {
            List<SecSpec> with = c.sections.stream().filter(s -> s.rules.size() > 1).toList(); if (with.isEmpty()) return false;
            return swapDifferent(with.get(r.nextInt(with.size())).rules, r, x -> ruleIdentity(c, x));
        }));
        m.add(new Mutation("RULE_ADDED", Expect.DIVERGENT, (c, r) -> { SecSpec s = c.sections.get(r.nextInt(c.sections.size())); s.rules.add(r.nextInt(s.rules.size() + 1), genRule(r, c)); return true; }));
        m.add(new Mutation("RULE_REMOVED", Expect.DIVERGENT, (c, r) -> {
            java.util.Set<String> parents = new java.util.HashSet<>(); c.sections.forEach(s -> { if (s.parentKey != null) parents.add(s.parentKey); });
            List<SecSpec> with = c.sections.stream().filter(s -> s.rules.size() > 1 && s.rules.stream().anyMatch(x -> !parents.contains(x.key))).toList(); if (with.isEmpty()) return false;
            SecSpec s = with.get(r.nextInt(with.size())); List<RuleSpec> removable = s.rules.stream().filter(x -> !parents.contains(x.key)).toList();
            s.rules.remove(removable.get(r.nextInt(removable.size()))); return true;
        }));
        m.add(new Mutation("SECTION_BOUNDARY_MOVED", Expect.DIVERGENT, (c, r) -> {
            // the flat rule sequence stays identical; only the section partition changes
            List<Integer> at = new ArrayList<>(); for (int i = 0; i + 1 < c.sections.size(); i++) if (c.sections.get(i).rules.size() > 1) at.add(i);
            if (at.isEmpty()) return false;
            int i = at.get(r.nextInt(at.size())); SecSpec from = c.sections.get(i), to = c.sections.get(i + 1);
            RuleSpec moved = from.rules.remove(from.rules.size() - 1); to.rules.add(0, moved); return true;
        }));
        m.add(new Mutation("PARENT_POSITION_CHANGE", Expect.DIVERGENT, (c, r) -> {
            List<SecSpec> with = c.sections.stream().filter(s -> s.parentKey != null && !s.parentKey.equals(DANGLING)).toList(); if (with.isEmpty() || c.flat().size() < 2) return false;
            SecSpec s = with.get(r.nextInt(with.size())); List<RuleSpec> others = c.flat().stream().filter(x -> !x.key.equals(s.parentKey)).toList(); s.parentKey = others.get(r.nextInt(others.size())).key; return true;
        }));
        m.add(new Mutation("PARENT_ADDED", Expect.DIVERGENT, (c, r) -> {
            List<SecSpec> with = c.sections.stream().filter(s -> s.parentKey == null).toList(); if (with.isEmpty()) return false;
            List<RuleSpec> all = c.flat(); with.get(r.nextInt(with.size())).parentKey = all.get(r.nextInt(all.size())).key; return true;
        }));
        m.add(new Mutation("PARENT_REMOVED", Expect.DIVERGENT, (c, r) -> {
            List<SecSpec> with = c.sections.stream().filter(s -> s.parentKey != null).toList(); if (with.isEmpty()) return false; with.get(r.nextInt(with.size())).parentKey = null; return true;
        }));
        m.add(new Mutation("PARENT_BECOMES_UNRESOLVED", Expect.DIVERGENT, (c, r) -> {
            List<SecSpec> with = c.sections.stream().filter(s -> s.parentKey != null && !s.parentKey.equals(DANGLING)).toList(); if (with.isEmpty()) return false;
            with.get(r.nextInt(with.size())).parentKey = DANGLING; return true;
        }));
        // metadata and the rule-completeness gate
        m.add(new Mutation("METADATA_NAME_CHANGE", Expect.DIVERGENT, (c, r) -> { c.metaName += "-m"; return true; }));
        m.add(new Mutation("METADATA_VENDOR_CHANGE", Expect.MISSING, (c, r) -> { c.vendor = c.vendor.equals("ASA") ? "FGT" : "ASA"; return true; }));
        m.add(new Mutation("METADATA_CONTAINER_CHANGE", Expect.CONTEXT_DIFFERS, (c, r) -> { c.container += "-m"; return true; }));
        m.add(new Mutation("COLLECTION_FAILURE_NON_ADVISORY", Expect.COLLECTION_FAILURES, (c, r) -> { c.nonAdvisoryFailure = true; return true; }));
        return m;
    }

    private static Content single(Content c, SecSpec s) { Content one = new Content(); one.vendor = c.vendor; one.metaName = c.metaName; one.container = c.container; one.sections.add(s); one.objects = c.objects; return one; }
    private static String ruleIdentity(Content c, RuleSpec rule) { Content one = new Content(); one.vendor = c.vendor; one.objects = c.objects; SecSpec s = new SecSpec(); s.rules.add(rule); s.name = ""; s.source = ""; one.sections.add(s); return describe(one); }

    // ------------------------------------------------------------------ evaluation helpers

    static HaPolicyPairing.Pair pair(String vendor) { return new HaPolicyPairing.Pair("pair-" + vendor, vendor, A, B, true); }
    static HaPolicyPairing.Pair swapped(String vendor) { return new HaPolicyPairing.Pair("pair-" + vendor, vendor, B, A, true); }

    static HaPolicyPairing.Result one(List<HaPolicyPairing.Result> results) { assertEquals(1, results.size(), results.toString()); return results.get(0); }

    static HaPolicyPairing.Outcome outcome(Content a, Build ba, Content b, Build bb, boolean reverse) {
        String vendor = a.vendor.equals("ASA") || a.vendor.equals("FGT") ? a.vendor : "ASA";
        var left = build(a, ba); var right = build(b, bb);
        return one(HaPolicyPairing.evaluate(List.of(reverse ? swapped(vendor) : pair(vendor)), List.of(left, right))).outcome();
    }

    /** A rotating deficit-driven picker: the least-applied names first, random among equals. */
    static <T> List<T> leastApplied(java.util.Collection<T> items, Map<String, Integer> counts, java.util.function.Function<T, String> name, Random r, int limit) {
        List<T> list = new ArrayList<>(items); Collections.shuffle(list, r);
        list.sort((x, y) -> Integer.compare(counts.getOrDefault(name.apply(x), 0), counts.getOrDefault(name.apply(y), 0)));
        return list.subList(0, Math.min(limit, list.size()));
    }

    // ------------------------------------------------------------------ parts 1 and 2 as tests

    private void invarianceAndSensitivity(long seed) {
        Random r = new Random(seed);
        Map<String, Integer> excluded = new TreeMap<>(), included = new TreeMap<>();
        Map<String, Perturb> perturbs = perturbations(); List<Mutation> mutations = mutations();
        Map<String, Mutation> byName = new LinkedHashMap<>(); mutations.forEach(mm -> byName.put(mm.name(), mm));
        int pairs = 0, same = 0, divergent = 0;
        for (int p = 0; p < PAIRS; p++) {
            String vendor = r.nextBoolean() ? "ASA" : "FGT"; String container = vendor.equals("ASA") ? "single" : r.nextBoolean() ? "root" : "VDOM-DMZ";
            Content base = generate(r, vendor, container); pairs++;
            Build ba = new Build(A), bb = new Build(B);
            // the plain twin: member B is member A rebuilt with different device-derived ids
            var plainA = build(base, ba); var twin = build(base, deriveIds(new Build(B), r));
            assertNotEquals(plainA.metadata().id(), twin.metadata().id());
            assertEquals(HaPolicyPairing.Outcome.SAME, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(plainA, twin))).outcome(), "twin " + seed + "/" + p);
            assertEquals(HaPolicyPairing.canonicalHash(plainA), HaPolicyPairing.canonicalHash(twin));
            same++;
            // (1) excluded fields, one at a time (deficit driven), then together
            for (String name : leastApplied(perturbs.keySet(), excluded, x -> x, r, 3)) {
                Content cb = base.copy(); Build b2 = new Build(B);
                if (!perturbs.get(name).apply(cb, b2, r)) continue;
                b2.device = B;
                assertEquals(describe(base), describe(cb), "an excluded perturbation changed the described policy: " + name);
                var left = build(base, new Build(A)); var right = build(cb, b2);
                assertEquals(HaPolicyPairing.Outcome.SAME, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(left, right))).outcome(), name + " must not matter (" + seed + "/" + p + ")");
                assertEquals(HaPolicyPairing.canonicalHash(left), HaPolicyPairing.canonicalHash(right), name);
                excluded.merge(name, 1, Integer::sum); same++;
            }
            Content together = base.copy(); Build bt = new Build(B);
            for (var e : perturbs.entrySet()) if (e.getValue().apply(together, bt, r)) excluded.merge("ALL_TOGETHER_" + e.getKey(), 1, Integer::sum);
            assertEquals(HaPolicyPairing.Outcome.SAME, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(build(base, new Build(A)), build(together, bt)))).outcome(), "all excluded fields together");
            excluded.merge("ALL_TOGETHER", 1, Integer::sum); same++;
            // (2) one included field at a time
            for (Mutation mutation : leastApplied(mutations, included, Mutation::name, r, 4)) {
                Content cb = base.copy();
                if (!mutation.mutator().apply(cb, r)) continue;
                boolean contentChanged = !describe(base).equals(describe(cb));
                if (mutation.expect() == Expect.DIVERGENT) assertTrue(contentChanged, "mutation " + mutation.name() + " must change the described policy");
                Build b2 = new Build(B);
                var left = build(base, new Build(A)); var right = build(cb, b2);
                var result = HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(left, right));
                String where = mutation.name() + " (" + seed + "/" + p + ")";
                switch (mutation.expect()) {
                    case DIVERGENT -> {
                        assertEquals(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, one(result).outcome(), where);
                        assertNotEquals(HaPolicyPairing.canonicalHash(left), HaPolicyPairing.canonicalHash(right), where);
                        assertEquals(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, outcome(base, new Build(B), cb, new Build(A), true), where + " reversed");
                        divergent++;
                    }
                    case MISSING -> { assertEquals(HaPolicyPairing.Reason.MEMBER_POLICY_MISSING, one(result).reason(), where); assertNotEquals(HaPolicyPairing.canonicalHash(left), HaPolicyPairing.canonicalHash(right), where); }
                    case CONTEXT_DIFFERS -> { assertEquals(2, result.size(), where); assertTrue(result.stream().allMatch(x -> x.reason() == HaPolicyPairing.Reason.CONTEXT_SET_DIFFERS), where); assertNotEquals(HaPolicyPairing.canonicalHash(left), HaPolicyPairing.canonicalHash(right), where); }
                    case COLLECTION_FAILURES -> { assertEquals(HaPolicyPairing.Reason.SNAPSHOT_HAS_COLLECTION_FAILURES, one(result).reason(), where); assertEquals(HaPolicyPairing.canonicalHash(left), HaPolicyPairing.canonicalHash(right), "failures gate, they are not hashed"); }
                }
                included.merge(mutation.name(), 1, Integer::sum);
            }
        }
        assertTrue(pairs >= 2000, "pairs " + pairs);
        for (String name : perturbs.keySet()) assertTrue(excluded.getOrDefault(name, 0) >= 20, "excluded perturbation applied too rarely: " + name + "=" + excluded.get(name));
        for (Mutation mutation : mutations) assertTrue(included.getOrDefault(mutation.name(), 0) >= 20, "included mutation applied too rarely: " + mutation.name() + "=" + included.get(mutation.name()));
        assertTrue(same > 2000 && divergent > 2000, "same=" + same + " divergent=" + divergent);
    }

        private static Build deriveIds(Build b, Random r) {
        b.snapSalt = "s" + r.nextInt(); b.secSalt = "c" + r.nextInt(); b.ruleSalt = "r" + r.nextInt(); b.objSalt = "o" + r.nextInt(); return b;
    }

    @Test void invarianceAndSensitivitySeed1() { invarianceAndSensitivity(SEEDS[0]); }
    @Test void invarianceAndSensitivitySeed2() { invarianceAndSensitivity(SEEDS[1]); }
    @Test void invarianceAndSensitivitySeed3() { invarianceAndSensitivity(SEEDS[2]); }

    // ------------------------------------------------------------------ part 3: framing

    /** A carrier writes k adjacent string slots of a content. */
    record Carrier(String name, int slots, boolean nullableFirst, SlotWriter writer) {}
    interface SlotWriter { boolean write(Content c, List<String> values); }

    static List<Carrier> carriers() {
        List<Carrier> list = new ArrayList<>();
        list.add(new Carrier("RULE_NAME_UUID", 2, false, (c, v) -> { RuleSpec x = c.flat().get(0); x.name = v.get(0); x.uuid = v.get(1); return true; }));
        list.add(new Carrier("RULE_ACTION_LOG", 2, false, (c, v) -> { RuleSpec x = c.flat().get(0); x.action = v.get(0); x.log = v.get(1); return true; }));
        list.add(new Carrier("RULE_LOG_COMMENT", 2, true, (c, v) -> { RuleSpec x = c.flat().get(0); x.log = v.get(0); x.comment = v.get(1); return true; }));
        list.add(new Carrier("RULE_COMMENT_NEXT_NAME", 2, false, (c, v) -> { List<RuleSpec> f = c.flat(); f.get(0).comment = v.get(0); f.get(1).name = v.get(1); return true; }));
        list.add(new Carrier("SECTION_NAME_SOURCE", 2, false, (c, v) -> { c.sections.get(0).name = v.get(0); c.sections.get(0).source = v.get(1); return true; }));
        list.add(new Carrier("CELL_REFS", 2, false, (c, v) -> { CellSpec x = c.flat().get(0).cells[0]; x.refs = new ArrayList<>(List.of(v.get(0), v.get(1))); return true; }));
        list.add(new Carrier("CELL_REFS_THREE", 3, false, (c, v) -> { CellSpec x = c.flat().get(0).cells[2]; x.refs = new ArrayList<>(v); return true; }));
        list.add(new Carrier("EXTRAS_KEY_VALUE", 2, false, (c, v) -> { RuleSpec x = c.flat().get(0); x.extras.clear(); x.extras.put(v.get(0), new ArrayList<>(List.of(v.get(1)))); return true; }));
        list.add(new Carrier("EXTRAS_VALUES", 2, false, (c, v) -> { RuleSpec x = c.flat().get(0); x.extras.clear(); x.extras.put("k", new ArrayList<>(List.of(v.get(0), v.get(1)))); return true; }));
        list.add(new Carrier("EXTRAS_TWO_ENTRIES", 4, false, (c, v) -> {
            RuleSpec x = c.flat().get(0); x.extras.clear();
            if (v.get(0).equals(v.get(2))) return false;
            x.extras.put(v.get(0), new ArrayList<>(List.of(v.get(1)))); x.extras.put(v.get(2), new ArrayList<>(List.of(v.get(3)))); return true;
        }));
        list.add(new Carrier("OBJECT_NAME_TYPE_STATUS", 3, false, (c, v) -> { ObjSpec o = referenced(c); o.name = v.get(0); o.type = v.get(1); o.status = v.get(2); return true; }));
        list.add(new Carrier("OBJECT_VALUES", 2, false, (c, v) -> { ObjSpec o = referenced(c); o.values = new ArrayList<>(v); return true; }));
        list.add(new Carrier("OBJECT_MEMBERS", 2, false, (c, v) -> { ObjSpec o = referenced(c); o.members = new ArrayList<>(v); return true; }));
        list.add(new Carrier("OBJECT_VALUE_THEN_MEMBER", 2, false, (c, v) -> { ObjSpec o = referenced(c); o.values = new ArrayList<>(List.of(v.get(0))); o.members = new ArrayList<>(List.of(v.get(1))); return true; }));
        list.add(new Carrier("METADATA_NAME_CONTAINER", 2, false, (c, v) -> { c.metaName = v.get(0); c.container = v.get(1); return true; }));
        return list;
    }

    /** The first rule gets one object-referencing cell entry so the object is certainly hashed. */
    static ObjSpec referenced(Content c) {
        RuleSpec rule = c.flat().get(0);
        ObjSpec o = c.objects.values().iterator().next();
        String ref = OBJ + o.key;
        if (!rule.cells[1].refs.contains(ref)) rule.cells[1].refs.add(ref);
        return o;
    }

    static List<String> split(String s, int k, Random r) {
        List<Integer> cuts = new ArrayList<>(); int[] cp = s.codePoints().toArray();
        for (int i = 0; i < k - 1; i++) cuts.add(r.nextInt(cp.length + 1));
        Collections.sort(cuts); List<String> parts = new ArrayList<>(); int from = 0;
        for (int cut : cuts) { parts.add(new String(cp, from, cut - from)); from = cut; }
        parts.add(new String(cp, from, cp.length - from)); return parts;
    }

    static Content framingBase(Random r, String vendor) {
        Content c;
        do c = generate(r, vendor, vendor.equals("ASA") ? "single" : "root"); while (c.flat().size() < 2 || c.objects.isEmpty());
        return c;
    }

    private int framingRound(Carrier carrier, Random r, Map<String, Integer> counts, Map<String, Integer> outcomes) {
        String vendor = r.nextBoolean() ? "ASA" : "FGT";
        Content base = framingBase(r, vendor);
        StringBuilder text = new StringBuilder();
        for (int n = 1 + r.nextInt(6); n > 0; n--) text.append(FRAGMENTS[r.nextInt(FRAGMENTS.length)]);
        List<String> p = split(text.toString(), carrier.slots(), r), q = split(text.toString(), carrier.slots(), r);
        if (r.nextInt(4) == 0 && carrier.nullableFirst()) { p = new ArrayList<>(p); p.set(1, "~"); q = new ArrayList<>(q); q.set(1, null); }
        Content left = base.copy(), right = base.copy();
        if (!carrier.writer().write(left, p) || !carrier.writer().write(right, q)) return 0;
        boolean sameModel = describe(left).equals(describe(right));
        var snapshotLeft = build(left, new Build(A)); var snapshotRight = build(right, new Build(B));
        String where = carrier.name() + " " + p + " vs " + q;
        if (sameModel) {
            assertEquals(HaPolicyPairing.canonicalHash(snapshotLeft), HaPolicyPairing.canonicalHash(snapshotRight), where);
            outcomes.merge("same", 1, Integer::sum);
        } else {
            assertNotEquals(HaPolicyPairing.canonicalHash(snapshotLeft), HaPolicyPairing.canonicalHash(snapshotRight), "framing collision: " + where);
            if (!left.container.equals(right.container) || !left.metaName.equals(right.metaName)) { outcomes.merge("different", 1, Integer::sum); counts.merge(carrier.name(), 1, Integer::sum); return 1; }
            assertEquals(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(snapshotLeft, snapshotRight))).outcome(), "framing collision: " + where);
            outcomes.merge("different", 1, Integer::sum);
        }
        counts.merge(carrier.name(), 1, Integer::sum);
        return 1;
    }

    private void framing(long seed) {
        Random r = new Random(seed ^ 0x5eedL); List<Carrier> carriers = carriers();
        Map<String, Integer> counts = new TreeMap<>(), outcomes = new TreeMap<>(); int attempts = 0;
        for (int round = 0; round < 1200 || attempts < 600; round++) attempts += framingRound(carriers.get(round % carriers.size()), r, counts, outcomes);
        assertTrue(attempts >= 300, "framing attempts " + attempts);
        for (Carrier c : carriers) assertTrue(counts.getOrDefault(c.name(), 0) >= 20, "framing carrier too rare: " + c.name() + "=" + counts.get(c.name()));
        assertTrue(outcomes.getOrDefault("different", 0) >= 300, outcomes.toString());
    }

    @Test void framingSeed1() { framing(SEEDS[0]); }
    @Test void framingSeed2() { framing(SEEDS[1]); }
    @Test void framingSeed3() { framing(SEEDS[2]); }

    /** The named lookalikes of the brief: each pair is two different contents that must never compare SAME. */
    @Test void namedFramingLookalikesNeverCompareSame() {
        List<String[]> pairs = List.of(
                new String[] {"ab", "c", "a", "bc"}, new String[] {"3:abc", "", "3", "abc"}, new String[] {"~", "x", null, "x"}, new String[] {"x", "~", "x", null},
                new String[] {"UNRESOLVED", "x", "UNRESOLVE", "Dx"}, new String[] {"CYCLE", "x", "CYCL", "Ex"}, new String[] {"L", "x", "", "Lx"},
                new String[] {"O", "S", "OS", ""}, new String[] {"R", "1", "R1", ""}, new String[] {"1", "2", "12", ""},
                new String[] {"\u00e9", "ab", "\u00e9a", "b"}, new String[] {"\u65e5\u672c", "x", "\u65e5", "\u672cx"}, new String[] {"\uD83D\uDE00", "x", "", "\uD83D\uDE00x"},
                new String[] {"2:ab", "c", "2", ":abc"}, new String[] {"5:~", "", "5:", "~"}, new String[] {"1:a", "b", "1", ":ab"});
        int checked = 0;
        for (Carrier carrier : carriers()) {
            if (carrier.slots() != 2) continue;
            for (String[] p : pairs) {
                boolean hasNull = p[0] == null || p[1] == null || p[2] == null || p[3] == null;
                if (hasNull && !carrier.name().equals("RULE_LOG_COMMENT")) continue;   // only log and comment may be null
                Random r = new Random(11);
                Content base = framingBase(r, "ASA"); Content left = base.copy(), right = base.copy();
                if (!carrier.writer().write(left, Arrays.asList(p[0], p[1])) || !carrier.writer().write(right, Arrays.asList(p[2], p[3]))) continue;
                boolean same = describe(left).equals(describe(right));
                var a = build(left, new Build(A)); var b = build(right, new Build(B));
                if (same) assertEquals(HaPolicyPairing.canonicalHash(a), HaPolicyPairing.canonicalHash(b));
                else assertNotEquals(HaPolicyPairing.canonicalHash(a), HaPolicyPairing.canonicalHash(b), carrier.name() + " " + Arrays.toString(p));
                checked++;
            }
        }
        assertTrue(checked > 100, "checked " + checked);
        // a structure marker used as a literal name, in a rule, a section and an object, against its lookalike
        for (String marker : List.of("UNRESOLVED", "CYCLE", "L", "O", "S", "R", "~", "END", "X", "C", "D", "3:abc")) {
            assertDiffer(c -> c.flat().get(0).name = marker, c -> c.flat().get(0).name = marker + "x", marker + " rule");
            assertDiffer(c -> c.flat().get(0).name = marker, c -> c.flat().get(0).name = "", marker + " rule/empty");
            assertDiffer(c -> c.sections.get(0).name = marker, c -> c.sections.get(0).name = marker + marker, marker + " section");
            assertDiffer(c -> referenced(c).name = marker, c -> referenced(c).name = marker + marker, marker + " object");
            assertDiffer(c -> c.flat().get(0).cells[0].refs.add(marker), c -> c.flat().get(0).cells[0].refs.add(marker + marker), marker + " literal ref");
            assertDiffer(c -> c.flat().get(0).extras.put("k", new ArrayList<>(List.of(marker))), c -> c.flat().get(0).extras.put("k", new ArrayList<>(List.of(marker, marker))), marker + " extras");
        }
    }

    private static void assertDiffer(java.util.function.Consumer<Content> leftEdit, java.util.function.Consumer<Content> rightEdit, String why) {
        Content base = framingBase(new Random(5), "FGT"); Content l = base.copy(), rr = base.copy(); leftEdit.accept(l); rightEdit.accept(rr);
        assertNotEquals(describe(l), describe(rr), why);
        assertNotEquals(HaPolicyPairing.canonicalHash(build(l, new Build(A))), HaPolicyPairing.canonicalHash(build(rr, new Build(B))), why);
    }

    // ------------------------------------------------------------------ part 4: order of checks, shapes, cycles

    record Scenario(boolean identity, String vendor, Map<String, Content> a, Map<String, Content> b, Map<String, Boolean> sameContent) {}

    static final String[] VDOMS = {"root", "VDOM-DMZ", "VDOM-LAB", "VDOM-MGMT"};

    /** The independent reference for one context, from the contract text alone. */
    static String reference(Scenario s, String context) {
        if (!s.identity()) return "UNKNOWN PAIR_IDENTITY_NOT_MATCH";
        if (s.a().isEmpty() || s.b().isEmpty()) return "UNKNOWN MEMBER_POLICY_MISSING";
        Content x = s.a().get(context), y = s.b().get(context);
        if (x == null || y == null) return "UNKNOWN CONTEXT_SET_DIFFERS";
        if (x.nonAdvisoryFailure || y.nonAdvisoryFailure) return "UNKNOWN SNAPSHOT_HAS_COLLECTION_FAILURES";
        return s.sameContent().get(context) ? "SAME" : "HA_POLICY_DIVERGENT";
    }

    static String label(HaPolicyPairing.Result x) { return x.outcome() == HaPolicyPairing.Outcome.UNKNOWN ? "UNKNOWN " + x.reason() : x.outcome().name(); }

    private void shapes(long seed) {
        Random r = new Random(seed ^ 0xA11CEL);
        Map<String, Integer> reasons = new TreeMap<>(), outcomes = new TreeMap<>(); int scenarios = 0, fortiGateDiffering = 0;
        List<Mutation> divergent = mutations().stream().filter(x -> x.expect() == Expect.DIVERGENT).toList();
        for (int n = 0; n < 1500; n++) {
            String vendor = r.nextBoolean() ? "ASA" : "FGT";
            List<String> contexts = vendor.equals("ASA") ? List.of("single") : new ArrayList<>(List.of(VDOMS));
            Map<String, Content> a = new LinkedHashMap<>(), b = new LinkedHashMap<>(); Map<String, Boolean> same = new LinkedHashMap<>();
            for (String context : contexts) {
                int roll = r.nextInt(10);
                Content base = generate(r, vendor, context); Content twin = base.copy();
                boolean sameContent = true;
                if (r.nextInt(3) == 0) { Mutation mm = divergent.get(r.nextInt(divergent.size())); sameContent = !mm.mutator().apply(twin, r) || describe(base).equals(describe(twin)); }
                if (r.nextInt(8) == 0) base.nonAdvisoryFailure = true;
                if (r.nextInt(8) == 0) twin.nonAdvisoryFailure = true;
                if (roll == 7) a.put(context, base); else if (roll == 8) b.put(context, twin); else { a.put(context, base); b.put(context, twin); }
                same.put(context, sameContent);
            }
            if (r.nextInt(12) == 0) { a.clear(); }
            if (r.nextInt(14) == 0) { b.clear(); }
            Scenario s = new Scenario(r.nextInt(5) != 0, vendor, a, b, same);
            if (vendor.equals("FGT") && !a.isEmpty() && !b.isEmpty() && !a.keySet().equals(b.keySet())) fortiGateDiffering++;
            List<PolicySnapshot> stored = new ArrayList<>();
            a.values().forEach(c -> stored.add(build(c, deriveIds(new Build(A), r)))); b.values().forEach(c -> stored.add(build(c, deriveIds(new Build(B), r))));
            // noise the comparison must ignore: the other vendor's snapshots of the same two devices, and another device
            String other = vendor.equals("ASA") ? "FGT" : "ASA"; Content noise = generate(r, other, other.equals("ASA") ? "single" : "root");
            stored.add(build(noise, new Build(A))); stored.add(build(noise, new Build(B))); stored.add(build(noise, new Build("dev-other-" + n)));
            Collections.shuffle(stored, r);
            var forward = HaPolicyPairing.evaluate(List.of(new HaPolicyPairing.Pair("p", vendor, A, B, s.identity())), stored);
            var backward = HaPolicyPairing.evaluate(List.of(new HaPolicyPairing.Pair("p", vendor, B, A, s.identity())), stored);
            TreeSet<String> expectedContexts = new TreeSet<>(java.util.Comparator.nullsFirst(java.util.Comparator.<String>naturalOrder()));
            expectedContexts.addAll(a.keySet()); expectedContexts.addAll(b.keySet());
            if (expectedContexts.isEmpty()) expectedContexts.add(null);
            assertEquals(expectedContexts.size(), forward.size(), "contexts " + forward);
            assertEquals(expectedContexts.size(), backward.size());
            int i = 0;
            for (String context : expectedContexts) {
                var f = forward.get(i); var bk = backward.get(i); i++;
                assertEquals(context, f.context());
                String expected = context == null ? (s.identity() ? "UNKNOWN MEMBER_POLICY_MISSING" : "UNKNOWN PAIR_IDENTITY_NOT_MATCH") : reference(s, context);
                assertEquals(expected, label(f), "scenario " + seed + "/" + n + " context " + context);
                assertEquals(label(f), label(bk), "swapping the members must not change the outcome class or the reason");
                assertEquals(vendor, f.vendor());
                assertEquals(A, f.memberA()); assertEquals(B, bk.memberA());
                if (f.reason() != null) reasons.merge(f.reason().name(), 1, Integer::sum);
                outcomes.merge(f.outcome().name(), 1, Integer::sum);
            }
        }
        for (HaPolicyPairing.Reason reason : HaPolicyPairing.Reason.values()) assertTrue(reasons.getOrDefault(reason.name(), 0) >= 50, reason + " produced " + reasons.get(reason.name()));
        for (HaPolicyPairing.Outcome outcome : HaPolicyPairing.Outcome.values()) assertTrue(outcomes.getOrDefault(outcome.name(), 0) >= 50, outcome + " " + outcomes);
        assertTrue(fortiGateDiffering >= 50, "FortiGate pairs with differing VDOM sets " + fortiGateDiffering);
    }

    @Test void orderOfChecksAndShapesSeed1() { shapes(SEEDS[0]); }
    @Test void orderOfChecksAndShapesSeed2() { shapes(SEEDS[1]); }
    @Test void orderOfChecksAndShapesSeed3() { shapes(SEEDS[2]); }

    /** Every fault at once: the earlier check in the documented order must win, whatever the later checks say. */
    @Test void documentedPriorityWhenEveryFaultIsPresentAtOnce() {
        Random r = new Random(3);
        Content base = generate(r, "FGT", "root"); Content bad = base.copy(); bad.nonAdvisoryFailure = true;
        Content differs = base.copy(); differs.flat().get(0).name += "-m"; differs.nonAdvisoryFailure = true;
        Content other = generate(r, "FGT", "VDOM-DMZ");
        List<PolicySnapshot> stored = List.of(build(base, new Build(A)), build(other, new Build(A)), build(differs, new Build(B)));
        var mismatch = HaPolicyPairing.evaluate(List.of(new HaPolicyPairing.Pair("p", "FGT", A, B, false)), stored);
        assertTrue(mismatch.stream().allMatch(x -> x.reason() == HaPolicyPairing.Reason.PAIR_IDENTITY_NOT_MATCH), mismatch.toString());
        var missing = HaPolicyPairing.evaluate(List.of(new HaPolicyPairing.Pair("p", "FGT", A, "dev-without-snapshots", true)), stored);
        assertTrue(missing.stream().allMatch(x -> x.reason() == HaPolicyPairing.Reason.MEMBER_POLICY_MISSING), missing.toString());
        var results = HaPolicyPairing.evaluate(List.of(new HaPolicyPairing.Pair("p", "FGT", A, B, true)), stored);
        Map<String, HaPolicyPairing.Result> byContext = new LinkedHashMap<>(); results.forEach(x -> byContext.put(x.context(), x));
        assertEquals(HaPolicyPairing.Reason.CONTEXT_SET_DIFFERS, byContext.get("VDOM-DMZ").reason());
        assertEquals(HaPolicyPairing.Reason.SNAPSHOT_HAS_COLLECTION_FAILURES, byContext.get("root").reason(), "collection failure beats content difference");
        differs.nonAdvisoryFailure = false; base.nonAdvisoryFailure = false;
        var content = HaPolicyPairing.evaluate(List.of(new HaPolicyPairing.Pair("p", "FGT", A, B, true)), List.of(build(base, new Build(A)), build(differs, new Build(B))));
        assertEquals(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, one(content).outcome());
    }

    private void cycles(long seed) {
        Random r = new Random(seed ^ 0xC1C1EL); int cases = 0;
        while (cases < 150) {
            String vendor = r.nextBoolean() ? "ASA" : "FGT";
            Content base = framingBase(r, vendor); Cycle cycle = addCycle(base, r);
            base.flat().get(0).cells[0].refs.add(OBJ + cycle.entry());   // reached from a rule, so it is hashed
            var left = build(base, new Build(A)); var right = build(base, deriveIds(new Build(B), r));
            String hash = HaPolicyPairing.canonicalHash(left);
            assertTrue(hash.matches("[0-9a-f]{64}"), hash);
            assertEquals(hash, HaPolicyPairing.canonicalHash(build(base, new Build(A))), "deterministic");
            assertEquals(hash, HaPolicyPairing.canonicalHash(right), "cycle content is independent of device-derived ids");
            assertEquals(HaPolicyPairing.Outcome.SAME, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(left, right))).outcome());
            String backRef = OBJ + cycle.backTo().key;
            // the same content with the closing edge cut, closed by a literal of the marker text, or expanded into a clone: all differ
            Content cut = base.copy(); cut.objects.get(cycle.backFrom().key).members.remove(backRef);
            Content literal = base.copy(); replaceMember(literal.objects.get(cycle.backFrom().key), backRef, "CYCLE" + cycle.backTo().name);
            Content expanded = base.copy(); ObjSpec clone = new ObjSpec(); clone.key = "clone" + cases; clone.name = cycle.backTo().name; clone.type = "group"; clone.status = "RESOLVED";
            clone.values = new ArrayList<>(cycle.backTo().values); expanded.objects.put(clone.key, clone); replaceMember(expanded.objects.get(cycle.backFrom().key), backRef, OBJ + clone.key);
            for (Content variant : List.of(cut, literal, expanded)) {
                assertNotEquals(describe(base), describe(variant));
                assertNotEquals(hash, HaPolicyPairing.canonicalHash(build(variant, new Build(A))), "a cycle must differ from its acyclic variant");
                assertEquals(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(left, build(variant, new Build(B))))).outcome());
            }
            // a change inside the cycle is seen, on the entry object, the closing target and a cycle member's values
            for (String key : List.of(cycle.entry(), cycle.backTo().key, cycle.backFrom().key)) {
                Content edited = base.copy(); edited.objects.get(key).name += "-m";
                assertEquals(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(left, build(edited, new Build(B))))).outcome(), "name " + key);
                Content values = base.copy(); values.objects.get(key).values.add("v-m");
                assertEquals(HaPolicyPairing.Outcome.HA_POLICY_DIVERGENT, one(HaPolicyPairing.evaluate(List.of(pair(vendor)), List.of(left, build(values, new Build(B))))).outcome(), "values " + key);
            }
            cases++;
        }
        assertTrue(cases >= 100);
    }

    private static void replaceMember(ObjSpec o, String from, String to) { for (int i = 0; i < o.members.size(); i++) if (o.members.get(i).equals(from)) o.members.set(i, to); }

    @Test void referenceCyclesSeed1() { cycles(SEEDS[0]); }
    @Test void referenceCyclesSeed2() { cycles(SEEDS[1]); }
    @Test void referenceCyclesSeed3() { cycles(SEEDS[2]); }

    // ------------------------------------------------------------------ OBSERVED_ pins (the contract is silent)

    private static Content smallContent() { Random r = new Random(99); return framingBase(r, "ASA"); }

    // PO question: a reference naming no object stays a literal, so a device-derived id that dangles makes the two members differ.
    @Test void OBSERVED_DanglingDeviceDerivedReferenceIsHashedLiterallyAndDiverges() {
        Content c = smallContent(); c.flat().get(0).cells[0].refs.add("dangling-token");
        var left = build(c, new Build(A)); var right = build(c, new Build(B));
        assertEquals(HaPolicyPairing.canonicalHash(left), HaPolicyPairing.canonicalHash(right), "a fixed dangling literal is stable");
        String sid = PolicySnapshot.ref("snap", "0", "ASA");
        Content c2 = c.copy(); c2.flat().get(0).cells[0].refs.add(PolicySnapshot.ref(sid, "obj", "0", "gone-a"));
        Content c3 = c.copy(); c3.flat().get(0).cells[0].refs.add(PolicySnapshot.ref(sid, "obj", "1", "gone-a"));
        assertNotEquals(HaPolicyPairing.canonicalHash(build(c2, new Build(A))), HaPolicyPairing.canonicalHash(build(c3, new Build(B))));
    }

    // PO question: is a null cell (no cell recorded) the same as an empty cell? The code says no.
    @Test void OBSERVED_NullCellDiffersFromEmptyCell() {
        Content c = smallContent(); Content n = c.copy(); n.flat().get(0).cells[3].nullCell = true; n.flat().get(0).cells[3].refs.clear(); n.flat().get(0).cells[3].negated = false;
        Content e = c.copy(); e.flat().get(0).cells[3].nullCell = false; e.flat().get(0).cells[3].refs.clear(); e.flat().get(0).cells[3].negated = false;
        assertNotEquals(HaPolicyPairing.canonicalHash(build(n, new Build(A))), HaPolicyPairing.canonicalHash(build(e, new Build(B))));
    }

    // PO question: is an absent comment the same as an empty one? The code says no (null versus "" differ).
    @Test void OBSERVED_NullCommentDiffersFromEmptyComment() {
        Content c = smallContent(); Content n = c.copy(), e = c.copy(); n.flat().get(0).comment = null; e.flat().get(0).comment = "";
        assertNotEquals(HaPolicyPairing.canonicalHash(build(n, new Build(A))), HaPolicyPairing.canonicalHash(build(e, new Build(B))));
    }

    // PO question: two snapshots whose context (container name) is null on both members are never compared (CONTEXT_SET_DIFFERS).
    @Test void OBSERVED_NullContextNameIsNeverCompared() {
        Content c = smallContent(); c.container = null;
        var result = HaPolicyPairing.evaluate(List.of(pair("ASA")), List.of(build(c, new Build(A)), build(c, new Build(B))));
        assertEquals(1, result.size());
        assertEquals(HaPolicyPairing.Outcome.UNKNOWN, result.get(0).outcome());
        assertEquals(HaPolicyPairing.Reason.CONTEXT_SET_DIFFERS, result.get(0).reason());
    }

    // PO question: a Check Point style unknown-part failure (VENDOR_NAME_NOT_UNIQUE on the NAT part) keeps a snapshot rule-complete, so it does not gate the comparison.
    @Test void OBSERVED_UnknownPartNatFailureDoesNotGateTheComparison() {
        Content c = smallContent(); var left = build(c, new Build(A)); var right = build(c, new Build(B));
        var withUnknownPart = new PolicySnapshot(right.metadata(), right.sections(), right.objects(), List.of(new CollectionFailure("layer", PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "NAT", 0)));
        assertEquals(HaPolicyPairing.Outcome.SAME, one(HaPolicyPairing.evaluate(List.of(pair("ASA")), List.of(left, withUnknownPart))).outcome());
    }

    // PO question: a unit's duplicate objects under different ids with equal content count as the same object (content digest, not identity).
    @Test void OBSERVED_TwoObjectsWithEqualContentUnderDifferentKeysAreInterchangeable() {
        Content c = smallContent(); ObjSpec first = referenced(c); ObjSpec twin = first.copy(); twin.key = "twin-key"; c.objects.put(twin.key, twin);
        Content swapped = c.copy(); var cell = swapped.flat().get(0).cells[1].refs; int at = cell.indexOf(OBJ + first.key); cell.set(at, OBJ + twin.key);
        assertEquals(HaPolicyPairing.canonicalHash(build(c, new Build(A))), HaPolicyPairing.canonicalHash(build(swapped, new Build(B))));
    }

    @Test void sanityOfTheOracleItselfTheTwinSameAndTheHashIsHex() {
        Content c = smallContent();
        assertTrue(HaPolicyPairing.canonicalHash(build(c, new Build(A))).matches("[0-9a-f]{64}"));
        assertEquals(HaPolicyPairing.canonicalHash(build(c, new Build(A))), HaPolicyPairing.canonicalHash(build(c, deriveIds(new Build(B), new Random(1)))));
        assertEquals(describe(c), describe(c.copy()));
        assertNotEquals(describe(c), describe(mutatedCopy(c)));
    }

    private static Content mutatedCopy(Content c) { Content m = c.copy(); m.flat().get(0).name += "!"; return m; }
}
