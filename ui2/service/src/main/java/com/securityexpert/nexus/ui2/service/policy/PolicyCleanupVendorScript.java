package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;

/**
 * The Check Point {@code mgmt_cli} script of one approved cleanup stage (design
 * POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 16 step 12). Text only: <b>Overwatch never runs it</b>; an
 * administrator runs it by hand as the trial (Q1). Every command line and every omission follows the research record
 * POLICY_INSIGHTS_S12_CP_MGMT_CLI_VENDOR_RESEARCH_2026_12_23.md: what the vendor documentation does not settle is left out
 * with a closed reason, and so is every item whose rule, object or reference changed since it was approved. No login, no
 * publish, no policy installation.
 */
final class PolicyCleanupVendorScript {
    static final String VENDOR = "CP";
    static final String NEW_RULE_NOT_SCRIPTED = "NEW_RULE_NOT_SCRIPTED", NOT_IN_COLLECTION = "NOT_IN_COLLECTION",
            CHANGED_SINCE_APPROVAL = "CHANGED_SINCE_APPROVAL", NOT_AN_ACCESS_RULE = "NOT_AN_ACCESS_RULE",
            RULE_UID_UNKNOWN = "RULE_UID_UNKNOWN", LAYER_UNKNOWN = "LAYER_UNKNOWN",
            VALUE_NOT_SAFE_TO_QUOTE = "VALUE_NOT_SAFE_TO_QUOTE", OBJECT_NAME_AMBIGUOUS = "OBJECT_NAME_AMBIGUOUS",
            LAST_MEMBER = "LAST_MEMBER", OBJECT_TYPE_NOT_SUPPORTED = "OBJECT_TYPE_NOT_SUPPORTED",
            REFERENCE_NOT_SUPPORTED = "REFERENCE_NOT_SUPPORTED", AFTER_AN_OMITTED_MOVE = "AFTER_AN_OMITTED_MOVE",
            OPTION_NOT_SUPPORTED = "OPTION_NOT_SUPPORTED";

    /** Object types with a documented {@code delete} command (research S-6). */
    private static final Set<String> DELETABLE = Set.of("host", "network", "address-range", "group", "group-with-exclusion",
            "service-tcp", "service-udp", "service-group");
    private static final Set<String> MEMBER_GROUPS = Set.of("group", "service-group");
    private static final Set<String> MEMBER_CELLS = Set.of("source", "destination", "service");
    private static final int PUBLISH_EVERY = 100;

    /** The stored evidence the commands are checked against; nothing here reads a device. */
    record Input(String runId, int stage, Proposal proposal,
            Function<String, Optional<PolicySnapshot>> snapshots, Optional<PolicyCleanupObjects.Scope> scope,
            Map<String, Map<String, Object>> selectionFacts) {
    }

    record Omitted(int number, String option, String reason) {
    }

    /** {@code commandCount} counts {@code mgmt_cli} change commands; {@code kept} are items that need none. */
    record Script(String text, int commandCount, int kept, List<Omitted> omitted) {
    }

    private record Refused(String reason) {
    }

    /** The command lines of one item, or why it has none. */
    private record Plan(List<String> commands, String refused) {
        static Plan of(List<String> commands) {
            return new Plan(commands, null);
        }

        static Plan no(String reason) {
            return new Plan(List.of(), reason);
        }
    }

    private final Input in;
    private final Map<String, Optional<PolicySnapshot>> read = new LinkedHashMap<>();
    /** {@code container|canonical} additions already written, so a second duplicate does not add the same object again. */
    private final Set<String> added = new LinkedHashSet<>();

    private PolicyCleanupVendorScript(Input in) {
        this.in = in;
    }

    static Script generate(Input in) {
        return new PolicyCleanupVendorScript(in).script();
    }

    private Script script() {
        List<ItemRow> items = new ArrayList<>(in.proposal().items());
        items.sort(java.util.Comparator.comparingInt(ItemRow::stepOrder));
        List<String> body = new ArrayList<>();
        List<Omitted> omitted = new ArrayList<>();
        int commands = 0, kept = 0;
        boolean moveLeftOut = false;
        for (ItemRow item : items) {
            String option = item.optionKind();
            if ("KEEP_WITH_REASON".equals(option)) {
                kept++;
                continue;
            }
            boolean move = "REORDER_RULE".equals(option);
            // Stacked moves were proven in order: after one is left out, the later ones are not proven any more.
            Plan plan = move && moveLeftOut ? Plan.no(AFTER_AN_OMITTED_MOVE) : plan(item);
            if (plan.refused() != null) {
                moveLeftOut |= move;
                omitted.add(new Omitted(item.storedRuleNumber(), option, plan.refused()));
                continue;
            }
            body.add("");
            body.add("# item " + item.stepOrder() + ": " + option + " " + label(item));
            body.addAll(plan.commands());
            commands += plan.commands().size();
        }
        return new Script(text(body, omitted, commands), commands, kept, List.copyOf(omitted));
    }

    private String text(List<String> body, List<Omitted> omitted, int commands) {
        var header = in.proposal().header();
        List<String> out = new ArrayList<>();
        out.add("#!/bin/sh");
        out.add("# Overwatch cleanup plan for Check Point: run " + in.runId() + ", stage " + in.stage());
        out.add("# Proposal " + header.proposalId() + ", digest " + comment(header.proposalDigestHex()));
        out.add("# Approved on the collection of " + comment(String.valueOf(header.snapshotCollectedAt())));
        out.add("# Overwatch has not run this and never does. An administrator runs it by hand, then Overwatch");
        out.add("# verifies the result from the next complete policy collection. Policy installation is not included.");
        out.add("# Written against Check Point Management API reference v2.2.1; this script has not been run before.");
        out.add("#");
        out.add("# 1. Log in to the management domain of this package and save the session file, for example");
        out.add("#    on the management server: mgmt_cli login ... > id.txt   (add -d \"<domain>\" on Multi-Domain).");
        out.add("#    The session times out after 600 seconds by default.");
        out.add("# 2. Run: sh <this file> id.txt");
        out.add("# 3. Read every answer. Publish only if each one succeeded: mgmt_cli publish -s id.txt");
        out.add("#    Otherwise: mgmt_cli discard -s id.txt. Then: mgmt_cli logout -s id.txt");
        if (commands > PUBLISH_EVERY) {
            out.add("# Check Point advises publishing every " + PUBLISH_EVERY + " changes; this script holds " + commands + ".");
        }
        if (!omitted.isEmpty()) {
            out.add("#");
            out.add("# NOT IN THIS SCRIPT, apply by hand from the POL-01 plan or re-plan:");
            omitted.forEach(o -> out.add("#   item on rule or object #" + o.number() + ": " + o.option() + ", " + o.reason()));
        }
        out.add("");
        out.add("set -eu");
        out.add("SID=\"${1:-}\"");
        // Without a session every mgmt_cli call would log in and publish by itself.
        out.add("if [ ! -s \"$SID\" ]; then echo 'Give the session file of your mgmt_cli login.' >&2; exit 2; fi");
        out.addAll(body);
        out.add("");
        out.add("echo 'Nothing is published yet. Check every answer, then publish or discard.'");
        return String.join("\n", out) + "\n";
    }

    private Plan plan(ItemRow item) {
        boolean object = item.ruleKey().startsWith("object:");
        return switch (item.optionKind()) {
            case "DISABLE_RULE", "DELETE_RULE", "REORDER_RULE", "REMOVE_MEMBER" -> rule(item);
            case "REMOVE_OBJECT" -> object ? removeObject(item) : Plan.no(OPTION_NOT_SUPPORTED);
            case "CONSOLIDATE_OBJECT" -> object ? consolidate(item) : Plan.no(OPTION_NOT_SUPPORTED);
            case "MERGE_RULES", "NARROW_RULE" -> Plan.no(NEW_RULE_NOT_SCRIPTED);
            default -> Plan.no(OPTION_NOT_SUPPORTED);
        };
    }

    // ---------------------------------------------------------------- rules

    /** One access rule of the latest collection, unchanged since the approval, with what a command needs to name it. */
    private record Located(PolicySnapshot snapshot, Rule rule, String uid, String layer) {
        String address() {
            return "uid " + quote(uid) + " layer " + quote(layer);
        }
    }

    private Optional<PolicySnapshot> snapshot(String policyId) {
        return read.computeIfAbsent(policyId, id -> in.snapshots().apply(id).filter(PolicySnapshot::ruleComplete));
    }

    private Object locate(String policyId, String ruleKey, String ruleHash, String objectsHash) {
        PolicySnapshot snapshot = snapshot(policyId).orElse(null);
        if (snapshot == null) return new Refused(NOT_IN_COLLECTION);
        PolicyCleanupRunService.Current current = PolicyCleanupRunService.Index.of(snapshot).byKey().get(ruleKey);
        if (current == null || current.ambiguous()) return new Refused(NOT_IN_COLLECTION);
        return located(snapshot, current, ruleHash, objectsHash);
    }

    private static Object located(PolicySnapshot snapshot, PolicyCleanupRunService.Current current, String ruleHash,
            String objectsHash) {
        if (!"CP access layer".equals(current.section().source())) return new Refused(NOT_AN_ACCESS_RULE);
        RuleVersion version = RuleVersion.compute(snapshot, current.section(), current.rule());
        if (ruleHash == null || !version.ruleHash().equals(ruleHash)
                || objectsHash != null && !version.objectsHashUnknown() && !objectsHash.equals(version.objectsHash())) {
            return new Refused(CHANGED_SINCE_APPROVAL);
        }
        Rule rule = current.rule();
        if (rule.uuid() == null || rule.uuid().isEmpty()) return new Refused(RULE_UID_UNKNOWN);
        List<String> layer = rule.extras().get("layer-name");
        if (layer == null || layer.size() != 1 || layer.get(0).isEmpty()) return new Refused(LAYER_UNKNOWN);
        if (!safe(rule.uuid()) || !safe(layer.get(0))) return new Refused(VALUE_NOT_SAFE_TO_QUOTE);
        return new Located(snapshot, rule, rule.uuid(), layer.get(0));
    }

    private Plan rule(ItemRow item) {
        Object found = locate(in.proposal().header().policyId(), item.ruleKey(), item.ruleHashHex(), item.objectsHashHex());
        if (found instanceof Refused refused) return Plan.no(refused.reason());
        Located rule = (Located) found;
        return switch (item.optionKind()) {
            case "DISABLE_RULE" -> Plan.of(List.of(command("set access-rule " + rule.address() + " enabled false")));
            case "DELETE_RULE" -> Plan.of(List.of(command("delete access-rule " + rule.address())));
            case "REORDER_RULE" -> move(item, rule);
            default -> removeMembers(item, rule);
        };
    }

    private Plan move(ItemRow item, Located rule) {
        if (item.targetRuleKey() == null) return Plan.no(NOT_IN_COLLECTION);
        Object found = locate(in.proposal().header().policyId(), item.targetRuleKey(), item.targetRuleHashHex(), null);
        if (found instanceof Refused refused) return Plan.no(refused.reason());
        Located target = (Located) found;
        if (!target.layer().equals(rule.layer())) return Plan.no(NOT_IN_COLLECTION);
        return Plan.of(List.of(command("set access-rule " + rule.address() + " new-position.above " + quote(target.uid()))));
    }

    private Plan removeMembers(ItemRow item, Located rule) {
        Object cells = in.selectionFacts().getOrDefault(item.itemId(), Map.of()).get("cells");
        if (!(cells instanceof Map<?, ?> removed) || removed.isEmpty()) return Plan.no(NOT_IN_COLLECTION);
        List<String> commands = new ArrayList<>();
        for (var entry : removed.entrySet()) {
            String cellName = String.valueOf(entry.getKey());
            if (!MEMBER_CELLS.contains(cellName) || !(entry.getValue() instanceof List<?> ids) || ids.isEmpty()) {
                return Plan.no(REFERENCE_NOT_SUPPORTED);
            }
            Cell cell = cell(rule.rule(), cellName);
            if (cell.negated() || !cell.refs().containsAll(ids)) return Plan.no(CHANGED_SINCE_APPROVAL);
            if (ids.size() >= cell.refs().size()) return Plan.no(LAST_MEMBER);
            for (Object id : ids) {
                PolicyObject object = rule.snapshot().objects().get(String.valueOf(id));
                if (object == null) return Plan.no(NOT_IN_COLLECTION);
                if (rule.snapshot().objects().values().stream().filter(o -> o.name().equals(object.name())).count() != 1) {
                    return Plan.no(OBJECT_NAME_AMBIGUOUS);
                }
                if (!safe(object.name())) return Plan.no(VALUE_NOT_SAFE_TO_QUOTE);
                commands.add(command("set access-rule " + rule.address() + " " + cellName + ".remove " + quote(object.name())));
            }
        }
        return Plan.of(commands);
    }

    private static Cell cell(Rule rule, String name) {
        return "source".equals(name) ? rule.source() : "destination".equals(name) ? rule.destination() : rule.service();
    }

    // -------------------------------------------------------------- objects

    /** The object as approved (same version) with a name the script can use, or why not. */
    private Object object(String key, String hash) {
        PolicyCleanupObjects.Scope scope = in.scope().orElse(null);
        if (scope == null || !scope.complete() || key == null || !key.startsWith("object:")) return new Refused(NOT_IN_COLLECTION);
        PolicyCleanupObjects.Obj object = scope.objects().get(key.substring("object:".length()));
        if (object == null) return new Refused(NOT_IN_COLLECTION);
        if (!object.hash().equals(hash)) return new Refused(CHANGED_SINCE_APPROVAL);
        if (scope.objects().values().stream().filter(o -> o.name().equals(object.name())).count() != 1) {
            return new Refused(OBJECT_NAME_AMBIGUOUS);
        }
        if (!safe(object.name())) return new Refused(VALUE_NOT_SAFE_TO_QUOTE);
        return object;
    }

    /** True when the collected references of the object are the ones it was approved with. */
    private boolean referencesUnchanged(ItemRow item, String objectId) {
        return PolicyCleanupObjects.sha256(String.join("\n", in.scope().orElseThrow().references(objectId).stream()
                .map(PolicyCleanupObjects.Ref::line).sorted().toList())).equals(item.objectsHashHex());
    }

    private Plan removeObject(ItemRow item) {
        Object found = object(item.ruleKey(), item.ruleHashHex());
        if (found instanceof Refused refused) return Plan.no(refused.reason());
        PolicyCleanupObjects.Obj object = (PolicyCleanupObjects.Obj) found;
        if (!DELETABLE.contains(object.type())) return Plan.no(OBJECT_TYPE_NOT_SUPPORTED);
        // A referenced object is never deleted: what the server answers for one is not documented.
        if (!in.scope().orElseThrow().references(object.id()).isEmpty()) return Plan.no(CHANGED_SINCE_APPROVAL);
        return Plan.of(List.of(command("delete " + object.type() + " name " + quote(object.name()))));
    }

    private Plan consolidate(ItemRow item) {
        Object first = object(item.ruleKey(), item.ruleHashHex());
        Object second = object(item.targetRuleKey(), item.targetRuleHashHex());
        if (first instanceof Refused refused) return Plan.no(refused.reason());
        if (second instanceof Refused refused) return Plan.no(refused.reason());
        PolicyCleanupObjects.Obj duplicate = (PolicyCleanupObjects.Obj) first, canonical = (PolicyCleanupObjects.Obj) second;
        if (!referencesUnchanged(item, duplicate.id())) return Plan.no(CHANGED_SINCE_APPROVAL);
        PolicyCleanupObjects.Scope scope = in.scope().orElseThrow();
        List<String> commands = new ArrayList<>();
        Set<String> adding = new LinkedHashSet<>();
        // One unsupported reference leaves the whole object out: a half-replaced duplicate helps nobody.
        for (PolicyCleanupObjects.Ref ref : scope.references(duplicate.id())) {
            String container, prefix, parameter;
            boolean present;
            if (ref.groupId() != null) {
                PolicyCleanupObjects.Obj group = scope.objects().get(ref.groupId());
                if (group == null || !MEMBER_GROUPS.contains(group.type())) return Plan.no(REFERENCE_NOT_SUPPORTED);
                Object named = object("object:" + group.id(), ref.groupHash());
                if (named instanceof Refused refused) return Plan.no(refused.reason());
                container = ref.groupId();
                prefix = "set " + group.type() + " name " + quote(group.name()) + " ";
                parameter = "members";
                present = scope.references(canonical.id()).stream().anyMatch(r -> ref.groupId().equals(r.groupId()));
            } else {
                if (!MEMBER_CELLS.contains(ref.cell())) return Plan.no(REFERENCE_NOT_SUPPORTED);
                PolicySnapshot snapshot = snapshot(ref.policyId()).orElse(null);
                if (snapshot == null) return Plan.no(NOT_IN_COLLECTION);
                Object found = null;
                for (var section : snapshot.sections()) {
                    for (Rule rule : section.rules()) {
                        if (rule.id().equals(ref.ruleId())) {
                            found = located(snapshot, new PolicyCleanupRunService.Current(section, rule, false), ref.ruleHash(),
                                    ref.objectsHash());
                        }
                    }
                }
                if (found == null) return Plan.no(NOT_IN_COLLECTION);
                if (found instanceof Refused refused) return Plan.no(refused.reason());
                Located rule = (Located) found;
                container = ref.policyId() + "|" + ref.ruleId() + "|" + ref.cell();
                prefix = "set access-rule " + rule.address() + " ";
                parameter = ref.cell();
                present = scope.references(canonical.id()).stream().anyMatch(r -> ref.policyId().equals(r.policyId())
                        && ref.ruleId().equals(r.ruleId()) && ref.cell().equals(r.cell()));
            }
            String key = container + "|" + canonical.id();
            // Add before remove, so a cell or a group is never emptied in between.
            if (!present && !added.contains(key) && adding.add(key)) {
                commands.add(command(prefix + parameter + ".add " + quote(canonical.name())));
            }
            commands.add(command(prefix + parameter + ".remove " + quote(duplicate.name())));
        }
        if (commands.isEmpty()) return Plan.no(CHANGED_SINCE_APPROVAL);
        added.addAll(adding);
        return Plan.of(commands);
    }

    // -------------------------------------------------------------- quoting

    private static String command(String words) {
        return "mgmt_cli " + words + " -s \"$SID\"";
    }

    /** A value that single quotes pass to {@code mgmt_cli} unchanged and that the vendor's own parsing cannot misread. */
    static boolean safe(String value) {
        return value != null && !value.isEmpty() && value.codePoints().noneMatch(c -> c == '\'' || c == '"' || c == '\\'
                || Character.isISOControl(c) || Character.getType(c) == Character.LINE_SEPARATOR
                || Character.getType(c) == Character.PARAGRAPH_SEPARATOR);
    }

    private static String quote(String value) {
        if (!safe(value)) throw new IllegalStateException("A value reached the script without being checked");
        return "'" + value + "'";
    }

    /** Text for a comment line: a line break would end the comment and start a command. */
    private static String comment(String value) {
        return value == null || value.isEmpty() ? "UNKNOWN" : safe(value) ? value : "(not printable)";
    }

    private static String label(ItemRow item) {
        return (item.ruleKey().startsWith("object:") ? "object " : "rule #" + item.storedRuleNumber() + " ")
                + comment(item.storedRuleName());
    }
}
