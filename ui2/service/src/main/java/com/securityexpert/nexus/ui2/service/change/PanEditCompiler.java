package com.securityexpert.nexus.ui2.service.change;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.Containment;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.EditRefusal;
import com.securityexpert.nexus.ui2.platform.policyedit.EditRefusedException;
import com.securityexpert.nexus.ui2.platform.policyedit.FormatRenderer;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects;
import com.securityexpert.nexus.ui2.platform.policyedit.ResolvedObject;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.PanScopeItem;
import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * The plan of an edit order on the stored policy of a Panorama device group, pre or post rulebase (scope and refusals:
 * docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md sections 1 and 3, FROZEN 2026-12-29).
 * Pure: no database, no network, no write, and nothing built here is ever sent.
 *
 * <p>New objects are planned in the device group only; objects of Shared and of parent groups are reused and never changed.
 * A name is used only when every scope of the group's line, the groups below included, does not hold it or holds it with the
 * wanted value; a new name must be free in all of them. The new rule is proven not wider than the old one against what
 * the old rule holds on every firewall that runs it: an old object that a group below defines differently is unknown.</p>
 */
final class PanEditCompiler {

    private static final RuleChangeVendor VENDOR = RuleChangeVendor.PALO_ALTO;
    private static final String APPLICATION_DEFAULT = "application-default";
    /** Nesting beyond this is not read. */
    private static final int DEPTH = 32;
    /** The names one cell reference can mean: an address cell also names external lists and regions. */
    private static final Set<String> ADDRESS_NAMES = Set.of("address", "external-list", "region");
    private static final Set<String> SERVICE_NAMES = Set.of("service");
    private static final Set<String> GROUP_TYPES = Set.of("address-group", "service-group");
    /** The fields of a rule, besides its cells, that a standing rule has to share with the anchor to be the same rule. */
    private static final List<String> COPIED = List.of("from", "to", "source-user", "category", "rule-type", "log-setting",
            "profile-setting/group", "profile-setting/profiles/virus", "profile-setting/profiles/spyware",
            "profile-setting/profiles/vulnerability", "profile-setting/profiles/url-filtering",
            "profile-setting/profiles/file-blocking", "profile-setting/profiles/wildfire-analysis");

    private record Anchor(PolicySnapshot.Section section, PolicySnapshot.Rule rule, RuleComparison.Content content, int at) {
    }

    /** A definition of one name in one scope of the line or below it. */
    private record Definition(PanoramaObjects.Scope scope, PanScopeItem item) {
    }

    /** The old rule as the proof reads it, and per cell the names a scope defines differently. */
    private record Old(Containment proof, List<Set<String>> differs) {
    }

    private final PolicySnapshot snapshot;
    private final PanoramaObjects objects;
    private final FormatRenderer renderer;
    private final String requestNumber;

    private final Set<EditPlan.Notice> warnings = new LinkedHashSet<>();
    private final Set<EditPlan.Notice> refusals = new LinkedHashSet<>();
    private final Map<String, EditPlan.NewObject> created = new LinkedHashMap<>();
    /** The value each new object's name already stands for in this plan. */
    private final Map<String, String> plannedNames = new HashMap<>();
    private final Set<String> matched = new HashSet<>();
    private final Set<String> ruleNames = new HashSet<>();
    private final Map<String, Old> old = new HashMap<>();
    /** Shared, the parents and the group; then the groups below. Set once the stored data was found whole. */
    private List<PanoramaObjects.Scope> line = List.of();
    private final List<PanoramaObjects.Scope> scopes = new ArrayList<>();
    private final Map<String, List<Definition>> definitions = new HashMap<>();
    private String objectsCollectedAt;

    private PanEditCompiler(PolicySnapshot snapshot, PanoramaObjects objects, FormatRenderer renderer,
            String requestNumber) {
        this.snapshot = snapshot;
        this.objects = objects;
        this.renderer = renderer;
        this.requestNumber = requestNumber;
    }

    /**
     * @param snapshot the stored policy that holds the anchors, with its object map rebuilt from the stored inventory
     * @param objects  the manager's stored object definitions scope by scope; null when none are stored
     * @param labels   the label texts of the settings by their key
     */
    static EditPlan compile(EditOrder order, PolicySnapshot snapshot, PanoramaObjects objects, NameFormats formats,
            Map<String, String> labels) {
        var metadata = snapshot.metadata();
        if (!"PAN".equals(metadata.vendor())) {
            return refused(snapshot, "VENDOR_NOT_YET", "policy", "This plan is made for Palo Alto policies only.");
        }
        if (!order.managerId().equals(metadata.sourceId()) || !order.targetId().equals(metadata.containerId())) {
            return refused(snapshot, "NOT_THIS_POLICY", "policy",
                    "The order names another manager or device group than the stored policy it was given.");
        }
        return new PanEditCompiler(snapshot, objects, new FormatRenderer(formats), order.origin().requestNumber())
                .run(order, labels);
    }

    private static EditPlan refused(PolicySnapshot snapshot, String code, String subject, String text) {
        return new EditPlan(snapshot.metadata().collectedAt(), null, List.of(), List.of(), List.of(), List.of(),
                List.of(new EditPlan.Notice(code, subject, text)), EditContainment.total(List.of()));
    }

    private EditPlan run(EditOrder order, Map<String, String> labels) {
        if (!snapshot.ruleComplete()) {
            warn("POLICY_NOT_COMPLETE", "policy", "A part of the stored policy could not be collected.");
        }
        EditCompiler.largeOrder(order).ifPresent(warnings::add);
        snapshot.sections().forEach(section -> section.rules().forEach(rule -> ruleNames.add(rule.name())));
        Map<String, Anchor> anchors = new HashMap<>();
        Map<String, Integer> numbers = new HashMap<>();
        for (EditOperation operation : order.operations()) {
            if (!(operation instanceof EditOperation.AddRule add)) continue;
            String uid = add.place().anchorUid();
            if (!anchors.containsKey(uid)) anchors.put(uid, anchor(uid, add.place().anchorDigest()));
        }
        boolean whole = anchors.values().stream().anyMatch(Objects::nonNull) && readScopes();
        Set<String> withRule = new HashSet<>();
        List<EditPlan.RulePlan> rules = new ArrayList<>();
        for (EditOperation operation : order.operations()) {
            if (!(operation instanceof EditOperation.AddRule add)) continue;
            String uid = add.place().anchorUid();
            Anchor anchor = anchors.get(uid);
            if (anchor == null || !whole) continue;
            if (add.end().isPresent()) {
                refuse("END_NOT_YET", uid, "A rule with an end date cannot be planned yet; it is not written without one.");
                continue;
            }
            if (applicationDefault(anchor.rule()) && !(add.service().get(0) instanceof CellTerm.Same)) {
                refuse("APPLICATION_DEFAULT", uid, "The service of the rule is application-default; explicit ports could "
                        + "allow an application outside its default ports.");
                continue;
            }
            try {
                EditPlan.RulePlan plan = rule(add, anchor, numbers);
                if (plan == null) continue;
                rules.add(plan);
                if (EditCompiler.wider(plan.notWider())) {
                    refuse("WIDER_THAN_OLD_RULE", plan.name(), plan.notWider().reason());
                } else if (!inside(plan.notWider())) {
                    refuse("NOT_PROVEN", plan.name(), plan.notWider().reason());
                } else {
                    withRule.add(uid);
                }
            } catch (EditRefusedException refusal) {
                refuse(refusal.reason() == EditRefusal.DOES_NOT_FIT ? "DOES_NOT_FIT" : refusal.reason().name(), uid,
                        refusal.reason() == EditRefusal.DOES_NOT_FIT
                                ? "A name or comment is too long for the manager and is not shortened: " + refusal.refused()
                                : "A name format cannot be used.");
            }
        }
        List<EditPlan.Label> labelled = labels(order, labels, anchors, withRule);
        if (!created.isEmpty()) {
            warn("LOCAL_OBJECTS_NOT_SEEN", "objects", "A firewall's own local object with the name of a new object would "
                    + "make a later push fail; the stored data cannot show this.");
        }
        return new EditPlan(snapshot.metadata().collectedAt(), objectsCollectedAt, rules, labelled,
                List.copyOf(created.values()), List.copyOf(warnings), List.copyOf(refusals), EditContainment.total(rules));
    }

    private List<EditPlan.Label> labels(EditOrder order, Map<String, String> labels, Map<String, Anchor> anchors,
            Set<String> withRule) {
        List<EditPlan.Label> labelled = new ArrayList<>();
        for (EditOperation operation : order.operations()) {
            if (!(operation instanceof EditOperation.SetComment comment)) continue;
            Anchor anchor = anchors.get(comment.ruleUid());
            if (anchor == null) continue;
            if (!withRule.contains(comment.ruleUid())) {
                warn("LABEL_WITHOUT_RULE", comment.ruleUid(), "No new rule is planned above this rule, so it gets no label.");
                continue;
            }
            String text = labels.get(comment.labelKey());
            if (text == null) {
                refuse("UNKNOWN_LABEL", comment.labelKey(), "The settings hold no label with this key.");
                continue;
            }
            try {
                var appended = renderer.appendedComment(VENDOR, anchor.rule().comment(), text);
                labelled.add(new EditPlan.Label(comment.ruleUid(), number(anchor.rule()), anchor.rule().name(),
                        appended.text(), appended.changed()));
            } catch (EditRefusedException refusal) {
                if (refusal.reason() == EditRefusal.DOES_NOT_FIT) {
                    warn("LABEL_DOES_NOT_FIT", anchor.rule().name(), "The description of rule " + anchor.rule().name()
                            + " is too long to take the label " + text + ", so it is not written.");
                } else {
                    refuse(refusal.reason().name(), comment.labelKey(), "The label cannot be written into the description.");
                }
            }
        }
        return labelled;
    }

    // ---- the anchor ----

    private Anchor anchor(String uid, String digest) {
        PolicySnapshot.Section section = null;
        PolicySnapshot.Rule rule = null;
        int found = 0, at = 0;
        for (PolicySnapshot.Section candidate : snapshot.sections()) {
            for (int i = 0; i < candidate.rules().size(); i++) {
                if (!uid.equals(candidate.rules().get(i).uuid())) continue;
                section = candidate;
                rule = candidate.rules().get(i);
                at = i;
                found++;
            }
        }
        if (found == 0) return refuseAnchor("ANCHOR_NOT_FOUND", uid, "The rule is not in the stored policy.");
        if (found > 1) {
            return refuseAnchor("ANCHOR_IN_SEVERAL_PLACES", uid,
                    "The rule stands in several places of the policy, so the place of a new rule is not one.");
        }
        String kind = section.name();
        if (PolicySnapshot.PAN_PRE_NAT.equals(kind) || PolicySnapshot.PAN_POST_NAT.equals(kind)
                || PolicySnapshot.PAN_LOCAL_NAT.equals(kind)) {
            return refuseAnchor("ANCHOR_IS_NAT", uid, "NAT rules are not written.");
        }
        if (PolicySnapshot.panNonSecurity(snapshot.metadata(), section)) {
            return refuseAnchor("ANCHOR_IS_DEFAULT", uid, "Default rules are not written.");
        }
        if (PolicySnapshot.PAN_LOCAL_RULES.equals(kind)) {
            return refuseAnchor("NOT_A_PANORAMA_RULE", uid,
                    "The rule is a firewall's own rule, not one of a Panorama device group.");
        }
        if ("Shared".equals(section.source())) {
            return refuseAnchor("ANCHOR_IS_SHARED", uid, "Shared rules are not written.");
        }
        if (!section.source().equals(snapshot.metadata().containerName())) {
            return refuseAnchor("ANCHOR_OF_ANOTHER_GROUP", uid, "The rule belongs to the parent device group "
                    + section.source() + "; it is narrowed from that group's policy.");
        }
        var content = StoredRuleContent.of(snapshot, rule).orElse(null);
        if (content == null) {
            return refuseAnchor("ANCHOR_CANNOT_BE_COMPARED", uid,
                    "The stored policy does not hold the whole rule, so it cannot be compared with the order.");
        }
        if (!RuleComparison.digest(content).equals(digest)) {
            return refuseAnchor("ANCHOR_CHANGED", uid, "The rule changed since the order was made.");
        }
        if (!Boolean.TRUE.equals(rule.enabled())) {
            return refuseAnchor("ANCHOR_DISABLED", uid, "The rule is disabled.");
        }
        if (!"allow".equals(rule.action())) {
            return refuseAnchor("ANCHOR_NOT_ALLOW", uid, "The rule does not allow traffic.");
        }
        if (rule.source().negated() || rule.destination().negated()) {
            return refuseAnchor("ANCHOR_NEGATED", uid, "The rule has a negated source or destination.");
        }
        if (rule.extras().containsKey("schedule")) {
            return refuseAnchor("ANCHOR_HAS_SCHEDULE", uid, "The rule has a schedule.");
        }
        List<List<String>> cells = List.of(rule.source().refs(), rule.destination().refs(), rule.service().refs());
        for (int cell = 0; cell < 3; cell++) {
            for (String reference : cells.get(cell)) {
                EditPlan.Notice problem = unreadable(reference, cell == 2, new HashSet<>());
                if (problem != null) return refuseAnchor(problem.code(), uid, problem.text());
            }
        }
        return new Anchor(section, rule, content, at);
    }

    /** Why a cell of the anchor cannot be read, or null. A group is opened to its members. */
    private EditPlan.Notice unreadable(String reference, boolean service, Set<String> open) {
        var object = snapshot.objects().get(reference);
        if (object == null) return why("ANCHOR_CELL_UNREADABLE", "The rule holds an object the stored policy does not hold.");
        if ("any".equals(object.type()) || service && APPLICATION_DEFAULT.equals(object.name())) return null;
        String name = object.name();
        if ("external-list".equals(object.type())) {
            return why("ANCHOR_HAS_EXTERNAL_LIST", "The rule holds the external list " + name + ".");
        }
        if ("region".equals(object.type())) return why("ANCHOR_HAS_REGION", "The rule holds the region " + name + ".");
        if ("DYNAMIC".equals(object.status())) {
            return why("ANCHOR_HAS_DYNAMIC_GROUP", "The rule holds the dynamic address group " + name + ".");
        }
        if ("unresolved".equals(object.type())) {
            return why("ANCHOR_CELL_UNREADABLE", "The stored policy has no definition of " + name
                    + " (a region, a built-in list or a missing object).");
        }
        if (!"RESOLVED".equals(object.status())) {
            return why("ANCHOR_CELL_UNREADABLE",
                    "Which definition of " + name + " applies is not known (it has two definitions).");
        }
        EditPlan.Notice unread = why("ANCHOR_CELL_UNREADABLE", "The value of " + name + " cannot be read.");
        if (!GROUP_TYPES.contains(object.type())) return value(object) == ResolvedObject.UNKNOWN ? unread : null;
        if (object.members().isEmpty() || open.size() >= DEPTH || !open.add(reference)) return unread;
        for (String member : object.members()) {
            EditPlan.Notice problem = unreadable(member, service, open);
            if (problem != null) return problem;
        }
        open.remove(reference);
        return null;
    }

    private static EditPlan.Notice why(String code, String text) {
        return new EditPlan.Notice(code, "cell", text);
    }

    private boolean applicationDefault(PolicySnapshot.Rule rule) {
        return rule.service().refs().stream().map(snapshot.objects()::get)
                .anyMatch(object -> object != null && APPLICATION_DEFAULT.equals(object.name()));
    }

    private Anchor refuseAnchor(String code, String uid, String text) {
        refuse(code, uid, text);
        return null;
    }

    // ---- the stored scopes ----

    /** Loads the group's line and the groups below it; false, with the refusal in words, when the stored data is not whole. */
    private boolean readScopes() {
        var metadata = snapshot.metadata();
        var found = objects == null ? null : objects.line(metadata.containerId()).orElse(null);
        if (found == null) {
            refuse("OBJECTS_NOT_STORED", "objects", "The stored object lists do not hold Shared, this device group and every "
                    + "parent of it, so no name can be decided.");
            return false;
        }
        line = found;
        scopes.addAll(line);
        scopes.addAll(objects.below(metadata.containerId()));
        Instant policyAt = instant(metadata.collectedAt());
        Instant oldest = null;
        boolean whole = true;
        for (PanoramaObjects.Scope scope : scopes) {
            Instant at = instant(scope.collectedAt());
            if (!scope.readOk() || scope.items() == null) {
                refuse("SCOPE_NOT_READ", scope.name(), "The objects of " + scopeWords(scope)
                        + " could not be read, so no name can be decided. Read the policy again.");
                whole = false;
                continue;
            }
            if (at == null || policyAt == null || at.isBefore(policyAt.minus(EditObjectIndex.MAX_AGE))) {
                refuse("SCOPE_TOO_OLD", scope.name(), "The stored objects of " + scopeWords(scope)
                        + " are too old for this policy, or their age is not known. Read the policy again.");
                whole = false;
                continue;
            }
            if (oldest == null || at.isBefore(oldest)) {
                oldest = at;
                objectsCollectedAt = scope.collectedAt();
            }
            for (PanScopeItem item : scope.items()) {
                definitions.computeIfAbsent(item.name(), name -> new ArrayList<>()).add(new Definition(scope, item));
            }
        }
        if (!objects.lastReadWhole()) {
            refuse("CHILD_GROUPS_NOT_KNOWN", "objects", "The last policy read of this Panorama did not finish whole, so a "
                    + "device group below this one may be missing from the stored lists. Read the policy again.");
            whole = false;
        }
        return whole;
    }

    private static String scopeWords(PanoramaObjects.Scope scope) {
        return scope.shared() ? "Shared" : "device group " + scope.name();
    }

    private static Instant instant(String text) {
        if (text == null) return null;
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }

    private List<Definition> definitions(String name, Set<String> families) {
        return definitions.getOrDefault(name, List.of()).stream()
                .filter(definition -> families.contains(definition.item().family())).toList();
    }

    // ---- one new rule ----

    /** Null when the rule is refused for a name; a refused rule, also a wider or unproven one, brings no object. */
    private EditPlan.RulePlan rule(EditOperation.AddRule add, Anchor anchor, Map<String, Integer> numbers) {
        var content = anchor.content();
        var place = new EditPlan.Place(anchor.rule().uuid(), number(anchor.rule()), anchor.rule().name(),
                anchor.section().name());
        List<List<CellTerm>> cells = List.of(EditCompiler.sorted(add.source()), EditCompiler.sorted(add.destination()),
                EditCompiler.sorted(add.service()));
        PolicySnapshot.Rule there = alreadyThere(anchor, cells);
        List<PolicySnapshot.Cell> anchorCells =
                List.of(anchor.rule().source(), anchor.rule().destination(), anchor.rule().service());
        List<List<EditPlan.Entry>> entries = new ArrayList<>();
        Map<String, EditPlan.NewObject> objectsOfRule = new LinkedHashMap<>();
        Map<String, String> namesOfRule = new HashMap<>();
        boolean taken = false;
        for (int cell = 0; cell < 3; cell++) {
            List<EditPlan.Entry> column = new ArrayList<>();
            for (CellTerm term : cells.get(cell)) {
                if (term instanceof CellTerm.Same) {
                    column.add(same(anchorCells.get(cell)));
                    continue;
                }
                var key = EditObjectIndex.keyOf(term);
                String value = valueOf(term);
                EditPlan.Entry entry = entry(term, key, value);
                column.add(entry);
                if (there != null || entry.state() != EditPlan.EntryState.NEW) continue;
                String planned = plannedNames.getOrDefault(entry.name(), namesOfRule.get(entry.name()));
                Set<String> families = key.kind().service() ? SERVICE_NAMES : ADDRESS_NAMES;
                var holders = definitions(entry.name(), families);
                if (!holders.isEmpty() || planned != null && !planned.equals(value)) {
                    refuse("NAME_TAKEN", entry.name(), "The name " + entry.name() + " is not free"
                            + (holders.isEmpty() ? "" : " (it stands in " + String.join(", ",
                                    holders.stream().map(d -> scopeWords(d.scope())).distinct().toList()) + ")")
                            + ", so no new object with " + key.value() + " gets it; no second name is chosen.");
                    taken = true;
                    continue;
                }
                namesOfRule.put(entry.name(), value);
                objectsOfRule.put(entry.name(), new EditPlan.NewObject(entry.name(), entry.type(), entry.value()));
            }
            entries.add(column);
        }
        if (taken) return null;
        Old before = old.computeIfAbsent(anchor.rule().uuid(), uid -> old(anchor));
        for (int cell = 0; cell < 3; cell++) {
            if (cells.get(cell).get(0) instanceof CellTerm.Same) continue;
            for (String difference : before.differs().get(cell)) {
                warn("NAME_DIFFERS", difference, "The name " + difference + " of the old rule is defined differently in "
                        + "another scope of its line, so what the old rule holds there is not proven.");
            }
        }
        if (there != null) {
            return new EditPlan.RulePlan(EditPlan.RuleState.ALREADY_THERE, there.name(), there.comment(), content.action(),
                    content.log(), content.appliesTo(), entries.get(0), entries.get(1), entries.get(2), place,
                    new EditPlan.Existing(there.uuid(), number(there), there.name()),
                    EditContainment.answer(before.proof().prove(standing(there, anchor))));
        }
        String name = ruleName(anchor, numbers);
        if (name == null) return null;
        String comment = renderer.newRuleComment(VENDOR, requestNumber).text();
        var notWider = EditContainment.answer(before.proof().prove(new Containment.Rule(planned(entries.get(0)),
                planned(entries.get(1)), planned(entries.get(2)), conditions(content))));
        if (inside(notWider)) {
            plannedNames.putAll(namesOfRule);
            objectsOfRule.forEach(created::putIfAbsent);
        }
        var state = inside(notWider) || EditCompiler.wider(notWider) ? EditPlan.RuleState.TO_WRITE
                : EditPlan.RuleState.CANNOT_TELL;
        return new EditPlan.RulePlan(state, name, comment, content.action(), content.log(), content.appliesTo(),
                entries.get(0), entries.get(1), entries.get(2), place, null, notWider);
    }

    /** A rule name must be new among the rules of the policy: {@code set} on a standing name would change that rule. */
    private String ruleName(Anchor anchor, Map<String, Integer> numbers) {
        String uid = anchor.rule().uuid();
        String name = renderer.ruleName(VENDOR, uid, numbers.merge(uid, 1, Integer::sum)).text();
        while (ruleNames.contains(name)) {
            String next = renderer.ruleName(VENDOR, uid, numbers.merge(uid, 1, Integer::sum)).text();
            if (next.equals(name)) {
                refuse("RULE_NAME_IN_USE", name, "A rule with the name " + name + " already stands in the policy.");
                return null;
            }
            name = next;
        }
        ruleNames.add(name);
        return name;
    }

    private EditPlan.Entry same(PolicySnapshot.Cell cell) {
        // The anchor was compared, so every reference of its cells has a name.
        List<String> names = cell.refs().stream().map(reference -> snapshot.objects().get(reference))
                .map(object -> "any".equals(object.type()) ? "any" : object.name()).toList();
        return new EditPlan.Entry(EditPlan.EntryState.SAME, null, null, null, null, List.of(), names, null);
    }

    // ---- objects ----

    /** An existing object of Shared, a parent or the group with this value, else a new one in the group. */
    private EditPlan.Entry entry(CellTerm term, EditObjectIndex.Key key, String value) {
        String type = key.kind().type;
        String wanted = renderer.objectName(VENDOR, term).text();
        Set<String> families = key.kind().service() ? SERVICE_NAMES : ADDRESS_NAMES;
        // The last scope of the line that has a name is the one a rule of the group means.
        Map<String, PanScopeItem> visible = new LinkedHashMap<>();
        for (PanoramaObjects.Scope scope : line) {
            for (PanScopeItem item : scope.items()) {
                if (families.contains(item.family())) visible.put(item.name(), item);
            }
        }
        List<PanScopeItem> found = visible.values().stream().filter(item -> value.equals(valueOf(item)))
                .sorted(Comparator.comparing((PanScopeItem item) -> !item.name().equals(wanted))
                        .thenComparing(PanScopeItem::name, EditObjectIndex.ALPHABETICAL))
                .toList();
        List<PanScopeItem> usable = found.stream().filter(item -> definitions(item.name(), families).stream()
                .allMatch(definition -> value.equals(valueOf(definition.item())))).toList();
        List<String> overridden = found.stream().filter(item -> !usable.contains(item)).map(PanScopeItem::name).toList();
        if (!overridden.isEmpty()) {
            warn("OBJECT_NOT_USED", key.value(), "Not used, as another scope holds the name with another value: "
                    + String.join(", ", overridden) + ".");
        }
        if (key.kind().service()) {
            String port = "protocol/" + value.substring(0, value.indexOf(':')) + "/port";
            List<String> different = visible.values().stream().filter(item -> valueOf(item) == null
                            && key.value().equals(EditObjectIndex.values(item.values()).get(port)))
                    .map(PanScopeItem::name).sorted(EditObjectIndex.ALPHABETICAL).toList();
            if (!different.isEmpty()) {
                warn("SERVICE_NOT_USED", key.value(), "Not used, as they are not this port alone: "
                        + String.join(", ", different) + ".");
            }
        }
        if (usable.isEmpty()) {
            return new EditPlan.Entry(EditPlan.EntryState.NEW, type, key.value(), wanted, null, List.of(), List.of(), null);
        }
        if (key.kind().service()) {
            warn("SERVICE_SETTINGS_NOT_COMPARED", "services",
                    "An existing service is chosen by protocol and port; its other settings are not stored.");
        }
        var chosen = usable.get(0);
        return new EditPlan.Entry(EditPlan.EntryState.FOUND, type, key.value(), chosen.name(), chosen.id(),
                usable.stream().skip(1).map(item -> new EditPlan.Other(item.name(), item.id())).toList(), List.of(), null);
    }

    /** A term as a definition is compared with it: a host is an ip-netmask of 32 bits. */
    private static String valueOf(CellTerm term) {
        var key = EditObjectIndex.keyOf(term);
        return switch (key.kind()) {
            case HOST -> "ip-netmask:" + key.value() + "/32";
            case NETWORK -> "ip-netmask:" + key.value();
            case RANGE -> "ip-range:" + key.value();
            case TCP -> "tcp:" + key.value();
            case UDP -> "udp:" + key.value();
        };
    }

    /**
     * The one value a definition stands for, as the manager wrote it (an ip-netmask without a length is one of 32 bits);
     * null for a group, a name of anything else, and a service with more than its port. Such a definition equals no term.
     */
    private static String valueOf(PanScopeItem item) {
        if (!"RESOLVED".equals(item.status())) return null;
        List<String> values = withoutColor(item.values());
        if (values.size() != 1) return null;
        var parsed = EditObjectIndex.values(values);
        if ("address".equals(item.type())) {
            String netmask = parsed.get("ip-netmask"), range = parsed.get("ip-range");
            if (netmask != null) return "ip-netmask:" + (netmask.indexOf('/') < 0 ? netmask + "/32" : netmask);
            return range == null ? null : "ip-range:" + range;
        }
        if ("service".equals(item.type())) {
            String tcp = parsed.get("protocol/tcp/port"), udp = parsed.get("protocol/udp/port");
            return tcp != null ? "tcp:" + tcp : udp != null ? "udp:" + udp : null;
        }
        return null;
    }

    private static List<String> withoutColor(List<String> values) {
        return values.stream().filter(value -> !value.startsWith("color: ")).toList();
    }

    // ---- the proof ----

    private Old old(Anchor anchor) {
        var rule = anchor.rule();
        List<Set<String>> differs = new ArrayList<>();
        List<Containment.Cell> cells = new ArrayList<>();
        for (PolicySnapshot.Cell cell : List.of(rule.source(), rule.destination(), rule.service())) {
            Set<String> found = new LinkedHashSet<>();
            Set<String> families = cells.size() == 2 ? SERVICE_NAMES : ADDRESS_NAMES;
            cells.add(new Containment.Cell(false, cell.negated(),
                    cell.refs().stream().map(reference -> object(reference, families, found, new HashSet<>())).toList()));
            differs.add(found);
        }
        return new Old(Containment.within(new Containment.Rule(cells.get(0), cells.get(1), cells.get(2),
                conditions(anchor.content()))), differs);
    }

    /** An object of the stored policy as every firewall of the group and below reads it; unknown when a scope differs. */
    private ResolvedObject object(String reference, Set<String> families, Set<String> differs, Set<String> open) {
        var object = snapshot.objects().get(reference);
        if (object == null) return ResolvedObject.UNKNOWN;
        if ("any".equals(object.type())) return ResolvedObject.ANY;
        if (!definitions(object.name(), families).stream().allMatch(definition -> same(definition.item(), object))) {
            differs.add(object.name());
            return ResolvedObject.UNKNOWN;
        }
        if (!"RESOLVED".equals(object.status())) return ResolvedObject.UNKNOWN;
        if (!GROUP_TYPES.contains(object.type())) return value(object);
        if (open.size() >= DEPTH || !open.add(reference)) return ResolvedObject.UNKNOWN;
        var group = new ResolvedObject.Group(
                object.members().stream().map(member -> object(member, families, differs, open)).toList());
        open.remove(reference);
        return group;
    }

    private boolean same(PanScopeItem item, PolicySnapshot.PolicyObject object) {
        return item.type().equals(object.type()) && item.status().equals(object.status())
                && withoutColor(item.values()).equals(withoutColor(object.values()))
                && item.members().equals(object.members().stream().map(snapshot.objects()::get)
                        .map(member -> member == null ? null : "any".equals(member.type()) ? "any" : member.name()).toList());
    }

    /** The addresses or ports of an object that is not a group; anything else is unknown. */
    private static ResolvedObject value(PolicySnapshot.PolicyObject object) {
        var parsed = EditObjectIndex.values(object.values());
        if ("address".equals(object.type())) {
            String netmask = parsed.get("ip-netmask"), range = parsed.get("ip-range");
            // An address written into the rule itself has no object; its value is the text.
            if (netmask == null && range == null && object.values().equals(List.of(object.name()))) {
                if (object.name().indexOf('-') < 0) netmask = object.name();
                else range = object.name();
            }
            if (netmask != null) {
                return netmask.indexOf('/') < 0 ? ResolvedObject.host(netmask) : ResolvedObject.network(netmask);
            }
            if (range == null || range.indexOf('-') < 0) return ResolvedObject.UNKNOWN;
            return ResolvedObject.range(range.substring(0, range.indexOf('-')), range.substring(range.indexOf('-') + 1));
        }
        if (!"service".equals(object.type()) || parsed.containsKey("protocol/tcp/source-port")
                || parsed.containsKey("protocol/udp/source-port")) {
            return ResolvedObject.UNKNOWN;
        }
        String tcp = parsed.get("protocol/tcp/port"), udp = parsed.get("protocol/udp/port");
        if (tcp == null == (udp == null)) return ResolvedObject.UNKNOWN;
        List<ResolvedObject> ports = new ArrayList<>();
        for (String part : (tcp != null ? tcp : udp).split(",", -1)) {
            ResolvedObject one = tcp != null ? ResolvedObject.tcp(part) : ResolvedObject.udp(part);
            if (one == ResolvedObject.UNKNOWN) return one;
            ports.add(one);
        }
        return ports.size() == 1 ? ports.get(0) : new ResolvedObject.Group(ports);
    }

    /** A planned column: the anchor's own cell, or the values the found or new objects stand for. */
    private static Containment.Cell planned(List<EditPlan.Entry> entries) {
        if (entries.stream().anyMatch(entry -> entry.state() == EditPlan.EntryState.SAME)) {
            return Containment.Cell.unchanged();
        }
        return Containment.Cell.of(entries.stream().map(entry -> {
            String value = entry.value();
            return switch (entry.type()) {
                case "host" -> ResolvedObject.host(value);
                case "network" -> ResolvedObject.network(value);
                case "address-range" -> ResolvedObject.range(value.substring(0, value.indexOf('-')),
                        value.substring(value.indexOf('-') + 1));
                case "service-tcp" -> ResolvedObject.tcp(value);
                case "service-udp" -> ResolvedObject.udp(value);
                default -> ResolvedObject.UNKNOWN;
            };
        }).toList());
    }

    /** Palo Alto has no VPN or content condition in a rule, a scheduled anchor is refused, and the target is copied. */
    private static Containment.Conditions conditions(RuleComparison.Content content) {
        return new Containment.Conditions(List.of(), List.of(), content.time(), content.appliesTo(), content.action(),
                content.log());
    }

    /** A rule that already stands in the policy; a cell with the anchor's own objects is the anchor's cell. */
    private Containment.Rule standing(PolicySnapshot.Rule rule, Anchor anchor) {
        var content = StoredRuleContent.of(snapshot, rule).orElseThrow();
        return new Containment.Rule(taken(rule.source(), anchor.rule().source(), ADDRESS_NAMES),
                taken(rule.destination(), anchor.rule().destination(), ADDRESS_NAMES),
                taken(rule.service(), anchor.rule().service(), SERVICE_NAMES), conditions(content));
    }

    private Containment.Cell taken(PolicySnapshot.Cell cell, PolicySnapshot.Cell anchor, Set<String> families) {
        if (cell.negated() == anchor.negated() && new HashSet<>(cell.refs()).equals(new HashSet<>(anchor.refs()))) {
            return Containment.Cell.unchanged();
        }
        return new Containment.Cell(false, cell.negated(), cell.refs().stream()
                .map(reference -> object(reference, families, new HashSet<>(), new HashSet<>())).toList());
    }

    // ---- already there ----

    /**
     * A rule of the block directly above the anchor that carries the request number, is enabled and holds the same three
     * cells and the same other fields. Each existing rule answers for one planned rule.
     */
    private PolicySnapshot.Rule alreadyThere(Anchor anchor, List<List<CellTerm>> cells) {
        var old = anchor.content();
        for (int i = anchor.at() - 1; i >= 0; i--) {
            var rule = anchor.section().rules().get(i);
            if (rule.comment() == null || !FormatRenderer.holds(rule.comment(), requestNumber)) return null;
            var content = StoredRuleContent.of(snapshot, rule).orElse(null);
            if (content == null || matched.contains(rule.id()) || !content.enabled()
                    || !content.action().equals(old.action()) || !content.appliesTo().equals(old.appliesTo())
                    || !content.application().equals(old.application()) || !content.log().equals(old.log())
                    || !content.time().equals(old.time())
                    || COPIED.stream().anyMatch(key -> !Objects.equals(rule.extras().get(key), anchor.rule().extras().get(key)))
                    || !sameCell(rule.source(), cells.get(0), anchor.rule().source(), ADDRESS_NAMES)
                    || !sameCell(rule.destination(), cells.get(1), anchor.rule().destination(), ADDRESS_NAMES)
                    || !sameCell(rule.service(), cells.get(2), anchor.rule().service(), SERVICE_NAMES)) {
                continue;
            }
            matched.add(rule.id());
            return rule;
        }
        return null;
    }

    private boolean sameCell(PolicySnapshot.Cell existing, List<CellTerm> terms, PolicySnapshot.Cell anchor,
            Set<String> families) {
        if (existing.negated()) return false;
        if (terms.get(0) instanceof CellTerm.Same) {
            return new HashSet<>(existing.refs()).equals(new HashSet<>(anchor.refs()));
        }
        Set<String> has = new HashSet<>();
        for (String reference : existing.refs()) {
            var object = snapshot.objects().get(reference);
            if (object == null) return false;
            var holders = definitions(object.name(), families);
            // A predefined service that no scope holds counts as the fixed list says (amendment of 2026-12-29).
            var values = holders.isEmpty() && families == SERVICE_NAMES
                    ? PanoramaPolicyMapper.predefinedServiceTcpPorts(object.name()).map(ports -> "tcp:" + ports)
                            .stream().toList()
                    : holders.stream().map(definition -> valueOf(definition.item())).distinct().toList();
            if (values.size() != 1 || values.get(0) == null) return false;
            has.add(values.get(0));
        }
        return has.equals(terms.stream().map(PanEditCompiler::valueOf).collect(java.util.stream.Collectors.toSet()));
    }

    // ---- small ----

    private static boolean inside(EditPlan.Proof proof) {
        return Containment.State.INSIDE.name().equals(proof.state());
    }

    private static Integer number(PolicySnapshot.Rule rule) {
        return rule.number() > 0 ? rule.number() : null;
    }

    private void warn(String code, String subject, String text) {
        warnings.add(new EditPlan.Notice(code, subject, text));
    }

    private void refuse(String code, String subject, String text) {
        refusals.add(new EditPlan.Notice(code, subject, text));
    }
}
