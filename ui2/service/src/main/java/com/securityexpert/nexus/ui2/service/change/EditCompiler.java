package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.Containment;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.EditRefusal;
import com.securityexpert.nexus.ui2.platform.policyedit.EditRefusedException;
import com.securityexpert.nexus.ui2.platform.policyedit.FormatRenderer;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * The plan of an edit order on the stored policy (PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE section 2): which
 * objects exist and which would be created, the names, the comments and the places. Pure: no database, no network, no
 * write. Check Point only ({@link PanEditCompiler} plans Palo Alto). Every planned rule carries the answer whether it is proven not wider than its anchor
 * ({@link EditContainment}); a wider one is refused.
 */
final class EditCompiler {

    private static final RuleChangeVendor VENDOR = RuleChangeVendor.CHECK_POINT;
    private static final String ACCESS_LAYER = "CP access layer";

    private record Anchor(PolicySnapshot.Section section, PolicySnapshot.Rule rule, RuleComparison.Content content,
            String layer, List<PolicySnapshot.Rule> layerRules, int at) {
    }

    private final PolicySnapshot snapshot;
    private final EditObjectIndex objects;
    private final FormatRenderer renderer;
    private final String requestNumber;

    private final Set<EditPlan.Notice> warnings = new LinkedHashSet<>();
    private final Set<EditPlan.Notice> refusals = new LinkedHashSet<>();
    private final Map<EditObjectIndex.Key, EditPlan.NewObject> created = new LinkedHashMap<>();
    /** The names the plan already gives to new objects. */
    private final Map<String, EditObjectIndex.Key> plannedNames = new HashMap<>();
    private final Set<String> matched = new HashSet<>();
    private final EditContainment containment;
    /** One per anchor: its cells are read once for all the rules above it. */
    private final Map<String, Containment> within = new HashMap<>();

    private EditCompiler(PolicySnapshot snapshot, EditObjectIndex objects, FormatRenderer renderer,
            String requestNumber) {
        this.snapshot = snapshot;
        this.objects = objects;
        this.renderer = renderer;
        this.requestNumber = requestNumber;
        this.containment = new EditContainment(snapshot, objects);
    }

    /**
     * @param snapshot    the stored policy that holds the anchors; the order's manager and target are its source and
     *                    container
     * @param inventories the stored object lists of that domain and of the Global domain
     * @param labels      the label texts of the settings by their key
     */
    static EditPlan compile(EditOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats, Map<String, String> labels) {
        var metadata = snapshot.metadata();
        if (!"CP".equals(metadata.vendor())) {
            return refused(snapshot, "VENDOR_NOT_YET", "policy",
                    "Only Check Point policies can be planned; this vendor is not built yet.");
        }
        if (!order.managerId().equals(metadata.sourceId()) || !order.targetId().equals(metadata.containerId())) {
            return refused(snapshot, "NOT_THIS_POLICY", "policy",
                    "The order names another manager or domain than the stored policy it was given.");
        }
        if ("Global".equalsIgnoreCase(metadata.containerName()) || "Global".equalsIgnoreCase(metadata.containerId())) {
            return refused(snapshot, "GLOBAL_DOMAIN", "policy", "Rules of the Global domain are not written.");
        }
        var compiler = new EditCompiler(snapshot, EditObjectIndex.of(snapshot, inventories),
                new FormatRenderer(formats), order.origin().requestNumber());
        return compiler.run(order, labels);
    }

    private static EditPlan refused(PolicySnapshot snapshot, String code, String subject, String text) {
        return new EditPlan(snapshot.metadata().collectedAt(), null, List.of(), List.of(), List.of(), List.of(),
                List.of(new EditPlan.Notice(code, subject, text)), EditContainment.total(List.of()));
    }

    /** No refusal by a number (PO 2026-12-28): a large order is warned of. */
    static Optional<EditPlan.Notice> largeOrder(EditOrder order) {
        int operations = order.operations().size();
        return operations <= EditOrder.LARGE_ORDER_OPERATIONS ? Optional.empty()
                : Optional.of(new EditPlan.Notice("LARGE_ORDER", "operations", "This order holds " + operations
                        + " operations, more than " + EditOrder.LARGE_ORDER_OPERATIONS + ". This is a warning; you decide."));
    }

    private EditPlan run(EditOrder order, Map<String, String> labels) {
        if (!snapshot.ruleComplete()) {
            warn("POLICY_NOT_COMPLETE", "policy", "A part of the stored policy could not be collected.");
        }
        largeOrder(order).ifPresent(warnings::add);
        Map<String, Anchor> anchors = new HashMap<>();
        Map<String, Integer> numbers = new HashMap<>();
        Set<String> withRule = new HashSet<>();
        List<EditPlan.RulePlan> rules = new ArrayList<>();
        for (EditOperation operation : order.operations()) {
            if (!(operation instanceof EditOperation.AddRule add)) continue;
            String uid = add.place().anchorUid();
            if (!anchors.containsKey(uid)) anchors.put(uid, anchor(uid, add.place().anchorDigest()));
            int n = numbers.merge(uid, 1, Integer::sum);
            Anchor anchor = anchors.get(uid);
            if (anchor == null) continue;
            if (add.end().isPresent()) {
                refuse("END_NOT_YET", uid, "A rule with an end date cannot be planned yet; it is not written without one.");
                continue;
            }
            if (keepsNegated(add, anchor.rule())) {
                refuse("ANCHOR_NEGATED", uid, KEEPS_NEGATED);
                continue;
            }
            try {
                EditPlan.RulePlan plan = rule(add, anchor, n);
                if (plan != null) {
                    rules.add(plan);
                    if (wider(plan.notWider())) {
                        refuse("WIDER_THAN_OLD_RULE", plan.name(), plan.notWider().reason());
                    } else {
                        withRule.add(uid);
                    }
                }
            } catch (EditRefusedException refusal) {
                refuse(refusal.reason() == EditRefusal.DOES_NOT_FIT ? "DOES_NOT_FIT" : refusal.reason().name(), uid,
                        refusal.reason() == EditRefusal.DOES_NOT_FIT
                                ? "A name or comment is too long for the manager and is not shortened: " + refusal.refused()
                                : "A name format cannot be used.");
            }
        }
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
                refuse(refusal.reason().name(), comment.labelKey(), "The label cannot be written into the comment.");
            }
        }
        return new EditPlan(snapshot.metadata().collectedAt(), objects.collectedAt(), rules, labelled,
                List.copyOf(created.values()), List.copyOf(warnings), List.copyOf(refusals), EditContainment.total(rules));
    }

    // ---- the anchor ----

    private Anchor anchor(String uid, String digest) {
        PolicySnapshot.Section section = null;
        PolicySnapshot.Rule rule = null;
        int found = 0;
        for (PolicySnapshot.Section candidate : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), candidate)) continue;
            for (PolicySnapshot.Rule each : candidate.rules()) {
                if (!uid.equals(each.uuid())) continue;
                section = candidate;
                rule = each;
                found++;
            }
        }
        if (found == 0) return refuseAnchor("ANCHOR_NOT_FOUND", uid, "The rule is not in the stored policy.");
        if (found > 1) {
            return refuseAnchor("ANCHOR_IN_SEVERAL_PLACES", uid,
                    "The rule stands in several places of the policy, so the place of a new rule is not one.");
        }
        var content = StoredRuleContent.of(snapshot, rule).orElse(null);
        if (content == null) {
            return refuseAnchor("ANCHOR_CANNOT_BE_COMPARED", uid,
                    "The stored policy does not hold the whole rule, so it cannot be compared with the order.");
        }
        if (!RuleComparison.digest(content).equals(digest)) {
            return refuseAnchor("ANCHOR_CHANGED", uid, "The rule changed since the order was made.");
        }
        Unfit unfit = unfit(snapshot, section, rule);
        if (unfit != null) return refuseAnchor(unfit.code(), uid, unfit.text());
        List<PolicySnapshot.Rule> layerRules = layerRules(snapshot, section);
        int at = 0;
        while (layerRules.get(at) != rule) at++;
        return new Anchor(section, rule, content, PolicySnapshot.layerName(List.of(section)), layerRules, at);
    }

    /** Why a rule cannot be written next to, as a code and a sentence. */
    record Unfit(String code, String text) {
    }

    /** What keeps a stored rule from being the old rule of a new one, or null; a merge asks the same of its rules. */
    static Unfit unfit(PolicySnapshot snapshot, PolicySnapshot.Section section, PolicySnapshot.Rule rule) {
        if (!Boolean.TRUE.equals(rule.enabled())) {
            return new Unfit("ANCHOR_DISABLED", "The rule is disabled.");
        }
        if (rule.extras().containsKey("inline-layer")) {
            return new Unfit("ANCHOR_OPENS_INLINE_LAYER", "The rule opens an inline layer.");
        }
        if (!"accept".equalsIgnoreCase(rule.action())) {
            return new Unfit("ANCHOR_NOT_ACCEPT", "The rule does not accept traffic.");
        }
        if (!ACCESS_LAYER.equals(section.source()) || section.parentRuleId() != null) {
            return new Unfit("ANCHOR_NOT_IN_ACCESS_LAYER",
                    "The rule is not in an ordinary access layer (it is in an inline layer or another rulebase).");
        }
        if (rule.service().negated()) {
            return new Unfit("ANCHOR_NEGATED", "The rule has a negated service.");
        }
        if (conditional(snapshot, rule, "content")) {
            return new Unfit("ANCHOR_HAS_CONTENT", "The rule has a content condition.");
        }
        if (conditional(snapshot, rule, "vpn")) {
            return new Unfit("ANCHOR_HAS_VPN", "The rule has a VPN condition.");
        }
        if (conditional(snapshot, rule, "time")) {
            return new Unfit("ANCHOR_HAS_TIME", "The rule has a time condition.");
        }
        return null;
    }

    /** The rules of the ordered layer this section belongs to, in their order. */
    static List<PolicySnapshot.Rule> layerRules(PolicySnapshot snapshot, PolicySnapshot.Section section) {
        String layer = layerKey(snapshot, section);
        List<PolicySnapshot.Rule> rules = new ArrayList<>();
        for (PolicySnapshot.Section each : snapshot.sections()) {
            if (ACCESS_LAYER.equals(each.source()) && each.parentRuleId() == null
                    && layer.equals(layerKey(snapshot, each))) {
                rules.addAll(each.rules());
            }
        }
        return rules;
    }

    static String layerKey(PolicySnapshot snapshot, PolicySnapshot.Section section) {
        return snapshot.metadata().layerEnds().stream().filter(end -> end.sectionIds().contains(section.id()))
                .map(end -> "uid:" + end.layerUid()).findFirst()
                .orElseGet(() -> "name:" + PolicySnapshot.layerName(List.of(section)));
    }

    /** A condition column that holds anything but the Any object; an object the policy does not name counts as one. */
    private static boolean conditional(PolicySnapshot snapshot, PolicySnapshot.Rule rule, String column) {
        return rule.extras().getOrDefault(column, List.of()).stream().anyMatch(reference -> {
            var object = snapshot.objects().get(reference);
            return object == null || !"any".equals(object.type());
        });
    }

    private Anchor refuseAnchor(String code, String uid, String text) {
        refuse(code, uid, text);
        return null;
    }

    // ---- one new rule ----

    /**
     * Null when the rule is refused for a name; its refusal is then recorded. A refused rule, also a wider one, brings no
     * object.
     */
    private EditPlan.RulePlan rule(EditOperation.AddRule add, Anchor anchor, int n) {
        var place = new EditPlan.Place(anchor.rule().uuid(), number(anchor.rule()), anchor.rule().name(), anchor.layer());
        List<List<CellTerm>> cells = List.of(sorted(add.source()), sorted(add.destination()), sorted(add.service()));
        PolicySnapshot.Rule there = alreadyThere(anchor, cells);
        List<List<EditPlan.Entry>> entries = new ArrayList<>();
        List<PolicySnapshot.Cell> anchorCells =
                List.of(anchor.rule().source(), anchor.rule().destination(), anchor.rule().service());
        Map<EditObjectIndex.Key, EditPlan.NewObject> objectsOfRule = new LinkedHashMap<>();
        Map<String, EditObjectIndex.Key> namesOfRule = new HashMap<>();
        boolean taken = false;
        for (int cell = 0; cell < 3; cell++) {
            List<EditPlan.Entry> column = new ArrayList<>();
            for (CellTerm term : cells.get(cell)) {
                if (term instanceof CellTerm.Same) {
                    column.add(same(anchorCells.get(cell)));
                    continue;
                }
                EditPlan.Entry entry = entry(term);
                column.add(entry);
                if (there != null || entry.state() != EditPlan.EntryState.NEW) continue;
                var key = EditObjectIndex.keyOf(term);
                var planned = plannedNames.getOrDefault(entry.name(), namesOfRule.get(entry.name()));
                if (objects.takenByAnother(entry.name(), key) || planned != null && !planned.equals(key)) {
                    refuse("NAME_TAKEN", entry.name(), "The name " + entry.name() + " is taken by an object with another value than "
                            + key.value() + "; no second name is chosen.");
                    taken = true;
                    continue;
                }
                namesOfRule.put(entry.name(), key);
                objectsOfRule.put(key, new EditPlan.NewObject(entry.name(), entry.type(), entry.value()));
            }
            entries.add(column);
        }
        if (taken) return null;
        var content = anchor.content();
        Containment proof = within.computeIfAbsent(anchor.rule().uuid(),
                uid -> Containment.within(containment.old(anchor.rule(), content)));
        if (there != null) {
            return new EditPlan.RulePlan(EditPlan.RuleState.ALREADY_THERE, there.name(), there.comment(), content.action(),
                    content.log(), content.appliesTo(), entries.get(0), entries.get(1), entries.get(2), place,
                    new EditPlan.Existing(there.uuid(), number(there), there.name()),
                    EditContainment.answer(proof.prove(containment.standing(there, anchor.rule()))));
        }
        String name = renderer.ruleName(VENDOR, anchor.rule().uuid(), n).text();
        String comment = renderer.newRuleComment(VENDOR, requestNumber).text();
        if (snapshot.sections().stream().flatMap(section -> section.rules().stream()).anyMatch(r -> name.equals(r.name()))) {
            warn("RULE_NAME_IN_USE", name, "A rule with this name already stands in the policy.");
        }
        var notWider = EditContainment.answer(proof.prove(containment.planned(entries, content, anchor.rule().service())));
        if (!wider(notWider)) {
            plannedNames.putAll(namesOfRule);
            objectsOfRule.forEach(created::putIfAbsent);
        }
        boolean open = entries.stream().flatMap(List::stream).anyMatch(e -> e.state() == EditPlan.EntryState.CANNOT_TELL);
        return new EditPlan.RulePlan(open ? EditPlan.RuleState.CANNOT_TELL : EditPlan.RuleState.TO_WRITE, name, comment,
                content.action(), content.log(), content.appliesTo(), entries.get(0), entries.get(1), entries.get(2), place,
                null, notWider);
    }

    private EditPlan.Entry same(PolicySnapshot.Cell cell) {
        // The anchor was compared, so every reference of its cells has a name.
        List<String> names = cell.refs().stream().map(reference -> snapshot.objects().get(reference).name()).toList();
        return new EditPlan.Entry(EditPlan.EntryState.SAME, null, null, null, null, List.of(), names, null);
    }

    private EditPlan.Entry entry(CellTerm term) {
        var key = EditObjectIndex.keyOf(term);
        String type = key.kind().type;
        String wanted = renderer.objectName(VENDOR, term).text();
        var plain = objects.withValue(key, wanted);
        // One service on the port is enough: one with a protocol handler is used before a second one is made.
        var withHandler = objects.withHandler(key);
        var withSourcePort = objects.withSourcePort(key);
        var found = plain.isEmpty() ? withHandler : plain;
        if (!plain.isEmpty() && !(withHandler.isEmpty() && withSourcePort.isEmpty())) {
            warn("SERVICE_NOT_USED", key.value(), "Not used, as they carry a source port or a protocol handler: "
                    + names(java.util.stream.Stream.concat(withHandler.stream(), withSourcePort.stream())
                            .sorted(Comparator.comparing(EditObjectIndex.Known::name, EditObjectIndex.ALPHABETICAL))
                            .toList()) + ".");
        } else if (!withSourcePort.isEmpty()) {
            warn("SERVICE_NOT_USED", key.value(), "Not used, as they carry a source port: " + names(withSourcePort) + "."
                    + (found.isEmpty() ? " The manager may refuse a second service on " + port(key) + "." : ""));
        }
        if (!found.isEmpty()) {
            if (key.kind().service()) {
                warn("SERVICE_SETTINGS_NOT_COMPARED", "services",
                        "An existing service is chosen by protocol and port; its other settings are not stored.");
            }
            var chosen = found.get(0);
            if (chosen.handler() != null) {
                warn("SERVICE_WITH_HANDLER", key.value(), "For " + port(key) + " the existing service " + chosen.name()
                        + " is used. It has the protocol handler " + chosen.handler()
                        + ", which can also let through the extra connections that belong to its protocol.");
            }
            return new EditPlan.Entry(EditPlan.EntryState.FOUND, type, key.value(), chosen.name(), chosen.uid(),
                    found.stream().skip(1).map(o -> new EditPlan.Other(o.name(), o.uid())).toList(), List.of(), null,
                    chosen.handler());
        }
        var used = objects.onlyInPolicy(key);
        String why = null;
        if (!used.isEmpty()) {
            why = "The policy uses " + names(used) + " with this value, but no stored object list holds it.";
        } else if (!objects.complete(key.kind())) {
            why = "The stored list of " + type + " objects is missing, incomplete or too old.";
            warn("OBJECT_LIST_INCOMPLETE", type, why);
        }
        return new EditPlan.Entry(why == null ? EditPlan.EntryState.NEW : EditPlan.EntryState.CANNOT_TELL, type,
                key.value(), wanted, null, List.of(), List.of(), why);
    }

    private static String names(List<EditObjectIndex.Known> objects) {
        return String.join(", ", objects.stream().map(EditObjectIndex.Known::name).toList());
    }

    private static String port(EditObjectIndex.Key key) {
        return (key.kind() == EditObjectIndex.Kind.TCP ? "tcp " : "udp ") + key.value();
    }

    // ---- already there ----

    /**
     * A rule of the block directly above the anchor that carries the request number, is enabled, has the anchor's action and
     * install-on and no condition, and holds the same three cells. Each existing rule answers for one planned rule.
     */
    private PolicySnapshot.Rule alreadyThere(Anchor anchor, List<List<CellTerm>> cells) {
        for (int i = anchor.at() - 1; i >= 0; i--) {
            var rule = anchor.layerRules().get(i);
            if (renderer.appendedComment(VENDOR, rule.comment(), requestNumber).changed()) return null;
            if (matched.contains(rule.id()) || !Boolean.TRUE.equals(rule.enabled())
                    || !Objects.equals(rule.action(), anchor.rule().action())
                    || !StoredRuleContent.of(snapshot, rule).map(RuleComparison.Content::appliesTo)
                            .equals(java.util.Optional.of(anchor.content().appliesTo()))
                    || conditional(snapshot, rule, "content") || conditional(snapshot, rule, "vpn")
                    || conditional(snapshot, rule, "time")
                    || !sameCell(rule.source(), cells.get(0), anchor.rule().source())
                    || !sameCell(rule.destination(), cells.get(1), anchor.rule().destination())
                    || !sameCell(rule.service(), cells.get(2), anchor.rule().service())) {
                continue;
            }
            matched.add(rule.id());
            return rule;
        }
        return null;
    }

    private boolean sameCell(PolicySnapshot.Cell existing, List<CellTerm> terms, PolicySnapshot.Cell anchor) {
        if (existing.negated()) return false;
        if (terms.get(0) instanceof CellTerm.Same) {
            return new HashSet<>(existing.refs()).equals(new HashSet<>(anchor.refs()));
        }
        Set<EditObjectIndex.Key> has = new HashSet<>();
        for (String reference : existing.refs()) {
            var key = objects.keyOfReference(reference);
            if (key == null) return false;
            has.add(key);
        }
        return has.equals(terms.stream().map(EditObjectIndex::keyOf).collect(java.util.stream.Collectors.toSet()));
    }

    // ---- small ----

    static final String KEEPS_NEGATED = "The rule has a negated source or destination, and a new rule would keep it "
            + "unchanged. A new rule names addresses directly, so that cell must be narrowed too.";

    /** A new rule that takes over a negated source or destination as it is: its objects would be written without the NOT. */
    static boolean keepsNegated(EditOperation.AddRule add, PolicySnapshot.Rule anchor) {
        return anchor.source().negated() && add.source().stream().anyMatch(CellTerm.Same.class::isInstance)
                || anchor.destination().negated() && add.destination().stream().anyMatch(CellTerm.Same.class::isInstance);
    }

    static boolean wider(EditPlan.Proof proof) {
        return Containment.State.WIDER.name().equals(proof.state());
    }

    /** By type, then by number; a term given twice is one. */
    static List<CellTerm> sorted(List<CellTerm> terms) {
        if (terms.get(0) instanceof CellTerm.Same) return terms;
        return terms.stream().distinct().sorted(Comparator.comparing((CellTerm t) -> t.word())
                .thenComparingLong(EditCompiler::first).thenComparingLong(EditCompiler::second)).toList();
    }

    private static long first(CellTerm term) {
        return switch (term) {
            case CellTerm.Address address -> ip(address.address());
            case CellTerm.Network network -> ip(network.network());
            case CellTerm.Range range -> ip(range.first());
            case CellTerm.Port port -> port.protocol().ordinal();
            case CellTerm.Same same -> 0;
        };
    }

    private static long second(CellTerm term) {
        return switch (term) {
            case CellTerm.Address address -> 0;
            case CellTerm.Network network -> network.prefix();
            case CellTerm.Range range -> ip(range.last());
            case CellTerm.Port port -> port.port() * 65536L + port.portEnd();
            case CellTerm.Same same -> 0;
        };
    }

    private static long ip(String address) {
        long number = 0;
        for (String part : address.split("\\.")) number = number * 256 + Integer.parseInt(part);
        return number;
    }

    static Integer number(PolicySnapshot.Rule rule) {
        return rule.number() > 0 ? rule.number() : null;
    }

    private void warn(String code, String subject, String text) {
        warnings.add(new EditPlan.Notice(code, subject, text));
    }

    private void refuse(String code, String subject, String text) {
        refusals.add(new EditPlan.Notice(code, subject, text));
    }
}
