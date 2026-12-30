package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.policyedit.Containment;
import com.securityexpert.nexus.ui2.platform.policyedit.EditRefusal;
import com.securityexpert.nexus.ui2.platform.policyedit.EditRefusedException;
import com.securityexpert.nexus.ui2.platform.policyedit.FormatRenderer;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/**
 * The merged rule of one finding of the merge analysis, exactly as it would be written, on the stored policy. Pure: no
 * database, no network, no write. Check Point only. It finds no merges of its own: which rules and which cell come with the
 * order. Every comparison of two cells is asked of {@link Containment}, through {@link EditContainment}.
 *
 * <p><b>Not wider.</b> A connection that no old rule allows is missing from each of them in at least one cell. So for every way
 * to name one such cell per old rule it is asked whether each cell of the merged rule is inside what the cells named for it
 * hold together. When one is, that way holds no connection. The merged rule is not wider when this is so for all ways, and
 * certainly wider when for one way every named cell is certainly wider. This is exact for any number of old rules and any
 * number of differing cells.</p>
 *
 * <p><b>Nothing lost.</b> Each old rule is inside the merged rule.</p>
 *
 * <p><b>Place.</b> The merged rule stands above the first old rule, so what a later old rule matches is decided before the rules
 * in between. One of those with another action that overlaps with a later old rule makes the place unsafe.</p>
 */
final class MergeCompiler {

    private static final RuleChangeVendor VENDOR = RuleChangeVendor.CHECK_POINT;
    private static final List<Containment.Part> CELLS =
            List.of(Containment.Part.SOURCE, Containment.Part.DESTINATION, Containment.Part.SERVICE);
    private static final String AFTER = "DISABLED";

    private record Member(PolicySnapshot.Section section, PolicySnapshot.Rule rule, RuleComparison.Content content) {
    }

    private final PolicySnapshot snapshot;
    private final EditObjectIndex objects;
    private final EditContainment containment;
    private final Set<EditPlan.Notice> warnings = new LinkedHashSet<>();
    private final Set<EditPlan.Notice> refusals = new LinkedHashSet<>();

    private MergeCompiler(PolicySnapshot snapshot, EditObjectIndex objects) {
        this.snapshot = snapshot;
        this.objects = objects;
        this.containment = new EditContainment(snapshot, objects);
    }

    static MergePlan compile(MergeOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats) {
        var metadata = snapshot.metadata();
        if (!"CP".equals(metadata.vendor())) {
            return refused(snapshot, "VENDOR_NOT_YET", "Only a merge of Check Point rules can be shown; this vendor is not built yet.");
        }
        if ("Global".equalsIgnoreCase(metadata.containerName()) || "Global".equalsIgnoreCase(metadata.containerId())) {
            return refused(snapshot, "GLOBAL_DOMAIN", "Rules of the Global domain are not written.");
        }
        return new MergeCompiler(snapshot, EditObjectIndex.of(snapshot, inventories)).run(order, new FormatRenderer(formats));
    }

    private static MergePlan refused(PolicySnapshot snapshot, String code, String text) {
        return new MergePlan(snapshot.metadata().collectedAt(), null, MergePlan.State.REFUSED, null, List.of(), null, null, null,
                List.of(), List.of(new EditPlan.Notice(code, "policy", text)));
    }

    private MergePlan run(MergeOrder order, FormatRenderer renderer) {
        int differing = List.of("source", "destination", "service").indexOf(order.differingCell());
        if (differing < 0) {
            refuse("CELL_NOT_MERGEABLE", order.differingCell(), "The rules differ in something else than source, destination or service.");
        }
        List<Member> members = new ArrayList<>();
        for (String id : order.ruleIds()) {
            Member member = member(id);
            if (member != null) members.add(member);
        }
        if (!refusals.isEmpty()) return stopped(members);
        var first = members.get(0);
        String layer = EditCompiler.layerKey(snapshot, first.section());
        if (members.stream().anyMatch(m -> !layer.equals(EditCompiler.layerKey(snapshot, m.section())))) {
            refuse("NOT_ONE_LAYER", first.rule().uuid(), "The rules are not in one layer.");
            return stopped(members);
        }
        List<PolicySnapshot.Rule> layerRules = EditCompiler.layerRules(snapshot, first.section());
        members.sort(Comparator.comparingInt(m -> position(layerRules, m.rule())));
        sameSettings(members);
        if (!refusals.isEmpty()) return stopped(members);
        return planned(order, renderer, members, layerRules, differing);
    }

    private MergePlan planned(MergeOrder order, FormatRenderer renderer, List<Member> members,
            List<PolicySnapshot.Rule> layerRules, int differing) {
        Member top = members.get(0);
        List<PolicySnapshot.Rule> old = members.stream().map(Member::rule).toList();
        String name, comment;
        try {
            name = renderer.ruleName(VENDOR, top.rule().uuid(), 1).text();
            comment = renderer.newRuleComment(VENDOR, order.requestNumber()).text();
        } catch (EditRefusedException refusal) {
            refuse(refusal.reason().name(), top.rule().uuid(), refusal.reason() == EditRefusal.DOES_NOT_FIT
                    ? "A name or comment is too long for the manager and is not shortened: " + refusal.refused()
                    : "A name format cannot be used.");
            return stopped(members);
        }
        List<PolicySnapshot.Cell> cells = new ArrayList<>(cells(top.rule()));
        cells.set(differing, together(old, differing));
        // It keeps the first rule's identity here only for the comparison; the written rule gets a UID of its own.
        var t = top.rule();
        var merged = new PolicySnapshot.Rule(t.id(), t.uuid(), t.number(), name, true, cells.get(0), cells.get(1), cells.get(2),
                t.application(), t.action(), t.log(), comment, t.extras());

        var notWider = notWider(merged, old);
        var nothingLost = nothingLost(merged, top.content(), old);
        var place = place(members, layerRules);
        if (is(notWider, Containment.State.WIDER)) refuse("WIDER_THAN_OLD_RULES", name, notWider.reason());
        if (is(nothingLost, Containment.State.WIDER)) refuse("LOSES_TRAFFIC", name, nothingLost.reason());
        for (MergePlan.InTheWay each : place.inTheWay()) {
            if (each.state() == MergePlan.PlaceState.UNSAFE) refuse("PLACE_NOT_SAFE", each.uid(), each.reason());
        }
        warnings(name, merged, layerRules);
        var state = !refusals.isEmpty() ? MergePlan.State.REFUSED
                : is(notWider, Containment.State.INSIDE) && is(nothingLost, Containment.State.INSIDE)
                        && place.state() == MergePlan.PlaceState.SAFE ? MergePlan.State.PROVEN : MergePlan.State.CANNOT_TELL;
        var content = top.content();
        return new MergePlan(snapshot.metadata().collectedAt(), objects.collectedAt(), state,
                new MergePlan.Merged(name, comment, content.action(), content.log(), content.appliesTo(),
                        entries(merged.source()), entries(merged.destination()), entries(merged.service())),
                oldRules(members), place, notWider, nothingLost, List.copyOf(warnings), List.copyOf(refusals));
    }

    private MergePlan stopped(List<Member> members) {
        return new MergePlan(snapshot.metadata().collectedAt(), objects.collectedAt(), MergePlan.State.REFUSED, null,
                oldRules(members), null, null, null, List.copyOf(warnings), List.copyOf(refusals));
    }

    // ---- the old rules ----

    /** The rule with this stored id when it can be merged at all; else null and the reason is recorded. */
    private Member member(String id) {
        PolicySnapshot.Section section = null;
        PolicySnapshot.Rule rule = null;
        for (PolicySnapshot.Section candidate : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), candidate)) continue;
            for (PolicySnapshot.Rule each : candidate.rules()) {
                if (!id.equals(each.id())) continue;
                section = candidate;
                rule = each;
            }
        }
        if (rule == null) {
            refuse("ANCHOR_NOT_FOUND", id, "A rule of this merge is not in the stored policy.");
            return null;
        }
        String uid = rule.uuid();
        long places = snapshot.sections().stream()
                .filter(each -> !PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), each))
                .flatMap(each -> each.rules().stream()).filter(each -> uid.equals(each.uuid())).count();
        if (places != 1) return refuseRule("ANCHOR_IN_SEVERAL_PLACES", rule, "The rule stands in several places of the policy.");
        var content = StoredRuleContent.of(snapshot, rule).orElse(null);
        if (content == null) {
            return refuseRule("ANCHOR_CANNOT_BE_COMPARED", rule, "The stored policy does not hold the whole rule.");
        }
        var unfit = EditCompiler.unfit(snapshot, section, rule);
        if (unfit != null) return refuseRule(unfit.code(), rule, unfit.text());
        if (rule.source().negated() || rule.destination().negated()) {
            return refuseRule("ANCHOR_NEGATED", rule, "The rule has a negated source or destination.");
        }
        return new Member(section, rule, content);
    }

    private Member refuseRule(String code, PolicySnapshot.Rule rule, String text) {
        refuse(code, rule.uuid(), label(rule) + ": " + text);
        return null;
    }

    private void sameSettings(List<Member> members) {
        var first = members.get(0);
        for (Member other : members.subList(1, members.size())) {
            String both = label(first.rule()) + " and " + label(other.rule(), false) + " differ in ";
            if (!first.content().action().equals(other.content().action())) {
                refuse("ACTION_DIFFERS", other.rule().uuid(), both + "action.");
            }
            if (!first.content().log().equals(other.content().log())) {
                refuse("SETTING_DIFFERS", other.rule().uuid(), both + "track.");
            }
            if (!new HashSet<>(first.content().appliesTo()).equals(new HashSet<>(other.content().appliesTo()))) {
                refuse("SETTING_DIFFERS", other.rule().uuid(), both + "install-on.");
            }
        }
    }

    private List<MergePlan.OldRule> oldRules(List<Member> members) {
        return members.stream().map(Member::rule).map(rule -> new MergePlan.OldRule(rule.uuid(), EditCompiler.number(rule),
                rule.name(), rule.comment(), entries(rule.source()), entries(rule.destination()), entries(rule.service()),
                AFTER)).toList();
    }

    // ---- cells ----

    private static List<PolicySnapshot.Cell> cells(PolicySnapshot.Rule rule) {
        return List.of(rule.source(), rule.destination(), rule.service());
    }

    /** The objects of one cell of all these rules, each once; Any stands alone. */
    private PolicySnapshot.Cell together(List<PolicySnapshot.Rule> rules, int cell) {
        Set<String> refs = new LinkedHashSet<>();
        for (PolicySnapshot.Rule rule : rules) refs.addAll(cells(rule).get(cell).refs());
        var any = refs.stream().filter(this::any).findFirst();
        return new PolicySnapshot.Cell(any.map(List::of).orElseGet(() -> List.copyOf(refs)), false);
    }

    private boolean any(String reference) {
        var object = snapshot.objects().get(reference);
        return object != null && "any".equals(object.type());
    }

    private List<MergePlan.Entry> entries(PolicySnapshot.Cell cell) {
        return cell.refs().stream().map(reference -> {
            // The rules were compared, so every reference of their cells has a name.
            var object = snapshot.objects().get(reference);
            var key = objects.keyOfReference(reference);
            return any(reference) ? new MergePlan.Entry("Any", "any", null, objects.uidOfReference(reference))
                    : new MergePlan.Entry(object.name(), key == null ? object.type() : key.kind().type,
                            key == null ? null : key.value(), objects.uidOfReference(reference));
        }).toList();
    }

    // ---- the two proofs ----

    private EditPlan.Proof notWider(PolicySnapshot.Rule merged, List<PolicySnapshot.Rule> old) {
        var search = new Outside(merged, old);
        return switch (search.from(0)) {
            case INSIDE -> proof(Containment.State.INSIDE, null, "Everything the merged rule allows is allowed by one of the old rules.");
            case WIDER -> {
                List<String> words = search.found.stream().map(MergeCompiler::word).toList();
                yield proof(Containment.State.WIDER, words.get(0), words.size() == 1
                        ? "The merged rule's " + words.get(0) + " holds more than the old rules hold together."
                        : "The merged rule allows new combinations of " + String.join(" and ", words) + " that no old rule allows.");
            }
            case CANNOT_TELL -> {
                String cell = word(search.found.get(0));
                yield proof(Containment.State.CANNOT_TELL, cell, "The " + cell
                        + " of the rules holds an object whose content cannot be read, so it is not proven that nothing new is allowed.");
            }
        };
    }

    /** Looks for a connection the merged rule allows and no old rule does. */
    private final class Outside {
        private final PolicySnapshot.Rule merged;
        private final List<PolicySnapshot.Rule> old;
        /** Per cell the old rules that are taken to miss the connection there. */
        private final List<List<PolicySnapshot.Rule>> missing = List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
        private final Map<List<String>, Containment.State> asked = new HashMap<>();
        /** The cells of the first answer that is not INSIDE; those of a WIDER answer replace them. */
        private List<Containment.Part> found = List.of();

        Outside(PolicySnapshot.Rule merged, List<PolicySnapshot.Rule> old) {
            this.merged = merged;
            this.old = old;
        }

        Containment.State from(int next) {
            if (next == old.size()) return decided();
            var worst = Containment.State.INSIDE;
            for (int cell = 0; cell < CELLS.size(); cell++) {
                var here = missing.get(cell);
                here.add(old.get(next));
                // A cell that is already inside stays inside when more old rules are named for it.
                var state = ask(cell) == Containment.State.INSIDE ? Containment.State.INSIDE : from(next + 1);
                here.remove(here.size() - 1);
                if (state == Containment.State.WIDER) return state;
                if (state == Containment.State.CANNOT_TELL) worst = state;
            }
            return worst;
        }

        private Containment.State decided() {
            List<Containment.Part> named = new ArrayList<>(), open = new ArrayList<>();
            for (int cell = 0; cell < CELLS.size(); cell++) {
                if (missing.get(cell).isEmpty()) continue;
                named.add(CELLS.get(cell));
                if (ask(cell) == Containment.State.CANNOT_TELL) open.add(CELLS.get(cell));
            }
            if (open.isEmpty()) {
                found = named;
                return Containment.State.WIDER;
            }
            if (found.isEmpty()) found = open;
            return Containment.State.CANNOT_TELL;
        }

        private Containment.State ask(int cell) {
            List<String> key = new ArrayList<>(List.of(CELLS.get(cell).name()));
            missing.get(cell).forEach(rule -> key.add(rule.id()));
            var known = asked.get(key);
            if (known != null) return known;
            var state = containment.inside(CELLS.get(cell), cells(merged).get(cell), together(missing.get(cell), cell)).state();
            asked.put(key, state);
            return state;
        }
    }

    private EditPlan.Proof nothingLost(PolicySnapshot.Rule merged, RuleComparison.Content content, List<PolicySnapshot.Rule> old) {
        var whole = Containment.within(containment.old(merged, content));
        EditPlan.Proof open = null;
        for (PolicySnapshot.Rule rule : old) {
            var verdict = whole.prove(containment.standing(rule, merged));
            if (verdict.state() == Containment.State.INSIDE) continue;
            String cell = word(verdict.part());
            if (verdict.state() == Containment.State.WIDER) {
                return proof(Containment.State.WIDER, cell, label(rule) + " allows traffic that the merged rule does not: its "
                        + cell + " holds more.");
            }
            if (open == null) {
                open = proof(Containment.State.CANNOT_TELL, cell, "The " + cell + " of " + label(rule, false)
                        + " or of the merged rule cannot be read whole, so it is not proven that nothing is lost.");
            }
        }
        return open != null ? open
                : proof(Containment.State.INSIDE, null, "Everything the old rules allow is allowed by the merged rule.");
    }

    // ---- the place ----

    private MergePlan.Place place(List<Member> members, List<PolicySnapshot.Rule> layerRules) {
        var top = members.get(0).rule();
        List<PolicySnapshot.Rule> old = members.stream().map(Member::rule).toList();
        int last = position(layerRules, old.get(old.size() - 1));
        int between = 0;
        List<MergePlan.InTheWay> inTheWay = new ArrayList<>();
        for (int at = position(layerRules, top) + 1; at < last; at++) {
            var rule = layerRules.get(at);
            if (Boolean.FALSE.equals(rule.enabled()) || old.contains(rule)) continue;
            between++;
            var worst = Containment.Overlap.NONE;
            PolicySnapshot.Rule with = null;
            for (PolicySnapshot.Rule later : old) {
                if (position(layerRules, later) < at) continue;
                var overlap = containment.overlap(rule, later);
                if (overlap == Containment.Overlap.NONE || worst == overlap || worst == Containment.Overlap.SOME) continue;
                worst = overlap;
                with = later;
            }
            if (with == null) continue;
            if ("accept".equalsIgnoreCase(rule.action()) && !rule.extras().containsKey("inline-layer")) {
                var log = StoredRuleContent.of(snapshot, rule).map(RuleComparison.Content::log);
                if (!log.equals(java.util.Optional.of(members.get(0).content().log()))) {
                    warn("LOG_MAY_CHANGE", rule.uuid(), label(rule) + " stands between the old rules and logs in another way. Traffic it "
                            + "shares with " + label(with, false) + " would be logged by the merged rule.");
                }
                continue;
            }
            boolean sure = worst == Containment.Overlap.SOME;
            inTheWay.add(new MergePlan.InTheWay(rule.uuid(), EditCompiler.number(rule), rule.name(), rule.action(),
                    sure ? MergePlan.PlaceState.UNSAFE : MergePlan.PlaceState.CANNOT_TELL,
                    label(rule) + " (action " + rule.action() + ") stands between the old rules and "
                            + (sure ? "overlaps" : "may overlap") + " with " + label(with, false)
                            + ". The merged rule would be above it and would accept that traffic first."));
        }
        var state = inTheWay.stream().anyMatch(each -> each.state() == MergePlan.PlaceState.UNSAFE) ? MergePlan.PlaceState.UNSAFE
                : inTheWay.isEmpty() ? MergePlan.PlaceState.SAFE : MergePlan.PlaceState.CANNOT_TELL;
        return new MergePlan.Place(top.uuid(), EditCompiler.number(top), top.name(),
                PolicySnapshot.layerName(List.of(members.get(0).section())), state, between, inTheWay);
    }

    // ---- warnings ----

    private void warnings(String name, PolicySnapshot.Rule merged, List<PolicySnapshot.Rule> layerRules) {
        if (!snapshot.ruleComplete()) {
            warn("POLICY_NOT_COMPLETE", "policy", "A part of the stored policy could not be collected.");
        }
        warn("HISTORY_STAYS_WITH_OLD_RULES", "hits", "The merged rule starts with no hit count and no log history. "
                + "Those of the old rules stay with the old rules.");
        warn("ACTION_SETTINGS_NOT_COMPARED", "action-settings",
                "The action settings of the rules (such as a bandwidth limit) are not stored, so they are not compared.");
        if (layerRules.stream().anyMatch(rule -> name.equals(rule.name()))) {
            warn("RULE_NAME_IN_USE", name, "A rule with this name already stands in the policy.");
        }
        var unlisted = cells(merged).stream().flatMap(cell -> cell.refs().stream()).distinct()
                .filter(reference -> !any(reference) && objects.uidOfReference(reference) == null)
                .map(reference -> snapshot.objects().get(reference).name()).toList();
        if (!unlisted.isEmpty()) {
            warn("OBJECT_UID_NOT_STORED", "objects", "No stored object list holds these objects, so their UID is not known: "
                    + String.join(", ", unlisted) + ".");
        }
    }

    // ---- small ----

    private static int position(List<PolicySnapshot.Rule> rules, PolicySnapshot.Rule rule) {
        for (int i = 0; i < rules.size(); i++) if (rules.get(i) == rule) return i;
        throw new IllegalStateException("the rule is not in its own layer");
    }

    private static boolean is(EditPlan.Proof proof, Containment.State state) {
        return state.name().equals(proof.state());
    }

    private static EditPlan.Proof proof(Containment.State state, String cell, String reason) {
        return new EditPlan.Proof(state.name(), cell, reason, state.name());
    }

    private static String word(Containment.Part part) {
        return part.name().toLowerCase(Locale.ROOT);
    }

    private static String label(PolicySnapshot.Rule rule) {
        return label(rule, true);
    }

    private static String label(PolicySnapshot.Rule rule, boolean start) {
        return (start ? "Rule " : "rule ") + (rule.number() > 0 ? rule.number() : rule.name());
    }

    private void warn(String code, String subject, String text) {
        warnings.add(new EditPlan.Notice(code, subject, text));
    }

    private void refuse(String code, String subject, String text) {
        refusals.add(new EditPlan.Notice(code, subject, text));
    }
}
