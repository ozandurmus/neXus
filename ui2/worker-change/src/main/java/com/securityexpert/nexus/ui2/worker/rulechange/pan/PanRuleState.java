package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;

/**
 * What a rule has to look like after a change, and what a rulebase has to look like around it ({@code
 * RULE_CHANGE_JOBS_CONTRACT} 6.1, steps 5 and 7). Pure comparison of what was read with what was stored.
 */
final class PanRuleState {

    /** Panorama's longest rule description; a longer one is left as it was. */
    static final int DESCRIPTION_LIMIT = 1024;

    private static final Set<String> STATE_FIELDS = Set.of("disabled", "description");

    private PanRuleState() {
    }

    static Optional<PanRule> find(List<PanRule> rules, String name) {
        return rules.stream().filter(rule -> rule.name().equals(name)).findFirst();
    }

    static Optional<String> text(PanRule rule, String field) {
        return PanXml.child(PanXml.parse(rule.xml()), field).map(Element::getTextContent);
    }

    static boolean disabled(PanRule rule) {
        return text(rule, "disabled").map("yes"::equals).orElse(false);
    }

    /** The old description with the job's text added, or empty when there is none to add or it does not fit. */
    static Optional<String> newDescription(Optional<String> jobText, String old) {
        return jobText.map(text -> old == null || old.isEmpty() ? text : old + " " + text)
                .filter(text -> text.length() <= DESCRIPTION_LIMIT);
    }

    static RuleCopies.Seen seen(PanRule rule) {
        try {
            return new RuleCopies.Seen(rule.uuid(), rule.name(), HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(rule.xml().getBytes(StandardCharsets.UTF_8))));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static List<RuleCopies.Seen> seen(List<PanRule> rules) {
        return rules.stream().map(PanRuleState::seen).toList();
    }

    private static Map<String, String> fields(PanRule rule) {
        Map<String, String> fields = new LinkedHashMap<>();
        for (Element child : PanXml.children(PanXml.parse(rule.xml()))) {
            fields.merge(child.getTagName(), PanXml.canonical(child), String::concat);
        }
        return fields;
    }

    /** Whether the forward change, or with {@code takeBack} its reversal, takes the rule out of the rulebase. */
    static boolean removes(ApprovedJobs.Action action, boolean takeBack) {
        return action == (takeBack ? ApprovedJobs.Action.CREATE : ApprovedJobs.Action.DELETE);
    }

    static boolean adds(ApprovedJobs.Action action, boolean takeBack) {
        return action == (takeBack ? ApprovedJobs.Action.DELETE : ApprovedJobs.Action.CREATE);
    }

    /**
     * Whether {@code now} is the wanted state of one rule.
     *
     * @param copy       the copy of the batch: the rule as it was before the change (for a create, the stored rule)
     * @param wantedText the description an enable or disable leaves, {@code null} when the rule then has none
     */
    static boolean done(ApprovedJobs.Action action, boolean takeBack, Optional<PanRule> now, RuleCopies.RuleCopy copy,
            String wantedText) {
        if (removes(action, takeBack)) {
            return now.isEmpty();
        }
        if (now.isEmpty()) {
            return false;
        }
        PanRule rule = now.get();
        PanRule original = PanRule.fromStoredCopy(copy.content(), copy.order());
        if (takeBack) {
            // "disabled no" and no "disabled" say the same, and a set cannot take the element out again.
            Map<String, String> was = fields(original);
            Map<String, String> is = fields(rule);
            if (!disabled(original)) {
                was.remove("disabled");
            }
            if (!disabled(rule)) {
                is.remove("disabled");
            }
            return was.equals(is) && (action == ApprovedJobs.Action.DELETE || rule.uuid().equals(copy.ruleUid()));
        }
        if (action == ApprovedJobs.Action.CREATE) {
            return rule.contentDigest().equals(original.contentDigest());
        }
        Map<String, String> was = fields(original);
        Map<String, String> is = fields(rule);
        was.keySet().removeAll(STATE_FIELDS);
        is.keySet().removeAll(STATE_FIELDS);
        return rule.uuid().equals(copy.ruleUid()) && was.equals(is)
                && disabled(rule) == (action == ApprovedJobs.Action.DISABLE)
                && text(rule, "description").filter(d -> !d.isEmpty()).equals(
                        Optional.ofNullable(wantedText).filter(d -> !d.isEmpty()));
    }

    /**
     * Whether everything the run did not write is byte equal and in the same order as before, and every added rule stands
     * between the neighbours its copy names.
     *
     * @param changed names of the rules of this rulebase the run changed, took out or put in
     */
    static boolean restUnchanged(ApprovedJobs.Action action, boolean takeBack, List<PanRule> now,
            List<RuleCopies.Seen> before, List<RuleCopies.RuleCopy> changed) {
        Set<String> names = changed.stream().map(RuleCopies.RuleCopy::ruleName).collect(Collectors.toSet());
        List<RuleCopies.Seen> others = before.stream().filter(seen -> !names.contains(seen.name())).toList();
        if (!others.equals(seen(now.stream().filter(rule -> !names.contains(rule.name())).toList()))) {
            return false;
        }
        List<String> order = new ArrayList<>(now.stream().map(PanRule::name).toList());
        List<String> was = new ArrayList<>(before.stream().map(RuleCopies.Seen::name).toList());
        if (takeBack) {
            return was.equals(order);
        }
        if (removes(action, false)) {
            was.removeAll(names);
        }
        if (!adds(action, false)) {
            return was.equals(order);
        }
        order.removeAll(names);
        return was.equals(order) && changed.stream().allMatch(copy -> between(now, copy));
    }

    /** How one rulebase differs from an earlier one, by rule name. A rule that changed and moved counts as changed. */
    record Differences(int changed, int added, int removed, int moved) {
        int total() {
            return changed + added + removed + moved;
        }

        Differences plus(Differences other) {
            return new Differences(changed + other.changed, added + other.added, removed + other.removed,
                    moved + other.moved);
        }
    }

    static Differences differences(List<RuleCopies.Seen> from, List<RuleCopies.Seen> to) {
        Map<String, RuleCopies.Seen> was = byName(from);
        Map<String, RuleCopies.Seen> is = byName(to);
        // Only rules that are the same in both say what moved.
        Set<String> unmoved = new HashSet<>(commonOrder(
                from.stream().filter(rule -> rule.equals(is.get(rule.name()))).toList(), to));
        int changed = 0;
        int added = 0;
        int moved = 0;
        for (RuleCopies.Seen rule : to) {
            RuleCopies.Seen old = was.get(rule.name());
            if (old == null) {
                added++;
            } else if (!old.equals(rule)) {
                changed++;
            } else if (!unmoved.contains(rule.name())) {
                moved++;
            }
        }
        int removed = (int) from.stream().filter(rule -> !is.containsKey(rule.name())).count();
        return new Differences(changed, added, removed, moved);
    }

    /**
     * The proof of the running rulebase after the commit, when others may have work that was not committed before the job
     * ({@code PO_DECISION_RECORD_2026_12_29_PAN_PENDING_WORK_DOES_NOT_STOP}). The changed rules themselves are asked rule by
     * rule with {@link #done}. Everything else has to be explained by the running or by the candidate rulebase as they were
     * before the job's first write: each rule's text is the one of either, a rule both held is still there, and each rule
     * stands where either had it. A part of the earlier work may go along with the commit; nothing else may differ. A rule
     * the job created is in neither, so it has to stand next to the neighbour the proven candidate shows.
     *
     * @param candidate the candidate after the writes
     * @return how many other rules differ from the running rulebase before the job, that is, went along with the commit;
     *         empty when something differs that neither earlier view explains
     */
    static Optional<Integer> runningRest(ApprovedJobs.Action action, List<PanRule> now, RuleCopies.Baseline baseline,
            List<PanRule> candidate, List<RuleCopies.RuleCopy> written) {
        Set<String> ours = written.stream().map(RuleCopies.RuleCopy::ruleName).collect(Collectors.toSet());
        Set<String> gone = removes(action, false) ? ours : Set.of();
        Set<String> created = adds(action, false) ? ours : Set.of();
        List<RuleCopies.Seen> running = without(baseline.running(), gone);
        List<RuleCopies.Seen> approved = without(baseline.candidate(), gone);
        List<RuleCopies.Seen> is = seen(now);

        Map<String, RuleCopies.Seen> was = byName(running);
        Map<String, RuleCopies.Seen> pending = byName(approved);
        Map<String, RuleCopies.Seen> present = byName(is);
        if (present.size() != is.size()
                || was.keySet().stream().anyMatch(name -> pending.containsKey(name) && !present.containsKey(name))) {
            return Optional.empty();
        }
        for (RuleCopies.Seen rule : is) {
            if (!ours.contains(rule.name()) && !rule.equals(was.get(rule.name()))
                    && !rule.equals(pending.get(rule.name()))) {
                return Optional.empty();
            }
        }
        if (!created.isEmpty() && !besideNeighbours(names(seen(candidate)), names(is), created)) {
            return Optional.empty();
        }
        if (!placed(without(running, created), without(approved, created), names(without(is, created)))) {
            return Optional.empty();
        }
        return Optional.of(differences(without(running, ours), without(is, ours)).total());
    }

    /** Whether each rule of {@code is} stands where one of the two earlier views had it. */
    private static boolean placed(List<RuleCopies.Seen> running, List<RuleCopies.Seen> approved, List<String> is) {
        // The anchors are the rules that no pending work moved; every other rule stands in a gap between two of them.
        List<String> anchors = commonOrder(running, approved);
        Set<String> anchored = new HashSet<>(anchors);
        if (!is.stream().filter(anchored::contains).toList().equals(anchors)) {
            return false;
        }
        List<Places> earlier = List.of(Places.of(names(running), anchored), Places.of(names(approved), anchored));
        Places here = Places.of(is, anchored);
        Map<Integer, List<String>> gaps = new LinkedHashMap<>();
        for (String name : is) {
            if (anchored.contains(name)) {
                continue;
            }
            int gap = here.gap().get(name);
            if (earlier.stream().noneMatch(view -> view.in(name, gap))) {
                return false;
            }
            gaps.computeIfAbsent(gap, ignored -> new ArrayList<>()).add(name);
        }
        for (List<String> gap : gaps.values()) {
            for (int first = 0; first < gap.size(); first++) {
                for (int second = first + 1; second < gap.size(); second++) {
                    String above = gap.get(first);
                    String below = gap.get(second);
                    if (earlier.stream().anyMatch(view -> view.holds(above, below))
                            && earlier.stream().noneMatch(view -> view.ordered(above, below))) {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    /**
     * A created rule was moved next to one rule, so in {@code is} the nearest rule above it or the nearest below it is the
     * one of the candidate, counted over the rules that are there. The created rules keep their order.
     */
    private static boolean besideNeighbours(List<String> candidate, List<String> is, Set<String> created) {
        Set<String> there = new HashSet<>(is);
        List<String> proven = candidate.stream().filter(there::contains).toList();
        if (!is.stream().filter(created::contains).toList()
                .equals(proven.stream().filter(created::contains).toList())) {
            return false;
        }
        Map<String, String> above = nearest(proven, created);
        Map<String, String> below = nearest(proven.reversed(), created);
        Map<String, String> aboveNow = nearest(is, created);
        Map<String, String> belowNow = nearest(is.reversed(), created);
        return is.stream().filter(created::contains)
                .allMatch(name -> Objects.equals(above.get(name), aboveNow.get(name))
                        || Objects.equals(below.get(name), belowNow.get(name)));
    }

    /** For each created rule, the last rule before it that the job did not create; no entry when there is none. */
    private static Map<String, String> nearest(List<String> order, Set<String> created) {
        Map<String, String> nearest = new HashMap<>();
        String last = null;
        for (String name : order) {
            if (!created.contains(name)) {
                last = name;
            } else if (last != null) {
                nearest.put(name, last);
            }
        }
        return nearest;
    }

    /** Where each rule of one view stands: its index, and how many anchors are above it. */
    private record Places(Map<String, Integer> index, Map<String, Integer> gap) {
        static Places of(List<String> order, Set<String> anchored) {
            Map<String, Integer> index = new HashMap<>();
            Map<String, Integer> gap = new HashMap<>();
            int above = 0;
            for (String name : order) {
                index.put(name, index.size());
                gap.put(name, above);
                if (anchored.contains(name)) {
                    above++;
                }
            }
            return new Places(index, gap);
        }

        boolean in(String name, int at) {
            return Integer.valueOf(at).equals(gap.get(name));
        }

        boolean holds(String first, String second) {
            return index.containsKey(first) && index.containsKey(second);
        }

        boolean ordered(String first, String second) {
            return holds(first, second) && index.get(first) < index.get(second);
        }
    }

    /** The longest run of names that both views hold in the same order (names are unique in a rulebase). */
    private static List<String> commonOrder(List<RuleCopies.Seen> from, List<RuleCopies.Seen> to) {
        Map<String, Integer> at = new HashMap<>();
        for (RuleCopies.Seen rule : to) {
            at.put(rule.name(), at.size());
        }
        List<String> common = names(from).stream().filter(at::containsKey).toList();
        // The longest increasing run of the places in "to".
        int[] ends = new int[common.size()];
        int[] previous = new int[common.size()];
        int length = 0;
        for (int i = 0; i < common.size(); i++) {
            int place = at.get(common.get(i));
            int low = 0;
            int high = length;
            while (low < high) {
                int middle = (low + high) >>> 1;
                if (at.get(common.get(ends[middle])) < place) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            previous[i] = low == 0 ? -1 : ends[low - 1];
            ends[low] = i;
            if (low == length) {
                length++;
            }
        }
        String[] run = new String[length];
        for (int i = length == 0 ? -1 : ends[length - 1], left = length; i >= 0; i = previous[i]) {
            run[--left] = common.get(i);
        }
        return List.of(run);
    }

    private static List<String> names(List<RuleCopies.Seen> rules) {
        return rules.stream().map(RuleCopies.Seen::name).toList();
    }

    private static Map<String, RuleCopies.Seen> byName(List<RuleCopies.Seen> rules) {
        Map<String, RuleCopies.Seen> byName = new HashMap<>();
        rules.forEach(rule -> byName.put(rule.name(), rule));
        return byName;
    }

    private static List<RuleCopies.Seen> without(List<RuleCopies.Seen> rules, Set<String> names) {
        return rules.stream().filter(rule -> !names.contains(rule.name())).toList();
    }

    /** Whether the rule stands between the staying neighbours its copy names. */
    static boolean between(List<PanRule> now, RuleCopies.RuleCopy copy) {
        List<String> order = now.stream().map(PanRule::name).toList();
        int at = order.indexOf(copy.ruleName());
        int above = copy.staysAbove() == null ? -1 : order.indexOf(copy.staysAbove());
        int below = copy.staysBelow() == null ? -1 : order.indexOf(copy.staysBelow());
        return at >= 0 && (above < 0 || above < at) && (below < 0 || at < below);
    }
}
