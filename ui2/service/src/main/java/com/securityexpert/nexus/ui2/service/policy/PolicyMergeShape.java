package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import java.util.*;

/**
 * Policy Insights step S12 (POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md section 8, PO amendment 2026-12-09), Part R only:
 * the one shared builder of the shape of an I5 merge in a proposal. Screen, preview, stored proposal, CLI and POL-01 report
 * all read the map this class returns, so they cannot disagree. Pure: reads two stored rules, stores nothing, contacts nothing
 * and produces no command text; the steps are for a person to apply.
 *
 * <p>Fixed readings of section 8:
 * <ul>
 * <li><b>Eligibility (item 1).</b> Anything that is not identical, or not collected, beyond the one differing cell makes the
 * pair {@link #NOT_EVALUABLE} with one closed reason word ({@link #REASONS}); nothing is merged on a guess. Metadata extras
 * ({@link #METADATA_EXTRAS}: who changed a rule and when) are not settings.</li>
 * <li><b>Steps (item 2).</b> Add one new rule at the position of the top-most member, then disable (never delete) every member;
 * the rollback line follows.</li>
 * <li><b>Carried text (items 3, 4).</b> {@link #carried}: values in rule order joined by one space, empty values skipped, never
 * truncated and never otherwise altered. The description additionally lists the member rule identifiers verbatim (opaque).
 * Vendor length limits are UNKNOWN; the note says so.</li>
 * <li><b>Hit counters (item 5).</b> The new rule starts without usage history; the disabled members keep theirs.</li>
 * </ul>
 * Rule numbers and closed words only appear in {@code mergeSteps}; operator text appears only in the {@code carried*} fields.
 */
final class PolicyMergeShape {
    private PolicyMergeShape() {}

    static final String PROPOSED = "PROPOSED", NOT_EVALUABLE = "NOT_EVALUABLE";
    static final String RULE_NOT_IN_SNAPSHOT = "RULE_NOT_IN_SNAPSHOT", NOT_AN_I5_PAIR = "NOT_AN_I5_PAIR",
        MEMBER_NOT_ENABLED = "MEMBER_NOT_ENABLED", NEGATED_CELL = "NEGATED_CELL", OTHER_CELL_DIFFERS = "OTHER_CELL_DIFFERS",
        ACTION_DIFFERS = "ACTION_DIFFERS", SETTING_NOT_COLLECTED = "SETTING_NOT_COLLECTED", SETTING_DIFFERS = "SETTING_DIFFERS",
        CHAINED_MERGE = "CHAINED_MERGE", NARROW_ABOVE_WIDE = PolicyMerge.NARROW_ABOVE_WIDE;
    /** Every closed reason word a NOT_EVALUABLE shape can carry. */
    static final List<String> REASONS = List.of(RULE_NOT_IN_SNAPSHOT, NOT_AN_I5_PAIR, MEMBER_NOT_ENABLED, NEGATED_CELL,
        OTHER_CELL_DIFFERS, ACTION_DIFFERS, SETTING_NOT_COLLECTED, SETTING_DIFFERS, CHAINED_MERGE, NARROW_ABOVE_WIDE);
    static final Set<String> METADATA_EXTRAS = Set.of("last-modified", "last-modifier", "description");
    static final String LIMIT_NOTE = "Vendor field limit not established (UNKNOWN); the full value is shown and never truncated.";
    static final String DESCRIPTION_NOTE = "Member descriptions are not collected; the carried description holds the member rule identifiers only.";
    static final String PROFILE_NOTE = "Check Point profile references are not collected; copy them from the member rules.";
    static final String ID_PREFIX = "Merged from rules";

    /** Values joined by one space in the given order; null and blank values are skipped; no value is trimmed, cut or changed. */
    static String carried(List<String> values) {
        StringBuilder out = new StringBuilder();
        for (String value : values) {
            if (value == null || value.isBlank()) continue;
            if (out.length() > 0) out.append(' ');
            out.append(value);
        }
        return out.toString();
    }

    /**
     * The shape of the merge of {@code merged} into {@code surviving}. {@code sectionRules} is the rule list of the one section
     * both rules sit in (their order decides the top-most member), or null when they are not in one section or not found.
     */
    static Map<String, Object> of(String vendor, Rule surviving, Rule merged, List<Rule> sectionRules, String differingCell) {
        if (surviving == null || merged == null || sectionRules == null) return refused(RULE_NOT_IN_SNAPSHOT);
        int dim = differingCell == null ? -1 : PolicyMerge.CELLS.indexOf(differingCell);
        if (dim < 0 || surviving.id().equals(merged.id())) return refused(NOT_AN_I5_PAIR);
        int at = indexOf(sectionRules, surviving.id()), bt = indexOf(sectionRules, merged.id());
        if (at < 0 || bt < 0) return refused(NOT_AN_I5_PAIR);
        Rule top = at < bt ? surviving : merged, second = at < bt ? merged : surviving;
        if (!Boolean.TRUE.equals(top.enabled()) || !Boolean.TRUE.equals(second.enabled())) return refused(MEMBER_NOT_ENABLED);
        if (cells(top).get(dim).negated() || cells(second).get(dim).negated()) return refused(NEGATED_CELL);
        for (int i = 0; i < 4; i++) {
            if (i == dim) continue;
            var x = cells(top).get(i);
            var y = cells(second).get(i);
            if (x.negated() != y.negated() || !sorted(x.refs()).equals(sorted(y.refs()))) return refused(OTHER_CELL_DIFFERS);
        }
        String reason = settingsReason(vendor, top, second);
        if (reason != null) return refused(reason);

        Rule result = PolicyMerge.mergedRule(vendor, top, second, dim);
        List<Rule> members = List.of(top, second);
        String name = carried(members.stream().map(Rule::name).toList());
        String comment = carried(members.stream().map(Rule::comment).toList());
        boolean descriptions = members.stream().allMatch(r -> r.extras().containsKey("description"));
        List<String> descriptionParts = new ArrayList<>();
        if (descriptions) members.forEach(r -> descriptionParts.add(String.join(" ", r.extras().get("description"))));
        descriptionParts.add(ID_PREFIX + " " + String.join(" ", members.stream().map(Rule::id).toList()));
        String description = carried(descriptionParts);

        List<String> ids = members.stream().map(Rule::id).toList();
        List<String> steps = new ArrayList<>();
        steps.add("Add new rule at the position of rule #" + top.number() + " (top-most member), with its "
            + differingCell + " cell holding the union of the members' " + differingCell
            + " cells; every other cell and setting equals the members'.");
        for (Rule member : members) steps.add("Disable rule #" + member.number() + " (never delete).");
        steps.add("Rollback: re-enable rules #" + top.number() + " and #" + second.number() + ", then disable the new rule.");
        steps.add("New rule starts without usage history; see disabled members " + String.join(" ", ids));

        Map<String, Object> shape = new LinkedHashMap<>();
        shape.put("shapeStatus", PROPOSED);
        shape.put("shapeReason", null);
        shape.put("mergeSteps", List.copyOf(steps));
        shape.put("memberRuleIds", ids);
        shape.put("memberNumbers", members.stream().map(Rule::number).toList());
        shape.put("carriedName", name);
        shape.put("carriedComment", comment);
        shape.put("carriedDescription", description);
        shape.put("carriedNote", LIMIT_NOTE);
        shape.put("descriptionNote", descriptions ? null : DESCRIPTION_NOTE);
        shape.put("profileNote", "CP".equals(vendor) ? PROFILE_NOTE : null);
        List<Map<String, Object>> cells = new ArrayList<>();
        List<String> cellNames = PolicyMerge.CELLS;
        for (int i = 0; i < 4; i++) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("cellName", cellNames.get(i));
            row.put("refs", cells(result).get(i).refs());
            cells.add(row);
        }
        shape.put("mergeCells", cells);
        shape.put("action", result.action());
        shape.put("log", result.log());
        return Collections.unmodifiableMap(shape);
    }

    /** A pair the shape cannot propose, with the closed reason. */
    static Map<String, Object> refused(String reason) {
        Map<String, Object> shape = new LinkedHashMap<>();
        shape.put("shapeStatus", NOT_EVALUABLE);
        shape.put("shapeReason", reason);
        return Collections.unmodifiableMap(shape);
    }

    private static String settingsReason(String vendor, Rule a, Rule b) {
        if (!Objects.equals(a.action(), b.action())) return ACTION_DIFFERS;
        if (!PolicyEffectSignature.sameVerdict(a, b)) return a.action() == null || a.action().isBlank() || "UNKNOWN".equals(a.action())
            ? SETTING_NOT_COLLECTED : SETTING_DIFFERS;
        var x = PolicyEffectSignature.of(vendor, a);
        var y = PolicyEffectSignature.of(vendor, b);
        if (!x.log().known() || !y.log().known()) return SETTING_NOT_COLLECTED;
        if (!x.log().same(y.log())) return SETTING_DIFFERS;
        if ("PAN".equals(vendor)) {
            if (!x.profiles().known() || !y.profiles().known()) return SETTING_NOT_COLLECTED;
        }
        if (x.profiles().known() != y.profiles().known() || x.profiles().known() && !x.profiles().same(y.profiles())) return SETTING_DIFFERS;
        Map<String, List<String>> ea = settings(a), eb = settings(b);
        return ea.equals(eb) ? null : SETTING_DIFFERS;
    }

    private static Map<String, List<String>> settings(Rule rule) {
        Map<String, List<String>> out = new TreeMap<>();
        rule.extras().forEach((key, values) -> { if (!METADATA_EXTRAS.contains(key)) out.put(key, sorted(values)); });
        return out;
    }

    private static List<Cell> cells(Rule r) { return List.of(r.source(), r.destination(), r.service(), r.application()); }
    private static List<String> sorted(List<String> values) { var copy = new ArrayList<>(values); Collections.sort(copy); return copy; }
    private static int indexOf(List<Rule> rules, String id) {
        for (int i = 0; i < rules.size(); i++) if (rules.get(i).id().equals(id)) return i;
        return -1;
    }
}
