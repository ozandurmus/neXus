package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/** A whole layer put together from its pages, and the place of a rule in it. */
public final class CpRulebase {

    /**
     * Where a rule stands. {@code aboveUid} and {@code belowUid} are the nearest rules that stay (not {@code null} only when
     * there is one). {@code restore} is where to create it again; {@code keepsSection} is false when only a neighbour of
     * another section is left, so the new rule may land in that section.
     */
    public record Place(int number, String sectionUid, String sectionName, String aboveUid, String belowUid,
            Optional<CpPosition> restore, boolean keepsSection) {
    }

    private final List<CpRulebasePage.Row> rules;

    private CpRulebase(List<CpRulebasePage.Row> rules) {
        this.rules = rules;
    }

    /**
     * Empty unless the pages are every page of one layer, in order and without a gap, with one total and no rule twice (the
     * layer changed while it was read, or a page is missing).
     */
    public static Optional<CpRulebase> of(List<CpRulebasePage> pages) {
        if (pages.isEmpty()) {
            return Optional.empty();
        }
        CpRulebasePage first = pages.get(0);
        List<CpRulebasePage.Row> all = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (CpRulebasePage page : pages) {
            if (!page.layerUid().equals(first.layerUid()) || page.total() != first.total() || page.offset() != all.size()) {
                return Optional.empty();
            }
            for (CpRulebasePage.Row row : page.rules()) {
                if (!seen.add(row.uid())) {
                    return Optional.empty();
                }
                all.add(row);
            }
        }
        return all.size() == first.total() ? Optional.of(new CpRulebase(List.copyOf(all))) : Optional.empty();
    }

    public List<CpRulebasePage.Row> rules() {
        return rules;
    }

    /** {@code leaving} are the rules this job takes away; they are never used as a neighbour. */
    public Optional<Place> place(String ruleUid, Set<String> leaving) {
        for (int i = 0; i < rules.size(); i++) {
            CpRulebasePage.Row row = rules.get(i);
            if (!row.uid().equals(ruleUid)) {
                continue;
            }
            CpRulebasePage.Row above = null;
            for (int k = i - 1; k >= 0 && above == null; k--) {
                above = leaving.contains(rules.get(k).uid()) ? null : rules.get(k);
            }
            CpRulebasePage.Row below = null;
            for (int k = i + 1; k < rules.size() && below == null; k++) {
                below = leaving.contains(rules.get(k).uid()) ? null : rules.get(k);
            }
            boolean aboveHere = above != null && Objects.equals(above.sectionUid(), row.sectionUid());
            boolean belowHere = below != null && Objects.equals(below.sectionUid(), row.sectionUid());
            Optional<CpPosition> restore;
            if (aboveHere || (!belowHere && above != null)) {
                restore = Optional.of(CpPosition.below(above.uid()));
            } else if (below != null) {
                restore = Optional.of(CpPosition.above(below.uid()));
            } else {
                restore = Optional.empty();
            }
            return Optional.of(new Place(row.number(), row.sectionUid(), row.sectionName(),
                    above == null ? null : above.uid(), below == null ? null : below.uid(), restore,
                    aboveHere || belowHere));
        }
        return Optional.empty();
    }
}
