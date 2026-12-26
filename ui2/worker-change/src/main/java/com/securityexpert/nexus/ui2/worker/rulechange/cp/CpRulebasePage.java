package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.List;

/**
 * One page of {@code show-access-rulebase}. The rules are in the order of the layer; each knows its section. {@code to} is
 * the offset of the next page; the layer is read when it reaches {@code total}.
 */
public record CpRulebasePage(String layerUid, int offset, int to, int total, List<Row> rules) {

    /** {@code sectionUid} and {@code sectionName} are {@code null} for a rule outside every section. */
    public record Row(int number, String uid, boolean enabled, String inlineLayerUid, String sectionUid,
            String sectionName) {
    }

    public CpRulebasePage {
        rules = List.copyOf(rules);
    }

    public boolean last() {
        return to >= total;
    }

    @Override
    public String toString() {
        return "CpRulebasePage[offset=" + offset + ", to=" + to + ", total=" + total + "]";
    }
}
