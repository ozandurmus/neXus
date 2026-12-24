package com.securityexpert.nexus.ui2.worker.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;
import java.util.*;

/**
 * Counts, per domain of one run, what the show-hits rulebase answer carried as hit dates: was a date sent and kept, not
 * sent, or sent and not readable. Counts and the opaque domain reference only; never a rule, date or other value.
 * Used by one thread (the serial collector or the parallel coordinator).
 */
final class CpHitDateShape {
    private static final class Dates {
        final Map<PolicyHitCounts.DateShape, Integer> first = new EnumMap<>(PolicyHitCounts.DateShape.class);
        final Map<PolicyHitCounts.DateShape, Integer> last = new EnumMap<>(PolicyHitCounts.DateShape.class);
        int rules;
        void add(JsonNode hits) {
            rules++;
            first.merge(PolicyHitCounts.readCpDate(hits.path("first-date")).shape(), 1, Integer::sum);
            last.merge(PolicyHitCounts.readCpDate(hits.path("last-date")).shape(), 1, Integer::sum);
        }
    }
    private static final class Domain {
        final Dates zero = new Dates(), hit = new Dates();
        int valueUnknown, hitsMissing, zeroLevelNotZero;
    }
    private final Map<String, Domain> domains = new LinkedHashMap<>();

    /** The pages of one layer that was read completely with show-hits. */
    void layer(String container, Collection<JsonNode> pages) {
        Domain domain = domains.computeIfAbsent(container, key -> new Domain());
        for (JsonNode page : pages) rules(domain, page.path("rulebase"), 0);
    }

    private static void rules(Domain domain, JsonNode nodes, int depth) {
        if (depth > 32) return;
        for (JsonNode rule : nodes) {
            if (rule.has("rulebase")) { rules(domain, rule.path("rulebase"), depth + 1); continue; }
            JsonNode hits = rule.path("hits");
            if (!hits.isObject()) { domain.hitsMissing++; continue; }
            Long value = PolicyHitCounts.counter(hits.path("value").asText(""));
            if (value == null) domain.valueUnknown++;
            else if (value == 0) {
                domain.zero.add(hits);
                if (!"zero".equals(hits.path("level").asText(""))) domain.zeroLevelNotZero++;
            } else domain.hit.add(hits);
        }
    }

    /** One line per domain that read hits; a run that read none writes nothing. */
    void record() {
        domains.forEach((container, domain) -> {
            String note = "[cp_policy_hit_date_shape] domain=" + container
                + " zero_rules=" + domain.zero.rules + " hit_rules=" + domain.hit.rules
                + " value_unknown=" + domain.valueUnknown + " hits_missing=" + domain.hitsMissing
                + " zero_level_not_zero=" + domain.zeroLevelNotZero
                + " zero_first_date=" + counts(domain.zero.first) + " zero_last_date=" + counts(domain.zero.last)
                + " hit_first_date=" + counts(domain.hit.first) + " hit_last_date=" + counts(domain.hit.last);
            JobTranscriptScope.add("job", "note", note);
            System.getLogger(CpHitDateShape.class.getName()).log(System.Logger.Level.INFO, note);
        });
        domains.clear();
    }

    private static String counts(Map<PolicyHitCounts.DateShape, Integer> counts) {
        return Arrays.stream(PolicyHitCounts.DateShape.values())
            .map(shape -> shape.name() + ":" + counts.getOrDefault(shape, 0))
            .collect(java.util.stream.Collectors.joining(","));
    }
}
