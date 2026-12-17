package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Sample;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The counter-sample evidence of the rules an insight names, for the Insights detail read (Policy Insights step S7; counter samples
 * contract sections 3, 5 and 8, FROZEN 2026-12-16). Per rule: the window in days, the number of samples, the closed markers seen,
 * the targets covered as a count, the evidence age and the sample grade. Stored samples only: no device is contacted, nothing is
 * written, and a sample is never an "unused" verdict (a missing sample is UNKNOWN).
 *
 * <p>Switches: {@code ui2.policy-insights.counter-samples.enabled} (default false: the answer is NOT_SAMPLING and no table is read)
 * and {@code ui2.policy-insights.counter-samples.retention-days} (default 120; samples older than it are ignored even before the
 * pruner removes them). An unreadable setting never switches sampling on. The evaluation time is a parameter of {@link #build}.
 *
 * <p>Response keys are closed words and numbers so the masked projection can pass them (see {@code PolicyPrivacy}); no rule key, target
 * reference, policy id or digest is ever put in the answer. Check Point words say "retention-period total", never "reset".
 */
@Component
public class PolicyInsightCounterSamples {
    private static final Logger LOG = LoggerFactory.getLogger(PolicyInsightCounterSamples.class);

    /** The answer states: sampling off, a vendor that has no samples, the tables unreadable, or read. */
    static final String NOT_SAMPLING = "NOT_SAMPLING", VENDOR_NOT_SAMPLED = "VENDOR_NOT_SAMPLED", UNAVAILABLE = "UNAVAILABLE", READ = "READ";
    static final List<String> STATES = List.of(NOT_SAMPLING, VENDOR_NOT_SAMPLED, UNAVAILABLE, READ);
    /** At most this many rules are listed; the rest are counted in {@code moreRules}. */
    static final int RULE_CAP = 20;
    /** The retention of the contract's ratified default (question 1). */
    public static final int DEFAULT_RETENTION_DAYS = 120;

    private final PolicyCounterSampleRepository repository;
    private final boolean enabled;
    private final int retentionDays;

    @Autowired
    public PolicyInsightCounterSamples(TransactionBoundary transactions,
            @Value("${ui2.policy-insights.counter-samples.enabled:false}") boolean enabled,
            @Value("${ui2.policy-insights.counter-samples.retention-days:120}") int retentionDays) {
        this(new PolicyCounterSampleRepository(transactions), enabled, retentionDays);
    }

    PolicyInsightCounterSamples(PolicyCounterSampleRepository repository, boolean enabled, int retentionDays) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.enabled = enabled;
        this.retentionDays = retentionDays >= 1 ? retentionDays : DEFAULT_RETENTION_DAYS;
    }

    /** The answer when no sample reader is wired (unit tests without a database) or sampling is off: nothing is claimed. */
    static Map<String, Object> notSampling(int retentionDays) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sampleState", NOT_SAMPLING);
        out.put("retentionDays", retentionDays);
        out.put("rules", List.of());
        out.put("moreRules", 0);
        return out;
    }

    Map<String, Object> build(PolicySnapshot snapshot, List<PolicyInsights.RuleRef> refs, Instant now) {
        if (!enabled) return notSampling(retentionDays);
        if (snapshot == null || snapshot.metadata() == null || snapshot.metadata().id() == null || snapshot.metadata().id().isBlank())
            return unavailable();
        if (!"CP".equals(snapshot.metadata().vendor())) {
            Map<String, Object> out = notSampling(retentionDays);
            out.put("sampleState", VENDOR_NOT_SAMPLED);
            return out;
        }
        String policyId = snapshot.metadata().id();
        Instant notBefore = now.minus(Duration.ofDays(retentionDays));

        // The history key of each rule id, only where the key and the id are each unique in the snapshot (the identity of the rule
        // history); anything else is ID_NOT_COMPARABLE, never a guess.
        Set<String> wanted = new LinkedHashSet<>();
        for (var ref : refs) wanted.add(ref.ruleId());
        List<String> ids = new ArrayList<>(wanted);
        List<String> listed = ids.subList(0, Math.min(RULE_CAP, ids.size()));
        Map<String, Integer> keyOccurrences = new HashMap<>(), idOccurrences = new HashMap<>();
        Map<String, String> keyById = new HashMap<>();
        for (var section : snapshot.sections()) {
            for (var rule : section.rules()) {
                String key = PolicyDisabledRuleFacts.historyRuleKey(section, rule);
                keyOccurrences.merge(key, 1, Integer::sum);
                if (rule.id() != null) { idOccurrences.merge(rule.id(), 1, Integer::sum); keyById.put(rule.id(), key); }
            }
        }
        Map<String, String> digestById = new LinkedHashMap<>();
        for (String id : listed) {
            String key = keyById.get(id);
            if (key != null && !id.isEmpty() && keyOccurrences.getOrDefault(key, 0) == 1 && idOccurrences.getOrDefault(id, 0) == 1)
                digestById.put(id, digest(key));
        }

        List<Header> headers;
        Map<String, List<Sample>> samples;
        try {
            headers = repository.headers(policyId, notBefore);
            samples = digestById.isEmpty() ? Map.of() : repository.samples(policyId, new ArrayList<>(digestById.values()), notBefore);
        } catch (RuntimeException unreadable) {
            LOG.warn("Counter samples could not be read for the insight detail; the answer stays UNAVAILABLE ({})", unreadable.getClass().getSimpleName());
            return unavailable();
        }
        List<Header> sampled = headers.stream().filter(h -> "SAMPLED".equals(h.outcome())).toList();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sampleState", READ);
        out.put("retentionDays", retentionDays);
        out.put("maxGapHours", PolicyCounterSampleWindows.MAX_GAP.toHours());
        out.put("counterQuantity", PolicyCounterSampleWindows.RETENTION_PERIOD_TOTAL);
        out.put("counterWording", PolicyCounterSampleWindows.CP_WORDING);
        out.put("collections", collections(headers, sampled, now));
        List<Map<String, Object>> rules = new ArrayList<>();
        for (String id : listed) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("ruleId", id);
            String digest = digestById.get(id);
            if (digest == null) {
                entry.put("ruleSampleState", PolicyInsightChangeTrace.ID_NOT_COMPARABLE);
                entry.put("sampleGrade", PolicyCounterSampleWindows.UNKNOWN);
                rules.add(entry);
                continue;
            }
            var window = PolicyCounterSampleWindows.window(sampled, samples.getOrDefault(digest, List.of()), PolicyCounterSampleWindows.MAX_GAP);
            entry.put("ruleSampleState", window.state());
            entry.put("sampleCount", window.sampleCount());
            if (window.sampled()) {
                entry.put("windowSeconds", window.windowSeconds());
                entry.put("windowDays", Math.round(window.windowSeconds() / 864.0) / 100.0);
                entry.put("windowStartAt", window.windowStart().toString());
            }
            if (window.newest() != null) {
                entry.put("newestEvidenceAt", window.newest().toString());
                entry.put("evidenceAgeSeconds", Math.max(0, Duration.between(window.newest(), now).getSeconds()));
            }
            entry.put("targetsCovered", window.targetsCovered());
            entry.put("windowBreakCount", window.windowBreakCount());
            List<Map<String, Object>> markers = new ArrayList<>();
            window.markers().forEach((marker, count) -> { if (count > 0) markers.add(Map.of("sampleMarker", marker, "count", count)); });
            entry.put("sampleMarkers", markers);
            entry.put("sampleGrade", PolicyCounterSampleWindows.grade(snapshot.metadata().vendor(), window, 0, window.targetsCovered() > 0, false, false));
            rules.add(entry);
        }
        out.put("rules", rules);
        out.put("moreRules", ids.size() - listed.size());
        return out;
    }

    /** Collection headers inside retention, counted: how many sampled, how many not (by closed reason), and the evidence age of the newest sampled one. */
    private static Map<String, Object> collections(List<Header> headers, List<Header> sampled, Instant now) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sampled", sampled.size());
        Map<String, Integer> reasons = new TreeMap<>();
        int notSampled = 0;
        for (Header h : headers) if ("NOT_SAMPLED".equals(h.outcome())) { notSampled++; if (h.reason() != null) reasons.merge(h.reason(), 1, Integer::sum); }
        out.put("notSampled", notSampled);
        List<Map<String, Object>> byReason = new ArrayList<>();
        reasons.forEach((reason, count) -> byReason.add(Map.of("sampleReason", reason, "count", count)));
        out.put("notSampledReasons", byReason);
        Instant newest = null;
        for (Header h : sampled) if (h.evidenceAt() != null && (newest == null || h.evidenceAt().isAfter(newest))) newest = h.evidenceAt();
        if (newest != null) {
            out.put("newestEvidenceAt", newest.toString());
            out.put("evidenceAgeSeconds", Math.max(0, Duration.between(newest, now).getSeconds()));
        }
        return out;
    }

    private Map<String, Object> unavailable() {
        Map<String, Object> out = notSampling(retentionDays);
        out.put("sampleState", UNAVAILABLE);
        return out;
    }

    /** SHA-256 of the UTF-8 bytes of the history rule key, lower-case hex: the stored {@code rule_key} of a sample. */
    static String digest(String ruleKey) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(ruleKey.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
