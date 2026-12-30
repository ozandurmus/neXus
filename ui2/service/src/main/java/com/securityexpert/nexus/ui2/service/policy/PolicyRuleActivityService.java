package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleActivityRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** The "Rule activity" list: the rules found by comment text or UID, and their use since the last install. */
@Service
public class PolicyRuleActivityService {

    static final int LIMIT = 5_000;
    /** A rule whose comment says it was narrowed is listed only when asked by its UID; the others are only counted. */
    static final String EXCLUDED_WORD = "daraltilmis";
    static final String TYPED_WARNING = "Typed in by hand; not read from a firewall.";

    static final String USED = "USED";
    static final String NO_HIT_SEEN = "NO_HIT_SEEN";
    static final String UNKNOWN = "UNKNOWN";

    record Usage(String usage, String reason) {
    }

    /** What a rule's counter says: {@code readAt} is the age of the reading, {@code gap} why a count is missing. */
    private record Counters(Long hits, String lastHit, String counterState, Instant readAt, String gap) {
    }

    private static final Counters NOT_WIDENED = new Counters(null, null, null, null,
            "The hit counters of every firewall that runs this rule could not be read.");

    private final Function<String, PolicyRuleActivityRepository.Found> rules;
    private final PolicyLastInstall installs;
    private final Function<String, Optional<PolicySnapshot>> policies;

    @Autowired
    public PolicyRuleActivityService(TransactionBoundary transactions, PolicyLastInstall installs,
            PolicyQueryService policies) {
        var repository = new PolicyRuleActivityRepository(transactions);
        this.rules = text -> repository.search(text, EXCLUDED_WORD, LIMIT);
        this.installs = installs;
        this.policies = policies::find;
    }

    PolicyRuleActivityService(Function<String, PolicyRuleActivityRepository.Found> rules, PolicyLastInstall installs,
            Function<String, Optional<PolicySnapshot>> policies) {
        this.rules = rules;
        this.installs = installs;
        this.policies = policies;
    }

    /**
     * {@code typed}: the install times a person typed, by policy. For each policy the later of the known and the typed
     * time counts, here only; a policy that is not in the result is ignored.
     */
    public Map<String, Object> search(String text, Map<String, Instant> typed) {
        var found = rules.apply(text);
        var installed = installs.of(found.policies().stream().map(PolicyRuleActivityRepository.Policy::policyId)
                .collect(Collectors.toSet()));
        Map<String, String> collected = new LinkedHashMap<>();
        Map<String, Map<String, Counters>> widened = new HashMap<>();
        Map<String, Instant> counting = new HashMap<>();
        List<Map<String, Object>> listedPolicies = new ArrayList<>();
        for (var policy : found.policies()) {
            collected.put(policy.policyId(), policy.collectedAt());
            // A Palo Alto rule also runs on the firewalls of the child device groups; the stored counters leave them out.
            if ("PAN".equals(policy.vendor())) widened.put(policy.policyId(), widened(policy.policyId()));
            var install = installed.get(policy.policyId());
            Instant known = install.lastInstall(), entered = typed.get(policy.policyId());
            boolean byHand = entered != null && (known == null || entered.isAfter(known));
            Instant counts = byHand ? entered : known;
            counting.put(policy.policyId(), counts);
            Map<String, Object> installBody = new LinkedHashMap<>();
            installBody.put("lastInstall", counts == null ? null : counts.toString());
            installBody.put("readInstall", known == null ? null : known.toString());
            installBody.put("typed", byHand);
            installBody.put("basis", byHand ? null : install.basis());
            installBody.put("crossChecked", !byHand && install.crossChecked());
            installBody.put("warning", byHand ? TYPED_WARNING : install.warning());
            installBody.put("gateways", install.gateways());
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("policyId", policy.policyId());
            body.put("name", policy.name());
            body.put("vendor", policy.vendor());
            body.put("containerName", policy.containerName());
            body.put("collectedAt", policy.collectedAt());
            body.put("install", installBody);
            listedPolicies.add(body);
        }
        List<Map<String, Object>> listed = new ArrayList<>();
        for (var rule : found.rules()) {
            var pan = widened.get(rule.policyId());
            var counters = pan != null ? pan.getOrDefault(key(rule.ruleId(), rule.uid()), NOT_WIDENED)
                    : new Counters(rule.hits(), rule.lastHit(), rule.counterState(),
                            instant(collected.get(rule.policyId())), null);
            var lastInstall = counting.get(rule.policyId());
            var usage = usage(lastInstall, counters.hits(), counters.lastHit(), counters.counterState(), counters.readAt());
            if (lastInstall != null && counters.hits() == null && counters.gap() != null
                    && UNKNOWN.equals(usage.usage())) {
                usage = new Usage(UNKNOWN, counters.gap());
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("policyId", rule.policyId());
            body.put("ruleId", rule.ruleId());
            body.put("uid", rule.uid());
            body.put("number", rule.number());
            body.put("name", rule.name());
            body.put("section", rule.section());
            body.put("action", rule.action());
            body.put("enabled", rule.enabled());
            body.put("comment", rule.comment());
            body.put("hits", counters.hits());
            body.put("lastHit", counters.lastHit());
            body.put("usage", usage.usage());
            body.put("usageReason", usage.reason());
            listed.add(body);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("text", text);
        body.put("excluded", found.excluded());
        body.put("capped", found.total() > found.rules().size());
        body.put("total", found.total());
        body.put("policies", listedPolicies);
        body.put("rules", listed);
        return body;
    }

    /**
     * The counters of one Palo Alto policy as the rule viewer judges them, over every firewall that runs each rule. A
     * read that fails or finds no policy gives no counters, so every rule of the policy stays UNKNOWN.
     */
    private Map<String, Counters> widened(String policyId) {
        try {
            var snapshot = policies.apply(policyId);
            if (snapshot.isEmpty()) return Map.of();
            Map<String, Counters> counters = new HashMap<>();
            for (var section : snapshot.get().sections()) {
                for (var rule : section.rules()) {
                    var counts = rule.hitCounts();
                    var gaps = PanDescendantHits.gaps(counts);
                    var read = counts == null ? new Counters(null, null, null, null, null)
                            : new Counters(counts.hits(), counts.lastHit(), counts.counterState(),
                                    instant(counts.collectedAt()),
                                    PolicySnapshot.HitCounts.NOT_ON_FIREWALL.equals(counts.counterState())
                                            || gaps.isEmpty() ? null : gaps.get(0));
                    // Two rules under one key cannot be told apart.
                    counters.merge(key(rule.id(), rule.uuid()), read, (first, second) -> NOT_WIDENED);
                }
            }
            return counters;
        } catch (RuntimeException unreadable) {
            System.getLogger(PolicyRuleActivityService.class.getName()).log(System.Logger.Level.WARNING,
                    "RULE_ACTIVITY_COUNTERS_UNAVAILABLE " + unreadable.getClass().getSimpleName());
            return Map.of();
        }
    }

    private static String key(String ruleId, String uuid) {
        return ruleId + "\n" + uuid;
    }

    /** A missing counter is never "not used". */
    static Usage usage(Instant lastInstall, Long hits, String lastHit, String counterState, Instant collectedAt) {
        if (lastInstall == null) return new Usage(UNKNOWN, "The last install time of this policy is not known.");
        Instant hit = instant(lastHit);
        if (hit != null && !hit.isBefore(lastInstall)) return new Usage(USED, null);
        if (PolicySnapshot.HitCounts.NOT_ON_FIREWALL.equals(counterState)) {
            return new Usage(UNKNOWN, "No firewall lists this rule yet.");
        }
        if (hits == null) return new Usage(UNKNOWN, "No hit counter was read for this rule.");
        if (hits > 0 && hit == null) return new Usage(UNKNOWN, "The rule has hits, but the time of the last one is not known.");
        if (collectedAt == null || !collectedAt.isAfter(lastInstall)) {
            return new Usage(UNKNOWN, "The hit counter was not read after the last install.");
        }
        return new Usage(NO_HIT_SEEN, null);
    }

    private static Instant instant(String text) {
        if (text == null) return null;
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }
}
