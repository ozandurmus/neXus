package com.securityexpert.nexus.ui2.service.report;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.service.policy.PolicyPrivacy;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * One synthetic stored proposal and one synthetic stored policy snapshot analysis for the POL-01 tests. Documentation
 * addresses only; raw names, a raw reason and a raw principal are planted so a masked file can be proven free of them.
 * The masked projection is the production one ({@link PolicyPrivacy#mask}) over the same keys as
 * {@link ReportFixtures#masker()}.
 */
final class PolicyProposalReportFixture implements PolicyProposalReportBuilder.Source {

    static final String PROPOSAL_ID = "44444444-4444-4444-8444-444444444444";
    static final String UNKNOWN_ID = "99999999-9999-4999-8999-999999999999";
    static final String POLICY_ID = "synthetic-policy-alpha";
    static final String CORRELATION_ID = "55555555-5555-4555-8555-555555555555";

    // Raw values planted at runtime; none may reach a masked file.
    static final String PACKAGE_NAME = "synthetic-raw-" + "package-alpha";
    static final String RULE_NAME_1 = "synthetic-raw-" + "rule-one";
    static final String RULE_NAME_2 = "synthetic-raw-" + "rule-two";
    static final String RULE_NAME_3 = "synthetic-raw-" + "rule-three";
    static final String TARGET_NAME = "synthetic-raw-" + "rule-target";
    static final String REASON = "synthetic-raw-" + "reason kept for the quarterly audit of 198.51.100.77";
    static final String TITLE = "synthetic-raw-" + "title cleanup wave";
    static final String SOURCE_NAME = "synthetic-raw-" + "mgmt-alpha";
    static final String ACTOR = "synthetic-raw-" + "operator.alpha";
    static final String FORMULA_NAME = "=HYPERLINK(\"https://example.invalid\")";
    static final String RULE_KEY_FALLBACK = "name:" + RULE_NAME_3;
    static final String ADDRESS_IN_EVIDENCE = "192.0.2.55";

    /** Every raw value a masked file must not carry. */
    static final List<String> RAW_VALUES = List.of(PACKAGE_NAME, RULE_NAME_1, RULE_NAME_2, RULE_NAME_3, TARGET_NAME, REASON,
            TITLE, SOURCE_NAME, ACTOR, "198.51.100.77", ADDRESS_IN_EVIDENCE, ReportFixtures.HOST_A, ReportFixtures.IP_1,
            "synthetic-raw");

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    boolean policyStored = true;
    /** The vendor of the stored package the facts answer for. */
    String factsVendor = "CP";
    boolean snapshotComplete = true;
    boolean ruleNameIsFormula;
    String observationState = "WAITING_COLLECTION";
    List<String> itemObservations = List.of();
    String itemObservedAt;
    List<String> extraItemOneEvidence = List.of();
    int insightsTotal = 3;
    /** When set, the first I9 finding (r-1) carries this stored counter and this evidence sentence instead of the plain ones. */
    Map<String, Object> firstI9Counter;
    List<String> firstI9Evidence = List.of("Schedule ended");
    /** When set, the I10 finding (r-2) carries this stored counter (a non-I9 row must print no schedule end). */
    Map<String, Object> secondCounter;
    int proposalReads;
    /** The unused days of the latest facts query, to prove which number a report asked the source for (-1: none yet). */
    int lastFactsDays = -1;
    /** When set, a fifth item (a merge) carries this mergeShape and a target rule. */
    Map<String, Object> mergeShape;
    Map<String, Object> mergeObservation;
    boolean mergeItem;

    @Override
    public boolean proposalExists(String proposalId) {
        return PROPOSAL_ID.equals(proposalId);
    }

    @Override
    public boolean policyExists(String policyId) {
        return POLICY_ID.equals(policyId) && policyStored;
    }

    @Override
    public Optional<Map<String, Object>> proposal(String proposalId) {
        proposalReads++;
        return PROPOSAL_ID.equals(proposalId) ? Optional.of(proposalBody()) : Optional.empty();
    }

    /** Broad queue rows with their rule action class, listed after the fixed findings (action filter test). */
    final List<Map<String, Object>> broad = new java.util.ArrayList<>();

    @Override
    public Optional<Map<String, Object>> facts(String policyId, int days, Set<String> types, int cap) {
        lastFactsDays = days;
        if (!POLICY_ID.equals(policyId) || !policyStored) return Optional.empty();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("vendor", factsVendor);
        Map<String, Object> pkg = new LinkedHashMap<>();
        pkg.put("name", PACKAGE_NAME);
        pkg.put("sourceId", "src-1");
        pkg.put("sourceName", SOURCE_NAME);
        body.put("package", pkg);
        body.put("supported", true);
        body.put("days", days);
        body.put("collectedAt", "2026-11-29T10:00:00Z");
        body.put("complete", snapshotComplete);
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("rules", 120);
        counts.put("decided", 100);
        counts.put("disabledRules", 9);
        counts.put("outsideSecurityRules", 4);
        counts.put("notReadable", 12);
        counts.put("waiting", 8);
        counts.put("hitsCollected", 110);
        counts.put("hitsMissing", 10);
        body.put("counts", counts);
        Map<String, Object> notEvaluable = new LinkedHashMap<>();
        notEvaluable.put("insightType", "I9");
        notEvaluable.put("evidenceGrade", "NOT_EVALUABLE");
        notEvaluable.put("evidence", List.of("schedule evidence not collected"));
        notEvaluable.put("rules", 5);
        notEvaluable.put("raiseTo", Map.of("evidenceGrade", "PROVEN", "insightNeeds", "NEW_COLLECTION"));
        body.put("notEvaluable", List.of(notEvaluable));
        List<Map<String, Object>> insights = new ArrayList<>();
        if (cap > 0) {
            var first = insight("i-1", "I9", "PROVEN", rule("r-1", 7, ruleNameIsFormula ? FORMULA_NAME : RULE_NAME_1, "subject"),
                    firstI9Evidence);
            if (firstI9Counter != null) first.put("counter", firstI9Counter);
            insights.add(first);
            var second = insight("i-2", "I10", "INDICATED", rule("r-2", 8, RULE_NAME_2, "subject"),
                    List.of("No hits in the counter window", "last seen from " + ADDRESS_IN_EVIDENCE));
            if (secondCounter != null) second.put("counter", secondCounter);
            insights.add(second);
            insights.add(insight("i-3", "I9", "NOT_EVALUABLE", rule("r-3", 9, RULE_NAME_3, "subject"),
                    List.of("schedule evidence not collected")));
        }
        if (cap > 0) insights.addAll(broad);
        body.put("total", types.contains("I6") ? broad.size() : insightsTotal);
        body.put("insights", insights.stream().filter(i -> types.isEmpty() || types.contains(i.get("insightType")))
                .limit(Math.max(0, cap)).toList());
        return Optional.of(body);
    }

    @Override
    @SuppressWarnings("unchecked")
    public Map<String, Object> masked(Map<String, Object> body) {
        return (Map<String, Object>) PolicyPrivacy.mask(body, "", names, ips);
    }

    private static Map<String, Object> rule(String id, int number, String name, String role) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("ruleId", id);
        rule.put("number", number);
        rule.put("name", name);
        rule.put("insightRole", role);
        return rule;
    }

    void addBroad(String id, String actionClass, int number) {
        Map<String, Object> row = new java.util.LinkedHashMap<>(insight(id, "I6", "PROVEN",
                rule("r-" + number, number, "RULE-ALPHA-" + number, "subject"), List.of("Any destination")));
        row.put("actionClass", actionClass);
        broad.add(row);
    }

    private static Map<String, Object> insight(String id, String type, String grade, Map<String, Object> rule, List<String> evidence) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("insightId", id);
        row.put("insightType", type);
        row.put("evidenceGrade", grade);
        row.put("insightScope", "package");
        row.put("rules", List.of(rule));
        row.put("objectIds", List.of());
        row.put("raiseTo", Map.of("evidenceGrade", "PROVEN", "insightNeeds", "NONE"));
        row.put("insightCaveats", List.of());
        row.put("evidence", evidence);
        row.put("counter", Map.of("hits", 0));
        return row;
    }

    private Map<String, Object> proposalBody() {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("proposalId", PROPOSAL_ID);
        p.put("correlationId", CORRELATION_ID);
        p.put("productModule", "policy");
        p.put("policyId", POLICY_ID);
        p.put("sourceId", "src-1");
        p.put("containerId", "ctr-1");
        p.put("vendor", "CP");
        p.put("proposalTitle", TITLE);
        p.put("changeTicketRef", "CHG-0042");
        p.put("summaryNote", REASON);
        p.put("snapshotCollectedAt", "2026-11-28T10:00:00Z");
        p.put("snapshotComplete", snapshotComplete);
        p.put("snapshotSha256", "a".repeat(64));
        p.put("acrossSections", false);
        p.put("packageEquivalence", "MIXED_NON_EQUIVALENT");
        p.put("proposalState", "APPROVED");
        p.put("observationState", observationState);
        p.put("proposalDigest", "b".repeat(64));
        p.put("digestPinned", true);
        p.put("createdBy", ACTOR);
        p.put("createdAt", "2026-11-28T11:00:00Z");
        p.put("approvedBy", ACTOR);
        p.put("approvedAt", "2026-11-28T12:00:00Z");
        List<Map<String, Object>> items = new ArrayList<>();
        List<String> firstEvidence = new ArrayList<>(List.of("EXPIRED"));
        firstEvidence.addAll(extraItemOneEvidence);
        items.add(item(1, 7, ruleNameIsFormula ? FORMULA_NAME : RULE_NAME_1, "uuid:aaaa-1", "expired", "I9", "PROVEN",
                List.copyOf(firstEvidence), "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", List.of("RULE_WAS_ENABLED"), null, null));
        items.add(item(2, 8, RULE_NAME_2, "uuid:aaaa-2", "unused", "I10", "INDICATED", List.of("ZERO_HITS"), "DISABLE_RULE",
                "BEHAVIOUR_MAY_CHANGE", List.of(), null, null));
        Map<String, Object> reorder = item(3, 9, RULE_NAME_3, RULE_KEY_FALLBACK, "reorder", "I7", "PROVEN", List.of("SAFE"),
                "REORDER_RULE", "NO_BEHAVIOUR_CHANGE", List.of(), "uuid:aaaa-9", null);
        reorder.put("targetRule", rule("r-9", 3, TARGET_NAME, "promoteAbove"));
        items.add(reorder);
        Map<String, Object> keep = item(4, 10, "synthetic-raw-" + "rule-four", "uuid:aaaa-4", "broad", "I6", "SUPPORTED",
                List.of("ANY_SOURCE"), "KEEP_WITH_REASON", "RETENTION_NOTE", List.of(), null, REASON);
        items.add(keep);
        if (mergeItem) {
            Map<String, Object> merge = item(5, 11, "synthetic-raw-" + "rule-five", "uuid:aaaa-5", "reorder", "I5", "PROVEN", List.of("MERGE_CANDIDATE"),
                    "MERGE_RULES", "NO_BEHAVIOUR_CHANGE", List.of(), "uuid:aaaa-9", null);
            merge.put("differingCell", "service");
            merge.put("targetRule", rule("r-9", 3, TARGET_NAME, "promoteAbove"));
            if (mergeShape != null) merge.put("mergeShape", mergeShape);
            if (mergeObservation != null) merge.put("mergeObservation", mergeObservation);
            items.add(merge);
        }
        for (int idx = 0; idx < items.size(); idx++) {
            if (idx < itemObservations.size()) {
                String obs = itemObservations.get(idx);
                items.get(idx).put("itemObservation", obs);
                if (!"PENDING".equals(obs) && itemObservedAt != null) {
                    items.get(idx).put("observedAt", itemObservedAt);
                }
            }
        }
        p.put("items", items);
        p.put("itemCount", items.size());
        p.put("events", List.of());
        return p;
    }

    private static Map<String, Object> item(int step, int number, String name, String key, String queue, String type, String grade,
            List<String> evidence, String option, String effect, List<String> warnings, String targetKey, String reason) {
        Map<String, Object> i = new LinkedHashMap<>();
        i.put("itemId", "item-" + step);
        i.put("stepOrder", step);
        i.put("ruleKey", key);
        i.put("ruleId", "r-" + step);
        i.put("inlineParentPath", "");
        i.put("identityFallback", key.startsWith("name:"));
        i.put("number", number);
        i.put("ruleName", name);
        i.put("sectionId", "sec-1");
        i.put("hashVersion", 1);
        i.put("ruleHash", ("c" + step).repeat(32));
        i.put("objectsHash", step == 2 ? null : ("d" + step).repeat(32));
        i.put("objectsHashUnknown", step == 2);
        i.put("findingQueue", queue);
        i.put("insightType", type);
        i.put("evidenceGrade", grade);
        i.put("evidenceCodes", evidence);
        i.put("optionKind", option);
        i.put("targetRuleKey", targetKey);
        i.put("targetRuleHash", targetKey == null ? null : "e".repeat(64));
        i.put("differingCell", null);
        i.put("changeEffect", effect);
        i.put("policyWarnings", warnings);
        i.put("decisionReason", reason);
        i.put("itemObservation", "PENDING");
        i.put("observedAt", null);
        return i;
    }
}
