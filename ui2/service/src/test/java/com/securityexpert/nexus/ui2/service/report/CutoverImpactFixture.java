package com.securityexpert.nexus.ui2.service.report;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.service.pathanalysis.query.CutoverPathTargets;
import com.securityexpert.nexus.ui2.service.policy.CutoverAssessment;
import com.securityexpert.nexus.ui2.service.policy.CutoverPrivacy;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * One synthetic stored pre-cutover assessment for the ACI-01 tests: documentation addresses (192.0.2.x, 198.51.100.x),
 * synthetic raw names planted so a masked file can be proven free of them, and the production projection
 * ({@link CutoverPrivacy}) built over the same keys as {@link ReportFixtures#masker()}, so the screen route's masked
 * address and the report's are the same value.
 */
final class CutoverImpactFixture implements CutoverImpactReportBuilder.Source {

    static final String ASSESSMENT_ID = "33333333-3333-4333-8333-333333333333";
    static final String SEGMENT_ID = "11111111-1111-4111-8111-111111111111";
    static final String UNKNOWN_ID = "99999999-9999-4999-8999-999999999999";

    // Raw values planted at runtime; none may reach a masked file.
    static final String SEGMENT_NAME = "synthetic-raw-" + "segment-alpha";
    static final String RULE_NAME = "synthetic-raw-" + "rule-bravo";
    static final String CONDITIONAL_RULE_NAME = "synthetic-raw-" + "rule-charlie";
    static final String OLD_RULE_NAME = "synthetic-raw-" + "rule-delta";
    static final String ZONE_SEGMENT = "synthetic-raw-" + "zone-inside";
    static final String ZONE_PEER = "synthetic-raw-" + "zone-dmz";
    static final String SRC_1 = "192.0.2.17";
    static final String SRC_2 = "192.0.2.18";
    static final String DST_1 = "198.51.100.42";
    static final String DST_2 = "198.51.100.43";
    /** A rule name a spreadsheet would run: the CSV guard must escape it (RAW file). */
    static final String FORMULA_RULE_NAME = "=HYPERLINK(\"https://example.invalid\")";
    static final String RULE_UID = "uid-0001-aaaa";
    /** The raw device of the override target: {@code ReportFixtures.HOST_A} ({@code dev-a}). */
    static final String TARGET_DEVICE_ID = "dev-a";

    /** Every raw value a masked file must not carry. */
    static final List<String> RAW_VALUES = List.of(SEGMENT_NAME, RULE_NAME, CONDITIONAL_RULE_NAME, OLD_RULE_NAME, ZONE_SEGMENT,
            ZONE_PEER, SRC_1, SRC_2, DST_1, DST_2, ReportFixtures.HOST_A, ReportFixtures.CLUSTER_1, ReportFixtures.IP_1, "synthetic-raw");

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    final Map<String, Object> assessment = new LinkedHashMap<>();
    final Map<String, Object> segment = new LinkedHashMap<>();
    final Map<String, List<Map<String, Object>>> rows = new LinkedHashMap<>();
    boolean expired;
    int retentionDays = 90;
    int rowReads;

    CutoverImpactFixture() {
        segment.put("segmentId", SEGMENT_ID);
        segment.put("name", SEGMENT_NAME);
        segment.put("revision", 3);

        assessment.put("assessmentId", ASSESSMENT_ID);
        assessment.put("segmentId", SEGMENT_ID);
        assessment.put("segmentRevision", 3);
        assessment.put("createdAt", "2026-11-29T10:00:00Z");
        assessment.put("actor", "synthetic-raw-" + "actor");
        assessment.put("targetSource", "OPERATOR_OVERRIDE");
        assessment.put("targetDeviceId", TARGET_DEVICE_ID);
        assessment.put("topologySnapshotId", null);
        assessment.put("targetPolicyId", "pol-0001");
        // An offset form, as the database's JSON writes a timestamp: the age must still be read.
        assessment.put("targetCollectedAt", "2026-11-29T08:00:00+00:00");
        assessment.put("oldPolicyId", "pol-0002");
        assessment.put("oldCollectedAt", "2026-11-28T08:00:00Z");
        assessment.put("engineVersion", "cutover-1");
        assessment.put("status", "COMPLETE");
        assessment.put("readiness", "BLOCKERS_FOUND");
        assessment.put("headline", String.format("%d of %d evaluated flows would be dropped by the target policy.", 3, 5 + REASONS.size() - 1));
        assessment.put("targetVendor", "CP");
        assessment.put("segmentZone", ZONE_SEGMENT);
        assessment.put("peerZone", ZONE_PEER);
        assessment.put("stale", false);
        assessment.put("staleReasons", List.of());

        List<Map<String, Object>> coverage = new ArrayList<>();
        for (String code : new TreeSet<>(CutoverAssessment.COVERAGE)) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("code", code);
            if ("LOG_PERIOD".equals(code)) {
                item.put("periodStart", "2026-11-01T00:00:00Z");
                item.put("periodEnd", "2026-11-08T00:00:00Z");
            } else if (code.matches("IPV6_FLOWS_SET_ASIDE|INVALID_ROWS|OUT_OF_SCOPE_FLOWS|NON_TCP_UDP_FLOWS|APPLICATIONS_NOT_EVALUATED|"
                    + "ASSESSMENT_INCOMPLETE|ACTION_VALUES_UNRECOGNISED")) {
                item.put("count", 1234);
            }
            coverage.add(item);
        }
        assessment.put("coverage", coverage);
        assessment.put("uploads", List.of());

        List<Map<String, Object>> drop = new ArrayList<>();
        drop.add(flow(SRC_1, DST_1, 443, 40, "WOULD_DROP", "first matching rule", rule(7, RULE_UID, RULE_NAME, "drop"), List.of()));
        drop.add(flow(SRC_2, DST_1, 8443, 12, "WOULD_DROP", "first matching rule", rule(8, "uid-0002-bbbb", FORMULA_RULE_NAME, "drop"),
                List.of("ALREADY_DROPPED_TODAY")));
        rows.put("FLOW/WOULD_DROP", drop);

        List<Map<String, Object>> open = new ArrayList<>();
        int i = 0;
        for (String reason : REASONS) {
            Map<String, Object> f = flow(SRC_1, DST_2, 1000 + i, 1 + i, "NOT_DECIDED", reason, null, List.of());
            if (i == 0) {
                f.put("flags", List.of("CONDITIONAL_RULE", "OLD_PATH_ALLOWED"));
                f.put("conditionalRule", rule(3, "uid-0003-cccc", CONDITIONAL_RULE_NAME, "accept"));
                f.put("droppedConstraints", List.of("time", "vpn"));
                f.put("oldPathDecision", "WOULD_ALLOW");
                f.put("oldPathReason", "first matching rule");
                f.put("oldPathRule", rule(11, "uid-0011-dddd", OLD_RULE_NAME, "accept"));
            }
            open.add(f);
            i++;
        }
        rows.put("FLOW/NOT_DECIDED", open);

        rows.put("FLOW/WOULD_ALLOW", new ArrayList<>(List.of(flow(SRC_2, DST_2, 53, 9, "WOULD_ALLOW", "first matching rule",
                rule(2, "uid-0004-eeee", RULE_NAME, "accept"), List.of("OLD_PATH_DROPPED")))));
        rows.put("FLOW/NOT_EVALUABLE", new ArrayList<>(List.of(flow(SRC_1, DST_2, 47, 2, "NOT_EVALUABLE",
                "VENDOR_POLICY_NOT_EVALUABLE", null, List.of()))));

        Map<String, Object> group = new LinkedHashMap<>();
        group.put("kind", "MISSING_RULE");
        group.put("direction", "PEER_TO_SEGMENT");
        group.put("flowDestination", DST_1);
        group.put("protocol", "tcp");
        group.put("port", 443);
        group.put("sourceCount", 2);
        group.put("flowSources", List.of(SRC_1, SRC_2));
        group.put("flowCount", 12);
        group.put("firstSeen", "2026-11-02T01:00:00Z");
        group.put("lastSeen", "2026-11-07T01:00:00Z");
        group.put("decisionCounts", List.of(Map.of("decision", "WOULD_DROP", "count", 1), Map.of("decision", "NOT_DECIDED", "count", 1)));
        group.put("oldPathRule", rule(11, "uid-0011-dddd", OLD_RULE_NAME, "accept"));
        rows.put("MISSING_RULE/-", new ArrayList<>(List.of(group)));

        syncCounts();
    }

    /** Every decision reason the engine can store; the NOT_DECIDED block carries one row of each. */
    static final List<String> REASONS = new ArrayList<>(new TreeSet<>(CutoverAssessment.REASONS));

    /** The stored counts follow the stored rows (a test then lowers or raises one to make a block look truncated). */
    void syncCounts() {
        Map<String, Object> counts = new LinkedHashMap<>();
        long tuples = 0;
        for (String decision : CutoverAssessment.DECISION_ORDER) {
            int n = rows.getOrDefault("FLOW/" + decision, List.of()).size();
            counts.put(decision, (long) n);
            tuples += n;
        }
        counts.put("tuples", tuples);
        counts.put("flows", 90L);
        counts.put("alreadyDroppedTuples", 1L);
        counts.put("blockingTuples", 2L);
        counts.put("openTuples", 1L);
        counts.put("missingRuleGroups", (long) rows.get("MISSING_RULE/-").size());
        assessment.put("counts", counts);
    }

    @SuppressWarnings("unchecked")
    Map<String, Object> counts() {
        return (Map<String, Object>) assessment.get("counts");
    }

    private static Map<String, Object> rule(int number, String uid, String name, String action) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("ruleId", uid);
        rule.put("number", number);
        rule.put("name", name);
        rule.put("action", action);
        return rule;
    }

    private static Map<String, Object> flow(String src, String dst, int port, int count, String decision, String reason,
            Map<String, Object> rule, List<String> flags) {
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("kind", "FLOW");
        f.put("direction", "SEGMENT_TO_PEER");
        f.put("flowSource", src);
        f.put("flowDestination", dst);
        f.put("protocol", "tcp");
        f.put("port", port);
        f.put("flowCount", count);
        f.put("firstSeen", "2026-11-02T00:00:00Z");
        f.put("lastSeen", "2026-11-07T00:00:00Z");
        f.put("decision", decision);
        f.put("decisionReason", reason);
        if (rule != null) f.put("decidingRule", rule);
        f.put("targetSource", "OPERATOR_OVERRIDE");
        f.put("flags", flags);
        return f;
    }

    // ---- Source ---------------------------------------------------------------------------------------------

    @Override
    public boolean exists(String assessmentId) {
        return ASSESSMENT_ID.equals(assessmentId);
    }

    @Override
    public Optional<Map<String, Object>> assessment(String assessmentId) {
        return exists(assessmentId) ? Optional.of(assessment) : Optional.empty();
    }

    @Override
    public Optional<Map<String, Object>> segment(String segmentId) {
        return SEGMENT_ID.equals(segmentId) ? Optional.of(segment) : Optional.empty();
    }

    @Override
    public CutoverImpactReportBuilder.Rows rows(String assessmentId, String kind, String decision) {
        rowReads++;
        if (expired) return new CutoverImpactReportBuilder.Rows(0, List.of());
        List<Map<String, Object>> found = rows.getOrDefault(kind + "/" + (decision == null ? "-" : decision), List.of());
        return new CutoverImpactReportBuilder.Rows(found.size(), found);
    }

    @Override
    public boolean flowsExpired(String assessmentId) {
        return expired;
    }

    @Override
    public int retentionDays() {
        return retentionDays;
    }

    @Override
    public Map<String, Object> masked(Map<String, Object> body) {
        return CutoverPrivacy.mask(body, names, ips, CutoverPathTargets.REASONS);
    }

    /** The screen route's masked address for a raw one (the same function as the route). */
    String screenMaskedAddress(String raw) {
        return ips.maskText(raw);
    }
}
