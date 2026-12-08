package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.HeaderRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;

/**
 * Pure digests of the Policy Insights change proposals (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4.2).
 * {@link #of(Proposal)} is the SHA-256 of the canonical JSON (sorted keys, no whitespace) of everything an approver decides on: the
 * header pins, the title, the ticket and the note, and every item in step order with its rule and objects hashes, option, target,
 * effect, warnings and reason. Ids of items, times and actors are not part of it, so the same content always has the same digest.
 * {@link #snapshotEvidence} is the identity of the snapshot read the proposal was built on (policy id, collection time, rule count):
 * an evidence reference, not a hash of the rule content.
 */
public final class PolicyProposalDigest {
    private static final JsonMapper CANONICAL = JsonMapper.builder()
            .enable(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY)
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .build();

    private PolicyProposalDigest() {
    }

    public static String of(Proposal proposal) {
        return sha256Hex(canonicalJson(proposal));
    }

    static String canonicalJson(Proposal proposal) {
        HeaderRow h = proposal.header();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("v", 1);
        root.put("proposalId", h.proposalId());
        root.put("policyId", h.policyId());
        root.put("sourceId", h.sourceId());
        root.put("containerId", h.containerId());
        root.put("vendor", h.vendor());
        root.put("title", h.title());
        root.put("changeTicketRef", h.changeTicketRef());
        root.put("summaryNote", h.summaryNote());
        root.put("snapshotCollectedAt", h.snapshotCollectedAt() == null ? null : h.snapshotCollectedAt().toString());
        root.put("snapshotComplete", h.snapshotComplete());
        root.put("snapshotSha256", h.snapshotSha256Hex());
        root.put("vendorRevisionRef", h.vendorRevisionRef());
        root.put("acrossSections", h.acrossSections());
        root.put("packageEquivalence", h.packageEquivalence());
        root.put("supersedesProposalId", h.supersedesProposalId());
        List<Object> items = new ArrayList<>();
        for (ItemRow i : proposal.items()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("stepOrder", i.stepOrder());
            item.put("ruleKey", i.ruleKey());
            item.put("ruleId", i.ruleId());
            item.put("inlineParentPath", i.inlineParentPath());
            item.put("identityFallback", i.identityFallback());
            item.put("storedRuleNumber", i.storedRuleNumber());
            item.put("storedRuleName", i.storedRuleName());
            item.put("sectionId", i.sectionId());
            item.put("hashVersion", i.hashVersion());
            item.put("ruleHash", i.ruleHashHex());
            item.put("objectsHash", i.objectsHashHex());
            item.put("objectsHashUnknown", i.objectsHashUnknown());
            item.put("findingQueue", i.findingQueue());
            item.put("insightType", i.insightType());
            item.put("evidenceGrade", i.evidenceGrade());
            item.put("evidenceCodes", i.evidenceCodes());
            item.put("optionKind", i.optionKind());
            item.put("targetRuleKey", i.targetRuleKey());
            item.put("targetRuleHash", i.targetRuleHashHex());
            item.put("differingCell", i.differingCell());
            item.put("changeEffect", i.changeEffect());
            item.put("policyWarnings", i.policyWarnings());
            item.put("decisionReason", i.decisionReason());
            items.add(item);
        }
        root.put("items", items);
        try {
            return CANONICAL.writeValueAsString(root);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** SHA-256 hex of the evidence reference of one snapshot read: the policy id, the collection time and the rule count. */
    public static String snapshotEvidence(String policyId, String collectedAt, int ruleCount) {
        return sha256Hex(policyId + "\n" + collectedAt + "\n" + ruleCount);
    }

    static String sha256Hex(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
