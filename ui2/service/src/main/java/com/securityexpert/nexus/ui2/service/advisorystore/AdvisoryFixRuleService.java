package com.securityexpert.nexus.ui2.service.advisorystore;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredAdvisory;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredFixRuleDecision;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryCore;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.ProductRule;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.VersionRule;

/**
 * The confirm and reject action for proposed Check Point fix rules (ADVISORY_MATCHING_CONTRACT.md, amendment A-2026-11-13,
 * section A.9). A decision names one proposal by advisory id, product key, train, proposed take and the SHA-256 of the vendor
 * line(s) the proposal was read from; it is accepted only when those values equal the proposal as it is stored now. Answers
 * are closed codes and never echo the input.
 *
 * <p>The role check (security_admin only) is the route's action in the action registry; this class decides only whether
 * the named proposal exists and is current. Insert-only: a later decision of the same proposal is a new row, and the latest
 * wins (contract A.9). Nothing here touches a device.</p>
 */
@Service
public final class AdvisoryFixRuleService {

    public static final int MAX_NOTE = 500;

    /** The outcome: {@code status} 200 with a body, or a closed refusal code. */
    public record Answer(int status, Map<String, Object> body) {
        public boolean ok() {
            return status == 200;
        }

        static Answer refused(int status, String code) {
            var body = new LinkedHashMap<String, Object>();
            body.put("code", code);
            body.put("error", code);
            return new Answer(status, body);
        }
    }

    private final AdvisoryRepository repository;
    private final Supplier<Optional<AdvisoryCore>> core;

    @Autowired
    public AdvisoryFixRuleService(AdvisoryRepository repository, ObjectProvider<AdvisoryCore> core) {
        this(repository, () -> Optional.ofNullable(core.getIfAvailable()));
    }

    public AdvisoryFixRuleService(AdvisoryRepository repository, Supplier<Optional<AdvisoryCore>> core) {
        this.repository = repository;
        this.core = core;
    }

    /**
     * @param actor      the audited actor fingerprint of the {@code security_admin} session
     * @param advisoryId the advisory of the route
     * @param body       {@code product_key}, {@code train}, {@code take}, {@code line_sha256}, {@code decision} (CONFIRMED or
     *                   REJECTED) and an optional {@code note}
     */
    public Answer decide(String actor, String advisoryId, Map<String, Object> body) {
        if (actor == null || actor.isBlank() || actor.length() > 128) {
            return Answer.refused(403, "FIX_RULE_DECISION_NOT_PERMITTED");
        }
        if (body == null || !(body.get("product_key") instanceof String productKey) || !(body.get("train") instanceof String train)
                || !(body.get("line_sha256") instanceof String hash) || !hash.matches("[0-9a-f]{64}")
                || !(body.get("decision") instanceof String decision) || !("CONFIRMED".equals(decision) || "REJECTED".equals(decision))
                || !(body.get("take") instanceof Number number) || number.doubleValue() != number.intValue()
                || number.intValue() < 1 || number.intValue() > 100000
                || (body.get("note") != null && !(body.get("note") instanceof String))) {
            return Answer.refused(400, "FIX_RULE_DECISION_INVALID");
        }
        String note = body.get("note") instanceof String n && !n.isBlank() ? n.strip() : null;
        if (note != null && note.length() > MAX_NOTE) {
            return Answer.refused(400, "FIX_RULE_DECISION_INVALID");
        }
        int take = number.intValue();
        Optional<AdvisoryCore> available = core.get();
        if (available.isEmpty()) {
            return Answer.refused(503, "ADVISORY_CORE_UNAVAILABLE");
        }
        Optional<StoredAdvisory> stored = repository.advisories(Optional.of(AdvisoryModel.SOURCE_CHECKPOINT)).stream()
                .filter(a -> a.advisoryId().equals(advisoryId)).findFirst();
        if (stored.isEmpty()) {
            return Answer.refused(404, "ADVISORY_NOT_FOUND");
        }
        StoredAdvisory advisory = stored.get();
        Map<String, List<ProductRule>> rules = rulesOf(available.get(), advisory);
        List<ProductRule> named = rules == null ? List.of() : rules.getOrDefault(productKey, List.of()).stream()
                .filter(r -> r.train().equals(train)).toList();
        if (rules != null && named.isEmpty()) {
            return Answer.refused(404, "FIX_RULE_NOT_FOUND");
        }
        if (rules == null || !"PARSED".equals(advisory.parseState()) || FixRuleProposals.proposedTake(named.getFirst()) < 0) {
            // A statement with several takes, an unclear one, a record that was not read in full: nothing single to confirm.
            return Answer.refused(409, "FIX_RULE_NOT_CONFIRMABLE");
        }
        var context = new FixRuleProposals.Context(repository.allJumboStatements(), repository.fixRuleDecisions());
        FixRuleProposals.Proposal proposal = FixRuleProposals.of(advisory.advisoryId(), advisory.cveIds(), rules, context).stream()
                .filter(p -> p.productKey().equals(productKey) && p.train().equals(train)).findFirst().orElse(null);
        if (proposal == null || proposal.take() != take || !hash.equals(proposal.lineSha256())) {
            return Answer.refused(409, "FIX_RULE_STALE");
        }
        repository.insertFixRuleDecision(new StoredFixRuleDecision(UUID.randomUUID().toString(), 0, advisory.advisoryId(), productKey,
                train, take, hash, decision, actor, note, Instant.now()));
        var answer = new LinkedHashMap<String, Object>();
        answer.put("advisory_id", advisory.advisoryId());
        answer.put("product_key", productKey);
        answer.put("train", train);
        answer.put("take", take);
        answer.put("state", decision);
        return new Answer(200, answer);
    }

    /** The advisory's rules by product, or null when a stored rule cannot be read back (never taken for "no rule"). */
    private static Map<String, List<ProductRule>> rulesOf(AdvisoryCore core, StoredAdvisory advisory) {
        Map<String, List<ProductRule>> out = new LinkedHashMap<>();
        for (var rule : advisory.rules()) {
            List<VersionRule> parsed = core.rulesFromJson(rule.ruleJson());
            if ((parsed == null || parsed.isEmpty()) && rule.ruleJson() != null && rule.ruleJson().strip().length() > 2) {
                return null;
            }
            out.computeIfAbsent(rule.productKey(), k -> new java.util.ArrayList<>())
                    .add(new ProductRule(rule.productKey(), rule.train(), parsed == null ? List.of() : parsed, rule.fixedText()));
        }
        return out;
    }
}
