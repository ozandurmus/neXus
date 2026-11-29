package com.securityexpert.nexus.ui2.service.advisorystore;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredFixRuleDecision;
import com.securityexpert.nexus.ui2.persistence.advisory.AdvisoryRepository.StoredJumboStatement;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.JumboFix;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.ProductRule;
import com.securityexpert.nexus.ui2.service.advisory.AdvisoryModel.VersionRule;

/**
 * The proposed Check Point fix rules of one advisory and the decision a {@code security_admin} gave each (contract A.9).
 * Pure: no database, no clock. A proposal is a stored {@code JumboFix} rule with the basis {@code FIX_RULE_UNCONFIRMED}, that
 * is a single proposed take; {@code MULTIPLE_FIX_TAKES} and {@code FIX_STATEMENT_UNCLEAR} carry no single take to confirm and
 * are never a proposal here. The line of a proposal is the set of vendor table lines (stored public text) of the {@code FIX}
 * statements that name one of the advisory's CVE ids for the same train and take; its hash is the SHA-256 of those lines,
 * sorted and joined by a line feed. The effective decision is the latest decision whose take and line hash equal the
 * proposal as it is stored now; a proposal whose line is not stored any more has no hash and no decision applies.
 */
public final class FixRuleProposals {

    private FixRuleProposals() {
    }

    public enum State { PENDING, CONFIRMED, REJECTED }

    /**
     * One proposal. {@code lines} are the vendor lines it was read from (empty when none is stored: such a proposal cannot be
     * decided); {@code lineSha256} is null then. {@code decidedBy} and {@code decidedAt} are null while pending.
     */
    public record Proposal(String advisoryId, String productKey, String train, int take, List<String> lines, String lineSha256,
            State state, String decidedBy, Instant decidedAt) {
        public Proposal {
            lines = List.copyOf(lines);
        }

        public boolean decidable() {
            return lineSha256 != null;
        }
    }

    /** What the proposals of every advisory need: every stored statement and every decision (oldest first). */
    public record Context(List<StoredJumboStatement> statements, List<StoredFixRuleDecision> decisions) {
        public static final Context EMPTY = new Context(List.of(), List.of());

        public Context {
            statements = statements == null ? List.of() : List.copyOf(statements);
            decisions = decisions == null ? List.of() : List.copyOf(decisions);
        }
    }

    private static final Pattern TAKE = Pattern.compile("(R[0-9]{2}(?:\\.[0-9]{1,2})?) Jumbo Take ([1-9][0-9]{0,4})");

    /** The take a proposal rule proposes, or -1 when the rule is not a confirmable proposal of {@code train}. */
    static int proposedTake(ProductRule rule) {
        if (rule.rules().size() != 1) return -1;
        VersionRule only = rule.rules().getFirst();
        if (!(only instanceof JumboFix j) || j.clearExclusive() || j.clearFrom() == null
                || !AdvisoryModel.BASIS_FIX_RULE_UNCONFIRMED.equals(j.pendingBasis())) {
            return -1;
        }
        Matcher m = TAKE.matcher(j.clearFrom());
        return m.matches() && m.group(1).equals(rule.train()) ? Integer.parseInt(m.group(2)) : -1;
    }

    /** The vendor lines of the FIX statements that name one of the CVE ids for the train and take: distinct, sorted. */
    public static List<String> lines(List<String> cveIds, String train, int take, List<StoredJumboStatement> statements) {
        TreeSet<String> out = new TreeSet<>();
        for (StoredJumboStatement s : statements) {
            if ("FIX".equals(s.kind()) && s.take() == take && train.equals(s.train()) && cveIds.contains(s.cveId())
                    && s.evidence() != null) {
                out.add(s.evidence());
            }
        }
        return List.copyOf(out);
    }

    /** SHA-256 (lower-case hex) of the lines joined by a line feed; null when there is no line. */
    public static String lineSha256(List<String> lines) {
        if (lines.isEmpty()) return null;
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is part of every Java runtime", e);
        }
    }

    /**
     * The proposals of one Check Point advisory, in product and train order. {@code rulesByProduct}: the advisory's rules as
     * stored. Empty for an advisory with no confirmable proposal.
     */
    public static List<Proposal> of(String advisoryId, List<String> cveIds, Map<String, List<ProductRule>> rulesByProduct,
            Context context) {
        List<Proposal> out = new ArrayList<>();
        for (var byProduct : rulesByProduct.entrySet()) {
            for (ProductRule rule : byProduct.getValue()) {
                int take = proposedTake(rule);
                if (take < 0) continue;
                List<String> lines = lines(cveIds, rule.train(), take, context.statements());
                String hash = lineSha256(lines);
                StoredFixRuleDecision latest = null;
                if (hash != null) {
                    for (StoredFixRuleDecision d : context.decisions()) {
                        if (d.advisoryId().equals(advisoryId) && d.productKey().equals(rule.productKey())
                                && d.train().equals(rule.train()) && d.take() == take && d.lineSha256().equals(hash)
                                && (latest == null || d.decisionSeq() >= latest.decisionSeq())) {
                            latest = d;
                        }
                    }
                }
                State state = latest == null ? State.PENDING : "CONFIRMED".equals(latest.decision()) ? State.CONFIRMED
                        : "REJECTED".equals(latest.decision()) ? State.REJECTED : State.PENDING;
                out.add(new Proposal(advisoryId, rule.productKey(), rule.train(), take, lines, hash, state,
                        latest == null ? null : latest.actor(), latest == null ? null : latest.decidedAt()));
            }
        }
        out.sort(java.util.Comparator.comparing(Proposal::productKey).thenComparing(Proposal::train));
        return out;
    }

    /**
     * The rules with every decided proposal replaced by its verdict rule: confirmed, a rule whose basis is
     * {@link AdvisoryModel#BASIS_CONFIRMED_FIX_RULE} (below the take AFFECTED, at or above FIXED); rejected, a rule no take
     * clears with the basis {@link AdvisoryModel#BASIS_FIX_RULE_REJECTED} (NOT_EVALUABLE, no longer pending). A pending
     * proposal and every other rule are returned as they are.
     */
    public static Map<String, List<ProductRule>> applied(Map<String, List<ProductRule>> rulesByProduct, List<Proposal> proposals) {
        if (proposals.stream().allMatch(p -> p.state() == State.PENDING)) return rulesByProduct;
        Map<String, List<ProductRule>> out = new java.util.LinkedHashMap<>();
        for (var byProduct : rulesByProduct.entrySet()) {
            List<ProductRule> rules = new ArrayList<>();
            for (ProductRule rule : byProduct.getValue()) {
                Proposal decided = proposals.stream().filter(p -> p.state() != State.PENDING
                        && p.productKey().equals(rule.productKey()) && p.train().equals(rule.train())).findFirst().orElse(null);
                if (decided == null) {
                    rules.add(rule);
                    continue;
                }
                JumboFix stored = (JumboFix) rule.rules().getFirst();
                JumboFix replaced = decided.state() == State.CONFIRMED
                        ? new JumboFix(stored.clearFrom(), false, AdvisoryModel.BASIS_CONFIRMED_FIX_RULE)
                        : new JumboFix(null, false, AdvisoryModel.BASIS_FIX_RULE_REJECTED);
                rules.add(new ProductRule(rule.productKey(), rule.train(), List.of(replaced), rule.fixedText()));
            }
            out.put(byProduct.getKey(), rules);
        }
        return out;
    }
}
