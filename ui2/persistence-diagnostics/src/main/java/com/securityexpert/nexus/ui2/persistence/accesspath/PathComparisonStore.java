package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * The store of the path check (V440): the outcomes of comparing a finished Tufin access path run with the paths of Overwatch.
 * Closed codes only; the addresses of a pair are read from the Tufin run's own pair rows and are never copied.
 */
public interface PathComparisonStore {

    int KEPT_PER_QUERY = 20;

    /** A Tufin run that has ended, retired queries included. {@code pairsAnswered}: pairs with a stored Tufin answer. */
    record FinishedRun(String runId, String queryId, String queryName, String state, Instant finishedAt, int pairsTotal,
            int pairsAnswered) {
    }

    /**
     * The outcome of one pair. The three levels are {@code MATCH}, {@code MISMATCH} or {@code NOT_EVALUABLE};
     * {@code stopDeviceId}, {@code stopContext} and {@code stopNodeKind} name the last unit of an Overwatch walk that did not
     * decide. {@code startCandidates}: for a pair with an ambiguous start, the candidates and where each one's branches end,
     * as JSON of closed codes and opaque ids. The same JSON names, marked {@code setAside}, a fabric without a route that
     * the answer did not take as a start. One more entry may keep, for a stopped pair, a digest of the next hop and the
     * old policies that made it stale (again no address and no name). {@code null} when there is none of these.
     */
    record PairOutcome(int pairNo, String outcome, String reason, String pathLevel, String pathReason, String ruleLevel,
            String ruleReason, String verdictLevel, String overwatchVerdict, String tufinVerdict, boolean overwatchDecided,
            boolean tufinDecided, String stopDeviceId, String stopContext, String stopNextUnread, boolean answerOld,
            boolean userRulesLeftOut, String stopNodeKind, String startCandidates) {
    }

    record StoredPair(PairOutcome outcome, String sourceIp, String destinationIp, String service) {
    }

    record Comparison(String comparisonId, String runId, String queryId, Instant createdAt) {
    }

    /** Newest first. */
    List<FinishedRun> finishedRuns(int limit);

    /** Stores one comparison and removes those of the same query beyond {@link #KEPT_PER_QUERY}. */
    String save(String actor, String runId, List<PairOutcome> pairs);

    /** Newest first. */
    List<Comparison> comparisons(int limit);

    Optional<Comparison> comparison(String comparisonId);

    /** The newest comparison of the same saved query made before this one. */
    Optional<Comparison> previous(String comparisonId);

    List<StoredPair> pairs(String comparisonId);
}
