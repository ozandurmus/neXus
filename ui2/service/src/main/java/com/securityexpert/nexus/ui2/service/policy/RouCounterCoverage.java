package com.securityexpert.nexus.ui2.service.policy;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Sample;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;

/**
 * The two counter day words of a rule (ledger amendment section 5 items 2-3; step L11; ROU-L13), over stored counter samples only.
 * Pure. A counter proves that a rule was hit, never which object; a reset, a gap or a missing sample proves nothing.
 */
final class RouCounterCoverage {
    private RouCounterCoverage() {}

    /**
     * The word of the day after the counters. {@code LOG_COUNTER_MISMATCH} replaces only a would-be {@code COVERED} day (every
     * enforcing gateway uploaded, the rule logs, unchanged, no unattributable rows above the tolerance): every other word already
     * explains missing rows. {@code COUNTER_COVERED} holds even if the rule does not log, but never over rows, a rule change or a
     * day the logs already cover.
     */
    static CoverageWord word(CoverageWord logWord, boolean attributedRows, boolean increasedInDay, boolean quietAcrossDay) {
        if (attributedRows || logWord == CoverageWord.RULE_CHANGED) return logWord;
        if (increasedInDay) return logWord == CoverageWord.COVERED ? CoverageWord.LOG_COUNTER_MISMATCH : logWord;
        return quietAcrossDay && logWord != CoverageWord.COVERED ? CoverageWord.COUNTER_COVERED : logWord;
    }

    /**
     * True when the samples of <em>every</em> enforcing target (one list each) bracket the whole day {@code [dayStart, dayEnd]} with
     * an unbroken chain (marker {@code CONTINUES}, no gap above {@code maxGap}) and no change of the hit count. Check Point is never
     * quiet: cluster counter aggregation is unmeasured, so its zero is context only (section 5 item 2).
     */
    static boolean quietAcrossDay(String vendor, Collection<List<Sample>> perTarget, Instant dayStart, Instant dayEnd, Duration maxGap) {
        if ("CP".equals(vendor) || perTarget.isEmpty()) return false;
        for (List<Sample> series : perTarget) {
            List<Sample> ordered = series.stream().sorted(Comparator.comparing(Sample::evidenceAt)).toList();
            int from = -1, to = -1;
            for (int i = 0; i < ordered.size(); i++) {
                Instant at = ordered.get(i).evidenceAt();
                if (!at.isAfter(dayStart)) from = i;
                if (to < 0 && !at.isBefore(dayEnd)) to = i;
            }
            if (from < 0 || to < 0) return false;
            for (int i = from + 1; i <= to; i++) {
                Sample previous = ordered.get(i - 1), sample = ordered.get(i);
                if (!PolicyCounterSampleRepository.CONTINUES.equals(sample.marker()) || sample.hits() != previous.hits()
                        || Duration.between(previous.evidenceAt(), sample.evidenceAt()).compareTo(maxGap) > 0) return false;
            }
        }
        return true;
    }
}
