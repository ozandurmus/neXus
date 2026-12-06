package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The distribution arithmetic of the backtest replay (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2: "median, p90 and
 * maximum"). Pure: integer counts in, nearest-rank percentiles out, the same rule {@link LogFindingReadService#percentile}
 * uses for the live alert-budget counters, so a replayed figure and a live figure are read the same way. No values is
 * {@code n = 0}: every figure is then absent (UNKNOWN), never 0.
 */
final class LogBacktestStats {
    private LogBacktestStats() {
    }

    /** {@code n} values; the figures are null when {@code n} is 0. */
    record Dist(int n, Integer median, Integer p90, Integer p95, Integer max) {
        static final Dist EMPTY = new Dist(0, null, null, null, null);

        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("n", n);
            m.put("median", median);
            m.put("p90", p90);
            m.put("p95", p95);
            m.put("max", max);
            return m;
        }
    }

    static Dist of(Collection<Integer> values) {
        if (values.isEmpty()) return Dist.EMPTY;
        List<Integer> sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        return new Dist(sorted.size(), rank(sorted, 50), rank(sorted, 90), rank(sorted, 95), sorted.get(sorted.size() - 1));
    }

    /** Nearest rank: the value at {@code ceil(percent / 100 * n)} (1-based) of the ascending list. */
    static int rank(List<Integer> sorted, int percent) {
        int index = (int) Math.ceil(percent / 100.0 * sorted.size()) - 1;
        return sorted.get(Math.max(0, Math.min(index, sorted.size() - 1)));
    }
}
