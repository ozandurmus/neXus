package com.securityexpert.nexus.ui2.service.device;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead;

/**
 * The line comparison of two stored versions of a switch configuration. Lines are compared as stored, inside the service, so a
 * changed secret shows as one line removed and one added; what leaves is the masked form only, which then reads the same on
 * both sides. The header lines written anew on every read are not compared.
 */
final class NxosConfigCompare {

    /** Above this many changed lines the order is not followed; the lines of each side that the other lacks are listed. */
    static final int MAX_EDITS = 3000;

    record Change(boolean added, NxosConfigMasker.Line line) {
    }

    /** @param ordered false when the versions differ too much to be compared in order */
    record Result(List<Change> changes, boolean ordered) {
    }

    private NxosConfigCompare() {
    }

    static Result compare(NxosConfigMasker.Masked from, NxosConfigMasker.Masked to) {
        List<NxosConfigMasker.Line> a = compared(from);
        List<NxosConfigMasker.Line> b = compared(to);
        int start = 0;
        while (start < a.size() && start < b.size() && a.get(start).raw().equals(b.get(start).raw())) start++;
        int endA = a.size();
        int endB = b.size();
        while (endA > start && endB > start && a.get(endA - 1).raw().equals(b.get(endB - 1).raw())) {
            endA--;
            endB--;
        }
        List<NxosConfigMasker.Line> left = a.subList(start, endA);
        List<NxosConfigMasker.Line> right = b.subList(start, endB);
        List<Change> ordered = myers(left, right);
        return ordered != null ? new Result(ordered, true) : new Result(unordered(left, right), false);
    }

    private static List<NxosConfigMasker.Line> compared(NxosConfigMasker.Masked masked) {
        return masked.lines().stream().filter(l -> !NxosSwitchConfigRead.isPerReadHeader(l.raw())).toList();
    }

    /** Myers' shortest edit script; null when it needs more than {@link #MAX_EDITS} edits. */
    private static List<Change> myers(List<NxosConfigMasker.Line> a, List<NxosConfigMasker.Line> b) {
        int n = a.size();
        int m = b.size();
        int max = Math.min(n + m, MAX_EDITS);
        int offset = max + 1;
        int[] v = new int[2 * max + 3];
        List<int[]> trace = new ArrayList<>();
        for (int d = 0; d <= max; d++) {
            for (int k = -d; k <= d; k += 2) {
                int x = k == -d || (k != d && v[offset + k - 1] < v[offset + k + 1]) ? v[offset + k + 1] : v[offset + k - 1] + 1;
                int y = x - k;
                while (x < n && y < m && a.get(x).raw().equals(b.get(y).raw())) {
                    x++;
                    y++;
                }
                v[offset + k] = x;
                if (x >= n && y >= m) {
                    return backtrack(a, b, trace, d);
                }
            }
            // The furthest x of each diagonal after d edits, from -d to d.
            trace.add(java.util.Arrays.copyOfRange(v, offset - d, offset + d + 1));
        }
        return null;
    }

    private static List<Change> backtrack(List<NxosConfigMasker.Line> a, List<NxosConfigMasker.Line> b, List<int[]> trace, int edits) {
        Deque<Change> changes = new ArrayDeque<>();
        int x = a.size();
        int y = b.size();
        for (int d = edits; d > 0; d--) {
            int[] previous = trace.get(d - 1);
            int k = x - y;
            boolean down = k == -d || (k != d && previous[k - 1 + d - 1] < previous[k + 1 + d - 1]);
            int previousK = down ? k + 1 : k - 1;
            int previousX = previous[previousK + d - 1];
            int previousY = previousX - previousK;
            if (down) {
                changes.addFirst(new Change(true, b.get(previousY)));
            } else {
                changes.addFirst(new Change(false, a.get(previousX)));
            }
            x = previousX;
            y = previousY;
        }
        return List.copyOf(changes);
    }

    private static List<Change> unordered(List<NxosConfigMasker.Line> a, List<NxosConfigMasker.Line> b) {
        List<Change> changes = new ArrayList<>(only(a, b, false));
        changes.addAll(only(b, a, true));
        return List.copyOf(changes);
    }

    /** The lines of one side that the other side holds fewer times. */
    private static List<Change> only(List<NxosConfigMasker.Line> side, List<NxosConfigMasker.Line> other, boolean added) {
        Map<String, Integer> left = new HashMap<>();
        other.forEach(line -> left.merge(line.raw(), 1, Integer::sum));
        List<Change> out = new ArrayList<>();
        for (NxosConfigMasker.Line line : side) {
            Integer count = left.get(line.raw());
            if (count == null || count == 0) {
                out.add(new Change(added, line));
            } else {
                left.put(line.raw(), count - 1);
            }
        }
        return out;
    }
}
