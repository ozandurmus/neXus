package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.Candidate;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.ItemRow;

/**
 * The stratified draw of the review sample (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 item 5), as a pure function
 * of the pool and the seed: no clock, no repository, no shared random source. The same pool and seed always give the same items.
 *
 * <p>The pool is ranked by the ordering key, highest first, ties by finding id. Three strata are drawn in this order and no
 * finding is drawn twice: {@code TOP_DECILE} (40 of the top ceil(n / 10) findings), {@code BOTTOM_HALF} (20 of the lowest
 * floor(n / 2) findings) and {@code RANDOM} (40 uniformly from every finding not yet drawn). A stratum holding fewer findings
 * than asked yields fewer items and is named in the shortfall note; nothing pads it.</p>
 *
 * <p>Representation (design: "every layer and severity represented"): after the three strata are drawn, every (layer, severity)
 * group present in the pool that the sample misses gets one finding of that group, swapped into the uniform stratum for a pick of
 * a group the sample holds more than once. That is the only departure from a plain uniform draw, and it happens only when a group
 * would otherwise be missing. A group that cannot be represented is named in the note.</p>
 */
final class ReviewSampleDraw {
    static final int TOP_ASKED = 40;
    static final int RANDOM_ASKED = 40;
    static final int BOTTOM_ASKED = 20;

    /** The items (each stratum ranked by key, highest first) and the shortfall note, or null when every stratum was filled and every group is represented. */
    record Result(List<ItemRow> items, String shortfallNote) {
    }

    private static final Comparator<Candidate> BY_KEY = Comparator.comparingDouble(Candidate::keyValue).reversed()
            .thenComparing(Candidate::findingId);

    private ReviewSampleDraw() {
    }

    static Result draw(List<Candidate> pool, long seed) {
        List<Candidate> ranked = new ArrayList<>(pool);
        ranked.sort(BY_KEY);
        int n = ranked.size();
        SplittableRandom root = new SplittableRandom(seed);
        SplittableRandom topRandom = root.split();
        SplittableRandom bottomRandom = root.split();
        SplittableRandom uniformRandom = root.split();
        SplittableRandom repairRandom = root.split();

        List<Candidate> topEligible = ranked.subList(0, (n + 9) / 10);
        List<Candidate> bottomEligible = ranked.subList(n - n / 2, n);
        List<Candidate> top = pick(topEligible, TOP_ASKED, topRandom);
        List<Candidate> bottom = pick(bottomEligible, BOTTOM_ASKED, bottomRandom);
        Set<String> drawn = new HashSet<>();
        top.forEach(c -> drawn.add(c.findingId()));
        bottom.forEach(c -> drawn.add(c.findingId()));
        List<Candidate> rest = new ArrayList<>();
        for (Candidate c : ranked) {
            if (!drawn.contains(c.findingId())) rest.add(c);
        }
        List<Candidate> uniform = pick(rest, RANDOM_ASKED, uniformRandom);

        List<String> notRepresented = represent(ranked, top, bottom, uniform, repairRandom);

        List<ItemRow> items = new ArrayList<>();
        addRanked(items, LogReviewSampleRepository.STRATUM_TOP_DECILE, top);
        addRanked(items, LogReviewSampleRepository.STRATUM_RANDOM, uniform);
        addRanked(items, LogReviewSampleRepository.STRATUM_BOTTOM_HALF, bottom);
        return new Result(items, note(top.size(), uniform.size(), bottom.size(), notRepresented));
    }

    private static String group(Candidate c) {
        return c.layer() + "/" + c.severity();
    }

    /** {@code k} of {@code eligible} uniformly (a partial Fisher-Yates shuffle of a copy), or all of it when it holds fewer. */
    private static List<Candidate> pick(List<Candidate> eligible, int k, SplittableRandom random) {
        List<Candidate> copy = new ArrayList<>(eligible);
        int take = Math.min(k, copy.size());
        for (int i = 0; i < take; i++) {
            int j = i + random.nextInt(copy.size() - i);
            Candidate t = copy.get(i);
            copy.set(i, copy.get(j));
            copy.set(j, t);
        }
        return new ArrayList<>(copy.subList(0, take));
    }

    /** Swaps a finding of each missing group into the uniform stratum; returns the groups that could not be represented. */
    private static List<String> represent(List<Candidate> ranked, List<Candidate> top, List<Candidate> bottom, List<Candidate> uniform,
            SplittableRandom random) {
        Map<String, Integer> inSample = new LinkedHashMap<>();
        for (List<Candidate> stratum : List.of(top, bottom, uniform)) {
            for (Candidate c : stratum) inSample.merge(group(c), 1, Integer::sum);
        }
        Set<String> drawn = new HashSet<>();
        for (List<Candidate> stratum : List.of(top, bottom, uniform)) stratum.forEach(c -> drawn.add(c.findingId()));
        Set<String> groups = new TreeSet<>();
        ranked.forEach(c -> groups.add(group(c)));
        List<String> notRepresented = new ArrayList<>();
        for (String g : groups) {
            if (inSample.containsKey(g)) continue;
            List<Candidate> candidates = new ArrayList<>();
            for (Candidate c : ranked) {
                if (group(c).equals(g) && !drawn.contains(c.findingId())) candidates.add(c);
            }
            // Victims: uniform picks of a group the sample holds more than once, so no other group is lost.
            List<Integer> victims = new ArrayList<>();
            for (int i = 0; i < uniform.size(); i++) {
                if (inSample.getOrDefault(group(uniform.get(i)), 0) >= 2) victims.add(i);
            }
            if (candidates.isEmpty() || victims.isEmpty()) {
                notRepresented.add(g);
                continue;
            }
            Candidate chosen = candidates.get(random.nextInt(candidates.size()));
            int at = victims.get(random.nextInt(victims.size()));
            Candidate out = uniform.get(at);
            uniform.set(at, chosen);
            drawn.remove(out.findingId());
            drawn.add(chosen.findingId());
            inSample.merge(group(out), -1, Integer::sum);
            inSample.merge(g, 1, Integer::sum);
        }
        return notRepresented;
    }

    private static void addRanked(List<ItemRow> items, String stratum, List<Candidate> picked) {
        List<Candidate> ordered = new ArrayList<>(picked);
        ordered.sort(BY_KEY);
        for (int i = 0; i < ordered.size(); i++) {
            Candidate c = ordered.get(i);
            items.add(new ItemRow(c.findingId(), stratum, i + 1, c.keyValue()));
        }
    }

    private static String note(int top, int uniform, int bottom, List<String> notRepresented) {
        List<String> parts = new ArrayList<>();
        if (top < TOP_ASKED) parts.add("TOP_DECILE held " + top + " of " + TOP_ASKED + " asked");
        if (uniform < RANDOM_ASKED) parts.add("RANDOM held " + uniform + " of " + RANDOM_ASKED + " asked");
        if (bottom < BOTTOM_ASKED) parts.add("BOTTOM_HALF held " + bottom + " of " + BOTTOM_ASKED + " asked");
        if (!notRepresented.isEmpty()) parts.add("not represented (layer/severity): " + String.join(", ", notRepresented));
        return parts.isEmpty() ? null : "Shortfall, nothing padded: " + String.join("; ", parts) + ".";
    }
}
