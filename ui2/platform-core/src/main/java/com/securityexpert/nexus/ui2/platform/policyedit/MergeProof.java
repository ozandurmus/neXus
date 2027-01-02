package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The proof that a merged rule is not wider than its old rules together. Pure; every comparison of two cells is asked of the
 * caller, so the plan on the stored policy and the run on the manager's answers use this one search.
 *
 * <p>A connection that no old rule allows is missing from each of them in at least one cell. So for every way to name one such
 * cell per old rule it is asked whether each cell of the merged rule is inside what the cells named for it hold together. When
 * one is, that way holds no connection. The merged rule is not wider when this is so for all ways, and certainly wider when for
 * one way every named cell is certainly wider. This is exact for any number of old rules and of differing cells.</p>
 */
public final class MergeProof {

    /** Whether the merged rule's cell is inside what this cell of the named old rules holds together. */
    public interface Ask<R> {
        Containment.State inside(Containment.Part cell, List<R> named);
    }

    /** @param cells the cells of the first way that is not INSIDE, those of a WIDER way before the others; empty for INSIDE */
    public record Answer(Containment.State state, List<Containment.Part> cells) {
    }

    private static final List<Containment.Part> CELLS =
            List.of(Containment.Part.SOURCE, Containment.Part.DESTINATION, Containment.Part.SERVICE);
    private static final Containment.Conditions NO_CONDITION =
            new Containment.Conditions(List.of(), List.of(), List.of(), List.of(), "Accept", List.of());

    private MergeProof() {
    }

    public static <R> Answer notWider(List<R> old, Ask<R> ask) {
        if (old.isEmpty()) throw new IllegalArgumentException("a merge has old rules");
        var search = new Search<>(List.copyOf(old), ask);
        var state = search.from(0);
        return new Answer(state, state == Containment.State.INSIDE ? List.of() : List.copyOf(search.found));
    }

    /** Whether one cell is inside another, asked of {@link Containment} alone: every other part of the two rules is the same. */
    public static Containment.State inside(Containment.Part part, Containment.Cell now, Containment.Cell wide) {
        var any = Containment.Cell.of(List.of(ResolvedObject.ANY));
        var same = Containment.Cell.unchanged();
        return Containment.within(new Containment.Rule(part == Containment.Part.SOURCE ? wide : any,
                part == Containment.Part.DESTINATION ? wide : any, part == Containment.Part.SERVICE ? wide : any, NO_CONDITION))
                .prove(new Containment.Rule(part == Containment.Part.SOURCE ? now : same,
                        part == Containment.Part.DESTINATION ? now : same, part == Containment.Part.SERVICE ? now : same,
                        NO_CONDITION)).state();
    }

    /** Looks for a connection the merged rule allows and no old rule does. */
    private static final class Search<R> {
        private final List<R> old;
        private final Ask<R> ask;
        /** Per cell the old rules, by number, that are taken to miss the connection there. */
        private final List<List<Integer>> missing = List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
        private final Map<List<Integer>, Containment.State> asked = new HashMap<>();
        /** The cells of the first answer that is not INSIDE; those of a WIDER answer replace them. */
        private List<Containment.Part> found = List.of();

        private Search(List<R> old, Ask<R> ask) {
            this.old = old;
            this.ask = ask;
        }

        private Containment.State from(int next) {
            if (next == old.size()) return decided();
            var worst = Containment.State.INSIDE;
            for (int cell = 0; cell < CELLS.size(); cell++) {
                var here = missing.get(cell);
                here.add(next);
                // A cell that is already inside stays inside when more old rules are named for it.
                var state = ask(cell) == Containment.State.INSIDE ? Containment.State.INSIDE : from(next + 1);
                here.remove(here.size() - 1);
                if (state == Containment.State.WIDER) return state;
                if (state == Containment.State.CANNOT_TELL) worst = state;
            }
            return worst;
        }

        private Containment.State decided() {
            List<Containment.Part> named = new ArrayList<>(), open = new ArrayList<>();
            for (int cell = 0; cell < CELLS.size(); cell++) {
                if (missing.get(cell).isEmpty()) continue;
                named.add(CELLS.get(cell));
                if (ask(cell) == Containment.State.CANNOT_TELL) open.add(CELLS.get(cell));
            }
            if (open.isEmpty()) {
                found = named;
                return Containment.State.WIDER;
            }
            if (found.isEmpty()) found = open;
            return Containment.State.CANNOT_TELL;
        }

        private Containment.State ask(int cell) {
            List<Integer> key = new ArrayList<>(List.of(cell));
            key.addAll(missing.get(cell));
            var known = asked.get(key);
            if (known != null) return known;
            var state = ask.inside(CELLS.get(cell), missing.get(cell).stream().map(old::get).toList());
            asked.put(key, state);
            return state;
        }
    }
}
