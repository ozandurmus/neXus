package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.CellKind;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Kpi;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.CoverageItem;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.FindingIdentity;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.Built;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.FindingRow;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.Inclusion;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.Input;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.MatrixCell;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.MatrixVersion;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.NotEvaluated;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.PolicyScope;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.Regulation;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.Summary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.ZoneDefinitionGapRow;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.Finding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.ResolutionReason;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixFindingLifecycle.Transition;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.PolicyInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.PolicyStaleness;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.RunState;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.StalenessThreshold;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Seeded oracle for the zone matrix evidence report builder {@link ZoneMatrixEvidenceReport}, the auditor-facing
 * artefact of {@code ZM-11}, {@code ZM-30} (title part) and {@code ZM-32}; controlling text
 * {@code docs/design/ZONE_MATRIX_CONTRACT.md} (FROZEN, revision 2) sections 6.1, 7.2 and 7.3 and the AGENTS.md
 * UNKNOWN / fail-closed and identity laws.
 *
 * <p><b>Method.</b> Two fixed seeds generate 600 {@link Input} objects (regulation, 0..12 matrix cells, 0..40 finding
 * rows, lifecycle objects, period bounds, null counts, policy scopes, zone definition gaps). The generator knows what it
 * wrote: every finding row carries its own lifecycle specification ({@code Lc}) and a unique rule label, and the
 * expectation of each property comes from that specification and the contract sentences, written again below as plain
 * loops. The builder's own helpers are called only where the assertion is about that helper
 * ({@code inclusion}, {@code title}, {@code confirmedLine}). Every failure prints the seed, the input index and a
 * compact description of the input. Synthetic data only: FW-TANGO-04 style policy names, zone names such as
 * {@code ZONE-ALPHA}, {@code 192.0.2.x} range texts and {@code 203.0.113.x} strings planted in {@code detail} and
 * {@code reason} as a control.</p>
 *
 * <p><b>How a period is read.</b> The contract (7.3) says "a from-to period" and the builder documents {@code from}
 * inclusive, {@code to} exclusive, a {@code null} bound as no bound. A finding belongs to {@code [from, to)} when it was
 * open at any time in it or was resolved within it; open means {@code [firstObservedAt, resolvedAt)} for a resolved
 * finding and {@code [firstObservedAt, infinity)} otherwise. Per Z-17 / Q15 A (contract 7.3), a <em>reversed</em> period
 * ({@code from} after {@code to}) is refused with {@link ZoneMatrixEvidenceReport#INVALID_PERIOD}, while an
 * <em>equal</em> period ({@code from == to}) is evaluated as an instant query.</p>
 *
 * <p>Nothing here touches a device, a database, a clock or a network; the build timestamp is a fixed constant.</p>
 */
class ZoneMatrixEvidenceReportOracleTest {
    private static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");
    private static final Instant T0 = Instant.parse("2026-11-01T00:00:00Z");
    private static final Duration TICK = Duration.ofHours(6);
    private static final long[] SEEDS = {20261129L, 7060901L};
    private static final int PER_SEED = 300;

    private static final List<String> ZONES = List.of("ZONE-ALPHA", "ZONE-BRAVO", "ZONE-CHARLIE", "ZONE-DELTA");
    private static final List<String> POLICIES = List.of("FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02", "CLS-ROMEO-01");
    private static final List<String> SEVERITIES = List.of("CRITICAL", "HIGH", "MEDIUM", "LOW");
    private static final List<String> OUTSIDE_FLAGS = List.of("DENIED_BY_OTHER_ORDERED_LAYER", "OTHER_ORDERED_LAYERS_UNKNOWN");
    private static final List<String> REAL_FLAGS = List.of("DENIED_BY_OTHER_ORDERED_LAYER", "OTHER_ORDERED_LAYERS_UNKNOWN",
            "COVERED_BY_EARLIER_DENY", "BECAME_UNDECIDED", "CONDITIONAL_TIME");
    /** Identity-law probe: not one of the two outside-headline flags. */
    private static final String LOWER_FLAG = "denied_by_other_ordered_layer";
    private static final Pattern FORBIDDEN_CLAIM = Pattern.compile("(?i)bddk\\s*(compliant|pass|score)|score|%");
    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}");

    // ------------------------------------------------------------------ generated input

    /** What the generator wrote for one lifecycle object. {@code present == false} is a {@code null} lifecycle. */
    private record Lc(boolean present, boolean resolved, Instant first, Instant anyVersion, Instant last,
            Instant resolvedAt, ResolutionReason reason) {}

    private record Item(int idx, FindingRow row, Lc lc) {
        String label() {
            return row.rule();
        }
    }

    private record Gen(long seed, int index, Input input, List<Item> items, String desc) {
        String where() {
            return "seed=" + seed + " index=" + index + " input={" + desc + "}";
        }
    }

    private static final List<String> OPERATOR_TEXT = java.util.Arrays.asList("plain text", " padded text ", "=cmd 1+1",
            "+SUM(1)", "-x", "@y", "a,b;c", "quote \" here", "tab\tin", "line1\nline2", "  ");

    private static final Map<Gen, Built> BUILT = new java.util.IdentityHashMap<>();
    private static final List<Gen> ALL = generateAll();

    private static Built built(Gen g) {
        synchronized (BUILT) {
            return BUILT.computeIfAbsent(g, k -> ZoneMatrixEvidenceReport.build(g.input(), NOW));
        }
    }

    private static List<Gen> generateAll() {
        List<Gen> out = new ArrayList<>();
        for (long seed : SEEDS) {
            Random r = new Random(seed);
            for (int i = 0; i < PER_SEED; i++) {
                out.add(generate(seed, i, r));
            }
        }
        return out;
    }

    private static boolean chance(Random r, int percent) {
        return r.nextInt(100) < percent;
    }

    private static <T> T pick(Random r, List<T> list) {
        return list.get(r.nextInt(list.size()));
    }

    private static Instant tick(int n) {
        return T0.plus(TICK.multipliedBy(n));
    }

    private static Gen generate(long seed, int index, Random r) {
        // ---- regulation
        Regulation regulation;
        String regKind;
        int rg = r.nextInt(100);
        if (rg < 8) {
            regulation = null;
            regKind = "null";
        } else if (rg < 12) {
            regulation = new Regulation(null, null);
            regKind = "nullnull";
        } else if (rg < 15) {
            regulation = new Regulation("   ", "2026-01-0" + (1 + r.nextInt(9)));
            regKind = "blankTitle";
        } else if (rg < 18) {
            regulation = new Regulation("Synthetic Regulation " + r.nextInt(50), "  ");
            regKind = "blankDate";
        } else if (rg < 20) {
            regulation = new Regulation("Synthetic Regulation " + r.nextInt(50), null);
            regKind = "nullDate";
        } else {
            String pad = chance(r, 30) ? " " : "";
            regulation = new Regulation(pad + "Synthetic Regulation " + r.nextInt(50) + pad, pad + "2026-01-0" + (1 + r.nextInt(9)));
            regKind = "named";
        }

        // ---- matrix cells: a profile steers how often every referenced cell is exactly CONFIRMED
        int cellCount = r.nextInt(13);
        boolean allConfirmedProfile = chance(r, 62);
        List<MatrixCell> cells = new ArrayList<>();
        boolean referencedOne = false;
        for (int i = 0; i < cellCount; i++) {
            boolean forceRef = allConfirmedProfile && !referencedOne && i == cellCount - 1;
            String ref = forceRef ? "REF-" + r.nextInt(99) : pickReference(r);
            boolean carries = ref != null && !ref.isBlank();
            if (carries) {
                referencedOne = true;
            }
            String status = allConfirmedProfile && carries ? "CONFIRMED" : pickStatus(r);
            boolean confirmed = "CONFIRMED".equals(status);
            cells.add(new MatrixCell(
                    chance(r, 4) ? pick(r, java.util.Arrays.asList(null, "", " ")) : pick(r, ZONES),
                    chance(r, 4) ? pick(r, java.util.Arrays.asList(null, "", " ")) : pick(r, ZONES),
                    chance(r, 5) ? pick(r, java.util.Arrays.asList(null, "")) : pick(r, List.of("DENY_ALL", "ALLOW_LISTED")),
                    chance(r, 50) ? List.of() : r.nextBoolean() ? List.of("tcp/443") : List.of("tcp/443", "udp/53", "set:SET-1"),
                    chance(r, 8) ? pick(r, java.util.Arrays.asList(null, " ")) : pick(r, SEVERITIES),
                    ref, status,
                    confirmed ? pick(r, List.of("compliance-user-1", " compliance-user-2 ", "=cmd user")) : pick(r, java.util.Arrays.asList(null, "")),
                    confirmed ? pick(r, java.util.Arrays.asList("2026-11-20T10:00:00Z", " 2026-11-21 ", null)) : pick(r, java.util.Arrays.asList(null, ""))));
        }

        // ---- finding rows
        int rowCount = r.nextInt(41);
        List<Item> items = new ArrayList<>();
        List<Instant> dates = new ArrayList<>();
        for (int i = 0; i < rowCount; i++) {
            Lc lc = lifecycle(r);
            for (Instant d : new Instant[]{lc.first(), lc.resolvedAt()}) {
                if (d != null) {
                    dates.add(d);
                }
            }
            items.add(new Item(i, findingRow(r, i, lc), lc));
        }

        // ---- period
        Instant from = null;
        Instant to = null;
        String periodKind;
        int pm = r.nextInt(100);
        if (pm < 12) {
            periodKind = "none";
        } else if (pm < 22) {
            from = pickInstant(r, dates);
            periodKind = "fromOnly";
        } else if (pm < 32) {
            to = pickInstant(r, dates);
            periodKind = "toOnly";
        } else if (pm < 52) {
            from = pickInstant(r, dates);
            to = from;
            periodKind = "equal";
        } else {
            Instant a = pickInstant(r, dates);
            Instant b = pickInstant(r, dates);
            Instant hi = a.isAfter(b) ? a : b;
            Instant lo = a.isAfter(b) ? b : a;
            if (hi.equals(lo)) {
                hi = lo.plus(TICK);
            }
            from = lo;
            to = hi;
            periodKind = "normal";
        }

        // ---- the rest of the input
        MatrixVersion version = chance(r, 10) ? null : new MatrixVersion(
                chance(r, 15) ? null : 1 + r.nextInt(9),
                pick(r, java.util.Arrays.asList(null, "", "0123456789abcdef-synthetic-hash")),
                chance(r, 15) ? null : tick(r.nextInt(30)),
                chance(r, 25) ? List.of() : List.of("editor-1", "editor-2"),
                pick(r, java.util.Arrays.asList(null, "publisher-1")),
                pick(r, java.util.Arrays.asList(null, "", "neXus segmentation template (proposal) rev 1")),
                pick(r, java.util.Arrays.asList(null, "", "DENY_ALL")),
                pick(r, java.util.Arrays.asList(null, "MEDIUM")));
        StalenessThreshold threshold = chance(r, 15) ? null
                : chance(r, 50) ? ZoneMatrixStaleness.INTERIM_PO_2026_11_23
                : new StalenessThreshold(Duration.ofHours(1 + r.nextInt(72)), "bank input");

        int policyCount = r.nextInt(5);
        List<PolicyScope> policies = new ArrayList<>();
        for (int i = 0; i < policyCount; i++) {
            policies.add(policyScope(r, i, threshold));
        }
        int neCount = r.nextInt(4);
        List<NotEvaluated> notEvaluated = new ArrayList<>();
        for (int i = 0; i < neCount; i++) {
            notEvaluated.add(new NotEvaluated(pick(r, java.util.Arrays.asList("Vendor-X", null, " ")),
                    pick(r, java.util.Arrays.asList("VENDOR", "DEVICE", null)),
                    pick(r, java.util.Arrays.asList("policy not collected", "", null))));
        }
        int gapCount = r.nextInt(5);
        List<ZoneDefinitionGapRow> gaps = new ArrayList<>();
        for (int i = 0; i < gapCount; i++) {
            List<String> ranges = chance(r, 40) ? null : chance(r, 20) ? List.of()
                    : r.nextBoolean() ? List.of("192.0.2.0/25") : List.of("192.0.2.0/25", "198.51.100.0/24");
            gaps.add(new ZoneDefinitionGapRow(pick(r, POLICIES), "G" + i, pick(r, OPERATOR_TEXT), r.nextInt(6), ranges));
        }
        boolean gapsComplete = r.nextBoolean();
        Summary summary = chance(r, 15) ? null : new Summary(
                pick(r, java.util.Arrays.asList(null, "", "  ", "at least 3 rules violate the zone matrix (v7) across 2 zone pairs")),
                pick(r, java.util.Arrays.asList(null, "", "+1 outside the headline (other ordered layer denies or unknown)")));

        List<FindingRow> rows = items.stream().map(Item::row).toList();
        Input input = new Input(
                pick(r, java.util.Arrays.asList(null, "", "1.2.3-synthetic")),
                pick(r, java.util.Arrays.asList(null, "report-user-1")),
                pick(r, java.util.Arrays.asList(null, "MASKED", "RAW")),
                from, to,
                pick(r, java.util.Arrays.asList(null, "", "policy FW-TANGO-04")),
                chance(r, 25) ? null : r.nextInt(60), chance(r, 25) ? null : r.nextInt(120),
                regulation, version, cells, threshold, policies, notEvaluated, summary, rows, gaps, gapsComplete);

        String desc = "reg=" + regKind + " cells=[" + cells.stream().map(c -> (c.regulationReference() == null ? "~"
                : c.regulationReference().isBlank() ? "_" : "R") + "/" + c.referenceStatus()).collect(Collectors.joining(","))
                + "] period=" + periodKind + "[" + from + "," + to + ") rows=[" + items.stream().map(it -> it.idx() + ":"
                + it.row().outcome() + "/" + it.row().severity() + "/" + lcText(it.lc())).collect(Collectors.joining(" "))
                + "] gaps=" + gapCount + "/" + gapsComplete;
        return new Gen(seed, index, input, items, desc);
    }

    private static String lcText(Lc lc) {
        if (!lc.present()) {
            return "-";
        }
        return (lc.resolved() ? "R" : "O") + "(" + lc.first() + ".." + lc.resolvedAt() + ")";
    }


    private static String pickReference(Random r) {
        List<String> pool = java.util.Arrays.asList(null, "", "   ", "REF-12", " REF-12 ", "=REF-12", "REF, art. 3",
                "\"REF\"", "-REF-4", "@REF");
        return pick(r, pool);
    }

    private static String pickStatus(Random r) {
        List<String> pool = java.util.Arrays.asList("EMPTY", "PROPOSED", "CONFIRMED", "CONFIRMED", "confirmed",
                " CONFIRMED ", null, "");
        return pick(r, pool);
    }

    private static Instant pickInstant(Random r, List<Instant> dates) {
        if (!dates.isEmpty() && chance(r, 55)) {
            return pick(r, dates);
        }
        return tick(r.nextInt(48));
    }

    private static Lc lifecycle(Random r) {
        int k = r.nextInt(100);
        if (k < 10) {
            return new Lc(false, false, null, null, null, null, null);
        }
        Instant first = tick(r.nextInt(41));
        Instant any = chance(r, 80) ? first.minus(TICK.multipliedBy(r.nextInt(5))) : null;
        Instant last = chance(r, 85) ? first.plus(TICK.multipliedBy(r.nextInt(8))) : null;
        ResolutionReason reason = chance(r, 80) ? pick(r, List.of(ResolutionReason.values())) : null;
        if (k < 40) {
            return new Lc(true, false, first, any, last, null, null);
        }
        if (k < 46) {
            return new Lc(true, false, null, any, last, null, null);
        }
        if (k < 70) {
            return new Lc(true, true, first, any, last, first.plus(TICK.multipliedBy(1 + r.nextInt(12))), reason);
        }
        if (k < 76) {
            return new Lc(true, true, chance(r, 50) ? first : null, any, last, null, reason);
        }
        if (k < 81) {
            return new Lc(true, true, null, any, last, first, reason);
        }
        if (k < 87) {
            return new Lc(true, true, first.plus(TICK.multipliedBy(1 + r.nextInt(6))), any, last, first, reason);
        }
        if (k < 90) {
            return new Lc(true, true, first, any, last, first, reason);
        }
        return new Lc(true, false, first, any, last, null, null);
    }

    private static Finding lifecycleObject(int idx, Lc lc, Random r) {
        if (!lc.present()) {
            return null;
        }
        Transition t = lc.resolved() ? Transition.RESOLVED
                : pick(r, List.of(Transition.NEW, Transition.REPRODUCED, Transition.BECAME_UNDECIDED, Transition.STILL_OPEN_NOT_COLLECTED));
        return new Finding(new FindingIdentity("POL-1", "uid-" + idx, List.of(), List.of("ZONE-ALPHA->ZONE-BRAVO")), t,
                "VIOLATION", "reason", Set.of(), lc.first(), lc.anyVersion(), Map.of(), lc.last(), "ver-1", lc.reason(),
                lc.resolvedAt(), null, null, null);
    }

    private static FindingRow findingRow(Random r, int idx, Lc lc) {
        int o = r.nextInt(100);
        String outcome = o < 58 ? "VIOLATION" : o < 75 ? "NOT_EVALUABLE" : o < 91 ? "UNKNOWN"
                : o < 94 ? "violation" : o < 97 ? "MAYBE" : o < 98 ? null : " ";
        String severity = chance(r, 88) ? pick(r, SEVERITIES) : pick(r, java.util.Arrays.asList(null, "", "SEVERE", "high"));
        List<String> flags = new ArrayList<>();
        int fc = chance(r, 55) ? 0 : 1 + r.nextInt(2);
        for (int i = 0; i < fc; i++) {
            String f = chance(r, 6) ? LOWER_FLAG : pick(r, REAL_FLAGS);
            if (!flags.contains(f)) {
                flags.add(f);
            }
        }
        List<String> cells = new ArrayList<>();
        int cc = r.nextInt(4);
        for (int i = 0; i < cc; i++) {
            String c = chance(r, 3) ? "" : pick(r, ZONES) + " -> " + pick(r, ZONES);
            if (!cells.contains(c)) {
                cells.add(c);
            }
        }
        String policy = chance(r, 90) ? pick(r, POLICIES) : pick(r, java.util.Arrays.asList(null, "  "));
        String reason = pick(r, java.util.Arrays.asList("reason text", " padded reason ", "blocked by 203.0.113.7", null, "",
                "=cmd reason", "reason 203.0.113.45 and 203.0.113.46"));
        String detail = pick(r, java.util.Arrays.asList(null, "", "services outside the cell: tcp/22", " padded detail ",
                "=cmd detail 1", "witness-free detail 203.0.113.9", "a,b;c \"q\"", "line1\nline2", "+1 detail", "@detail"));
        return new FindingRow(policy, "R" + idx, cells, severity, outcome, reason, flags, detail,
                lifecycleObject(idx, lc, r));
    }

    private static PolicyScope policyScope(Random r, int i, StalenessThreshold threshold) {
        PolicyStaleness s = null;
        if (!chance(r, 15)) {
            String collected = pick(r, java.util.Arrays.asList(null, "2026-11-25T11:00:00Z", "garbage", "2026-12-25T00:00:00Z",
                    "2026-11-20T11:00:00Z"));
            RunState state = pick(r, java.util.Arrays.asList(null, RunState.RUNNING, RunState.COMPLETE, RunState.FAILED));
            String cited = pick(r, java.util.Arrays.asList(null, "v1", "v2"));
            String active = pick(r, java.util.Arrays.asList(null, "v1", "v2"));
            s = ZoneMatrixStaleness.assess(new PolicyInput("POL-" + i, collected, state, cited, active), NOW,
                    threshold == null ? ZoneMatrixStaleness.INTERIM_PO_2026_11_23 : threshold);
        }
        List<CoverageItem> items = new ArrayList<>();
        int n = r.nextInt(3);
        for (int k = 0; k < n; k++) {
            items.add(new CoverageItem(pick(r, java.util.Arrays.asList("DEFAULT_RULES_NOT_COLLECTED", null, "")),
                    pick(r, java.util.Arrays.asList("default rules were not collected", null))));
        }
        return new PolicyScope(pick(r, java.util.Arrays.asList("FW-TANGO-04", "FW-JULIET-06", null, " ")),
                pick(r, java.util.Arrays.asList("VendorX", null)),
                chance(r, 30) ? List.of() : List.of("FW-TANGO-04-A", "FW-TANGO-04-B"),
                chance(r, 20) ? null : tick(r.nextInt(40)), chance(r, 30) ? null : tick(r.nextInt(40)), s,
                chance(r, 25) ? null : 1 + r.nextInt(9),
                pick(r, java.util.Arrays.asList("COMPLETE", "INCOMPLETE", null, "complete", " COMPLETE", "PARTIAL", "")), items,
                chance(r, 30) ? null : r.nextInt(50));
    }

    // ------------------------------------------------------------------ the independent models

    private enum Inc { IN, OUT, UNDEC }

    private static Inc map(Inclusion i) {
        return switch (i) {
            case IN_PERIOD -> Inc.IN;
            case OUTSIDE_PERIOD -> Inc.OUT;
            case UNDECIDABLE -> Inc.UNDEC;
        };
    }

    private static boolean reversed(Instant from, Instant to) {
        return from != null && to != null && from.isAfter(to);
    }

    /**
     * Period membership written from the contract sentence (7.3 "findings open at any time in the period and findings
     * resolved within it"). Valid for a period with a lower bound before the upper one, or a missing bound. Dates the
     * decision needs: {@code resolvedAt} for every resolved finding; {@code firstObservedAt} unless the finding was
     * resolved before the period or inside it. Dates that contradict each other (resolved before first observed) cannot
     * be placed on a timeline.
     */
    private static Inc model(Lc lc, Instant from, Instant to) {
        if (from == null && to == null) {
            return Inc.IN;
        }
        if (!lc.present()) {
            return Inc.UNDEC;
        }
        Instant first = lc.first();
        Instant res = lc.resolvedAt();
        if (lc.resolved()) {
            if (res == null) {
                return Inc.UNDEC;
            }
            if (first != null && res.isBefore(first)) {
                return Inc.UNDEC;
            }
            boolean resolvedWithin = (from == null || !res.isBefore(from)) && (to == null || res.isBefore(to));
            if (resolvedWithin) {
                return Inc.IN;
            }
            if (from != null && res.isBefore(from)) {
                return Inc.OUT; // open interval ended before the period began
            }
            // resolved at or after the period end: open during the period only when it started before the end
            if (first == null) {
                return Inc.UNDEC;
            }
            return first.isBefore(to) ? Inc.IN : Inc.OUT;
        }
        if (first == null) {
            return Inc.UNDEC;
        }
        if (to == null) {
            return Inc.IN; // open without end, the period has no upper bound
        }
        return first.isBefore(to) ? Inc.IN : Inc.OUT;
    }

    /** Cases no reading of the period can decide from the lifecycle alone; never {@code OUTSIDE_PERIOD}. */
    private static boolean dataUndecidable(Lc lc, Instant from, Instant to) {
        if (from == null && to == null) {
            return false;
        }
        if (!lc.present()) {
            return true;
        }
        return lc.resolved() && (lc.resolvedAt() == null
                || (lc.first() != null && lc.resolvedAt().isBefore(lc.first())));
    }

    /** Inclusion used to predict the report rows (equal periods follow the same instant-query model). */
    private static Inc expectedInc(Gen g, Item it) {
        return model(it.lc(), g.input().periodFrom(), g.input().periodTo());
    }

    private static boolean carriesReference(MatrixCell c) {
        return c.regulationReference() != null && !c.regulationReference().isBlank();
    }

    private static boolean bddkEarnedModel(Input in) {
        Regulation reg = in.regulation();
        if (reg == null || reg.title() == null || reg.title().isBlank() || reg.date() == null || reg.date().isBlank()) {
            return false;
        }
        int referenced = 0;
        for (MatrixCell c : in.cells()) {
            if (carriesReference(c)) {
                referenced++;
                if (!"CONFIRMED".equals(c.referenceStatus())) {
                    return false;
                }
            }
        }
        return referenced > 0;
    }

    private static String orUnknown(String s) {
        return s == null || s.isBlank() ? "UNKNOWN" : s;
    }

    private static String asEntered(String s) {
        return s == null ? "" : s;
    }

    private static int rankOf(List<String> order, String v) {
        int i = v == null ? -1 : order.indexOf(v);
        return i < 0 ? order.size() : i;
    }

    // ------------------------------------------------------------------ plumbing

    private static final Map<String, Integer> CASES = new TreeMap<>();

    private static void check(Gen g, String prop, boolean cond, Supplier<String> msg) {
        CASES.merge(prop, 1, Integer::sum);
        if (!cond) {
            throw new AssertionError("[" + prop + "] " + msg.get() + "\n  " + g.where());
        }
    }

    private static void report(String property, int cases) {
        System.out.println("ORACLE " + property + " inputs=" + cases + " assertions=" + CASES.get(property.substring(0, 2)));
    }

    private static Section section(Built b, String id) {
        return b.sections().stream().filter(s -> s.id().equals(id)).findFirst().orElseThrow();
    }

    private static Table table(Built b, String id) {
        return b.sections().stream().flatMap(s -> s.tables().stream()).filter(t -> t.id().equals(id)).findFirst()
                .orElseThrow(() -> new AssertionError("no table " + id));
    }

    private static int col(Table t, String key) {
        for (int i = 0; i < t.columns().size(); i++) {
            if (t.columns().get(i).key().equals(key)) {
                return i;
            }
        }
        throw new AssertionError("no column " + key);
    }

    private static List<String> column(Table t, String key) {
        int c = col(t, key);
        return t.rows().stream().map(r -> r.get(c).text()).toList();
    }

    /** Value of the key-value row of a two-column table whose field starts with the prefix. */
    private static String kv(Built b, String tableId, String prefix) {
        List<String> found = new ArrayList<>();
        for (List<Cell> row : table(b, tableId).rows()) {
            if (row.get(0).text().startsWith(prefix)) {
                found.add(row.get(1).text());
            }
        }
        if (found.size() != 1) {
            throw new AssertionError("expected one row starting with '" + prefix + "', found " + found.size());
        }
        return found.get(0);
    }

    private static List<String> allStrings(Built built) {
        List<String> out = new ArrayList<>();
        out.add(built.title());
        out.addAll(built.notices());
        for (Section s : built.sections()) {
            out.add(s.title());
            out.addAll(s.notes());
            for (Kpi k : s.kpis()) {
                out.add(k.label());
                out.add(k.value());
            }
            for (Table t : s.tables()) {
                out.add(t.title());
                out.add(t.emptyText());
                t.columns().forEach(c -> out.add(c.label()));
                t.rows().forEach(r -> r.forEach(c -> out.add(c.text())));
            }
        }
        return out;
    }

    private static Map<String, List<Cell>> findingRowsByLabel(Gen g, Built b) {
        Table t = table(b, "findings");
        int rule = col(t, "rule");
        Map<String, List<Cell>> out = new LinkedHashMap<>();
        for (List<Cell> row : t.rows()) {
            String label = row.get(rule).text();
            check(g, "internal", out.put(label, row) == null, () -> "duplicate finding row label " + label);
        }
        return out;
    }

    private static Input withFindings(Input in, List<FindingRow> rows) {
        return new Input(in.productVersion(), in.generatedBy(), in.viewLabel(), in.periodFrom(), in.periodTo(),
                in.filterDescription(), in.filteredFindingCount(), in.wholeScopeFindingCount(), in.regulation(),
                in.version(), in.cells(), in.threshold(), in.policies(), in.notEvaluated(), in.summary(), rows,
                in.zoneDefinitionGaps(), in.zoneDefinitionGapsComplete());
    }

    private static Input withCells(Input in, List<MatrixCell> cells) {
        return new Input(in.productVersion(), in.generatedBy(), in.viewLabel(), in.periodFrom(), in.periodTo(),
                in.filterDescription(), in.filteredFindingCount(), in.wholeScopeFindingCount(), in.regulation(),
                in.version(), cells, in.threshold(), in.policies(), in.notEvaluated(), in.summary(), in.findings(),
                in.zoneDefinitionGaps(), in.zoneDefinitionGapsComplete());
    }

    // ------------------------------------------------------------------ properties

    /** P1: the BDDK title rule (6.1, ZM-30) and no claim of compliance, pass, score or percentage anywhere. */
    @Test
    void p1_titleFollowsTheBddkRuleAndNoStringClaimsComplianceOrAScore() {
        int cases = 0;
        for (Gen g : ALL) {
            Input in = g.input();
            Built b = built(g);
            boolean earned = bddkEarnedModel(in);
            check(g, "P1", ZoneMatrixEvidenceReport.title(in.regulation(), in.cells()).equals(b.title()), () -> "build title differs from title()");
            if (earned) {
                check(g, "P1", b.title().startsWith(ZoneMatrixEvidenceReport.GENERIC_TITLE) && b.title().contains("BDDK")
                                && b.title().contains(in.regulation().title().strip()) && b.title().contains(in.regulation().date().strip()),
                        () -> "named, referenced and all confirmed must earn BDDK with title and date: " + b.title());
                for (String s : allStrings(b)) {
                    check(g, "P1", !s.contains("BDDK") || s.equals(b.title()), () -> "BDDK outside the title: " + s);
                }
            } else {
                check(g, "P1", ZoneMatrixEvidenceReport.GENERIC_TITLE.equals(b.title()), () -> "generic title expected: " + b.title());
                for (String s : allStrings(b)) {
                    check(g, "P1", !s.toLowerCase().contains("bddk"), () -> "BDDK must not appear while the rule is not met: " + s);
                }
                check(g, "P1", b.notices().get(0).startsWith("The title does not name the regulation: ")
                        && b.notices().get(0).length() > "The title does not name the regulation: .".length(),
                        () -> "a generic title must say why: " + b.notices().get(0));
            }
            for (String s : allStrings(b)) {
                check(g, "P1", !FORBIDDEN_CLAIM.matcher(s).find(), () -> "forbidden claim in: " + s);
            }
            cases++;
        }
        report("P1 title and no claim", cases);
    }

    /** P2: "N of M cells confirmed by compliance". */
    @Test
    void p2_confirmedLineCountsReferencedCellsAndCellsExactlyConfirmed() {
        int cases = 0;
        for (Gen g : ALL) {
            Input in = g.input();
            int m = 0;
            int n = 0;
            for (MatrixCell c : in.cells()) {
                if (c.regulationReference() != null && !c.regulationReference().isBlank()) {
                    m++;
                    if ("CONFIRMED".equals(c.referenceStatus())) {
                        n++;
                    }
                }
            }
            String expected = n + " of " + m + " cells confirmed by compliance";
            check(g, "P2", expected.equals(ZoneMatrixEvidenceReport.confirmedLine(in.cells())), () -> "confirmedLine differs from " + expected);
            check(g, "P2", expected.equals(kv(built(g), "header", "Cells confirmed by compliance")), () -> "header cell differs from " + expected);
            cases++;
        }
        report("P2 confirmed line", cases);
    }

    /** P3: period membership on every generated finding against its own period and a set of boundary periods. */
    @Test
    void p3_periodMembershipFollowsTheModelAndUndecidableIsNeverOutside() {
        int cases = 0;
        int inputs = 0;
        for (Gen g : ALL) {
            for (Item it : g.items()) {
                Finding f = it.row().lifecycle();
                List<Instant> bounds = new ArrayList<>();
                bounds.add(null);
                bounds.add(g.input().periodFrom());
                bounds.add(g.input().periodTo());
                for (Instant d : new Instant[]{it.lc().first(), it.lc().resolvedAt()}) {
                    if (d != null) {
                        bounds.add(d.minus(TICK));
                        bounds.add(d);
                        bounds.add(d.plus(TICK));
                    }
                }
                for (Instant from : bounds) {
                    for (Instant to : bounds) {
                        if (reversed(from, to)) {
                            var refused = assertThrows(ZoneMatrixService.Refused.class,
                                    () -> ZoneMatrixEvidenceReport.inclusion(f, from, to));
                            check(g, "P3", refused.status == 400 && ZoneMatrixEvidenceReport.INVALID_PERIOD.equals(refused.code),
                                    () -> "reversed period [" + from + "," + to + ") must be refused with 400 INVALID_PERIOD, got "
                                            + refused.status + " " + refused.code);
                            var refusedIn = assertThrows(ZoneMatrixService.Refused.class,
                                    () -> ZoneMatrixEvidenceReport.inPeriod(f, from, to));
                            check(g, "P3", refusedIn.status == 400 && ZoneMatrixEvidenceReport.INVALID_PERIOD.equals(refusedIn.code),
                                    () -> "inPeriod on reversed period must be refused with 400 INVALID_PERIOD");
                            cases++;
                            continue;
                        }
                        Inc code = map(ZoneMatrixEvidenceReport.inclusion(f, from, to));
                        if (dataUndecidable(it.lc(), from, to)) {
                            check(g, "P3", code == Inc.UNDEC, () -> "row " + it.idx() + " " + lcText(it.lc()) + " period [" + from + "," + to
                                    + ") cannot be decided from its dates but the builder answers " + code);
                        } else {
                            Inc expected = model(it.lc(), from, to);
                            check(g, "P3", code == expected, () -> "row " + it.idx() + " " + lcText(it.lc()) + " period [" + from + "," + to
                                    + ") model " + expected + " builder " + code);
                        }
                        check(g, "P3", ZoneMatrixEvidenceReport.inPeriod(f, from, to) == (code != Inc.OUT),
                                () -> "inPeriod disagrees with inclusion for row " + it.idx());
                        cases++;
                    }
                }
            }
            inputs++;
        }
        System.out.println("ORACLE P3 period membership inputs=" + inputs + " finding-period cases=" + cases + " assertions="
                + CASES.get("P3"));
        assertEquals(ALL.size(), inputs);
    }

    /** P4: nothing dropped, the notices and the findings note state the same counts, no cap. */
    @Test
    void p4_everyRowThatIsNotOutsideThePeriodIsListedAndTheCountsAgree() {
        int cases = 0;
        Pattern periodNotice = Pattern.compile("Period filter: (\\d+) finding rows are listed .*?; (\\d+) rows are outside the "
                + "period and not listed; (\\d+) of the listed rows are kept");
        for (Gen g : ALL) {
            Built b = built(g);
            List<String> expectedLabels = new ArrayList<>();
            int outside = 0;
            int undecided = 0;
            for (Item it : g.items()) {
                Inc inc = expectedInc(g, it);
                if (inc == Inc.OUT) {
                    outside++;
                } else {
                    expectedLabels.add(it.label());
                    if (inc == Inc.UNDEC) {
                        undecided++;
                    }
                }
            }
            Table findings = table(b, "findings");
            List<String> listed = column(findings, "rule");
            check(g, "P4", listed.size() == expectedLabels.size(), () -> "listed rows " + listed.size() + " expected " + expectedLabels.size());
            check(g, "P4", new HashSet<>(listed).equals(new HashSet<>(expectedLabels)) && listed.size() == new HashSet<>(listed).size(),
                    () -> "listed rows differ from the expected set: " + listed + " vs " + expectedLabels);
            for (Item it : g.items()) {
                String o = it.row().outcome();
                if (("NOT_EVALUABLE".equals(o) || "UNKNOWN".equals(o)) && expectedInc(g, it) != Inc.OUT) {
                    check(g, "P4", listed.contains(it.label()), () -> "undecided row " + it.label() + " (" + o + ") was dropped");
                }
            }
            check(g, "P4", g.items().size() == listed.size() + outside, () -> "listed + outside must be every input row");
            final int outsideF = outside;
            final int undecidedF = undecided;
            Section fs = section(b, "findings");
            check(g, "P4", fs.notes().get(0).startsWith(listed.size() + " finding rows are listed")
                            && fs.notes().get(0).contains("none is capped"), () -> "findings note: " + fs.notes().get(0));
            check(g, "P4", fs.notes().get(1).startsWith(outsideF + " rows supplied by the caller are outside the period"),
                    () -> "findings note outside count: " + fs.notes().get(1));
            if (g.input().periodFrom() != null || g.input().periodTo() != null) {
                String notice = b.notices().stream().filter(n -> n.startsWith("Period filter")).findFirst().orElse("");
                Matcher m = periodNotice.matcher(notice);
                check(g, "P4", m.find(), () -> "no period notice with counts: " + b.notices());
                check(g, "P4", Integer.parseInt(m.group(1)) == listed.size() && Integer.parseInt(m.group(2)) == outsideF
                                && Integer.parseInt(m.group(3)) == undecidedF,
                        () -> "notice counts differ: " + notice + " vs listed " + listed.size() + " outside " + outsideF + " kept " + undecidedF);
            } else {
                check(g, "P4", outside == 0 && b.notices().stream().noneMatch(n -> n.startsWith("Period filter")),
                        () -> "no period: nothing may be outside and no period notice is expected");
            }
            for (String s : allStrings(b)) {
                check(g, "P4", !Pattern.compile("\\+\\d+ more").matcher(s).find(), () -> "a cap marker in: " + s);
            }
            cases++;
        }
        report("P4 nothing dropped", cases);
    }

    /** P5: count conservation in the summary and the headline membership label. */
    @Test
    void p5_summaryCountsAreConservedAndAnUndecidedRowNeverCountsTowardTheHeadline() {
        int cases = 0;
        List<String> outcomeOrder = List.of("VIOLATION", "NOT_EVALUABLE", "UNKNOWN");
        for (Gen g : ALL) {
            Built b = built(g);
            List<Item> kept = g.items().stream().filter(it -> expectedInc(g, it) != Inc.OUT).toList();
            Map<String, Integer> byOutcome = new LinkedHashMap<>();
            outcomeOrder.forEach(k -> byOutcome.put(k, 0));
            Map<String, Integer> bySeverity = new LinkedHashMap<>();
            SEVERITIES.forEach(k -> bySeverity.put(k, 0));
            Map<String, Integer> byCell = new TreeMap<>();
            int violations = 0;
            int outsideHeadline = 0;
            int flagged = 0;
            int cellRefs = 0;
            for (Item it : kept) {
                FindingRow f = it.row();
                String o = f.outcome() == null || f.outcome().isBlank() ? "UNKNOWN" : f.outcome();
                byOutcome.merge(o, 1, Integer::sum);
                if (!f.flags().isEmpty()) {
                    flagged++;
                }
                if ("VIOLATION".equals(f.outcome())) {
                    violations++;
                    bySeverity.merge(f.severity() == null || f.severity().isBlank() ? "UNKNOWN" : f.severity(), 1, Integer::sum);
                    for (String c : f.cells()) {
                        byCell.merge(c == null || c.isBlank() ? "UNKNOWN" : c, 1, Integer::sum);
                        cellRefs++;
                    }
                    if (f.flags().stream().anyMatch(OUTSIDE_FLAGS::contains)) {
                        outsideHeadline++;
                    }
                }
            }
            Table tOutcome = table(b, "summary-outcome");
            Table tSeverity = table(b, "summary-severity");
            Table tCell = table(b, "summary-cell");
            Map<String, Integer> gotOutcome = counts(tOutcome);
            Map<String, Integer> gotSeverity = counts(tSeverity);
            Map<String, Integer> gotCell = counts(tCell);
            check(g, "P5", gotOutcome.equals(byOutcome) && column(tOutcome, "key").subList(0, 3).equals(outcomeOrder),
                    () -> "outcome table " + gotOutcome + " expected " + byOutcome);
            check(g, "P5", gotSeverity.equals(bySeverity) && column(tSeverity, "key").subList(0, 4).equals(SEVERITIES),
                    () -> "severity table " + gotSeverity + " expected " + bySeverity);
            check(g, "P5", gotCell.equals(byCell) && column(tCell, "key").equals(new ArrayList<>(byCell.keySet())),
                    () -> "cell table " + gotCell + " expected " + byCell);
            final int violationsF = violations;
            final int cellRefsF = cellRefs;
            check(g, "P5", gotOutcome.values().stream().mapToInt(Integer::intValue).sum() == kept.size(),
                    () -> "outcome table does not sum to the listed rows " + kept.size());
            check(g, "P5", gotSeverity.values().stream().mapToInt(Integer::intValue).sum() == violationsF,
                    () -> "severity table does not sum to the listed VIOLATION rows " + violationsF);
            check(g, "P5", gotCell.values().stream().mapToInt(Integer::intValue).sum() == cellRefsF,
                    () -> "cell table does not count one per violated cell " + cellRefsF);
            List<Kpi> kpis = section(b, "summary").kpis();
            List<Integer> expectedKpis = List.of(violations, outsideHeadline, byOutcome.get("NOT_EVALUABLE"),
                    byOutcome.get("UNKNOWN"), flagged);
            List<Integer> gotKpis = kpis.stream().map(k -> Integer.parseInt(k.value())).toList();
            check(g, "P5", gotKpis.equals(expectedKpis), () -> "KPIs " + gotKpis + " expected " + expectedKpis);
            for (int i = 0; i < kpis.size(); i++) {
                String tone = kpis.get(i).tone();
                if ((i == 2 || i == 3) && expectedKpis.get(i) > 0) {
                    final int at = i;
                    check(g, "P5", !"INFO".equals(tone) && !"OK".equals(tone) && !"GOOD".equals(tone),
                            () -> "a positive count of undecided rows must not carry an OK or INFO tone: KPI " + at + " " + tone);
                }
            }
            check(g, "P5", gotKpis.get(1) <= gotKpis.get(0), () -> "outside the headline exceeds the violations");

            // membership label per row, and the weak "violations first, most severe first" order
            Map<String, List<Cell>> byLabel = findingRowsByLabel(g, b);
            Table findings = table(b, "findings");
            int headline = col(findings, "headline");
            for (Item it : kept) {
                String label = byLabel.get(it.label()).get(headline).text();
                FindingRow f = it.row();
                String expected = !"VIOLATION".equals(f.outcome()) ? "NOT_COUNTED"
                        : f.flags().stream().anyMatch(OUTSIDE_FLAGS::contains) ? "OUTSIDE_HEADLINE" : "COUNTS_TOWARD_HEADLINE";
                check(g, "P5", label.startsWith(expected), () -> "row " + it.label() + " (" + f.outcome() + ") membership '" + label
                        + "' expected " + expected);
            }
            List<String> order = column(findings, "rule");
            int lastOutcome = -1;
            int lastSeverity = -1;
            for (String label : order) {
                Item it = g.items().get(Integer.parseInt(label.substring(1)));
                int oc = rankOf(outcomeOrder, it.row().outcome());
                int sv = rankOf(SEVERITIES, it.row().severity());
                if (oc != lastOutcome) {
                    check(g, "P5", oc > lastOutcome, () -> "outcome order broken at " + label);
                    lastSeverity = -1;
                }
                check(g, "P5", sv >= lastSeverity, () -> "severity order broken at " + label);
                lastOutcome = oc;
                lastSeverity = sv;
            }
            cases++;
        }
        report("P5 count conservation", cases);
    }

    private static Map<String, Integer> counts(Table t) {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (List<Cell> row : t.rows()) {
            out.put(row.get(0).text(), Integer.parseInt(row.get(1).text()));
        }
        return out;
    }

    /** P6: UNKNOWN is never OK. */
    @Test
    void p6_missingValuesPrintUnknownNeverAFalseNumberOrAFalseClean() {
        int cases = 0;
        for (Gen g : ALL) {
            Input in = g.input();
            Built b = built(g);
            // null Integer counts
            check(g, "P6", kv(b, "header", "Findings in the filtered scope").equals(
                    in.filteredFindingCount() == null ? "UNKNOWN" : Integer.toString(in.filteredFindingCount())), () -> "filtered count");
            check(g, "P6", kv(b, "header", "Findings in the whole scope").equals(
                    in.wholeScopeFindingCount() == null ? "UNKNOWN" : Integer.toString(in.wholeScopeFindingCount())), () -> "whole count");
            check(g, "P6", kv(b, "header", "Product version").equals(orUnknown(in.productVersion())), () -> "product version");
            check(g, "P6", kv(b, "header", "Generated by").equals(orUnknown(in.generatedBy())), () -> "generated by");
            check(g, "P6", kv(b, "header", "View (names").equals(orUnknown(in.viewLabel())), () -> "view label");

            // matrix version: every field of a missing version is UNKNOWN, never a clean "none"
            MatrixVersion v = in.version();
            check(g, "P6", kv(b, "matrix-version", "Version number").equals(v == null || v.number() == null ? "UNKNOWN" : Integer.toString(v.number())),
                    () -> "version number");
            check(g, "P6", kv(b, "matrix-version", "Version content hash").equals(v == null ? "UNKNOWN" : orUnknown(v.contentSha256())), () -> "version hash");
            check(g, "P6", kv(b, "matrix-version", "Published at").equals(v == null || v.publishedAt() == null ? "UNKNOWN" : v.publishedAt().toString()),
                    () -> "published at");
            check(g, "P6", kv(b, "matrix-version", "Editors").equals(v == null || v.editors().isEmpty() ? "UNKNOWN" : String.join(", ", v.editors())),
                    () -> "editors");
            check(g, "P6", kv(b, "matrix-version", "Published by").equals(v == null ? "UNKNOWN" : orUnknown(v.publisher())), () -> "publisher");
            if (v == null) {
                check(g, "P6", kv(b, "matrix-version", "Template origin").equals("UNKNOWN"),
                        () -> "an absent matrix version must not state a template origin: " + kv(b, "matrix-version", "Template origin"));
            }

            // threshold
            String thresholdNotice = b.notices().stream().filter(n -> n.startsWith("Snapshot staleness threshold")).findFirst().orElse("");
            check(g, "P6", in.threshold() != null || thresholdNotice.contains("UNKNOWN"), () -> "missing threshold must print UNKNOWN: " + thresholdNotice);
            check(g, "P6", in.threshold() == null || (!thresholdNotice.contains("UNKNOWN") && thresholdNotice.contains(in.threshold().source())),
                    () -> "threshold notice: " + thresholdNotice);

            // scope policies
            Table policies = table(b, "scope-policies");
            for (int i = 0; i < in.policies().size(); i++) {
                PolicyScope p = in.policies().get(i);
                List<Cell> row = policies.rows().get(i);
                String staleness = row.get(col(policies, "staleness")).text();
                if (p.staleness() == null) {
                    check(g, "P6", staleness.equals("UNKNOWN"), () -> "missing staleness must print UNKNOWN: " + staleness);
                    check(g, "P6", row.get(col(policies, "snapshotAge")).text().equals("UNKNOWN"), () -> "age without staleness");
                } else {
                    check(g, "P6", staleness.startsWith(p.staleness().verdict().name()), () -> "staleness verdict: " + staleness);
                    String age = row.get(col(policies, "snapshotAge")).text();
                    check(g, "P6", p.staleness().snapshotAge() == null ? age.equals("UNKNOWN")
                            : age.equals(p.staleness().snapshotAge().toMinutes() / 60 + " h " + p.staleness().snapshotAge().toMinutes() % 60 + " min"),
                            () -> "snapshot age: " + age);
                }
                String coverage = row.get(col(policies, "coverage")).text();
                check(g, "P6", coverage.equals("COMPLETE".equals(p.coverage()) || "INCOMPLETE".equals(p.coverage()) ? p.coverage() : "UNKNOWN"),
                        () -> "coverage '" + p.coverage() + "' printed as '" + coverage + "'");
                check(g, "P6", row.get(col(policies, "version")).text().equals(p.matrixVersionNumber() == null ? "UNKNOWN" : p.matrixVersionNumber().toString()),
                        () -> "policy matrix version");
                check(g, "P6", row.get(col(policies, "snapshotAt")).text().equals(p.snapshotAt() == null ? "UNKNOWN" : p.snapshotAt().toString()), () -> "snapshot time");
                check(g, "P6", row.get(col(policies, "runAt")).text().equals(p.runAt() == null ? "UNKNOWN" : p.runAt().toString()), () -> "run time");
                check(g, "P6", row.get(col(policies, "devices")).text().equals(p.devices().isEmpty() ? "UNKNOWN" : String.join(", ", p.devices())), () -> "devices");
                String items = row.get(col(policies, "coverageItems")).text();
                if (p.coverageItems().isEmpty()) {
                    check(g, "P6", items.equals("COMPLETE".equals(p.coverage()) ? "none" : "UNKNOWN"),
                            () -> "coverage items without items for coverage '" + p.coverage() + "': " + items);
                }
                check(g, "P6", row.get(col(policies, "policy")).text().equals(orUnknown(p.policy())), () -> "policy name");
                check(g, "P6", row.get(col(policies, "notApplicable")).text().equals(p.notApplicable() == null ? "UNKNOWN" : p.notApplicable().toString()),
                        () -> "set-aside count '" + p.notApplicable() + "' printed as '" + row.get(col(policies, "notApplicable")).text() + "'");
            }

            // zone definition gaps: an unknown total is never printed as complete
            Table gaps = table(b, "scope-zone-definition-gaps");
            String gapNote = section(b, "scope").notes().get(2);
            if (!in.zoneDefinitionGapsComplete()) {
                check(g, "P6", !gaps.emptyText().contains("No zone definition gaps reported") && gaps.emptyText().contains("UNKNOWN"),
                        () -> "incomplete gap evidence, table text: " + gaps.emptyText());
                check(g, "P6", gapNote.contains("UNKNOWN") && !Pattern.compile("\\d+ zone definition gaps\\.").matcher(gapNote).find(),
                        () -> "incomplete gap evidence, note: " + gapNote);
                check(g, "P6", b.sections().stream().flatMap(s -> s.notes().stream()).noneMatch(n -> n.contains("No zone definition gaps reported")),
                        () -> "a note claims no gaps");
            } else {
                check(g, "P6", gapNote.contains(in.zoneDefinitionGaps().size() + " zone definition gaps."), () -> "complete gap evidence, note: " + gapNote);
                check(g, "P6", gaps.rows().size() == in.zoneDefinitionGaps().size(), () -> "gap rows");
            }

            // set-aside total: the sum of the stored numbers, and the policies without one counted as UNKNOWN
            long naTotal = in.policies().stream().filter(p -> p.notApplicable() != null).mapToLong(PolicyScope::notApplicable).sum();
            long naKnown = in.policies().stream().filter(p -> p.notApplicable() != null).count();
            long naUnknown = in.policies().size() - naKnown;
            String naLine = "Rules set aside (not applicable): " + naTotal + " across " + naKnown + (naKnown == 1 ? " policy" : " policies")
                    + "; " + naUnknown + (naUnknown == 1 ? " policy" : " policies") + " UNKNOWN";
            check(g, "P6", section(b, "summary").notes().contains(naLine), () -> "set-aside summary line: " + section(b, "summary").notes());

            // headline text
            Summary s = in.summary();
            List<String> notes = section(b, "summary").notes();
            if (s == null || s.headlineText() == null || s.headlineText().isBlank()) {
                check(g, "P6", notes.get(0).contains("UNKNOWN"), () -> "missing headline must print UNKNOWN: " + notes.get(0));
            } else {
                check(g, "P6", notes.get(0).equals(s.headlineText()), () -> "headline text must pass through: " + notes.get(0));
            }
            if (s != null && s.outsideHeadlineText() != null && !s.outsideHeadlineText().isBlank()) {
                check(g, "P6", notes.contains(s.outsideHeadlineText()), () -> "outside-headline text must pass through");
            }

            // findings rows: dates and state
            Map<String, List<Cell>> byLabel = findingRowsByLabel(g, b);
            Table findings = table(b, "findings");
            for (Item it : g.items()) {
                List<Cell> row = byLabel.get(it.label());
                if (row == null) {
                    continue;
                }
                Lc lc = it.lc();
                check(g, "P6", row.get(col(findings, "firstObservedAt")).text().equals(lc.present() && lc.first() != null ? lc.first().toString() : "UNKNOWN"), () -> "first observed of " + it.label());
                check(g, "P6", row.get(col(findings, "firstObservedAnyVersion")).text().equals(lc.present() && lc.anyVersion() != null ? lc.anyVersion().toString() : "UNKNOWN"), () -> "first any version of " + it.label());
                check(g, "P6", row.get(col(findings, "lastObservedAt")).text().equals(lc.present() && lc.last() != null ? lc.last().toString() : "UNKNOWN"), () -> "last observed of " + it.label());
                check(g, "P6", row.get(col(findings, "resolvedAt")).text().equals(lc.present() && lc.resolvedAt() != null ? lc.resolvedAt().toString() : "UNKNOWN"), () -> "resolved at of " + it.label());
                String state = row.get(col(findings, "state")).text();
                check(g, "P6", state.equals(!lc.present() ? "UNKNOWN (no stored finding)" : lc.resolved() ? "RESOLVED" : "OPEN"), () -> "state of " + it.label() + ": " + state);
                String resolution = row.get(col(findings, "resolution")).text();
                check(g, "P6", resolution.equals(!lc.present() ? "" : lc.reason() != null ? lc.reason().name() : lc.resolved() ? "UNKNOWN" : ""), () -> "resolution of " + it.label() + ": " + resolution);
                FindingRow f = it.row();
                check(g, "P6", row.get(col(findings, "outcome")).text().equals(orUnknown(f.outcome())), () -> "outcome text of " + it.label());
                check(g, "P6", row.get(col(findings, "severity")).text().equals(orUnknown(f.severity())), () -> "severity text of " + it.label());
                check(g, "P6", row.get(col(findings, "reason")).text().equals(orUnknown(f.reason())), () -> "reason text of " + it.label());
                check(g, "P6", row.get(col(findings, "cells")).text().equals(f.cells().isEmpty() ? "UNKNOWN" : String.join("; ", f.cells())), () -> "cells text of " + it.label());
                check(g, "P6", row.get(col(findings, "policy")).text().equals(orUnknown(f.policy())), () -> "policy text of " + it.label());
                check(g, "P6", row.get(col(findings, "period")).text().startsWith(expectedInc(g, it) == Inc.UNDEC ? "KEPT" : "IN_PERIOD"), () -> "period label of " + it.label());
            }
            cases++;
        }
        report("P6 UNKNOWN is never OK", cases);
    }

    /** P7: pass-through and the masking boundary. */
    @Test
    void p7_operatorTextPassesThroughExactlyAndNoIdentityCellOrAddressAppears() {
        int cases = 0;
        for (Gen g : ALL) {
            Input in = g.input();
            Built b = built(g);

            // matrix cells: reference fields exactly as entered, unconfirmed marked
            Table cells = table(b, "matrix-cells");
            check(g, "P7", cells.rows().size() == in.cells().size(), () -> "every explicit cell must be listed");
            int unconfirmed = 0;
            for (int i = 0; i < in.cells().size(); i++) {
                MatrixCell c = in.cells().get(i);
                List<Cell> row = cells.rows().get(i);
                check(g, "P7", row.get(col(cells, "reference")).text().equals(asEntered(c.regulationReference())), () -> "reference of cell " + c);
                check(g, "P7", row.get(col(cells, "confirmedBy")).text().equals(asEntered(c.confirmedBy())), () -> "confirmedBy of cell " + c);
                check(g, "P7", row.get(col(cells, "confirmedAt")).text().equals(asEntered(c.confirmedAt())), () -> "confirmedAt of cell " + c);
                check(g, "P7", row.get(col(cells, "referenceStatus")).text().equals(orUnknown(c.referenceStatus())), () -> "reference status of cell " + c);
                check(g, "P7", row.get(col(cells, "source")).text().equals(orUnknown(c.sourceZone())), () -> "source zone");
                check(g, "P7", row.get(col(cells, "destination")).text().equals(orUnknown(c.destinationZone())), () -> "destination zone");
                check(g, "P7", row.get(col(cells, "statement")).text().equals(orUnknown(c.statement())), () -> "statement");
                check(g, "P7", row.get(col(cells, "severity")).text().equals(orUnknown(c.severity())), () -> "severity");
                String services = row.get(col(cells, "services")).text();
                check(g, "P7", c.services().isEmpty() ? ("ALLOW_LISTED".equals(c.statement()) == !services.isBlank())
                        : services.equals(String.join(", ", c.services())), () -> "services '" + services + "' of cell " + c);
                String mark = row.get(col(cells, "mark")).text();
                if ("CONFIRMED".equals(c.referenceStatus())) {
                    check(g, "P7", mark.equals("CONFIRMED"), () -> "confirmed mark: " + mark);
                } else {
                    unconfirmed++;
                    check(g, "P7", mark.startsWith("UNCONFIRMED"), () -> "an unconfirmed cell must be marked: " + mark);
                }
            }
            final int unconfirmedF = unconfirmed;
            check(g, "P7", section(b, "matrix-version").notes().stream()
                    .anyMatch(n -> n.startsWith(unconfirmedF + " of " + in.cells().size() + " explicit cells are marked UNCONFIRMED")),
                    () -> "unconfirmed note: " + section(b, "matrix-version").notes());

            // finding detail exactly as entered
            Map<String, List<Cell>> byLabel = findingRowsByLabel(g, b);
            Table findings = table(b, "findings");
            for (Item it : g.items()) {
                List<Cell> row = byLabel.get(it.label());
                if (row != null) {
                    check(g, "P7", row.get(col(findings, "detail")).text().equals(asEntered(it.row().detail())), () -> "detail of " + it.label());
                    check(g, "P7", row.get(col(findings, "flags")).text().equals(String.join(", ", it.row().flags())), () -> "flags of " + it.label());
                }
            }

            // gap rows: section as entered, ranges WITHHELD when null
            Table gaps = table(b, "scope-zone-definition-gaps");
            boolean anyRanges = false;
            for (int i = 0; i < in.zoneDefinitionGaps().size(); i++) {
                ZoneDefinitionGapRow gap = in.zoneDefinitionGaps().get(i);
                List<Cell> row = gaps.rows().get(i);
                check(g, "P7", row.get(col(gaps, "section")).text().equals(asEntered(gap.section())), () -> "gap section");
                String ranges = row.get(col(gaps, "ranges")).text();
                check(g, "P7", ranges.equals(gap.unassignedPrivateRanges() == null ? "WITHHELD" : String.join(", ", gap.unassignedPrivateRanges())),
                        () -> "gap ranges '" + ranges + "'");
                check(g, "P7", row.get(col(gaps, "rangeCount")).text().equals(Integer.toString(gap.rangeCount())), () -> "gap range count");
                if (gap.unassignedPrivateRanges() != null && !gap.unassignedPrivateRanges().isEmpty()) {
                    anyRanges = true;
                }
            }
            final boolean anyRangesF = anyRanges;
            boolean rawNotice = b.notices().stream().anyMatch(n -> n.contains("RAW report includes unassigned private ranges"));
            check(g, "P7", rawNotice == anyRangesF, () -> "RAW notice " + rawNotice + " but ranges present " + anyRangesF);
            check(g, "P7", rawNotice || b.notices().stream().anyMatch(n -> n.contains("Unassigned private ranges are not part of this content")),
                    () -> "the masked notice is missing");

            // no identity cell kind, no percentage cell, no reference object
            for (Section s : b.sections()) {
                for (Table t : s.tables()) {
                    for (List<Cell> row : t.rows()) {
                        for (Cell c : row) {
                            check(g, "P7", c.kind() != CellKind.DEVICE && c.kind() != CellKind.ADDRESS && c.kind() != CellKind.SERIAL
                                    && c.kind() != CellKind.CLUSTER && c.kind() != CellKind.PERCENT && c.ref() == null,
                                    () -> "identity or percentage cell kind in table " + t.id() + ": " + c.kind());
                        }
                    }
                }
            }

            // the builder never adds an address: every IPv4 in the output was entered by the caller
            Set<String> entered = new HashSet<>();
            for (FindingRow f : in.findings()) {
                addAddresses(entered, f.detail());
                addAddresses(entered, f.reason());
            }
            for (ZoneDefinitionGapRow gap : in.zoneDefinitionGaps()) {
                if (gap.unassignedPrivateRanges() != null) {
                    gap.unassignedPrivateRanges().forEach(x -> addAddresses(entered, x));
                }
            }
            Set<String> printed = new HashSet<>();
            allStrings(b).forEach(s -> addAddresses(printed, s));
            check(g, "P7", entered.containsAll(printed), () -> "an address was printed that the caller did not enter: " + printed);
            Set<String> plantedInReasonOrDetail = new HashSet<>();
            for (Item it : g.items()) {
                if (expectedInc(g, it) != Inc.OUT) {
                    addAddresses(plantedInReasonOrDetail, it.row().detail());
                    addAddresses(plantedInReasonOrDetail, it.row().reason());
                }
            }
            check(g, "P7", printed.containsAll(plantedInReasonOrDetail), () -> "reason and detail pass through as entered: " + plantedInReasonOrDetail);
            cases++;
        }
        report("P7 pass-through and masking boundary", cases);
    }

    private static void addAddresses(Set<String> into, String text) {
        if (text == null) {
            return;
        }
        Matcher m = IPV4.matcher(text);
        while (m.find()) {
            into.add(m.group());
        }
    }

    /** P8: determinism and order independence. */
    @Test
    void p8_sameInputGivesEqualBuiltAndRowOrderOrCellOrderDoesNotChangeTheDocument() {
        int cases = 0;
        for (Gen g : ALL) {
            Input in = g.input();
            Built b = built(g);
            check(g, "P8", b.equals(ZoneMatrixEvidenceReport.build(in, NOW)), () -> "the same input twice must give an equal Built");
            Random r = new Random(g.seed() * 31 + g.index());
            List<FindingRow> shuffledRows = new ArrayList<>(in.findings());
            Collections.shuffle(shuffledRows, r);
            Built bRows = ZoneMatrixEvidenceReport.build(withFindings(in, shuffledRows), NOW);
            check(g, "P8", table(bRows, "findings").equals(table(b, "findings")), () -> "shuffled finding rows changed the findings table");
            check(g, "P8", bRows.equals(b), () -> "shuffled finding rows changed the document");
            List<MatrixCell> shuffledCells = new ArrayList<>(in.cells());
            Collections.shuffle(shuffledCells, r);
            Built bCells = ZoneMatrixEvidenceReport.build(withCells(in, shuffledCells), NOW);
            check(g, "P8", bCells.title().equals(b.title()) && bCells.notices().equals(b.notices()), () -> "shuffled cells changed title or notices");
            check(g, "P8", ZoneMatrixEvidenceReport.confirmedLine(shuffledCells).equals(ZoneMatrixEvidenceReport.confirmedLine(in.cells())), () -> "confirmed line");
            check(g, "P8", table(bCells, "header").equals(table(b, "header")) && section(bCells, "summary").equals(section(b, "summary"))
                    && table(bCells, "findings").equals(table(b, "findings"))
                    && section(bCells, "matrix-version").notes().equals(section(b, "matrix-version").notes()),
                    () -> "shuffled cells changed header, counts or findings");
            cases++;
        }
        report("P8 determinism and order independence", cases);
    }

    /** P9: non-vacuity floors. */
    @Test
    void p9_theGeneratorReachesEveryBranchTheOtherPropertiesDependOn() {
        Map<String, Integer> n = new TreeMap<>();
        for (Gen g : ALL) {
            Input in = g.input();
            n.merge(bddkEarnedModel(in) ? "inputs earning BDDK" : "inputs not earning BDDK", 1, Integer::sum);
            Instant from = in.periodFrom();
            Instant to = in.periodTo();
            if (from != null && from.equals(to)) {
                n.merge("inputs with an equal period", 1, Integer::sum);
            }
            if (from != null || to != null) {
                n.merge("inputs with a period", 1, Integer::sum);
            }
            if (in.filteredFindingCount() == null || in.wholeScopeFindingCount() == null) {
                n.merge("inputs with a null Integer count", 1, Integer::sum);
            }
            n.merge(in.zoneDefinitionGapsComplete() ? "gaps complete" : "gaps incomplete", 1, Integer::sum);
            if (in.version() == null) {
                n.merge("inputs without a version", 1, Integer::sum);
            }
            if (in.threshold() == null) {
                n.merge("inputs without a threshold", 1, Integer::sum);
            }
            for (ZoneDefinitionGapRow gap : in.zoneDefinitionGaps()) {
                n.merge(gap.unassignedPrivateRanges() == null ? "gap rows with null ranges"
                        : gap.unassignedPrivateRanges().isEmpty() ? "gap rows with empty ranges" : "gap rows with ranges", 1, Integer::sum);
            }
            for (MatrixCell c : in.cells()) {
                n.merge("cell status " + c.referenceStatus(), 1, Integer::sum);
            }
            for (PolicyScope p : in.policies()) {
                n.merge("policy coverage " + p.coverage(), 1, Integer::sum);
                if (p.staleness() == null) {
                    n.merge("policies without staleness", 1, Integer::sum);
                }
            }
            for (Item it : g.items()) {
                n.merge("outcome " + it.row().outcome(), 1, Integer::sum);
                for (String f : it.row().flags()) {
                    n.merge("flag " + f, 1, Integer::sum);
                }
                n.merge("inclusion " + expectedInc(g, it), 1, Integer::sum);
                if (!it.lc().present()) {
                    n.merge("null lifecycle", 1, Integer::sum);
                } else if (it.lc().resolved() && it.lc().resolvedAt() == null) {
                    n.merge("resolved without resolvedAt", 1, Integer::sum);
                } else if (it.lc().resolved() && it.lc().first() != null && it.lc().resolvedAt().isBefore(it.lc().first())) {
                    n.merge("resolved before first observed", 1, Integer::sum);
                } else if (it.lc().resolved()) {
                    n.merge("resolved lifecycle", 1, Integer::sum);
                } else {
                    n.merge("open lifecycle", 1, Integer::sum);
                }
            }
        }
        System.out.println("ORACLE P9 floors: inputs=" + ALL.size() + " " + n);
        assertEquals(600, ALL.size());
        assertTrue(n.get("inputs earning BDDK") >= 200, n.toString());
        assertTrue(n.get("inputs not earning BDDK") >= 200, n.toString());
        assertTrue(n.get("inputs with an equal period") >= 100, n.toString());
        for (String k : List.of("inclusion IN", "inclusion OUT", "inclusion UNDEC", "outcome VIOLATION", "outcome NOT_EVALUABLE",
                "outcome UNKNOWN", "outcome violation", "outcome MAYBE", "outcome null", "flag " + LOWER_FLAG)) {
            assertTrue(n.getOrDefault(k, 0) >= 50, k + " " + n);
        }
        for (String f : REAL_FLAGS) {
            assertTrue(n.getOrDefault("flag " + f, 0) >= 50, f + " " + n);
        }
        for (String k : List.of("cell status CONFIRMED", "cell status confirmed", "cell status  CONFIRMED ", "cell status PROPOSED",
                "cell status EMPTY", "null lifecycle", "resolved without resolvedAt", "resolved before first observed",
                "resolved lifecycle", "open lifecycle", "gap rows with null ranges", "gap rows with ranges", "gap rows with empty ranges",
                "policy coverage COMPLETE", "policy coverage INCOMPLETE", "policy coverage complete", "policy coverage  COMPLETE",
                "policy coverage PARTIAL", "policies without staleness", "inputs without a version", "inputs without a threshold",
                "inputs with a null Integer count", "gaps complete", "gaps incomplete", "inputs with a period")) {
            assertTrue(n.getOrDefault(k, 0) >= 50, k + " " + n);
        }
    }

    // ------------------------------------------------------------------ regression cases (defects the oracle found)

    private static Lc lc(boolean resolved, Instant first, Instant resolvedAt) {
        return new Lc(true, resolved, first, first, first, resolvedAt, resolved ? ResolutionReason.RULE_CHANGED : null);
    }

    private static Finding lifecycle(Lc lc) {
        return lifecycleObject(0, lc, new Random(1));
    }

    private static Inclusion inclusionOf(Lc lc, Instant from, Instant to) {
        return ZoneMatrixEvidenceReport.inclusion(lifecycle(lc), from, to);
    }

    private static Input emptyInput(Instant from, Instant to, MatrixVersion version, List<FindingRow> rows) {
        return new Input("1.0", "report-user-1", "MASKED", from, to, null, 1, 1, null, version, List.of(), null, List.of(),
                List.of(), null, rows);
    }

    private static FindingRow rowOf(String rule, String outcome, Finding lifecycle) {
        return new FindingRow("FW-TANGO-04", rule, List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", outcome, "reason", List.of(),
                "detail", lifecycle);
    }

    /**
     * Oracle finding 1 (ZM-32, AGENTS.md fail-closed law): a RESOLVED finding without {@code resolvedAt} whose first
     * observation is at or after the period end used to be counted as outside the period and dropped. Its resolution time
     * is unknown, so its dates cannot decide membership: it is kept and labelled (the exported report text changes for
     * such a row: it is now listed with the KEPT label instead of being counted as outside).
     */
    @Test
    void regression_resolvedWithoutResolvedAtIsKeptWhateverTheFirstObservedDateIs() {
        Instant from = tick(4);
        Instant to = tick(8);
        for (Instant first : new Instant[]{tick(0), tick(5), tick(8), tick(20), null}) {
            for (Instant bound : new Instant[]{from, null}) {
                assertEquals(Inclusion.UNDECIDABLE, inclusionOf(lc(true, first, null), bound, to), "first=" + first + " from=" + bound);
            }
            assertEquals(Inclusion.UNDECIDABLE, inclusionOf(lc(true, first, null), from, null), "first=" + first);
        }
        FindingRow row = rowOf("R-kept", "VIOLATION", lifecycle(lc(true, tick(9), null)));
        Built built = ZoneMatrixEvidenceReport.build(emptyInput(from, to, null, List.of(row)), NOW);
        Table findings = table(built, "findings");
        assertEquals(List.of("R-kept"), column(findings, "rule"));
        assertTrue(column(findings, "period").get(0).startsWith("KEPT"), column(findings, "period").toString());
        assertTrue(section(built, "findings").notes().get(1).startsWith("0 rows supplied by the caller are outside the period"));
        // a resolved finding with a known resolution time at or after the end and first observed at the end stays outside
        assertEquals(Inclusion.OUTSIDE_PERIOD, inclusionOf(lc(true, to, to.plus(TICK)), from, to));
    }

    /**
     * Oracle finding 2 (fail-closed law): an absent matrix version printed "none (the matrix was not seeded from a
     * template)" as the template origin, a statement of fact derived from no data. It prints UNKNOWN; a present version
     * without a template origin still prints the "none" sentence (the stored content distinguishes it). The exported
     * report text changes only in the case of an absent version.
     */
    @Test
    void regression_anAbsentMatrixVersionPrintsTheTemplateOriginAsUnknown() {
        Built absent = ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, List.of()), NOW);
        assertEquals("UNKNOWN", kv(absent, "matrix-version", "Template origin"));
        MatrixVersion noTemplate = new MatrixVersion(3, "synthetic-hash", tick(1), List.of("editor-1"), "publisher-1", null,
                "DENY_ALL", "MEDIUM");
        Built present = ZoneMatrixEvidenceReport.build(emptyInput(null, null, noTemplate, List.of()), NOW);
        assertEquals("none (the matrix was not seeded from a template)", kv(present, "matrix-version", "Template origin"));
        MatrixVersion templated = new MatrixVersion(3, "synthetic-hash", tick(1), List.of("editor-1"), "publisher-1",
                "neXus segmentation template (proposal) rev 1", "DENY_ALL", "MEDIUM");
        assertEquals("neXus segmentation template (proposal) rev 1",
                kv(ZoneMatrixEvidenceReport.build(emptyInput(null, null, templated, List.of()), NOW), "matrix-version", "Template origin"));
    }

    // ------------------------------------------------------------------ observations (today's answer, not a requirement)

    /**
     * Z-17 / Q15 A (contract 7.3): a reversed period ({@code from} after {@code to}) is refused with
     * {@link ZoneMatrixEvidenceReport#INVALID_PERIOD} (400) before building a report; an equal period
     * ({@code from == to}) is accepted as an instant query, one-sided periods keep today's behaviour, and
     * data-undecidable rows stay {@code UNDECIDABLE}.
     */
    @Test
    void reversedPeriodIsRefusedAndEqualPeriodStaysAnInstantQuery() {
        Instant reversedFrom = tick(10);
        Instant reversedTo = tick(5);
        for (Lc candidate : List.of(lc(false, tick(1), null), lc(false, tick(7), null), lc(true, tick(1), tick(3)),
                lc(true, tick(1), tick(7)), lc(true, tick(1), tick(12)), lc(true, tick(6), tick(2)))) {
            var refused = assertThrows(ZoneMatrixService.Refused.class,
                    () -> inclusionOf(candidate, reversedFrom, reversedTo));
            assertEquals(400, refused.status);
            assertEquals(ZoneMatrixEvidenceReport.INVALID_PERIOD, refused.code);
            var refusedInPeriod = assertThrows(ZoneMatrixService.Refused.class,
                    () -> ZoneMatrixEvidenceReport.inPeriod(lifecycle(candidate), reversedFrom, reversedTo));
            assertEquals(400, refusedInPeriod.status);
            assertEquals(ZoneMatrixEvidenceReport.INVALID_PERIOD, refusedInPeriod.code);
        }
        var refusedNull = assertThrows(ZoneMatrixService.Refused.class,
                () -> ZoneMatrixEvidenceReport.inclusion(null, reversedFrom, reversedTo));
        assertEquals(400, refusedNull.status);
        assertEquals(ZoneMatrixEvidenceReport.INVALID_PERIOD, refusedNull.code);

        var refusedBuildEmpty = assertThrows(ZoneMatrixService.Refused.class,
                () -> ZoneMatrixEvidenceReport.build(emptyInput(reversedFrom, reversedTo, null, List.of()), NOW));
        assertEquals(400, refusedBuildEmpty.status);
        assertEquals(ZoneMatrixEvidenceReport.INVALID_PERIOD, refusedBuildEmpty.code);
        var refusedBuildWithRow = assertThrows(ZoneMatrixService.Refused.class,
                () -> ZoneMatrixEvidenceReport.build(emptyInput(reversedFrom, reversedTo, null,
                        List.of(rowOf("R-rev", "VIOLATION", lifecycle(lc(false, tick(1), null))))), NOW));
        assertEquals(400, refusedBuildWithRow.status);
        assertEquals(ZoneMatrixEvidenceReport.INVALID_PERIOD, refusedBuildWithRow.code);

        // Equal period (from == to): stays an instant query; UNDECIDABLE rows stay UNDECIDABLE.
        Instant at = tick(5);
        assertEquals(Inclusion.IN_PERIOD, inclusionOf(lc(false, tick(1), null), at, at));
        assertEquals(Inclusion.OUTSIDE_PERIOD, inclusionOf(lc(false, at, null), at, at));
        assertEquals(Inclusion.IN_PERIOD, inclusionOf(lc(true, tick(1), at), at, at), "resolved exactly at from == to");
        assertEquals(Inclusion.OUTSIDE_PERIOD, inclusionOf(lc(true, tick(1), tick(3)), at, at));
        assertEquals(Inclusion.UNDECIDABLE, inclusionOf(lc(true, tick(6), tick(2)), at, at));
        assertEquals(Inclusion.UNDECIDABLE, ZoneMatrixEvidenceReport.inclusion(null, at, at));
        Built equalBuilt = ZoneMatrixEvidenceReport.build(emptyInput(at, at, null,
                List.of(rowOf("R-open", "VIOLATION", lifecycle(lc(false, tick(1), null))),
                        rowOf("R-after", "VIOLATION", lifecycle(lc(false, at, null))),
                        rowOf("R-undec", "NOT_EVALUABLE", null))), NOW);
        assertEquals(List.of("R-open", "R-undec"), column(table(equalBuilt, "findings"), "rule"));

        // One-sided periods keep today's behaviour.
        assertEquals(Inclusion.IN_PERIOD, inclusionOf(lc(false, tick(1), null), at, null));
        assertEquals(Inclusion.OUTSIDE_PERIOD, inclusionOf(lc(true, tick(1), tick(3)), at, null));
        assertEquals(Inclusion.IN_PERIOD, inclusionOf(lc(false, tick(1), null), null, at));
        assertEquals(Inclusion.OUTSIDE_PERIOD, inclusionOf(lc(false, at, null), null, at));
        assertEquals(Inclusion.UNDECIDABLE, ZoneMatrixEvidenceReport.inclusion(null, at, null));
        assertEquals(Inclusion.UNDECIDABLE, ZoneMatrixEvidenceReport.inclusion(null, null, at));
    }

    /**
     * Z-18 (ZM-28): the findings sort ends in detail, reason, the sorted flags, the finding identity and the printed row
     * text, so the order is total: rows that tie on outcome, severity, policy, rule and cells print in one fixed order for
     * any input order (a report that prints the same data in another order is another file, with another hash).
     */
    @Test
    void rowsThatTieOnEverySortKeyPrintInOneFixedOrderForAnyInputOrder() {
        FindingRow a = new FindingRow("FW-TANGO-04", "same-name", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "r",
                List.of(), "detail A", null);
        FindingRow b = new FindingRow("FW-TANGO-04", "same-name", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "r",
                List.of(), "detail B", null);
        assertEquals(List.of("detail A", "detail B"),
                column(table(ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, List.of(a, b)), NOW), "findings"), "detail"));
        assertEquals(List.of("detail A", "detail B"),
                column(table(ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, List.of(b, a)), NOW), "findings"), "detail"));

        // each final key decides when everything before it ties
        FindingRow reasonA = new FindingRow("FW-TANGO-04", "n", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "reason A",
                List.of(), "d", null);
        FindingRow reasonB = new FindingRow("FW-TANGO-04", "n", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "reason B",
                List.of(), "d", null);
        assertEquals(List.of("reason A", "reason B"), column(table(ZoneMatrixEvidenceReport.build(
                emptyInput(null, null, null, List.of(reasonB, reasonA)), NOW), "findings"), "reason"));
        FindingRow flagA = new FindingRow("FW-TANGO-04", "n", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "r",
                List.of("a_flag"), "d", null);
        FindingRow flagB = new FindingRow("FW-TANGO-04", "n", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "r",
                List.of("b_flag"), "d", null);
        assertEquals(List.of("a_flag", "b_flag"), column(table(ZoneMatrixEvidenceReport.build(
                emptyInput(null, null, null, List.of(flagB, flagA)), NOW), "findings"), "flags"));
        // the identity decides between two rows that print alike except for it
        FindingRow idHigh = new FindingRow("FW-TANGO-04", "n", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "r",
                List.of(), "d", lifecycleObject(7, lc(false, tick(1), null), new Random(1)));
        FindingRow idLow = new FindingRow("FW-TANGO-04", "n", List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", "VIOLATION", "r",
                List.of(), "d", lifecycleObject(3, lc(false, tick(2), null), new Random(1)));
        assertEquals(tableText(ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, List.of(idLow, idHigh)), NOW)),
                tableText(ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, List.of(idHigh, idLow)), NOW)));
    }

    @Test
    void theFindingsTableIsIdenticalForTwentySeededShufflesOfTwoHundredRowsWithDuplicatedSortKeys() {
        List<FindingRow> rows = new ArrayList<>();
        Random gen = new Random(20261206L);
        for (int i = 0; i < 200; i++) {
            // few distinct sort-key values so that many rows tie on the first five keys
            String rule = "rule-" + gen.nextInt(3);
            String outcome = gen.nextBoolean() ? "VIOLATION" : "UNKNOWN";
            List<String> flags = switch (gen.nextInt(4)) {
                case 0 -> List.of();
                case 1 -> List.of("a_flag");
                case 2 -> List.of("a_flag", "b_flag");
                default -> List.of("b_flag", "a_flag");
            };
            Finding lc = gen.nextInt(3) == 0 ? null : lifecycleObject(gen.nextInt(40), lc(false, tick(gen.nextInt(5)), null), gen);
            rows.add(new FindingRow("FW-TANGO-04", rule, List.of("ZONE-ALPHA -> ZONE-BRAVO"), "HIGH", outcome,
                    gen.nextBoolean() ? "reason 1" : null, flags, gen.nextBoolean() ? "detail 1" : "detail " + gen.nextInt(3), lc));
        }
        String expected = tableText(ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, rows), NOW));
        Random shuffler = new Random(77L);
        for (int n = 0; n < 20; n++) {
            List<FindingRow> shuffled = new ArrayList<>(rows);
            java.util.Collections.shuffle(shuffled, shuffler);
            assertEquals(expected, tableText(ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, shuffled), NOW)),
                    "shuffle " + n);
        }
    }

    private static String tableText(Built built) {
        StringBuilder sb = new StringBuilder();
        for (List<Cell> row : table(built, "findings").rows()) {
            for (Cell c : row) {
                sb.append(c.text()).append('\u0001');
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    /**
     * Z-19 (7.3 "the finding is kept and labelled"): a finding that is not RESOLVED but carries a {@code resolvedAt}
     * contradicts itself, so neither date is trusted: it is UNDECIDABLE for a resolution date inside, before and after
     * the period alike; with no period at all it is still IN_PERIOD, and the notice counts it.
     */
    @Test
    void anOpenFindingCarryingResolvedAtIsUndecidable() {
        Finding open = lifecycleObject(0, new Lc(true, false, tick(1), tick(1), tick(2), tick(3), null), new Random(1));
        assertEquals(Inclusion.UNDECIDABLE, ZoneMatrixEvidenceReport.inclusion(open, tick(2), tick(6)), "resolvedAt inside the period");
        assertEquals(Inclusion.UNDECIDABLE, ZoneMatrixEvidenceReport.inclusion(open, tick(4), tick(6)), "resolvedAt before the period");
        assertEquals(Inclusion.UNDECIDABLE, ZoneMatrixEvidenceReport.inclusion(open, tick(-5), tick(0)), "resolvedAt after the period");
        assertEquals(Inclusion.UNDECIDABLE, ZoneMatrixEvidenceReport.inclusion(open, tick(2), null), "open lower bound only");
        assertEquals(Inclusion.IN_PERIOD, ZoneMatrixEvidenceReport.inclusion(open, null, null), "no period at all");

        Built built = ZoneMatrixEvidenceReport.build(emptyInput(tick(4), tick(6), null, List.of(rowOf("R-open", "VIOLATION", open))), NOW);
        assertTrue(column(table(built, "findings"), "period").get(0).startsWith("KEPT"), column(table(built, "findings"), "period").toString());
        String notice = built.notices().stream().filter(n -> n.startsWith("Period filter")).findFirst().orElse("");
        assertTrue(notice.contains("1 of the listed rows are kept because their dates cannot decide membership (a finding that is "
                + "open but carries a resolution date, a resolved finding without one, or dates in the wrong order)."), notice);
    }

    /**
     * The per-cell count adds one per entry of a row's cell list, so a row that lists the same cell text twice counts
     * twice in that cell. Rows of one evaluation do not repeat a cell; pinned as today's behaviour.
     */
    @Test
    void OBSERVED_aCellListedTwiceInOneRowIsCountedTwice() {
        FindingRow twice = new FindingRow("FW-TANGO-04", "R0", List.of("ZONE-ALPHA -> ZONE-BRAVO", "ZONE-ALPHA -> ZONE-BRAVO"), "HIGH",
                "VIOLATION", "r", List.of(), "d", null);
        Built built = ZoneMatrixEvidenceReport.build(emptyInput(null, null, null, List.of(twice)), NOW);
        assertEquals(List.of("2"), column(table(built, "summary-cell"), "count"));
    }
}
