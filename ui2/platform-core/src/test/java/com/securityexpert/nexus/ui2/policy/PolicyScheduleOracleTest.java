package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.zone.ZoneRules;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/**
 * Seeded oracle for the rule schedule status ({@link PolicySchedule#status}, {@link PolicySchedule#expiring},
 * {@link PolicySchedule#date}) that drives the "expired" hygiene finding and the "upcoming / active / always" time
 * status of a rule (backlog rule_recertification_campaigns, asa_fortigate_policy_model).
 *
 * <p>Controlling text: the class contract of {@code PolicySchedule} (parsed intent only; an unsupported or incomplete shape
 * never implies an unrestricted schedule), AGENTS.md "UNKNOWN / fail-closed law" and "Evidence laws", A0-ASA-8 and
 * A0-FG-5 / A0-FG-12 (a time range or schedule that is not collected, or whose meaning is not proven, leaves the rule
 * UNKNOWN; FortiGate has no default schedule) and the DRAFT recertification contract section 3, row "Expired" (the
 * schedule end as stored). The DRAFT guides what is named here; it decides no behaviour.
 *
 * <p>The reference ({@link Ref}) is written here from those rules with java.time on epoch seconds and shares no code with
 * {@code PolicySchedule}. Specifications are generated from fixed seeds over UTC, Europe/Istanbul, Europe/Berlin and
 * America/New_York (both with daylight saving) and an unknown timezone, and each is probed at every boundary: exactly at,
 * one second before and after each start, end and window edge, the 26 hour and 14 day edges, and both sides of a
 * daylight-saving transition.
 *
 * <p>What is asserted for every probe: (1) the status is one of active, always, upcoming, expired, unknown; (2) soundness:
 * "expired" only when the end is provably behind the probe for every timezone the text could mean, "always" only for a
 * one-time schedule with neither start nor end and no window, "active" only for a readable, consistent shape inside its
 * bounds, a malformed or contradictory shape is never "always" or "active"; (3) completeness: the status equals the
 * reference exactly, boundary instants included; (4) expiring is true exactly when a readable end is not before the probe and
 * within 14 days of it, and is never true for an unsupported kind or for bounds that contradict each other, and never for
 * a schedule whose status is "expired"; (5) a one-time schedule with one window is monotonic in time; (6)
 * {@code date} accepts exactly the documented spellings and refuses impossible dates; (7) no exception escapes, the
 * same input gives the same answer, the record holds copies.
 *
 * <p>Design pinned here (not a defect): an end or window edge is inclusive (an instant exactly at it is still inside), "expired"
 * is strictly after the end; with a known timezone a wall-clock text is read in that zone, a daylight-saving gap reads
 * forward by the gap length and an overlap reads as the earlier instant; a schedule that has no timezone evidence is "expired"
 * only more than 26 hours past the end and "unknown" in between, and is "active" or "upcoming" only when the same word comes out
 * for every device offset from UTC-12:00 to UTC+14:00 in 15 minute steps (Q19 option A: otherwise "unknown", the zone is the reason;
 * an explicit-offset text is an exact instant and never depends on the candidate); a recurring window
 * crossing midnight (from after to) is "unknown"; a window with from after to, an unreadable window or no window of a
 * recurring schedule makes the status inside the stored bounds "unknown" whatever any other window says. Open questions
 * for the Product Owner are the tests named {@code OBSERVED_...}.
 */
class PolicyScheduleOracleTest {
    private static final long[] SEEDS = {20261129L, 1113L, 103L, 4711L};
    private static final int SPECS_PER_SEED = 1500;
    private static final Set<String> STATUSES = Set.of("active", "always", "upcoming", "expired", "unknown");
    private static final long H = 3600, D = 86400, MARGIN = 26 * H, SOON = 14 * D;
    private static final String[] ZONES = {"UTC", "Europe/Istanbul", "Europe/Berlin", "America/New_York"};

    // ---------------------------------------------------------------- specification and reference

    enum Mode { NONE, LOCAL, OFFSET, BAD }

    /** One stored date text: absent, wall clock, wall clock with an explicit offset, or unreadable. */
    record Tm(Mode mode, LocalDateTime ldt, int offsetSeconds, String text) {
        static Tm none() { return new Tm(Mode.NONE, null, 0, null); }
        static Tm bad(String text) { return new Tm(Mode.BAD, null, 0, text); }
        static Tm local(LocalDateTime l, boolean withSeconds) {
            return new Tm(Mode.LOCAL, l, 0, withSeconds || l.getSecond() != 0 ? fmt(l, true) : fmt(l, false));
        }
        static Tm offset(LocalDateTime l, int offsetSeconds, boolean zulu) {
            String suffix = zulu && offsetSeconds == 0 ? "Z" : String.format("%s%02d:%02d", offsetSeconds < 0 ? "-" : "+",
                    Math.abs(offsetSeconds) / 3600, Math.abs(offsetSeconds) % 3600 / 60);
            return new Tm(Mode.OFFSET, l, offsetSeconds, fmt(l, l.getSecond() != 0) + suffix);
        }
        boolean present() { return mode != Mode.NONE; }
        boolean readable() { return mode == Mode.LOCAL || mode == Mode.OFFSET; }
        private static String fmt(LocalDateTime l, boolean seconds) {
            return String.format("%04d-%02d-%02dT%02d:%02d", l.getYear(), l.getMonthValue(), l.getDayOfMonth(), l.getHour(), l.getMinute())
                    + (seconds ? String.format(":%02d", l.getSecond()) : "");
        }
    }

    /** A window: instants for a one-time schedule (o*), clock texts for a recurring one (h*). */
    record Win(List<Integer> days, List<Integer> monthDays, List<Integer> months, Tm oStart, Tm oEnd, String hStart, String hEnd) {}

    record Spec(String kind, Tm start, Tm end, List<Win> wins, String zone, boolean known) {
        boolean kindOk() { return "one-time".equals(kind) || "recurring".equals(kind); }
        PolicySchedule build() {
            List<PolicySchedule.Window> ws = new ArrayList<>();
            for (Win w : wins) {
                boolean one = "one-time".equals(kind);
                ws.add(new PolicySchedule.Window(w.days(), w.monthDays(), one ? w.oStart().text() : w.hStart(), one ? w.oEnd().text() : w.hEnd(), w.months()));
            }
            return new PolicySchedule(kind, start.text(), end.text(), ws, zone, known);
        }
    }

    /** The independent model: epoch seconds, offsets and transitions from java.time zone rules only. */
    static final class Ref {
        /** The epoch second a stored text means in the zone; null when absent or unreadable. */
        static Long instant(Tm t, ZoneRules rules) {
            if (t.mode() == Mode.OFFSET) return t.ldt().toEpochSecond(ZoneOffset.ofTotalSeconds(t.offsetSeconds()));
            if (t.mode() != Mode.LOCAL) return null;
            return resolve(t.ldt(), rules);
        }
        /** Wall clock in a zone: one valid offset reads as is; an overlap reads as the earlier instant; a gap reads with the offset before it (shifts forward by the gap). */
        static long resolve(LocalDateTime l, ZoneRules r) {
            List<ZoneOffset> v = r.getValidOffsets(l);
            if (v.size() == 1) return l.toEpochSecond(v.get(0));
            if (v.size() == 2) return Math.min(l.toEpochSecond(v.get(0)), l.toEpochSecond(v.get(1)));
            return l.toEpochSecond(r.getTransition(l).getOffsetBefore());
        }
        static LocalDateTime wall(long epoch, ZoneRules r) {
            return LocalDateTime.ofEpochSecond(epoch + r.getOffset(Instant.ofEpochSecond(epoch)).getTotalSeconds(), 0, ZoneOffset.UTC);
        }
        /** Seconds of the day of a clock text, null when it is not HH:mm or HH:mm:ss of a real time. */
        static Integer clock(String t) {
            if (t == null || !t.matches("\\d{2}:\\d{2}(:\\d{2})?")) return null;
            int h = Integer.parseInt(t.substring(0, 2)), m = Integer.parseInt(t.substring(3, 5)), s = t.length() > 5 ? Integer.parseInt(t.substring(6, 8)) : 0;
            return h < 24 && m < 60 && s < 60 ? h * 3600 + m * 60 + s : null;
        }
        private static final Map<String, ZoneRules> RULES = new java.util.concurrent.ConcurrentHashMap<>();
        /** The rules of the spec's zone, read once per zone id (the 105 candidate offsets are looked up for every probe). */
        static ZoneRules rules(Spec s) { return RULES.computeIfAbsent(s.zone(), z -> ZoneId.of(z).getRules()); }

        static boolean windowsMalformed(Spec s, ZoneRules r) {
            for (Win w : s.wins()) {
                if ("one-time".equals(s.kind())) {
                    Long a = instant(w.oStart(), r), b = instant(w.oEnd(), r);
                    if (a == null || b == null || a > b) return true;
                } else {
                    Integer a = clock(w.hStart()), b = clock(w.hEnd());
                    if (a == null || b == null || a > b) return true;
                }
            }
            return false;
        }

        static String status(Spec s, long p) {
            if (!s.kindOk()) return "unknown";
            ZoneRules r = rules(s);
            if (s.start().mode() == Mode.BAD || s.end().mode() == Mode.BAD) return "unknown";
            Long st = instant(s.start(), r), en = instant(s.end(), r);
            if (st != null && en != null && st > en) return "unknown";
            if (st != null && p < st) return "upcoming";
            if (en != null && p > en) return s.known() || p > en + MARGIN ? "expired" : "unknown";
            if ("one-time".equals(s.kind())) {
                if (s.wins().isEmpty()) return st == null && en == null ? "always" : "active";
                if (windowsMalformed(s, r)) return "unknown";
                for (Win w : s.wins()) if (instant(w.oStart(), r) <= p && p <= instant(w.oEnd(), r)) return "active";
                return "upcoming";
            }
            if (s.wins().isEmpty() || windowsMalformed(s, r)) return "unknown";
            LocalDateTime now = wall(p, r);
            int sod = now.toLocalTime().toSecondOfDay();
            for (Win w : s.wins())
                if ((w.days().isEmpty() || w.days().contains(now.getDayOfWeek().getValue()))
                        && (w.months().isEmpty() || w.months().contains(now.getMonthValue()))
                        && (w.monthDays().isEmpty() || w.monthDays().contains(now.getDayOfMonth()))
                        && clock(w.hStart()) <= sod && sod <= clock(w.hEnd())) return "active";
            return "upcoming";
        }

        /** The 105 device offsets (-12:00 to +14:00, 15 minute steps) a wall-clock text of an unknown zone could stand for. */
        static List<String> candidateZones() {
            List<String> out = new ArrayList<>();
            for (int sec = -12 * 3600; sec <= 14 * 3600; sec += 900) out.add(ZoneOffset.ofTotalSeconds(sec).getId());
            return out;
        }
        /** The answer with no timezone evidence and whether the candidates alone caused an "unknown". */
        record ZoneAnswer(String word, boolean zoneOnly) {}
        /** The UTC reading, kept for anything but active/upcoming, else only when all 105 candidates give the same word (otherwise "unknown", zone only). */
        static ZoneAnswer unknownZone(Spec s, long p) {
            String base = status(s, p);
            if (s.known() || !(base.equals("active") || base.equals("upcoming"))) return new ZoneAnswer(base, false);
            for (String z : candidateZones()) if (!status(new Spec(s.kind(), s.start(), s.end(), s.wins(), z, false), p).equals(base)) return new ZoneAnswer("unknown", true);
            return new ZoneAnswer(base, false);
        }

        static boolean expiring(Spec s, long p) {
            if (!s.kindOk() || s.end().mode() == Mode.BAD || s.start().mode() == Mode.BAD) return false;
            ZoneRules r = rules(s);
            Long st = instant(s.start(), r), en = instant(s.end(), r);
            if (en == null || (st != null && st > en)) return false;
            return en >= p && en <= p + SOON;
        }

        /** The latest epoch second the end text can mean in any timezone it could stand for (offsets span -12 h to +14 h). */
        static Long latestEnd(Spec s) {
            Tm e = s.end();
            if (e.mode() == Mode.OFFSET) return instant(e, null);
            if (e.mode() != Mode.LOCAL) return null;
            return s.known() ? resolve(e.ldt(), rules(s)) : e.ldt().toEpochSecond(ZoneOffset.ofHours(-12));
        }

        /** The kind is supported and the stored bounds read and do not contradict each other. */
        static boolean shapeSoundBounds(Spec s) {
            if (!s.kindOk() || s.start().mode() == Mode.BAD || s.end().mode() == Mode.BAD) return false;
            ZoneRules r = rules(s);
            Long st = instant(s.start(), r), en = instant(s.end(), r);
            return st == null || en == null || st <= en;
        }

        /** Soundness view of the shape: everything status "active" may rest on is readable and consistent. */
        static boolean shapeSound(Spec s) {
            if (!shapeSoundBounds(s)) return false;
            if ("recurring".equals(s.kind()) && s.wins().isEmpty()) return false;
            return !windowsMalformed(s, rules(s));
        }
    }

    // ---------------------------------------------------------------- generation

    private static final ZoneRules BERLIN = ZoneId.of("Europe/Berlin").getRules(), NEW_YORK = ZoneId.of("America/New_York").getRules();

    private static List<Long> anchors() {
        List<Long> a = new ArrayList<>();
        for (ZoneRules r : List.of(BERLIN, NEW_YORK)) {
            Instant at = Instant.parse("2026-01-01T00:00:00Z");
            for (int i = 0; i < 4; i++) { var t = r.nextTransition(at); a.add(t.getInstant().getEpochSecond()); at = t.getInstant(); }
        }
        for (String t : List.of("2026-06-15T12:00:00Z", "2026-01-10T00:00:00Z", "2026-02-28T22:30:00Z", "2028-02-29T00:00:00Z", "2026-12-31T23:30:00Z",
                "2026-06-30T23:59:00Z", "2026-10-02T12:00:00Z", "2027-01-01T00:00:00Z")) a.add(Instant.parse(t).getEpochSecond());
        return a;
    }

    private static final long[] DELTAS = {0, 60, -60, H, -H, 3 * H, -3 * H, 12 * H, -12 * H, D, -D, 2 * D, -2 * D, 5 * D, -5 * D, 10 * D, -10 * D, 20 * D, -20 * D};

    private static long pick(Random rnd, long anchor) {
        long d = DELTAS[rnd.nextInt(DELTAS.length)];
        return anchor + d + (rnd.nextInt(4) == 0 ? rnd.nextInt(7200) - 3600 : 0);
    }

    /** A stored text for an instant near the anchor: wall clock in the zone (sometimes read with the wrong offset so it lands in a gap or overlap), or with an explicit offset. */
    private static Tm text(Random rnd, long epoch, Spec zoneHolder) {
        ZoneRules r = Ref.rules(zoneHolder);
        int roll = rnd.nextInt(100);
        if (roll < 8) return Tm.bad(new String[] {"", "   ", "garbage", "2026-13-01T00:00", "2026-02-30T00:00:00", "2026-10-01T00:00:00+0300",
                "2026/10/01@00:00", "2026-10-01 00:00", "2026-10-01T23:60", "2026-10-01"}[rnd.nextInt(10)]);
        long secs = epoch - epoch % (rnd.nextInt(3) == 0 ? 1 : 60);
        if (roll < 45) {
            int[] offs = {0, 3 * 3600, 2 * 3600, -5 * 3600, 19800, -4 * 3600};
            int off = offs[rnd.nextInt(offs.length)];
            return Tm.offset(LocalDateTime.ofEpochSecond(secs + off, 0, ZoneOffset.UTC), off, rnd.nextBoolean());
        }
        int off = r.getOffset(Instant.ofEpochSecond(secs + (rnd.nextInt(3) - 1) * 3 * H)).getTotalSeconds();
        return Tm.local(LocalDateTime.ofEpochSecond(secs + off, 0, ZoneOffset.UTC), rnd.nextBoolean());
    }

    private static final String[] CLOCKS = {"00:00", "00:00:00", "08:00", "08:30:15", "12:00", "17:59:59", "18:00", "22:00", "23:00", "23:59", "23:59:59", "02:00", "02:30", "03:00"};

    private static List<Integer> subset(Random rnd, int[] pool, int emptyOneIn) {
        if (rnd.nextInt(emptyOneIn) == 0) return List.of();
        List<Integer> out = new ArrayList<>();
        for (int v : pool) if (rnd.nextInt(3) == 0) out.add(v);
        return out;
    }

    private static Spec generate(Random rnd, List<Long> anchors) {
        int z = rnd.nextInt(5);
        String zone = z == 4 ? "UTC" : ZONES[z];
        boolean known = z != 4;
        long anchor = anchors.get(rnd.nextInt(anchors.size()));
        Spec holder = new Spec("one-time", Tm.none(), Tm.none(), List.of(), zone, known);
        int k = rnd.nextInt(100);
        String kind = k < 55 ? "one-time" : k < 92 ? "recurring" : new String[] {"unknown", "weekly", "ONE-TIME", "", null}[rnd.nextInt(5)];
        boolean recurring = "recurring".equals(kind);
        Tm start = Tm.none(), end = Tm.none();
        int b = rnd.nextInt(100);
        long s0 = pick(rnd, anchor), e0 = s0 + (rnd.nextInt(10) == 0 ? 0 : 1 + rnd.nextInt(12 * (int) D));
        if (b < 10) { /* both open */ }
        else if (b < 30) start = text(rnd, s0, holder);
        else if (b < 55) end = text(rnd, e0, holder);
        else if (b < 93) { start = text(rnd, s0, holder); end = text(rnd, e0, holder); }
        else { start = text(rnd, e0, holder); end = text(rnd, s0, holder); }   // reversed: start after end
        List<Win> wins = new ArrayList<>();
        int n = rnd.nextInt(100) < (recurring ? 5 : 30) ? 0 : 1 + rnd.nextInt(3);
        long w0 = pick(rnd, anchor);
        for (int i = 0; i < n; i++) {
            List<Integer> days = subset(rnd, new int[] {1, 2, 3, 4, 5, 6, 7}, 3), months = subset(rnd, new int[] {1, 2, 3, 6, 10, 11, 12}, 5),
                    monthDays = subset(rnd, new int[] {1, 2, 8, 15, 25, 28, 29, 30, 31}, 5);
            if (recurring) {
                String a = CLOCKS[rnd.nextInt(CLOCKS.length)], c = CLOCKS[rnd.nextInt(CLOCKS.length)];
                int roll = rnd.nextInt(100);
                if (roll < 12) c = a;                                                    // from == to
                else if (roll < 17) a = new String[] {null, "", "25:00", "24:00", "invalid", "8:00"}[rnd.nextInt(6)];
                else if (Ref.clock(a) != null && Ref.clock(c) != null && Ref.clock(a) > Ref.clock(c) && roll < 22) { /* keep from after to */ }
                else if (Ref.clock(a) != null && Ref.clock(c) != null && Ref.clock(a) > Ref.clock(c)) { String t = a; a = c; c = t; }
                wins.add(new Win(days, monthDays, months, Tm.none(), Tm.none(), a, c));
            } else {
                long len = rnd.nextInt(5) == 0 ? 0 : 1 + rnd.nextInt((int) (3 * D));
                long from = w0 + (i == 0 ? 0 : switch (rnd.nextInt(4)) { case 0 -> 0; case 1 -> -len / 2; case 2 -> len + 3600; default -> -(len + 7200); });
                Tm a = text(rnd, from, holder), c = text(rnd, from + len, holder);
                if (rnd.nextInt(100) < 6) { Tm t = a; a = c; c = t; }                    // window from after to
                wins.add(new Win(List.of(), List.of(), List.of(), a, c, null, null));
                w0 = from + len;
            }
        }
        // Panorama style: the schedule bounds are the extremes of the windows, for part of the one-time schedules
        if (!recurring && "one-time".equals(kind) && !wins.isEmpty() && rnd.nextInt(10) < 4) {
            Spec tmp = new Spec(kind, Tm.none(), Tm.none(), wins, zone, known);
            ZoneRules r = Ref.rules(tmp);
            Long lo = null, hi = null;
            for (Win w : wins) for (Tm t : List.of(w.oStart(), w.oEnd())) { Long v = Ref.instant(t, r); if (v != null) { lo = lo == null ? v : Math.min(lo, v); hi = hi == null ? v : Math.max(hi, v); } }
            if (lo != null) { start = text(rnd, lo, holder); end = text(rnd, hi, holder); }
        }
        return new Spec(kind, start, end, wins, zone, known);
    }

    /** Instants worth probing: every edge exactly, one second either side, the 26 h and 14 d edges, transitions, midnight edges. */
    private static TreeSet<Long> probes(Random rnd, Spec s, List<Long> anchors) {
        TreeSet<Long> out = new TreeSet<>();
        ZoneRules r = Ref.rules(s);
        List<Long> edges = new ArrayList<>();
        for (Tm t : List.of(s.start(), s.end())) { Long v = Ref.instant(t, r); if (v != null) edges.add(v); }
        for (Win w : s.wins()) for (Tm t : List.of(w.oStart(), w.oEnd())) { Long v = Ref.instant(t, r); if (v != null) edges.add(v); }
        Long en = Ref.instant(s.end(), r);
        if (en != null) for (long x : new long[] {MARGIN, -SOON, SOON, 0, 12 * H, 14 * H, -12 * H}) edges.add(en + x);
        long mid = en != null ? en : edges.isEmpty() ? anchors.get(rnd.nextInt(anchors.size())) : edges.get(0);
        Instant at = Instant.ofEpochSecond(mid - 3 * D);
        for (int i = 0; i < 2; i++) { var t = r.nextTransition(at); if (t == null) break; edges.add(t.getInstant().getEpochSecond()); edges.add(t.getInstant().getEpochSecond() + H); edges.add(t.getInstant().getEpochSecond() - H); at = t.getInstant(); }
        if ("recurring".equals(s.kind())) {
            LocalDateTime day0 = Ref.wall(mid, r).toLocalDate().atStartOfDay();
            for (int d = -2; d <= 2; d++) {
                LocalDateTime day = day0.plusDays(d);
                edges.add(Ref.resolve(day, r)); edges.add(Ref.resolve(day.plusSeconds(86399), r)); edges.add(Ref.resolve(day.plusSeconds(86340), r));
                for (Win w : s.wins()) for (String c : new String[] {w.hStart(), w.hEnd()}) { Integer sod = Ref.clock(c); if (sod != null) edges.add(Ref.resolve(day.plusSeconds(sod), r)); }
            }
        }
        for (long e : edges) { out.add(e); out.add(e - 1); out.add(e + 1); }
        // No timezone evidence: the candidate offsets move every wall-clock edge by up to -14 h / +12 h, so probe both sides of each of those shifts too.
        if (!s.known()) for (int n = 0; n < 6 && !edges.isEmpty(); n++) {
            long e = edges.get(rnd.nextInt(edges.size()));
            long x = new long[] {12 * H, -12 * H, 14 * H, -14 * H}[rnd.nextInt(4)];
            out.add(e + x); out.add(e + x - 1); out.add(e + x + 1);
        }
        for (int i = 0; i < 6; i++) out.add(mid + rnd.nextInt(30 * (int) D) - 15 * D);
        out.add(Instant.parse("2020-01-01T00:00:00Z").getEpochSecond()); out.add(Instant.parse("2040-01-01T00:00:00Z").getEpochSecond());
        return out;
    }

    // ---------------------------------------------------------------- the generated oracle

    @Test void statusAndExpiringMatchTheReferenceAndAreSoundForEverySeed() {
        for (long seed : SEEDS) runSeed(seed);
    }

    private void runSeed(long seed) {
        Random rnd = new Random(seed);
        List<Long> anchors = anchors();
        Map<String, Integer> reached = new java.util.TreeMap<>();
        int expiringTrue = 0, probesTotal = 0, bothEdges = 0;
        Map<String, Integer> perZoneActive = new java.util.TreeMap<>();
        for (int i = 0; i < SPECS_PER_SEED; i++) {
            Spec spec = generate(rnd, anchors);
            PolicySchedule schedule = spec.build();
            ZoneRules rules = Ref.rules(spec);
            Long latestEnd = Ref.latestEnd(spec);
            for (long p : probes(rnd, spec, anchors)) {
                String label = "seed " + seed + " spec " + i + " " + spec + " probe " + Instant.ofEpochSecond(p);
                Instant now = Instant.ofEpochSecond(p);
                String status = schedule.status(now);
                boolean expiring = schedule.expiring(now);
                probesTotal++;
                reached.merge(status, 1, Integer::sum);
                if (expiring) expiringTrue++;
                // (7) deterministic
                assertEquals(status, schedule.status(now), label);
                assertEquals(expiring, schedule.expiring(now), label);
                // (1)
                assertTrue(STATUSES.contains(status), label);
                // (2) soundness, independent of the reference
                if (status.equals("expired")) {
                    assertTrue(spec.kindOk() && latestEnd != null && p > latestEnd, "expired without the end provably behind: " + label);
                    assertTrue(Ref.shapeSoundBounds(spec), "expired on contradictory bounds: " + label);
                }
                if (status.equals("always")) assertTrue("one-time".equals(spec.kind()) && !spec.start().present() && !spec.end().present() && spec.wins().isEmpty(), "always: " + label);
                if (status.equals("active")) {
                    assertTrue(Ref.shapeSound(spec), "active on a malformed or contradictory shape: " + label);
                    assertTrue(activeByZonedDateTime(spec, now), "active outside a provable window: " + label);
                    perZoneActive.merge(spec.known() ? spec.zone() : "unknown", 1, Integer::sum);
                }
                if (!Ref.shapeSoundBounds(spec)) assertTrue(!status.equals("active") && !status.equals("always") && !status.equals("expired"), "contradictory bounds: " + label);
                // (3) completeness: exactly the reference (an unknown timezone reads its wall-clock texts as UTC: see the OBSERVED_ tests)
                var answer = Ref.unknownZone(spec, p);
                assertEquals(answer.word(), status, label);
                if (status.equals("unknown") || probesTotal % 6 == 0) assertEquals(answer.zoneOnly(), schedule.zoneOnlyUnknown(now), label);
                // The candidate rule is sound: a definite active/upcoming of an unknown zone is the word of every known zone it could be (every 7th offset, extremes included).
                if (!spec.known() && (status.equals("active") || status.equals("upcoming")) && probesTotal % 4 == 0) {
                    List<String> zones = Ref.candidateZones();
                    TreeSet<Integer> sample = new TreeSet<>(List.of(zones.size() - 1));
                    for (int zi = 0; zi < zones.size(); zi += 7) sample.add(zi);
                    for (int zi : sample)
                        assertEquals(status, Ref.status(new Spec(spec.kind(), spec.start(), spec.end(), spec.wins(), zones.get(zi), true), p), "wrong in zone " + zones.get(zi) + ": " + label);
                }
                // (4) expiring
                assertEquals(Ref.expiring(spec, p), expiring, label);
                if (status.equals("expired")) assertFalse(expiring, "expired is never expiring: " + label);
                if (!spec.kindOk()) assertFalse(expiring, label);
            }
        }
        for (String s : STATUSES) assertTrue(reached.getOrDefault(s, 0) >= 100, "seed " + seed + " reached " + s + " only " + reached.getOrDefault(s, 0) + " times: " + reached);
        assertTrue(expiringTrue >= 100, "expiring true only " + expiringTrue);
        for (String z : ZONES) assertTrue(perZoneActive.getOrDefault(z, 0) >= 20, "active in " + z + ": " + perZoneActive);
        assertTrue(perZoneActive.getOrDefault("unknown", 0) >= 20, perZoneActive.toString());
        assertTrue(probesTotal >= 20000, "probes " + probesTotal);
    }

    /** "active" re-derived with ZonedDateTime fields, a different formulation from the reference: inside start..end and a window. */
    private static boolean activeByZonedDateTime(Spec s, Instant now) {
        ZoneId zone = ZoneId.of(s.zone());
        ZonedDateTime z = now.atZone(zone);
        long p = now.getEpochSecond();
        ZoneRules r = zone.getRules();
        Long st = Ref.instant(s.start(), r), en = Ref.instant(s.end(), r);
        if (st != null && p < st) return false;
        if (en != null && p > en) return false;
        if ("one-time".equals(s.kind())) {
            if (s.wins().isEmpty()) return true;
            return s.wins().stream().anyMatch(w -> Ref.instant(w.oStart(), r) <= p && p <= Ref.instant(w.oEnd(), r));
        }
        return s.wins().stream().anyMatch(w -> (w.days().isEmpty() || w.days().contains(z.getDayOfWeek().getValue()))
                && (w.months().isEmpty() || w.months().contains(z.getMonthValue()))
                && (w.monthDays().isEmpty() || w.monthDays().contains(z.getDayOfMonth()))
                && !z.toLocalTime().isBefore(java.time.LocalTime.parse(w.hStart())) && !z.toLocalTime().isAfter(java.time.LocalTime.parse(w.hEnd())));
    }

    // ---------------------------------------------------------------- (5) monotonic in time

    @Test void aOneTimeScheduleWithOneWindowNeverGoesBackInTime() {
        for (long seed : SEEDS) {
            Random rnd = new Random(seed ^ 0x5ca1ab1eL);
            List<Long> anchors = anchors();
            int checked = 0;
            for (int i = 0; i < 500; i++) {
                int z = rnd.nextInt(5);
                String zone = z == 4 ? "UTC" : ZONES[z];
                boolean known = z != 4;
                Spec holder = new Spec("one-time", Tm.none(), Tm.none(), List.of(), zone, known);
                long from = pick(rnd, anchors.get(rnd.nextInt(anchors.size())));
                long to = from + (rnd.nextInt(8) == 0 ? 0 : 1 + rnd.nextInt((int) (4 * D)));
                Tm a = text(rnd, from, holder), c = text(rnd, to, holder);
                Spec s = new Spec("one-time", a, c, List.of(new Win(List.of(), List.of(), List.of(), a, c, null, null)), zone, known);
                if (!a.readable() || !c.readable() || Ref.status(s, from - 4 * D).equals("unknown")) continue;   // unreadable or reversed texts are not a window
                PolicySchedule schedule = s.build();
                ZoneRules zr = Ref.rules(s);
                long lo = Ref.instant(a, zr), hi = Ref.instant(c, zr);
                TreeSet<Long> sweep = new TreeSet<>();
                for (long edge : new long[] {lo, hi, hi + MARGIN})
                    for (long d : new long[] {-1, 0, 1, 60, -60, 3600, -3600, 6 * H, -6 * H}) sweep.add(edge + d);
                for (int n = 0; n < 40; n++) sweep.add(lo - 3 * D + rnd.nextInt((int) (hi - lo + 6 * D + MARGIN)));
                int rank = 0;
                boolean sawExpired = false;
                for (long p : sweep) {
                    String st = schedule.status(Instant.ofEpochSecond(p));
                    int r = switch (st) { case "upcoming" -> 0; case "active" -> 1; case "unknown" -> 2; case "expired" -> 3; default -> -1; };
                    if (r == 2 && !known) continue;   // an unknown zone leaves a zone-spread "unknown" band around the start and end: only definite words are ordered
                    assertTrue(r >= rank, "went back from rank " + rank + " to " + st + " at " + Instant.ofEpochSecond(p) + " " + s);
                    assertTrue(known ? r != 2 : r >= 0, st + " " + s);
                    rank = r; sawExpired |= r == 3;
                }
                assertTrue(sawExpired, "no expiry seen " + s);
                checked++;
            }
            assertTrue(checked >= 250, "monotonic cases " + checked);
        }
    }

    // ---------------------------------------------------------------- fixed boundary pins

    private static PolicySchedule oneTime(String start, String end, String zone, boolean known) {
        return new PolicySchedule("one-time", start, end, List.of(), zone, known);
    }
    private static Instant at(String t) { return Instant.parse(t); }

    @Test void theEndInstantIsInsideAndExpiredIsStrictlyAfterIt() {
        var s = oneTime("2026-10-01T00:00", "2026-10-05T12:00", "Europe/Istanbul", true);   // end = 09:00Z
        assertEquals("upcoming", s.status(at("2026-09-30T20:59:59Z")));
        assertEquals("active", s.status(at("2026-09-30T21:00:00Z")));
        assertEquals("active", s.status(at("2026-10-05T09:00:00Z")));
        assertEquals("expired", s.status(at("2026-10-05T09:00:01Z")));
        assertTrue(s.expiring(at("2026-10-05T09:00:00Z")));       // not before now
        assertFalse(s.expiring(at("2026-10-05T09:00:01Z")));      // already behind
        assertTrue(s.expiring(at("2026-09-21T09:00:00Z")));       // exactly 14 days ahead
        assertFalse(s.expiring(at("2026-09-21T08:59:59Z")));
    }

    @Test void anEndOfUnknownTimezoneExpiresOnlyMoreThan26HoursPastIt() {
        var s = oneTime(null, "2026-10-05T12:00", "UTC", false);
        assertEquals("active", s.status(at("2026-10-04T22:00:00Z")));       // before the end in every zone (UTC+14 reads it as 22:00Z the day before)
        assertEquals("unknown", s.status(at("2026-10-04T22:00:01Z")));      // a zone ahead of UTC has passed the end, the margin does not yet prove it
        assertEquals("unknown", s.status(at("2026-10-05T12:00:00Z")));      // formerly "active": the UTC reading of the end
        assertEquals("unknown", s.status(at("2026-10-05T12:00:01Z")));
        assertEquals("unknown", s.status(at("2026-10-06T14:00:00Z")));    // exactly 26 h
        assertEquals("expired", s.status(at("2026-10-06T14:00:01Z")));
        assertFalse(s.expiring(at("2026-10-06T14:00:01Z")));
    }

    @Test void aStartAfterTheEndAndWindowsFromAfterToAreUnknown() {
        assertEquals("unknown", oneTime("2026-10-05T12:00", "2026-10-01T00:00", "UTC", true).status(at("2026-10-03T00:00:00Z")));
        assertEquals("unknown", oneTime("2026-10-05T12:00", "2026-10-01T00:00", "UTC", true).status(at("2027-10-03T00:00:00Z")));
        assertFalse(oneTime("2026-10-05T12:00", "2026-10-01T00:00", "UTC", true).expiring(at("2026-09-30T00:00:00Z")));
        var reversedWindow = new PolicySchedule("one-time", null, null,
                List.of(new PolicySchedule.Window(List.of(), List.of(), "2026-10-05T12:00", "2026-10-01T00:00")), "UTC", true);
        assertEquals("unknown", reversedWindow.status(at("2026-10-03T00:00:00Z")));
        var goodThenBad = new PolicySchedule("one-time", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "2026-10-01T00:00", "2026-10-05T00:00"),
                new PolicySchedule.Window(List.of(), List.of(), "2026-10-09T00:00", "2026-10-07T00:00")), "UTC", true);
        assertEquals("unknown", goodThenBad.status(at("2026-10-03T00:00:00Z")));      // a later window does not hide a malformed one
        var recurring = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00"),
                new PolicySchedule.Window(List.of(), List.of(), "22:00", "02:00")), "UTC", true);
        assertEquals("unknown", recurring.status(at("2026-10-03T12:00:00Z")));
    }

    @Test void recurringWindowEdgesAreInclusiveAndFromEqualToIsOneSecond() {
        var daily = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00")), "Europe/Berlin", true);
        assertEquals("upcoming", daily.status(at("2026-10-02T05:59:59Z")));   // 07:59:59 CEST
        assertEquals("active", daily.status(at("2026-10-02T06:00:00Z")));
        assertEquals("active", daily.status(at("2026-10-02T16:00:00Z")));     // 18:00:00 CEST
        assertEquals("upcoming", daily.status(at("2026-10-02T16:00:01Z")));
        var point = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "12:00", "12:00")), "America/New_York", true);
        assertEquals("upcoming", point.status(at("2026-11-01T16:59:59Z")));  // 11:59:59 EST (after the fall-back)
        assertEquals("active", point.status(at("2026-11-01T17:00:00Z")));
        assertEquals("upcoming", point.status(at("2026-11-01T17:00:01Z")));
    }

    @Test void aRecurringWindowFollowsTheWallClockAcrossADaylightSavingTransition() {
        var daily = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00")), "America/New_York", true);
        assertEquals("active", daily.status(at("2026-03-07T13:00:00Z")));    // 08:00 EST
        assertEquals("upcoming", daily.status(at("2026-03-08T11:59:59Z")));  // 07:59:59 EDT the day after the shift
        assertEquals("active", daily.status(at("2026-03-08T12:00:00Z")));    // 08:00 EDT
    }

    @Test void expiredIsNeverClaimedAndAlwaysNeverReadFromAnIncompleteShape() {
        for (String kind : new String[] {null, "", "unknown", "weekly", "ONE-TIME"}) {
            var s = new PolicySchedule(kind, null, "2026-10-01T00:00", List.of(), "UTC", true);
            assertEquals("unknown", s.status(at("2026-12-01T00:00:00Z")), String.valueOf(kind));
            assertFalse(s.expiring(at("2026-09-25T00:00:00Z")), String.valueOf(kind));
        }
        assertEquals("unknown", PolicySchedule.unknown().status(at("2026-12-01T00:00:00Z")));
        assertEquals("unknown", new PolicySchedule("one-time", " ", null, List.of(), "UTC", true).status(at("2026-12-01T00:00:00Z")));
        assertEquals("unknown", new PolicySchedule("one-time", null, "", List.of(), "UTC", true).status(at("2026-12-01T00:00:00Z")));
        assertEquals("always", new PolicySchedule("one-time", null, null, List.of(), "UTC", true).status(at("2026-12-01T00:00:00Z")));
        assertEquals("unknown", new PolicySchedule("recurring", null, null, List.of(), "UTC", true).status(at("2026-12-01T00:00:00Z")));
        for (String zone : new String[] {null, "Mars/Base", ""}) {
            var s = new PolicySchedule("one-time", null, null, List.of(), zone, true);
            assertEquals("unknown", s.status(at("2026-12-01T00:00:00Z")), String.valueOf(zone));
            assertFalse(new PolicySchedule("one-time", null, "2026-12-02T00:00:00Z", List.of(), zone, true).expiring(at("2026-12-01T00:00:00Z")));
        }
        assertEquals("unknown", oneTime(null, null, "UTC", true).status(null));
        assertFalse(oneTime(null, "2026-12-02T00:00:00Z", "UTC", true).expiring(null));
    }

    // ---------------------------------------------------------------- cost of the candidate rule

    private static final java.lang.management.ThreadMXBean CPU = java.lang.management.ManagementFactory.getThreadMXBean();

    /** Minimum thread CPU time (wall clock where the JVM cannot report it) of {@code samples} runs: a busy host can only stretch a sample. */
    private static long minNanos(int samples, Runnable work) {
        boolean cpu = CPU.isCurrentThreadCpuTimeSupported();
        if (cpu && !CPU.isThreadCpuTimeEnabled()) CPU.setThreadCpuTimeEnabled(true);
        long min = Long.MAX_VALUE;
        for (int i = 0; i < samples; i++) {
            long t0 = cpu ? CPU.getCurrentThreadCpuTime() : System.nanoTime();
            work.run();
            min = Math.min(min, (cpu ? CPU.getCurrentThreadCpuTime() : System.nanoTime()) - t0);
        }
        return min;
    }

    /** An offset-dependent answer is found on the first two or three evaluations, so 10,000 calls cost a small multiple of the known-zone case (CPU-time ratio, never a wall-clock bound). */
    @Test void anOffsetDependentRecurringAnswerCostsAFewEvaluationsNotOneHundredAndFive() {
        var window = List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00"));
        var unknownZone = new PolicySchedule("recurring", null, null, window, "UTC", false);
        var knownZone = new PolicySchedule("recurring", null, null, window, "UTC", true);
        Instant[] probes = new Instant[10_000];
        for (int i = 0; i < probes.length; i++) probes[i] = Instant.parse("2026-10-02T00:00:00Z").plusSeconds(i * 331L);
        int[] unknowns = {0};
        Runnable known = () -> { for (Instant p : probes) knownZone.status(p); };
        Runnable unknown = () -> { int n = 0; for (Instant p : probes) if (unknownZone.status(p).equals("unknown")) n++; unknowns[0] = n; };
        known.run(); unknown.run();   // warm-up
        long knownNanos = minNanos(5, known), unknownNanos = minNanos(5, unknown);
        assertTrue(unknowns[0] >= probes.length * 9 / 10, "most probes of an 08:00-18:00 window are zone dependent: " + unknowns[0]);
        double ratio = (double) unknownNanos / Math.max(1, knownNanos);
        assertTrue(ratio < 15.0, "offset-dependent status cost " + String.format("%.1f", ratio) + "x the known-zone case (105 evaluations would be ~100x)");
    }

    // ---------------------------------------------------------------- (6) date

    private static final String[] MONTHS = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

    @Test void dateAcceptsExactlyTheDocumentedSpellingsAndNeverGivesAWrongInstant() {
        Random rnd = new Random(SEEDS[0]);
        for (int i = 0; i < 3000; i++) {
            LocalDateTime l = LocalDateTime.of(2000 + rnd.nextInt(60), 1 + rnd.nextInt(12), 1 + rnd.nextInt(28), rnd.nextInt(24), rnd.nextInt(60), rnd.nextInt(60));
            int off = new int[] {0, 3600, 7200, 10800, -18000, 19800, -34200, 50400, -43200}[rnd.nextInt(9)];
            String sign = off < 0 ? "-" : "+";
            String hh = String.format("%02d", Math.abs(off) / 3600), mm = String.format("%02d", Math.abs(off) % 3600 / 60);
            String iso = String.format("%04d-%02d-%02dT%02d:%02d:%02d", l.getYear(), l.getMonthValue(), l.getDayOfMonth(), l.getHour(), l.getMinute(), l.getSecond());
            OffsetDateTime want = OffsetDateTime.of(l, ZoneOffset.ofTotalSeconds(off));
            assertEquals(want, OffsetDateTime.parse(PolicySchedule.date(iso + sign + hh + ":" + mm)), iso);
            assertEquals(want, OffsetDateTime.parse(PolicySchedule.date(iso + sign + hh + mm)), iso);
            if (off == 0) assertEquals(want, OffsetDateTime.parse(PolicySchedule.date(iso + "Z")), iso);
            LocalDateTime noSeconds = l.withSecond(0);
            String[] local = {
                String.format("%04d-%02d-%02dT%02d:%02d", l.getYear(), l.getMonthValue(), l.getDayOfMonth(), l.getHour(), l.getMinute()),
                iso,
                String.format("%04d/%02d/%02d@%02d:%02d", l.getYear(), l.getMonthValue(), l.getDayOfMonth(), l.getHour(), l.getMinute()),
                String.format("%d-%s-%04d %d:%02d", l.getDayOfMonth(), MONTHS[l.getMonthValue() - 1], l.getYear(), l.getHour(), l.getMinute()),
                String.format("%d-%s-%04d %d:%02d:%02d", l.getDayOfMonth(), MONTHS[l.getMonthValue() - 1], l.getYear(), l.getHour(), l.getMinute(), l.getSecond())};
            LocalDateTime[] expect = {noSeconds, l, noSeconds, noSeconds, l};
            for (int f = 0; f < local.length; f++) assertEquals(expect[f], LocalDateTime.parse(PolicySchedule.date(local[f])), local[f]);
        }
        assertNull(PolicySchedule.date(null)); assertNull(PolicySchedule.date("")); assertNull(PolicySchedule.date("  \t"));
    }

    @Test void dateRefusesImpossibleAndUnrecognisedTextWithIllegalArgumentExceptionOnly() {
        String[] refused = {"2026-13-01T00:00", "2026-00-10T00:00", "2026-02-30T00:00", "2026-02-29T00:00:00", "2026-04-31T08:00", "2026-10-32T08:00", "2026-10-01T24:00",
            "2026-10-01T23:60", "2026-10-01T23:59:60", "2026/13/01@00:00", "2026/02/30@00:00", "30-Feb-2026 8:00", "31-Apr-2026 8:00:00", "1-Foo-2026 8:00", "1-Oct-2026 25:00",
            "2026-13-01T00:00:00+03:00", "2026-02-30T00:00:00+0300", "2026-10-01T00:00:00+19:00", "2026-10-01T00:00:00+03:00[Europe/Istanbul]",
            "2026-10-01", "00:00", "garbage", "2026-10-01 00:00", " 2026-10-01T00:00", "2026-10-01T00:00 ", "2026-10-01T00:00:00+0360", "20261001T0000", "2026-10-01T00:00:00.5"};
        for (String bad : refused) {
            try { String got = PolicySchedule.date(bad); fail("accepted " + bad + " as " + got); }
            catch (IllegalArgumentException expected) { /* the documented refusal */ }
        }
        Random rnd = new Random(SEEDS[1]);
        String alphabet = "0123456789-+:TZ/@ Oct";
        String[] seeds = {"2026-10-01T08:30:15+03:00", "2026-10-01T08:30:15-0500", "2026-10-01T08:30", "2026/10/01@08:30", "1-Oct-2026 8:30", "1-Oct-2026 8:30:15", "2026-10-01T08:30:15Z"};
        int accepted = 0;
        for (int i = 0; i < 20000; i++) {
            StringBuilder sb = new StringBuilder(seeds[rnd.nextInt(seeds.length)]);
            for (int n = rnd.nextInt(3); n > 0 && sb.length() > 0; n--) {
                int at = rnd.nextInt(sb.length());
                switch (rnd.nextInt(3)) {
                    case 0 -> sb.setCharAt(at, alphabet.charAt(rnd.nextInt(alphabet.length())));
                    case 1 -> sb.deleteCharAt(at);
                    default -> sb.insert(at, alphabet.charAt(rnd.nextInt(alphabet.length())));
                }
            }
            try {
                String got = PolicySchedule.date(sb.toString());
                if (got == null) { assertTrue(sb.toString().isBlank()); continue; }
                accepted++;
                assertEquals(got, PolicySchedule.date(got), "not idempotent: " + sb);   // the stored text reads back as the same text
            } catch (IllegalArgumentException expected) { /* only this one */ }
        }
        assertTrue(accepted >= 1000 && accepted < 20000, "accepted " + accepted);
    }

    /** OBSERVED. An hour-only offset ("+03") is read as +03:00: the right instant, but not one of the documented spellings. Question: refuse it or document it? */
    @Test void OBSERVED_dateAlsoAcceptsAnHourOnlyOffset() {
        assertEquals(OffsetDateTime.of(2026, 10, 1, 0, 0, 0, 0, ZoneOffset.ofHours(3)), OffsetDateTime.parse(PolicySchedule.date("2026-10-01T00:00:00+03")));
    }

    // ---------------------------------------------------------------- (7) no escaping exception, immutability

    @Test void garbageNeverEscapesAndTheRecordHoldsCopies() {
        Random rnd = new Random(SEEDS[2]);
        String[] bits = {null, "", " ", "x", "2026-10-01T00:00", "2026-10-01T00:00:00Z", "2026-10-01T00:00+03:00", "08:00", "25:00", "2026-13-40T99:99", "\u0000", "2026-10-01T00:00:00+0300"};
        String[] zones = {null, "", "UTC", "Europe/Berlin", "Nowhere/Land", "+03:00", "Z"};
        String[] kinds = {null, "", "one-time", "recurring", "x"};
        for (int i = 0; i < 20000; i++) {
            List<PolicySchedule.Window> ws = new ArrayList<>();
            for (int n = rnd.nextInt(3); n > 0; n--)
                ws.add(new PolicySchedule.Window(List.of(rnd.nextInt(9)), List.of(rnd.nextInt(33)), bits[rnd.nextInt(bits.length)], bits[rnd.nextInt(bits.length)], rnd.nextBoolean() ? null : List.of(rnd.nextInt(14))));
            var s = new PolicySchedule(kinds[rnd.nextInt(kinds.length)], bits[rnd.nextInt(bits.length)], bits[rnd.nextInt(bits.length)], ws, zones[rnd.nextInt(zones.length)], rnd.nextBoolean());
            Instant now = Instant.ofEpochSecond(rnd.nextInt(1_900_000_000));
            String a = s.status(now);
            assertTrue(STATUSES.contains(a));
            assertEquals(a, s.status(now));
            assertEquals(s.expiring(now), s.expiring(now));
            if (a.equals("always")) assertTrue("one-time".equals(s.kind()) && s.start() == null && s.end() == null && s.windows().isEmpty());
        }
        List<PolicySchedule.Window> source = new ArrayList<>(List.of(new PolicySchedule.Window(List.of(1), List.of(2), "08:00", "18:00")));
        var s = new PolicySchedule("recurring", null, null, source, "UTC", true);
        source.clear();
        assertEquals(1, s.windows().size());
        assertThrows(UnsupportedOperationException.class, () -> s.windows().add(s.windows().get(0)));
        List<Integer> days = new ArrayList<>(List.of(1)), monthDays = new ArrayList<>(List.of(2)), months = new ArrayList<>(List.of(3));
        var w = new PolicySchedule.Window(days, monthDays, "08:00", "18:00", months);
        days.clear(); monthDays.clear(); months.clear();
        assertEquals(List.of(1), w.days()); assertEquals(List.of(2), w.monthDays()); assertEquals(List.of(3), w.months());
        assertThrows(UnsupportedOperationException.class, () -> w.days().add(2));
        assertThrows(UnsupportedOperationException.class, () -> w.monthDays().add(2));
        assertThrows(UnsupportedOperationException.class, () -> w.months().add(2));
        assertEquals(List.of(), new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00", null).months());
    }

    // ---------------------------------------------------------------- OBSERVED: open questions for the Product Owner

    // ---------------------------------------------------------------- Q19 option A: no timezone evidence (R-02, R-03)

    /**
     * R-02 flipped. A recurring schedule has no timezone evidence (Check Point and Panorama store none): a 08:00-18:00 window is
     * neither "active" nor "upcoming" at any instant, because some candidate offset disagrees. With a known zone it is exact.
     */
    @Test void unknownTimezoneRecurringWindowIsUnknownBecauseTheZoneDecidesIt() {
        var window = List.of(new PolicySchedule.Window(List.of(), List.of(), "08:00", "18:00"));
        var daily = new PolicySchedule("recurring", null, null, window, "UTC", false);
        var known = new PolicySchedule("recurring", null, null, window, "UTC", true);
        for (String t : new String[] {"2026-10-02T00:00:00Z", "2026-10-02T09:00:00Z", "2026-10-02T12:00:00Z", "2026-10-02T19:00:00Z", "2026-10-02T23:59:59Z"}) {
            assertEquals("unknown", daily.status(at(t)), t);
            assertTrue(daily.zoneOnlyUnknown(at(t)), t);
            assertFalse(known.zoneOnlyUnknown(at(t)), t);
        }
        assertEquals("active", known.status(at("2026-10-02T09:00:00Z")));
        assertEquals("upcoming", known.status(at("2026-10-02T19:00:00Z")));
    }

    /**
     * R-03 flipped. A wall-clock start with an unknown timezone is "upcoming" or "active" only when every offset from UTC-12:00
     * to UTC+14:00 agrees: the start instants span -12 h to +14 h around the UTC reading, so the answer is "unknown" in between.
     */
    @Test void unknownTimezoneWallClockStartIsUnknownWithinTheOffsetSpread() {
        var s = oneTime("2026-10-05T00:00", null, "UTC", false);
        // the start is 2026-10-04T10:00Z in UTC+14 and 2026-10-05T12:00Z in UTC-12
        assertEquals("upcoming", s.status(at("2026-10-04T09:59:59Z")));
        assertEquals("unknown", s.status(at("2026-10-04T10:00:00Z")));
        assertEquals("unknown", s.status(at("2026-10-05T00:00:00Z")));      // formerly "active"
        assertEquals("unknown", s.status(at("2026-10-05T11:59:59Z")));
        assertEquals("active", s.status(at("2026-10-05T12:00:00Z")));
        assertTrue(s.zoneOnlyUnknown(at("2026-10-05T00:00:00Z")));
        assertFalse(s.zoneOnlyUnknown(at("2026-10-04T09:59:59Z")));
        assertFalse(s.zoneOnlyUnknown(at("2026-10-05T12:00:00Z")));
    }

    @Test void aOneTimeStartThreeDaysAwayIsDefiniteEvenWithoutAZone() {
        var s = oneTime("2026-10-05T00:00", null, "UTC", false);
        assertEquals("upcoming", s.status(at("2026-10-02T00:00:00Z")));     // 3 days ahead
        assertEquals("active", s.status(at("2026-10-08T00:00:00Z")));       // 3 days behind
        assertEquals("unknown", s.status(at("2026-10-04T18:00:00Z")));      // inside the +-26 h spread of the start
        assertEquals("unknown", s.status(at("2026-10-05T06:00:00Z")));
        assertEquals("upcoming", s.status(at("2026-10-03T21:59:59Z")));     // before UTC+14's reading of the start (10-04T10:00Z)
        assertEquals("active", s.status(at("2026-10-06T00:00:00Z")));       // after UTC-12's reading of the start (10-05T12:00Z)
        assertFalse(s.zoneOnlyUnknown(at("2026-10-02T00:00:00Z")));
        assertFalse(s.zoneOnlyUnknown(at("2026-10-08T00:00:00Z")));
        assertTrue(s.zoneOnlyUnknown(at("2026-10-04T18:00:00Z")));
        var knownZone = oneTime("2026-10-05T00:00", null, "UTC", true);
        assertEquals("active", knownZone.status(at("2026-10-05T00:00:00Z")));
        assertFalse(knownZone.zoneOnlyUnknown(at("2026-10-05T00:00:00Z")));
    }

    @Test void aBoundWithAnExplicitOffsetIsAnExactInstantWithoutAZone() {
        for (String start : new String[] {"2026-10-05T00:00:00Z", "2026-10-05T03:00:00+03:00"}) {
            var s = oneTime(start, null, "UTC", false);
            assertEquals("upcoming", s.status(at("2026-10-04T23:59:59Z")), start);
            assertEquals("active", s.status(at("2026-10-05T00:00:00Z")), start);
            assertFalse(s.zoneOnlyUnknown(at("2026-10-05T00:00:00Z")), start);
        }
        var bothOffsets = new PolicySchedule("one-time", "2026-10-01T00:00:00Z", "2026-10-05T00:00:00Z",
                List.of(new PolicySchedule.Window(List.of(), List.of(), "2026-10-02T00:00:00Z", "2026-10-03T00:00:00Z")), "UTC", false);
        assertEquals("active", bothOffsets.status(at("2026-10-02T12:00:00Z")));
        assertEquals("upcoming", bothOffsets.status(at("2026-10-03T12:00:00Z")));
        // an offsetless window next to offset bounds is zone dependent again
        var mixed = new PolicySchedule("one-time", "2026-10-01T00:00:00Z", "2026-10-05T00:00:00Z",
                List.of(new PolicySchedule.Window(List.of(), List.of(), "2026-10-02T00:00", "2026-10-03T00:00")), "UTC", false);
        assertEquals("unknown", mixed.status(at("2026-10-02T12:00:00Z")));
        assertTrue(mixed.zoneOnlyUnknown(at("2026-10-02T12:00:00Z")));
        assertEquals("upcoming", mixed.status(at("2026-10-01T05:00:00Z")));  // inside the bounds, before the window in every zone (UTC+14 starts it at 10-01T10:00Z)
    }

    @Test void aDailyWindowOfTheWholeDayStaysAPinnedCaseAndIsDefiniteInEveryZone() {
        // R-05 pin: 00:00-23:59 leaves 23:59:01-23:59:59 outside. Offsets are whole quarter hours, so the gap is hit at second :00-:59 of
        // minutes :59, :14, :29 and :44 of the UTC clock only by some candidates: those instants are unknown, every other one is definite.
        var daily = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "UTC", false);
        var known = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "UTC", true);
        assertEquals("upcoming", known.status(at("2026-10-02T23:59:30Z")));
        assertEquals("active", daily.status(at("2026-10-02T12:00:00Z")));     // no candidate reads :00 of a quarter hour as the last minute of the day
        assertEquals("active", known.status(at("2026-10-02T23:59:00Z")));
        assertEquals("unknown", daily.status(at("2026-10-02T23:59:30Z")));    // offset 0 reads the gap, +15 min reads 00:14:30
        assertEquals("unknown", daily.status(at("2026-10-02T12:14:30Z")));    // UTC+11:45 reads it as 23:59:30 (inside the gap) while UTC reads 12:14:30
    }

    /**
     * OBSERVED. An end text with an explicit offset is an exact instant, yet with no timezone evidence it still waits 26 hours
     * (status "unknown" in between). Fail closed and sound; question for the PO: should an explicit offset skip the margin?
     */
    @Test void OBSERVED_unknownTimezoneExplicitOffsetEndStillWaitsTheMargin() {
        var s = oneTime(null, "2026-10-05T12:00:00Z", "UTC", false);
        assertEquals("unknown", s.status(at("2026-10-05T12:00:01Z")));
        assertEquals("expired", s.status(at("2026-10-06T14:00:01Z")));
    }

    /**
     * OBSERVED. Windows stop at HH:mm: a daily 00:00-23:59 window is "upcoming" from 23:59:01 to 23:59:59, so the last
     * minute of the day reads as outside the schedule. Question for the PO: is 23:59 meant as the end of the minute?
     */
    @Test void OBSERVED_aWindowEndingAt2359DoesNotCoverTheLastMinuteOfTheDay() {
        var daily = new PolicySchedule("recurring", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59")), "UTC", true);
        assertEquals("active", daily.status(at("2026-10-02T23:59:00Z")));
        assertEquals("upcoming", daily.status(at("2026-10-02T23:59:30Z")));
        assertEquals("active", daily.status(at("2026-10-03T00:00:00Z")));
    }

    /**
     * OBSERVED. A one-time schedule whose window ends but whose own end is not stored is never "expired": after the window it reads
     * "upcoming" again (Panorama always stores the extremes of its windows as start and end, so only a hand-built or a future
     * mapper shape can reach this). Question for the PO: should the end of the last window count as the schedule end?
     */
    @Test void OBSERVED_aOneTimeWindowWithoutAStoredEndReadsUpcomingAfterItHasPassed() {
        var s = new PolicySchedule("one-time", null, null, List.of(new PolicySchedule.Window(List.of(), List.of(), "2026-10-01T00:00", "2026-10-02T00:00")), "UTC", true);
        assertEquals("active", s.status(at("2026-10-01T12:00:00Z")));
        assertEquals("upcoming", s.status(at("2026-11-01T12:00:00Z")));
        assertFalse(s.expiring(at("2026-10-01T12:00:00Z")));
    }

    /**
     * OBSERVED. A wall-clock end in a daylight-saving gap reads forward by the gap length (Berlin 2026-03-29T02:30 is
     * 01:30Z), and in an overlap it reads as the earlier instant (Berlin 2026-10-25T02:30 is 00:30Z, so the schedule is
     * expired for the second 02:30 on the clock). Neither is stated by a vendor source; question for the PO.
     */
    @Test void OBSERVED_aWallClockEndInADaylightSavingGapOrOverlap() {
        var gap = oneTime(null, "2026-03-29T02:30", "Europe/Berlin", true);
        assertEquals("active", gap.status(at("2026-03-29T01:30:00Z")));
        assertEquals("expired", gap.status(at("2026-03-29T01:30:01Z")));
        var overlap = oneTime(null, "2026-10-25T02:30", "Europe/Berlin", true);
        assertEquals("active", overlap.status(at("2026-10-25T00:30:00Z")));
        assertEquals("expired", overlap.status(at("2026-10-25T00:30:01Z")));
        assertEquals("expired", overlap.status(at("2026-10-25T01:30:00Z")));   // the clock reads 02:30 again, the schedule is already expired
    }

    /**
     * OBSERVED. A recurring schedule whose recurrence cannot be read (no window) keeps its stored end as proven: "expiring"
     * is true within 14 days of the end while the status inside the bounds is "unknown" (documented in CheckPointSchedule
     * boundsOnly). Windows that do not read leave expiring true for the same reason. Question: is that the intended
     * reading of "the schedule end as stored" for a schedule whose recurrence is unknown?
     */
    @Test void OBSERVED_aRecurringScheduleWithoutReadableWindowsStillExpiresByItsStoredEnd() {
        var boundsOnly = new PolicySchedule("recurring", "2026-09-01T00:00", "2026-10-05T00:00", List.of(), "UTC", false);
        assertEquals("unknown", boundsOnly.status(at("2026-10-01T00:00:00Z")));
        assertTrue(boundsOnly.expiring(at("2026-10-01T00:00:00Z")));
        assertEquals("upcoming", boundsOnly.status(at("2026-08-31T00:00:00Z")));
        var unreadable = new PolicySchedule("recurring", null, "2026-10-05T00:00", List.of(new PolicySchedule.Window(List.of(), List.of(), "22:00", "02:00")), "UTC", true);
        assertEquals("unknown", unreadable.status(at("2026-10-01T00:00:00Z")));    // a window crossing midnight
        assertTrue(unreadable.expiring(at("2026-10-01T00:00:00Z")));
    }
}
