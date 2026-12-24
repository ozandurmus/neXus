package com.securityexpert.nexus.ui2.service.script;

import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.time.Clock;
import java.time.DayOfWeek;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;

import org.junit.jupiter.api.Test;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.stubbing.Answer;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.device.backup.BackupScheduleDue;

/**
 * Seeded simulation of the script scheduler's catch-up rule against an independent minute-scan oracle
 * ({@code SCRIPT_EXECUTION_CONTRACT.md} section 3.4: tick every 60 s, one-hour catch-up window -- "a missed nightly run
 * is not replayed six times after a long outage" --, fenced slot claim on {@code (script_id, slot)}, one run per fire,
 * {@code enabled = false} fires nothing; section 4 item 12: five-field cron read in {@code Europe/Istanbul} unless
 * {@code UI2_SCRIPT_SCHEDULE_ZONE}).
 *
 * <p>The rule under test is {@link BackupScheduleDue#dueSlot} (shared with the backup scheduler, read-only here): the slot
 * is the latest cron occurrence in {@code (now - window, now]} that the last run does not cover ({@code lastRun >= slot}
 * means nothing is due). The oracle is a tiny five-field matcher written in this file and evaluated minute by minute on
 * {@link ZonedDateTime}; it is itself checked against {@code java.time} before it is trusted. Every case uses its own
 * fixed seed, printed in every assertion message ({@code seed=<n> case=<i>}); nothing sleeps, every clock is a value.
 *
 * <p><b>Deliberately out of scope:</b> the cron dialect question (when both day-of-month and day-of-week are restricted,
 * classic cron fires on either, Spring's parser needs both) is open for the Product Owner. No generated cron restricts both
 * fields, none uses names ({@code MON}, {@code JAN}) or Spring-only syntax ({@code L}, {@code W}, {@code #}, {@code ?}).
 *
 * <p><b>DST observation (information for the Product Owner, not a defect: the product runs in {@code Europe/Istanbul},
 * which has no DST).</b> What {@code BackupScheduleDue} does in {@code Europe/Berlin}, observed with ticks every 60 s by
 * {@link #berlinDstObservationFiresAreStrictlyIncreasingWithoutDuplicates()} (it prints each case):
 * <ul>
 *   <li>spring change (29 Mar 2026, local 02:00 jumps to 03:00): a cron inside the skipped hour ({@code 30 2 * * *},
 *       {@code 0 2 * * *}, {@code 59 2 * * *}, {@code *}{@code /20 2 * * *}) <b>never fires that day</b> -- it is not shifted
 *       to 03:xx and not replayed afterwards; {@code 0 3 * * *} fires once at 03:00+02:00; an hourly cron goes 01:00+01:00,
 *       03:00+02:00;</li>
 *   <li>autumn change (25 Oct 2026, local 03:00 falls back to 02:00): a cron inside the repeated hour fires <b>twice</b>,
 *       once per offset ({@code 30 2 * * *}: 02:30+02:00 and 02:30+01:00; {@code *}{@code /20 2 * * *}: six fires); an hourly
 *       cron fires 02:00 twice; {@code 0 3 * * *} fires once.</li>
 * </ul>
 * This class asserts only that no instant is returned twice, that slots strictly increase, that the catch-up window holds
 * and that the loop terminates; away from the changes the slot equals the oracle.
 *
 * <p><b>Dialect observations (found by the oracle, for the Product Owner; {@code BackupScheduleDue} is shared with the
 * backup plane and is not changed here):</b> (1) Spring's day-of-week {@code *}{@code /n} starts on Monday, classic cron on
 * Sunday: {@code *}{@code /2} fires Mon, Wed, Fri, Sun, not Sun, Tue, Thu, Sat (pinned by
 * {@link #pinObservedDayOfWeekStarStepStartsOnMondayInSpringsParser()}, the classic expectation is the {@code @Disabled}
 * {@link #dayOfWeekStarStepStartsOnSundayAsInClassicCron()}); (2) a weekday range that starts at 7 and ends below it is read
 * as starting at 0. Since Spring Framework 7.0.12 the range {@code 7-7} is Sunday only, as in classic cron (before: 0-7).
 * The generators keep both out of the random draws.
 */
class ScriptScheduleCatchUpSimulationTest {

    private static final long WINDOW = ScriptScheduler.CATCH_UP_WINDOW_SECONDS;
    private static final ZoneId ISTANBUL = ZoneId.of("Europe/Istanbul");
    private static final ZoneId BERLIN = ZoneId.of("Europe/Berlin");
    private static final ZoneId UTC = ZoneOffset.UTC;
    /** Berlin 2026 transitions: 29 Mar 01:00Z (02:00 -> 03:00) and 25 Oct 01:00Z (03:00 -> 02:00). */
    private static final Instant BERLIN_SPRING = Instant.parse("2026-03-29T01:00:00Z");
    private static final Instant BERLIN_AUTUMN = Instant.parse("2026-10-25T01:00:00Z");

    private static final long SEED_MATCHER = 20261129_01L;
    private static final long SEED_A = 20261129_100_000L;
    private static final long SEED_B = 20261129_200_000L;
    private static final long SEED_B_BERLIN = 20261129_300_000L;
    private static final long SEED_FENCE = 20261129_400_000L;

    // ------------------------------------------------------------------ oracle

    /**
     * Independent five-field matcher: minute, hour, day of month, month, day of week; {@code *}, lists, ranges,
     * {@code *}{@code /n}, {@code a-b/n}; Sunday as 0 or 7. All five fields must match (equal to classic cron whenever at
     * most one of day-of-month and day-of-week is restricted, which is all this test generates).
     */
    static final class CronOracle {
        private final boolean[] minute;
        private final boolean[] hour;
        private final boolean[] dayOfMonth;
        private final boolean[] month;
        private final boolean[] dayOfWeek;

        CronOracle(String cron) {
            String[] f = cron.strip().split("\\s+");
            if (f.length != 5) {
                throw new IllegalArgumentException("five fields expected: " + cron);
            }
            minute = parse(f[0], 0, 59);
            hour = parse(f[1], 0, 23);
            dayOfMonth = parse(f[2], 1, 31);
            month = parse(f[3], 1, 12);
            dayOfWeek = parse(f[4], 0, 6);
        }

        /** Set of matching values; the star ranges over lo..hi, an explicit range may reach 7 in the weekday field. */
        private static boolean[] parse(String field, int lo, int hi) {
            boolean[] set = new boolean[Math.max(hi, 7) + 1];
            for (String part : field.split(",")) {
                String base = part;
                int step = 1;
                int slash = part.indexOf('/');
                if (slash >= 0) {
                    base = part.substring(0, slash);
                    step = Integer.parseInt(part.substring(slash + 1));
                }
                int from;
                int to;
                if (base.equals("*")) {
                    from = lo;
                    to = hi;
                } else if (base.indexOf('-') > 0) {
                    String[] ab = base.split("-");
                    from = Integer.parseInt(ab[0]);
                    to = Integer.parseInt(ab[1]);
                } else {
                    from = Integer.parseInt(base);
                    to = from;
                }
                for (int v = from; v <= to; v += step) {
                    set[v] = true;
                }
            }
            return set;
        }

        boolean matches(ZonedDateTime t) {
            int dow = t.getDayOfWeek().getValue() % 7; // Monday=1 .. Saturday=6, Sunday=0
            boolean dowOk = dayOfWeek[dow] || (dow == 0 && dayOfWeek[7]);
            return minute[t.getMinute()] && hour[t.getHour()] && dayOfMonth[t.getDayOfMonth()]
                    && month[t.getMonthValue()] && dowOk;
        }

        boolean matches(Instant minuteStart, ZoneId zone) {
            return matches(minuteStart.atZone(zone));
        }
    }

    /** Latest whole-minute match in {@code (after, upTo]}, scanning every minute (the oracle's definition of a slot). */
    private static Optional<Instant> latestMatch(CronOracle o, ZoneId zone, Instant after, Instant upTo) {
        for (long m = Math.floorDiv(upTo.getEpochSecond(), 60L);; m--) {
            Instant s = Instant.ofEpochSecond(m * 60L);
            if (!s.isAfter(after)) {
                return Optional.empty();
            }
            if (s.isAfter(upTo)) {
                continue;
            }
            if (o.matches(s, zone)) {
                return Optional.of(s);
            }
        }
    }

    // ----------------------------------------------------------- generators

    private static String field(Random r, int lo, int hi, boolean allowStar, int starWeight) {
        int kind = allowStar && r.nextInt(100) < starWeight ? 0 : 1 + r.nextInt(5);
        switch (kind) {
            case 0:
                return "*";
            case 1:
                return Integer.toString(lo + r.nextInt(hi - lo + 1));
            case 2: {
                TreeSet<Integer> values = new TreeSet<>();
                int n = 2 + r.nextInt(3);
                for (int i = 0; i < n; i++) {
                    values.add(lo + r.nextInt(hi - lo + 1));
                }
                StringBuilder sb = new StringBuilder();
                for (int v : values) {
                    sb.append(sb.length() == 0 ? "" : ",").append(v);
                }
                return sb.toString();
            }
            case 3: {
                int a = lo + r.nextInt(hi - lo + 1);
                int b = a + r.nextInt(hi - a + 1);
                return a + "-" + b;
            }
            case 4:
                return "*/" + (2 + r.nextInt(Math.max(1, (hi - lo) / 2)));
            default: {
                int a = lo + r.nextInt(hi - lo + 1);
                int b = a + r.nextInt(hi - a + 1);
                return a + "-" + b + "/" + (1 + r.nextInt(4));
            }
        }
    }

    /**
     * Weekday field without {@code *}{@code /n} (Spring starts it on Monday, see the pin) and without a range that starts at
     * 7 (Spring reads {@code 7-7/2} as {@code 0-7/2}); an explicit {@code a-b/n} with a in 0..6 and Sunday as 0 or 7 stays.
     */
    private static String dowField(Random r) {
        switch (r.nextInt(4)) {
            case 0:
                return Integer.toString(r.nextInt(8));
            case 1: {
                TreeSet<Integer> values = new TreeSet<>();
                int n = 2 + r.nextInt(3);
                for (int i = 0; i < n; i++) {
                    values.add(r.nextInt(8));
                }
                StringBuilder sb = new StringBuilder();
                for (int v : values) {
                    sb.append(sb.length() == 0 ? "" : ",").append(v);
                }
                return sb.toString();
            }
            case 2: {
                int a = r.nextInt(7);
                return a + "-" + (a + r.nextInt(8 - a));
            }
            default: {
                int a = r.nextInt(7);
                return a + "-" + (a + r.nextInt(8 - a)) + "/" + (1 + r.nextInt(3));
            }
        }
    }

    /** Never restricts both day-of-month and day-of-week (the open dialect question). */
    private static String randomCron(Random r, boolean sparse) {
        String minute = field(r, 0, 59, true, sparse ? 10 : 25);
        String hour = field(r, 0, 23, true, sparse ? 20 : 55);
        String month = field(r, 1, 12, true, sparse ? 60 : 92);
        String dom = "*";
        String dow = "*";
        int mode = r.nextInt(10);
        if (mode >= (sparse ? 7 : 8)) {
            dom = field(r, 1, 31, false, 0);
        } else if (mode >= (sparse ? 4 : 6)) {
            dow = dowField(r);
        }
        return minute + " " + hour + " " + dom + " " + month + " " + dow;
    }

    private static Instant randomInstantIn2026(Random r) {
        long from = Instant.parse("2026-01-01T00:00:00Z").getEpochSecond();
        long to = Instant.parse("2027-01-01T00:00:00Z").getEpochSecond();
        return Instant.ofEpochSecond(from + (long) (r.nextDouble() * (to - from)));
    }

    private static boolean nearBerlinTransition(Instant t, long marginSeconds) {
        return Math.abs(t.getEpochSecond() - BERLIN_SPRING.getEpochSecond()) < marginSeconds
                || Math.abs(t.getEpochSecond() - BERLIN_AUTUMN.getEpochSecond()) < marginSeconds;
    }

    // -------------------------------------------------- 1. oracle vs java.time

    private record MatcherCase(String cron, Predicate<ZonedDateTime> javaTime) {
    }

    @Test
    void oracleMatcherAgreesWithJavaTimeOnHandPickedCases() {
        List<MatcherCase> cases = List.of(
                new MatcherCase("30 2 * * *", t -> t.getHour() == 2 && t.getMinute() == 30),
                new MatcherCase("0 0 1 1 *", t -> t.getMonthValue() == 1 && t.getDayOfMonth() == 1
                        && t.getHour() == 0 && t.getMinute() == 0),
                new MatcherCase("*/15 * * * *", t -> t.getMinute() % 15 == 0),
                new MatcherCase("0 9-17 * * 1-5", t -> t.getMinute() == 0 && t.getHour() >= 9 && t.getHour() <= 17
                        && t.getDayOfWeek().getValue() <= 5),
                new MatcherCase("0 0 * * 0", t -> t.getMinute() == 0 && t.getHour() == 0
                        && t.getDayOfWeek() == DayOfWeek.SUNDAY),
                new MatcherCase("0 0 * * 7", t -> t.getMinute() == 0 && t.getHour() == 0
                        && t.getDayOfWeek() == DayOfWeek.SUNDAY),
                new MatcherCase("0 0 * * 6,7", t -> t.getMinute() == 0 && t.getHour() == 0
                        && t.getDayOfWeek().getValue() >= 6),
                new MatcherCase("0 12 29 2 *", t -> t.getMinute() == 0 && t.getHour() == 12
                        && t.getMonthValue() == 2 && t.getDayOfMonth() == 29),
                new MatcherCase("5,35 * * * *", t -> t.getMinute() == 5 || t.getMinute() == 35),
                new MatcherCase("10-20/5 * * * *", t -> t.getMinute() == 10 || t.getMinute() == 15
                        || t.getMinute() == 20),
                new MatcherCase("0 */6 * * *", t -> t.getMinute() == 0 && t.getHour() % 6 == 0),
                new MatcherCase("0 3 1,15 * *", t -> t.getMinute() == 0 && t.getHour() == 3
                        && (t.getDayOfMonth() == 1 || t.getDayOfMonth() == 15)),
                new MatcherCase("0 0 */10 * *", t -> t.getMinute() == 0 && t.getHour() == 0
                        && (t.getDayOfMonth() - 1) % 10 == 0),
                new MatcherCase("0 0 31 * *", t -> t.getMinute() == 0 && t.getHour() == 0 && t.getDayOfMonth() == 31),
                new MatcherCase("59 23 * 12 *", t -> t.getMinute() == 59 && t.getHour() == 23 && t.getMonthValue() == 12),
                new MatcherCase("0 0 * 6-8 1", t -> t.getMinute() == 0 && t.getHour() == 0
                        && t.getMonthValue() >= 6 && t.getMonthValue() <= 8 && t.getDayOfWeek() == DayOfWeek.MONDAY),
                new MatcherCase("* * * * *", t -> true),
                new MatcherCase("0 0 * * 2-4", t -> t.getMinute() == 0 && t.getHour() == 0
                        && t.getDayOfWeek().getValue() >= 2 && t.getDayOfWeek().getValue() <= 4),
                new MatcherCase("1-3 1-3 * * *", t -> t.getMinute() >= 1 && t.getMinute() <= 3
                        && t.getHour() >= 1 && t.getHour() <= 3),
                new MatcherCase("0 0 * 2 5-7", t -> t.getMinute() == 0 && t.getHour() == 0 && t.getMonthValue() == 2
                        && t.getDayOfWeek().getValue() >= 5));
        assertEquals(20, cases.size());
        // every minute of: a week of Nov 2026, the year change 2026/27, the 2028 leap day, two summer days
        List<LocalDateTime> starts = List.of(
                LocalDateTime.parse("2026-11-15T00:00:00"), LocalDateTime.parse("2026-12-30T00:00:00"),
                LocalDateTime.parse("2028-02-28T00:00:00"), LocalDateTime.parse("2026-07-05T00:00:00"),
                LocalDateTime.parse("2027-01-30T00:00:00"),
                LocalDateTime.parse("2027-02-05T00:00:00")); // a Friday in February
        int[] days = {8, 4, 3, 4, 3, 3};
        for (MatcherCase c : cases) {
            CronOracle oracle = new CronOracle(c.cron());
            int hits = 0;
            for (int s = 0; s < starts.size(); s++) {
                ZonedDateTime t = starts.get(s).atZone(UTC);
                ZonedDateTime end = t.plusDays(days[s]);
                for (; t.isBefore(end); t = t.plusMinutes(1)) {
                    boolean expected = c.javaTime().test(t);
                    hits += expected ? 1 : 0;
                    assertEquals(expected, oracle.matches(t),
                            "seed=" + SEED_MATCHER + " cron='" + c.cron() + "' at " + t);
                }
            }
            assertTrue(hits > 0, "seed=" + SEED_MATCHER + " the case never matched, so it proves nothing: " + c.cron());
        }
    }

    // ------------------------------------------------ 2. Property A: dueSlot

    @Test
    @ScaledTimeout(120)
    void dueSlotEqualsMinuteScanOracleOverRandomCronsZonesWindowsAndLastRuns() {
        ZoneId[] zones = {ISTANBUL, UTC, BERLIN};
        int due = 0;
        int emptyNoSlot = 0;
        int emptyCovered = 0;
        int lastRunBoundary = 0;
        for (int i = 0; i < 300; i++) {
            long caseSeed = SEED_A + i;
            Random r = new Random(caseSeed);
            String cron = randomCron(r, false);
            ZoneId zone = zones[r.nextInt(zones.length)];
            long window;
            switch (r.nextInt(6)) {
                case 0 -> window = 60;
                case 1 -> window = WINDOW;
                case 2 -> window = 86400;
                default -> window = 60 + r.nextInt(86341);
            }
            Instant now;
            do {
                now = randomInstantIn2026(r);
                if (r.nextInt(10) < 3) {
                    now = Instant.ofEpochSecond(Math.floorDiv(now.getEpochSecond(), 60L) * 60L); // exact minute
                }
                if (r.nextInt(10) == 0) {
                    now = now.plusNanos(1 + r.nextInt(999_999_999)); // the live tick carries sub-second time
                }
                // Berlin DST is observed separately; keep the window clear of the change here.
            } while (zone.equals(BERLIN) && nearBerlinTransition(now, 3L * 86400));
            Instant windowStart = now.minusSeconds(window);
            CronOracle oracle = new CronOracle(cron);
            Optional<Instant> latest = latestMatch(oracle, zone, windowStart, now);

            Optional<Instant> lastRun;
            switch (r.nextInt(7)) {
                case 0 -> lastRun = Optional.empty();
                case 1 -> lastRun = Optional.of(windowStart.minusSeconds(1 + r.nextInt(86400)));
                case 2 -> lastRun = Optional.of(windowStart.plusSeconds(r.nextInt((int) window + 1)));
                case 3 -> lastRun = Optional.of(latest.orElse(now.minusSeconds(60)));
                case 4 -> lastRun = Optional.of(latest.orElse(now.minusSeconds(60)).plusSeconds(1));
                case 5 -> lastRun = Optional.of(latest.orElse(now.minusSeconds(60)).minusSeconds(1));
                default -> lastRun = Optional.of(now.plusSeconds(1 + r.nextInt(7200)));
            }
            Optional<Instant> expected = latest.isPresent() && (lastRun.isEmpty() || lastRun.get().isBefore(latest.get()))
                    ? latest : Optional.empty();
            String ctx = "seed=" + caseSeed + " case=" + i + " cron='" + cron + "' zone=" + zone + " now=" + now
                    + " window=" + window + " lastRun=" + lastRun;

            Optional<Instant> actual = BackupScheduleDue.dueSlot(cron, lastRun, now, window, zone);
            assertEquals(expected, actual, ctx);
            assertTrue(actual.isEmpty() || !actual.get().isAfter(now), "never after now: " + ctx);
            assertTrue(actual.isEmpty() || actual.get().isAfter(windowStart), "never at or before now-window: " + ctx);
            assertTrue(actual.isEmpty() || actual.get().getNano() == 0 && actual.get().getEpochSecond() % 60 == 0,
                    "a slot is a whole minute: " + ctx);
            if (actual.isPresent()) {
                due++;
            } else if (latest.isEmpty()) {
                emptyNoSlot++;
            } else {
                emptyCovered++;
            }
            if (lastRun.isPresent() && latest.isPresent() && lastRun.get().equals(latest.get())) {
                lastRunBoundary++;
            }
        }
        System.out.println("[catch-up A] due=" + due + " noSlotInWindow=" + emptyNoSlot + " coveredByLastRun="
                + emptyCovered + " lastRun==slot=" + lastRunBoundary);
        assertTrue(due >= 60, "seed=" + SEED_A + " too few due cases to prove anything: " + due);
        assertTrue(emptyNoSlot >= 15, "seed=" + SEED_A + " too few no-slot cases: " + emptyNoSlot);
        assertTrue(emptyCovered >= 15, "seed=" + SEED_A + " too few covered-by-lastRun cases: " + emptyCovered);
        assertTrue(lastRunBoundary >= 10, "seed=" + SEED_A + " too few lastRun==slot cases: " + lastRunBoundary);
    }

    @Test
    void windowEdgeAndLastRunEdgeAreExact() {
        // "0 2 * * *" in UTC: slot 02:00:00Z.
        Instant slot = Instant.parse("2026-11-18T02:00:00Z");
        // now == slot: due (slot <= now).
        assertEquals(Optional.of(slot), BackupScheduleDue.dueSlot("0 2 * * *", Optional.empty(), slot, WINDOW, UTC));
        // now == slot - 1 s: not yet.
        assertEquals(Optional.empty(),
                BackupScheduleDue.dueSlot("0 2 * * *", Optional.empty(), slot.minusSeconds(1), WINDOW, UTC));
        // now - window == slot: the slot is exactly at the window start and is excluded.
        assertEquals(Optional.empty(),
                BackupScheduleDue.dueSlot("0 2 * * *", Optional.empty(), slot.plusSeconds(WINDOW), WINDOW, UTC));
        // one second inside the window it is still due.
        assertEquals(Optional.of(slot),
                BackupScheduleDue.dueSlot("0 2 * * *", Optional.empty(), slot.plusSeconds(WINDOW - 1), WINDOW, UTC));
        // sub-second now at the edge: slot == now - window - 0.5 s is outside, slot == now - window + 0.5 s is inside.
        assertEquals(Optional.empty(), BackupScheduleDue.dueSlot("0 2 * * *", Optional.empty(),
                slot.plusSeconds(WINDOW).plusMillis(500), WINDOW, UTC));
        assertEquals(Optional.of(slot), BackupScheduleDue.dueSlot("0 2 * * *", Optional.empty(),
                slot.plusSeconds(WINDOW).minusMillis(500), WINDOW, UTC));
        // lastRun == slot covers it (strictly: lastRun >= slot means nothing is due); one second earlier does not.
        assertEquals(Optional.empty(),
                BackupScheduleDue.dueSlot("0 2 * * *", Optional.of(slot), slot.plusSeconds(60), WINDOW, UTC));
        assertEquals(Optional.of(slot),
                BackupScheduleDue.dueSlot("0 2 * * *", Optional.of(slot.minusSeconds(1)), slot.plusSeconds(60), WINDOW, UTC));
    }

    @Test
    void invalidCronsReturnEmptyAndNeverThrow_sixFieldFormIsAcceptedByBackupButRefusedByScriptSchedule() {
        Instant now = Instant.parse("2026-11-18T02:30:00Z");
        List<String> invalid = new ArrayList<>(Arrays.asList(
                "* * * *", "", "   ", "60 * * * *", "* 24 * * *", "* * 32 * *", "* * * 13 *", "abc * * * *",
                "5-1 * * * *", "* * * * * * *", "- * * * *"));
        invalid.add(null);
        for (String cron : invalid) {
            String ctx = "seed=" + SEED_A + " invalid cron=" + (cron == null ? "null" : "'" + cron + "'");
            assertEquals(Optional.empty(), BackupScheduleDue.dueSlot(cron, Optional.empty(), now, WINDOW, UTC), ctx);
            assertEquals(Optional.empty(), BackupScheduleDue.dueSlot(cron, Optional.empty(), now, WINDOW), ctx);
            assertFalse(BackupScheduleDue.isValidCron(cron), ctx);
            assertEquals(Optional.empty(), ScriptSchedule.normalizeFiveFieldCron(cron), ctx);
        }
        // Six fields (seconds first): the backup plane accepts them, the script plane refuses them -- as they are.
        String sixFields = "0 30 2 * * *";
        assertTrue(BackupScheduleDue.isValidCron(sixFields));
        assertEquals(Optional.empty(), ScriptSchedule.normalizeFiveFieldCron(sixFields));
        assertEquals(BackupScheduleDue.dueSlot("30 2 * * *", Optional.empty(), now, WINDOW, UTC),
                BackupScheduleDue.dueSlot(sixFields, Optional.empty(), now, WINDOW, UTC));
        assertEquals(Optional.of(Instant.parse("2026-11-18T02:30:00Z")),
                BackupScheduleDue.dueSlot(sixFields, Optional.empty(), now, WINDOW, UTC));
        // Whitespace around and between the five fields is accepted by both planes.
        assertEquals(Optional.of("30 2 * * *"), ScriptSchedule.normalizeFiveFieldCron("  30   2 * *  * "));
        assertEquals(Optional.of(Instant.parse("2026-11-18T02:30:00Z")),
                BackupScheduleDue.dueSlot("  30   2 * *  * ", Optional.empty(), now, WINDOW, UTC));
    }

    // ------------------------------------------- day-of-week star-step pin

    /** Weekdays (java.time {@code getValue() % 7}: Sunday 0) on which {@code cron} fires at 00:00Z, over 15..21 Nov 2026. */
    private static List<Integer> weekdaysFiring(String cron) {
        List<Integer> days = new ArrayList<>();
        for (int d = 15; d <= 21; d++) { // Sunday 15 Nov .. Saturday 21 Nov 2026
            Instant midnight = Instant.parse("2026-11-" + d + "T00:00:00Z");
            if (BackupScheduleDue.dueSlot(cron, Optional.empty(), midnight, 60, UTC).isPresent()) {
                days.add(midnight.atZone(UTC).getDayOfWeek().getValue() % 7);
            }
        }
        return days;
    }

    /** Observed behaviour, pinned so a change of the parser (or a fix) is noticed: Spring starts day-of-week {@code *}{@code /n} on Monday. */
    @Test
    void pinObservedDayOfWeekStarStepStartsOnMondayInSpringsParser() {
        assertEquals(List.of(1, 3, 5, 0), weekdaysFiring("0 0 * * */2").stream().sorted(
                (a, b) -> Integer.compare(a == 0 ? 7 : a, b == 0 ? 7 : b)).toList(),
                "seed=" + SEED_A + " observed: '*/2' in the weekday field fires Mon, Wed, Fri, Sun");
        // Spring Framework 7.0.12: a range that starts and ends at 7 is Sunday only (7.0.9 read it as starting at 0)
        assertEquals(List.of(0), weekdaysFiring("0 0 * * 7-7/2").stream().sorted().toList());
        // an explicit start is not affected: 0-6/2 is Sun, Tue, Thu, Sat as in classic cron
        assertEquals(List.of(0, 2, 4, 6), weekdaysFiring("0 0 * * 0-6/2").stream().sorted().toList());
    }

    @Test
    @org.junit.jupiter.api.Disabled("DEFECT (dialect, for the Product Owner): day-of-week '*/n' starts on Monday in Spring's "
            + "CronExpression, classic cron starts it on Sunday ('*/2' = Sun, Tue, Thu, Sat); seed=" + SEED_A
            + " found it as 'seed=20261129100005 case=5 cron=* * * * */4'. BackupScheduleDue is shared with the backup plane "
            + "and is not changed by this lane.")
    void dayOfWeekStarStepStartsOnSundayAsInClassicCron() {
        assertEquals(List.of(0, 2, 4, 6), weekdaysFiring("0 0 * * */2").stream().sorted().toList());
    }

    // ------------------------------------------------ 3. Property B: ticks

    private static final class Sim {
        long[] ticks;
        final List<long[]> returned = new ArrayList<>(); // {slot, tickIndex}
        int outagesAboveWindow;
        int outagesBelowWindowWithSlot;
        int repeatTicks;
    }

    /** Ticks every <= 60 s (mode 0: exactly 60, mode 1: 20..60, mode 2: 60 with repeated ticks), with random outages. */
    private static long[] tickTimes(Random r, long start, long horizon) {
        long end = start + horizon;
        int outageCount = r.nextInt(4);
        List<long[]> outages = new ArrayList<>();
        for (int i = 0; i < outageCount; i++) {
            long from = start + r.nextInt((int) horizon);
            long dur;
            switch (r.nextInt(4)) {
                case 0 -> dur = r.nextInt(6 * 3600 + 1);
                case 1 -> dur = WINDOW - 120 + r.nextInt(241); // straddles the window length
                case 2 -> dur = r.nextInt((int) WINDOW);
                default -> dur = WINDOW + r.nextInt(6 * 3600 - (int) WINDOW + 1);
            }
            outages.add(new long[] {from, from + dur});
        }
        int mode = r.nextInt(3);
        List<Long> ticks = new ArrayList<>();
        long t = start + r.nextInt(60);
        while (t <= end) {
            long resume = -1;
            for (long[] o : outages) {
                if (t >= o[0] && t < o[1]) {
                    resume = Math.max(resume, o[1]);
                }
            }
            if (resume >= 0) {
                t = resume + r.nextInt(30);
                continue;
            }
            ticks.add(t);
            long gap = switch (mode) {
                case 0 -> 60;
                case 1 -> 20 + r.nextInt(41);
                default -> r.nextInt(10) == 0 ? 0 : 60;
            };
            t += gap;
        }
        return ticks.stream().mapToLong(Long::longValue).toArray();
    }

    /**
     * Runs the scheduler's loop over {@code ticks} (the recorded slot is updated whenever dueSlot returns one, as
     * findLastScheduledSlot does after runScheduledSlot admitted it) and asserts the catch-up properties.
     *
     * @param oracleExact whether {@code dueSlot} must equal the minute-scan oracle at every tick (false near Berlin DST)
     */
    private static Sim simulate(String cron, ZoneId zone, long[] ticks, long start, long horizon, String ctx,
            boolean berlin) {
        CronOracle oracle = new CronOracle(cron);
        // every oracle slot in [start - window - 60, end]
        List<Long> slotList = new ArrayList<>();
        for (long m = Math.floorDiv(start - WINDOW - 60, 60L); m * 60 <= start + horizon + 60; m++) {
            if (oracle.matches(Instant.ofEpochSecond(m * 60), zone)) {
                slotList.add(m * 60);
            }
        }
        long[] slots = slotList.stream().mapToLong(Long::longValue).toArray();

        Sim sim = new Sim();
        sim.ticks = ticks;
        Long recorded = null;
        Set<Long> seen = new HashSet<>();
        for (int k = 0; k < ticks.length; k++) {
            long t = ticks[k];
            Instant now = Instant.ofEpochSecond(t);
            Optional<Instant> actual = BackupScheduleDue.dueSlot(cron,
                    recorded == null ? Optional.empty() : Optional.of(Instant.ofEpochSecond(recorded)),
                    now, WINDOW, zone);
            String tctx = ctx + " tick#" + k + "=" + now + " recorded=" + recorded;

            long latestLe = latestAtOrBefore(slots, t);
            // Oracle expectation (the window rule): latest slot in (t - window, t] that the recorded slot does not cover.
            boolean oracleSlot = latestLe != Long.MIN_VALUE && latestLe > t - WINDOW
                    && (recorded == null || latestLe > recorded);
            boolean dstZone = berlin && (Math.abs(t - BERLIN_SPRING.getEpochSecond()) < WINDOW + 7200
                    || Math.abs(t - BERLIN_AUTUMN.getEpochSecond()) < WINDOW + 7200);
            if (!dstZone) {
                assertEquals(oracleSlot ? Optional.of(Instant.ofEpochSecond(latestLe)) : Optional.<Instant>empty(),
                        actual, tctx);
                if (k > 0) {
                    // Independent statement of "never replay": a slot at or before the previous tick was handled then.
                    long prev = ticks[k - 1];
                    boolean fresh = latestLe != Long.MIN_VALUE && latestLe > Math.max(prev, t - WINDOW);
                    assertEquals(fresh, actual.isPresent(), tctx + " prevTick=" + prev);
                    long gap = t - prev;
                    if (gap > WINDOW) {
                        sim.outagesAboveWindow++;
                    } else if (gap > 60 && fresh) {
                        sim.outagesBelowWindowWithSlot++;
                    }
                    if (gap == 0) {
                        sim.repeatTicks++;
                        assertTrue(actual.isEmpty(), "a repeated tick at the same instant fires nothing: " + tctx);
                    }
                }
            }
            if (actual.isPresent()) {
                long slot = actual.get().getEpochSecond();
                assertEquals(0, actual.get().getNano(), tctx);
                assertTrue(seen.add(slot), "slot returned twice: " + tctx + " slot=" + actual.get());
                assertTrue(recorded == null || slot > recorded, "slots strictly increase: " + tctx + " slot=" + actual.get());
                assertTrue(slot <= t && slot > t - WINDOW, "slot outside (now-window, now]: " + tctx + " slot=" + actual.get());
                if (k > 0) {
                    assertTrue(slot > ticks[k - 1], "an old slot was replayed: " + tctx + " slot=" + actual.get());
                }
                recorded = slot;
                sim.returned.add(new long[] {slot, k});
            }
        }

        if (!berlin) {
            // A slot that occurred while ticks ran with gaps <= 60 s is returned exactly once, within 60 s of its time.
            Map<Long, Integer> returnedAt = new LinkedHashMap<>();
            for (long[] ret : sim.returned) {
                returnedAt.put(ret[0], (int) ret[1]);
            }
            for (long s : slots) {
                int first = firstTickAtOrAfter(ticks, s);
                if (first <= 0 || first >= ticks.length) {
                    continue;
                }
                long t = ticks[first];
                long prev = ticks[first - 1];
                if (prev < s && t - prev <= 60) {
                    Integer at = returnedAt.get(s);
                    assertTrue(at != null, ctx + " covered slot " + Instant.ofEpochSecond(s) + " was never returned");
                    assertEquals(first, (int) at, ctx + " slot " + Instant.ofEpochSecond(s) + " returned at the wrong tick");
                    assertTrue(t - s <= 60, ctx + " slot " + Instant.ofEpochSecond(s) + " returned " + (t - s) + " s late");
                }
            }
        }
        return sim;
    }

    /** Largest value {@code <= x} in sorted {@code a}, or {@link Long#MIN_VALUE}. */
    private static long latestAtOrBefore(long[] a, long x) {
        int idx = Arrays.binarySearch(a, x);
        if (idx >= 0) {
            return a[idx];
        }
        int ins = -idx - 1;
        return ins == 0 ? Long.MIN_VALUE : a[ins - 1];
    }

    /** Index of the first tick {@code >= x} (ticks are non-decreasing), or {@code ticks.length}. */
    private static int firstTickAtOrAfter(long[] ticks, long x) {
        int lo = 0;
        int hi = ticks.length;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            if (ticks[mid] >= x) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        return lo;
    }

    @Test
    @ScaledTimeout(240)
    void seventyTwoHourTickSimulationInIstanbulNeverRunsASlotTwiceAndNeverReplaysOldOnes() {
        long horizon = 72L * 3600;
        int totalReturned = 0;
        int outagesAbove = 0;
        int outagesBelow = 0;
        int repeats = 0;
        int casesWithSlots = 0;
        long started = System.nanoTime();
        for (int i = 0; i < 100; i++) {
            long caseSeed = SEED_B + i;
            Random r = new Random(caseSeed);
            String cron = randomCron(r, false);
            long start = randomInstantIn2026(r).getEpochSecond();
            long[] ticks = tickTimes(r, start, horizon);
            String ctx = "seed=" + caseSeed + " case=" + i + " cron='" + cron + "' zone=" + ISTANBUL;
            Sim sim = simulate(cron, ISTANBUL, ticks, start, horizon, ctx, false);
            totalReturned += sim.returned.size();
            outagesAbove += sim.outagesAboveWindow;
            outagesBelow += sim.outagesBelowWindowWithSlot;
            repeats += sim.repeatTicks;
            casesWithSlots += sim.returned.isEmpty() ? 0 : 1;
        }
        System.out.println("[catch-up B] returned=" + totalReturned + " gapsAboveWindow=" + outagesAbove
                + " gapsBelowWindowWithMissedSlot=" + outagesBelow + " repeatedTicks=" + repeats
                + " casesWithSlots=" + casesWithSlots + " ms=" + (System.nanoTime() - started) / 1_000_000);
        assertTrue(casesWithSlots >= 70, "seed=" + SEED_B + " too few crons fired: " + casesWithSlots);
        assertTrue(totalReturned >= 500, "seed=" + SEED_B + " too few slots returned: " + totalReturned);
        assertTrue(outagesAbove >= 20, "seed=" + SEED_B + " too few outages longer than the window: " + outagesAbove);
        assertTrue(outagesBelow >= 10, "seed=" + SEED_B + " too few shorter outages with a missed slot: " + outagesBelow);
        assertTrue(repeats >= 20, "seed=" + SEED_B + " too few repeated ticks: " + repeats);
    }

    @Test
    void nightlyAfterLongOutageRunsOnceNotOncePerMissedNight() {
        // Contract 3.4: "a missed nightly run is not replayed six times after a long outage".
        String cron = "0 2 * * *"; // Istanbul local 02:00 = 23:00Z the evening before
        Instant restart = Instant.parse("2026-11-24T23:20:00Z"); // six nights missed, 20 min after the 23:00Z slot
        Optional<Instant> slot = BackupScheduleDue.dueSlot(cron,
                Optional.of(Instant.parse("2026-11-18T23:00:00Z")), restart, WINDOW, ISTANBUL);
        assertEquals(Optional.of(Instant.parse("2026-11-24T23:00:00Z")), slot);
        // and one second after the window closed there is nothing at all
        assertEquals(Optional.empty(), BackupScheduleDue.dueSlot(cron,
                Optional.of(Instant.parse("2026-11-18T23:00:00Z")),
                Instant.parse("2026-11-24T23:00:00Z").plusSeconds(WINDOW), WINDOW, ISTANBUL));
        // recorded again, a restart loop right after finds nothing
        assertEquals(Optional.empty(), BackupScheduleDue.dueSlot(cron, slot, restart.plusSeconds(1), WINDOW, ISTANBUL));
    }

    // ------------------------------------------------ DST (Europe/Berlin)

    @Test
    @ScaledTimeout(240)
    void berlinDstWindowsKeepSlotsStrictlyIncreasingWithoutDuplicates() {
        Instant[] starts = {Instant.parse("2026-03-28T00:00:00Z"), Instant.parse("2026-10-24T00:00:00Z")};
        long horizon = 96L * 3600; // 28..31 March and 24..27 October
        for (int s = 0; s < starts.length; s++) {
            for (int i = 0; i < 12; i++) {
                long caseSeed = SEED_B_BERLIN + s * 1000L + i;
                Random r = new Random(caseSeed);
                String cron = randomCron(r, true).replaceAll("^(\\S+) (\\S+) (\\S+) (\\S+) (\\S+)$", "$1 $2 $3 * $5");
                if (i < 8) {
                    // crons inside the skipped (spring) / repeated (autumn) local hour
                    String[] inHour = {"30 2 * * *", "0 2 * * *", "*/20 2 * * *", "59 2 * * *", "0 2-3 * * *", "0 * * * *",
                        "*/30 * * * *", "15 2 * * *"};
                    cron = inHour[i];
                }
                long start = starts[s].getEpochSecond();
                long[] ticks = tickTimes(r, start, horizon);
                String ctx = "seed=" + caseSeed + " case=" + i + " cron='" + cron + "' zone=" + BERLIN;
                simulate(cron, BERLIN, ticks, start, horizon, ctx, true);
            }
        }
    }

    @Test
    @ScaledTimeout(240)
    void berlinDstObservationFiresAreStrictlyIncreasingWithoutDuplicates() {
        // Ticks every 60 s without outage: what does the scheduler fire for a cron inside the skipped/repeated hour?
        String[] crons = {"30 2 * * *", "0 2 * * *", "59 2 * * *", "0 3 * * *", "*/20 2 * * *", "0 * * * *"};
        Instant[][] spans = {
            {Instant.parse("2026-03-28T12:00:00Z"), Instant.parse("2026-03-29T12:00:00Z")},
            {Instant.parse("2026-10-24T12:00:00Z"), Instant.parse("2026-10-25T12:00:00Z")}};
        for (Instant[] span : spans) {
            for (String cron : crons) {
                CronOracle oracle = new CronOracle(cron);
                List<Instant> fired = new ArrayList<>();
                Optional<Instant> recorded = Optional.empty();
                for (Instant t = span[0]; !t.isAfter(span[1]); t = t.plusSeconds(60)) {
                    Optional<Instant> slot = BackupScheduleDue.dueSlot(cron, recorded, t, WINDOW, BERLIN);
                    if (slot.isPresent()) {
                        assertFalse(fired.contains(slot.get()), "duplicate instant " + slot.get() + " for '" + cron + "'");
                        assertTrue(fired.isEmpty() || slot.get().isAfter(fired.get(fired.size() - 1)),
                                "not strictly increasing " + slot.get() + " for '" + cron + "'");
                        assertTrue(!slot.get().isAfter(t) && slot.get().isAfter(t.minusSeconds(WINDOW)),
                                "slot outside the window " + slot.get() + " for '" + cron + "'");
                        fired.add(slot.get());
                        recorded = slot;
                    }
                }
                // instants a naive minute-scan of local wall-clock would call a match
                List<Instant> naive = new ArrayList<>();
                for (Instant t = span[0]; !t.isAfter(span[1]); t = t.plusSeconds(60)) {
                    if (oracle.matches(t, BERLIN)) {
                        naive.add(t);
                    }
                }
                StringBuilder sb = new StringBuilder("[berlin dst] ").append(span[0].toString(), 0, 10)
                        .append(" cron='").append(cron).append("' fired(local)=");
                for (Instant f : fired) {
                    sb.append(f.atZone(BERLIN).toLocalTime()).append(f.atZone(BERLIN).getOffset()).append(' ');
                }
                sb.append("| naive-minute-scan matches=").append(naive.size()).append(" fired=").append(fired.size());
                System.out.println(sb);
            }
        }
    }

    // ------------------------------------------------ 4. fenced claim via ScriptScheduler.evaluateAt

    private static final class FakeRepo {
        final Map<String, ScriptRecord> scripts = new LinkedHashMap<>();
        final Map<String, Instant> lastSlot = new LinkedHashMap<>();
        /** every claim that reached the fence, in order: {@code scriptId|slot} */
        final List<String> admitCalls = new ArrayList<>();
        final Map<String, List<Instant>> admitted = new LinkedHashMap<>();
        String failFindFor;
        String failVersionFor;
        int claimThrows;

        ScriptRepository mockRepository() {
            Answer<Object> answer = (InvocationOnMock inv) -> switch (inv.getMethod().getName()) {
                case "findAll" -> List.copyOf(scripts.values());
                case "findLastScheduledSlot" -> {
                    String id = inv.getArgument(0);
                    if (id.equals(failFindFor)) {
                        throw new IllegalStateException("simulated read failure for " + id);
                    }
                    yield Optional.ofNullable(lastSlot.get(id));
                }
                case "findVersion" -> {
                    String id = inv.getArgument(0);
                    if (id.equals(failVersionFor)) {
                        claimThrows++;
                        throw new IllegalStateException("simulated version read failure for " + id);
                    }
                    ScriptRecord s = scripts.get(id);
                    yield Optional.of(new ScriptVersionRecord(id, s.currentVersion(), "a".repeat(64), 16L,
                            "script_body/" + id + "/" + "a".repeat(64) + ".enc", "key-1", new byte[32], List.of(),
                            s.credentialRefs(), s.egressDeviceTargets(), s.createdByActorFingerprint(), s.createdAt()));
                }
                case "admitRun" -> {
                    String jobId = inv.getArgument(0);
                    String scriptId = inv.getArgument(1);
                    int version = inv.getArgument(2);
                    String triggerKind = inv.getArgument(3);
                    Optional<Instant> slot = inv.getArgument(4);
                    String runAs = inv.getArgument(5);
                    List<String> egress = inv.getArgument(6);
                    List<String> targets = inv.getArgument(7);
                    List<String> refs = inv.getArgument(8);
                    Instant requestedAt = inv.getArgument(9);
                    String requestedBy = inv.getArgument(10);
                    admitCalls.add(scriptId + "|" + slot.orElse(null));
                    ScriptRecord s = scripts.get(scriptId);
                    if (s == null || slot.isEmpty() || !s.enabled()) {
                        yield Optional.empty();
                    }
                    Instant prev = lastSlot.get(scriptId);
                    if (prev != null && !prev.isBefore(slot.get())) {
                        yield Optional.empty();
                    }
                    lastSlot.put(scriptId, slot.get());
                    admitted.computeIfAbsent(scriptId, k -> new ArrayList<>()).add(slot.get());
                    yield Optional.of(new ScriptRunRecord(
                            jobId, scriptId, version, "REQUESTED", Optional.empty(), triggerKind, slot,
                            runAs, requestedBy, requestedAt, Optional.empty(), Optional.empty(), Optional.empty(),
                            Optional.empty(), 0, 0, false, false, Optional.empty(), Optional.empty(), null,
                            Optional.empty(), Optional.empty(), Optional.empty(), egress, targets,
                            refs, Optional.empty(), Optional.empty()));
                }
                default -> org.mockito.Answers.RETURNS_DEFAULTS.answer(inv);
            };
            return mock(ScriptRepository.class, withSettings().defaultAnswer(answer));
        }

        void put(String id, boolean enabled, Optional<String> schedule, Instant created) {
            scripts.put(id, new ScriptRecord(id, "name-" + id, "sh", 1, enabled, schedule, 300, List.of(),
                    List.of("dev-1"), List.of("cred-1"), "none", RoleToken.OPERATOR, "admin", created, created));
        }
    }

    @Test
    @ScaledTimeout(240)
    void evaluateAtClaimsEachSlotAtMostOnceNeverForDisabledOrBlankAndIsolatesAFailingScript() {
        long horizon = 72L * 3600;
        int firedTotal = 0;
        int failedTicks = 0;
        // the scheduler logs one WARNING with a stack per failing tick; keep the strong reference so the level sticks
        java.util.logging.Logger schedulerLog = java.util.logging.Logger.getLogger(ScriptScheduler.class.getName());
        java.util.logging.Level previousLevel = schedulerLog.getLevel();
        schedulerLog.setLevel(java.util.logging.Level.OFF);
        try {
            for (int i = 0; i < 6; i++) {
                long caseSeed = SEED_FENCE + i;
                Random r = new Random(caseSeed);
                String cronEnabled = randomCron(r, true).replaceAll("^(\\S+) (\\S+) (\\S+) (\\S+) (\\S+)$", "$1 $2 $3 * $5");
                if (i % 3 == 0) {
                    cronEnabled = "*/" + (5 + r.nextInt(20)) + " * * * *"; // frequent: many slots, many outages
                }
                String cronThrowing = "*/" + (3 + r.nextInt(10)) + " * * * *";
                String cronDisabled = "* * * * *"; // would fire every minute were it enabled
                long start = randomInstantIn2026(r).getEpochSecond();
                long[] ticks = tickTimes(r, start, horizon);
                String ctx = "seed=" + caseSeed + " case=" + i + " cronEnabled='" + cronEnabled + "' cronThrowing='"
                        + cronThrowing + "'";

                Instant created = Instant.ofEpochSecond(start);
                FakeRepo repo = new FakeRepo();
                // the throwing script is first in the list, so an uncaught exception would stop the enabled one
                repo.put("script-throwing", true, Optional.of(cronThrowing), created);
                repo.put("script-enabled", true, Optional.of(cronEnabled), created);
                repo.put("script-disabled", false, Optional.of(cronDisabled), created);
                repo.put("script-blank", true, Optional.of("   "), created);
                repo.put("script-empty", true, Optional.empty(), created);

                ScriptRepository mockRepo = repo.mockRepository();
                Clock clock = Clock.fixed(created, ZoneOffset.UTC);
                ScriptExecutionService service = new ScriptExecutionService(mockRepo, mock(CredentialReferenceRepository.class),
                        null, mock(ArtefactStore.class), clock, ScriptExecutionService.MAX_SCRIPT_BYTES);
                ScriptScheduler scheduler = new ScriptScheduler(mockRepo, service, clock, ISTANBUL);

                CronOracle oracleEnabled = new CronOracle(cronEnabled);
                List<Long> slotList = new ArrayList<>();
                for (long m = Math.floorDiv(start - WINDOW - 60, 60L); m * 60 <= start + horizon + 60; m++) {
                    if (oracleEnabled.matches(Instant.ofEpochSecond(m * 60), ISTANBUL)) {
                        slotList.add(m * 60);
                    }
                }
                long[] slots = slotList.stream().mapToLong(Long::longValue).toArray();

                Long expectedRecorded = null;
                List<Instant> expectedEnabled = new ArrayList<>();
                for (int k = 0; k < ticks.length; k++) {
                    long t = ticks[k];
                    // the throwing script fails on a third of the ticks, once at the read of its last slot, once at its version
                    repo.failFindFor = null;
                    repo.failVersionFor = null;
                    int die = r.nextInt(6);
                    if (die == 0) {
                        repo.failFindFor = "script-throwing";
                    } else if (die == 1) {
                        repo.failVersionFor = "script-throwing";
                    }
                    if (die <= 1) {
                        failedTicks++;
                    }
                    int before = repo.admitted.values().stream().mapToInt(List::size).sum();
                    int fired = scheduler.evaluateAt(Instant.ofEpochSecond(t));
                    int after = repo.admitted.values().stream().mapToInt(List::size).sum();
                    assertEquals(after - before, fired, ctx + " tick#" + k + " the return value counts admitted runs");

                    long latest = latestAtOrBefore(slots, t);
                    if (latest != Long.MIN_VALUE && latest > t - WINDOW && (expectedRecorded == null || latest > expectedRecorded)) {
                        expectedRecorded = latest;
                        expectedEnabled.add(Instant.ofEpochSecond(latest));
                    }
                    assertEquals(expectedEnabled, repo.admitted.getOrDefault("script-enabled", List.of()),
                            ctx + " tick#" + k + "=" + Instant.ofEpochSecond(t)
                                    + " the enabled script is unaffected by the failing one");
                }
                firedTotal += repo.admitted.values().stream().mapToInt(List::size).sum();

                Set<String> distinct = new HashSet<>(repo.admitCalls);
                assertEquals(repo.admitCalls.size(), distinct.size(), ctx + " a (script, slot) claim was attempted twice");
                for (String call : repo.admitCalls) {
                    assertFalse(call.startsWith("script-disabled"), ctx + " the disabled script reached the fence: " + call);
                    assertFalse(call.startsWith("script-blank"), ctx + " the blank schedule reached the fence: " + call);
                    assertFalse(call.startsWith("script-empty"), ctx + " the empty schedule reached the fence: " + call);
                }
                assertTrue(repo.lastSlot.keySet().stream().allMatch(k -> k.equals("script-enabled") || k.equals("script-throwing")),
                        ctx + " only the enabled scripts may record a slot");
                for (List<Instant> slotsOfScript : repo.admitted.values()) {
                    for (int j = 1; j < slotsOfScript.size(); j++) {
                        assertTrue(slotsOfScript.get(j).isAfter(slotsOfScript.get(j - 1)),
                                ctx + " admitted slots strictly increase: " + slotsOfScript);
                    }
                }
            }
        } finally {
            schedulerLog.setLevel(previousLevel);
        }
        System.out.println("[catch-up fence] admittedTotal=" + firedTotal + " failingTicks=" + failedTicks);
        assertTrue(firedTotal >= 300, "seed=" + SEED_FENCE + " too few admitted runs: " + firedTotal);
        assertTrue(failedTicks >= 500, "seed=" + SEED_FENCE + " too few failing ticks: " + failedTicks);
    }
}
