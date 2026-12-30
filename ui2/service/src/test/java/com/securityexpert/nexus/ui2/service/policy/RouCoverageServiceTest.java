package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.RuleChange;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.StoredUpload;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMember.Member;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsUnusedMember.MemberState;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageService.CoverageUnavailableException;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageService.Unavailable;

/**
 * Step L6, the service over an in-memory repository fake: one idempotent {@code replaceCoverage} per scope-day, nothing written
 * when the snapshot or the history cannot be read, and the covered-day count D1 uses (ROU-L8, ROU-L9). Synthetic data only.
 */
class RouCoverageServiceTest {
    private static final String SCOPE = "policy-1";
    private static final LocalDate DAY = LocalDate.parse("2026-11-30");
    private static final Cell NONE = new Cell(List.of(), false);
    /** The table of a later L2 record: Check Point "Log" logs. The default table lists no logged Check Point value. */
    private static final RouLogSettingTable TABLE = new RouLogSettingTable(new RouLogSettingTable.Values(
        Set.of(), Set.of(), Set.of("None"), Set.of("Log"), Set.of(), Set.of()));

    /** The registry and coverage tables of the port, in memory; every other method of the port fails the test if called. */
    static final class Fake {
        final Map<String, List<StoredUpload>> uploads = new LinkedHashMap<>();
        final Map<String, List<CoverageRow>> coverage = new LinkedHashMap<>();
        int replaceCalls;
        Set<String> keysWithRows = Set.of();

        RouLedgerRepository port() {
            return (RouLedgerRepository) Proxy.newProxyInstance(RouLedgerRepository.class.getClassLoader(),
                new Class<?>[] {RouLedgerRepository.class}, (proxy, method, args) -> {
                    try {
                        return switch (method.getName()) {
                            case "uploadsOfDay" -> uploads.getOrDefault(args[0] + "|" + args[1], List.of());
                            case "ruleKeysWithRows" -> keysWithRows;
                            case "replaceCoverage" -> {
                                replaceCalls++;
                                coverage.put(args[1] + "|" + args[2], List.copyOf((List<CoverageRow>) args[3]));
                                yield null;
                            }
                            case "coverage" -> coverage.entrySet().stream().filter(e -> e.getKey().startsWith(args[0] + "|"))
                                .flatMap(e -> e.getValue().stream()).filter(r -> r.ruleKey().equals(args[1])).toList();
                            default -> throw new AssertionError("unexpected port call " + method.getName());
                        };
                    } catch (ClassCastException | IndexOutOfBoundsException wrong) {
                        throw new AssertionError(wrong);
                    }
                });
        }

        /** An upload whose log rows named every listed gateway (covered = gateways). */
        void upload(LocalDate day, List<String> gateways, long rows, long unattributable) {
            uploadCovering(day, gateways, gateways, rows, unattributable);
        }

        /** An upload with a manifest gateway set and the covered device ids its log rows resolved to (L5). */
        void uploadCovering(LocalDate day, List<String> gateways, List<String> covered, long rows, long unattributable) {
            uploads.computeIfAbsent(SCOPE + "|" + day, k -> new ArrayList<>()).add(new StoredUpload("up-" + day + "-" + gateways, SCOPE, day,
                gateways, "S1", "0".repeat(64), "LIVE", rows, rows - unattributable, unattributable, 0, covered));
        }

        List<CoverageRow> rows(LocalDate day) {
            return coverage.getOrDefault(SCOPE + "|" + day, List.of());
        }
    }

    private static Rule rule(String id, String uuid, String log, Map<String, List<String>> extras) {
        return new Rule(id, uuid, 1, "RULE-" + id, true, NONE, NONE, NONE, NONE, "Accept", log, "", extras);
    }

    private static PolicySnapshot snapshot(String vendor, String collectedAt, Rule... rules) {
        var meta = new Metadata(SCOPE, "src-1", "SRC", vendor, "c-1", "C", "POLICY-ALPHA", collectedAt, "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC"), new Target("dev-2", "FW-JULIET-06", "", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("s-1", "S", "CP access layer", null, List.of(rules))), Map.of(), List.of());
    }

    private static final Rule A = rule("r-a", "uid-a", "Log", Map.of());
    private static final Rule B = rule("r-b", "uid-b", "None", Map.of());
    private static final Rule C = rule("r-c", "uid-c", "Weird", Map.of());
    private static final Rule D = rule("r-d", "uid-d", "Log", Map.of("install-on", List.of("dev-2")));
    private static final PolicySnapshot SNAPSHOT = snapshot("CP", "2026-11-01T00:00:00Z", A, B, C, D);

    private static String key(String uid) {
        return PolicySnapshot.ref("cp", SCOPE, uid);
    }

    private static RouCoverageService service(Fake fake, RouCoverageService.Snapshots snapshots, RouCoverageService.History history, double tolerance) {
        return new RouCoverageService(fake.port(), snapshots, history, TABLE, tolerance);
    }

    private static RouCoverageService service(Fake fake) {
        return service(fake, id -> Optional.of(SNAPSHOT), (id, from, to) -> List.of(), 0.0);
    }

    private static CoverageWord word(Fake fake, LocalDate day, String uid) {
        return fake.rows(day).stream().filter(r -> r.ruleKey().equals(key(uid))).findFirst().orElseThrow().word();
    }

    // ---------------------------------------------------------------------------------------------- one day

    @Test
    void oneWordPerKeyedRuleWrittenInOneCallAndEveryWordFollowsTheEngine() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 1000, 0);
        var result = service(fake).recomputeDay(SCOPE, DAY);
        assertEquals(1, fake.replaceCalls, "all rules of the day are written in one replaceCoverage call");
        assertEquals(CoverageWord.COVERED, word(fake, DAY, "uid-a"));
        assertEquals(CoverageWord.NOT_LOGGED, word(fake, DAY, "uid-b"));
        assertEquals(CoverageWord.LOG_UNKNOWN, word(fake, DAY, "uid-c"));
        assertEquals(CoverageWord.COVERED, word(fake, DAY, "uid-d"));
        assertEquals(4, result.rulesWritten());
        assertEquals(Map.of(CoverageWord.COVERED, 2, CoverageWord.NOT_LOGGED, 1, CoverageWord.LOG_UNKNOWN, 1), result.words());
        assertEquals(SnapshotBasis.SNAPSHOT_IN_FORCE, fake.rows(DAY).get(0).basis());
    }

    @Test
    void rouL4AGatewayNoUploadCoversMakesTheRulePartialAndNeverCovered() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1"), 1000, 0);
        service(fake).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, word(fake, DAY, "uid-a"));
        assertEquals(1, fake.rows(DAY).stream().filter(r -> r.ruleKey().equals(key("uid-a"))).findFirst().orElseThrow().missingGateways());
        // install-on narrows rule D to dev-2, which the day does not cover
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, word(fake, DAY, "uid-d"));
        assertTrue(fake.rows(DAY).stream().noneMatch(r -> r.word() == CoverageWord.COVERED));
    }

    @Test
    void rouL5AListedGatewayWithNoLogRowsIsNotCoveredEvenWhenTheManifestNamesIt() {
        // two enforcing gateways (rule A is enforced on both); the day's log rows carry dev-1 only
        var fake = new Fake();
        fake.uploadCovering(DAY, List.of("dev-1", "dev-2"), List.of("dev-1"), 1000, 0);
        service(fake).recomputeDay(SCOPE, DAY);
        CoverageRow row = fake.rows(DAY).stream().filter(r -> r.ruleKey().equals(key("uid-a"))).findFirst().orElseThrow();
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, row.word());
        assertEquals(1, row.missingGateways());
        assertTrue(fake.rows(DAY).stream().noneMatch(r -> r.word() == CoverageWord.COVERED));
    }

    @Test
    void rouL5AGatewayWithNoRowAndNoAliasMatchIsUnknownNotCovered() {
        // the log holds one value with no confirmed alias: derive covers nothing, so both listed gateways are UNKNOWN
        var enrolled = Set.of("dev-1", "dev-2");
        var day = RouLedgerDayCoverage.derive(enrolled, List.of("FW-UNALIASED-01"), value -> Optional.empty(), true);
        assertTrue(day.coveredGateways().isEmpty());
        var fake = new Fake();
        fake.uploadCovering(DAY, List.of("dev-1", "dev-2"), day.coveredGateways(), 1000, 0);
        service(fake).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, word(fake, DAY, "uid-a"));
        assertEquals(2, fake.rows(DAY).stream().filter(r -> r.ruleKey().equals(key("uid-a"))).findFirst().orElseThrow().missingGateways());
        assertTrue(fake.rows(DAY).stream().noneMatch(r -> r.word() == CoverageWord.COVERED));
    }

    @Test
    void twoDisjointUploadsOfOneDayTogetherCoverBothGateways() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1"), 500, 0);
        fake.upload(DAY, List.of("dev-2"), 500, 0);
        service(fake).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.COVERED, word(fake, DAY, "uid-a"));
    }

    @Test
    void rouL5ARuleThatDoesNotLogOrHasAnUnknownSettingIsNeverCoveredEvenOnAFullyCoveredDay() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 1000, 0);
        service(fake).recomputeDay(SCOPE, DAY);
        assertEquals(Set.of(CoverageWord.NOT_LOGGED, CoverageWord.LOG_UNKNOWN),
            Set.of(word(fake, DAY, "uid-b"), word(fake, DAY, "uid-c")));
        assertEquals(CoverageWord.NOT_LOGGED, word(fake, DAY, "uid-b"));
        assertEquals(CoverageWord.LOG_UNKNOWN, word(fake, DAY, "uid-c"));
    }

    @Test
    void aRuleAddedOrModifiedInsideTheDayIsRuleChanged() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 1000, 0);
        List<Object[]> asked = new ArrayList<>();
        var service = service(fake, id -> Optional.of(SNAPSHOT), (id, from, to) -> {
            asked.add(new Object[] {id, from, to});
            return List.of(new RuleChange("uuid:uid-a", "r-a"));
        }, 0.0);
        service.recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.RULE_CHANGED, word(fake, DAY, "uid-a"));
        assertEquals(CoverageWord.COVERED, word(fake, DAY, "uid-d"));
        assertEquals(Instant.parse("2026-11-30T00:00:00Z"), asked.get(0)[1]);
        assertEquals(Instant.parse("2026-12-01T00:00:00Z"), asked.get(0)[2]);
    }

    @Test
    void unattributableRowsDegradeTheDayAboveTheToleranceAndNotWithinIt() {
        var strict = new Fake();
        strict.upload(DAY, List.of("dev-1", "dev-2"), 100, 4);
        service(strict).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.DEGRADED, word(strict, DAY, "uid-a"));
        var tolerant = new Fake();
        tolerant.upload(DAY, List.of("dev-1", "dev-2"), 100, 4);
        service(tolerant, id -> Optional.of(SNAPSHOT), (id, from, to) -> List.of(), 0.05).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.COVERED, word(tolerant, DAY, "uid-a"), "4 of 100 rows is within a 5 % tolerance (D9)");
    }

    @Test
    void theToleranceIsTheOperatorSettingAtZeroOneRowDegradesAboveTheRatioNotAndExactlyAtItNot() {
        // 1 of 400 rows (0.25 %): tolerance 0 is today's behaviour, the day is DEGRADED.
        var zero = new Fake();
        zero.upload(DAY, List.of("dev-1", "dev-2"), 400, 1);
        toleranceService(zero, () -> 0).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.DEGRADED, word(zero, DAY, "uid-a"));
        // The tolerance above the measured ratio (50 bp = 0.5 % > 0.25 %): not degraded.
        var above = new Fake();
        above.upload(DAY, List.of("dev-1", "dev-2"), 400, 1);
        toleranceService(above, () -> 50).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.COVERED, word(above, DAY, "uid-a"));
        // Exactly at the ratio (25 bp = 0.25 %): not above it, so not degraded; one more row is.
        var exact = new Fake();
        exact.upload(DAY, List.of("dev-1", "dev-2"), 400, 1);
        toleranceService(exact, () -> 25).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.COVERED, word(exact, DAY, "uid-a"), "a share exactly at the tolerance is not above it");
        var over = new Fake();
        over.upload(DAY, List.of("dev-1", "dev-2"), 400, 2);
        toleranceService(over, () -> 25).recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.DEGRADED, word(over, DAY, "uid-a"));
    }

    @Test
    void aChangedSettingAppliesToTheNextRecomputeOfTheSameServiceInstance() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 100, 4);
        int[] tolerance = {0};
        var service = toleranceService(fake, () -> tolerance[0]);
        service.recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.DEGRADED, word(fake, DAY, "uid-a"));
        tolerance[0] = 400;
        assertEquals(CoverageWord.DEGRADED, word(fake, DAY, "uid-a"), "a stored day is never rewritten by the setting alone");
        service.recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.COVERED, word(fake, DAY, "uid-a"), "4 of 100 rows at a 4 % tolerance is not above it");
    }

    private static RouCoverageService toleranceService(Fake fake, java.util.function.IntSupplier toleranceBp) {
        return new RouCoverageService(fake.port(), id -> Optional.of(SNAPSHOT), (id, from, to) -> List.of(), TABLE, toleranceBp);
    }

    @Test
    void theBasisIsInForceFromTheCollectionDayAndNearestBefore() {
        var fake = new Fake();
        LocalDate before = LocalDate.parse("2026-10-15");
        fake.upload(before, List.of("dev-1", "dev-2"), 10, 0);
        fake.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        service(fake).recomputeDay(SCOPE, before);
        service(fake).recomputeDay(SCOPE, DAY);
        assertEquals(SnapshotBasis.SNAPSHOT_NEAREST, fake.rows(before).get(0).basis());
        assertEquals(SnapshotBasis.SNAPSHOT_IN_FORCE, fake.rows(DAY).get(0).basis());
        var unreadableTime = new Fake();
        unreadableTime.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        service(unreadableTime, id -> Optional.of(snapshot("CP", "not-a-time", A)), (id, f, t) -> List.of(), 0.0).recomputeDay(SCOPE, DAY);
        assertEquals(SnapshotBasis.SNAPSHOT_NEAREST, unreadableTime.rows(DAY).get(0).basis(), "a collection time that cannot be read is not shown to be in force");
    }

    @Test
    void aRuleWithNoLedgerKeyOrASharedKeyGetsNoRow() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        var asa = service(fake, id -> Optional.of(snapshot("ASA", "2026-11-01T00:00:00Z", A, B)), (id, f, t) -> List.of(), 0.0).recomputeDay(SCOPE, DAY);
        assertEquals(0, asa.rulesWritten());
        assertEquals(2, asa.rulesWithoutKey(), "ASA is out of the ledger in phase 1 (D10)");
        assertEquals(List.of(), fake.rows(DAY));
        var twin = rule("r-x", "uid-a", "Log", Map.of());
        var shared = service(fake, id -> Optional.of(snapshot("CP", "2026-11-01T00:00:00Z", A, twin, B)), (id, f, t) -> List.of(), 0.0).recomputeDay(SCOPE, DAY);
        assertEquals(1, shared.rulesWritten());
        assertEquals(2, shared.rulesWithSharedKey(), "two rules with one key are not guessed apart");
        assertEquals(CoverageWord.NOT_LOGGED, word(fake, DAY, "uid-b"));
    }

    @Test
    void aDayWithNoUploadHasNoCoverageRowsAndOldRowsGo() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        service(fake).recomputeDay(SCOPE, DAY);
        assertFalse(fake.rows(DAY).isEmpty());
        fake.uploads.clear();
        service(fake).recomputeDay(SCOPE, DAY);
        assertEquals(List.of(), fake.rows(DAY));
    }

    // ---------------------------------------------------------------------------------------------- idempotence, unreadable inputs

    @Test
    void recomputingTheSameDayGivesTheSameRows() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1"), 1000, 0);
        var service = service(fake);
        service.recomputeDay(SCOPE, DAY);
        List<CoverageRow> first = fake.rows(DAY);
        service.recomputeDay(SCOPE, DAY);
        assertEquals(first, fake.rows(DAY));
        assertEquals(2, fake.replaceCalls);
        assertEquals(4, fake.rows(DAY).size(), "a rerun replaces, it never appends");
        assertEquals(fake.rows(DAY).stream().map(CoverageRow::ruleKey).sorted().toList(), fake.rows(DAY).stream().map(CoverageRow::ruleKey).toList(),
            "rows are in rule-key order, so the same inputs are the same rows");
    }

    @Test
    void anUnreadableSnapshotOrHistoryWritesNothingAndRaisesANamedError() {
        var fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        service(fake).recomputeDay(SCOPE, DAY);
        List<CoverageRow> before = fake.rows(DAY);
        int calls = fake.replaceCalls;

        var broken = service(fake, id -> { throw new IllegalStateException("stored snapshot is damaged"); }, (id, f, t) -> List.of(), 0.0);
        var e1 = assertThrows(CoverageUnavailableException.class, () -> broken.recomputeDay(SCOPE, DAY));
        assertEquals(Unavailable.SNAPSHOT_UNREADABLE, e1.reason());
        assertEquals("SNAPSHOT_UNREADABLE (IllegalStateException)", e1.getMessage(), "the word and the class only, never the cause's text");

        var missing = service(fake, id -> Optional.empty(), (id, f, t) -> List.of(), 0.0);
        assertEquals(Unavailable.SNAPSHOT_NOT_FOUND, assertThrows(CoverageUnavailableException.class, () -> missing.recomputeDay(SCOPE, DAY)).reason());

        var noHistory = service(fake, id -> Optional.of(SNAPSHOT), (id, f, t) -> { throw new IllegalStateException("db"); }, 0.0);
        assertEquals(Unavailable.HISTORY_UNREADABLE, assertThrows(CoverageUnavailableException.class, () -> noHistory.recomputeDay(SCOPE, DAY)).reason());

        assertEquals(calls, fake.replaceCalls, "no replaceCoverage call after the first successful one");
        assertEquals(before, fake.rows(DAY), "the stored day is untouched");

        var fresh = new Fake();
        fresh.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        assertThrows(CoverageUnavailableException.class, () -> service(fresh, id -> { throw new IllegalStateException(); }, (i, f, t) -> List.of(), 0.0)
            .recomputeDay(SCOPE, DAY));
        assertEquals(List.of(), fresh.rows(DAY), "nothing, in particular no COVERED, is written");
        assertEquals(0, fresh.replaceCalls);
    }

    // ---------------------------------------------------------------------------------------------- covered days (ROU-L8, ROU-L9)

    /** 120 days; every 5th day only dev-1 is covered, every 9th day there is no upload at all, every 11th day rule A changed. */
    private static Fake longRun(Service s) {
        var fake = new Fake();
        for (int i = 0; i < 120; i++) {
            LocalDate day = DAY.minusDays(119 - i);
            if (i % 9 == 4) continue;
            fake.upload(day, i % 5 == 0 ? List.of("dev-1") : List.of("dev-1", "dev-2"), 100, 0);
        }
        var service = s.make(fake);
        for (int i = 0; i < 120; i++) service.recomputeDay(SCOPE, DAY.minusDays(119 - i));
        return fake;
    }

    @FunctionalInterface
    private interface Service {
        RouCoverageService make(Fake fake);
    }

    private static final Service CHANGES = fake -> service(fake, id -> Optional.of(SNAPSHOT), (id, from, to) -> {
        int offset = (int) java.time.temporal.ChronoUnit.DAYS.between(from.atOffset(java.time.ZoneOffset.UTC).toLocalDate(), DAY);
        return (119 - offset) % 11 == 3 ? List.of(new RuleChange("uuid:uid-a", "r-a")) : List.of();
    }, 0.0);

    @Test
    void rouL8OnlyCoveredDaysCountAndTheyNeedNotBeConsecutive() {
        var fake = longRun(CHANGES);
        var service = CHANGES.make(fake);
        int expected = 0;
        List<LocalDate> coveredDays = new ArrayList<>();
        for (int i = 0; i < 120; i++) {
            boolean noUpload = i % 9 == 4, partial = i % 5 == 0, changed = i % 11 == 3;
            if (!noUpload && !partial && !changed) { expected++; coveredDays.add(DAY.minusDays(119 - i)); }
        }
        var days = service.coveredDays(SCOPE, key("uid-a"), null);
        assertEquals(expected, days.coveredDays());
        assertTrue(days.coveredDays() < 120 && days.coveredDays() > 60);
        // not consecutive: some counted days have an uncounted day between them
        assertTrue(coveredDays.stream().anyMatch(d -> !coveredDays.contains(d.plusDays(1)) && coveredDays.stream().anyMatch(o -> o.isAfter(d))));
        // days with PARTIAL_GATEWAYS or RULE_CHANGED are stored but add nothing
        long stored = fake.coverage.values().stream().flatMap(List::stream).filter(r -> r.ruleKey().equals(key("uid-a"))).count();
        assertTrue(stored > days.coveredDays());
        // the calendar span is beside the count: first to last stored day, inclusive; days without an upload sit inside it
        assertEquals(DAY.minusDays(119), days.firstDay());
        assertEquals(DAY, days.lastDay());
        assertEquals(120, days.calendarSpanDays());
        // a rule that never logs has stored days but no covered day
        assertEquals(0, service.coveredDays(SCOPE, key("uid-b"), null).coveredDays());
        assertEquals(0, service.coveredDays(SCOPE, key("uid-c"), null).coveredDays());
        // since narrows the window
        var recent = service.coveredDays(SCOPE, key("uid-a"), DAY.minusDays(9));
        assertEquals(coveredDays.stream().filter(d -> !d.isBefore(DAY.minusDays(9))).count(), recent.coveredDays());
        assertEquals(10, recent.calendarSpanDays());
        assertEquals(new RouCoverageService.CoveredDays(0, 0, null, null), service.coveredDays(SCOPE, "unknown-rule", null));
        assertNull(service.coveredDays(SCOPE, "unknown-rule", null).firstDay());
    }

    @Test
    void rouL8AndRouL9TheCoveredDayCountGatesI13AndUnknownMembersNeverYieldIt() {
        var fake = new Fake();
        for (int i = 0; i < 100; i++) fake.upload(DAY.minusDays(i), List.of("dev-1", "dev-2"), 100, 0);
        // a few days that are not covered: they must not be counted toward the 90
        for (int i = 100; i < 110; i++) fake.upload(DAY.minusDays(i), List.of("dev-1"), 100, 0);
        var service = service(fake);
        for (int i = 0; i < 110; i++) service.recomputeDay(SCOPE, DAY.minusDays(i));
        int covered = service.coveredDays(SCOPE, key("uid-a"), null).coveredDays();
        assertEquals(100, covered, "ten PARTIAL_GATEWAYS days do not count");
        var rule = new PolicyInsightsUnusedMember.Rule(key("uid-a"), covered, true, Map.of("PARTIAL_GATEWAYS", 10));

        var notSeen = new Member("obj-1", MemberState.NOT_SEEN, covered, DAY.minusDays(109), DAY);
        assertTrue(PolicyInsightsUnusedMember.evaluate(rule, notSeen).isPresent(), "NOT_SEEN for >= 90 covered days is an I13 candidate (D1)");
        var underObservation = new Member("obj-1", MemberState.NOT_SEEN, 89, DAY.minusDays(109), DAY);
        assertTrue(PolicyInsightsUnusedMember.evaluate(rule, underObservation).isEmpty(), "below 90 covered days a member is only 'under observation'");
        assertTrue(PolicyInsightsUnusedMember.evaluate(rule, new Member("obj-2", MemberState.UNKNOWN, covered, null, null)).isEmpty(), "UNKNOWN never counts (ROU-L9)");
        assertTrue(PolicyInsightsUnusedMember.evaluate(rule, new Member("obj-3", MemberState.NOT_AUDITABLE, covered, null, null)).isEmpty(), "NOT_AUDITABLE never counts (ROU-L9)");

        // a rule that does not log has no covered day, so even a NOT_SEEN member of it is no candidate (ROU-L5, ROU-L9)
        int off = service.coveredDays(SCOPE, key("uid-b"), null).coveredDays();
        assertEquals(0, off);
        var offRule = new PolicyInsightsUnusedMember.Rule(key("uid-b"), off, true, Map.of("NOT_LOGGED", 110));
        assertTrue(PolicyInsightsUnusedMember.evaluate(offRule, new Member("obj-1", MemberState.NOT_SEEN, 110, null, null)).isEmpty());
    }

    /** ROU-L13: a counter increase with zero attributed rows on a would-be covered day is a mismatch; nothing else changes. */
    @Test
    void rouL13_counterIncreaseWithNoAttributedRowIsAMismatch() {
        Set<String> increased = Set.of(sha256("uuid:uid-a"), sha256("uuid:uid-b"));
        Fake fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        var counting = new RouCoverageService(fake.port(), id -> Optional.of(SNAPSHOT), (id, from, to) -> List.of(), TABLE, () -> 0,
            (id, from, to) -> increased);
        counting.recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.LOG_COUNTER_MISMATCH, wordOf(fake, "uid-a"));
        assertEquals(CoverageWord.NOT_LOGGED, wordOf(fake, "uid-b")); // a rule that does not log is expected to have no row
        assertEquals(CoverageWord.COVERED, wordOf(fake, "uid-d")); // no increase: unchanged
        assertEquals(0, counting.coveredDays(SCOPE, key("uid-a"), null).coveredDays());

        fake.keysWithRows = Set.of(key("uid-a")); // with attributed rows the counter is context only
        counting.recomputeDay(SCOPE, DAY);
        assertEquals(CoverageWord.COVERED, wordOf(fake, "uid-a"));
    }

    @Test
    void unreadableCountersWriteNothing() {
        Fake fake = new Fake();
        fake.upload(DAY, List.of("dev-1", "dev-2"), 10, 0);
        var broken = new RouCoverageService(fake.port(), id -> Optional.of(SNAPSHOT), (id, from, to) -> List.of(), TABLE, () -> 0,
            (id, from, to) -> { throw new IllegalStateException("synthetic"); });
        var failure = assertThrows(CoverageUnavailableException.class, () -> broken.recomputeDay(SCOPE, DAY));
        assertEquals(Unavailable.COUNTERS_UNREADABLE, failure.reason());
        assertEquals(0, fake.replaceCalls);
    }

    private static CoverageWord wordOf(Fake fake, String uid) {
        return fake.rows(DAY).stream().filter(r -> r.ruleKey().equals(key(uid))).findFirst().orElseThrow().word();
    }

    private static String sha256(String text) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
