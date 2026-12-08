package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository.Version;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Counts;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.Coverage;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.NewRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport.Input;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReportInputs.Request;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredSummary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PolicyCatalog;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Principals;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Refused;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.View;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Reason;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Verdict;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The snapshot staleness threshold as an operator setting (ZONE_MATRIX_CONTRACT.md 5.9, 6.2 item 9, Amendment 2026-11-23;
 * PO rule 2026-12-02): no value is the labelled interim 24 hours exactly as before; a set value drives the STALE verdicts,
 * the summary and the evidence report, and is labelled as an operator's, never as the bank's. Every clock here is injected
 * and fixed; the dates are built relative to it.
 */
class ZoneMatrixStalenessSettingTest {
    private static final Instant NOW = Instant.parse("2026-11-25T08:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** A clock the test moves. */
    static final class MovingClock extends Clock {
        Instant now;
        MovingClock(Instant now) { this.now = now; }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private final MovingClock clock = new MovingClock(NOW);
    private final FakeZoneMatrixSettingsRepository store = new FakeZoneMatrixSettingsRepository(clock);
    private final ZoneMatrixSettingsService settings = new ZoneMatrixSettingsService(store, clock);
    private final ZoneMatrixServiceTest.Memory versions = new ZoneMatrixServiceTest.Memory();
    private final ZoneMatrixRunServiceTest.FakeRuns runs = new ZoneMatrixRunServiceTest.FakeRuns();
    private final List<Map<String, Object>> catalog = new ArrayList<>();
    private final List<ZoneMatrixRunService> services = new ArrayList<>();
    private final ZoneMatrixService zoneMatrix = new ZoneMatrixService(versions, new Principals() {
        @Override public boolean holdsComplianceAdmin(String actor) { return false; }
        @Override public boolean isRoot(String actor) { return false; }
    }, MAPPER, clock);
    private String activeId;

    @AfterEach void close() { services.forEach(ZoneMatrixRunService::close); }

    // ------------------------------------------------------------------ fixture

    private ZoneMatrixRunService runService() {
        PolicyCatalog policies = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.copyOf(catalog); }
            @Override public Optional<PolicySnapshot> find(String policyId) { return Optional.empty(); }
        };
        var service = new ZoneMatrixRunService(runs, versions, policies, MAPPER, clock, Duration.ofSeconds(30),
                ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES, settings::threshold);
        services.add(service);
        return service;
    }

    /** One active version, and one policy per age, each with a COMPLETE run of that version. */
    private void policiesAged(int... hours) {
        String zoneA = UUID.randomUUID().toString();
        String zoneB = UUID.randomUUID().toString();
        var zones = List.of(
                new ZoneMatrixContent.Zone(zoneA, "ZONE-ALPHA", "synthetic", "DATABASE", List.of(ZoneBlock.parse("192.0.2.0/25"))),
                new ZoneMatrixContent.Zone(zoneB, "ZONE-BRAVO", "synthetic", "USER", List.of(ZoneBlock.parse("198.51.100.0/24"))));
        var cells = List.of(new ZoneMatrixContent.Cell(zoneA, zoneB, "DENY_ALL", List.of(), "HIGH", null, "", "EMPTY", null, null));
        var content = new ZoneMatrixContent(zones, new ZoneMatrixContent.Matrix("DENY_ALL", "MEDIUM", null, List.of(), cells));
        activeId = UUID.randomUUID().toString();
        versions.rows.put(activeId, new Version(activeId, 1, "ACTIVE", 2, content.canonicalJson(), content.sha256(), null,
                "editor-1", NOW, "editor-1", NOW, "publisher-1", NOW.minus(Duration.ofDays(1))));
        for (int h : hours) {
            String id = "P-" + h + "H";
            catalog.add(new java.util.LinkedHashMap<>(Map.of("id", id, "vendor", "CP", "name", "policy-" + id, "sourceId", "src-" + id,
                    "sourceName", "FW-TANGO-04", "containerId", "ctr-" + id, "containerName", "domain-juliet",
                    "collectedAt", NOW.minus(Duration.ofHours(h)).toString(), "ruleCount", 3)));
            String runId = UUID.randomUUID().toString();
            runs.start(new NewRun(runId, activeId, 1, content.sha256(), id, "test", NOW.minus(Duration.ofMinutes(10)),
                    NOW.minus(Duration.ofHours(h))));
            assertTrue(runs.complete(runId, NOW.minus(Duration.ofMinutes(5)), 100, new Counts(0, 1, 0, 0, 0, 0),
                    new Coverage("COMPLETE", List.of(), 0, true, "CP", NOW.minus(Duration.ofHours(h)), 3), List.of(), List.of()));
        }
    }

    private static Verdict verdictOf(StoredSummary summary, int hours) {
        return summary.policies().stream().filter(p -> p.policyId().equals("P-" + hours + "H")).findFirst().orElseThrow()
                .staleness().verdict();
    }

    // ------------------------------------------------------------------ the interim default

    @Test
    void noStoredValueIsTheInterim24HoursWithTheInterimLabelExactlyAsBefore() {
        policiesAged(7, 30);
        StoredSummary summary = runService().storedSummary();
        assertEquals(ZoneMatrixStaleness.INTERIM_PO_2026_11_23, summary.stalenessThreshold());
        assertTrue(ZoneMatrixSummaryView.interim(summary.stalenessThreshold()));
        assertEquals(ZoneMatrixSummaryView.INTERIM_THRESHOLD_LABEL, ZoneMatrixSummaryView.thresholdLabel(summary.stalenessThreshold()));
        assertEquals(Verdict.CURRENT, verdictOf(summary, 7));
        assertEquals(Verdict.STALE, verdictOf(summary, 30));
    }

    // ------------------------------------------------------------------ a stored value

    @Test
    void aSetValueOfSixHoursMakesASevenHourOldSnapshotStaleAndLabelsTheSourceAsAnOperators() {
        policiesAged(7);
        store.hours = 6;
        store.updatedAt = NOW.minus(Duration.ofDays(1));
        StoredSummary summary = runService().storedSummary();
        assertEquals(Duration.ofHours(6), summary.stalenessThreshold().value());
        assertEquals(Verdict.STALE, verdictOf(summary, 7));
        assertTrue(summary.policies().get(0).staleness().reasons().contains(Reason.SNAPSHOT_OLDER_THAN_THRESHOLD));
        assertFalse(ZoneMatrixSummaryView.interim(summary.stalenessThreshold()));
        String label = ZoneMatrixSummaryView.thresholdLabel(summary.stalenessThreshold());
        assertEquals("source: set by an operator (security_admin) on 2026-11-24; not stated by the bank", label);
        assertFalse(label.toLowerCase().contains("the bank's value"), label);
        assertFalse(label.contains("interim"), label);
    }

    @Test
    void aSetValueOf72HoursKeepsAThirtyHourOldSnapshotCurrent() {
        policiesAged(30);
        store.hours = 72;
        store.updatedAt = NOW;
        StoredSummary summary = runService().storedSummary();
        assertEquals(Verdict.CURRENT, verdictOf(summary, 30));
        assertTrue(summary.policies().get(0).staleness().reasons().isEmpty());
        assertEquals(Duration.ofHours(72), summary.policies().get(0).staleness().threshold().value());
    }

    @Test
    void aSetValueOf24HoursIsStillLabelledAsAnOperatorsNeverAsTheInterimOne() {
        policiesAged(7);
        store.hours = 24;
        store.updatedAt = NOW;
        StoredSummary summary = runService().storedSummary();
        assertFalse(ZoneMatrixSummaryView.interim(summary.stalenessThreshold()));
        assertTrue(ZoneMatrixSummaryView.thresholdLabel(summary.stalenessThreshold()).contains("set by an operator"));
    }

    @Test
    void theSummaryJsonCarriesTheHoursTheOperatorLabelAndNoInterimFlag() {
        policiesAged(7);
        store.hours = 6;
        store.updatedAt = NOW;
        StoredSummary summary = runService().storedSummary();
        @SuppressWarnings("unchecked")
        Map<String, Object> threshold = (Map<String, Object>) ZoneMatrixSummaryView.project(summary,
                zoneMatrix.summaryLabels(View.NAMES, true), ZoneMatrixSummaryView.Query.parse(null, null, null)).get("staleness_threshold");
        assertEquals(6L, ((Number) threshold.get("hours")).longValue());
        assertEquals(false, threshold.get("interim"));
        assertTrue(String.valueOf(threshold.get("label")).startsWith("source: set by an operator"));
    }

    // ------------------------------------------------------------------ read at the time of the call

    @Test
    void theThresholdIsReadAtTheTimeOfEachCallAndClearingReturnsToInterim() {
        policiesAged(7);
        ZoneMatrixRunService service = runService();
        assertEquals(Verdict.CURRENT, verdictOf(service.storedSummary(), 7));

        settings.set("actor-1", 6);
        assertEquals(Verdict.STALE, verdictOf(service.storedSummary(), 7), "a write is seen by the very next read");
        assertEquals(List.of("actor-1:6"), store.writes);

        settings.set("actor-1", null);
        StoredSummary cleared = service.storedSummary();
        assertEquals(Verdict.CURRENT, verdictOf(cleared, 7));
        assertEquals(ZoneMatrixStaleness.INTERIM_PO_2026_11_23, cleared.stalenessThreshold());
    }

    @Test
    void aValueChangedBehindTheCacheIsSeenOnlyAfterSixtySeconds() {
        policiesAged(7);
        ZoneMatrixRunService service = runService();
        assertEquals(Verdict.CURRENT, verdictOf(service.storedSummary(), 7));
        int readsAfterFirst = store.reads;
        store.hours = 6;                    // written by another process: this service did not see the write
        store.updatedAt = NOW;
        clock.now = NOW.plusSeconds(59);
        assertEquals(Verdict.CURRENT, verdictOf(service.storedSummary(), 7), "inside the 60 s cache");
        assertEquals(readsAfterFirst, store.reads, "no second read inside the cache");
        clock.now = NOW.plusSeconds(61);
        assertEquals(Duration.ofHours(6), service.storedSummary().stalenessThreshold().value(), "after 60 s the stored value is read");
    }

    // ------------------------------------------------------------------ a failing read

    @Test
    void aFailingSettingsReadFallsBackToInterimAndNeverFailsASummary() {
        policiesAged(7, 30);
        store.failReads = true;
        StoredSummary summary = runService().storedSummary();
        assertEquals(ZoneMatrixStaleness.INTERIM_PO_2026_11_23, summary.stalenessThreshold());
        assertEquals(Verdict.CURRENT, verdictOf(summary, 7));
        assertEquals(Verdict.STALE, verdictOf(summary, 30));
    }

    @Test
    void aFailingOrNullSupplierGivesInterimToo() {
        policiesAged(7);
        PolicyCatalog policies = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.copyOf(catalog); }
            @Override public Optional<PolicySnapshot> find(String policyId) { return Optional.empty(); }
        };
        var throwing = new ZoneMatrixRunService(runs, versions, policies, MAPPER, clock, Duration.ofSeconds(30),
                ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES, () -> { throw new IllegalStateException("down"); });
        var nulls = new ZoneMatrixRunService(runs, versions, policies, MAPPER, clock, Duration.ofSeconds(30),
                ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES, () -> null);
        services.add(throwing);
        services.add(nulls);
        assertEquals(ZoneMatrixStaleness.INTERIM_PO_2026_11_23, throwing.storedSummary().stalenessThreshold());
        assertEquals(ZoneMatrixStaleness.INTERIM_PO_2026_11_23, nulls.storedSummary().stalenessThreshold());
    }

    @Test
    void theOldConstructorsKeepTheFixedInterimConstant() {
        policiesAged(7);
        var service = new ZoneMatrixRunService(runs, versions, new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() { return List.copyOf(catalog); }
            @Override public Optional<PolicySnapshot> find(String policyId) { return Optional.empty(); }
        }, MAPPER, clock, Duration.ofSeconds(30));
        services.add(service);
        assertEquals(ZoneMatrixStaleness.INTERIM_PO_2026_11_23, service.stalenessThreshold());
    }

    // ------------------------------------------------------------------ the evidence report

    @Test
    void theThresholdPrintedInTheEvidenceReportIsTheOneUsedForTheVerdicts() {
        policiesAged(7);
        store.hours = 6;
        store.updatedAt = NOW.minus(Duration.ofHours(2));
        StoredSummary summary = runService().storedSummary();
        Input in = ZoneMatrixEvidenceReportInputs.assemble(summary, zoneMatrix.summaryLabels(View.NAMES, true), MAPPER,
                new Request("9.9.9-test", "caller-1", null, null, null, null, null, List.of()), NOW);
        assertEquals(Duration.ofHours(6), in.threshold().value());
        assertEquals(ZoneMatrixSummaryView.thresholdLabel(summary.stalenessThreshold()), in.threshold().source());
        assertTrue(in.threshold().source().contains("set by an operator"));
        assertEquals(Verdict.STALE, in.policies().get(0).staleness().verdict());
        assertEquals(Duration.ofHours(6), in.policies().get(0).staleness().threshold().value());
        String expected = "Snapshot staleness threshold: 6 h 0 min (" + in.threshold().source() + ").";
        assertTrue(ZoneMatrixEvidenceReport.build(in, NOW).notices().contains(expected));
    }

    // ------------------------------------------------------------------ the settings service

    @Test
    void validateAcceptsOneToSevenTwentyAndNullAndRefusesEverythingElseWithTheRange() {
        assertNull(ZoneMatrixSettingsService.validate(null));
        assertEquals(1, ZoneMatrixSettingsService.validate(1));
        assertEquals(720, ZoneMatrixSettingsService.validate(720));
        assertEquals(24, ZoneMatrixSettingsService.validate(24L));
        for (Object bad : new Object[] {0, 721, -1, "abc", "24", 1.5, 24.0, true, List.of(24), Map.of()}) {
            Refused refused = assertThrows(Refused.class, () -> ZoneMatrixSettingsService.validate(bad), String.valueOf(bad));
            assertEquals(400, refused.status);
            assertEquals("INVALID_STALENESS_HOURS", refused.code);
            assertTrue(refused.getMessage().contains("1 to 720"), refused.getMessage());
        }
    }

    @Test
    void settingTheSameValueWritesNothing() {
        assertEquals(true, settings.set("actor-1", 6).get("changed"));
        assertEquals(false, settings.set("actor-1", 6).get("changed"));
        assertEquals(List.of("actor-1:6"), store.writes);
        assertEquals(false, settings.set("actor-1", 6).get("changed"));
        assertEquals(true, settings.set("actor-1", null).get("changed"));
        assertEquals(false, settings.set("actor-1", null).get("changed"));
        assertEquals(List.of("actor-1:6", "actor-1:null"), store.writes);
    }

    @Test
    void describeStatesTheDefaultTheRangeAndTheLabel() {
        Map<String, Object> none = ZoneMatrixSettingsService.describe(settings.read());
        assertNull(none.get("staleness_hours"));
        assertEquals(24, none.get("interim_hours"));
        assertEquals(1, none.get("min_hours"));
        assertEquals(720, none.get("max_hours"));
        assertEquals(true, none.get("interim"));
        assertEquals(ZoneMatrixSummaryView.INTERIM_THRESHOLD_LABEL, none.get("label"));
        settings.set("actor-1", 48);
        Map<String, Object> set = ZoneMatrixSettingsService.describe(settings.read());
        assertEquals(48, set.get("staleness_hours"));
        assertEquals(false, set.get("interim"));
        assertEquals("source: set by an operator (security_admin) on 2026-11-25; not stated by the bank", set.get("label"));
        assertEquals(NOW.toString(), set.get("updated_at"));
    }
}
