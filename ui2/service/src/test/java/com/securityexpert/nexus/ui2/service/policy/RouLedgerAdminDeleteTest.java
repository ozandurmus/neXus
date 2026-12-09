package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DeleteOutcome;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;

/**
 * Deleting one uploaded day (amendment 6.3, step L8) over synthetic data on {@link InMemoryRouLedger}: only that upload goes, a DAY_OVERLAP is
 * resolved by deleting the old upload, a sealed day and a foreign upload id change nothing, and the days are relative to an injected clock. The
 * same rules on PostgreSQL are in {@code RouLedgerDeleteUploadPostgresTest}.
 */
class RouLedgerAdminDeleteTest {
    static final String POLICY = RouLedgerDayIntakeTest.POLICY;
    static final String D1 = RouLedgerDayIntakeTest.D1, D2 = RouLedgerDayIntakeTest.D2;
    static final Instant NOW = Instant.parse("2026-11-25T10:00:00Z");

    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final InMemoryRouLedger ledger = new InMemoryRouLedger();
    final RouLedgerDayIntake intake = new RouLedgerDayIntake(policies, ledger, Clock.fixed(NOW, ZoneOffset.UTC), ZoneOffset.UTC);
    final RouLedgerAdmin admin = new RouLedgerAdmin(ledger, Clock.fixed(NOW, ZoneOffset.UTC), ZoneOffset.UTC);
    final List<String> recomputed = new ArrayList<>();
    PolicySnapshot snapshot;

    @BeforeEach void setUp() {
        snapshot = RouLedgerDayIntakeTest.snapshot("PAN", List.of(RouLedgerDayIntakeTest.rule("r1", RouLedgerDayIntakeTest.RULE_1, "RULE-SYNTH-1", "pair")),
            RouLedgerDayIntakeTest.objects(true));
        when(policies.find(POLICY)).thenAnswer(call -> Optional.ofNullable(snapshot));
        ledger.aliases.add(new GatewayAlias("alias-0001", POLICY, "GW-LOG-1", "device-1", "actor", null));
        ledger.aliases.add(new GatewayAlias("alias-0002", POLICY, "GW-LOG-2", "device-2", "actor", null));
        admin.setCoverageRecompute((actor, scope, day) -> recomputed.add(scope + "@" + day));
    }

    RouLedgerDayIntake.Result ingest(String rows) throws Exception {
        return intake.ingest("actor-synth", POLICY, RouLedgerDayIntakeTest.csv(RouLedgerDayIntakeTest.HEADER + rows), RouLedgerDayIntakeTest.MAPPING);
    }
    static String gateway2(String day, int n) {
        return RouLedgerDayIntakeTest.row("192.0.2.8", RouLedgerDayIntakeTest.RULE_1, "GW-LOG-2", n, RouLedgerDayIntakeTest.t(day, "07:00:00"), RouLedgerDayIntakeTest.t(day, "07:10:00"));
    }

    @Test void deletingValueSetsReturnsTheRepositoryCountInTheActorsNameAndTouchesNothingElse() throws Exception {
        ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        int uploadsBefore = ledger.uploads.size();
        ledger.valueSetCounts.put(POLICY, 2L); ledger.valueSetCounts.put("other-policy", 7L);
        assertEquals(2L, admin.deleteValueSets("actor-synth", POLICY));
        assertEquals(List.of("actor-synth@" + POLICY), ledger.valueSetDeletes);
        assertEquals(uploadsBefore, ledger.uploads.size());
        assertEquals(Map.of("other-policy", 7L), ledger.valueSetCounts);
        assertEquals(0L, admin.deleteValueSets("actor-synth", POLICY), "nothing held is a normal answer");
    }

    @Test void theSummaryCarriesTheValueSetCountAndNullWhenItCannotBeRead() {
        ledger.valueSetCounts.put(POLICY, 4L);
        assertEquals(4L, admin.summary(POLICY).get("valueSetsHeld"));
        assertEquals(0L, admin.summary("empty-policy").get("valueSetsHeld"));
        ledger.unreadable = true;
        var unreadable = admin.summary(POLICY);
        assertTrue(unreadable.containsKey("valueSetsHeld"));
        assertEquals(null, unreadable.get("valueSetsHeld"), "an unreadable count is null (UNKNOWN), never 0");
    }

    @Test void deletingOneUploadRemovesOnlyThatUploadAndLeavesTheOtherUploadsAndDays() throws Exception {
        var d1Gw1 = ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        var d1Gw2 = ingest(gateway2(D1, 2));
        var d2Gw1 = ingest(RouLedgerDayIntakeTest.standardDay(D2, 7, 1));
        assertEquals(3, ledger.uploads.size());
        recomputed.clear();
        var deletion = admin.deleteUpload("actor-admin", POLICY, d1Gw1.uploadId());
        assertEquals(DeleteOutcome.DELETED, deletion.outcome());
        assertEquals(List.of(d1Gw2.uploadId(), d2Gw1.uploadId()), new ArrayList<>(ledger.uploads.keySet()));
        // The other upload of the day remains, so the day's coverage words are recomputed from it; nothing else is recomputed.
        assertTrue(deletion.coverageRecomputed());
        assertEquals(List.of(POLICY + "@" + D1), recomputed);
        assertEquals(List.of(LocalDate.parse(D1)), ledger.coverageClearedDays);
        // The write is made in the name of the signed-in actor.
        assertEquals("actor-admin", ledger.actors.get(ledger.actors.size() - 1));
        // The other day's rows are untouched.
        assertEquals(8, ledger.uploads.get(d2Gw1.uploadId()).daily().stream().filter(r -> r.dimension().name().equals("RULE")).findFirst().orElseThrow().flowCount());
    }

    @Test void deletingTheLastUploadOfADayLeavesNoCoverageToRecompute() throws Exception {
        var only = ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        recomputed.clear();
        var deletion = admin.deleteUpload("actor-admin", POLICY, only.uploadId());
        assertEquals(DeleteOutcome.DELETED, deletion.outcome());
        assertFalse(deletion.coverageRecomputed());
        assertTrue(recomputed.isEmpty());
        assertTrue(ledger.uploads.isEmpty());
        assertEquals(0, ((Number) admin.summary(POLICY).get("daysHeld")).intValue());
    }

    @Test void aDayOverlapIsResolvedByDeletingTheOldUploadAndThenTheOtherGatewaySetIsAccepted() throws Exception {
        var old = ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        String union = RouLedgerDayIntakeTest.standardDay(D1, 5, 3) + gateway2(D1, 2);
        var refused = ingest(union);
        assertEquals(Outcome.DAY_OVERLAP, refused.outcome());
        assertEquals(1, ledger.uploads.size());
        assertEquals(DeleteOutcome.DELETED, admin.deleteUpload("actor-admin", POLICY, old.uploadId()).outcome());
        var accepted = ingest(union);
        assertEquals(Outcome.ACCEPTED, accepted.outcome());
        assertEquals(1, ledger.uploads.size());
        assertEquals(2, ledger.uploads.get(accepted.uploadId()).upload().gatewaySet().size());
    }

    @Test void aSupersededUploadStaysGoneAndItsIdIsNotFound() throws Exception {
        var first = ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        var second = ingest(RouLedgerDayIntakeTest.standardDay(D1, 20, 10));
        assertEquals(Outcome.SUPERSEDED, second.outcome());
        assertEquals(DeleteOutcome.NOT_FOUND, admin.deleteUpload("actor-admin", POLICY, first.uploadId()).outcome());
        assertEquals(1, ledger.uploads.size());
    }

    @Test void aSealedDayIsRefusedAndNothingChanges() throws Exception {
        var upload = ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        // Forty days later the day is past the 35-day correction window: its daily rows are (or are about to be) folded.
        var later = new RouLedgerAdmin(ledger, Clock.fixed(Instant.parse("2027-01-04T10:00:00Z"), ZoneOffset.UTC), ZoneOffset.UTC);
        recomputed.clear();
        var deletion = later.deleteUpload("actor-admin", POLICY, upload.uploadId());
        assertEquals(DeleteOutcome.DAY_SEALED, deletion.outcome());
        assertFalse(deletion.coverageRecomputed());
        assertEquals(1, ledger.uploads.size());
        assertTrue(ledger.coverageClearedDays.isEmpty());
        assertEquals(1, ledger.actors.size(), "a refusal writes nothing");
        // The summary says so: the upload is not offered for deletion.
        assertEquals(false, uploadsOf(later.summary(POLICY)).get(0).get("deletable"));
        assertEquals(true, uploadsOf(admin.summary(POLICY)).get(0).get("deletable"));
    }

    @Test void anUploadThatTheScopeDoesNotHoldIsNotFound() throws Exception {
        var upload = ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        assertEquals(DeleteOutcome.NOT_FOUND, admin.deleteUpload("actor-admin", "pol-other", upload.uploadId()).outcome());
        assertEquals(DeleteOutcome.NOT_FOUND, admin.deleteUpload("actor-admin", POLICY, "00000000-0000-4000-8000-000000000000").outcome());
        assertEquals(1, ledger.uploads.size());
    }

    @Test void theSummaryNamesEveryUploadOfADayByItsOpaqueIdWithoutGatewayOrRowContent() throws Exception {
        var gw1 = ingest(RouLedgerDayIntakeTest.standardDay(D1, 5, 3));
        var gw2 = ingest(gateway2(D1, 2));
        var summary = admin.summary(POLICY);
        var uploads = uploadsOf(summary);
        assertEquals(2, uploads.size());
        assertEquals(List.of(gw1.uploadId(), gw2.uploadId()), uploads.stream().map(u -> u.get("uploadId")).toList());
        for (var u : uploads) {
            assertEquals("S1", u.get("variant")); assertEquals("LIVE", u.get("status")); assertEquals(1, u.get("gatewayCount"));
            assertTrue(u.containsKey("rows")); assertTrue(u.containsKey("uploadedAt")); assertEquals(true, u.get("deletable"));
        }
        String text = summary.toString();
        for (String raw : List.of("GW-LOG", "device-1", "192.0.2", "RULE-UUID", "digest")) assertFalse(text.contains(raw), raw);
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> uploadsOf(Map<String, Object> summary) {
        var days = (List<Map<String, Object>>) summary.get("days");
        return (List<Map<String, Object>>) days.get(0).get("uploadList");
    }
}
