package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpObjects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyDisabledRuleFacts.HistoryObservation;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Unit and {@link PolicyPrivacy} masking tests for Policy Insights Part R lane R-1: {@code I9} schedule sub-kind split
 * ({@code EXPIRED}, {@code EXPIRING_14D}, {@code SCHEDULE_UNKNOWN}) and {@code I8} observed-disabled-since /
 * first-collection marker (V120) + V208 actor attribution state. Synthetic fixtures only.
 */
class PolicyInsightsR1QueueMetadataTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final PolicyQueryService query = new PolicyQueryService(
            mock(TransactionBoundary.class), mapper, names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));

    private JsonNode json(Object body) {
        return mapper.valueToTree(body);
    }

    private JsonNode masked(Object body) {
        return json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
    }

    private static Rule disabled(Rule r, Map<String, List<String>> extraAdditions) {
        Map<String, List<String>> extras = new LinkedHashMap<>(r.extras());
        extras.putAll(extraAdditions);
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), false, r.source(), r.destination(),
                r.service(), r.application(), r.action(), r.log(), r.comment(), extras, r.hitCounts());
    }

    @Test
    void i9SplitsExpiredExpiringWithin14DaysAndScheduleUnknownWithEndAndTimezoneMargin() {
        // NOW = 2026-10-09T12:00:00Z
        Map<String, PolicyObject> objects = new HashMap<>(cpObjects());
        // 1. Expired with known UTC timezone -> EXPIRED, expiryMarginHours = 0
        objects.put("time-expired-tz", new PolicyObject("time-expired-tz", "OBJ-TIME-ENDED-TZ", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-08-01T00:00", "2026-09-30T18:00", List.of(), "UTC", true)));
        // 2. Expired with unknown timezone (> 26h before NOW) -> EXPIRED, expiryMarginHours = 26
        objects.put("time-expired-notz", new PolicyObject("time-expired-notz", "OBJ-TIME-ENDED-NOTZ", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", null, "2026-10-01T00:00", List.of(), "UTC", false)));
        // 3. Expiring within 14 days (2026-10-18T00:00Z is +8.5 days from NOW) -> EXPIRING_14D
        objects.put("time-soon", new PolicyObject("time-soon", "OBJ-TIME-SOON", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-10-01T00:00", "2026-10-18T00:00", List.of(), "UTC", true)));
        // 4. Incomplete schedule evidence (stub / unknown kind) -> SCHEDULE_UNKNOWN
        objects.put("time-stub", new PolicyObject("time-stub", "OBJ-TIME-STUB", "time", List.of(), List.of(), "RESOLVED",
                PolicySchedule.unknown()));
        // 5. Far-future schedule (2027-03-01, active, not expiring within 14d) -> no I9
        objects.put("time-active", new PolicyObject("time-active", "OBJ-TIME-ACTIVE", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-01-01T00:00", "2027-03-01T00:00", List.of(), "UTC", true)));

        Rule r1 = edit(cp("r-exp-tz", 1, "Accept", "host", "any"), cell("host"), Map.of("time", List.of("time-expired-tz")));
        Rule r2 = edit(cp("r-exp-notz", 2, "Accept", "net", "any"), cell("net"), Map.of("time", List.of("time-expired-notz")));
        Rule r3 = edit(cp("r-soon", 3, "Drop", "host", "any"), cell("host"), Map.of("time", List.of("time-soon")));
        Rule r4 = edit(cp("r-unknown", 4, "Accept", "any", "any"), cell("any"), Map.of("time", List.of("time-stub")));
        Rule r5 = edit(cp("r-active", 5, "Drop", "net", "any"), cell("net"), Map.of("time", List.of("time-active")));

        var base = cpSnapshot(new Section("sec-time", "SEC-RAW-INBOUND", "CP access layer", null, List.of(r1, r2, r3, r4, r5)));
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), objects);

        var rawBody = query.insights(snapshot, 0, "I9", "", 90).body();
        JsonNode raw = json(rawBody);
        assertEquals(4, raw.path("total").asInt());
        assertEquals(2, raw.path("byScheduleSubKind").path("EXPIRED").asInt());
        assertEquals(1, raw.path("byScheduleSubKind").path("EXPIRING_14D").asInt());
        assertEquals(1, raw.path("byScheduleSubKind").path("SCHEDULE_UNKNOWN").asInt());

        Map<String, JsonNode> byRule = new LinkedHashMap<>();
        for (JsonNode row : raw.path("insights")) {
            byRule.put(row.path("rules").get(0).path("ruleId").asText(), row);
        }

        JsonNode expTz = byRule.get("r-exp-tz");
        assertEquals("PROVEN", expTz.path("evidenceGrade").asText());
        assertEquals("EXPIRED", expTz.path("counter").path("scheduleSubKind").asText());
        assertEquals("2026-09-30T18:00:00Z", expTz.path("counter").path("scheduleEnd").asText());
        assertTrue(expTz.path("counter").path("timezoneKnown").asBoolean());
        assertEquals(0, expTz.path("counter").path("expiryMarginHours").asInt());

        JsonNode expNoTz = byRule.get("r-exp-notz");
        assertEquals("PROVEN", expNoTz.path("evidenceGrade").asText());
        assertEquals("EXPIRED", expNoTz.path("counter").path("scheduleSubKind").asText());
        assertEquals("2026-10-01T00:00:00Z", expNoTz.path("counter").path("scheduleEnd").asText());
        assertFalse(expNoTz.path("counter").path("timezoneKnown").asBoolean());
        assertEquals(26, expNoTz.path("counter").path("expiryMarginHours").asInt());

        JsonNode soon = byRule.get("r-soon");
        assertEquals("PROVEN", soon.path("evidenceGrade").asText());
        assertEquals("EXPIRING_14D", soon.path("counter").path("scheduleSubKind").asText());
        assertEquals("2026-10-18T00:00:00Z", soon.path("counter").path("scheduleEnd").asText());
        assertTrue(soon.path("counter").path("timezoneKnown").asBoolean());

        JsonNode unk = byRule.get("r-unknown");
        assertEquals("NOT_EVALUABLE", unk.path("evidenceGrade").asText());
        assertEquals("SCHEDULE_UNKNOWN", unk.path("counter").path("scheduleSubKind").asText());
        assertTrue(unk.path("counter").path("scheduleEnd").isNull());
        assertTrue(unk.path("counter").path("timezoneKnown").isNull());
        assertTrue(unk.path("counter").path("expiryMarginHours").isNull());
        assertFalse(byRule.containsKey("r-active"));

        // AIView masking preserves closed sub-kinds, timestamps, booleans, and counts while masking raw sectionName.
        JsonNode projected = masked(rawBody);
        assertEquals(raw.path("byScheduleSubKind"), projected.path("byScheduleSubKind"));
        assertFalse(projected.toString().contains("SEC-RAW-INBOUND"));
        for (int i = 0; i < 4; i++) {
            JsonNode rCounter = raw.path("insights").get(i).path("counter");
            JsonNode mCounter = projected.path("insights").get(i).path("counter");
            assertEquals(rCounter.path("scheduleSubKind"), mCounter.path("scheduleSubKind"));
            assertEquals(rCounter.path("scheduleEnd"), mCounter.path("scheduleEnd"));
            assertEquals(rCounter.path("timezoneKnown"), mCounter.path("timezoneKnown"));
            assertEquals(rCounter.path("expiryMarginHours"), mCounter.path("expiryMarginHours"));
            assertEquals(rCounter.path("sectionId"), mCounter.path("sectionId"));
            assertNotEquals("SEC-RAW-INBOUND", mCounter.path("sectionName").asText());
        }
    }

    @Test
    void i8DisabledFactsDistinguishObservedTransitionFirstCollectionMarkerAndUnknownWithoutInventingDurations() {
        String snapAt = "2026-12-07T12:00:00Z";
        Rule cpRule = disabled(cp("r-cp", 1, "Accept", "host", "any"), Map.of("last-modifier", List.of("adm-cp-raw")));
        Rule panRule = disabled(PolicyHygieneTest.rule("r-pan", "host", "port", "allow", false), Map.of());

        // 1. Observed transition (enabled true -> false 97 days before snapshot.collectedAt) + V208 MATCHED
        var observed = PolicyDisabledRuleFacts.deriveFact("PAN", snapAt, panRule,
                new HistoryObservation("2026-09-01T12:00:00.000000Z", false, "modified", "false",
                        true, null, "MATCHED", null, "adm-pan-alice"));
        assertEquals(PolicyInsights.DISABLED_OBSERVED, observed.disabledSinceState());
        assertEquals("2026-09-01T12:00:00Z", observed.observedDisabledSince());
        assertEquals(97L, observed.observedDisabledDays());
        assertNull(observed.firstCollectionAt());
        assertNull(observed.disabledSinceMarker());
        assertEquals("MATCHED", observed.attributionState());
        assertEquals("adm-pan-alice", observed.actorName());
        assertNull(observed.actorReason());

        // 1b. Freshly disabled in the current snapshot where PostgreSQL timestamptz rounded nanoseconds up by < 1 us -> 0 days.
        var sameSnapshotRounded = PolicyDisabledRuleFacts.deriveFact("PAN", "2026-12-07T12:00:00.123456789Z", panRule,
                new HistoryObservation("2026-12-07T12:00:00.123457Z", false, "modified", "false",
                        true, null, "MATCHED", null, "adm-pan-alice"));
        assertEquals(PolicyInsights.DISABLED_OBSERVED, sameSnapshotRounded.disabledSinceState());
        assertEquals(0L, sameSnapshotRounded.observedDisabledDays());

        // 2. Already disabled at initial baseline capture -> FIRST_COLLECTION marker, NEVER an invented duration!
        var firstCapture = PolicyDisabledRuleFacts.deriveFact("CP", snapAt, cpRule,
                new HistoryObservation("2026-05-20T06:15:00.000000Z", true, "added", "false",
                        true, "adm-cp-raw", null, null, null));
        assertEquals(PolicyInsights.DISABLED_FIRST_COLLECTION, firstCapture.disabledSinceState());
        assertNull(firstCapture.observedDisabledSince(), "FIRST_COLLECTION must never invent an observed-disabled-since start");
        assertNull(firstCapture.observedDisabledDays(), "FIRST_COLLECTION must never invent a disabled duration");
        assertEquals("2026-05-20T06:15:00Z", firstCapture.firstCollectionAt());
        assertEquals("Disabled at first collection 2026-05-20", firstCapture.disabledSinceMarker());
        assertEquals("VENDOR_STAMPED", firstCapture.attributionState());
        assertEquals("adm-cp-raw", firstCapture.actorName());
        assertNull(firstCapture.actorReason());

        // 3. V208 AMBIGUOUS -> no candidate admin name projected, reason null.
        var ambiguous = PolicyDisabledRuleFacts.deriveFact("PAN", snapAt, panRule,
                new HistoryObservation("2026-11-01T12:00:00Z", false, "modified", "false",
                        true, null, "AMBIGUOUS", null, null));
        assertEquals("AMBIGUOUS", ambiguous.attributionState());
        assertNull(ambiguous.actorName());
        assertNull(ambiguous.actorReason());

        // 4. V208 UNKNOWN with known reason and unknown reason -> closed vocabulary normalization.
        var unknownReason = PolicyDisabledRuleFacts.deriveFact("PAN", snapAt, panRule,
                new HistoryObservation("2026-11-01T12:00:00Z", false, "modified", "false",
                        true, null, "UNKNOWN", "NO_COMMIT_SEEN", null));
        assertEquals("UNKNOWN", unknownReason.attributionState());
        assertNull(unknownReason.actorName());
        assertEquals("NO_COMMIT_SEEN", unknownReason.actorReason());

        var oddReason = PolicyDisabledRuleFacts.deriveFact("PAN", snapAt, panRule,
                new HistoryObservation("2026-11-01T12:00:00Z", false, "modified", "false",
                        true, null, "UNKNOWN", "SOMETHING_UNEXPECTED", null));
        assertEquals("UNCLASSIFIED", oddReason.actorReason());

        // 5. History's newest enabled row had enabled=true (disable happened during an uncaptured failed snapshot) -> UNKNOWN!
        var uncaptured = PolicyDisabledRuleFacts.deriveFact("PAN", snapAt, panRule,
                new HistoryObservation("2026-11-01T12:00:00Z", false, "modified", "true",
                        true, null, null, null, null));
        assertEquals(PolicyInsights.DISABLED_UNKNOWN, uncaptured.disabledSinceState());
        assertNull(uncaptured.observedDisabledSince());
        assertNull(uncaptured.observedDisabledDays());
        assertNull(uncaptured.firstCollectionAt());
        assertNull(uncaptured.disabledSinceMarker());
        assertEquals("UNKNOWN", uncaptured.attributionState());
        assertEquals("NO_LINK_RECORDED", uncaptured.actorReason());

        // 6. No history at all: PAN stays UNKNOWN/NO_LINK_RECORDED; CP disabled-since stays UNKNOWN while vendor stamp is kept.
        var noHistoryPan = PolicyDisabledRuleFacts.deriveFact("PAN", snapAt, panRule, null);
        assertEquals(PolicyInsights.DISABLED_UNKNOWN, noHistoryPan.disabledSinceState());
        assertNull(noHistoryPan.observedDisabledDays());
        assertEquals("UNKNOWN", noHistoryPan.attributionState());
        assertEquals("NO_LINK_RECORDED", noHistoryPan.actorReason());

        var noHistoryCp = PolicyDisabledRuleFacts.deriveFact("CP", snapAt, cpRule, null);
        assertEquals(PolicyInsights.DISABLED_UNKNOWN, noHistoryCp.disabledSinceState());
        assertNull(noHistoryCp.observedDisabledDays());
        assertEquals("VENDOR_STAMPED", noHistoryCp.attributionState());
        assertEquals("adm-cp-raw", noHistoryCp.actorName());
    }

    @Test
    void i8AiviewProjectionMasksVendorAndMatchedActorsIncludingPendingOutcomeAndFailsClosedOnTamperedTokens() {
        String snapAt = "2026-12-07T12:00:00Z";
        Rule r1 = disabled(cp("r-obs", 1, "Accept", "host", "any"), Map.of());
        Rule r2 = disabled(cp("r-first", 2, "Drop", "net", "any"), Map.of());
        Rule r3 = disabled(cp("r-pending", 3, "Accept", "any", "any"), Map.of());

        Metadata m = new Metadata("pol-r1", "src-1", "MGR-BRAVO-01", "CP", "dom-1", "DOM-ALPHA-01", "PKG-ALPHA-01", snapAt, null, List.of());
        PolicySnapshot snapshot = new PolicySnapshot(m,
                List.of(new Section("sec-dis", "SEC-RAW-DISABLED", "CP access layer", null, List.of(r1, r2, r3))),
                cpObjects());

        String rawAdmin1 = "adm.raw.alpha";
        String rawAdmin2 = "adm.raw.bravo";
        String rawPendingAdmin = "adm.raw.charlie";
        query.disabledRulesReader = s -> Map.of(
                "r-obs", new PolicyInsights.DisabledFact("OBSERVED", "2026-08-09T12:00:00Z", 120L, null, null,
                        "VENDOR_STAMPED", rawAdmin1, null),
                "r-first", new PolicyInsights.DisabledFact("FIRST_COLLECTION", null, null, "2026-03-15T08:00:00Z",
                        "Disabled at first collection 2026-03-15", "MATCHED", rawAdmin2, null),
                "r-pending", new PolicyInsights.DisabledFact("UNKNOWN", null, null, null, null,
                        "MATCHED", PolicyChangeActorRepository.pendingOutcomeActor(rawPendingAdmin), null));

        var rawBody = query.insights(snapshot, 0, "I8", "", 90).body();
        JsonNode projected = masked(rawBody);
        String text = projected.toString();
        assertFalse(text.contains(rawAdmin1));
        assertFalse(text.contains(rawAdmin2));
        assertFalse(text.contains(rawPendingAdmin));
        assertFalse(text.contains("SEC-RAW-DISABLED"));

        JsonNode c0 = projected.path("insights").get(0).path("counter");
        assertEquals("OBSERVED", c0.path("disabledSinceState").asText());
        assertEquals("2026-08-09T12:00:00Z", c0.path("observedDisabledSince").asText());
        assertEquals(120L, c0.path("observedDisabledDays").asLong());
        assertTrue(c0.path("firstCollectionAt").isNull());
        assertTrue(c0.path("disabledSinceMarker").isNull());
        assertEquals("VENDOR_STAMPED", c0.path("attributionState").asText());
        assertEquals(names.maskPolicyName("last-modifier", rawAdmin1), c0.path("actorName").asText());

        JsonNode c1 = projected.path("insights").get(1).path("counter");
        assertEquals("FIRST_COLLECTION", c1.path("disabledSinceState").asText());
        assertTrue(c1.path("observedDisabledSince").isNull());
        assertTrue(c1.path("observedDisabledDays").isNull());
        assertEquals("2026-03-15T08:00:00Z", c1.path("firstCollectionAt").asText());
        assertEquals("Disabled at first collection 2026-03-15", c1.path("disabledSinceMarker").asText());
        assertEquals("MATCHED", c1.path("attributionState").asText());
        assertEquals(names.maskPolicyName("last-modifier", rawAdmin2), c1.path("actorName").asText());

        JsonNode c2 = projected.path("insights").get(2).path("counter");
        assertEquals("UNKNOWN", c2.path("disabledSinceState").asText());
        assertEquals("MATCHED", c2.path("attributionState").asText());
        assertEquals(PolicyChangeActorRepository.pendingOutcomeActor(names.maskPolicyName("last-modifier", rawPendingAdmin)),
                c2.path("actorName").asText());

        // Fail-closed PolicyPrivacy checks on unrecognized/forged strings for every new R-1 key.
        assertEquals("SCHEDULE_UNKNOWN", PolicyPrivacy.mask("LEAKED_TEXT", "scheduleSubKind", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("LEAKED_TEXT", "disabledSinceState", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("Disabled at first collection adm.raw.alpha", "disabledSinceMarker", names, ips));
        assertEquals("UNKNOWN", PolicyPrivacy.mask("Disabled at first collection 2026-02-30", "disabledSinceMarker", names, ips));
        assertNull(PolicyPrivacy.mask("not-an-instant", "observedDisabledSince", names, ips));
        assertNull(PolicyPrivacy.mask("not-an-instant", "firstCollectionAt", names, ips));
        assertNull(PolicyPrivacy.mask("not-an-instant", "scheduleEnd", names, ips));
        assertEquals(Map.of("EXPIRED", 2, "EXPIRING_14D", 0, "SCHEDULE_UNKNOWN", 0),
                PolicyPrivacy.mask(Map.of("EXPIRED", 2, "EXPIRING_14D", -4, "LEAK_KEY", 99), "byScheduleSubKind", names, ips));
    }
}
