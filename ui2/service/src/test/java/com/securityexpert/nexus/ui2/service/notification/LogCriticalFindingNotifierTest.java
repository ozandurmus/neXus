package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards.Card;

/**
 * CRITICAL card notifications (design section 12 question 7): one syslog line and one mail row per card, once, behind a
 * setting that is off by default. Synthetic names and addresses only; time comes from an injected clock.
 */
class LogCriticalFindingNotifierTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:00:00Z");
    private static final LocalDate DAY = LocalDate.parse("2026-12-05");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final DSLContext CREATE = DSL.using(SQLDialect.POSTGRES);
    private static final String PLANTED_LINE = "kernel: EDAC MC0: 1 UE on DIMM_A1 from 192.0.2.77 serial SN-PLANTED-0042";

    private static NotificationSettings settings(boolean syslog) {
        return new NotificationSettings(syslog, "192.0.2.10", 514, "udp", 16, false, null, 25, false, null, null, false,
                false, null, List.of(), NotificationSettings.IDENTITY_RAW, null);
    }

    private static Settings logSettings(boolean enabled, boolean notify, Instant shadowUntil) {
        return new Settings(enabled, shadowUntil, NOW, "recorded", false, notify);
    }

    private static FindingRow finding(String id, String device, String marker, long count, String start, String end) {
        return new FindingRow(id, device, "messages", "layer-a", "v1", "MARKER", marker, "", DAY,
                LocalDateTime.parse(start), LocalDateTime.parse(end), "ATTENTION", "WEIGHT_1_PROVISIONAL_CAPPED", 1.0, "PROVISIONAL",
                count, 1, 0, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(), "mask-1", "markers-1",
                "config-1", "OPEN", null, null, NOW, NOW);
    }

    private static Card card(String cardId, String device, String severity, String review, String state, String... findingIds) {
        return new Card(cardId, "name of " + cardId, device, DAY, severity, "ANY_UE", "MEASURED", List.of(),
                List.of(new LogScenarioCards.Line("evidence", PLANTED_LINE)), "action " + PLANTED_LINE, List.of(findingIds), state,
                null, review);
    }

    private static Card disk(String device, String... ids) {
        return card("card.disk", device, "CRITICAL", "OPEN", LogScenarioCards.RAISED, ids);
    }

    private static Record deviceRow(String id, String name) {
        Result<Record> r = CREATE.fetchFromStringData(new String[][] { { "device_id", "device_name", "observed_hostname" },
                { id, name, name } });
        return r.get(0);
    }

    /** The fake state of one test: announced keys, the route flag, the devices that resolve. */
    private static final class FakeStore implements LogCriticalFindingNotifier.Store {
        final Set<String> keys = new HashSet<>();
        final Map<String, String> values = new HashMap<>();
        final Map<String, Record> devices = new HashMap<>();
        boolean mailRoute = true;

        @Override
        public boolean notified(String key) {
            return keys.contains(key);
        }

        @Override
        public void record(String key, String value) {
            keys.add(key);
            values.put(key, value);
        }

        @Override
        public boolean mailRouteEnabled() {
            return mailRoute;
        }

        @Override
        public Record device(String deviceId) {
            return devices.get(deviceId);
        }
    }

    private final List<String> lines = new ArrayList<>();
    private final List<SyslogSender.Severity> severities = new ArrayList<>();
    private boolean failSend;
    private final NotificationForwarder.SyslogSink sink = (settings, severity, msgId, message) -> {
        if (failSend) throw new IOException("synthetic send failure");
        assertEquals("LOG_FINDING_CRITICAL", msgId);
        severities.add(severity);
        lines.add(message);
    };

    private final Map<String, FindingRow> byId = Map.of(
            "f-disk", finding("f-disk", "dev-1", "fs.readonly", 3, "2026-12-05T08:12:00", "2026-12-05T09:40:00"),
            "f-io", finding("f-io", "dev-1", "io.error", 9, "2026-12-05T07:00:00", "2026-12-05T09:55:00"),
            "f-ctx", finding("f-ctx", "dev-1", "hw.mce", 500, "2026-12-05T01:00:00", "2026-12-05T02:00:00"));

    private FakeStore store() {
        FakeStore s = new FakeStore();
        s.devices.put("dev-1", deviceRow("dev-1", "FW-TANGO-04"));
        return s;
    }

    private int pass(NotificationSettings settings, NotificationIdentity identity, FakeStore store, List<Card> cards) {
        return LogCriticalFindingNotifier.process(settings, identity, LogCriticalFindingNotifier.announceable(cards), byId, store, sink);
    }

    @Test
    void aCriticalCardProducesOneSyslogLineAndOneMailRowOnceAndTheSecondTickSendsNothing() {
        FakeStore store = store();
        List<Card> cards = List.of(disk("dev-1", "f-disk", "f-io", "f-ctx"));

        assertEquals(1, pass(settings(true), NotificationIdentity.raw(), store, cards));
        assertEquals(1, lines.size());
        assertEquals(List.of(SyslogSender.Severity.CRITICAL), severities);
        assertEquals("critical log finding: card.disk on FW-TANGO-04, severity CRITICAL, 12 line(s), first 2026-12-05T07:00, "
                + "last 2026-12-05T09:55 (device-local time)", lines.getFirst());
        // The mail row: the state row the digest route reads (device id, closed card id, counts, device-local times).
        assertEquals(1, store.keys.size());
        LogCriticalFindingNotifier.Notice notice = LogCriticalFindingNotifier.Notice.parse(store.values.values().iterator().next());
        assertNotNull(notice);
        assertEquals("card.disk", notice.cardId());
        assertEquals(12, notice.count(), "context rows (hw.mce) are not counted");

        assertEquals(0, pass(settings(true), NotificationIdentity.raw(), store, cards));
        assertEquals(1, lines.size(), "the same card is announced once, ever");
        assertEquals(1, store.keys.size());
    }

    @Test
    void theLineCarriesNoLogLineTemplateTextSerialOrAddressAndTheMaskedLabelHidesTheDevice() {
        FakeStore store = store();
        assertEquals(1, pass(settings(true), NotificationIdentity.masked(null, null), store, List.of(disk("dev-1", "f-disk", "f-io"))));
        String line = lines.getFirst();
        assertFalse(line.contains("192.0.2.77") || line.contains("SN-PLANTED") || line.contains("EDAC") || line.contains("DIMM_A1"), line);
        assertFalse(line.contains("FW-TANGO-04"), "masked mode never prints the raw device name: " + line);
        assertTrue(line.contains(NotificationIdentity.DEVICE_UNAVAILABLE), line);
        for (String value : store.values.values()) {
            assertFalse(value.contains("192.0.2.77") || value.contains("SN-PLANTED") || value.contains("EDAC"), value);
        }
    }

    @Test
    void aDeviceWhoseLabelCannotBeResolvedIsNamedADeviceWithItsFindingIdAndIsNeverSkipped() {
        FakeStore store = new FakeStore();
        assertEquals(1, pass(settings(true), NotificationIdentity.raw(), store, List.of(disk("dev-gone", "f-disk", "f-io"))));
        assertTrue(lines.getFirst().contains("card.disk on a device (finding f-disk), severity CRITICAL"), lines.getFirst());
    }

    @Test
    void onlyOpenCriticalRaisedCardsOfTheClosedListAreAnnounced() {
        FakeStore store = store();
        List<Card> cards = List.of(
                card("card.disk", "dev-1", "CRITICAL", "ACKNOWLEDGED", LogScenarioCards.RAISED, "f-disk"),
                card("card.disk", "dev-2", "CRITICAL", "SUPPRESSED", LogScenarioCards.RAISED, "f-disk"),
                card("card.disk", "dev-3", "ATTENTION", "OPEN", LogScenarioCards.RAISED, "f-disk"),
                card("card.disk", "dev-4", null, "OPEN", LogScenarioCards.NOT_EVALUATED, "f-disk"),
                card("card.network.link", "dev-5", "CRITICAL", "OPEN", LogScenarioCards.RAISED, "f-disk"));
        assertEquals(0, pass(settings(true), NotificationIdentity.raw(), store, cards));
        assertTrue(lines.isEmpty());
        assertTrue(store.keys.isEmpty());
        assertEquals(List.of("card.reboot.unexpected", "card.memory.dimm", "card.disk"), LogCriticalFindingNotifier.CARDS);
        // Each card of the closed list is announced when it is CRITICAL and OPEN.
        assertEquals(3, pass(settings(true), NotificationIdentity.raw(), store, List.of(
                card("card.reboot.unexpected", "dev-1", "CRITICAL", "OPEN", LogScenarioCards.RAISED, "f-ctx"),
                card("card.memory.dimm", "dev-1", "CRITICAL", "OPEN", LogScenarioCards.RAISED, "f-ctx"),
                disk("dev-1", "f-disk"))));
    }

    @Test
    void aFailedSendIsRetriedOnTheNextTickAndRecordedOnlyAfterSuccess() {
        FakeStore store = store();
        List<Card> cards = List.of(disk("dev-1", "f-disk"));
        failSend = true;
        assertEquals(0, pass(settings(true), NotificationIdentity.raw(), store, cards));
        assertTrue(store.keys.isEmpty(), "nothing recorded after a failed send");
        failSend = false;
        assertEquals(1, pass(settings(true), NotificationIdentity.raw(), store, cards));
        assertEquals(1, lines.size());
        assertEquals(1, store.keys.size());
    }

    @Test
    void withBothChannelsOffNothingIsSentOrRecordedSoEnablingLaterReportsAConditionThatStillHolds() {
        FakeStore store = store();
        store.mailRoute = false;
        List<Card> cards = List.of(disk("dev-1", "f-disk"));
        assertEquals(0, pass(settings(false), NotificationIdentity.raw(), store, cards));
        assertTrue(lines.isEmpty());
        assertTrue(store.keys.isEmpty());
        // Syslog enabled later: the same card is reported.
        assertEquals(1, pass(settings(true), NotificationIdentity.raw(), store, cards));
        assertEquals(1, lines.size());
    }

    @Test
    void withSyslogOffAndTheMailRouteOnTheCardIsRecordedForTheDigestWithoutASyslogLine() {
        FakeStore store = store();
        assertEquals(1, pass(settings(false), NotificationIdentity.raw(), store, List.of(disk("dev-1", "f-disk"))));
        assertTrue(lines.isEmpty());
        assertEquals(1, store.keys.size());
        assertTrue(store.keys.iterator().next().startsWith(LogCriticalFindingNotifier.STATE_KEY_PREFIX));
    }

    @Test
    void theSettingIsOffByDefaultAndTheShadowPeriodHoldsEveryAnnouncement() {
        assertFalse(LogCriticalFindingNotifier.eligible(logSettings(true, false, null), NOW), "notify_critical off");
        assertFalse(LogCriticalFindingNotifier.eligible(logSettings(false, true, null), NOW), "engine off");
        assertFalse(LogCriticalFindingNotifier.eligible(logSettings(true, true, NOW.plusSeconds(1)), NOW), "shadow period running");
        assertTrue(LogCriticalFindingNotifier.eligible(logSettings(true, true, NOW), NOW), "shadow ended at now");
        assertTrue(LogCriticalFindingNotifier.eligible(logSettings(true, true, null), NOW));
        assertTrue(LogCriticalFindingNotifier.eligible(logSettings(true, true, NOW.minusSeconds(60)), NOW));
        assertFalse(new Settings(true, null, NOW, null).notifyCritical(), "the default of a settings row");
    }

    private LogCriticalFindingNotifier notifier(LogDetectionRepository repository, TransactionBoundary tx, List<Card> cards) {
        NotificationSettingsStore settingsStore = mock(NotificationSettingsStore.class);
        when(settingsStore.read()).thenReturn(settings(true));
        return new LogCriticalFindingNotifier(settingsStore, tx, repository, null, null, CLOCK, 3, rows -> cards).withSyslog(sink);
    }

    @Test
    void theLiveCardThresholdsReachTheDerivationOncePerPassAndTheProvisionalCapStillHolds() {
        LogDetectionRepository repository = mock(LogDetectionRepository.class);
        TransactionBoundary tx = mock(TransactionBoundary.class);
        NotificationSettingsStore settingsStore = mock(NotificationSettingsStore.class);
        when(settingsStore.read()).thenReturn(settings(true));
        when(repository.settings()).thenReturn(new Settings(true, null, NOW, "recorded", false, true,
                new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 5, 2)));
        when(repository.findingsOfMarkers(any(), any(), anyInt(), anyInt())).thenReturn(List.of(
                finding("f-ro", "dev-1", "fs.readonly", 1, "2026-12-05T01:00", "2026-12-05T03:00")));
        List<LogScenarioCards.Thresholds> seen = new ArrayList<>();
        List<Card> derived = new ArrayList<>();
        LogCriticalFindingNotifier notifier = new LogCriticalFindingNotifier(settingsStore, tx, repository, null, null, CLOCK, 3,
                (rows, thresholds) -> {
                    seen.add(thresholds);
                    List<Card> cards = LogScenarioCards.derive(rows, LogScenarioCards.Lookups.NONE, thresholds);
                    derived.addAll(cards);
                    return cards;
                }).withSyslog(sink);

        assertEquals(0, notifier.run(NOW), "a PROVISIONAL card is capped at ATTENTION at any threshold: nothing is announced");
        assertEquals(List.of(new LogScenarioCards.Thresholds(5, 2)), seen, "the stored thresholds, read once for the pass");
        assertEquals(1, derived.size());
        assertEquals("ATTENTION", derived.get(0).severity());
        assertTrue(derived.get(0).labels().contains(LogScenarioCards.CAP_LABEL));
        assertTrue(derived.get(0).labels().contains(LogScenarioCards.THRESHOLD_CHANGED_LABEL));
        verify(tx, never()).inTransaction(any());
        assertTrue(lines.isEmpty());
    }

    @Test
    void aTickDoesNotEvenReadFindingsWhileTheSettingIsOffOrShadowRuns() {
        LogDetectionRepository repository = mock(LogDetectionRepository.class);
        TransactionBoundary tx = mock(TransactionBoundary.class);
        LogCriticalFindingNotifier notifier = notifier(repository, tx, List.of(disk("dev-1", "f-disk")));

        when(repository.settings()).thenReturn(logSettings(true, false, null));
        assertEquals(0, notifier.run(NOW));
        when(repository.settings()).thenReturn(logSettings(true, true, NOW.plusSeconds(3600)));
        assertEquals(0, notifier.run(NOW));
        verify(repository, never()).findingsOfMarkers(any(), any(), anyInt(), anyInt());
        verify(tx, never()).inTransaction(any());
        assertTrue(lines.isEmpty());
    }

    @Test
    void aTickAnnouncesOnceThroughTheDatabaseStateAndReadsTheLookbackWindowFromTheInjectedClock() {
        LogDetectionRepository repository = mock(LogDetectionRepository.class);
        when(repository.settings()).thenReturn(logSettings(true, true, null));
        when(repository.findingsOfMarkers(any(), any(), anyInt(), anyInt())).thenReturn(new ArrayList<>(byId.values()));
        Set<String> announced = new HashSet<>();
        List<String> executed = new ArrayList<>();
        DSLContext dsl = DSL.using(new MockConnection(ctx -> {
            String sql = ctx.sql();
            Result<Record> result;
            if (sql.contains("pg_try_advisory_xact_lock")) {
                org.jooq.Field<Boolean> lock = DSL.field("lock", Boolean.class);
                org.jooq.Record1<Boolean> granted = CREATE.newRecord(lock).values(true);
                org.jooq.Result<org.jooq.Record1<Boolean>> one = CREATE.newResult(lock);
                one.add(granted);
                return new MockResult[] { new MockResult(1, one) };
            } else if (sql.contains("select 1 from notification_state")) {
                String[][] data = announced.contains(String.valueOf(ctx.bindings()[0]))
                        ? new String[][] { { "one" }, { "1" } } : new String[][] { { "one" } };
                result = CREATE.fetchFromStringData(data);
            } else if (sql.contains("from notification_routes")) {
                result = CREATE.fetchFromStringData(new String[][] { { "enabled" }, { "true" } });
            } else if (sql.contains("from devices where device_id")) {
                result = CREATE.fetchFromStringData(new String[][] { { "device_id", "device_name", "observed_hostname" },
                        { "dev-1", "FW-TANGO-04", "FW-TANGO-04" } });
            } else if (sql.contains("insert into notification_state")) {
                announced.add(String.valueOf(ctx.bindings()[0]));
                executed.add(String.valueOf(ctx.bindings()[0]));
                return new MockResult[] { new MockResult(1) };
            } else {
                result = CREATE.fetchFromStringData(new String[][] { { "empty" } });
            }
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
        TransactionBoundary tx = new TransactionBoundary() {
            @Override
            public <T> T inTransaction(java.util.function.Function<DSLContext, T> work) {
                return work.apply(dsl);
            }
        };
        LogCriticalFindingNotifier notifier = notifier(repository, tx, List.of(disk("dev-1", "f-disk", "f-io")));

        assertEquals(1, notifier.run(NOW));
        assertEquals(0, notifier.run(NOW));
        assertEquals(1, lines.size());
        assertEquals(List.of("log_finding_notified:card.disk:dev-1:2026-12-05"), executed);
        verify(repository, org.mockito.Mockito.atLeastOnce()).findingsOfMarkers(LogScenarioCards.INPUT_MARKERS, LocalDate.parse("2026-12-03"), 1000, 0);
    }

    @Test
    void theCurrentProvisionalCardsAreNeverCriticalSoNothingIsAnnouncedUntilAProvenanceIsRecorded() {
        // The stored provenance constants cap every derived card at ATTENTION (design 5 and 7.1): the real derivation of a
        // read-only filesystem finding is not announceable, which is why the P3 check and a recorded citation come first.
        List<Card> derived = LogScenarioCards.derive(List.of(finding("f-ro", "dev-1", "fs.readonly", 3, "2026-12-05T08:12:00",
                "2026-12-05T09:40:00")), LogScenarioCards.Lookups.NONE);
        assertEquals(1, derived.size());
        assertEquals("ATTENTION", derived.getFirst().severity());
        assertTrue(LogCriticalFindingNotifier.announceable(derived).isEmpty());
    }

    @Test
    void noticeSurvivesItsOwnSerialisationAndRefusesForeignValues() {
        LogCriticalFindingNotifier.Notice n = new LogCriticalFindingNotifier.Notice("dev-1", "card.disk", "CRITICAL", 4,
                "2026-12-05T08:00", "2026-12-05T09:00", "f-1");
        assertEquals(n, LogCriticalFindingNotifier.Notice.parse(n.serialise()));
        assertEquals(null, LogCriticalFindingNotifier.Notice.parse("not a notice"));
        assertEquals(null, LogCriticalFindingNotifier.Notice.parse(null));
    }

    @Test
    void aCardHeldBySuppressionOfItsCardIdIsNotAnnouncedAndACardRaisedByAWeightOneMarkerStillIs() {
        FindingRow io = new FindingRow("f-io", "dev-1", "messages", "layer-a", "v1", "MARKER", "io.error", "", DAY,
                LocalDateTime.parse("2026-12-05T01:00"), LocalDateTime.parse("2026-12-05T03:00"), "ATTENTION", "WEIGHT_0_8", 0.8, "PROVISIONAL",
                9, 4, 0, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(), "mask-1", "markers-1",
                "config-1", "OPEN", null, null, NOW, NOW);
        FindingRow ro = finding("f-ro", "dev-2", "fs.readonly", 1, "2026-12-05T01:00", "2026-12-05T03:00");
        Card held = new Card("card.disk", "Disk", "dev-1", DAY, "CRITICAL", "FS_READONLY", "MEASURED", List.of(), List.of(), null, List.of("f-io"),
                LogScenarioCards.RAISED, null, "OPEN", List.of("f-io"), null, false);
        Card weightOne = new Card("card.disk", "Disk", "dev-2", DAY, "CRITICAL", "FS_READONLY", "MEASURED", List.of(), List.of(), null, List.of("f-ro"),
                LogScenarioCards.RAISED, null, "OPEN", List.of("f-ro"), null, false);
        com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository suppressions =
                mock(com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.class);
        com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow rule =
                new com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow(
                        "00000000-0000-0000-0000-000000000001", "MARKER", "card.disk", List.of("dev-1", "dev-2"), "known noisy disk", "actor-synthetic",
                        NOW.minusSeconds(60), NOW.plusSeconds(3600), null, null, null);
        when(suppressions.list(org.mockito.ArgumentMatchers.anyBoolean(), any())).thenReturn(List.of(rule));

        LogDetectionRepository repository = mock(LogDetectionRepository.class);
        TransactionBoundary tx = mock(TransactionBoundary.class);
        when(repository.settings()).thenReturn(logSettings(true, true, null));
        when(repository.findingsOfMarkers(any(), any(), anyInt(), anyInt())).thenReturn(List.of(io, ro));
        assertEquals(0, notifier(repository, tx, List.of(held)).withSuppressions(suppressions).run(NOW));
        verify(tx, never()).inTransaction(any());

        // the same pass without the suppression store reads the card as OPEN and goes on to announce it
        LogCriticalFindingNotifier unwired = notifier(repository, tx, List.of(held));
        unwired.run(NOW);
        verify(tx).inTransaction(any());

        // a card a weight 1.0 marker raised is never held by the card suppression: the pass goes on to announce it
        org.mockito.Mockito.clearInvocations(tx);
        notifier(repository, tx, List.of(weightOne)).withSuppressions(suppressions).run(NOW);
        verify(tx).inTransaction(any());
    }
}
