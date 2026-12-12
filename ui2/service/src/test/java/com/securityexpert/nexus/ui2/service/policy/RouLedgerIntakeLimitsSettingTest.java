package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerSettingsRepository;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;

/**
 * The day intake under the stored upload limits: the row and byte limits come from the setting at the start of the upload, the
 * defaults reproduce the constants, and an upload in flight keeps the limits it started with. Synthetic data; the streams are generated, never held.
 */
class RouLedgerIntakeLimitsSettingTest {
    static final String POLICY = "pol-synth-1";
    static final String HEADER = "src,dst,port,proto,rule,gw,n,first,last,pad\n";
    static final Map<String, String> MAPPING = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "rule", "rule",
        "device", "gw", "count", "n", "time", "first", "lastTime", "last");

    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final InMemoryRouLedger ledger = new InMemoryRouLedger();
    final MutableTestClock clock = new MutableTestClock(Instant.parse("2026-11-25T10:00:00Z"));
    final FakeRouLedgerSettingsRepository settingsStore = new FakeRouLedgerSettingsRepository(clock);
    final RouLedgerSettingsService settings = new RouLedgerSettingsService(settingsStore, clock);
    final RouLedgerDayIntake intake = new RouLedgerDayIntake(policies, ledger, clock, ZoneOffset.UTC);

    @BeforeEach void setUp() {
        var snapshot = RouLedgerDayIntakeTest.snapshot("PAN", List.of(RouLedgerDayIntakeTest.rule("r1", RouLedgerDayIntakeTest.RULE_1, "RULE-SYNTH-1", "pair")),
            RouLedgerDayIntakeTest.objects(true));
        when(policies.find(POLICY)).thenAnswer(call -> Optional.of(snapshot));
        ledger.aliases.add(new GatewayAlias("alias-0001", POLICY, "GW-LOG-1", "device-1", "actor", null));
        intake.setSettings(settings);
    }

    static String row(String pad) {
        return "192.0.2.8,198.51.100.8,443,tcp," + RouLedgerDayIntakeTest.RULE_1 + ",GW-LOG-1,1,2026-11-20T01:00:00Z,2026-11-20T02:00:00Z," + pad + "\n";
    }

    /** Header, then {@code rows} copies of one row; {@code atByte} runs once the reader has taken that many bytes. */
    static InputStream generated(long rows, String pad, long atByte, Runnable atByteAction) {
        byte[] head = HEADER.getBytes(StandardCharsets.UTF_8), line = row(pad).getBytes(StandardCharsets.UTF_8);
        long total = head.length + rows * line.length;
        return new InputStream() {
            long at; boolean fired;
            @Override public int read() {
                if (at >= total) return -1;
                if (!fired && at >= atByte) { fired = true; atByteAction.run(); }
                byte b = at < head.length ? head[(int) at] : line[(int) ((at - head.length) % line.length)];
                at++;
                return b & 0xff;
            }
        };
    }

    RouLedgerDayIntake.Result ingest(InputStream stream) throws Exception { return intake.ingest("actor-synth", POLICY, stream, MAPPING); }

    void store(long rows, long bytes) {
        settingsStore.stored = new RouLedgerSettingsRepository.Settings(rows, bytes, 90, 400, clock.instant(), "seed");
    }

    @Test void withoutASettingTheDefaultsApplyExactlyAsBefore() throws Exception {
        var plain = new RouLedgerDayIntake(policies, ledger, clock, ZoneOffset.UTC);
        var result = plain.ingest("actor-synth", POLICY, generated(1_000, "", Long.MAX_VALUE, () -> {}), MAPPING);
        assertEquals(Outcome.ACCEPTED, result.outcome());
        assertEquals(1_000, result.rows());
    }

    @Test void aFailingSettingsReadFallsBackToTheDefaultsAndTheUploadIsStillRead() throws Exception {
        settingsStore.failReads = true;
        assertEquals(Outcome.ACCEPTED, ingest(generated(1_000, "", Long.MAX_VALUE, () -> {})).outcome());
    }

    @Test void aStoredRowLimitRefusesOneRowMoreAndAcceptsExactlyTheLimit() throws Exception {
        store(100_000, 1_000_000_000L);
        var over = ingest(generated(100_001, "", Long.MAX_VALUE, () -> {}));
        assertEquals(Outcome.LIMIT_EXCEEDED, over.outcome());
        assertTrue(over.reason().startsWith("LIMIT_EXCEEDED: ROWS"), over.reason());
        assertEquals(RouLedgerDayIntake.Limit.ROWS, over.limit()); assertEquals(100_000L, over.limitValue(), "the stored setting is the value in force");
        assertTrue(ledger.uploads.isEmpty(), "a refused file stores nothing");
        var at = ingest(generated(100_000, "", Long.MAX_VALUE, () -> {}));
        assertEquals(Outcome.ACCEPTED, at.outcome());
        assertEquals(100_000, at.rows());
    }

    @Test void aStoredByteLimitRefusesALargerDecompressedStream() throws Exception {
        store(20_000_000L, 10_000_000L);
        String pad = "x".repeat(1_000);
        var over = ingest(generated(10_100, pad, Long.MAX_VALUE, () -> {}));
        assertEquals(Outcome.LIMIT_EXCEEDED, over.outcome());
        assertTrue(over.reason().startsWith("LIMIT_EXCEEDED: BYTES"), over.reason());
        assertEquals(RouLedgerDayIntake.Limit.BYTES, over.limit()); assertEquals(10_000_000L, over.limitValue(), "the stored setting is the value in force");
        assertTrue(ledger.uploads.isEmpty(), "a refused file stores nothing");
        assertEquals(Outcome.ACCEPTED, ingest(generated(8_000, pad, Long.MAX_VALUE, () -> {})).outcome());
    }

    @Test void theSettingsReadListsTheTwoFixedCapsNextToTheSettableLimitsAndMarksThemFixed() {
        store(2_000_000L, 50_000_000L);
        var read = settings.read();
        assertEquals(2_000_000L, read.get("max_rows")); assertEquals(50_000_000L, read.get("max_bytes"));
        assertEquals(500_000, read.get("max_aggregates")); assertEquals(1_000, read.get("max_gateway_values"));
        assertEquals(Map.of("max_aggregates", true, "max_gateway_values", true), read.get("fixed"));
        // Without a stored row the same four are listed, the two fixed ones unchanged.
        settingsStore.stored = null;
        var defaults = settings.read();
        assertEquals(500_000, defaults.get("max_aggregates")); assertEquals(1_000, defaults.get("max_gateway_values"));
    }

    @Test void aWriteNamingAFixedCapIsRefusedWithTheBoundsErrorWordAndStoresNothing() {
        store(2_000_000L, 50_000_000L);
        var aggregates = org.junit.jupiter.api.Assertions.assertThrows(RouLedgerSettingsService.Refused.class, () -> settings.set("actor-synth", Map.of("max_aggregates", 600_000L)));
        assertEquals("INVALID_MAX_AGGREGATES", aggregates.code()); assertTrue(aggregates.getMessage().contains("fixed"), aggregates.getMessage());
        var gateways = org.junit.jupiter.api.Assertions.assertThrows(RouLedgerSettingsService.Refused.class,
            () -> settings.set("actor-synth", Map.of("max_rows", 3_000_000L, "max_gateway_values", 2_000L)));
        assertEquals("INVALID_MAX_GATEWAY_VALUES", gateways.code());
        assertEquals(2_000_000L, settingsStore.stored.maxRows(), "a refused request changes nothing, not even the settable field it also named");
        assertEquals(500_000, RouLedgerDayIntake.MAX_AGGREGATES); assertEquals(1_000, RouLedgerDayIntake.MAX_GATEWAY_VALUES);
    }

    @Test void anUploadInFlightKeepsItsLimitsWhenTheSettingChangesMidStreamAndTheNextUploadUsesTheNewOnes() throws Exception {
        store(100_000, 1_000_000_000L);
        Runnable raise = () -> {
            settings.set("actor-synth", Map.of("max_rows", 200_000L));   // the setting changes while the file is being read
            clock.advance(Duration.ofSeconds(61));                       // and the cached value would be re-read by anyone asking now
        };
        var started = ingest(generated(100_001, "", 1_000, raise));
        assertEquals(Outcome.LIMIT_EXCEEDED, started.outcome(), "the upload that started under 100 000 rows finishes under it");
        assertEquals(200_000L, settings.limits().maxRows());
        var next = ingest(generated(100_001, "", Long.MAX_VALUE, () -> {}));
        assertEquals(Outcome.ACCEPTED, next.outcome(), "the next upload runs under the new limit");
    }

    @Test void loweringALimitNeverTouchesADayAlreadyStored() throws Exception {
        store(200_000, 1_000_000_000L);
        var first = ingest(generated(150_000, "", Long.MAX_VALUE, () -> {}));
        assertEquals(Outcome.ACCEPTED, first.outcome());
        settings.set("actor-synth", Map.of("max_rows", 100_000L));
        assertEquals(1, ledger.uploads.size());
        assertTrue(ledger.uploads.containsKey(first.uploadId()));
    }
}
