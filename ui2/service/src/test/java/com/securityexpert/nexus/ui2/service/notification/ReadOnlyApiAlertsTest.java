package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.ExpiringKey;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.KeyEvent;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.KeyRefusals;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Volume;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository;

/** What the notifications of the read-only API say, once and without an address (contract sections 2, 7 and 9). Synthetic values. */
class ReadOnlyApiAlertsTest {

    private static final String ACCOUNT = "account-1";
    private static final String KEY = "a".repeat(16);

    private final ApiAccessRepository usage = mock(ApiAccessRepository.class);
    private final ApiAccountRepository accounts = mock(ApiAccountRepository.class);
    private final List<String> lines = new ArrayList<>();
    private boolean syslogDown;
    private final Map<String, String> stored = new HashMap<>();
    private final ReadOnlyApiAlerts alerts = new ReadOnlyApiAlerts(mock(NotificationSettingsStore.class), mock(TransactionBoundary.class),
            usage, accounts).withSyslog((settings, severity, tag, line) -> {
                if (syslogDown) throw new IOException("synthetic");
                assertEquals("READ_ONLY_API", tag);
                lines.add(line);
            });
    private Instant now = Instant.parse("2026-12-30T10:00:00Z");

    private final ReadOnlyApiAlerts.State state = new ReadOnlyApiAlerts.State() {
        @Override
        public String get(String key) {
            return stored.get(key);
        }

        @Override
        public void put(String key, String value) {
            stored.put(key, value);
        }
    };

    private static NotificationSettings settings(boolean syslog) {
        return new NotificationSettings(syslog, syslog ? "192.0.2.50" : null, 514, "udp", 16, false, null, 25, false, null, null, false,
                false, null);
    }

    @BeforeEach
    void theFirstLookOnlySetsTheStart() {
        when(usage.keysMade(any(), any())).thenReturn(List.of(new KeyEvent(ACCOUNT, KEY, true)));
        pass();
        assertEquals(List.of(), lines, "what happened before the first look is not told");
        when(usage.keysMade(any(), any())).thenReturn(List.of());
    }

    private void pass() {
        alerts.pass(settings(true), now, state);
        now = now.plus(Duration.ofMinutes(2));
    }

    @Test
    void aNewAccountAKeyAFirstUseAnEndedKeyAndARefusedAddressAreTold() {
        when(usage.keysMade(any(), any())).thenReturn(List.of(new KeyEvent(ACCOUNT, KEY, true), new KeyEvent(ACCOUNT, "f".repeat(16), false)));
        when(usage.firstUses(any(), any())).thenReturn(List.of(new KeyEvent(ACCOUNT, KEY, false)));
        when(usage.refusals(any(), any(), eq(ReadOnlyApiAlerts.ENDED_KEY))).thenReturn(List.of(
                new KeyRefusals(ACCOUNT, KEY, "KEY_REVOKED", 5), new KeyRefusals(ACCOUNT, "e".repeat(16), "KEY_EXPIRED", 1)));
        when(usage.refusals(any(), any(), eq(ReadOnlyApiAlerts.REFUSED_ADDRESS))).thenReturn(List.of(
                new KeyRefusals(ACCOUNT, KEY, "ADDRESS_REFUSED", 5)));
        pass();
        assertEquals(6, lines.size());
        assertTrue(lines.get(0).startsWith("new API account " + ACCOUNT));
        assertTrue(lines.get(1).startsWith("new key for API account " + ACCOUNT));
        assertTrue(lines.get(2).contains("for the first time from a new address"));
        assertTrue(lines.get(3).startsWith("revoked key"));
        assertTrue(lines.get(4).startsWith("expired key"));
        assertTrue(lines.get(5).contains("from an address that is not allowed"));
        assertFalse(lines.toString().matches(".*\\d+\\.\\d+\\.\\d+\\.\\d+.*"), "no address in a line");

        // Refusals that go on are told once a day, not with every look.
        when(usage.keysMade(any(), any())).thenReturn(List.of());
        when(usage.firstUses(any(), any())).thenReturn(List.of());
        pass();
        assertEquals(6, lines.size());
        now = now.plus(Duration.ofDays(1));
        pass();
        assertEquals(9, lines.size());
    }

    @Test
    void aLineThatCouldNotBeSentIsTriedAgainAndNothingIsLostBetweenTwoLooks() {
        when(usage.firstUses(any(), any())).thenReturn(List.of(new KeyEvent(ACCOUNT, KEY, false)));
        String from = stored.get("seen_until");
        syslogDown = true;
        pass();
        assertEquals(from, stored.get("seen_until"));
        syslogDown = false;
        pass();
        assertEquals(1, lines.size());
        verify(usage, times(2)).firstUses(eq(Instant.parse(from)), any());
        // Rows of a transaction that is still open are not visible yet, so the look ends a minute before now.
        assertEquals(now.minus(Duration.ofMinutes(3)), Instant.parse(stored.get("seen_until")));
    }

    @Test
    void withSyslogOffNothingIsReadOrKept() {
        org.mockito.Mockito.clearInvocations(usage);
        alerts.pass(settings(false), now, state);
        verify(usage, never()).keysMade(any(), any());
        assertEquals(List.of(), lines);
    }

    @Test
    void anEndingKeyIsToldAtThirtyFourteenAndThreeDays() {
        Instant end = now.plus(Duration.ofDays(40));
        when(usage.keysExpiringWithinDays(30)).thenAnswer(call -> Duration.between(now, end).toDays() < 30
                ? List.of(new ExpiringKey(ACCOUNT, KEY, end)) : List.of());
        for (int hour = 0; hour < 40 * 24; hour += 6) {
            pass();
            now = now.plus(Duration.ofHours(6)).minus(Duration.ofMinutes(2));
        }
        assertEquals(3, lines.size());
        assertTrue(lines.get(0).contains("less than 30 days") && lines.get(1).contains("less than 14 days")
                && lines.get(2).contains("less than 3 days"));
    }

    @Test
    void unusualVolumeIsMoreThanThreeTimesTheUsualDayAndToldOnceADay() {
        when(usage.volumes(3)).thenReturn(List.of(new Volume(ACCOUNT, 300, 100)));
        now = now.plus(Duration.ofHours(2));
        pass();
        assertEquals(0, lines.size(), "three times is still usual");
        when(usage.volumes(3)).thenReturn(List.of(new Volume(ACCOUNT, 301, 100)));
        now = now.plus(Duration.ofHours(1));
        pass();
        now = now.plus(Duration.ofHours(1));
        pass();
        assertEquals(1, lines.size());
        assertTrue(lines.get(0).contains("301 bytes"));
    }

    @Test
    void aTableOfTenGigabytesIsToldOnce() {
        when(usage.usageTableBytes()).thenReturn(ReadOnlyApiAlerts.TABLE_BYTES - 1);
        now = now.plus(Duration.ofHours(2));
        pass();
        assertEquals(0, lines.size());
        when(usage.usageTableBytes()).thenReturn(ReadOnlyApiAlerts.TABLE_BYTES);
        for (int look = 0; look < 3; look++) {
            now = now.plus(Duration.ofHours(1));
            pass();
        }
        assertEquals(1, lines.size());
        assertEquals(10L * 1024 * 1024 * 1024, ReadOnlyApiAlerts.TABLE_BYTES);
    }

    @Test
    void oldUsageLeavesInBatchesByTheSetting() {
        when(accounts.access()).thenReturn(new ApiAccountRepository.Access(false, 180, 365, "Synthetic", "actor", Instant.EPOCH));
        when(usage.pruneUsage(eq(365), anyInt())).thenReturn((long) ReadOnlyApiAlerts.PRUNE_BATCH, 7L);
        alerts.removeOldUsage();
        verify(usage, times(2)).pruneUsage(365, ReadOnlyApiAlerts.PRUNE_BATCH);
    }
}
