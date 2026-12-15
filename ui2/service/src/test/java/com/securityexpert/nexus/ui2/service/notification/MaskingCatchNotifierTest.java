package com.securityexpert.nexus.ui2.service.notification;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/** The aiview masking catch notification (PO decision 2026-12-15, M-04): one syslog line, route and type only. */
class MaskingCatchNotifierTest {

    private record Sent(SyslogSender.Severity severity, String tag, String message) {
    }

    private static NotificationSettings settings(boolean syslogEnabled) {
        return new NotificationSettings(syslogEnabled, "192.0.2.10", 514, "udp", 16,
                false, null, 25, false, null, null, false, false, null);
    }

    @Test
    void sendsOneWarningLineNamingTheRouteAndTheTypeOnly() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.read()).thenReturn(settings(true));
        List<Sent> sent = new ArrayList<>();
        new MaskingCatchNotifier(store, Runnable::run)
                .withSyslog((s, severity, tag, message) -> sent.add(new Sent(severity, tag, message)))
                .onUnmappedBody("GET /api/v2/things/{id}", "com.example.synthetic.UnknownThing");
        assertThat(sent).hasSize(1);
        assertThat(sent.get(0).severity()).isEqualTo(SyslogSender.Severity.WARNING);
        assertThat(sent.get(0).tag()).isEqualTo("AIVIEW_MASKING_CATCH");
        assertThat(sent.get(0).message()).contains("GET /api/v2/things/{id}", "com.example.synthetic.UnknownThing");
    }

    @Test
    void sendsNothingWhenSyslogIsDisabled() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.read()).thenReturn(settings(false));
        List<Sent> sent = new ArrayList<>();
        new MaskingCatchNotifier(store, Runnable::run)
                .withSyslog((s, severity, tag, message) -> sent.add(new Sent(severity, tag, message)))
                .onUnmappedBody("GET /api/v2/things/{id}", "com.example.synthetic.UnknownThing");
        assertThat(sent).isEmpty();
    }

    @Test
    void aFailingSendOrSettingsReadNeverReachesTheCaller() {
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.read()).thenReturn(settings(true));
        MaskingCatchNotifier failingSend = new MaskingCatchNotifier(store, Runnable::run)
                .withSyslog((s, severity, tag, message) -> {
                    throw new IOException("synthetic");
                });
        failingSend.onUnmappedBody("GET /x", "T");
        when(store.read()).thenThrow(new IllegalStateException("synthetic"));
        new MaskingCatchNotifier(store, Runnable::run).onUnmappedBody("GET /x", "T");
    }
}
