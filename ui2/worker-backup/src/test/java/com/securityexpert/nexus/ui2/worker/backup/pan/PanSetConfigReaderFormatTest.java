package com.securityexpert.nexus.ui2.worker.backup.pan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.time.Duration;

import com.securityexpert.nexus.ui2.jobs.transport.*;

import org.junit.jupiter.api.Test;

class PanSetConfigReaderFormatTest {

    private static String brace(int sections) {
        StringBuilder b = new StringBuilder("config {\n");
        for (int i = 0; i < sections; i++) b.append("  section-").append(i).append(" {\n    key value;\n  }\n");
        return b.append("}").toString();
    }

    @Test
    void aCompleteBraceConfigIsAccepted() {
        assertTrue(PanSetConfigReader.isHierarchicalConfig(brace(10)));
    }

    @Test
    void truncatedTinyOrForeignOutputIsRefused() {
        String full = brace(10);
        assertFalse(PanSetConfigReader.isHierarchicalConfig(full.substring(0, full.length() - 1)));
        assertFalse(PanSetConfigReader.isHierarchicalConfig(brace(1)));
        assertFalse(PanSetConfigReader.isHierarchicalConfig("Invalid syntax.\n}"));
    }

    @Test
    void configuredTimeoutIsUsedOnlyForRunningConfig() {
        DeviceTransport transport = mock(DeviceTransport.class);
        TransportSession session = () -> "session-1";
        Duration configured = Duration.ofSeconds(420);
        when(transport.connect(any(), any(), eq(Duration.ofSeconds(30))))
                .thenReturn(new ConnectResult.Authenticated(session));
        when(transport.execInteractive(eq(session), any(), eq(Duration.ofSeconds(20))))
                .thenReturn(new ExecResult.Completed("", 0));
        when(transport.execInteractive(eq(session), eq(new ExecSpec("show config running")), eq(configured)))
                .thenReturn(new ExecResult.Completed(brace(10), 0));

        assertInstanceOf(PanSetConfigReader.Outcome.Read.class, new PanSetConfigReader(transport, configured)
                .read(new ConnectionTarget("endpoint-1", "192.0.2.10", 22), "credential-1", "test-trust"));

        verify(transport, times(3)).execInteractive(eq(session), any(), eq(Duration.ofSeconds(20)));
        verify(transport).execInteractive(session, new ExecSpec("show config running"), configured);
        verify(transport).disconnect(session);
    }

    @Test
    void defaultTimeoutAndTimeoutFailureCloseTheSession() {
        DeviceTransport transport = mock(DeviceTransport.class);
        TransportSession session = () -> "session-1";
        when(transport.connect(any(), any(), any())).thenReturn(new ConnectResult.Authenticated(session));
        when(transport.execInteractive(any(), any(), any())).thenReturn(new ExecResult.Completed("", 0));
        when(transport.execInteractive(eq(session), eq(new ExecSpec("show config running")), any()))
                .thenReturn(new ExecResult.TimedOut());

        assertInstanceOf(PanSetConfigReader.Outcome.Unavailable.class, new PanSetConfigReader(transport)
                .read(new ConnectionTarget("endpoint-1", "192.0.2.10", 22), "credential-1", "test-trust"));

        verify(transport).execInteractive(session, new ExecSpec("show config running"), Duration.ofSeconds(300));
        verify(transport).disconnect(session);
        assertThrows(IllegalArgumentException.class, () -> new PanSetConfigReader(transport, Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new PanSetConfigReader(transport, Duration.ofDays(30)));
    }

    @Test
    void theTimeoutReasonCarriesTheReadCountersWhenTheTransportMeasuredThem() {
        DeviceTransport transport = mock(DeviceTransport.class);
        TransportSession session = () -> "session-1";
        when(transport.connect(any(), any(), any())).thenReturn(new ConnectResult.Authenticated(session));
        when(transport.execInteractive(any(), any(), any())).thenReturn(new ExecResult.Completed("", 0));
        when(transport.execInteractive(eq(session), eq(new ExecSpec("show config running")), any()))
                .thenReturn(new ExecResult.TimedOut(true,
                        new ExecResult.ReadCounters(3_145_728, 850, true, "aes128-gcm", "implicit")));

        var outcome = assertInstanceOf(PanSetConfigReader.Outcome.Unavailable.class, new PanSetConfigReader(transport)
                .read(new ConnectionTarget("endpoint-1", "192.0.2.10", 22), "credential-1", "test-trust"));

        assertEquals("show config running: TimedOut (streaming, timeout=300s, bytes=3145728, first_byte_ms=850, "
                + "echo=true, cipher=aes128-gcm, mac=implicit)", outcome.reason());
    }

    @Test
    void setupNonEmptyChannelFailureStopsBeforeShowConfigRunning() {
        for (String failureReason : java.util.List.of("channel closed", "cli error", "command not sent")) {
            DeviceTransport transport = mock(DeviceTransport.class);
            TransportSession session = () -> "session-1";
            when(transport.connect(any(), any(), any())).thenReturn(new ConnectResult.Authenticated(session));
            when(transport.execInteractive(eq(session), eq(new ExecSpec("set cli scripting-mode on")), any()))
                    .thenReturn(new ExecResult.ChannelFailed("empty output"));
            when(transport.execInteractive(eq(session), eq(new ExecSpec("set cli pager off")), any()))
                    .thenReturn(new ExecResult.ChannelFailed(failureReason));

            PanSetConfigReader.Outcome outcome = new PanSetConfigReader(transport, Duration.ofSeconds(300))
                    .read(new ConnectionTarget("endpoint-1", "192.0.2.10", 22), "credential-1", "test-trust");

            PanSetConfigReader.Outcome.Unavailable unavailable =
                    assertInstanceOf(PanSetConfigReader.Outcome.Unavailable.class, outcome);
            assertEquals("cli setup failed at step 2: " + failureReason, unavailable.reason());
            verify(transport, never()).execInteractive(eq(session), eq(new ExecSpec("set cli config-output-format set")), any());
            verify(transport, never()).execInteractive(eq(session), eq(new ExecSpec("show config running")), any());
            verify(transport).disconnect(session);
        }
    }

    @Test
    void showConfigRunningTimeoutDistinguishesStreamingFromIdleAndRecordsTranscript() throws Exception {
        for (boolean streaming : java.util.List.of(true, false)) {
            DeviceTransport transport = mock(DeviceTransport.class);
            TransportSession session = () -> "session-1";
            when(transport.connect(any(), any(), any())).thenReturn(new ConnectResult.Authenticated(session));
            when(transport.execInteractive(eq(session), any(), eq(Duration.ofSeconds(20))))
                    .thenReturn(new ExecResult.ChannelFailed("empty output"));
            when(transport.execInteractive(eq(session), eq(new ExecSpec("show config running")), eq(Duration.ofSeconds(300))))
                    .thenReturn(new ExecResult.TimedOut(streaming));

            var transcript = new com.securityexpert.nexus.ui2.worker.transcript.JobTranscript();
            PanSetConfigReader.Outcome outcome;
            try (var ignored = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.open(transcript)) {
                outcome = new PanSetConfigReader(transport, Duration.ofSeconds(300))
                        .read(new ConnectionTarget("endpoint-1", "192.0.2.10", 22), "credential-1", "test-trust");
            }
            var buffer = new java.io.ByteArrayOutputStream();
            transcript.writeTo(buffer);
            String recorded = buffer.toString(java.nio.charset.StandardCharsets.UTF_8);

            PanSetConfigReader.Outcome.Unavailable unavailable =
                    assertInstanceOf(PanSetConfigReader.Outcome.Unavailable.class, outcome);
            assertEquals("show config running: TimedOut (" + (streaming ? "streaming" : "idle") + ", timeout=300s)",
                    unavailable.reason());
            assertTrue(recorded.contains("PAN running-config read timed out: streaming=" + streaming), recorded);
            assertTrue(recorded.contains("timeoutMs=300000"), recorded);
            verify(transport).disconnect(session);
        }
    }
}
