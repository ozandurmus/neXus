package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerSettings.Refusal;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerSettings.Transport;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerSettings.Validation;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerSettings.Warning;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Listener transport and port are operator settings with closed, validated values; the default does not listen. */
class SyslogListenerSettingsTest {

    @Test
    void defaultIsNotListening() {
        SyslogListenerSettings settings = SyslogListenerSettings.notListening();
        assertFalse(settings.listens());
        assertNull(settings.transport());
        assertEquals("NOT_LISTENING", settings.toString());
    }

    @ParameterizedTest
    @CsvSource({
        "udp, 5514, UDP, 5514",
        "UDP, 65535, UDP, 65535",
        " Tcp , 1, TCP, 1",
        "TCP, 20514, TCP, 20514"
    })
    void validInputIsAccepted(String transport, String port, Transport expectedTransport, int expectedPort) {
        Validation validation = SyslogListenerSettings.validate(transport, port);
        assertTrue(validation.valid());
        assertEquals(SyslogListenerSettings.of(expectedTransport, expectedPort), validation.settings());
    }

    @ParameterizedTest
    @CsvSource(value = {
        "NULL, 5514, TRANSPORT_MISSING",
        "'  ', 5514, TRANSPORT_MISSING",
        "TLS, 6514, TRANSPORT_NOT_ALLOWED",
        "RELP, 2514, TRANSPORT_NOT_ALLOWED",
        "UDP, NULL, PORT_MISSING",
        "UDP, abc, PORT_NOT_A_NUMBER",
        "UDP, -1, PORT_NOT_A_NUMBER",
        "UDP, 5514.0, PORT_NOT_A_NUMBER",
        "UDP, 0, PORT_OUT_OF_RANGE",
        "UDP, 65536, PORT_OUT_OF_RANGE",
        "UDP, 9999999, PORT_OUT_OF_RANGE"
    }, nullValues = "NULL")
    void invalidInputIsRefusedWithOneClosedWord(String transport, String port, Refusal expected) {
        Validation validation = SyslogListenerSettings.validate(transport, port);
        assertFalse(validation.valid());
        assertEquals(expected, validation.refusal());
        assertNull(validation.settings());
    }

    @Test
    void privilegedPortIsAWarningNotARefusal() {
        Validation validation = SyslogListenerSettings.validate("UDP", "514");
        assertTrue(validation.valid());
        assertEquals(List.of(Warning.PRIVILEGED_PORT), validation.warnings());
        assertEquals(List.of(), SyslogListenerSettings.validate("UDP", "1024").warnings());
    }

    @Test
    void constructorRefusesImpossibleValues() {
        assertThrows(IllegalArgumentException.class, () -> SyslogListenerSettings.of(Transport.UDP, 0));
        assertThrows(IllegalArgumentException.class, () -> SyslogListenerSettings.of(Transport.TCP, 70_000));
        assertThrows(IllegalArgumentException.class, () -> new SyslogListenerSettings(null, 5514));
    }
}
