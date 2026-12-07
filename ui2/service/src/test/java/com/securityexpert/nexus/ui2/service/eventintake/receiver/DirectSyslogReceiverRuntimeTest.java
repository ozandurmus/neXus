package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

class DirectSyslogReceiverRuntimeTest {

    @Test
    void theDedupeKeyIsDerivedWithItsOwnDomainAndIsNeverTheInstallationKey() {
        byte[] installation = new byte[40];
        Arrays.fill(installation, (byte) 7);
        byte[] derived = DirectSyslogReceiverRuntime.deriveDedupeKey(installation);
        assertEquals(32, derived.length);
        assertFalse(Arrays.equals(derived, Arrays.copyOf(installation, 32)));
        assertArrayEquals(derived, DirectSyslogReceiverRuntime.deriveDedupeKey(installation.clone()));
        byte[] other = installation.clone();
        other[0] = 8;
        assertNotEquals(Arrays.toString(derived), Arrays.toString(DirectSyslogReceiverRuntime.deriveDedupeKey(other)));
    }

    @Test
    void noUsableKeyGivesNoDerivedKeyAndNoDefault() {
        assertNull(DirectSyslogReceiverRuntime.deriveDedupeKey(null));
        assertNull(DirectSyslogReceiverRuntime.deriveDedupeKey(new byte[0]));
        assertNull(DirectSyslogReceiverRuntime.deriveDedupeKey(new byte[31]));
    }
}
