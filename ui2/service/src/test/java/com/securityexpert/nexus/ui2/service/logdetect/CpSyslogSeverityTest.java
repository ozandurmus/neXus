package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The Gaia syslog severity of a masked {@code cp_messages} line (design 3.1, amendment 2026-11-28). Synthetic lines only. */
class CpSyslogSeverityTest {
    private final CpSyslogSeverity severity = new CpSyslogSeverity(new LogKeyToken("synthetic-test-key-synthetic-test-key".getBytes()));
    private static final String HEAD = "Nov 24 01:02:03 2026 FW-TANGO-04 ";

    private String level(String line) {
        return severity.read(line).map(CpSyslogSeverity.Hit::level).orElse("NONE");
    }

    @Test
    void theMeasuredGaiaFormWithNoLevelCarriesNoSeverity() {
        assertEquals("NONE", level(HEAD + "sshd[123]: Accepted publickey for USR-0123456789 from 192.0.2.7"));
        assertEquals("NONE", level(HEAD + "kernel: [fw4_1];fwkdrv_ioctl: error"), "a level word out of the fixed position is ignored");
        assertEquals("NONE", level(HEAD + "cpd[55]: certificate error rate low"));
        assertEquals("NONE", level(HEAD + "cpd[55]: Error reading file"), "prose, not a level token (no ':' / brackets)");
        assertEquals("NONE", level(""));
        assertEquals("NONE", level(null));
    }

    @Test
    void aLevelWordInTheFixedPositionIsRead() {
        assertEquals("err", level(HEAD + "sshd[123]: error: kex_exchange_identification: Connection closed"));
        assertEquals("err", level(HEAD + "xpand[4321]: [ERROR] failed to apply configuration"));
        assertEquals("err", level(HEAD + "routed[77]: ERR: neighbor down"));
        assertEquals("crit", level(HEAD + "routed[77]: <CRIT> synthetic"));
        assertEquals("warning", level(HEAD + "confd: WARN: synthetic"));
        assertEquals("emerg", level(HEAD + "kernel: EMERG: synthetic"));
        assertEquals(0.5, severity.read(HEAD + "sshd[1]: error: x").orElseThrow().weight());
        assertEquals(1.0, severity.read(HEAD + "sshd[1]: crit: x").orElseThrow().weight());
    }

    @Test
    void aLeadingPriorityGivesTheSeverityAndWinsOverTheWord() {
        assertEquals("err", level("<11>" + HEAD + "cpd[55]: synthetic"));
        assertEquals("info", level("<14>" + HEAD + "cpd[55]: error: synthetic"), "the PRI is the syslog priority itself");
        assertEquals("emerg", level("<0>" + HEAD + "kernel: synthetic"));
        assertEquals("NONE", level("<192>" + HEAD + "cpd[55]: synthetic"), "outside 0..191 is no PRI");
    }

    @Test
    void theKeyIsAClosedDaemonNameOrAKeyedOpaqueToken() {
        assertEquals("sshd", severity.read(HEAD + "sshd[1]: error: x").orElseThrow().keyToken());
        String other = severity.read(HEAD + "my-own-script.sh[1]: error: x").orElseThrow().keyToken();
        assertTrue(other.matches("k-[0-9a-f]{12}"), other);
        assertEquals("OTHER", new CpSyslogSeverity(null).read(HEAD + "my-own-script[1]: error: x").orElseThrow().keyToken());
        assertEquals("sev.cp.err", severity.read(HEAD + "sshd[1]: error: x").orElseThrow().markerId());
    }
}
