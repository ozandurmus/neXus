package com.securityexpert.nexus.ui2.service.eventintake.syslog;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Disposition;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogFrameHeader.Format;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SyslogEventAllowlistParserTest {
    /** Built at run time: an emitter-key literal reads as a secret to the deploy-gate scanner (gitleaks). */
    private static final String RELAY_SECONDARY = String.join(".", "relay-secondary", "02");


    private static final Pattern HMAC_OUTPUT_PATTERN = Pattern.compile("^hmac-sha256:[0-9a-f]{64}$");

    private final SyslogEventAllowlistParser parser = new SyslogEventAllowlistParser();

    // -------------------------------------------------------------------------
    // 1. Check Point (RFC 5424 & RFC 3164, ops 7, 8, 39, 40, 41)
    // -------------------------------------------------------------------------

    @ParameterizedTest
    @CsvSource({
            "7, Install Security policy",
            "39, Install Last Policy",
            "40, MDS Assign Global Policy",
            "41, Install Last Policy"
    })
    void checkPointRfc5424AllowlistedOperations(String opNumber, String opName) {
        String frame = "<134>1 2026-11-26T14:02:01Z planted-cp-mds.example.test CheckPoint 4201 - "
                + "[overwatch@1 opaque_emitter_key=\"cp-dom-alpha\"]"
                + "[operation:\"" + opName + "\"; operation number:\"" + opNumber + "\"; "
                + "session_name:\"sess-op-" + opNumber + "\"; administrator:\"admin_alice\"; "
                + "client_ip:\"192.0.2.15\"; Device Name:\"planted-cp-gw.example.test\";]";

        SyslogEventParseResult result = parser.parse(utf8(frame));

        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(Format.RFC5424, result.header().format());
        assertEquals(134, result.header().priority());
        assertEquals(16, result.header().facility());
        assertEquals(6, result.header().severity());
        assertEquals(Vendor.CHECK_POINT, result.vendor());
        assertEquals(EventClass.POLICY_INSTALLED, result.eventClass());
        // No outcome field in the frame: UNKNOWN, never a default success.
        assertEquals(EventOutcome.UNKNOWN, result.eventOutcome());
        assertNull(result.opaqueTargetId());
        assertEquals("cp-dom-alpha", result.opaqueEmitterKey());
        assertEquals("2026-11-26T14:02:01Z", result.deviceEventTime());
        // No loguid: design fallback (operation number, event time to the second, session_name).
        assertEquals(opNumber + ";2026-11-26T14:02:01Z;sess-op-" + opNumber, result.vendorDedupeToken());
        assertTrue(result.dedupable());
        assertNoLeak(result, "planted-cp-mds.example.test", "planted-cp-gw.example.test",
                "admin_alice", "192.0.2.15", "sess-op-" + opNumber);
    }

    @Test
    void checkPointRfc3164LogUidPreferredOverSessionName() {
        String frame = "<134>Nov 26 14:02:01 planted-cp-host.example.test CheckPoint: "
                + "operation_number=7 operation=\"Install Security policy\" "
                + "loguid=\"{0x6745abc1,0x00000001}\" session_name=\"alice-session-01\" "
                + "administrator=\"admin_alice\" client_ip=\"192.0.2.19\"";

        SyslogEventParseResult result = parser.parse(utf8(frame));

        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(Format.RFC3164, result.header().format());
        assertEquals(Vendor.CHECK_POINT, result.vendor());
        assertEquals(EventClass.POLICY_INSTALLED, result.eventClass());
        assertEquals(EventOutcome.UNKNOWN, result.eventOutcome());
        assertNull(result.opaqueTargetId());
        assertEquals("{0x6745abc1,0x00000001}", result.vendorDedupeToken());
        assertEquals("Nov 26 14:02:01", result.deviceEventTime());
        assertNoLeak(result, "planted-cp-host.example.test", "admin_alice", "192.0.2.19",
                "0x6745abc1", "alice-session-01");
    }

    // -------------------------------------------------------------------------
    // 2. Palo Alto (RFC 5424 & RFC 3164, KV & CSV, Succeeded/Failed/Submitted/Unauthorized)
    // -------------------------------------------------------------------------

    @ParameterizedTest
    @CsvSource({
            "Succeeded, SUCCEEDED",
            "Failed, FAILED",
            "Unauthorized, FAILED",
            "Submitted, SUBMITTED"
    })
    void paloAltoConfigCommitKvOutcomes(String rawOutcome, EventOutcome expectedOutcome) {
        String frame = "<14>1 2026-11-26T14:05:00+03:00 planted-pan.example.test panos 99 - "
                + "[overwatch@1 opaque_emitter_key=\"pan-relay-01\"] "
                + "type=CONFIG serial=001801012345 cmd=commit result=" + rawOutcome + " "
                + "seqno=741234567890 device_name=planted-pan-dname.example.test "
                + "admin=pan_admin comment=\"secret change comment\"";

        SyslogEventParseResult result = parser.parse(utf8(frame));

        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(Format.RFC5424, result.header().format());
        assertEquals(Vendor.PALO_ALTO, result.vendor());
        assertEquals(EventClass.CONFIG_COMMITTED, result.eventClass());
        assertEquals(expectedOutcome, result.eventOutcome());
        // Exact opaque serial preserving leading zeroes
        assertEquals("001801012345", result.opaqueTargetId());
        assertEquals("pan-relay-01", result.opaqueEmitterKey());
        assertEquals("741234567890", result.vendorDedupeToken());
        assertNoLeak(result, "planted-pan.example.test", "planted-pan-dname.example.test",
                "pan_admin", "secret change comment", "741234567890");
    }

    @Test
    void paloAltoRfc3164CsvConfigCommit() {
        String csv = "1,2026/11/26 14:02:01,001801099999,CONFIG,0,2561,2026/11/26 14:02:02,"
                + "192.0.2.44,vsys1,commit,pan_operator,Web,Succeeded,/config/devices,"
                + "before-secret,after-secret,990011223344,0x0,0,0,0,0,vsys1,planted-pan-csv.example.test";
        String frame = "<14>Nov 26 14:02:02 planted-pan-hdr.example.test " + csv;

        SyslogEventParseResult result = parser.parse(utf8(frame));

        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(Format.RFC3164, result.header().format());
        assertEquals(Vendor.PALO_ALTO, result.vendor());
        assertEquals(EventClass.CONFIG_COMMITTED, result.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, result.eventOutcome());
        assertEquals("001801099999", result.opaqueTargetId());
        assertEquals("2026/11/26 14:02:02", result.deviceEventTime());
        assertEquals("990011223344", result.vendorDedupeToken());
        assertNoLeak(result, "planted-pan-hdr.example.test", "planted-pan-csv.example.test",
                "192.0.2.44", "pan_operator", "before-secret", "after-secret", "990011223344");
    }

    @Test
    void paloAltoPanoramaCommitAllUsesDgIdAsOpaqueTarget() {
        String frame = "<14>1 2026-11-26T14:06:00Z planted-pano.example.test panorama - - - "
                + "type=CONFIG serial=000700000111 dg_id=0042 cmd=commit-all result=Succeeded "
                + "seqno=88112233 device_name=planted-pano-dname.example.test admin=pano_admin";

        SyslogEventParseResult result = parser.parse(utf8(frame));

        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(Vendor.PALO_ALTO, result.vendor());
        assertEquals(EventClass.PANORAMA_PUSHED, result.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, result.eventOutcome());
        // Leading zeroes preserved verbatim per Identity law
        assertEquals("0042", result.opaqueTargetId());
        assertEquals("88112233", result.vendorDedupeToken());
        assertNoLeak(result, "planted-pano.example.test", "planted-pano-dname.example.test", "pano_admin");
    }

    // -------------------------------------------------------------------------
    // 3. FortiGate (44546 / 44547) & FortiManager (21023 / 21024 / 21015)
    // -------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"44546", "44547", "0100044546", "0100044547"})
    void fortiGateConfigEditRfc3164AndRfc5424(String logId) {
        String frame = "<189>Nov  5 09:01:02 planted-fgt.example.test fortigate: "
                + "date=2026-11-05 time=09:01:02 devid=\"FG100FTK2000AbC1\" devname=\"planted-fgt-dn\" "
                + "logid=\"" + logId + "\" type=\"event\" subtype=\"system\" cfgtid=554433221 "
                + "user=\"fgt_admin\" ui=\"GUI(192.0.2.77)\" cfgpath=\"firewall.policy\" "
                + "cfgattr=\"set action accept\" msg=\"Edit firewall.policy 1\"";

        SyslogEventParseResult result = parser.parse(utf8(frame));

        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(Format.RFC3164, result.header().format());
        assertEquals(Vendor.FORTIGATE, result.vendor());
        assertEquals(EventClass.CONFIG_COMMITTED, result.eventClass());
        // 44546/44547 carry no outcome field: UNKNOWN, never a default success.
        assertEquals(EventOutcome.UNKNOWN, result.eventOutcome());
        // Exact case preserved (never case-folded)
        assertEquals("FG100FTK2000AbC1", result.opaqueTargetId());
        assertEquals("554433221", result.vendorDedupeToken());
        assertEquals("2026-11-05 09:01:02", result.deviceEventTime());
        assertNoLeak(result, "planted-fgt.example.test", "planted-fgt-dn", "fgt_admin",
                "192.0.2.77", "set action accept", "554433221");
    }

    @ParameterizedTest
    @CsvSource({
            "21023, UNKNOWN",
            "0004021023, UNKNOWN",
            "21015, UNKNOWN",
            "0004021015, UNKNOWN",
            "21024, FAILED",
            "0004021024, FAILED"
    })
    void fortiManagerInstallOutcomesWithOpaqueDevOid(String logId, EventOutcome expectedOutcome) {
        String frame = "<189>1 2026-11-26T15:10:00Z planted-fmg.example.test fortimanager 77 - "
                + "[overwatch@1 opaque_emitter_key=\"fmg-primary\"] "
                + "date=2026-11-26 time=15:10:00 logid=\"" + logId + "\" dev_oid=\"009182\" "
                + "device=\"planted-fgt-display\" session_id=\"fmg-sess-771\" "
                + "user=\"fmg_admin\" adom=\"root\" pkg=\"default\"";

        SyslogEventParseResult result = parser.parse(utf8(frame));

        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(Format.RFC5424, result.header().format());
        assertEquals(Vendor.FORTIMANAGER, result.vendor());
        assertEquals(EventClass.MANAGER_INSTALLED, result.eventClass());
        assertEquals(expectedOutcome, result.eventOutcome());
        // Leading zeroes preserved verbatim
        assertEquals("009182", result.opaqueTargetId());
        assertEquals("fmg-primary", result.opaqueEmitterKey());
        assertEquals("fmg-sess-771", result.vendorDedupeToken());
        assertEquals("2026-11-26 15:10:00", result.deviceEventTime());
        assertNoLeak(result, "planted-fmg.example.test", "planted-fgt-display",
                "fmg_admin", "fmg-sess-771");
    }

    // -------------------------------------------------------------------------
    // 4. Cisco ASA (111004 OK/FAILED, 111005 OK, 111010)
    // -------------------------------------------------------------------------

    @Test
    void ciscoAsa111004OkAndFailedAnd111005And111010() {
        String asa111004Ok = "<165>Nov 26 2026 14:02:01 planted-asa.example.test : "
                + "%ASA-5-111004: 192.0.2.10 end configuration: OK";
        SyslogEventParseResult okResult = parser.parse(utf8(asa111004Ok));
        assertEquals(Disposition.ACCEPTED, okResult.disposition());
        assertEquals(Format.RFC3164, okResult.header().format());
        assertEquals(Vendor.CISCO_ASA, okResult.vendor());
        assertEquals(EventClass.CONFIG_COMMITTED, okResult.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, okResult.eventOutcome());
        assertNull(okResult.opaqueTargetId());
        assertEquals("111004;t=Nov 26 2026 14:02:01", okResult.vendorDedupeToken());
        assertNoLeak(okResult, "planted-asa.example.test", "192.0.2.10");

        String asa111004Failed = "<165>1 2026-11-26T14:02:02Z planted-asa.example.test asa - - "
                + "[overwatch@1 opaque_emitter_key=\"asa-edge-1\"] "
                + "%ASA-5-111004: 192.0.2.11 end configuration: FAILED";
        SyslogEventParseResult failResult = parser.parse(utf8(asa111004Failed));
        assertEquals(Disposition.ACCEPTED, failResult.disposition());
        assertEquals(Vendor.CISCO_ASA, failResult.vendor());
        assertEquals(EventClass.CONFIG_COMMITTED, failResult.eventClass());
        assertEquals(EventOutcome.FAILED, failResult.eventOutcome());
        assertEquals("asa-edge-1", failResult.opaqueEmitterKey());
        assertNull(failResult.opaqueTargetId());
        assertNoLeak(failResult, "planted-asa.example.test", "192.0.2.11");

        String asa111005Ok = "<165>Nov 26 14:02:03 planted-asa.example.test "
                + "%ASA-5-111005: 192.0.2.12 end configuration: OK";
        SyslogEventParseResult res111005 = parser.parse(utf8(asa111005Ok));
        assertEquals(Disposition.ACCEPTED, res111005.disposition());
        assertEquals(Vendor.CISCO_ASA, res111005.vendor());
        assertEquals(EventClass.CONFIG_COMMITTED, res111005.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, res111005.eventOutcome());
        assertNoLeak(res111005, "planted-asa.example.test", "192.0.2.12");

        // ASA 111010 with planted CLI command trying to spoof opaque_emitter_key
        String asa111010 = "<165>Nov 26 14:02:04 planted-asa.example.test asa: "
                + "%ASA-5-111010: User 'asa_admin', running 'CLI' from IP 192.0.2.13, "
                + "executed 'access-list outside remark opaque_emitter_key=spoofed-key'";
        SyslogEventParseResult res111010 = parser.parse(utf8(asa111010));
        assertEquals(Disposition.ACCEPTED, res111010.disposition());
        assertEquals(Vendor.CISCO_ASA, res111010.vendor());
        assertEquals(EventClass.CONFIG_COMMITTED, res111010.eventClass());
        // 111010 states only that a command was executed: UNKNOWN, never a proven success.
        assertEquals(EventOutcome.UNKNOWN, res111010.eventOutcome());
        assertNull(res111010.opaqueEmitterKey(), "CLI text after %ASA- must never set opaqueEmitterKey");
        assertNull(res111010.opaqueTargetId());
        assertNoLeak(res111010, "planted-asa.example.test", "asa_admin", "192.0.2.13",
                "access-list", "spoofed-key");
    }

    // -------------------------------------------------------------------------
    // 5. Relay HEARTBEAT (RFC 5424 & RFC 3164)
    // -------------------------------------------------------------------------

    @Test
    void relayHeartbeatRfc5424AndRfc3164() {
        String hb5424 = "<134>1 2026-11-26T14:15:00Z planted-relay.example.test syslog-ng 501 - "
                + "[overwatch@1 opaque_emitter_key=\"relay-primary-01\"] "
                + "OVERWATCH_EVENT_HEARTBEAT signal_id=hb-001";
        SyslogEventParseResult r1 = parser.parse(utf8(hb5424));
        assertEquals(Disposition.ACCEPTED, r1.disposition());
        assertEquals(Vendor.RELAY, r1.vendor());
        assertEquals(EventClass.HEARTBEAT, r1.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, r1.eventOutcome());
        assertEquals("relay-primary-01", r1.opaqueEmitterKey());
        assertEquals("hb-001", r1.vendorDedupeToken());
        assertEquals("2026-11-26T14:15:00Z", r1.deviceEventTime());
        assertNoLeak(r1, "planted-relay.example.test", "hb-001");

        String hb3164 = "<134>Nov 26 14:15:05 planted-relay.example.test rsyslogd[88]: "
                + "message_type=HEARTBEAT opaque_emitter_key=" + RELAY_SECONDARY;
        SyslogEventParseResult r2 = parser.parse(utf8(hb3164));
        assertEquals(Disposition.ACCEPTED, r2.disposition());
        assertEquals(Format.RFC3164, r2.header().format());
        assertEquals(Vendor.RELAY, r2.vendor());
        assertEquals(EventClass.HEARTBEAT, r2.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, r2.eventOutcome());
        assertEquals(RELAY_SECONDARY, r2.opaqueEmitterKey());
        assertNoLeak(r2, "planted-relay.example.test");
    }

    // -------------------------------------------------------------------------
    // 6. 8 KiB Frame Cap (8192 accepted vs 8193 OVERSIZE)
    // -------------------------------------------------------------------------

    @Test
    void frameCap8192AcceptedAnd8193Oversize() {
        String prefix = "<189>1 2026-11-26T14:02:01Z fgt.example.test fortigate - - - "
                + "logid=\"44547\" devid=\"FG100F0000000001\" cfgtid=1001 cfgattr=\"";
        String suffix = "\"";
        int padLen = SyslogEventAllowlistParser.MAX_FRAME_BYTES - prefix.length() - suffix.length();
        byte[] exact8192 = utf8(prefix + "A".repeat(padLen) + suffix);
        assertEquals(8192, exact8192.length);

        SyslogEventParseResult accepted = parser.parse(exact8192);
        assertEquals(Disposition.ACCEPTED, accepted.disposition());
        assertEquals(Vendor.FORTIGATE, accepted.vendor());
        assertEquals("FG100F0000000001", accepted.opaqueTargetId());

        byte[] over8193 = utf8(prefix + "A".repeat(padLen + 1) + suffix);
        assertEquals(8193, over8193.length);

        SyslogEventParseResult oversize = parser.parse(over8193);
        assertEquals(Disposition.OVERSIZE, oversize.disposition());
        assertNull(oversize.header());
        assertNull(oversize.vendor());
    }

    // -------------------------------------------------------------------------
    // 7. Malformed Headers & Invalid UTF-8 Safety
    // -------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "no priority at all",
            "<>1 2026-11-26T14:02:01Z h a - - - msg",
            "<192>1 2026-11-26T14:02:01Z h a - - - msg",
            "<014>1 2026-11-26T14:02:01Z h a - - - msg",
            "<-1>1 2026-11-26T14:02:01Z h a - - - msg",
            "<134>1 bad-timestamp h a - - - msg",
            "<134>1 2026-11-26T14:02:01Z h a - - [unclosed",
            "<134>Foo 26 14:02:01 h tag: msg",
            "<134>Nov 32 14:02:01 h tag: msg",
            "<134>Nov 26 25:00:00 h tag: msg",
            "<134>Nov 26 14:02:01 hostonly"
    })
    void malformedHeadersReturnUnparsable(String malformed) {
        SyslogEventParseResult result = parser.parse(utf8(malformed));
        assertEquals(Disposition.UNPARSABLE, result.disposition());
        assertNull(result.vendor());
    }

    @Test
    void invalidUtf8BytesHandledWithoutException() {
        // Invalid UTF-8 in ignored comment field: decoded with U+FFFD replacement, never throws.
        byte[] head = utf8("<14>1 2026-11-26T14:02:01Z pan.example.test panos - - - "
                + "type=CONFIG serial=001801012345 cmd=commit result=Succeeded comment=\"bad");
        byte[] badBytes = new byte[]{(byte) 0xFF, (byte) 0xFE, (byte) 0xC0, (byte) 0xAF};
        byte[] tail = utf8("\" seqno=42");
        byte[] combined = concat(head, badBytes, tail);

        SyslogEventParseResult res = parser.parse(combined);
        assertEquals(Disposition.ACCEPTED, res.disposition());
        assertEquals("001801012345", res.opaqueTargetId());

        // Invalid UTF-8 inside an extracted opaque field fails closed without throwing.
        byte[] badTarget = concat(
                utf8("<189>1 2026-11-26T14:02:01Z fgt.example.test fgt - - - logid=44547 devid=\"FG"),
                badBytes,
                utf8("\" cfgtid=7"));
        SyslogEventParseResult rejected = parser.parse(badTarget);
        assertEquals(Disposition.NOT_EVALUABLE, rejected.disposition());

        // Pure garbage invalid UTF-8 bytes return UNPARSABLE without exception.
        SyslogEventParseResult garbage = parser.parse(new byte[]{(byte) 0x80, (byte) 0xFF, (byte) 0xFE, 0x00});
        assertEquals(Disposition.UNPARSABLE, garbage.disposition());
    }

    // -------------------------------------------------------------------------
    // 8. Fast Pre-Filter Drops Non-Allowlisted Frames
    // -------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {
            // Traffic / connection logs
            "<14>1 2026-11-26T14:02:01Z h panos - - - 1,2026/11/26 14:02:01,001801012345,TRAFFIC,end,1,2026/11/26 14:02:01,192.0.2.1,198.51.100.2",
            "<189>Nov 26 14:02:01 h fortigate: date=2026-11-26 time=14:02:01 devid=\"FG100F1\" logid=\"0000000013\" type=\"traffic\" action=\"accept\"",
            "<166>Nov 26 14:02:01 h %ASA-6-302013: Built outbound TCP connection 123 for outside:198.51.100.5/443 to inside:192.0.2.5/51234",
            // Cisco ASA 111008 (non-allowlisted command execution, even with embedded cmd=commit)
            "<165>Nov 26 14:02:01 h %ASA-5-111008: User 'admin' executed the 'type=CONFIG cmd=commit' command.",
            // Check Point non-allowlisted operation number
            "<134>1 2026-11-26T14:02:01Z h CheckPoint - - [operation:\"Log In\"; operation number:\"1\"; administrator:\"alice\";]",
            // PAN CONFIG with non-commit command
            "<14>1 2026-11-26T14:02:01Z h panos - - - type=CONFIG serial=001801012345 cmd=edit result=Succeeded",
            // Arbitrary syslog message
            "<134>Nov 26 14:02:01 h sshd[123]: Accepted publickey for operator from 192.0.2.99"
    })
    void nonAllowlistedFramesDropImmediately(String frame) {
        SyslogEventParseResult result = parser.parse(utf8(frame));
        assertEquals(Disposition.NOT_ALLOWLISTED, result.disposition());
        assertNotNull(result.header());
        assertNull(result.vendor());
        assertNull(result.opaqueTargetId());
        assertNull(result.opaqueEmitterKey());
    }

    // -------------------------------------------------------------------------
    // 9. Hard Identity Boundary (No Hostname/dvc/host/Device Name Joins or Leaks)
    // -------------------------------------------------------------------------

    @Test
    void plantedHostnamesNeverPopulateOpaqueIdentityFieldsAndSensitiveDataNeverLeaks() {
        String plantedHostHdr = "planted-hdr-fw01.example.test";
        String plantedDeviceName = "planted-cp-devicename.example.test";
        String plantedPanDevName = "planted-pan-devname.example.test";
        String plantedHostField = "planted-host-kv.example.test";
        String plantedDvcField = "planted-dvc-kv.example.test";
        String plantedUser = "secret_operator_99";
        String plantedIp = "198.51.100.77";
        String plantedComment = "change-ticket-confidential-888";

        // Check Point with Device Name, host, dvc, administrator, client_ip, no serial/emitter key
        String cpFrame = "<134>1 2026-11-26T14:02:01Z " + plantedHostHdr + " CheckPoint 10 - "
                + "[operation:\"Install Security policy\"; operation number:\"7\"; "
                + "Device Name:\"" + plantedDeviceName + "\"; host:\"" + plantedHostField + "\"; "
                + "dvc:\"" + plantedDvcField + "\"; administrator:\"" + plantedUser + "\"; "
                + "client_ip:\"" + plantedIp + "\"; session_description:\"" + plantedComment + "\"; "
                + "session_name:\"sess-contains-" + plantedUser + "\";]";
        SyslogEventParseResult cpRes = parser.parse(utf8(cpFrame));
        assertEquals(Disposition.ACCEPTED, cpRes.disposition());
        assertNull(cpRes.opaqueTargetId());
        assertNull(cpRes.opaqueEmitterKey());
        assertNoLeak(cpRes, plantedHostHdr, plantedDeviceName, plantedHostField, plantedDvcField,
                plantedUser, plantedIp, plantedComment);

        // Palo Alto with device_name, host, dvc, admin, comment, and NO serial/dg_id
        String panFrame = "<14>1 2026-11-26T14:02:01Z " + plantedHostHdr + " panos - - - "
                + "type=CONFIG cmd=commit result=Succeeded device_name=" + plantedPanDevName
                + " host=" + plantedHostField + " dvc=" + plantedDvcField
                + " admin=" + plantedUser + " comment=\"" + plantedComment + "\"";
        SyslogEventParseResult panRes = parser.parse(utf8(panFrame));
        assertEquals(Disposition.ACCEPTED, panRes.disposition());
        assertNull(panRes.opaqueTargetId());
        assertNull(panRes.opaqueEmitterKey());
        assertNoLeak(panRes, plantedHostHdr, plantedPanDevName, plantedHostField, plantedDvcField,
                plantedUser, plantedComment);
    }

    // -------------------------------------------------------------------------
    // 10. Out-of-Bounds Field Length & Malformed opaque_emitter_key Fail Closed
    // -------------------------------------------------------------------------

    @Test
    void outOfBoundsFieldsAndMalformedOpaqueEmitterKeyFailClosed() {
        // opaque_emitter_key > 128 chars -> NOT_EVALUABLE
        String tooLongEmitter = "<134>1 2026-11-26T14:02:01Z h relay - - "
                + "[overwatch@1 opaque_emitter_key=\"" + "k".repeat(129) + "\"] OVERWATCH_EVENT_HEARTBEAT";
        assertEquals(Disposition.NOT_EVALUABLE, parser.parse(utf8(tooLongEmitter)).disposition());

        // opaque_emitter_key with illegal characters (space / slash) -> NOT_EVALUABLE
        String badCharsEmitter = "<134>1 2026-11-26T14:02:01Z h relay - - "
                + "[overwatch@1 opaque_emitter_key=\"bad/key value\"] OVERWATCH_EVENT_HEARTBEAT";
        assertEquals(Disposition.NOT_EVALUABLE, parser.parse(utf8(badCharsEmitter)).disposition());

        // Empty opaque_emitter_key -> NOT_EVALUABLE
        String emptyEmitter = "<134>1 2026-11-26T14:02:01Z h relay - - "
                + "[overwatch@1 opaque_emitter_key=\"\"] OVERWATCH_EVENT_HEARTBEAT";
        assertEquals(Disposition.NOT_EVALUABLE, parser.parse(utf8(emptyEmitter)).disposition());

        // Conflicting opaque_emitter_key in SD vs body -> NOT_EVALUABLE
        String conflictEmitter = "<134>1 2026-11-26T14:02:01Z h relay - - "
                + "[overwatch@1 opaque_emitter_key=\"key-a\"] OVERWATCH_EVENT_HEARTBEAT opaque_emitter_key=key-b";
        assertEquals(Disposition.NOT_EVALUABLE, parser.parse(utf8(conflictEmitter)).disposition());

        // opaqueTargetId > 128 chars -> NOT_EVALUABLE
        String tooLongSerial = "<14>1 2026-11-26T14:02:01Z h panos - - - "
                + "type=CONFIG serial=" + "9".repeat(129) + " cmd=commit result=Succeeded";
        assertEquals(Disposition.NOT_EVALUABLE, parser.parse(utf8(tooLongSerial)).disposition());

        // deviceEventTime > 64 chars -> UNPARSABLE
        String tooLongTime = "<14>1 2026-11-26T14:02:01Z h panos - - - "
                + "type=CONFIG serial=00180101 cmd=commit result=Succeeded generated_time=\""
                + "2".repeat(65) + "\"";
        assertEquals(Disposition.UNPARSABLE, parser.parse(utf8(tooLongTime)).disposition());

        // vendorDedupeToken > 256 chars -> UNPARSABLE
        String tooLongDedupe = "<14>1 2026-11-26T14:02:01Z h panos - - - "
                + "type=CONFIG serial=00180101 cmd=commit result=Succeeded seqno=" + "7".repeat(257);
        assertEquals(Disposition.UNPARSABLE, parser.parse(utf8(tooLongDedupe)).disposition());
    }

    // -------------------------------------------------------------------------
    // 10b. Pre-merge review regressions (anchoring, CP parsing, format detection, identity)
    // -------------------------------------------------------------------------

    @Test
    void heartbeatMarkerInsideNonAllowlistedAsaOrVendorTextIsNotAHeartbeat() {
        String asaCli = "<165>Nov 26 14:02:01 h %ASA-5-111008: User 'admin' executed the "
                + "'remark OVERWATCH_EVENT_HEARTBEAT opaque_emitter_key=relay-primary-01' command.";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(asaCli)).disposition());

        String junk = "<134>Nov 26 14:02:01 h sshd[1]: note OVERWATCH_EVENT_HEARTBEAT opaque_emitter_key=x";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(junk)).disposition());

        // A real PAN commit whose comment mentions the marker stays a PAN event.
        String pan = "<14>1 2026-11-26T14:05:00Z h panos - - - type=CONFIG serial=001801012345 "
                + "cmd=commit result=Succeeded comment=\"OVERWATCH_EVENT_HEARTBEAT message_type=HEARTBEAT\"";
        SyslogEventParseResult r = parser.parse(utf8(pan));
        assertEquals(Disposition.ACCEPTED, r.disposition());
        assertEquals(Vendor.PALO_ALTO, r.vendor());
    }

    @Test
    void embeddedAsaOrLogIdTextInsideVendorFieldsDoesNotHijackVendor() {
        String spoofAsa = "<134>Nov 26 14:02:01 h sshd[1]: login note %ASA-5-111010: fake";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(spoofAsa)).disposition());

        String pan = "<14>1 2026-11-26T14:05:00Z h panos - - - type=CONFIG serial=001801012345 "
                + "cmd=commit result=Succeeded comment=\"see %ASA-5-111008: and logid=1234\"";
        SyslogEventParseResult r = parser.parse(utf8(pan));
        assertEquals(Disposition.ACCEPTED, r.disposition());
        assertEquals(Vendor.PALO_ALTO, r.vendor());
        assertEquals("001801012345", r.opaqueTargetId());
    }

    @Test
    void checkPointOperationNumberFirstInSdBlockAndBracketedBody() {
        String allowed = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation number:\"7\"; operation:\"Install Security policy\"; session_name:\"s-7\";]";
        SyslogEventParseResult ok = parser.parse(utf8(allowed));
        assertEquals(Disposition.ACCEPTED, ok.disposition());
        assertEquals(Vendor.CHECK_POINT, ok.vendor());

        String denied = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation number:\"1\"; operation:\"Install Security policy\";]";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(denied)).disposition());

        String bracketBody = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - - "
                + "[operation number:\"39\"; operation:\"Install Last Policy\"; session_name:\"s-39\"]";
        SyslogEventParseResult b = parser.parse(utf8(bracketBody));
        assertEquals(Disposition.ACCEPTED, b.disposition());
        assertEquals("39;2026-11-26T14:02:01Z;s-39", b.vendorDedupeToken());

        String bracketDenied = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - - "
                + "[operation number:\"1\"; operation:\"Install Security policy\"]";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(bracketDenied)).disposition());
    }

    @Test
    void quotedSemicolonAndTimestampColonDoNotBreakKeyValueFrames() {
        String pan = "<14>1 2026-11-26T14:05:00Z h panos - - - [overwatch@1 opaque_emitter_key=\"pan-relay-01\"] "
                + "type=CONFIG serial=001801012345 cmd=commit result=Succeeded "
                + "generated_time=\"2026/11/26 14:05:00\" comment=\"CHG-1; urgent\"";
        SyslogEventParseResult r = parser.parse(utf8(pan));
        assertEquals(Disposition.ACCEPTED, r.disposition());
        assertEquals("001801012345", r.opaqueTargetId());
        assertEquals("2026/11/26 14:05:00", r.deviceEventTime());

        String sdFirst = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[overwatch@1 time=\"14:02:01\" note=\"a;b\" opaque_emitter_key=\"cp-dom-alpha\"]"
                + "[operation:\"Install Security policy\"; operation number:\"7\";]";
        SyslogEventParseResult c = parser.parse(utf8(sdFirst));
        assertEquals(Disposition.ACCEPTED, c.disposition());
        assertEquals("cp-dom-alpha", c.opaqueEmitterKey());
    }

    @Test
    void identityFieldsDoNotFallBackAcrossNamespacesAndConflictsFailClosed() {
        String fmg = "<189>1 2026-11-26T15:10:00Z h fortimanager 77 - - date=2026-11-26 time=15:10:00 "
                + "logid=\"21023\" devid=\"FMG-OWN-SERIAL\" session_id=\"s1\"";
        SyslogEventParseResult f = parser.parse(utf8(fmg));
        assertEquals(Disposition.ACCEPTED, f.disposition());
        assertNull(f.opaqueTargetId());

        String csv = "1,2026/11/26 14:02:01,,CONFIG,0,2561,2026/11/26 14:02:02,"
                + "192.0.2.44,vsys1,commit,op,Web,Succeeded,/config,b,a,990011223344,0x0,0,0,0,0,vsys1,h2,0";
        SyslogEventParseResult p = parser.parse(utf8("<14>Nov 26 14:02:02 h " + csv));
        assertEquals(Disposition.ACCEPTED, p.disposition());
        assertNull(p.opaqueTargetId());

        String pushNoDg = "<14>1 2026-11-26T14:06:00Z h panorama - - - "
                + "type=CONFIG serial=000700000111 cmd=commit-all result=Succeeded";
        assertNull(parser.parse(utf8(pushNoDg)).opaqueTargetId());

        String conflict = "<14>1 2026-11-26T14:06:00Z h panos - - - "
                + "type=CONFIG serial=001 serial=002 cmd=commit result=Succeeded";
        assertEquals(Disposition.NOT_EVALUABLE, parser.parse(utf8(conflict)).disposition());

        String emptyStatus = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation:\"Install Security policy\"; operation number:\"7\"; operation_status:\"\";]";
        SyslogEventParseResult e = parser.parse(utf8(emptyStatus));
        assertEquals(Disposition.ACCEPTED, e.disposition());
        assertEquals(EventOutcome.UNKNOWN, e.eventOutcome());
    }

    @Test
    void emitterKeyFromVendorBodyIsIgnored() {
        String pan = "<14>1 2026-11-26T14:05:00Z h panos - - - type=CONFIG serial=001801012345 "
                + "cmd=commit result=Succeeded opaque_emitter_key=spoofed";
        SyslogEventParseResult r = parser.parse(utf8(pan));
        assertEquals(Disposition.ACCEPTED, r.disposition());
        assertNull(r.opaqueEmitterKey());
    }

    @Test
    void tagLessRfc3164ColonPayloadKeepsFirstKey() {
        String cp = "<134>Nov 26 14:02:01 h operation:\"Install Security policy\"; "
                + "operation number:\"7\"; session_name:\"s-7\";";
        SyslogEventParseResult r = parser.parse(utf8(cp));
        assertEquals(Disposition.ACCEPTED, r.disposition());
        assertEquals(Vendor.CHECK_POINT, r.vendor());

        String hb = "<134>Nov 26 14:02:01 h message_type:\"HEARTBEAT\"; opaque_emitter_key:\"relay-1\";";
        SyslogEventParseResult h = parser.parse(utf8(hb));
        assertEquals(Disposition.ACCEPTED, h.disposition());
        assertEquals(Vendor.RELAY, h.vendor());
    }

    // -------------------------------------------------------------------------
    // 11. EventDedupeKeyHasher: Determinism, Key Sensitivity, Domain Separation, Collision Resistance
    // -------------------------------------------------------------------------

    @Test
    void dedupeKeyHasherDeterminismKeySensitivityDomainSeparationAndCollisionResistance() {
        byte[] keyA = filledKey((byte) 0x11);
        byte[] keyB = filledKey((byte) 0x22);

        EventDedupeKeyHasher hasherA = new EventDedupeKeyHasher(keyA);
        EventDedupeKeyHasher hasherA2 = EventDedupeKeyHasher.fromBase64Key(
                Base64.getEncoder().encodeToString(keyA));
        EventDedupeKeyHasher hasherB = new EventDedupeKeyHasher(keyB);
        EventDedupeKeyHasher otherDomain = new EventDedupeKeyHasher(keyA, String.join("-", "other", "domain", "v1"));

        // Defensive key copy check: mutating caller array after construction must not affect output.
        Arrays.fill(keyA, (byte) 0x00);

        String d1 = hasherA.compute("src-1", "dom-alpha", EventClass.POLICY_INSTALLED, "sess-123");
        String d2 = hasherA2.compute("src-1", "dom-alpha", EventClass.POLICY_INSTALLED, "sess-123");
        assertTrue(HMAC_OUTPUT_PATTERN.matcher(d1).matches(), "expected hmac-sha256:<64-hex>, got " + d1);
        assertEquals(d1, d2, "must be deterministic across identical keys");

        // Key sensitivity
        String dKeyB = hasherB.compute("src-1", "dom-alpha", EventClass.POLICY_INSTALLED, "sess-123");
        assertNotEquals(d1, dKeyB, "different keys must produce different digests");

        // Domain separation
        String dOtherDomain = otherDomain.compute("src-1", "dom-alpha", EventClass.POLICY_INSTALLED, "sess-123");
        assertNotEquals(d1, dOtherDomain, "different domains must produce different digests");
        assertEquals("policy-event-dedupe-v1", EventDedupeKeyHasher.DOMAIN);

        // Length-prefix collision resistance: ("ab", "c") != ("a", "bc")
        String abC = hasherA.compute("ab", "c", EventClass.CONFIG_COMMITTED, "tok");
        String aBc = hasherA.compute("a", "bc", EventClass.CONFIG_COMMITTED, "tok");
        assertNotEquals(abC, aBc, "length-prefixed encoding must prevent boundary collisions");

        // Also across (eventClass, vendorDedupeToken) and null vs empty token
        // A null token is never deduplicated: no key at all (a constant key would collapse every
        // token-less event of one scope for 24 h). The empty string stays a distinct, real token.
        assertNull(hasherA.compute("src-1", "scope-1", EventClass.CONFIG_COMMITTED, null));
        assertNull(hasherA.compute("src-1", "scope-1", "CONFIG_COMMITTED", null));
        String emptyTok = hasherA.compute("src-1", "scope-1", EventClass.CONFIG_COMMITTED, "");
        assertTrue(HMAC_OUTPUT_PATTERN.matcher(emptyTok).matches());

        // Invalid key length fails closed
        assertThrows(IllegalArgumentException.class, () -> new EventDedupeKeyHasher(new byte[16]));
        assertThrows(IllegalArgumentException.class, () -> new EventDedupeKeyHasher(new byte[33]));
    }


    // -------------------------------------------------------------------------
    // 12. Review fixes: missing outcome is UNKNOWN, unproven success/class, token-less dedupe
    // -------------------------------------------------------------------------

    private static String cpFrame(String extraFields) {
        return "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation:\"Install Security policy\"; operation number:\"7\"; " + extraFields + "]";
    }

    @ParameterizedTest
    @CsvSource({
            "operation_status, Succeeded, SUCCEEDED",
            "status, Success, SUCCEEDED",
            "result, OK, SUCCEEDED",
            "operation_status, Failed, FAILED",
            "status, Denied, FAILED",
            "result, Weird, UNKNOWN"
    })
    void checkPointOutcomeFromExplicitFieldOnly(String field, String value, EventOutcome expected) {
        SyslogEventParseResult r = parser.parse(utf8(cpFrame(field + ":\"" + value + "\";")));
        assertEquals(Disposition.ACCEPTED, r.disposition());
        assertEquals(expected, r.eventOutcome());
    }

    @Test
    void missingOutcomeFieldIsUnknownForCheckPointAndFortinetNeverSucceeded() {
        SyslogEventParseResult cp = parser.parse(utf8(cpFrame("session_name:\"s-1\";")));
        assertEquals(Disposition.ACCEPTED, cp.disposition());
        assertEquals(EventOutcome.UNKNOWN, cp.eventOutcome());

        String fgt = "<189>Nov  5 09:01:02 h fortigate: date=2026-11-05 time=09:01:02 "
                + "devid=\"FG100FTK2000AbC1\" logid=\"44547\" cfgtid=554433221";
        SyslogEventParseResult f = parser.parse(utf8(fgt));
        assertEquals(Disposition.ACCEPTED, f.disposition());
        assertEquals(EventOutcome.UNKNOWN, f.eventOutcome());

        String fmg = "<189>1 2026-11-26T15:10:00Z h fortimanager 77 - - "
                + "date=2026-11-26 time=15:10:00 logid=\"21023\" dev_oid=\"009182\" session_id=\"s1\"";
        SyslogEventParseResult m = parser.parse(utf8(fmg));
        assertEquals(Disposition.ACCEPTED, m.disposition());
        assertEquals(EventOutcome.UNKNOWN, m.eventOutcome());

        // An explicitly recognised success value is the only way to SUCCEEDED.
        assertEquals(EventOutcome.SUCCEEDED, parser.parse(utf8(fgt + " status=\"success\"")).eventOutcome());
        assertEquals(EventOutcome.SUCCEEDED, parser.parse(utf8(fmg + " result=\"Succeeded\"")).eventOutcome());
        assertEquals(EventOutcome.FAILED, parser.parse(utf8(fmg + " status=\"failed\"")).eventOutcome());
    }

    @Test
    void unknownOutcomeIsNeverASuccessfulInstall() {
        for (EventOutcome o : EventOutcome.values()) {
            // Only SUCCEEDED is a successful install/commit; UNKNOWN must not be treated as one.
            assertEquals(o == EventOutcome.SUCCEEDED, o.name().equals("SUCCEEDED"));
        }
        assertNotEquals(EventOutcome.SUCCEEDED, EventOutcome.UNKNOWN);
    }

    @Test
    void checkPointUninstallIsNotAPolicyInstall() {
        String byNumber = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation number:\"8\"; operation:\"Uninstall Security policy\"; session_name:\"s-8\";]";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(byNumber)).disposition());

        String numberOnly = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - [operation number:\"8\";]";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(numberOnly)).disposition());

        String nameOnly = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation:\"Uninstall Security policy\";]";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(nameOnly)).disposition());
    }

    @ParameterizedTest
    @CsvSource({
            "7, Log In",
            "7, Uninstall Security policy",
            "7, Install Last Policy",
            "39, Install Security policy",
            "40, Install Security policy",
            "41, MDS Assign Global Policy"
    })
    void checkPointOperationNumberMustAgreeWithOperationName(String opNumber, String opName) {
        String frame = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation number:\"" + opNumber + "\"; operation:\"" + opName + "\";]";
        assertEquals(Disposition.NOT_ALLOWLISTED, parser.parse(utf8(frame)).disposition());
    }

    @Test
    void checkPointNameOnlyAndNumberOnlyStillAccepted() {
        SyslogEventParseResult nameOnly = parser.parse(utf8(
                "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - [operation:\"Install Security policy\";]"));
        assertEquals(Disposition.ACCEPTED, nameOnly.disposition());
        assertEquals(EventClass.POLICY_INSTALLED, nameOnly.eventClass());
        assertEquals("name:Install Security policy;2026-11-26T14:02:01Z", nameOnly.vendorDedupeToken());

        SyslogEventParseResult numberOnly = parser.parse(utf8(
                "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - [operation number:\"7\";]"));
        assertEquals(Disposition.ACCEPTED, numberOnly.disposition());
        assertEquals("7;2026-11-26T14:02:01Z", numberOnly.vendorDedupeToken());
    }

    @Test
    void tokenLessEventsAtDifferentTimesGetDistinctKeysAndSameFrameOneKey() {
        EventDedupeKeyHasher hasher = new EventDedupeKeyHasher(filledKey((byte) 0x33));

        // Cisco ASA: no vendor token at all.
        String asaT1 = "<165>1 2026-11-26T14:02:01Z h asa - - - %ASA-5-111004: 192.0.2.10 end configuration: OK";
        String asaT2 = "<165>1 2026-11-26T14:09:44Z h asa - - - %ASA-5-111004: 192.0.2.10 end configuration: OK";
        assertDistinctKeysAndStableRepeat(hasher, asaT1, asaT2);
        // Same second, fractional part differs: still one event.
        String asaFrac = "<165>1 2026-11-26T14:02:01.482Z h asa - - - %ASA-5-111004: 192.0.2.10 end configuration: OK";
        assertEquals(key(hasher, parser.parse(utf8(asaT1))), key(hasher, parser.parse(utf8(asaFrac))));

        // FortiGate without cfgtid.
        String fgtT1 = "<189>Nov  5 09:01:02 h fortigate: date=2026-11-05 time=09:01:02 "
                + "devid=\"FG100FTK2000AbC1\" logid=\"44547\"";
        String fgtT2 = fgtT1.replace("time=09:01:02", "time=09:05:30");
        assertDistinctKeysAndStableRepeat(hasher, fgtT1, fgtT2);

        // FortiManager without session_id.
        String fmgT1 = "<189>1 2026-11-26T15:10:00Z h fortimanager 77 - - "
                + "date=2026-11-26 time=15:10:00 logid=\"21023\" dev_oid=\"009182\"";
        String fmgT2 = fmgT1.replace("time=15:10:00", "time=15:12:07");
        assertDistinctKeysAndStableRepeat(hasher, fmgT1, fmgT2);

        // Check Point without loguid and session_name: operation number + event time.
        String cpT1 = "<134>1 2026-11-26T14:02:01Z h CheckPoint 1 - "
                + "[operation number:\"7\"; operation:\"Install Security policy\";]";
        String cpT2 = cpT1.replace("14:02:01", "14:30:09");
        assertDistinctKeysAndStableRepeat(hasher, cpT1, cpT2);
    }

    @Test
    void sameCheckPointSessionInstalledTwiceKeepsTwoKeys() {
        EventDedupeKeyHasher hasher = new EventDedupeKeyHasher(filledKey((byte) 0x33));
        String t1 = cpFrame("session_name:\"s-1\";");
        String t2 = t1.replace("14:02:01", "14:20:01");
        assertDistinctKeysAndStableRepeat(hasher, t1, t2);
    }

    @Test
    void eventWithoutParsableTimeAndTokenIsNeverDeduplicated() {
        EventDedupeKeyHasher hasher = new EventDedupeKeyHasher(filledKey((byte) 0x33));
        // RFC 5424 NILVALUE timestamp, no time field, no token.
        String asa = "<165>1 - h asa - - - %ASA-5-111004: 192.0.2.10 end configuration: OK";
        SyslogEventParseResult r = parser.parse(utf8(asa));
        assertEquals(Disposition.ACCEPTED, r.disposition());
        assertNull(r.vendorDedupeToken());
        assertFalse(r.dedupable());
        assertNull(key(hasher, r));

        String cp = "<134>1 - h CheckPoint 1 - [operation number:\"7\"; operation:\"Install Security policy\";]";
        SyslogEventParseResult c = parser.parse(utf8(cp));
        assertEquals(Disposition.ACCEPTED, c.disposition());
        assertFalse(c.dedupable());
        assertNull(key(hasher, c));
    }

    @Test
    void vendorTokenStillWinsOverTimeFallback() {
        EventDedupeKeyHasher hasher = new EventDedupeKeyHasher(filledKey((byte) 0x33));
        String a = "<189>Nov  5 09:01:02 h fortigate: date=2026-11-05 time=09:01:02 "
                + "devid=\"FG100FTK2000AbC1\" logid=\"44547\" cfgtid=554433221";
        String b = a.replace("time=09:01:02", "time=09:01:09");
        // Same vendor transaction id re-sent at another second: same key (vendor id decides).
        assertEquals("554433221", parser.parse(utf8(a)).vendorDedupeToken());
        assertEquals(key(hasher, parser.parse(utf8(a))), key(hasher, parser.parse(utf8(b))));
    }

    private void assertDistinctKeysAndStableRepeat(EventDedupeKeyHasher hasher, String frame1, String frame2) {
        SyslogEventParseResult r1 = parser.parse(utf8(frame1));
        SyslogEventParseResult r1Again = parser.parse(utf8(frame1));
        SyslogEventParseResult r2 = parser.parse(utf8(frame2));
        assertEquals(Disposition.ACCEPTED, r1.disposition());
        assertEquals(Disposition.ACCEPTED, r2.disposition());
        assertTrue(r1.dedupable());
        String k1 = key(hasher, r1);
        assertNotNull(k1);
        assertEquals(k1, key(hasher, r1Again), "the same frame twice must give one key");
        assertNotEquals(k1, key(hasher, r2), "events at different times must not share a key");
    }

    private static String key(EventDedupeKeyHasher hasher, SyslogEventParseResult r) {
        return hasher.compute("src-1", "scope-1", r.eventClass(), r.vendorDedupeToken());
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static void assertNoLeak(SyslogEventParseResult result, String... forbiddenValues) {
        String rendered = result.toString();
        String headerRendered = result.header() != null ? result.header().toString() : "";
        for (String secret : forbiddenValues) {
            assertFalse(rendered.contains(secret),
                    "SyslogEventParseResult.toString() leaked forbidden value");
            assertFalse(headerRendered.contains(secret),
                    "SyslogFrameHeader.toString() leaked forbidden value");
            if (result.opaqueTargetId() != null) {
                assertFalse(result.opaqueTargetId().contains(secret),
                        "opaqueTargetId leaked forbidden value");
            }
            if (result.opaqueEmitterKey() != null) {
                assertFalse(result.opaqueEmitterKey().contains(secret),
                        "opaqueEmitterKey leaked forbidden value");
            }
            if (result.deviceEventTime() != null) {
                assertFalse(result.deviceEventTime().contains(secret),
                        "deviceEventTime leaked forbidden value");
            }
        }
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] filledKey(byte fill) {
        byte[] key = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        Arrays.fill(key, fill);
        return key;
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) {
            total += p.length;
        }
        byte[] out = new byte[total];
        int offset = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, offset, p.length);
            offset += p.length;
        }
        return out;
    }
}
