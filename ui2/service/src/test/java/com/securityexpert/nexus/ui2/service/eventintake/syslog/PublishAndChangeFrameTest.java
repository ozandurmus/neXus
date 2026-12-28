package com.securityexpert.nexus.ui2.service.eventintake.syslog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.ChangeObjectType;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.ChangeOperation;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Disposition;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;

/**
 * The publish and change frames of a Check Point session, in the shape a real server sends them (RFC 5424 header, {@code key:"value"}
 * pairs), with made-up names, uids and documentation addresses only
 * ({@code PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md}).
 */
class PublishAndChangeFrameTest {

    private static final String SESSION = "0a1b2c3d-1111-2222-3333-444455556666";
    private static final String OBJECT = "{9f8e7d6c-AAAA-bbbb-CCCC-0123456789AB}";
    private static final String LOG_UID = "{0x6745abc1,0x1,0x200000c0,0x3}";
    private static final String HEADER = "<134>1 2026-12-28T10:00:02Z cp-mgmt.example.test CheckPoint 4201 - ";

    private final SyslogEventAllowlistParser parser = new SyslogEventAllowlistParser();

    private SyslogEventParseResult parse(String pairs) {
        return parser.parse((HEADER + "[" + pairs + "]").getBytes(StandardCharsets.UTF_8));
    }

    private static final String COMMON = "action:\"Accept\"; flags:\"150784\"; ifdir:\"inbound\"; loguid:\"" + LOG_UID + "\"; "
            + "origin:\"192.0.2.10\"; originsicname:\"CN=synthetic\"; sequencenum:\"1\"; time:\"1798452000\"; version:\"5\"; "
            + "administrator:\"synthetic-admin\"; client_ip:\"192.0.2.55\"; ";

    private static String modifyRule(String objectType, String uid) {
        return COMMON + "advanced_changes:\"\"; domain_name:\"synthetic-domain\"; fieldschanges:\"enabled: synthetic-field-change\"; "
                + "logic_changes:\"synthetic-logic\"; objecttype:\"" + objectType + "\"; operation:\"Modify Rule\"; "
                + "product:\"SmartConsole\"; sendtotrackerasadvancedauditlog:\"0\"; session_name:\"synthetic-session\"; "
                + "session_uid:\"" + SESSION + "\"; subject:\"Object Manipulation\"; uid:\"" + uid + "\"";
    }

    private static final String PUBLISH = COMMON + "fieldschanges:\"\"; operation:\"Publish\"; product:\"SmartConsole\"; "
            + "sendtotrackerasadvancedauditlog:\"0\"; session_name:\"synthetic-session\"; session_uid:\"" + SESSION + "\"; "
            + "subject:\"Revision Control\"";

    @Test
    void theModifyRuleFrameKeepsOnlyTheClosedWordsTheUidsTheLogUidAndTheTime() {
        SyslogEventParseResult result = parse(modifyRule("Access Control Rule", OBJECT));
        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(EventClass.POLICY_CHANGE, result.eventClass());
        assertEquals(EventOutcome.UNKNOWN, result.eventOutcome());
        assertEquals(new SyslogEventParseResult.SessionFields(SESSION, OBJECT, ChangeOperation.MODIFY_RULE,
                ChangeObjectType.ACCESS_CONTROL_RULE), result.session());
        assertNull(result.opaqueTargetId());
        assertNull(result.opaqueEmitterKey());
        assertEquals(LOG_UID, result.vendorDedupeToken());
        assertEquals(Instant.ofEpochSecond(1_798_452_000L), SyslogEventAllowlistParser.eventInstant(result.deviceEventTime()));
        assertNothingElseKept(result);
    }

    @Test
    void thePublishFrameIsPublishedWithAnUnknownOutcome() {
        SyslogEventParseResult result = parse(PUBLISH);
        assertEquals(Disposition.ACCEPTED, result.disposition());
        assertEquals(EventClass.POLICY_PUBLISHED, result.eventClass());
        assertEquals(EventOutcome.UNKNOWN, result.eventOutcome(), "no status is normal and is never read as success");
        assertEquals(new SyslogEventParseResult.SessionFields(SESSION, null, null, null), result.session());
        assertEquals(LOG_UID, result.vendorDedupeToken());
        assertNothingElseKept(result);
        assertEquals(EventOutcome.UNKNOWN, parse(PUBLISH + "; status:\"Succeeded\"").eventOutcome());
    }

    @Test
    void publishNeedsBothItsOperationAndItsSubject() {
        assertEquals(Disposition.NOT_ALLOWLISTED,
                parse("operation:\"Publish\"; subject:\"Something Else\"; session_uid:\"" + SESSION + "\"").disposition());
        assertEquals(Disposition.NOT_ALLOWLISTED, parse("operation:\"Publish\"; session_uid:\"" + SESSION + "\"").disposition());
        assertEquals(Disposition.NOT_ALLOWLISTED,
                parse("operation:\"publish\"; subject:\"Revision Control\"; session_uid:\"" + SESSION + "\"").disposition());
        assertEquals(Disposition.NOT_ALLOWLISTED,
                parse("operation:\"Discard\"; subject:\"Revision Control\"; session_uid:\"" + SESSION + "\"").disposition());
    }

    @Test
    void quotedTextSelectsNothingAndTwoDifferentValuesFailClosed() {
        String quoted = "comment:\"operation:\\\"Publish\\\"; subject:\\\"Revision Control\\\"; uid:\\\"x\\\"\"";
        assertEquals(Disposition.NOT_ALLOWLISTED, parse(quoted + "; session_uid:\"" + SESSION + "\"").disposition());
        assertEquals(Disposition.NOT_ALLOWLISTED, parse(
                "operation:\"Log In\"; comment:\"; operation:\\\"Publish\\\"; subject:\\\"Revision Control\\\"\"").disposition());
        SyslogEventParseResult change = parse("fieldschanges:\"; uid: planted-uid; session_uid: planted-session\"; "
                + modifyRule("Access Control Rule", OBJECT));
        assertEquals(OBJECT, change.session().objectUid());
        assertEquals(SESSION, change.session().sessionUid());

        for (String second : new String[] {"uid:\"other-uid\"", "session_uid:\"other-session\"", "subject:\"Revision Control\"",
                "operation:\"Add Rule\"", "objecttype:\"Host\"", "loguid:\"{0x1}\"", "time:\"1798452001\""}) {
            assertEquals(Disposition.NOT_EVALUABLE,
                    parse(modifyRule("Access Control Rule", OBJECT) + "; " + second).disposition(), second);
        }
        assertEquals(Disposition.ACCEPTED, parse(PUBLISH + "; session_uid:\"" + SESSION + "\"").disposition(),
                "the same value twice is no conflict");
        assertEquals(Disposition.NOT_EVALUABLE, parse(PUBLISH + "; session_uid:\"\"").disposition());
    }

    @Test
    void anUnknownWordBecomesOtherAndNeverText() {
        SyslogEventParseResult unknown = parse(modifyRule("Synthetic Planted Type", OBJECT)
                .replace("Modify Rule", "Synthetic Planted Operation"));
        assertEquals(Disposition.ACCEPTED, unknown.disposition());
        assertEquals(ChangeOperation.OTHER, unknown.session().operation());
        assertEquals(ChangeObjectType.OTHER, unknown.session().objectType());
        assertFalse(unknown.toString().contains("Planted"));
        assertEquals(ChangeObjectType.OTHER, parse("operation:\"Modify Rule\"; subject:\"Object Manipulation\"; session_uid:\""
                + SESSION + "\"; uid:\"" + OBJECT + "\"").session().objectType(), "no objecttype word");
    }

    @Test
    void oversizeBrokenEmptyAndMissingValues() {
        String base = "operation:\"Modify Rule\"; subject:\"Object Manipulation\"; ";
        String session = "session_uid:\"" + SESSION + "\"; ";
        assertEquals(Disposition.ACCEPTED, parse(base + session + "uid:\"" + "a".repeat(128) + "\"").disposition());
        for (String uid : new String[] {"a".repeat(129), "", "has space", "{unbalanced", "unbalanced}", "name@example"}) {
            assertEquals(Disposition.NOT_EVALUABLE, parse(base + session + "uid:\"" + uid + "\"").disposition(), uid);
            assertEquals(Disposition.NOT_EVALUABLE, parse(base + "session_uid:\"" + uid + "\"; uid:\"" + OBJECT + "\"").disposition(), uid);
        }
        assertEquals(Disposition.NOT_ALLOWLISTED, parse(base + session).disposition(), "no uid: not a change frame");
        assertEquals(Disposition.NOT_ALLOWLISTED, parse(base + "uid:\"" + OBJECT + "\"").disposition(), "no session uid");
        assertEquals(Disposition.NOT_EVALUABLE, parse("operation:\"Publish\"; subject:\"Revision Control\"").disposition());
        assertEquals(Disposition.UNPARSABLE, parse(base + session + "uid:\"" + OBJECT + "\"; loguid:\"" + "x".repeat(257) + "\"").disposition());
        assertEquals(Disposition.OVERSIZE, parse(base + session + "uid:\"" + OBJECT + "\"; comment:\"" + "c".repeat(9000) + "\"").disposition());
        assertNull(parse(base + session + "uid:\"" + OBJECT + "\"").vendorDedupeToken(), "no loguid: never deduplicated");
        SyslogEventParseResult cut = parse(base + session + "uid:\"unterminated");
        assertTrue(cut.disposition() != Disposition.ACCEPTED, "a cut frame is not accepted: " + cut.disposition());
    }

    @Test
    void installOperationsAreReadAsBefore() {
        SyslogEventParseResult install = parse("operation:\"Install Security policy\"; subject:\"Object Manipulation\"; uid:\"a\"; "
                + "uid:\"b\"; loguid:\"" + LOG_UID + "\"; status:\"Succeeded\"");
        assertEquals(Disposition.ACCEPTED, install.disposition(), "keys of the session frames decide nothing on an install");
        assertEquals(EventClass.POLICY_INSTALLED, install.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, install.eventOutcome());
        assertNull(install.session());
    }

    @Test
    void anEventTimeWithoutAZoneIsNotGuessed() {
        assertEquals(Instant.parse("2026-12-28T10:00:00Z"), SyslogEventAllowlistParser.eventInstant("2026-12-28T13:00:00+03:00"));
        assertEquals(Instant.ofEpochSecond(1_798_452_000L), SyslogEventAllowlistParser.eventInstant("1798452000123"));
        assertNull(SyslogEventAllowlistParser.eventInstant("2026-12-28 13:00:00"));
        assertNull(SyslogEventAllowlistParser.eventInstant("Dec 28 13:00:00"));
        assertNull(SyslogEventAllowlistParser.eventInstant(null));
    }

    private static void assertNothingElseKept(SyslogEventParseResult result) {
        String session = String.valueOf(result.session() == null ? "" : result.session().sessionUid() + result.session().objectUid());
        String kept = session + result.vendorDedupeToken() + result.deviceEventTime() + result.opaqueTargetId() + result.opaqueEmitterKey();
        String printed = result.toString();
        for (String planted : new String[] {"synthetic-admin", "192.0.2.55", "192.0.2.10", "synthetic-session", "synthetic-domain",
                "synthetic-field-change", "synthetic-logic", "cp-mgmt"}) {
            assertFalse(kept.contains(planted), planted);
            assertFalse(printed.contains(planted), planted);
        }
        assertFalse(printed.contains(SESSION), "a uid is never printed");
    }
}
