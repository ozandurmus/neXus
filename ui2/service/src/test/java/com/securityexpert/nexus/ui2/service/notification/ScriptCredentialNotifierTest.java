package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.jooq.Record;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.script.ScriptCredentialKinds;

/**
 * The credential-in-script notice (PO 2026-12-15, Mythos M-01): one syslog line per saved script version that holds a user
 * name or password in clear text, naming the script by its opaque id, title and version only, recorded once.
 */
class ScriptCredentialNotifierTest {

    private static final String[] COLUMNS = {"script_id", "version", "name"};

    private static Result<Record> rows(String[] columns, String[]... values) {
        String[][] data = new String[values.length + 1][];
        data[0] = columns;
        System.arraycopy(values, 0, data, 1, values.length);
        return DSL.using(SQLDialect.POSTGRES).fetchFromStringData(data);
    }

    /** An in-memory notification_state and a scripted scan of the versions that hold a credential. */
    private static final class Fixture {
        final Map<String, String> state = new HashMap<>();
        final List<String[]> versions = new ArrayList<>();
        final List<String> statements = new ArrayList<>();
        final List<Object[]> scanBindings = new ArrayList<>();
        final JooqTransactionBoundary boundary = new JooqTransactionBoundary(DSL.using(new MockConnection(ctx -> {
            String sql = ctx.sql();
            statements.add(sql);
            if (sql.contains("insert into notification_state")) {
                state.put(String.valueOf(ctx.bindings()[0]), String.valueOf(ctx.bindings()[1]));
                return new MockResult[] {new MockResult(1, rows(new String[] {"x"}))};
            }
            if (sql.contains("from script_version v")) {
                scanBindings.add(ctx.bindings());
                Result<Record> result = rows(COLUMNS, versions.stream()
                        .filter(v -> !state.containsKey(ScriptCredentialNotifier.STATE_KEY_PREFIX + v[0] + ":" + v[1]))
                        .toArray(String[][]::new));
                return new MockResult[] {new MockResult(result.size(), result)};
            }
            Result<Record> empty = rows(new String[] {"empty"});
            return new MockResult[] {new MockResult(0, empty)};
        }), SQLDialect.POSTGRES));
    }

    private static NotificationSettings settings(boolean syslog) {
        return new NotificationSettings(syslog, syslog ? "192.0.2.50" : null, 514, "udp", 16, false, null, 25, false, null,
                "", false, false, Instant.EPOCH, List.of(), NotificationSettings.IDENTITY_RAW);
    }

    private static ScriptCredentialNotifier notifier(Fixture fixture, List<String> lines, boolean failSend) {
        return new ScriptCredentialNotifier(fixture.boundary, (s, severity, tag, message) -> {
            if (failSend) throw new IOException("collector down");
            lines.add(severity + "|" + tag + "|" + message);
        });
    }

    @Test
    void oneWarningLineNamesTheScriptByIdTitleAndVersionOnlyAndIsRecordedOnce() {
        var fixture = new Fixture();
        fixture.versions.add(new String[] {"script-0001", "2", "nightly-export"});
        var lines = new ArrayList<String>();

        assertEquals(1, notifier(fixture, lines, false).forward(settings(true), NotificationIdentity.raw()));
        assertEquals(1, lines.size());
        String line = lines.get(0);
        assertTrue(line.startsWith("WARNING|SCRIPT_CREDENTIAL|"), line);
        assertTrue(line.contains("script script-0001 \"nightly-export\" version 2 contains a user name or password in clear text; "
                + "a script credential store is planned."), line);
        assertEquals("sent", fixture.state.get("script_credential_notified:script-0001:2"));
        // The scan asks only for the closed pattern words, never for text.
        assertEquals(1, fixture.scanBindings.size());
        String asked = fixture.scanBindings.get(0)[0] instanceof Object[] array
                ? java.util.Arrays.toString(array) : String.valueOf(fixture.scanBindings.get(0)[0]);
        for (String kind : ScriptCredentialKinds.ALL) {
            assertTrue(asked.contains(kind), asked);
        }

        // The same version is never announced twice.
        assertEquals(0, notifier(fixture, lines, false).forward(settings(true), NotificationIdentity.raw()));
        assertEquals(1, lines.size());
    }

    @Test
    void aFailedSendRecordsNothingSoTheNextPassRetries() {
        var fixture = new Fixture();
        fixture.versions.add(new String[] {"script-0001", "1", "nightly-export"});
        var lines = new ArrayList<String>();

        assertEquals(0, notifier(fixture, lines, true).forward(settings(true), NotificationIdentity.raw()));
        assertTrue(fixture.state.isEmpty());
        assertEquals(1, notifier(fixture, lines, false).forward(settings(true), NotificationIdentity.raw()));
        assertEquals(1, lines.size());
    }

    @Test
    void withSyslogOffNothingIsSentAndNothingIsRecordedSoEnablingItLaterReportsTheStillOpenVersion() {
        var fixture = new Fixture();
        fixture.versions.add(new String[] {"script-0001", "1", "nightly-export"});
        var lines = new ArrayList<String>();

        assertEquals(0, notifier(fixture, lines, false).forward(settings(false), NotificationIdentity.raw()));
        assertTrue(lines.isEmpty());
        assertTrue(fixture.statements.isEmpty(), "not even the scan runs");
        assertEquals(1, notifier(fixture, lines, false).forward(settings(true), NotificationIdentity.raw()));
    }

    @Test
    void theTitleIsFlattenedAndMaskedLikeEveryOtherNameAndNoValueOrLineNumberIsInTheLine() {
        var fixture = new Fixture();
        fixture.versions.add(new String[] {"script-0001", "3", "back\"up\nnightly"});
        var lines = new ArrayList<String>();
        notifier(fixture, lines, false).forward(settings(true), NotificationIdentity.masked(null, null));
        String line = lines.get(0);
        assertFalse(line.contains("\n") || line.contains("back\"up"), line);
        assertTrue(line.contains("script script-0001 \""), line);
        assertFalse(line.contains("CREDENTIAL_") || line.contains("line "), "no pattern kind and no line number: " + line);
    }
}
