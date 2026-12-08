package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.*;

/**
 * The gateway timezone a Check Point policy's schedules are read in, through the real stored-configuration SQL on
 * PostgreSQL 16 as the application role (PO 2026-11-30 B10): the newest stored configuration's {@code set timezone} line,
 * never an error, and never anything but UNKNOWN when it cannot be read.
 */
class DeviceTimezonesDatabaseTest {
    private static final byte[] KEY = "x".repeat(32).getBytes(StandardCharsets.UTF_8);
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyQueryService service;
    private static int serial;

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("device_timezones");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        service = new PolicyQueryService(tx, new ObjectMapper().findAndRegisterModules(), new TopologyNamePseudonymizer(KEY));
    }
    @AfterAll static void close() { if (fixture != null) fixture.close(); }

    /** A stored show_configuration row; the superuser connection skips foreign keys and audit triggers (replica role) for this fixture row only. */
    private static void store(String deviceId, String collectedAt, String text) throws SQLException {
        try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
            st.execute("set session_replication_role = replica");
            String run = "run-" + (++serial);
            st.execute("insert into device_configuration_run(run_id, device_id, job_id, collected_at, vendor, read_kind, is_primary, canonical_hash, "
                + "raw_hash, raw_bytes, artefact_ref, sanitized_text, change_state) values ('" + run + "', '" + deviceId + "', 'job-" + serial + "', '"
                + collectedAt + "'::timestamptz, 'check_point', 'show_configuration', true, 'h', 'h', 1, 'artefact-" + serial + "', "
                + (text == null ? "null" : "'" + text.replace("'", "''") + "'") + ", 'first_run')");
        }
    }
    /** What a request sees after it asked once and one background pass ran: the request path alone never reads the table. */
    private static ZoneId zoneOf(PolicySnapshot snapshot) {
        assertNull(service.scheduleZone(snapshot), "a request alone never loads a zone");
        service.refreshScheduleZones();
        return service.scheduleZone(snapshot);
    }
    private static PolicySnapshot snapshot(String vendor, String... deviceIds) {
        var targets = java.util.Arrays.stream(deviceIds).map(id -> new Target(id, "FW-TANGO-04", "", "UNKNOWN")).toList();
        var meta = new Metadata("policy-" + vendor, "source-1", "MGR-BRAVO-01", vendor, "domain-1", "DOM-TANGO-01", "POL-ALPHA-01",
            "2026-11-28T00:00:00Z", "artifact-1", targets);
        var time = new PolicyObject("time-1", "TIME-ALPHA-01", "time", List.of(), List.of(), "RESOLVED",
            new PolicySchedule("one-time", "2026-11-01T08:00:00", "2026-11-02T18:00:00", List.of(), PolicySchedule.UNKNOWN_ZONE, false));
        return new PolicySnapshot(meta, List.of(), Map.of(time.id(), time));
    }

    @Test void theNewestStoredTimezoneLineIsTheZone() throws Exception {
        store("device-newest", "2026-11-20T09:00:00Z", "set hostname FW-TANGO-04\nset timezone Europe/Berlin\nset ntp active on\n");
        store("device-newest", "2026-11-21T09:00:00Z", "set hostname FW-TANGO-04\r\nset timezone Europe/Istanbul\r\nset ntp active on\r\n");
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneOf(snapshot("CP", "device-newest")));
    }
    @Test void aGaiaRegionPrintedWithSpacesAroundTheSlashIsTheZone() throws Exception {
        store("device-spaced", "2026-11-21T09:00:00Z", "set hostname FW-TANGO-04\nset timezone Europe / Istanbul\nset ntp active on\n");
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneOf(snapshot("CP", "device-spaced")));
        store("device-folded", "2026-11-21T09:00:00Z", "set timezone europe / istanbul\n");
        assertNull(zoneOf(snapshot("CP", "device-folded")), "no case folding");
    }
    @Test void aConfigurationWithoutTheLineOrAVendorIndexIsUnknown() throws Exception {
        store("device-none", "2026-11-21T09:00:00Z", "set hostname FW-TANGO-04\nset ntp active on\n");
        store("device-index", "2026-11-21T09:00:00Z", "set timezone 04\n");
        store("device-text-null", "2026-11-21T09:00:00Z", null);
        assertNull(zoneOf(snapshot("CP", "device-none")));
        assertNull(zoneOf(snapshot("CP", "device-index")), "a vendor index is not a region id");
        assertNull(zoneOf(snapshot("CP", "device-text-null")));
        assertNull(zoneOf(snapshot("CP", "device-never-collected")));
    }
    @Test void aLargeStoredConfigurationIsReadOnceAndItsZoneFound() throws Exception {
        var big = new StringBuilder();
        for (int n = 0; n < 120_000; n++) big.append("set interface eth").append(n % 64).append(" comments FW-TANGO-04-line-").append(n).append('\n');
        store("device-big", "2026-11-21T09:00:00Z", big.append("set timezone Europe/Istanbul\n").toString());
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneOf(snapshot("CP", "device-big")));
    }
    @Test void manyTargetsAreReadInBatchesWithTheRealStatement() throws Exception {
        var devices = new String[20];
        for (int n = 0; n < devices.length; n++) { devices[n] = "device-many-" + n; store(devices[n], "2026-11-21T09:00:00Z", "set timezone Europe/Istanbul\n"); }
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneOf(snapshot("CP", devices)));
        var withGap = devices.clone();
        withGap[13] = "device-many-gap";
        assertNull(zoneOf(snapshot("CP", withGap)), "one target without a stored zone leaves the schedules UNKNOWN");
    }
    @Test void aLineInTheMiddleOfAnotherLineIsNotATimezoneSetting() throws Exception {
        store("device-embedded", "2026-11-21T09:00:00Z", "set banner msg set timezone Europe/Istanbul\n");
        assertNull(zoneOf(snapshot("CP", "device-embedded")));
    }
    @Test void everyTargetMustStateTheSameZone() throws Exception {
        store("device-a", "2026-11-21T09:00:00Z", "set timezone Europe/Istanbul\n");
        store("device-b", "2026-11-21T09:00:00Z", "set timezone Europe/Istanbul\n");
        store("device-c", "2026-11-21T09:00:00Z", "set timezone Europe/Berlin\n");
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneOf(snapshot("CP", "device-a", "device-b")));
        assertNull(zoneOf(snapshot("CP", "device-a", "device-c")));
    }
    @Test void aStoredPolicyIsReadInTheStoredZoneAndAnUnreadableLookupLeavesItUnknown() throws Exception {
        store("device-read", "2026-11-21T09:00:00Z", "set timezone Europe/Istanbul\n");
        var mapper = new ObjectMapper().findAndRegisterModules();
        for (String device : List.of("device-read", "device-unread")) {
            var snap = snapshot("CP", device);
            var meta = new Metadata("policy-" + device, "source-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01", "POL-ALPHA-01",
                "2026-11-28T00:00:00Z", "artifact-1", snap.metadata().targets());
            tx.inTransaction(db -> db.execute("insert into policy_snapshot values ({0}, now(), {1}::jsonb, {2}::jsonb)", meta.id(),
                json(mapper, meta), json(mapper, new PolicySnapshot(meta, snap.sections(), snap.objects()))));
        }
        var before = service.find("policy-device-read").orElseThrow().objects().get("time-1").schedule();
        assertFalse(before.timezoneKnown(), "the first view is not held back for the lookup");
        service.find("policy-device-unread"); service.refreshScheduleZones();
        var read = service.find("policy-device-read").orElseThrow().objects().get("time-1").schedule();
        assertTrue(read.timezoneKnown());
        assertEquals("Europe/Istanbul", read.timezone());
        var unread = service.find("policy-device-unread").orElseThrow().objects().get("time-1").schedule();
        assertFalse(unread.timezoneKnown());
        assertEquals(PolicySchedule.UNKNOWN_ZONE, unread.timezone());
    }
    private static String json(ObjectMapper mapper, Object value) {
        try { return mapper.writeValueAsString(value); } catch (Exception failed) { throw new IllegalStateException(failed); }
    }
}
