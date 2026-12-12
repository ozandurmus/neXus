package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * A failed or outcome-unknown failover run is reported (mail job_failure, syslog JOB_FAILED) with its failover unit, its
 * step and its stop reason; every unresolved case keeps the generic unit word. Synthetic names only.
 */
class NotificationFailoverFailureNoticeTest {
    private static final Instant FROM = Instant.parse("2026-12-12T09:00:00Z");
    private static final String AT = "2026-12-12 10:00:00";
    private static final String RAW_UNIT = "fo-pair-raw-07";
    private static final String RAW_HOST = "fw-raw-host-01";
    private static final String RAW_ID = "dev-raw-id-1";
    private static final String RAW_IP = "192.0.2.77";
    private static final String[] JOB_COLUMNS = { "job_id", "job_type", "terminal_reason", "finished_at", "device_name",
            "observed_hostname", "target_device_id", "cluster_ref", "vs_id", "step", "failed_check" };
    private static final String[] SYSLOG_COLUMNS = { "job_id", "job_type", "target_device_id", "observed_hostname",
            "terminal_reason", "finished_at", "cluster_ref", "vs_id", "step", "failed_check" };

    private TopologyNamePseudonymizer names;
    private SubnetPreservingIpMasker ips;
    private String unitPseudonym;

    @BeforeEach
    void setUp() {
        names = new TopologyNamePseudonymizer(new byte[32]);
        ips = new SubnetPreservingIpMasker(new byte[32]);
        unitPseudonym = new TopologyNamePseudonymizer(new byte[32]).maskClusterName(RAW_UNIT);
    }

    private static Result<Record> rows(String[] columns, String[]... values) {
        String[][] data = new String[values.length + 1][];
        data[0] = columns;
        System.arraycopy(values, 0, data, 1, values.length);
        return DSL.using(SQLDialect.POSTGRES).fetchFromStringData(data);
    }

    /** Mail query rows (collect) for the given failover/other job rows. */
    private static DSLContext mailFixture(List<String> sqlSeen, String[]... jobs) {
        return DSL.using(new MockConnection(ctx -> {
            sqlSeen.add(ctx.sql());
            Result<Record> result = ctx.sql().contains("from jobs j") ? rows(JOB_COLUMNS, jobs) : rows(new String[] { "empty" });
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
    }

    private static String[] job(String id, String type, String reason, String cluster, String vs, String step, String check) {
        return new String[] { id, type, reason, AT, RAW_HOST, RAW_HOST, RAW_ID, cluster, vs, step, check };
    }

    private NotificationMailRouter.Batch collect(NotificationIdentity identity, String[]... jobs) throws Exception {
        return NotificationMailRouter.collect(mailFixture(new ArrayList<>(), jobs), "job_failure", 0, FROM, identity);
    }

    private static String everything(NotificationMailRouter.Batch batch) {
        NotificationMailTemplate.RenderedMail mail = NotificationMailTemplate.render("job_failure", batch);
        return String.join("\n", batch.lines()) + "\n" + batch.rows() + "\n" + mail.text() + "\n" + mail.html();
    }

    @Test
    void maskedModeNamesThePseudonymStepAndReasonAndTheRawReferenceAppearsNowhere() throws Exception {
        var batch = collect(NotificationIdentity.masked(names, ips),
                job("job-fo-1", "cp_cluster_failover", "stopped: postcheck failed", RAW_UNIT, null, "POSTCHECK", "peer_state"));
        assertEquals(1, batch.lines().size());
        assertEquals("2026-12-12T10:00:00Z  " + unitPseudonym + " (CP failover)  cp_cluster_failover: "
                + "step POSTCHECK, check peer_state: stopped: postcheck failed  /operations/jobs/job-fo-1",
                batch.lines().getFirst());
        assertEquals(5, batch.rows().getFirst().size(), "the structured rows keep their 5 columns");
        assertTrue(unitPseudonym.startsWith("CLS-"), unitPseudonym);
        assertFalse(everything(batch).contains(RAW_UNIT), "the raw unit reference must not appear in lines, rows, text or HTML");
    }

    @Test
    void rawModeShowsTheStoredReference() throws Exception {
        var batch = collect(NotificationIdentity.raw(),
                job("job-fo-1", "pan_cluster_failover", "stopped", RAW_UNIT, null, "PRECHECK", null));
        assertEquals("2026-12-12T10:00:00Z  " + RAW_UNIT + " (PAN failover)  pan_cluster_failover: step PRECHECK: stopped"
                + "  /operations/jobs/job-fo-1", batch.lines().getFirst());
    }

    @Test
    void aVirtualSystemRunShowsItsVsid() throws Exception {
        var batch = collect(NotificationIdentity.masked(names, ips),
                job("job-fo-2", "fgt_cluster_failover", "stopped", RAW_UNIT, "3", "SWITCHED", null));
        assertTrue(batch.lines().getFirst().contains("  " + unitPseudonym + " VSID 3 (FortiGate failover)  fgt_cluster_failover: step SWITCHED: stopped"),
                batch.lines().getFirst());
    }

    @Test
    void noRunRowOrAnUnavailableOrThrowingPseudonymizerKeepsTheGenericWordAndNoRawValue() throws Exception {
        var noRun = collect(NotificationIdentity.masked(names, ips),
                job("job-fo-3", "cp_cluster_failover", "OUTCOME_UNKNOWN contact lost", null, null, null, null));
        assertEquals("2026-12-12T10:00:00Z  CP failover unit  cp_cluster_failover: OUTCOME_UNKNOWN contact lost"
                + "  /operations/jobs/job-fo-3", noRun.lines().getFirst(), "no run row behaves exactly as before");
        var blank = collect(NotificationIdentity.masked(names, ips),
                job("job-fo-3", "pan_cluster_failover", "stopped", "  ", "3", "PRECHECK", null));
        assertTrue(blank.lines().getFirst().contains("  PAN failover unit  pan_cluster_failover: "), blank.lines().getFirst());

        TopologyNamePseudonymizer throwing = new TopologyNamePseudonymizer(new byte[32]) {
            @Override public String maskClusterName(String raw) { throw new IllegalStateException("synthetic"); }
        };
        for (NotificationIdentity identity : List.of(NotificationIdentity.masked(null, null),
                NotificationIdentity.masked(throwing, ips))) {
            var batch = collect(identity,
                    job("job-fo-4", "cp_cluster_failover", "stopped", RAW_UNIT, "3", "POSTCHECK", null));
            assertTrue(batch.lines().getFirst().contains("  CP failover unit  cp_cluster_failover: "), batch.lines().getFirst());
            assertFalse(everything(batch).contains(RAW_UNIT));
        }
    }

    @Test
    void anOutcomeUnknownRunKeepsItsStateWordsInLineAndMail() throws Exception {
        var batch = collect(NotificationIdentity.masked(names, ips),
                job("job-fo-5", "cp_cluster_failover", "OUTCOME_UNKNOWN peer state unconfirmed", RAW_UNIT, null, "POSTCHECK", null));
        assertTrue(batch.lines().getFirst().contains("step POSTCHECK: OUTCOME_UNKNOWN peer state unconfirmed"),
                batch.lines().getFirst());
        String mail = NotificationMailTemplate.render("job_failure", batch).html();
        assertTrue(mail.toLowerCase(java.util.Locale.ROOT).contains("failover (outcome unknown)"), "the mail says the outcome is unknown");
    }

    @Test
    void aNonFailoverFailedJobIsUnchanged() throws Exception {
        var batch = collect(NotificationIdentity.masked(names, ips),
                job("job-inv-1", "inventory", "connection timed out", null, null, null, null));
        String expectedDevice = NotificationIdentity.masked(names, ips)
                .device(mailFixture(new ArrayList<>(), job("x", "inventory", "x", null, null, null, null))
                        .fetch("select 1 from jobs j").get(0), "target_device_id");
        assertEquals("2026-12-12T10:00:00Z  " + expectedDevice + "  inventory: connection timed out  /operations/jobs/job-inv-1",
                batch.lines().getFirst());
        assertEquals(List.of("2026-12-12T10:00:00Z", expectedDevice, "inventory", "connection timed out",
                "/operations/jobs/job-inv-1"), batch.rows().getFirst());
    }

    @Test
    void aLongReasonIsClampedAfterMaskingAndAReasonNamingTheUnitIsMasked() throws Exception {
        String longReason = "x".repeat(400);
        var batch = collect(NotificationIdentity.masked(names, ips),
                job("job-fo-6", "cp_cluster_failover", longReason, RAW_UNIT, null, "POSTCHECK", "peer_state"),
                job("job-fo-7", "cp_cluster_failover", "unit " + RAW_UNIT + " refused " + RAW_IP, RAW_UNIT, null, "PRECHECK", null));
        String reason = batch.rows().get(0).get(3);
        assertEquals(NotificationIdentity.FAILOVER_REASON_MAX, reason.length());
        assertTrue(reason.startsWith("step POSTCHECK, check peer_state: xxx") && reason.endsWith("..."), reason);
        String named = batch.rows().get(1).get(3);
        assertTrue(named.contains(unitPseudonym), named);
        assertFalse(everything(batch).contains(RAW_UNIT));
        assertFalse(everything(batch).contains(RAW_IP));
    }

    @Test
    void theSyslogLineNamesTheUnitStepAndReasonAndFallsBackLikeTheMail() throws Exception {
        String[][] jobs = {
                { "job-fo-8", "cp_cluster_failover", RAW_ID, RAW_HOST, "stopped", AT, RAW_UNIT, "3", "POSTCHECK", "peer_state" },
                { "job-fo-9", "pan_cluster_failover", RAW_ID, RAW_HOST, "OUTCOME_UNKNOWN contact lost", AT, null, null, null, null },
                { "job-inv-2", "inventory", RAW_ID, null, "connection timed out", AT, null, null, null, null } };
        DSLContext dsl = DSL.using(new MockConnection(ctx -> {
            Result<Record> result;
            if (ctx.sql().contains("left join failover_run fr on fr.job_id = j.job_id")) {
                result = rows(SYSLOG_COLUMNS, jobs);
            } else {
                result = rows(new String[] { "device_id", "observed_hostname" });
            }
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
        NotificationSettingsStore store = mock(NotificationSettingsStore.class);
        when(store.jobFailureWatermark()).thenReturn(Instant.EPOCH);
        List<String> sent = new ArrayList<>();
        NotificationSettings settings = new NotificationSettings(true, "192.0.2.50", 514, "udp", 16, false, null, 25, false,
                null, null, false, false, Instant.EPOCH, List.of(), NotificationSettings.IDENTITY_MASKED);
        new NotificationForwarder(store, new JooqTransactionBoundary(dsl), names, ips)
                .withSyslog((s, severity, tag, message) -> sent.add(tag + "|" + message))
                .forwardJobFailures(settings, NotificationIdentity.masked(names, ips));
        assertEquals(3, sent.size());
        assertTrue(sent.get(0).startsWith("JOB_FAILED|"), sent.get(0));
        assertTrue(sent.get(0).contains("  cp_cluster_failover  " + unitPseudonym + " VSID 3 (CP failover)  step POSTCHECK, check peer_state: stopped  (job job-fo-8)"),
                sent.get(0));
        assertTrue(sent.get(1).contains("  pan_cluster_failover  PAN failover unit  OUTCOME_UNKNOWN contact lost  (job job-fo-9)"), sent.get(1));
        assertFalse(String.join("\n", sent).contains(RAW_UNIT));
        assertFalse(String.join("\n", sent).contains(RAW_HOST));
    }
}
