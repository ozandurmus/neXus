package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import org.jooq.DSLContext;
import org.jooq.Record;
import org.jooq.Result;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.api.Test;

class NotificationMailRouterTest {
    private static final Instant FROM = Instant.parse("2026-09-27T09:00:00Z");
    private static final String AT = "2026-09-27 10:00:00";

    private static Result<Record> rows(DSLContext dsl, String[] columns, String[]... values) {
        String[][] data = new String[values.length + 1][];
        data[0] = columns;
        System.arraycopy(values, 0, data, 1, values.length);
        return dsl.fetchFromStringData(data);
    }

    private static DSLContext fixture() {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        return DSL.using(new MockConnection(ctx -> {
            String sql = ctx.sql();
            Result<Record> result;
            if (sql.contains("updated_at from notification_state")) {
                // The announced CRITICAL cards (LogCriticalFindingNotifier writes the state row after its send).
                assertTrue(sql.contains("updated_at > cast(? as timestamp)") && sql.contains("order by updated_at, key"), sql);
                result = rows(create, new String[] { "key", "value", "updated_at" },
                        new String[] { "log_finding_notified:card.disk:dev-9:2026-09-27",
                                new LogCriticalFindingNotifier.Notice("dev-9", "card.disk", "CRITICAL", 3, "2026-09-27T08:12",
                                        "2026-09-27T09:40", "f1").serialise(), AT },
                        new String[] { "log_finding_notified:card.memory.dimm:dev-8:2026-09-27",
                                new LogCriticalFindingNotifier.Notice("dev-8", "card.memory.dimm", "CRITICAL", 14, "2026-09-27T07:00",
                                        "2026-09-27T09:55", "f2").serialise(), "2026-09-27 10:05:00" });
            } else if (sql.contains("from devices where device_id")) {
                String[] columns = { "device_id", "device_name", "observed_hostname" };
                result = "dev-9".equals(String.valueOf(ctx.bindings()[0])) ? rows(create, columns,
                        new String[] { "dev-9", "FW-TANGO-04", "FW-TANGO-04" }) : rows(create, columns);
            } else if (sql.contains("from notification_state")) {
                result = rows(create, new String[] { "key", "value" },
                        new String[] { "c:device-a:CTRL-1", "PASS" }, new String[] { "h:device-a", "reachable" });
            } else if (sql.contains("from ssh_host_key_observation o")) {
                result = rows(create, new String[] { "empty" });
            } else if (sql.contains("from generic_device_connection c")) {
                result = rows(create, new String[] { "target_device_id", "connection_state", "last_result", "state_changed_at",
                                "observed_hostname", "device_name", "announced" },
                        new String[] { "dev-7", "NOT_REACHABLE", "TIMEOUT", AT, "SW-TANGO-04", "SW-TANGO-04", null });
            } else if (sql.contains("from audit_log")) {
                result = rows(create, new String[] { "audit_id", "action_id", "row_pk", "occurred_at" },
                        sql.contains("local_login_failure") ? new String[] { "12", "local_login_failure", "synthetic-actor", AT }
                                : new String[] { "11", "device_register", "device-a", AT });
            } else if (sql.contains("configuration_notification n")) {
                result = rows(create, new String[] { "notification_id", "kind", "summary", "created_at", "device_name" },
                        new String[] { "config-1", "configuration_override_detected", "safe summary", AT, "FW-TANGO-04" });
            } else if (sql.contains("from device_crash_alert a")) {
                result = rows(create, new String[] { "alert_id", "process", "file_count", "newest_mtime", "job_id", "created_at", "device_name" },
                        new String[] { "alert-1", "fwk", "2", "1790000000", "job-5", AT, "FW-TANGO-04" });
            } else if (sql.contains("from backup_deviation_record d")) {
                // The three alert classes only, newer than the watermark, in time order (nothing else is digested).
                assertTrue(sql.contains("d.deviation_class in ('size_anomaly', 'fleet_large', 'firewall_logs')"), sql);
                assertTrue(sql.contains("d.detected_at > cast(? as timestamp)") && sql.contains("order by d.detected_at, d.deviation_id"), sql);
                result = rows(create, new String[] { "deviation_id", "deviation_class", "summary", "detected_at", "device_name" },
                        new String[] { "dev-1", "size_anomaly",
                                "Backup size anomaly: grew 26.0x (1.1 GB -> 28.6 GB, median of the last 3 backups)", AT, "FW-TANGO-04" },
                        new String[] { "dev-2", "fleet_large",
                                "Backup size above fleet norm: 101.9x the check_point fleet median (280 MB -> 27.9 GB, median of 13 devices)",
                                "2026-09-27 10:01:00", "FW-TANGO-05" },
                        new String[] { "dev-3", "firewall_logs",
                                "Backup contains 270.0 GiB of firewall logs (44.6% of the archive contents)",
                                "2026-09-27 10:02:00", "FW-TANGO-06" });
            } else if (sql.contains("from rule_change_job j")) {
                result = rows(create, new String[] { "job_id", "state", "typed_count", "batches", "committed", "changed_at",
                        "announced" }, new String[] { "job-9", "DONE", "3", "1", "1", "2026-09-27 10:01:00", null });
            } else if (sql.contains("compliance_evaluation e")) {
                result = rows(create, new String[] { "device_id", "evaluated_at", "result", "device_name" },
                        new String[] { "device-a", AT,
                                "{\"items\":[{\"controlId\":\"CTRL-1\",\"displayStatus\":\"FAIL\",\"severity\":\"LOW\"}]}", "FW-TANGO-04" });
            } else if (sql.contains("from jobs j") || sql.contains("row_number() over")) {
                if (sql.contains("row_number() over")) {
                    result = rows(create,
                            new String[] { "job_id", "target_device_id", "state", "terminal_reason", "finished_at", "device_name" },
                            new String[] { "job-3", "device-a", "FAILED", "connection timed out", AT, "FW-TANGO-04" },
                            new String[] { "job-2", "device-a", "FAILED", "transport refused", "2026-09-27 09:59:00", "FW-TANGO-04" },
                            new String[] { "job-1", "device-a", "FAILED", "connection failed", "2026-09-27 09:58:00", "FW-TANGO-04" });
                } else {
                    result = rows(create, new String[] { "job_id", "job_type", "terminal_reason", "finished_at", "device_name" },
                            new String[] { "job-4", sql.contains("partial:%") ? "cp_backup" : "inventory", "synthetic failure", AT, "FW-TANGO-04" });
                }
            } else {
                result = rows(create, new String[] { "empty" });
            }
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
    }

    @Test
    void configChangeDigestsChangedPrimaryConfigurationReadsNotOnlyOverrides() throws Exception {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        DSLContext dsl = DSL.using(new MockConnection(ctx -> {
            String sql = ctx.sql();
            Result<Record> result = rows(create, new String[] { "empty" });
            if (sql.contains("configuration_notification n")) {
                assertTrue(sql.contains("from device_configuration_run r"), sql);
                assertTrue(sql.contains("r.change_state = 'changed' and r.is_primary"), sql);
                result = rows(create, new String[] { "notification_id", "kind", "summary", "created_at", "device_name" },
                        new String[] { "run-7", "configuration_changed",
                                "configuration differs from the previous read (palo_alto, merged)", AT, "FW-BRAVO-02" });
            }
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
        var batch = NotificationMailRouter.collect(dsl, "config_change", 0, FROM, NotificationIdentity.raw());
        assertEquals(1, batch.lines().size());
        assertTrue(batch.lines().getFirst().contains("FW-BRAVO-02  configuration_changed: configuration differs"));
        var mail = NotificationMailTemplate.render("config_change", batch);
        assertTrue(mail.html().contains("Configuration changed"), mail.html());
    }

    @Test
    void certificateChangesRaiseDeviceHealthForSuccessfulAndDiscoveryJobs() throws Exception {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        DSLContext dsl = DSL.using(new MockConnection(ctx -> {
            Result<Record> result = ctx.sql().contains("certificate changed")
                    ? rows(create, new String[]{"job_id", "finished_at"}, new String[]{"discovery-job", AT})
                    : rows(create, new String[]{"empty"});
            if (ctx.sql().contains("certificate changed")) assertFalse(ctx.sql().contains("state = 'FAILED'"));
            return new MockResult[]{new MockResult(result.size(), result)};
        }), SQLDialect.POSTGRES);
        var batch = NotificationMailRouter.collect(dsl, "device_health", 0, FROM, NotificationIdentity.raw());
        assertEquals(1, batch.lines().size());
        assertTrue(batch.lines().getFirst().contains("HTTPS certificate changed"));
        assertTrue(batch.lines().getFirst().contains("/operations/jobs/discovery-job"));
    }

    @Test
    void everyTypeQueriesItsSyntheticEventSource() throws Exception {
        DSLContext dsl = fixture();
        for (String type : NotificationRoute.TYPES) {
            if (type.equals("security_scan")) continue; // File-backed source covered by SecurityScanSummaryTest.
            NotificationMailRouter.Batch batch = NotificationMailRouter.collect(dsl, type, 10, FROM, NotificationIdentity.raw());
            assertFalse(batch.lines().isEmpty(), type);
        }
        String crash = NotificationMailRouter.collect(dsl, "device_crash_file", 10, FROM, NotificationIdentity.raw()).lines().getFirst();
        assertTrue(crash.contains("FW-TANGO-04") && crash.contains("2 new crash/dump file(s), process fwk")
                && crash.contains("/operations/jobs/job-5"), crash);
        assertTrue(NotificationMailRouter.subject("device_crash_file", 1).contains("Device crash and dump files"));
        assertEquals(11, NotificationMailRouter.collect(dsl, "admin_event", 10, FROM, NotificationIdentity.raw()).audit());
        assertEquals("FAIL", NotificationMailRouter.collect(dsl, "compliance_regression", 10, FROM, NotificationIdentity.raw())
                .state().get("c:device-a:CTRL-1"));
        assertEquals("unreachable", NotificationMailRouter.collect(dsl, "device_health", 10, FROM, NotificationIdentity.raw())
                .state().get("h:device-a"));
    }

    @Test
    void backupSizeAnomalyDigestsTheThreeAlertKindsWithSizesOnlyAndAdvancesTheWatermarkToTheNewestRow() throws Exception {
        NotificationMailRouter.Batch batch = NotificationMailRouter.collect(fixture(), "backup_size_anomaly", 0,
                Instant.parse("2026-09-26T00:00:00Z"), NotificationIdentity.raw());
        assertEquals(3, batch.lines().size());
        assertTrue(batch.lines().get(0).contains("FW-TANGO-04  size_anomaly: Backup size anomaly: grew 26.0x (1.1 GB -> 28.6 GB")
                && batch.lines().get(0).endsWith("  /backups"), batch.lines().get(0));
        assertTrue(batch.lines().get(1).contains("FW-TANGO-05  fleet_large: Backup size above fleet norm: 101.9x"),
                batch.lines().get(1));
        assertTrue(batch.lines().get(2).contains("FW-TANGO-06  firewall_logs: Backup contains 270.0 GiB of firewall logs "
                + "(44.6% of the archive contents)  /backups"), batch.lines().get(2));
        assertEquals(java.sql.Timestamp.valueOf("2026-09-27 10:02:00").toInstant(), batch.time(),
                "the watermark is the newest alert row's detected_at");
        assertEquals(0, batch.audit());
        assertTrue(NotificationMailRouter.subject("backup_size_anomaly", 3).contains("Backup size deviations"));
        assertTrue(NotificationRoute.TYPES.contains("log_finding_critical"));
        assertEquals("Critical log findings", NotificationRoute.TITLES.get("log_finding_critical"));
    }

    @Test
    void criticalLogFindingDigestCarriesCountsCardAndTimesOnlyAndAdvancesTheWatermarkToTheNewestAnnouncement() throws Exception {
        NotificationMailRouter.Batch batch = NotificationMailRouter.collect(fixture(), "log_finding_critical", 0,
                Instant.parse("2026-09-26T00:00:00Z"), NotificationIdentity.raw());
        assertEquals(2, batch.lines().size());
        assertTrue(batch.lines().get(0).contains("FW-TANGO-04  card.disk  CRITICAL  3 line(s)  first 2026-09-27T08:12  last 2026-09-27T09:40"),
                batch.lines().get(0));
        // A device the lookup cannot resolve is named "a device" with its finding id, never skipped.
        assertTrue(batch.lines().get(1).contains("a device (finding f2)  card.memory.dimm  CRITICAL  14 line(s)"), batch.lines().get(1));
        assertEquals(java.sql.Timestamp.valueOf("2026-09-27 10:05:00").toInstant(), batch.time());
        assertEquals(List.of("FW-TANGO-04", "card.disk", "CRITICAL", "3", "2026-09-27T08:12", "2026-09-27T09:40"),
                batch.rows().get(0).subList(1, 7));
        NotificationMailTemplate.RenderedMail mail = NotificationMailTemplate.render("log_finding_critical", batch);
        assertTrue(mail.subject().contains("Critical log findings"), mail.subject());
        assertTrue(mail.html().contains("card.disk") && mail.html().contains("Last (device time)"), mail.html());
        assertTrue(mail.text().contains("2 critical log cards on 2 devices"), mail.text());
    }

    @Test
    void digestCapsLinesAndRouteRecipientsFallBackToDefaults() {
        List<String> lines = new ArrayList<>();
        for (int i = 0; i < 205; i++) lines.add("event " + i);
        String body = NotificationMailRouter.digest(lines);
        assertTrue(body.contains("event 199\nand 5 more"));
        assertFalse(body.contains("event 200"));
        NotificationSettings settings = settings(25);
        assertEquals(List.of("default@example.test"),
                new NotificationRoute("job_failure", true, "", null, null).effectiveRecipients(settings));
    }

    @Test
    void failedRouteKeepsItsWatermarkAfterAnotherRouteSucceeds() {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        List<String> updates = new ArrayList<>();
        DSLContext dsl = DSL.using(new MockConnection(ctx -> {
            String sql = ctx.sql();
            Result<Record> result;
            if (sql.contains("from notification_routes order by type")) {
                result = rows(create, new String[] { "type", "enabled", "recipients", "watermark_audit", "watermark_time" },
                        new String[] { "admin_event", "true", "admin@example.test", "10", AT },
                        new String[] { "job_failure", "true", "admin@example.test", "10", AT });
            } else if (sql.contains("from audit_log")) {
                result = rows(create, new String[] { "audit_id", "action_id", "row_pk", "occurred_at" },
                        new String[] { "11", "role_binding_create", "synthetic-role", "2026-09-27 10:01:00" });
            } else if (sql.contains("from jobs j")) {
                result = rows(create, new String[] { "job_id", "job_type", "terminal_reason", "finished_at", "device_name" },
                        new String[] { "job-1", "inventory", "synthetic failure", "2026-09-27 10:01:00", "FW-TANGO-04" });
            } else {
                if (sql.startsWith("update notification_routes")) updates.add(sql + " " + java.util.Arrays.toString(ctx.bindings()));
                result = rows(create, new String[] { "empty" });
            }
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
        NotificationMailRouter.tick(dsl, settings(25).withMailMode("per_type"), NotificationIdentity.raw(), (settings, recipients, subject, body) -> {
            if (subject.contains("Other job failures")) throw new IOException("synthetic refusal");
        });
        assertEquals(1, updates.stream().filter(s -> s.contains("watermark_audit")).count());
        assertTrue(updates.stream().anyMatch(s -> s.contains("last_error") && s.contains("job_failure")));
    }

    @Test
    void unknownAndHandlerlessTypesAreSkippedWithoutRouteErrorAndTheOtherRoutesStillSend() {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        List<String> updates = new ArrayList<>();
        List<String> sent = new ArrayList<>();
        DSLContext dsl = DSL.using(new MockConnection(ctx -> {
            String sql = ctx.sql();
            Result<Record> result;
            if (sql.contains("from notification_routes order by type")) {
                result = rows(create, new String[] { "type", "enabled", "recipients", "watermark_audit", "watermark_time" },
                        new String[] { "admin_event", "true", "admin@example.test", "10", AT },
                        new String[] { "scheduled_report", "true", "", "0", AT });
            } else if (sql.contains("from audit_log")) {
                result = rows(create, new String[] { "audit_id", "action_id", "row_pk", "occurred_at" },
                        new String[] { "11", "role_binding_create", "synthetic-role", "2026-09-27 10:01:00" });
            } else {
                if (sql.startsWith("update notification_routes")) updates.add(sql);
                result = rows(create, new String[] { "empty" });
            }
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
        NotificationMailRouter.resetWarnedTypesForTest();
        for (int i = 0; i < 2; i++) {
            NotificationMailRouter.tick(dsl, settings(25), NotificationIdentity.raw(), (s, r, subject, body) -> sent.add(subject));
        }
        assertEquals(2, sent.size());
        assertTrue(updates.stream().noneMatch(u -> u.contains("last_error = ?") && u.contains("where type")
                && !u.contains("last_error = null")), updates.toString());
        assertThrows(NotificationMailRouter.UnhandledTypeException.class,
                () -> NotificationMailRouter.collect(dsl, "scheduled_report", 0, FROM, NotificationIdentity.raw()));
        assertTrue(NotificationMailRouter.subject("scheduled_report", 1).contains("scheduled_report"));
    }

    @Test
    void typesAndDigestTitlesComeFromOneSource() {
        assertEquals(NotificationRoute.TITLES.size(), NotificationRoute.TYPES.size());
        assertEquals(List.copyOf(NotificationRoute.TITLES.keySet()), NotificationRoute.TYPES);
        for (String type : NotificationRoute.TYPES) {
            assertTrue(NotificationMailRouter.subject(type, 1).contains(NotificationRoute.TITLES.get(type)), type);
        }
    }

    @Test
    void fakeRelayAcceptsOneDigestWithoutAuthentication() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<String> received = CompletableFuture.supplyAsync(() -> {
                try (var socket = server.accept();
                        var in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                        var out = new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8)) {
                    out.write("220 synthetic relay\r\n"); out.flush();
                    StringBuilder message = new StringBuilder();
                    boolean data = false;
                    for (String line; (line = in.readLine()) != null;) {
                        if (data) {
                            if (line.equals(".")) { out.write("250 accepted\r\n"); out.flush(); data = false; }
                            else message.append(line).append('\n');
                        } else if (line.startsWith("EHLO") || line.startsWith("MAIL FROM") || line.startsWith("RCPT TO")) {
                            out.write("250 ok\r\n"); out.flush();
                        } else if (line.equals("DATA")) {
                            data = true; out.write("354 send data\r\n"); out.flush();
                        } else if (line.equals("QUIT")) {
                            out.write("221 bye\r\n"); out.flush(); break;
                        } else throw new AssertionError("unexpected SMTP command");
                    }
                    return message.toString();
                } catch (Exception e) { throw new RuntimeException(e); }
            });
            SmtpRelaySender.send(settings(server.getLocalPort()), List.of("admin@example.test"),
                    NotificationMailRouter.subject("admin_event", 1), NotificationMailRouter.digest(List.of("one synthetic event")));
            assertTrue(received.join().contains("one synthetic event"));
        }
    }

    /** Two due types (admin_event for one set, job_failure for another unless {@code sameRecipients}), recording SQL and mails. */
    private static DSLContext twoTypes(boolean sameRecipients, List<String> updates) {
        DSLContext create = DSL.using(SQLDialect.POSTGRES);
        return DSL.using(new MockConnection(ctx -> {
            String sql = ctx.sql();
            Result<Record> result;
            if (sql.contains("from notification_routes order by type")) {
                result = rows(create, new String[] { "type", "enabled", "recipients", "watermark_audit", "watermark_time" },
                        new String[] { "admin_event", "true", "admin@example.test", "10", AT },
                        new String[] { "job_failure", "true", sameRecipients ? "ADMIN@example.test" : "ops@example.test", "10", AT });
            } else if (sql.contains("from audit_log")) {
                result = rows(create, new String[] { "audit_id", "action_id", "row_pk", "occurred_at" },
                        new String[] { "11", "role_binding_create", "synthetic-role", "2026-09-27 10:01:00" });
            } else if (sql.contains("from jobs j")) {
                result = rows(create, new String[] { "job_id", "job_type", "terminal_reason", "finished_at", "device_name" },
                        new String[] { "job-1", "inventory", "synthetic failure", "2026-09-27 10:01:00", "FW-TANGO-04" });
            } else {
                if (sql.startsWith("update notification_routes")) updates.add(sql + " " + java.util.Arrays.toString(ctx.bindings()));
                result = rows(create, new String[] { "empty" });
            }
            return new MockResult[] { new MockResult(result.size(), result) };
        }), SQLDialect.POSTGRES);
    }

    private record Sent(List<String> recipients, String subject, String text, String html) {}

    private static NotificationMailRouter.Mailer recording(List<Sent> sent) {
        return new NotificationMailRouter.Mailer() {
            @Override
            public void send(NotificationSettings s, List<String> r, String subject, String body) {
                sent.add(new Sent(r, subject, body, body));
            }

            @Override
            public void send(NotificationSettings s, List<String> r, String subject, String text, String html) {
                sent.add(new Sent(r, subject, text, html));
            }
        };
    }

    @Test
    void twoTypesDueInOneCycleLeaveInOneCombinedMailWithTwoSections() {
        List<String> updates = new ArrayList<>();
        List<Sent> sent = new ArrayList<>();
        NotificationMailRouter.tick(twoTypes(true, updates), settings(25), NotificationIdentity.raw(), recording(sent));
        assertEquals(1, sent.size());
        Sent mail = sent.getFirst();
        assertEquals(MailBrand.name() + " – 2 alert(s): Other job failures x 1, Administration changes x 1", mail.subject());
        assertTrue(mail.text().contains("==== Other job failures x 1") && mail.text().contains("==== Administration changes x 1"),
                mail.text());
        assertTrue(mail.text().indexOf("Other job failures x 1") < mail.text().indexOf("Administration changes x 1"));
        assertTrue(mail.html().contains("Other job failures x 1") && mail.html().contains("Administration changes x 1"));
        assertTrue(mail.text().contains("FW-TANGO-04"), mail.text());
        // Each type keeps its own watermark, both advanced because the one mail carried both.
        assertEquals(2, updates.stream().filter(u -> u.contains("watermark_audit")).count(), updates.toString());
    }

    @Test
    void differentRecipientSetsGetTheirOwnMailAndNothingLeaksAcrossSets() {
        List<Sent> sent = new ArrayList<>();
        NotificationMailRouter.tick(twoTypes(false, new ArrayList<>()), settings(25), NotificationIdentity.raw(), recording(sent));
        assertEquals(2, sent.size());
        for (Sent mail : sent) {
            assertEquals(1, mail.recipients().size());
            boolean admin = mail.recipients().contains("admin@example.test");
            assertTrue(mail.subject().contains(admin ? "Administration changes" : "Other job failures"), mail.subject());
            assertFalse(mail.subject().contains(admin ? "Other job failures" : "Administration changes"), mail.subject());
            assertFalse(mail.text().contains(admin ? "Other job failures" : "Administration changes"), mail.text());
        }
    }

    @Test
    void aSendFailureAdvancesNoWatermarkOfTheTypesThatMailCarried() {
        List<String> updates = new ArrayList<>();
        NotificationMailRouter.tick(twoTypes(true, updates), settings(25), NotificationIdentity.raw(),
                (settings, recipients, subject, body) -> {
                    throw new IOException("synthetic refusal");
                });
        assertEquals(0, updates.stream().filter(u -> u.contains("watermark_audit")).count(), updates.toString());
        assertTrue(updates.stream().anyMatch(u -> u.contains("last_error") && u.contains("job_failure")));
        assertTrue(updates.stream().anyMatch(u -> u.contains("last_error") && u.contains("admin_event")));
    }

    @Test
    void aFailedMailOfOneRecipientSetDoesNotHoldBackTheOtherSet() {
        List<String> updates = new ArrayList<>();
        NotificationMailRouter.tick(twoTypes(false, updates), settings(25), NotificationIdentity.raw(),
                (settings, recipients, subject, body) -> {
                    if (recipients.contains("ops@example.test")) throw new IOException("synthetic refusal");
                });
        assertEquals(1, updates.stream().filter(u -> u.contains("watermark_audit")).count(), updates.toString());
        assertTrue(updates.stream().anyMatch(u -> u.contains("last_error") && u.contains("job_failure")));
    }

    @Test
    void perTypeModeKeepsOneMailPerTypeWithTheEarlierSubject() {
        List<Sent> sent = new ArrayList<>();
        NotificationMailRouter.tick(twoTypes(true, new ArrayList<>()), settings(25).withMailMode("per_type"),
                NotificationIdentity.raw(), recording(sent));
        assertEquals(2, sent.size());
        assertTrue(sent.stream().anyMatch(m -> m.subject().equals(MailBrand.name() + " – Administration changes: 1 event(s)")),
                sent.toString());
        assertTrue(sent.stream().anyMatch(m -> m.subject().equals(MailBrand.name() + " – Other job failures: 1 event(s)")));
    }

    @Test
    void combinedSectionOrderNamesEveryNotificationTypeExactlyOnce() {
        assertEquals(new java.util.HashSet<>(NotificationRoute.TYPES), new java.util.HashSet<>(NotificationMailRouter.COMBINED_ORDER));
        assertEquals(NotificationRoute.TYPES.size(), NotificationMailRouter.COMBINED_ORDER.size());
        assertTrue(NotificationMailRouter.COMBINED_ORDER.indexOf("backup_failure")
                < NotificationMailRouter.COMBINED_ORDER.indexOf("admin_event"), "most severe first");
    }

    @Test
    void mailModeDefaultsToCombinedAndRefusesUnknownValues() {
        assertFalse(settings(25).perTypeMail());
        assertEquals("combined", settings(25).mailMode());
        assertTrue(settings(25).withMailMode("per_type").perTypeMail());
        assertTrue(settings(25).withMailMode("weekly").problems().stream().anyMatch(p -> p.contains("mail mode")));
        assertTrue(settings(25).problems().stream().noneMatch(p -> p.contains("mail mode")));
    }

    @Test
    void testMailPerTypeStillRendersTheSingleTypeTemplate() {
        var sample = NotificationMailTemplate.renderSample("backup_failure");
        assertTrue(sample.subject().contains("Backup failures"), sample.subject());
        assertTrue(sample.subject().endsWith("event(s)"), sample.subject());
    }

    private static NotificationSettings settings(int port) {
        return new NotificationSettings(false, null, 514, "udp", 16, true, "localhost", port, false,
                "nexus@example.test", "default@example.test", false, false, null);
    }
}
