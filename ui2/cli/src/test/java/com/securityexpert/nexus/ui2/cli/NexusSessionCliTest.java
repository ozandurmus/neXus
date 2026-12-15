package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

/** cli_parity_for_every_ui_action: the CLI is the screen's calls -- same routes, same cookie, same CSRF token. */
class NexusSessionCliTest {

    @Test
    void aStoredSessionIsSentAsTheScreenWouldSendIt(@TempDir Path home) throws Exception {
        AtomicReference<String> cookie = new AtomicReference<>();
        AtomicReference<String> csrf = new AtomicReference<>();
        AtomicReference<String> body = new AtomicReference<>();
        AtomicReference<String> path = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            cookie.set(exchange.getRequestHeaders().getFirst("Cookie"));
            csrf.set(exchange.getRequestHeaders().getFirst("X-CSRF-Token"));
            path.set(exchange.getRequestURI().toString());
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"job_id\":\"j-1\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(202, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertTrue(Files.exists(home.resolve("session.json")));

            int exit = cli.run(new String[] {"backup-run", "dev-1", "DR drill SEC-4091", "snapshot"});

            assertEquals(0, exit);
            assertEquals("/devices/dev-1/backup/collect", path.get());
            assertEquals("ui2_session=opaque-cookie", cookie.get());
            assertEquals("csrf-9", csrf.get(), "a non-GET carries the CSRF token exactly like the browser");
            assertTrue(body.get().contains("\"reason\":\"DR drill SEC-4091\"") && body.get().contains("\"type\":\"snapshot\""), body.get());
        } finally {
            server.stop(0);
        }
    }

    /** V180 / PO 2026-10-30: "Accept new size" has CLI parity -- the card's route, the reason only, the CSRF token. */
    @Test
    void backupSizeAcceptPostsTheCardsRouteWithTheReasonOnly(@TempDir Path home) throws Exception {
        AtomicReference<String> request = new AtomicReference<>();
        AtomicReference<String> csrf = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            csrf.set(exchange.getRequestHeaders().getFirst("X-CSRF-Token"));
            request.set(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"status\":\"ACCEPTED\",\"resolved\":2}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));

            assertEquals(0, cli.run(new String[] {"backup-size-accept", "dev-00000001", "local logs are now part of the backup"}));

            assertEquals("POST /api/v2/backups/deviations/size-anomalies/dev-00000001/accept "
                    + "{\"reason\":\"local logs are now part of the backup\"}", request.get());
            assertEquals("csrf-9", csrf.get());

            assertEquals(0, cli.run(new String[] {"backup-deviations"}));
            assertTrue(request.get().startsWith("GET /api/v2/backups/deviations "), request.get());

            // The Backups major-change window setting: a GET, and a PUT with a number or "default" = 7; usage errors send nothing.
            assertEquals(0, cli.run(new String[] {"backup-deviation-settings"}));
            assertTrue(request.get().startsWith("GET /api/v2/backups/deviations/settings "), request.get());
            assertEquals(0, cli.run(new String[] {"backup-deviation-settings-set", "window_days=14"}));
            assertEquals("PUT /api/v2/backups/deviations/settings {\"window_days\":14}", request.get());
            assertEquals(0, cli.run(new String[] {"backup-deviation-settings-set", "window_days=default"}));
            assertEquals("PUT /api/v2/backups/deviations/settings {\"window_days\":7}", request.get());
            request.set("untouched");
            for (String[] bad : new String[][] {{"backup-deviation-settings", "extra"}, {"backup-deviation-settings-set"},
                    {"backup-deviation-settings-set", "14"}, {"backup-deviation-settings-set", "window_days=abc"},
                    {"backup-deviation-settings-set", "window_days=-3"}, {"backup-deviation-settings-set", "window_days=7", "x"}}) {
                assertEquals(2, cli.run(bad), String.join(" ", bad));
            }
            assertEquals("untouched", request.get(), "a usage error sends nothing");
        } finally {
            server.stop(0);
        }
    }

    /** V225: the per-store quota has CLI parity -- the screen's routes; "clear" sends null (unlimited). */
    @Test
    void backupStoreQuotaCommandsCallTheScreenRoutes(@TempDir Path home) throws Exception {
        AtomicReference<String> request = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            request.set(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"stores\":[]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));

            assertEquals(0, cli.run(new String[] {"backup-store-quotas"}));
            assertTrue(request.get().startsWith("GET /api/v2/backups/store-quotas "), request.get());
            assertEquals(0, cli.run(new String[] {"backup-store-quota-set", "check_point", "1073741824"}));
            assertEquals("PUT /api/v2/backups/store-quotas/check_point {\"quota_bytes\":1073741824}", request.get());
            assertEquals(0, cli.run(new String[] {"backup-store-quota-set", "check_point", "clear"}));
            assertEquals("PUT /api/v2/backups/store-quotas/check_point {\"quota_bytes\":null}", request.get());
        } finally {
            server.stop(0);
        }
    }

    /** PO 2026-10-20: the CLI's acknowledgement is the same header the screen sends after its confirm dialog. */
    @Test
    void businessHoursAcknowledgementFlagSendsTheHeaderAndTheRefusalIsPrintedPlainly(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String ack = exchange.getRequestHeaders().getFirst("X-Nexus-Business-Hours-Ack");
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " ack=" + ack + " "
                    + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            boolean confirmed = "true".equals(ack);
            byte[] out = (confirmed ? "{\"job_id\":\"j-1\"}" : "{\"code\":\"BUSINESS_HOURS_CONFIRM_REQUIRED\","
                    + "\"message\":\"Business hours (08:00-20:00 GMT+3). This sends commands to the device. Continue?\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(confirmed ? 202 : 409, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        java.io.PrintStream err = System.err;
        var captured = new java.io.ByteArrayOutputStream();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            System.setErr(new java.io.PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(1, cli.run(new String[] {"inventory-collect", "dev-1"}));
            String printed = captured.toString(StandardCharsets.UTF_8);
            assertTrue(printed.startsWith("BUSINESS_HOURS_CONFIRM_REQUIRED: Business hours"), printed);
            assertTrue(printed.contains("--business-hours-ack"), printed);

            NexusSessionCli acknowledged = new NexusSessionCli(home);
            assertEquals(0, acknowledged.run(new String[] {"--business-hours-ack", "inventory-collect", "dev-1"}));
            assertEquals(0, acknowledged.run(new String[] {"readiness-run", "3f2a1b4c-0000-4000-8000-000000000001",
                    "3f2a1b4c-0000-4000-8000-000000000002", "palo_alto", "--business-hours-ack"}));
            assertEquals(0, acknowledged.run(new String[] {"policy-collect", "source-1", "FULL", "--business-hours-ack"}));
            assertTrue(acknowledged.businessHoursAck());
            assertEquals("POST /devices/dev-1/inventory/collect ack=null {}", calls.get(0));
            assertEquals("POST /devices/dev-1/inventory/collect ack=true {}", calls.get(1));
            assertEquals("POST /api/v2/pan-failover/units/3f2a1b4c-0000-4000-8000-000000000002/readiness ack=true "
                    + "{\"clusterId\":\"3f2a1b4c-0000-4000-8000-000000000001\",\"unitId\":\"3f2a1b4c-0000-4000-8000-000000000002\"}",
                    calls.get(2));
            assertEquals("POST /api/v2/policy/sources/source-1/collect ack=true {\"mode\":\"FULL\"}", calls.get(3));
        } finally {
            System.setErr(err);
            server.stop(0);
        }
    }

    /** V203: CLI parity for Administration > Platform > Scheduled jobs -- the screen's routes, body and acknowledgement. */
    @Test
    void scheduleCommandsCallTheScreenRoutesAndAnUnknownFamilySendsNothing(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " ack="
                    + exchange.getRequestHeaders().getFirst("X-Nexus-Business-Hours-Ack") + " csrf="
                    + exchange.getRequestHeaders().getFirst("X-CSRF-Token") + " "
                    + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"schedules"}));
            assertEquals(0, cli.run(new String[] {"schedule-set", "ha_readiness", "off", "Pilot week", "--business-hours-ack"}));
            assertEquals(0, new NexusSessionCli(home).run(new String[] {"schedule-set", "ha_readiness", "on", "Pilot over"}));
            assertTrue(new NexusSessionCli(home).run(new String[] {"schedule-set", "cluster_diff", "off", "Not a family"}) != 0);
            assertTrue(new NexusSessionCli(home).run(new String[] {"schedule-set", "ha_readiness", "maybe", "Bad state"}) != 0);
            assertEquals(java.util.List.of(
                    "GET /api/v2/config/scheduled-jobs ack=null csrf=null ",
                    "PUT /api/v2/config/scheduled-jobs/ha_readiness ack=true csrf=csrf-9 {\"enabled\":false,\"reason\":\"Pilot week\"}",
                    "PUT /api/v2/config/scheduled-jobs/ha_readiness ack=null csrf=csrf-9 {\"enabled\":true,\"reason\":\"Pilot over\"}"),
                    calls);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void systemLogMeasurementCommandsCallTheScreenRoutes(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"syslog-measure-start"}));
            assertEquals(0, cli.run(new String[] {"syslog-measurements"}));
            assertEquals(0, cli.run(new String[] {"syslog-measurements", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-measurements", "vendor=check_point", "source=cp_syslog_measure_ls_sa", "limit=50"}));
            assertEquals(0, cli.run(new String[] {"syslog-measurements", "dev-1", "vendor=check_point"}));
            assertEquals(0, cli.run(new String[] {"syslog-collect-start"}));
            assertEquals(0, cli.run(new String[] {"syslog-collect-start", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-spike-review", "dev-1"}));
            assertEquals(java.util.List.of("POST /api/v2/diagnostics/system-log-measurements/start",
                    "GET /api/v2/diagnostics/system-log-measurements",
                    "GET /api/v2/diagnostics/system-log-measurements?device_id=dev-1",
                    "GET /api/v2/diagnostics/system-log-measurements?vendor=check_point&source=cp_syslog_measure_ls_sa&limit=50",
                    "GET /api/v2/diagnostics/system-log-measurements?device_id=dev-1&vendor=check_point",
                    "POST /api/v2/system-logs/collect", "POST /api/v2/system-logs/collect",
                    "POST /api/v2/diagnostics/system-log-measurements/spike-layout-review"), calls);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void logSuppressionCommandsCallTheSuppressionRoutesAndWriteNeedsYes(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.List<String> bodies = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            String id = "00000000-0000-0000-0000-000000000001";
            assertEquals(0, cli.run(new String[] {"log-suppress", "hw.edac.ce", "FW-TANGO-04,FW-JULIET-06", "30", "known", "noise", "--yes"}));
            assertEquals(0, cli.run(new String[] {"log-suppress", "hw.edac.ce", "cohort:check_point:cp_messages", "30", "known noise", "--yes"}));
            assertEquals(0, cli.run(new String[] {"log-suppressions"}));
            assertEquals(0, cli.run(new String[] {"log-suppressions", "--expired"}));
            assertEquals(0, cli.run(new String[] {"log-unsuppress", id, "no longer noise", "--yes"}));
            assertEquals(java.util.List.of("POST /api/v2/log-suppressions", "POST /api/v2/log-suppressions", "GET /api/v2/log-suppressions",
                    "GET /api/v2/log-suppressions?include=expired", "POST /api/v2/log-suppressions/" + id + "/revoke"), calls);
            assertEquals("{\"rule_key\":\"hw.edac.ce\",\"device_ids\":[\"FW-TANGO-04\",\"FW-JULIET-06\"],\"days\":30,\"reason\":\"known noise\"}",
                    bodies.get(0));
            assertEquals("{\"rule_key\":\"hw.edac.ce\",\"scope\":\"COHORT\",\"vendor\":\"check_point\",\"source_key\":\"cp_messages\",\"days\":30,\"reason\":\"known noise\"}", bodies.get(1));
            assertEquals("{\"reason\":\"no longer noise\"}", bodies.get(4));
            calls.clear();
            // no --yes, a bad id, no reason, a bad day count, a bad flag: refused before any call
            assertEquals(2, cli.run(new String[] {"log-suppress", "hw.edac.ce", "FW-TANGO-04", "30", "reason"}));
            assertEquals(2, cli.run(new String[] {"log-suppress", "hw.edac.ce", "FW-TANGO-04", "many", "reason", "--yes"}));
            assertEquals(2, cli.run(new String[] {"log-suppress", "hw.edac.ce", "FW/TANGO", "30", "reason", "--yes"}));
            assertEquals(2, cli.run(new String[] {"log-suppress", "hw.edac.ce", "FW-TANGO-04", "30", "--yes"}));
            assertEquals(2, cli.run(new String[] {"log-suppress", "hw.edac.ce", "cohort:Check Point:cp_messages", "30", "reason", "--yes"}));
            assertEquals(2, cli.run(new String[] {"log-suppress", "hw.edac.ce", "cohort:check_point", "30", "reason", "--yes"}));
            assertEquals(2, cli.run(new String[] {"log-suppress", "bad key", "FW-TANGO-04", "30", "reason", "--yes"}));
            assertEquals(2, cli.run(new String[] {"log-unsuppress", id, "reason"}));
            assertEquals(2, cli.run(new String[] {"log-unsuppress", "../x", "reason", "--yes"}));
            assertEquals(2, cli.run(new String[] {"log-suppressions", "--all"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void logReviewSampleCommandsCallTheReviewSampleRoutesAndRefuseBadInputBeforeACall(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.List<String> bodies = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            String id = "00000000-0000-0000-0000-000000000001";
            String finding = "0123456789abcdef0123456789abcdef";
            String base = "/api/v2/log-findings/review-samples";
            assertEquals(0, cli.run(new String[] {"log-review-sample-draw", "2026-11-08", "2026-12-05", "seed=42"}));
            assertEquals(0, cli.run(new String[] {"log-review-sample-draw", "2026-11-08", "2026-12-05"}));
            assertEquals(0, cli.run(new String[] {"log-review-sample-list"}));
            assertEquals(0, cli.run(new String[] {"log-review-sample", id}));
            assertEquals(0, cli.run(new String[] {"log-review-sample-label", id, finding, "ACTIONABLE"}));
            assertEquals(0, cli.run(new String[] {"log-review-sample-result", id}));
            assertEquals(java.util.List.of("POST " + base, "POST " + base, "GET " + base, "GET " + base + "/" + id,
                    "PUT " + base + "/" + id + "/label", "GET " + base + "/" + id + "/result"), calls);
            assertEquals("{\"period_from\":\"2026-11-08\",\"period_to\":\"2026-12-05\",\"seed\":42}", bodies.get(0));
            assertEquals("{\"period_from\":\"2026-11-08\",\"period_to\":\"2026-12-05\"}", bodies.get(1));
            assertEquals("{\"finding_id\":\"" + finding + "\",\"label\":\"ACTIONABLE\"}", bodies.get(4));
            calls.clear();
            // a bad date, a bad seed, a bad id, a label word outside the four, a free text: usage, never a call
            assertEquals(2, cli.run(new String[] {"log-review-sample-draw", "2026-11-08"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample-draw", "yesterday", "2026-12-05"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample-draw", "2026-11-08", "2026-12-05", "seed=many"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample-draw", "2026-11-08", "2026-12-05", "42"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample", "../x"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample-result", "not-an-id"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample-label", id, finding, "MAYBE"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample-label", id, "not-a-finding", "NOISE"}));
            assertEquals(2, cli.run(new String[] {"log-review-sample-label", id, finding, "NOISE", "because"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void logDetectionCommandsCallTheFindingRoutes(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.List<String> bodies = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            String id = "0123456789abcdef0123456789abcdef";
            assertEquals(0, cli.run(new String[] {"log-findings"}));
            assertEquals(0, cli.run(new String[] {"log-findings", "dev-1", "severity=ATTENTION", "days=3"}));
            assertEquals(0, cli.run(new String[] {"log-finding", id}));
            assertEquals(0, cli.run(new String[] {"log-finding-ack", id, "known", "DIMM"}));
            assertEquals(0, cli.run(new String[] {"log-coverage", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"log-chips"}));
            assertEquals(0, cli.run(new String[] {"log-budget"}));
            assertEquals(0, cli.run(new String[] {"log-budget", "days=7"}));
            assertEquals(0, cli.run(new String[] {"log-budget", "days=28"}));
            assertEquals(0, cli.run(new String[] {"log-retention"}));
            assertEquals(0, cli.run(new String[] {"log-detection"}));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "enabled=true", "shadow_days=14"}));
            assertEquals(java.util.List.of(
                    "GET /api/v2/log-findings", "GET /api/v2/log-findings?device_id=dev-1&severity=ATTENTION&days=3",
                    "GET /api/v2/log-findings/" + id, "POST /api/v2/log-findings/" + id + "/acknowledge",
                    "GET /api/v2/log-findings/coverage?device_id=dev-1", "GET /api/v2/log-findings/chips",
                    "GET /api/v2/log-findings/budget", "GET /api/v2/log-findings/budget?window_days=7",
                    "GET /api/v2/log-findings/budget?window_days=28", "GET /api/v2/log-findings/retention", "GET /api/v2/config/log-detection",
                    "PUT /api/v2/config/log-detection"), calls);
            assertEquals("{\"note\":\"known DIMM\"}", bodies.get(3));
            assertEquals("{\"enabled\":true,\"shadow_days\":14}", bodies.get(bodies.size() - 1));
            calls.clear();
            assertEquals(2, cli.run(new String[] {"log-finding", "../x"}));
            assertEquals(2, cli.run(new String[] {"log-coverage"}));
            assertEquals(2, cli.run(new String[] {"log-findings", "dev-1", "dev-2"}));
            assertEquals(2, cli.run(new String[] {"log-detection-set"}));
            assertEquals(2, cli.run(new String[] {"log-budget", "days=5"}));
            assertEquals(2, cli.run(new String[] {"log-budget", "7"}));
            assertEquals(2, cli.run(new String[] {"log-budget", "days=7", "days=14"}));
            assertEquals(2, cli.run(new String[] {"log-catalog-freeze", "../cat-1"}));
            assertTrue(calls.isEmpty(), calls.toString());
            // P2: the template catalog and the P2 switch
            assertEquals(0, cli.run(new String[] {"log-detection-set", "p2_enabled=true"}));
            assertEquals("{\"p2_enabled\":true}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "notify_critical=true"}));
            assertEquals("{\"notify_critical\":true}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "notify_critical=false"}));
            assertEquals("{\"notify_critical\":false}", bodies.get(bodies.size() - 1));
            // V340: the tuning numbers travel under the keys the route reads; the short CLI names are only a spelling
            assertEquals(0, cli.run(new String[] {"log-detection-set", "fleet_min_devices=2", "budget_median=2", "budget_p95=8",
                    "budget_fleet_day=40"}));
            assertEquals("{\"fleet_finding_min_devices\":2,\"budget_median_device_week\":2,\"budget_p95_device_week\":8,"
                    + "\"budget_fleet_day\":40}", bodies.get(bodies.size() - 1));
            // the fleet finding first-seen spread in days: the short name is renamed, the number travels as a whole number
            assertEquals(0, cli.run(new String[] {"log-detection-set", "fleet_spread_days=3"}));
            assertEquals("{\"fleet_finding_spread_days\":3}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "fleet_min_devices=2", "fleet_spread_days=1"}));
            assertEquals("{\"fleet_finding_min_devices\":2,\"fleet_finding_spread_days\":1}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "budget_fleet_day=25"}));
            assertEquals("{\"budget_fleet_day\":25}", bodies.get(bodies.size() - 1));
            // V383: whole percent on the command line, basis points of lines on the wire; the range is checked before any call
            int callsBefore = calls.size();
            assertEquals(0, cli.run(new String[] {"log-detection-set", "unparsed_share_pct=3"}));
            assertEquals("{\"unparsed_share_bp\":300}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "unparsed_share_pct=50", "fleet_spread_days=2"}));
            assertEquals("{\"unparsed_share_bp\":5000,\"fleet_finding_spread_days\":2}", bodies.get(bodies.size() - 1));
            int callsAfterValid = calls.size();
            for (String bad : new String[] {"unparsed_share_pct=0", "unparsed_share_pct=51", "unparsed_share_pct=4.5", "unparsed_share_pct=x"}) {
                assertEquals(2, cli.run(new String[] {"log-detection-set", bad}), bad);
            }
            assertEquals(callsAfterValid, calls.size(), "a refused percentage makes no call");
            // V384: the two card thresholds; the CLI spelling of the disk one is card_io_threshold, the wire key is card_io_error_threshold
            assertEquals(0, cli.run(new String[] {"log-detection-set", "card_ce_threshold=5", "card_io_threshold=2"}));
            assertEquals("{\"card_ce_threshold\":5,\"card_io_error_threshold\":2}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "card_io_threshold=1", "unparsed_share_pct=5"}));
            assertEquals("{\"card_io_error_threshold\":1,\"unparsed_share_bp\":500}", bodies.get(bodies.size() - 1));
            // V387: the incident gap keeps its own name on the wire; the range is the server's rule, the CLI sends the whole number as typed
            assertEquals(0, cli.run(new String[] {"log-detection-set", "incident_gap_minutes=15"}));
            assertEquals("{\"incident_gap_minutes\":15}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "incident_gap_minutes=240", "card_io_threshold=2"}));
            assertEquals("{\"incident_gap_minutes\":240,\"card_io_error_threshold\":2}", bodies.get(bodies.size() - 1));
            // V390: the expected window keeps its own name on the wire; the range is the server's rule
            assertEquals(0, cli.run(new String[] {"log-detection-set", "expected_window_minutes=60"}));
            assertEquals("{\"expected_window_minutes\":60}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "expected_window_minutes=240", "incident_gap_minutes=15"}));
            assertEquals("{\"expected_window_minutes\":240,\"incident_gap_minutes\":15}", bodies.get(bodies.size() - 1));
            calls.subList(callsBefore, calls.size()).clear();
            // V356: the retention ages travel under their own key names through the same body path
            assertEquals(0, cli.run(new String[] {"log-detection-set", "retention_event_count_days=45", "retention_keep_days=365"}));
            assertEquals("{\"retention_event_count_days\":45,\"retention_keep_days\":365}", bodies.get(bodies.size() - 1));
            assertEquals(0, cli.run(new String[] {"log-detection-set", "retention_keep_days=90"}));
            assertEquals("{\"retention_keep_days\":90}", bodies.get(bodies.size() - 1));
            calls.subList(calls.size() - 4, calls.size()).clear(); // two more writes since the fleet spread rows
            assertEquals(2, cli.run(new String[] {"log-detection-set", "fleet_min_devices"}));
            calls.subList(calls.size() - 2, calls.size()).clear();
            calls.subList(calls.size() - 2, calls.size()).clear();
            assertEquals(0, cli.run(new String[] {"log-catalog"}));
            assertEquals(0, cli.run(new String[] {"log-catalog-diff", "cat-2", "cat-1"}));
            assertEquals(0, cli.run(new String[] {"log-catalog-build", "from=2026-10-09", "to=2026-11-05"}));
            assertEquals(0, cli.run(new String[] {"log-catalog-freeze", "cat-2"}));
            assertEquals(java.util.List.of("PUT /api/v2/config/log-detection", "GET /api/v2/config/log-detection/catalogs",
                    "GET /api/v2/config/log-detection/catalogs/cat-2?from=cat-1", "POST /api/v2/config/log-detection/catalogs",
                    "POST /api/v2/config/log-detection/catalogs/cat-2/freeze"), calls);
            assertTrue(bodies.contains("{\"p2_enabled\":true}"), bodies.toString());
            assertTrue(bodies.contains("{\"from\":\"2026-10-09\",\"to\":\"2026-11-05\"}"), bodies.toString());
            // P2: reclassify a template of a DRAFT version (design section 7.3)
            calls.clear();
            bodies.clear();
            String tid = "t" + "0".repeat(30) + "1";
            assertEquals(0, cli.run(new String[] {"log-templates-draft", "cat-2"}));
            assertEquals(0, cli.run(new String[] {"log-templates-draft", "cat-2", "cp_messages", "link down", "limit=20"}));
            assertEquals(0, cli.run(new String[] {"log-template-reclassify", "cat-2", tid, "s=0.4", "class=UNCLASSED",
                    "reason=routine", "link", "flap"}));
            assertEquals(java.util.List.of("GET /api/v2/config/log-detection/catalogs/cat-2/templates",
                    "GET /api/v2/config/log-detection/catalogs/cat-2/templates?source=cp_messages&q=link+down&limit=20",
                    "POST /api/v2/config/log-detection/catalogs/cat-2/reclassify"), calls);
            assertEquals("{\"template_id\":\"" + tid + "\",\"s_weight\":0.4,\"template_class\":\"UNCLASSED\",\"reason\":\"routine link flap\"}",
                    bodies.get(bodies.size() - 1));
            calls.clear();
            assertEquals(2, cli.run(new String[] {"log-template-reclassify", "cat-2", tid, "s=0.4"}));
            assertEquals(2, cli.run(new String[] {"log-template-reclassify", "cat-2", tid, "s=high", "reason=x"}));
            assertEquals(2, cli.run(new String[] {"log-templates-draft", "../cat-2"}));
            assertEquals(2, cli.run(new String[] {"log-template-reclassify", "cat-2", "../x", "s=0.4", "reason=routine"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    /** The log findings body is printed as served, so the additive {@code cards} array reaches the operator (PO P1 CLI parity). */
    @Test
    void logFindingsPrintsTheCardsArrayOfTheBody(@TempDir Path home) throws Exception {
        String served = "{\"findings\":[],\"cards\":[{\"card_id\":\"card.memory.dimm\",\"state\":\"RAISED\",\"severity\":\"ATTENTION\","
                + "\"labels\":[\"PROVISIONAL_CAP\"],\"finding_ids\":[\"a\"]}],\"cards_complete\":true}";
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte[] out = served.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        java.io.PrintStream realOut = System.out;
        java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            System.setOut(new java.io.PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(0, cli.run(new String[] {"log-findings", "FW-TANGO-04"}));
        } finally {
            System.setOut(realOut);
            server.stop(0);
        }
        String printed = captured.toString(StandardCharsets.UTF_8);
        assertTrue(printed.contains("\"cards\":[{\"card_id\":\"card.memory.dimm\""), printed);
        assertTrue(printed.contains("PROVISIONAL_CAP"), printed);
    }

    @Test
    void systemLogReadCommandsCallTheScreenRoutes(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.List<String> bodies = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"syslog-sources", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-chunks", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-chunks", "dev-1", "cp_messages"}));
            assertEquals(0, cli.run(new String[] {"syslog-chunks", "dev-1", "2026-10-17"}));
            assertEquals(0, cli.run(new String[] {"syslog-chunks", "dev-1", "cp_messages", "2026-10-17"}));
            assertEquals(0, cli.run(new String[] {"syslog-gaps"}));
            assertEquals(0, cli.run(new String[] {"syslog-gaps", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-crash-files"}));
            assertEquals(0, cli.run(new String[] {"syslog-crash-files", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-hcp", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-health"}));
            assertEquals(0, cli.run(new String[] {"syslog-spike-data", "dev-1"}));
            assertEquals(0, cli.run(new String[] {"syslog-settings"}));
            assertEquals(0, cli.run(new String[] {"syslog-settings-set", "spike_data_enabled=true", "raw_retention_days=45"}));
            assertEquals(java.util.List.of(
                    "GET /api/v2/system-logs/dev-1/sources",
                    "GET /api/v2/system-logs/dev-1/chunks",
                    "GET /api/v2/system-logs/dev-1/chunks?source=cp_messages",
                    "GET /api/v2/system-logs/dev-1/chunks?day=2026-10-17",
                    "GET /api/v2/system-logs/dev-1/chunks?source=cp_messages&day=2026-10-17",
                    "GET /api/v2/system-logs/gaps", "GET /api/v2/system-logs/gaps?deviceId=dev-1",
                    "GET /api/v2/system-logs/crash-files", "GET /api/v2/system-logs/crash-files?deviceId=dev-1",
                    "GET /api/v2/system-logs/dev-1/hcp", "GET /api/v2/system-logs/health", "GET /api/v2/system-logs/dev-1/spike-data",
                    "GET /api/v2/config/system-logs", "PUT /api/v2/config/system-logs"), calls);
            // syslog-settings-set sends the screen's PUT body: booleans and whole numbers typed, in the order given.
            assertEquals("{\"spike_data_enabled\":true,\"raw_retention_days\":45}", bodies.get(bodies.size() - 1));
            // The three Device health thresholds go through the same typed body, whole numbers in the order given.
            assertEquals(0, cli.run(new String[] {"syslog-settings-set", "health_cpu_p95_threshold_percent=90",
                    "health_cpu_days_critical=2", "health_restarts_per_hour_attention=5"}));
            assertEquals("PUT /api/v2/config/system-logs", calls.get(calls.size() - 1));
            assertEquals("{\"health_cpu_p95_threshold_percent\":90,\"health_cpu_days_critical\":2,\"health_restarts_per_hour_attention\":5}",
                    bodies.get(bodies.size() - 1));
            // The collection free-space guard (V392) goes through the same typed body.
            assertEquals(0, cli.run(new String[] {"syslog-settings-set", "min_free_percent=20"}));
            assertEquals("PUT /api/v2/config/system-logs", calls.get(calls.size() - 1));
            assertEquals("{\"min_free_percent\":20}", bodies.get(bodies.size() - 1));
            calls.clear();
            // identifiers are opaque tokens: a path or query fragment is refused before any call
            assertEquals(2, cli.run(new String[] {"syslog-sources", "dev-1/../../x"}));
            assertEquals(2, cli.run(new String[] {"syslog-gaps", "dev-1&x=1"}));
            assertEquals(2, cli.run(new String[] {"syslog-chunks", "dev-1", "a", "b"}));
            assertEquals(2, cli.run(new String[] {"syslog-sources"}));
            // a settings write needs at least one key=value; a bare word or an odd key is usage, never a call
            assertEquals(2, cli.run(new String[] {"syslog-settings-set"}));
            assertEquals(2, cli.run(new String[] {"syslog-settings-set", "spike_data_enabled"}));
            assertEquals(2, cli.run(new String[] {"syslog-settings-set", "Spike=true"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void syslogViewPrintsThePageToStdoutAndPagesFollowNextOffsetUntilEof(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String uri = exchange.getRequestURI().toString();
            calls.add(uri);
            boolean unmasked = uri.contains("unmasked=true");
            if (uri.contains("chunks/denied/")) {
                byte[] refusal = "{\"code\":\"SYSTEM_LOG_UNMASKED_NOT_PERMITTED\"}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(403, refusal.length);
                exchange.getResponseBody().write(refusal);
                exchange.close();
                return;
            }
            boolean second = uri.contains("offset=6");
            byte[] out = (second ? "page two\n" : "page 1\n").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("X-Syslog-Masked", String.valueOf(!unmasked));
            if (!unmasked) exchange.getResponseHeaders().add("X-Syslog-Mask-Rules", "logmask-v5");
            exchange.getResponseHeaders().add("X-Syslog-Next-Offset", second ? "15" : "6");
            exchange.getResponseHeaders().add("X-Syslog-Eof", String.valueOf(second));
            exchange.getResponseHeaders().add("X-Syslog-Lines", "1");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        java.io.PrintStream originalOut = System.out, originalErr = System.err;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(), err = new java.io.ByteArrayOutputStream();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            System.setOut(new java.io.PrintStream(out, true, StandardCharsets.UTF_8));
            System.setErr(new java.io.PrintStream(err, true, StandardCharsets.UTF_8));

            assertEquals(0, cli.run(new String[] {"syslog-view", "chunk-1"}));
            assertEquals("page 1\n", out.toString(StandardCharsets.UTF_8));
            assertTrue(err.toString(StandardCharsets.UTF_8).contains("masked=true") && err.toString(StandardCharsets.UTF_8).contains("next_offset=6"));
            assertTrue(err.toString(StandardCharsets.UTF_8).contains("masked=true rules=logmask-v5"), "the CLI names the masking rule set");
            assertEquals(java.util.List.of("/api/v2/system-logs/chunks/chunk-1/text?offset=0"), calls);

            out.reset(); err.reset(); calls.clear();
            assertEquals(0, cli.run(new String[] {"syslog-view", "chunk-1", "limit=2048", "all"}));
            assertEquals("page 1\npage two\n", out.toString(StandardCharsets.UTF_8));
            assertEquals(java.util.List.of("/api/v2/system-logs/chunks/chunk-1/text?offset=0&limit=2048",
                    "/api/v2/system-logs/chunks/chunk-1/text?offset=6&limit=2048"), calls);

            out.reset(); err.reset(); calls.clear();
            assertEquals(0, cli.run(new String[] {"syslog-view", "chunk-1", "offset=6", "unmasked"}));
            assertEquals(java.util.List.of("/api/v2/system-logs/chunks/chunk-1/text?offset=6&unmasked=true"), calls);
            assertTrue(err.toString(StandardCharsets.UTF_8).contains("audit ledger"));
            assertTrue(err.toString(StandardCharsets.UTF_8).contains("masked=false"));

            out.reset(); err.reset();
            assertEquals(3, cli.run(new String[] {"syslog-view", "denied", "unmasked"}), "a refusal is exit 3, like every 403");
            assertEquals("", out.toString(StandardCharsets.UTF_8));
            assertTrue(err.toString(StandardCharsets.UTF_8).contains("SYSTEM_LOG_UNMASKED_NOT_PERMITTED"));

            out.reset(); err.reset(); calls.clear();
            assertEquals(2, cli.run(new String[] {"syslog-view", "chunk-1", "offset=abc"}));
            assertEquals(2, cli.run(new String[] {"syslog-view", "../x"}));
            assertEquals(2, cli.run(new String[] {"syslog-view"}));
            assertTrue(calls.isEmpty());
        } finally {
            System.setOut(originalOut);
            System.setErr(originalErr);
            server.stop(0);
        }
    }

    @Test
    void withoutASessionEveryCommandRefusesBeforeAnyCall(@TempDir Path home) {
        int exit = new NexusSessionCli(home).run(new String[] {"devices"});
        assertEquals(2, exit);
    }

    @Test
    void changesCallsTheChangeFeedRouteWithTheScreenFilters(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            byte[] out = "{\"events\":[]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"changes"}));
            assertEquals(0, cli.run(new String[] {"changes", "from=2026-10-16T00:00:00Z", "kinds=USER,DEVICE_EVENT", "vendor=palo_alto", "limit=20"}));
            assertEquals(0, cli.run(new String[] {"changes", "actor=unknown"}));
            assertEquals(java.util.List.of("GET /api/v2/changes/feed",
                    "GET /api/v2/changes/feed?from=2026-10-16T00%3A00%3A00Z&kinds=USER%2CDEVICE_EVENT&vendor=palo_alto&limit=20",
                    "GET /api/v2/changes/feed?actor=unknown"), calls);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void softwareHistoryAndChangesCallTheReadRoutes(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            byte[] out = "{\"changes\":[],\"install_events\":[{\"kind\":\"JUMBO_INSTALL\",\"jumbo_take\":65}]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        java.io.PrintStream realOut = System.out;
        java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            System.setOut(new java.io.PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(0, cli.run(new String[] {"software-history", "device-1"}));
            System.setOut(realOut);
            assertTrue(captured.toString(StandardCharsets.UTF_8).contains("install_events"), "the install events are printed with the history");
            assertEquals(0, cli.run(new String[] {"software-changes"}));
            assertEquals(0, cli.run(new String[] {"software-changes", "days=30"}));
            assertEquals(java.util.List.of("GET /devices/device-1/software-history", "GET /api/v2/software-history/changes",
                    "GET /api/v2/software-history/changes?days=30"), calls);
        } finally {
            System.setOut(realOut);
            server.stop(0);
        }
    }

    @Test
    void paDeviceEventsCallsTheCaseDeviceEventsRouteWithTheFindingAndWindow(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            byte[] out = "{\"devices\":[]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            String caseId = "11111111-2222-4333-8444-555555555555";
            assertEquals(0, cli.run(new String[] {"pa-device-events", caseId}));
            assertEquals(0, cli.run(new String[] {"pa-device-events", caseId, "finding=forward:p1:p2:impactful_loss", "window_seconds=120"}));
            assertEquals(java.util.List.of("GET /api/v2/packet-analysis/cases/" + caseId + "/device-events",
                    "GET /api/v2/packet-analysis/cases/" + caseId + "/device-events?finding=forward%3Ap1%3Ap2%3Aimpactful_loss&window_seconds=120"),
                    calls);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void unknownCommandsAreNotThisClassS(@TempDir Path home) {
        assertEquals(-1, new NexusSessionCli(home).run(new String[] {"credential-list"}));
    }

    @Test
    void filtersBecomeAQueryStringAndJsonIsEscaped() {
        assertEquals("?state=FAILED&q=sftp+fetch+failed%3A+x", NexusSessionCli.queryString(new String[] {"jobs", "state=FAILED", "q=sftp fetch failed: x"}, 1));
        // Jobs of one script (the same optional script_id the Jobs screen sends), for the list and for the export.
        assertEquals("?script_id=scr-alpha-01&state=FAILED",
                NexusSessionCli.queryString(new String[] {"jobs", "script_id=scr-alpha-01", "state=FAILED"}, 1));
        java.util.LinkedHashMap<String, Object> fields = new java.util.LinkedHashMap<>();
        fields.put("reason", "say \"hi\"");
        fields.put("enabled", true);
        fields.put("n", 3);
        assertEquals("{\"reason\":\"say \\\"hi\\\"\",\"enabled\":true,\"n\":3}", NexusSessionCli.json(fields));
        assertEquals(java.util.Optional.of("tok-1"), NexusSessionCli.jsonString("{\"authenticated\":true,\"csrf_token\":\"tok-1\"}", "csrf_token"));
    }

    // ---- failover parity (Pilot status P1-6; contract section 6.3) ----------------------------------------------

    private static final String CLUSTER = "3f2a1b4c-0000-4000-8000-000000000001";
    private static final String UNIT = "3f2a1b4c-0000-4000-8000-000000000002";
    private static final String RUN = "3f2a1b4c-0000-4000-8000-000000000003";
    private static final String REQ = "3f2a1b4c-0000-4000-8000-000000000004";
    private static final String RESUME = "3f2a1b4c-0000-4000-8000-000000000005";

    /** A server that records {@code METHOD uri csrf=.. ack=.. body} and answers with {@code reply(method uri)}. */
    private static HttpServer failoverServer(java.util.List<String> calls,
            java.util.function.Function<String, String[]> reply) throws java.io.IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String key = exchange.getRequestMethod() + " " + exchange.getRequestURI();
            calls.add(key + " csrf=" + exchange.getRequestHeaders().getFirst("X-CSRF-Token")
                    + " ack=" + exchange.getRequestHeaders().getFirst("X-Nexus-Business-Hours-Ack") + " "
                    + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String[] answer = reply.apply(key);
            byte[] out = answer[1].getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(Integer.parseInt(answer[0]), out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static NexusSessionCli failoverCli(Path home, HttpServer server) throws java.io.IOException {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
        return cli;
    }

    private static final String[] OK = {"200", "{\"ok\":true}"};

    @Test
    void failoverReadCommandsCallTheScreenRoutes(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = failoverServer(calls, key -> OK);
        try {
            NexusSessionCli cli = failoverCli(home, server);
            assertEquals(0, cli.run(new String[] {"failover-summary"}));
            assertEquals(0, cli.run(new String[] {"failover-summary", "--vendor", "palo_alto"}));
            assertEquals(0, cli.run(new String[] {"failover-units", "cluster-ref-1"}));
            assertEquals(0, cli.run(new String[] {"failover-units", "--member", "dev-1", "--vendor", "palo_alto"}));
            assertEquals(0, cli.run(new String[] {"failover-incidents"}));
            assertEquals(0, cli.run(new String[] {"failover-runs", CLUSTER, UNIT}));
            assertEquals(0, cli.run(new String[] {"failover-run", RUN}));
            assertEquals(0, cli.run(new String[] {"failover-run", RUN, "--vendor", "palo_alto"}));
            assertEquals(0, cli.run(new String[] {"failover-approvals", CLUSTER, UNIT}));
            assertEquals(java.util.List.of(
                    "GET /api/v2/cp-failover/summary csrf=null ack=null ",
                    "GET /api/v2/pan-failover/summary csrf=null ack=null ",
                    "GET /api/v2/cp-failover/units?clusterRef=cluster-ref-1 csrf=null ack=null ",
                    "GET /api/v2/pan-failover/units?memberDeviceId=dev-1 csrf=null ack=null ",
                    "GET /api/v2/cp-failover/incidents csrf=null ack=null ",
                    "GET /api/v2/cp-failover/runs?clusterId=" + CLUSTER + "&unitId=" + UNIT + " csrf=null ack=null ",
                    "GET /api/v2/cp-failover/runs/" + RUN + " csrf=null ack=null ",
                    "GET /api/v2/pan-failover/runs/" + RUN + " csrf=null ack=null ",
                    "GET /api/v2/cp-failover/approvals?clusterId=" + CLUSTER + "&unitId=" + UNIT + " csrf=null ack=null "), calls);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failoverReadinessIsThePostTheScreenSendsAndCarriesTheAcknowledgement(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = failoverServer(calls, key -> OK);
        try {
            NexusSessionCli cli = failoverCli(home, server);
            assertEquals(0, cli.run(new String[] {"failover-readiness", CLUSTER, UNIT}));
            assertEquals(0, new NexusSessionCli(home).run(new String[] {"failover-readiness", CLUSTER, UNIT, "--vendor", "palo_alto",
                    "--business-hours-ack"}));
            String body = "{\"clusterId\":\"" + CLUSTER + "\",\"unitId\":\"" + UNIT + "\"}";
            assertEquals(java.util.List.of(
                    "POST /api/v2/cp-failover/units/" + UNIT + "/readiness csrf=csrf-9 ack=null " + body,
                    "POST /api/v2/pan-failover/units/" + UNIT + "/readiness csrf=csrf-9 ack=true " + body), calls);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failoverRequestApprovalPostsTheWindowReasonAndRequestId(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = failoverServer(calls, key -> OK);
        try {
            NexusSessionCli cli = failoverCli(home, server);
            assertEquals(0, cli.run(new String[] {"failover-request-approval", CLUSTER, UNIT, "--reason", "planned \"drill\"",
                    "--from", "2026-10-22T09:00:00Z", "--until", "2026-10-22T10:00:00Z", "--request-id", REQ, "--business-hours-ack"}));
            assertEquals(0, new NexusSessionCli(home).run(new String[] {"failover-request-approval", CLUSTER, UNIT,
                    "--reason", "drill", "--until", "2099-01-01T00:00:00Z"}));
            assertEquals("POST /api/v2/cp-failover/approvals csrf=csrf-9 ack=true {\"clusterId\":\"" + CLUSTER + "\",\"unitId\":\"" + UNIT
                    + "\",\"windowFrom\":\"2026-10-22T09:00:00Z\",\"windowUntil\":\"2026-10-22T10:00:00Z\","
                    + "\"reason\":\"planned \\\"drill\\\"\",\"requestId\":\"" + REQ + "\"}", calls.get(0));
            String generated = calls.get(1);
            assertTrue(generated.startsWith("POST /api/v2/cp-failover/approvals csrf=csrf-9 ack=null "), generated);
            assertTrue(generated.matches(".*\"windowFrom\":\"[0-9T:.\\-]+Z\",\"windowUntil\":\"2099-01-01T00:00:00Z\","
                    + "\"reason\":\"drill\",\"requestId\":\"[0-9a-f\\-]{36}\"\\}"), generated);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failoverApproveNamesTheRequestAndItsRevision(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = failoverServer(calls, key -> OK);
        try {
            NexusSessionCli cli = failoverCli(home, server);
            assertEquals(0, cli.run(new String[] {"failover-approve", REQ, CLUSTER, UNIT, "3", "--business-hours-ack"}));
            assertEquals("POST /api/v2/cp-failover/approvals/" + REQ + "/approve csrf=csrf-9 ack=true {\"clusterId\":\"" + CLUSTER
                    + "\",\"unitId\":\"" + UNIT + "\",\"revision\":3}", calls.get(0));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failoverStartReadsTheBindingFromTheApprovalListAndPostsTheRun(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        String listing = "[{\"approvalId\":\"a-0\",\"reason\":\"has } and { in it\",\"requestId\":\"other\",\"revision\":9,"
                + "\"executionNonce\":\"nonce-other\"},"
                + "{\"approvalId\":\"a-1\",\"requestId\":\"" + REQ + "\",\"revision\":2,\"policy\":\"ADMIN_SINGLE\","
                + "\"executionNonce\":\"nonce-1\"}]";
        HttpServer server = failoverServer(calls, key -> key.startsWith("GET") ? new String[] {"200", listing}
                : new String[] {"200", "{\"runId\":\"" + RUN + "\"}"});
        try {
            NexusSessionCli cli = failoverCli(home, server);
            assertEquals(0, cli.run(new String[] {"failover-start", CLUSTER, UNIT, REQ, "--confirm-warning", "--business-hours-ack"}));
            assertEquals("GET /api/v2/cp-failover/approvals?clusterId=" + CLUSTER + "&unitId=" + UNIT + " csrf=null ack=null ", calls.get(0));
            assertEquals("POST /api/v2/cp-failover/runs csrf=csrf-9 ack=true {\"clusterId\":\"" + CLUSTER + "\",\"unitId\":\"" + UNIT
                    + "\",\"scheduledFor\":null,\"requestId\":\"" + REQ + "\",\"revision\":2,\"executionNonce\":\"nonce-1\","
                    + "\"warningConfirmed\":true}", calls.get(1));
            // Without the confirmation the body says so and the server refuses; the CLI does not decide for it.
            calls.clear();
            assertEquals(0, cli.run(new String[] {"failover-start", CLUSTER, UNIT, REQ}));
            assertTrue(calls.get(1).endsWith("\"warningConfirmed\":false}"), calls.get(1));
            // A request that is not in the list (or whose token is hidden from this actor) sends nothing.
            calls.clear();
            assertEquals(1, cli.run(new String[] {"failover-start", CLUSTER, UNIT, "unknown-request", "--confirm-warning"}));
            assertEquals(1, calls.size());
            assertTrue(calls.get(0).startsWith("GET "), calls.get(0));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failoverIncidentReleaseAndResumeCommandsPostTheContractBodies(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = failoverServer(calls, key -> OK);
        try {
            NexusSessionCli cli = failoverCli(home, server);
            assertEquals(0, cli.run(new String[] {"failover-incident-release", RUN, "--reason", "member replaced, verified"}));
            assertEquals(0, cli.run(new String[] {"failover-resume", RUN, "--incident", RUN, "--reason", "peer still active"}));
            assertEquals(0, new NexusSessionCli(home).run(new String[] {"failover-resume", RUN, "--incident", RUN,
                    "--reason", "peer still active", "--business-hours-ack"}));
            assertEquals(0, cli.run(new String[] {"failover-resume-approve", RUN, RESUME}));
            assertEquals(0, new NexusSessionCli(home).run(new String[] {"--business-hours-ack", "failover-resume-approve", RUN, RESUME}));
            assertEquals(java.util.List.of(
                    "POST /api/v2/cp-failover/runs/" + RUN + "/incident/release csrf=csrf-9 ack=null {\"reason\":\"member replaced, verified\"}",
                    "POST /api/v2/cp-failover/runs/" + RUN + "/resume-return csrf=csrf-9 ack=null {\"expectedIncidentId\":\"" + RUN
                            + "\",\"reason\":\"peer still active\",\"businessHoursAck\":false}",
                    "POST /api/v2/cp-failover/runs/" + RUN + "/resume-return csrf=csrf-9 ack=true {\"expectedIncidentId\":\"" + RUN
                            + "\",\"reason\":\"peer still active\",\"businessHoursAck\":true}",
                    "POST /api/v2/cp-failover/runs/" + RUN + "/resume-return/approve csrf=csrf-9 ack=null {\"resumeId\":\"" + RESUME
                            + "\",\"businessHoursAck\":false}",
                    "POST /api/v2/cp-failover/runs/" + RUN + "/resume-return/approve csrf=csrf-9 ack=true {\"resumeId\":\"" + RESUME
                            + "\",\"businessHoursAck\":true}"), calls);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failoverConfigSyncPostsThePaloAltoRouteWithTheTwoMembersAndReadsItsStatus(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        String source = "member-" + "active", target = "member-" + "passive";
        HttpServer server = failoverServer(calls, key -> key.contains("/config-sync") && key.startsWith("POST")
                ? new String[] {"409", "{\"code\":\"READINESS_NOT_FRESH\"}"} : OK);
        java.io.PrintStream err = System.err;
        var captured = new java.io.ByteArrayOutputStream();
        try {
            NexusSessionCli cli = failoverCli(home, server);
            System.setErr(new java.io.PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(1, new NexusSessionCli(home).run(new String[] {"--business-hours-ack", "failover-config-sync", CLUSTER, UNIT,
                    "--source", source, "--target", target}));
            assertEquals("POST /api/v2/pan-failover/units/" + UNIT + "/config-sync csrf=csrf-9 ack=true {\"clusterId\":\"" + CLUSTER
                    + "\",\"sourceDeviceId\":\"" + source + "\",\"targetDeviceId\":\"" + target + "\"}", calls.get(0));
            assertTrue(captured.toString(StandardCharsets.UTF_8).startsWith("READINESS_NOT_FRESH: The latest readiness is older"));
            assertEquals(0, cli.run(new String[] {"failover-config-sync-status", RUN}));
            assertEquals("GET /api/v2/pan-failover/config-syncs/" + RUN + " csrf=null ack=null ", calls.get(1));
            // Both members are required; nothing is sent without them.
            calls.clear();
            assertEquals(2, cli.run(new String[] {"failover-config-sync", CLUSTER, UNIT, "--source", source}));
            assertTrue(calls.isEmpty());
        } finally {
            System.setErr(err);
            server.stop(0);
        }
    }

    @Test
    void failoverRefusalsArePrintedAsCodeAndPlainWords(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = failoverServer(calls, key -> {
            if (key.contains("/incident/release")) return new String[] {"403", "{\"code\":\"WRONG_ROLE\"}"};
            if (key.contains("/resume-return/approve")) return new String[] {"409", "{\"code\":\"SOMETHING_NEW\"}"};
            if (key.contains("/resume-return")) return new String[] {"409", "{\"code\":\"BUSINESS_HOURS_ACK_REQUIRED\"}"};
            return new String[] {"409", "{\"code\":\"OPEN_INCIDENT\"}"};
        });
        java.io.PrintStream err = System.err;
        var captured = new java.io.ByteArrayOutputStream();
        try {
            NexusSessionCli cli = failoverCli(home, server);
            System.setErr(new java.io.PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(1, cli.run(new String[] {"failover-resume", RUN, "--incident", RUN, "--reason", "r"}));
            String ack = captured.toString(StandardCharsets.UTF_8);
            assertTrue(ack.startsWith("BUSINESS_HOURS_ACK_REQUIRED: This is inside business hours"), ack);
            assertTrue(ack.contains("--business-hours-ack"), ack);
            captured.reset();
            assertEquals(1, cli.run(new String[] {"failover-readiness", CLUSTER, UNIT}));
            assertTrue(captured.toString(StandardCharsets.UTF_8).startsWith("OPEN_INCIDENT: An open failover incident blocks this"));
            captured.reset();
            assertEquals(3, cli.run(new String[] {"failover-incident-release", RUN, "--reason", "r"}));
            assertTrue(captured.toString(StandardCharsets.UTF_8).startsWith("WRONG_ROLE: Your role may not do this."));
            captured.reset();
            assertEquals(1, cli.run(new String[] {"failover-resume-approve", RUN, RESUME}));
            assertTrue(captured.toString(StandardCharsets.UTF_8).startsWith("SOMETHING_NEW: The server refused this request."));
        } finally {
            System.setErr(err);
            server.stop(0);
        }
    }

    @Test
    void failoverUsageErrorsExitTwoWithoutACall(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = failoverServer(calls, key -> OK);
        java.io.PrintStream err = System.err;
        System.setErr(new java.io.PrintStream(new java.io.ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = failoverCli(home, server);
            String[][] bad = {
                {"failover-summary", "extra"},
                {"failover-summary", "--vendor", "other"},
                {"failover-summary", "--vendor"},
                {"failover-summary", "--nonsense"},
                {"failover-units"},
                {"failover-units", "ref", "--member", "dev-1"},
                {"failover-units", "bad ref"},
                {"failover-incidents", "x"},
                {"failover-runs", CLUSTER},
                {"failover-run"},
                {"failover-run", "not an id"},
                {"failover-approvals", CLUSTER},
                {"failover-readiness", CLUSTER},
                {"failover-readiness", CLUSTER, "bad id!"},
                {"failover-request-approval", CLUSTER, UNIT, "--until", "2099-01-01T00:00:00Z"},
                {"failover-request-approval", CLUSTER, UNIT, "--reason", "r"},
                {"failover-request-approval", CLUSTER, UNIT, "--reason", "r", "--until", "tomorrow"},
                {"failover-request-approval", CLUSTER, UNIT, "--reason", " ", "--until", "2099-01-01T00:00:00Z"},
                {"failover-approve", REQ, CLUSTER, UNIT},
                {"failover-approve", REQ, CLUSTER, UNIT, "two"},
                {"failover-start", CLUSTER, UNIT},
                {"failover-start", CLUSTER, UNIT, REQ, "--confirm"},
                {"failover-incident-release", RUN},
                {"failover-incident-release", "--reason", "r"},
                {"failover-incident-release", RUN, "--reason"},
                {"failover-resume", RUN, "--reason", "r"},
                {"failover-resume", RUN, "--incident", RUN},
                {"failover-resume", "--incident", RUN, "--reason", "r"},
                {"failover-resume-approve", RUN},
                {"failover-resume-approve", RUN, RESUME, "extra"},
            };
            for (String[] args : bad) {
                assertEquals(2, cli.run(args), String.join(" ", args));
            }
            assertEquals(java.util.List.of(), calls);
        } finally {
            System.setErr(err);
            server.stop(0);
        }
    }

    @Test
    void snmpPollingSetBuildsTheScreensBodyAndRefusesMalformedRowsBeforeAnyCall() {
        assertEquals("{\"enabled\":true,\"interval_s\":300,\"default_credential_reference_id\":null,\"scope_mode\":\"DEVICES\"}",
                NexusSessionCli.snmpPollingBody(new String[] {"snmp-polling-set", "enabled=true", "interval_s=300",
                        "default_credential_reference_id=null", "scope_mode=DEVICES"}));
        assertEquals("{\"vendors\":[{\"vendor\":\"check_point\",\"in_scope\":true,\"credential_reference_id\":\"cred-1\"},"
                + "{\"vendor\":\"palo_alto\",\"in_scope\":false,\"credential_reference_id\":null}],"
                + "\"devices\":[{\"device_id\":\"dev-1\",\"in_scope\":false,\"credential_reference_id\":null}]}",
                NexusSessionCli.snmpPollingBody(new String[] {"snmp-polling-set", "vendor=check_point:on:cred-1",
                        "vendor=palo_alto:off", "device=dev-1:excluded"}));
        assertEquals("{\"devices\":[]}", NexusSessionCli.snmpPollingBody(new String[] {"snmp-polling-set", "devices=none"}));
        for (String bad : new String[] {"vendor=check_point:polled", "device=dev-1:on", "device=dev/1:polled", "Enabled=true",
                "vendors=x", "enabled"}) {
            org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class,
                    () -> NexusSessionCli.snmpPollingBody(new String[] {"snmp-polling-set", bad}), bad);
        }
        org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, () -> NexusSessionCli.snmpPollingBody(
                new String[] {"snmp-polling-set", "devices=none", "device=dev-1:polled"}));
    }
    @Test
    void changeFeedSettingsCommandsCallTheSettingsRouteWithTheScreensBody(@TempDir Path home) throws Exception {
        java.util.List<String> calls = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.List<String> bodies = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"change-feed-settings"}));
            assertEquals(0, cli.run(new String[] {"change-feed-settings-set", "stale_after_hours=72"}));
            assertEquals(0, cli.run(new String[] {"change-feed-settings-set", "stale_after_hours=default"}));
            assertEquals(0, cli.run(new String[] {"change-feed-settings-set", "default_range_hours=6", "max_range_days=7", "failure_lookback_days=2"}));
            assertEquals(0, cli.run(new String[] {"change-feed-settings-set", "default_range_hours=default", "max_range_days=default",
                    "failure_lookback_days=default", "stale_after_hours=default"}));
            assertEquals(java.util.List.of("GET /api/v2/changes/settings", "PUT /api/v2/changes/settings",
                    "PUT /api/v2/changes/settings", "PUT /api/v2/changes/settings", "PUT /api/v2/changes/settings"), calls);
            assertEquals("{\"stale_after_hours\":72}", bodies.get(1));
            assertEquals("{\"stale_after_hours\":48}", bodies.get(2));
            assertEquals("{\"default_range_hours\":6,\"max_range_days\":7,\"failure_lookback_days\":2}", bodies.get(3));
            assertEquals("{\"default_range_hours\":24,\"max_range_days\":31,\"failure_lookback_days\":7,\"stale_after_hours\":48}", bodies.get(4));
            calls.clear();
            // a bad shape is usage and never a call; a non-number is sent as a string for the service to refuse with the range
            assertEquals(2, cli.run(new String[] {"change-feed-settings-set"}));
            assertEquals(2, cli.run(new String[] {"change-feed-settings-set", "hours=5"}));
            assertEquals(2, cli.run(new String[] {"change-feed-settings-set", "stale_after_hours="}));
            assertEquals(2, cli.run(new String[] {"change-feed-settings-set", "stale_after_hours=5", "x=1"}));
            assertEquals(2, cli.run(new String[] {"change-feed-settings-set", "max_range_days=5", "max_range_days=6"}));
            assertEquals(2, cli.run(new String[] {"change-feed-settings-set", "max_range_days"}));
            assertTrue(calls.isEmpty(), calls.toString());
            assertEquals("{\"stale_after_hours\":\"abc\"}",
                    NexusSessionCli.changeFeedSettingsBody(new String[] {"change-feed-settings-set", "stale_after_hours=abc"}));
        } finally {
            server.stop(0);
        }
    }
}
