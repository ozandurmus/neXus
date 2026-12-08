package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.DefaultResourceLoader;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.identity.FirstBootIdentityRoleBindingSeeder;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.boot.Ui2Application;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.StaticResourceConfig;

/**
 * Booted {@link Ui2Application} + PostgreSQL 16 HTTP integration test for Module Structure Step 7
 * ({@code OVERWATCH_MODULE_STRUCTURE_CONTRACT.md} §6 &amp; §9 row 7):
 * <ol>
 *   <li>Every canonical Schema v1 SPA route ({@code /home}, {@code /reports}, {@code /admin/<page>},
 *       {@code /m/<module>/<entry>}, {@code /m/inventory/devices/<device_id>}) serves {@code index.html} over HTTP
 *       with {@code 200 OK} and {@code Cache-Control: no-cache, must-revalidate}, while non-canonical paths stay 404.</li>
 *   <li>Anti-confused-deputy 403 cross-module hand-off (§6.2): real authenticated sessions for {@code backup_admin},
 *       {@code compliance_admin}, {@code policy_engineer}, and {@code operator} requesting unentitled target-module
 *       routes carrying {@code ?from=<A>&target_ref=<forged>&correlation_id=<uuid>} receive HTTP 403
 *       {@code {"error":"MODULE_ACCESS_DENIED","module":"<B>"}} with zero entity data, and PostgreSQL
 *       {@code authz_decisions} records {@code outcome = 'DENIED'},
 *       {@code reason_code = 'actor_not_in_required_group'}, and {@code target_ref IS NULL}.</li>
 *   <li>Entitled {@code aiview} ({@code role:replay_viewer}) cross-module hand-off reads succeed with HTTP 200,
 *       {@code X-Nexus-Masked: true}, and {@code target_ref IS NULL} in PostgreSQL {@code authz_decisions} even when an
 *       untrusted {@code ?target_ref=} parameter is supplied.</li>
 * </ol>
 */
class CrossModuleHandoffPostgresIntegrationTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private static Ui2PostgresFixture fixture;
    private static ConfigurableApplicationContext context;
    private static Path work;
    private static int port;
    private static String seededDeviceId;
    private static final Map<String, String> sessionCookieByUser = new LinkedHashMap<>();

    @BeforeAll
    static void bootAndSeed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("cross_module_handoff_s7");
        work = Files.createTempDirectory("ui2-handoff-s7-");
        Path groupKey = keyFile("group_ref.key");
        Path credentialKey = keyFile("credential.key");

        try (Connection c = fixture.migrateConnection()) {
            String credRef = Ui2Rows.insertCredentialReference(c);
            seededDeviceId = Ui2Rows.insertDevice(c, credRef, "ENROLLED");
        }

        context = new SpringApplicationBuilder(Ui2Application.class)
                .resourceLoader(new DefaultResourceLoader(consoleBundleLoader()))
                .run(
                        "--server.port=0",
                        "--spring.main.banner-mode=off",
                        "--ui2.db.url=" + fixture.databaseJdbcUrl(),
                        "--ui2.db.user-file=" + fixture.appUserSecretFile(),
                        "--ui2.db.password-file=" + fixture.appPasswordSecretFile(),
                        "--ui2.db.migrate-user-file=" + fixture.migrateUserSecretFile(),
                        "--ui2.db.migrate-password-file=" + fixture.migratePasswordSecretFile(),
                        "--ui2.role-binding.group-reference-key-file=" + groupKey,
                        "--ui2.credential-store.key-file=" + credentialKey,
                        "--ui2.failover.master-key-file=" + work.resolve("failover.key"),
                        "--ui2.packet-analysis.root=" + Files.createDirectory(work.resolve("pa")),
                        "--ui2.sanitizer.work-dir=" + Files.createDirectory(work.resolve("sanitizer")),
                        "--ui2.scheduling.enabled=false");
        port = Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));

        FirstBootIdentityRoleBindingSeeder seeder = context.getBean(FirstBootIdentityRoleBindingSeeder.class);
        seedAndLogin(seeder, "usr-backup-s7", List.of(RoleToken.BACKUP_ADMIN));
        seedAndLogin(seeder, "usr-compliance-s7", List.of(RoleToken.COMPLIANCE_ADMIN));
        seedAndLogin(seeder, "usr-policy-s7", List.of(RoleToken.POLICY_ENGINEER));
        seedAndLogin(seeder, "usr-operator-s7", List.of(RoleToken.OPERATOR));
        sessionCookieByUser.put("aiview", login("aiview", "aiview"));
    }

    @AfterAll
    static void shutDown() throws IOException {
        if (context != null) context.close();
        if (fixture != null) fixture.close();
        if (work != null) {
            try (var paths = Files.walk(work)) {
                paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    @Test
    void servesIndexHtmlOnAllCanonicalSpaRoutesAnd404OnNonCanonicalPaths() throws Exception {
        for (String routeTemplate : StaticResourceConfig.CANONICAL_SPA_ROUTES) {
            String concrete = routeTemplate
                    .replace(":device_id", seededDeviceId)
                    .replace(":proposal_id", "prop-opaque-1");
            HttpResponse<String> response = httpGet(concrete + "?from=inventory", null);
            assertEquals(200, response.statusCode(), "Canonical SPA route must answer 200: " + concrete);
            assertEquals(
                    "no-cache, must-revalidate",
                    response.headers().firstValue("Cache-Control").orElse(null),
                    "Canonical SPA route must revalidate index.html: " + concrete);
            assertTrue(
                    response.headers().firstValue("Content-Type").orElse("").contains("text/html"),
                    "Canonical SPA route must serve text/html: " + concrete);
            assertTrue(response.body().contains("<div id=\"root\"></div>"), "Body must be SPA index.html");
        }

        for (String unknown : List.of("/no-such-route", "/admin/unknown", "/m/unknown/devices", "/m/inventory/devices/a/b")) {
            HttpResponse<String> response = httpGet(unknown, null);
            assertEquals(404, response.statusCode(), "Non-canonical route must remain 404: " + unknown);
        }
    }

    @Test
    void enforcesAntiConfusedDeputy403AcrossRolesAndNeverPersistsQueryTargetRefInPostgres() throws Exception {
        String correlationId = UUID.randomUUID().toString();

        // 1. Verify /session/status entitled_modules matches each seeded persona
        assertEquals(
                List.of("recovery"),
                entitledModulesOf("usr-backup-s7"));
        assertEquals(
                List.of("inventory", "policy"),
                entitledModulesOf("usr-compliance-s7"));
        assertEquals(
                List.of("policy"),
                entitledModulesOf("usr-policy-s7"));
        assertEquals(
                List.of("inventory", "operations"),
                entitledModulesOf("usr-operator-s7"));

        // 2. Cross-module 403 hand-offs carrying forged `?from=<A>&target_ref=<forged>&correlation_id=<uuid>`
        assertCrossModule403(
                "usr-backup-s7",
                "/devices/" + seededDeviceId + "?from=recovery&target_ref=" + seededDeviceId + "&correlation_id=" + correlationId,
                "inventory",
                ActionRegistry.DEVICE_READ);
        assertCrossModule403(
                "usr-backup-s7",
                "/api/v2/policy/devices?from=recovery&target_ref=forged-policy&correlation_id=" + correlationId,
                "policy",
                ActionRegistry.POLICY_READ);
        assertCrossModule403(
                "usr-compliance-s7",
                "/backups?from=inventory&target_ref=" + seededDeviceId + "&correlation_id=" + correlationId,
                "recovery",
                ActionRegistry.DEVICE_BACKUP_READ);
        assertCrossModule403(
                "usr-policy-s7",
                "/devices/" + seededDeviceId + "?from=policy&target_ref=" + seededDeviceId + "&correlation_id=" + correlationId,
                "inventory",
                ActionRegistry.DEVICE_READ);
        assertCrossModule403(
                "usr-operator-s7",
                "/api/v2/policy/devices?from=operations&target_ref=forged-policy&correlation_id=" + correlationId,
                "policy",
                ActionRegistry.POLICY_READ);

        // 3. Entitled aiview cross-module hand-off succeeds (200, X-Nexus-Masked: true) and STILL ignores query target_ref
        long beforeDecisionId = maxDecisionId();
        HttpResponse<String> aiviewResp = httpGet(
                "/devices?from=policy&target_ref=forged-query-target&correlation_id=" + correlationId,
                sessionCookieByUser.get("aiview"));
        assertEquals(200, aiviewResp.statusCode());
        assertEquals("true", aiviewResp.headers().firstValue("X-Nexus-Masked").orElse(null));
        assertFalse(aiviewResp.body().contains("forged-query-target"));

        try (Connection c = fixture.migrateConnection();
                PreparedStatement ps = c.prepareStatement(
                        "SELECT outcome, target_ref FROM authz_decisions WHERE decision_id > ? AND action_id = ? ORDER BY decision_id DESC LIMIT 1")) {
            ps.setLong(1, beforeDecisionId);
            ps.setString(2, ActionRegistry.DEVICE_READ);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "Permitted aiview read must write an authz_decisions row");
                assertEquals("PERMITTED", rs.getString("outcome"));
                assertNull(rs.getString("target_ref"), "Query-string target_ref must never be persisted to authz_decisions");
            }
        }
    }

    private static void assertCrossModule403(
            String user,
            String pathWithQuery,
            String expectedDeniedModule,
            String expectedActionId) throws Exception {
        long beforeId = maxDecisionId();
        HttpResponse<String> response = httpGet(pathWithQuery, sessionCookieByUser.get(user));
        assertEquals(403, response.statusCode(), user + " -> " + pathWithQuery);
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(null));
        JsonNode body = JSON.readTree(response.body());
        assertEquals("MODULE_ACCESS_DENIED", body.path("error").asText());
        assertEquals(expectedDeniedModule, body.path("module").asText());
        assertEquals(2, body.size(), "403 body must carry strictly {error, module} and zero entity fields");
        assertFalse(response.body().contains(seededDeviceId), "403 body must never echo target device identifier");

        try (Connection c = fixture.migrateConnection();
                PreparedStatement ps = c.prepareStatement(
                        "SELECT outcome, reason_code, target_ref FROM authz_decisions "
                                + "WHERE decision_id > ? AND action_id = ? ORDER BY decision_id DESC LIMIT 1")) {
            ps.setLong(1, beforeId);
            ps.setString(2, expectedActionId);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "Refused hand-off must write an authz_decisions row in PostgreSQL");
                assertEquals("DENIED", rs.getString("outcome"));
                assertEquals("actor_not_in_required_group", rs.getString("reason_code"));
                assertNull(rs.getString("target_ref"), "Query-string target_ref must never be written to authz_decisions");
            }
        }
    }

    private static List<String> entitledModulesOf(String user) throws Exception {
        HttpResponse<String> resp = httpGet("/session/status", sessionCookieByUser.get(user));
        assertEquals(200, resp.statusCode());
        JsonNode node = JSON.readTree(resp.body()).path("entitled_modules");
        List<String> out = new java.util.ArrayList<>();
        node.forEach(item -> out.add(item.asText()));
        return out;
    }

    private static long maxDecisionId() throws Exception {
        try (Connection c = fixture.migrateConnection();
                PreparedStatement ps = c.prepareStatement("SELECT coalesce(max(decision_id), 0) FROM authz_decisions");
                ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static void seedAndLogin(FirstBootIdentityRoleBindingSeeder seeder, String username, List<String> roles)
            throws Exception {
        String runtimePass = randomSecret();
        seeder.seed(List.of(new FirstBootIdentityRoleBindingSeeder.IdentitySpec(
                username, runtimePass.toCharArray(), roles)));
        sessionCookieByUser.put(username, login(username, runtimePass));
    }

    private static String login(String username, String password) throws Exception {
        String payload = JSON.writeValueAsString(Map.of("username", username, "password", password));
        HttpRequest req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login"))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertEquals(200, resp.statusCode(), "Login failed for " + username);
        String setCookie = resp.headers().firstValue("Set-Cookie").orElse(null);
        assertNotNull(setCookie, "Login must set ui2_session cookie");
        for (String part : setCookie.split(";")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("ui2_session=")) {
                return trimmed.substring("ui2_session=".length());
            }
        }
        throw new IllegalStateException("Missing ui2_session in Set-Cookie");
    }

    private static HttpResponse<String> httpGet(String pathAndQuery, String cookie) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + pathAndQuery))
                .timeout(Duration.ofSeconds(15))
                .GET();
        if (cookie != null) {
            builder.header("Cookie", "ui2_session=" + cookie);
        }
        return HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static ClassLoader consoleBundleLoader() throws IOException {
        ClassLoader app = CrossModuleHandoffPostgresIntegrationTest.class.getClassLoader();
        if (app.getResource("static/index.html") != null) {
            return app;
        }
        Path root = Files.createDirectories(work.resolve("console-bundle"));
        Files.createDirectories(root.resolve("static/assets"));
        Files.writeString(
                root.resolve("static/index.html"),
                "<!doctype html><html><head><title>Overwatch</title></head><body><div id=\"root\"></div></body></html>\n");
        Files.writeString(root.resolve("static/assets/index-fixture0.js"), "console.log('fixture');\n");
        return new URLClassLoader(new URL[] {root.toUri().toURL()}, app);
    }

    private static Path keyFile(String name) throws IOException {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        Path file = work.resolve(name);
        Files.writeString(file, Base64.getEncoder().encodeToString(key));
        return file;
    }

    private static String randomSecret() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return "Aa1!" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
