package com.securityexpert.nexus.ui2.integration.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.ReadOnlyApiTestApplication;
import com.securityexpert.nexus.ui2.integration.support.ReadOnlyApiTestApplication.Account;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiAccountService;
import com.securityexpert.nexus.ui2.service.policy.PolicyBulkhead;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/** The read-only API port of the whole application, over HTTP and a real database. Synthetic values; keys are made at runtime. */
class ReadOnlyApiPortTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int API_THREADS = 3;

    private static ReadOnlyApiTestApplication app;
    private static PrintStream out;
    private static PrintStream err;
    private static final ByteArrayOutputStream PRINTED = new ByteArrayOutputStream();

    /** What the application prints goes to its place and is kept, for the look at the log. */
    private static PrintStream kept(PrintStream real) {
        return new PrintStream(new OutputStream() {
            @Override
            public void write(int one) {
                real.write(one);
                synchronized (PRINTED) {
                    PRINTED.write(one);
                }
            }

            @Override
            public void write(byte[] bytes, int from, int length) {
                real.write(bytes, from, length);
                synchronized (PRINTED) {
                    PRINTED.write(bytes, from, length);
                }
            }
        }, true, StandardCharsets.UTF_8);
    }

    @BeforeAll
    static void boot() throws Exception {
        out = System.out;
        err = System.err;
        System.setOut(kept(out));
        System.setErr(kept(err));
        app = new ReadOnlyApiTestApplication("read_api_port",
                "--ui2.policy.heavy.wait-millis=12000",
                "--ui2.read-api.policy-wait-millis=20000",
                "--ui2.read-api.threads=" + API_THREADS);
    }

    @AfterAll
    static void close() throws IOException {
        System.setOut(out);
        System.setErr(err);
        if (app != null) app.close();
    }

    private static long rows(Account account, String where) throws Exception {
        return app.count("select count(*) from api_account_usage where account_id = ? and " + where, account.accountId());
    }

    private static void asOwner(String sql) throws Exception {
        try (Connection db = app.fixture.migrateConnection(); var statement = db.createStatement()) {
            statement.execute(sql);
        }
    }

    /** The status of a request whose target no client library would send. */
    private static int raw(String method, String target, Account account) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", app.apiPort)) {
            socket.setSoTimeout(30_000);
            socket.getOutputStream().write((method + " " + target + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                    + "Authorization: Bearer " + account.key() + "\r\nX-Forwarded-For: " + ReadOnlyApiTestApplication.ALLOWED
                    + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            String answer = new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return Integer.parseInt(answer.split(" ", 3)[1]);
        }
    }

    @Test
    void aKeyOpensNothingOnTheMainPortAndTheApiPortServesNothingElse() throws Exception {
        Account account = app.account("MASKED", 600, 30, 4);
        long before = app.count("select count(*) from api_account_usage");
        for (String target : List.of("/devices", "/read-api/v1/devices", "/api/v2/policy/tree")) {
            var answer = ReadOnlyApiTestApplication.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.mainPort + target))
                    .header("Authorization", "Bearer " + account.key()).header("X-Forwarded-For", ReadOnlyApiTestApplication.ALLOWED));
            if (!target.startsWith("/read-api")) assertEquals(401, answer.statusCode(), target);
            assertFalse(answer.body().contains("\"devices\"") || answer.body().contains("\"sources\""), target);
        }
        assertEquals(before, app.count("select count(*) from api_account_usage"), "nothing on the main port reads a key");

        for (String target : List.of("/session/status", "/login", "/healthz", "/", "/index.html", "/actuator/health",
                "/internal/metrics", "/api/v2/api-account-usage", "/api/v2/api-accounts", "/audit-log", "/devices/one/compliance",
                "/api/v2/policy/devices", "/unknown")) {
            var answer = app.get(target, account);
            assertEquals(403, answer.statusCode(), target);
            assertEquals("{\"error\":\"API_ROUTE_NOT_ALLOWED\"}", answer.body(), target);
        }
        assertEquals(200, app.get("/devices", account).statusCode());
        // Outside the prefix the port has nothing, also not for somebody with a session.
        assertEquals(403, raw("GET", "/devices", account));
        assertEquals(403, raw("GET", "/", account));
    }

    @Test
    void everyRequestIsOneRowWithIdsAndParametersAndTheSizeThatWasSent() throws Exception {
        Account account = app.account("REAL", 600, 30, 4);
        String device = app.estate.cpMemberA().id();
        var one = app.get("/devices/" + device, account);
        assertEquals(200, one.statusCode());
        assertEquals("no-store", one.headers().firstValue("Cache-Control").orElse(null));
        var list = app.get("/api/v2/ipam/dc-networks?page=0&size=20", account);
        assertEquals(200, list.statusCode());
        assertEquals(1, rows(account, "route = '/devices/*' and route_ids = array['" + device + "'] and result = 'OK' and status = 200 "
                + "and method = 'GET' and host(client_address) = '192.0.2.10' and key_id = '" + account.keyId() + "' and requests = 1 "
                + "and answer_rows is null and answer_bytes = " + one.body().getBytes(StandardCharsets.UTF_8).length));
        assertEquals(1, rows(account, "route = '/api/v2/ipam/dc-networks' and parameters = '{\"page\": \"0\", \"size\": \"20\"}'::jsonb "
                + "and answer_rows = 1 and answer_bytes = " + list.body().getBytes(StandardCharsets.UTF_8).length));

        var head = ReadOnlyApiTestApplication.send(app.api("/devices/" + device, account).method("HEAD",
                HttpRequest.BodyPublishers.noBody()));
        assertEquals(200, head.statusCode());
        assertEquals("", head.body());
        assertEquals(1, rows(account, "method = 'HEAD' and route = '/devices/*' and answer_bytes = 0 and answer_rows is null"));

        assertEquals(404, app.get("/devices/no-such-device", account).statusCode());
        assertEquals(1, rows(account, "result = 'NOT_FOUND' and status = 404"));
        assertEquals(400, app.get("/devices?include=generic", account).statusCode());
        assertEquals(1, rows(account, "result = 'PARAMETER_NOT_ALLOWED' and parameters = '{}'::jsonb"));
        // One audit row says which key was used from where, however many requests followed.
        assertEquals(1, app.count("select count(*) from audit_log where table_name = 'api_account_key_address' and row_pk = ?",
                account.keyId()));
        assertTrue(accountView(account).path("keys").path(0).path("last_used_at").isTextual());
    }

    private static JsonNode accountView(Account account) throws Exception {
        for (JsonNode one : JSON.valueToTree(app.accounts().view()).path("accounts")) {
            if (account.accountId().equals(one.path("account_id").asText())) return one;
        }
        throw new AssertionError("the account is not in the view");
    }

    @Test
    void pathsThatTwoReadersCouldReadDifferentlyAreRefusedByTheRealServerToo() throws Exception {
        Account account = app.account("REAL", 6000, 600, 4);
        String id = app.estate.cpMemberA().id();
        for (String target : List.of("/devices/", "//devices", "/devices//" + id, "/devices/../devices", "/x/../devices",
                "/devices/%2e%2e/devices", "/devices/./" + id, "/devices/%2e/" + id, "/devices;x=1", "/devices/" + id + ";x=1",
                "/devices/" + id + "%2Finventory", "/devices/" + id + "%2finventory", "/devices%2F" + id, "/devices/" + id + "%3Bx=1",
                "/devices/" + id + "%252Finventory", "/devices/" + id + "%5Cinventory", "/%64evices/" + id + "/", "/Devices")) {
            int status = raw("GET", "/read-api/v1" + target, account);
            assertTrue(status == 403 || status == 400, target + " " + status);
        }
        assertEquals(200, raw("GET", "/read-api/v1/devices/" + id, account));
        // Plain percent encoding of a letter is the same path for the gate and for Spring.
        assertEquals(200, raw("GET", "/read-api/v1/%64evices/" + id, account));
        for (String method : List.of("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND", "get")) {
            assertEquals(403, raw(method, "/read-api/v1/devices", account), method);
        }
        assertEquals(6, rows(account, "result = 'METHOD_NOT_ALLOWED' and method <> 'OTHER'"));
        assertEquals(2, rows(account, "result = 'METHOD_NOT_ALLOWED' and method = 'OTHER'"));
    }

    @Test
    void everyReasonGetsTheSameRefusalAndOnlyTheRecordKnowsIt() throws Exception {
        Account good = app.account("MASKED", 600, 30, 4);
        Account off = app.account("MASKED", 600, 30, 4);
        app.accounts().switchAccount(Ui2Rows.ACTOR, off.accountId(), false, "Synthetic: off");
        Account revoked = app.account("MASKED", 600, 30, 4);
        assertEquals(200, app.get("/api/v2/policy/tree", revoked).statusCode());
        app.accounts().revokeKey(Ui2Rows.ACTOR, revoked.keyId(), "Synthetic: revoked");
        char last = good.key().charAt(good.key().length() - 1);
        Account wrong = new Account(good.accountId(), good.keyId(), good.key().substring(0, good.key().length() - 1) + (last == 'A' ? 'E' : 'A'));
        Account unknown = new Account("none", "none", "owk_" + "0".repeat(16) + good.key().substring(20));

        // Each from an address of its own, so that the count of failures of one address never enters.
        List<HttpRequest.Builder> refused = List.of(app.api("/devices", off), app.api("/devices", revoked),
                app.api("/devices", wrong), app.api("/devices", unknown), app.api("/devices", good),
                app.api("/devices", good).setHeader("Cookie", "ui2_session=synthetic"),
                app.api("/devices", good).setHeader("Authorization", "Basic synthetic"));
        Set<String> answers = new HashSet<>();
        for (int i = 0; i < refused.size(); i++) {
            // The fifth is the good key from an address that is not on its list; the last two are refused before the address.
            var answer = ReadOnlyApiTestApplication.send(refused.get(i).setHeader("X-Forwarded-For",
                    i == 5 ? ReadOnlyApiTestApplication.ALLOWED : "198.51.100." + (20 + i)));
            var headers = new TreeMap<String, List<String>>(String.CASE_INSENSITIVE_ORDER);
            headers.putAll(answer.headers().map());
            headers.remove("Date");
            headers.remove("X-Request-Id");
            answers.add(answer.statusCode() + answer.body() + headers);
        }
        assertEquals(1, answers.size(), "one identical refusal");
        assertTrue(answers.iterator().next().startsWith("401{\"error\":\"API_KEY_REFUSED\"}"));
        for (String result : List.of("ACCOUNT_OFF", "KEY_REVOKED", "KEY_WRONG", "KEY_UNKNOWN", "ADDRESS_REFUSED", "SESSION_COOKIE",
                "KEY_MISSING")) {
            assertTrue(app.count("select count(*) from api_account_usage where result = ?", result) > 0, result);
        }
        assertEquals(1, app.count("select count(*) from api_account_usage where result = 'ADDRESS_REFUSED' "
                + "and host(client_address) = '198.51.100.24' and account_id = ?", good.accountId()));
        assertEquals(200, app.get("/devices", good).statusCode());

        // A forged element in front of the one our proxy wrote changes nothing, in one line or in two.
        assertEquals(401, ReadOnlyApiTestApplication.send(app.api("/devices", good).setHeader("X-Forwarded-For",
                ReadOnlyApiTestApplication.ALLOWED + ", 198.51.100.40")).statusCode());
        assertEquals(401, ReadOnlyApiTestApplication.send(app.api("/devices", good).header("X-Forwarded-For", "198.51.100.41")
                .header("Forwarded", "for=192.0.2.10").header("X-Real-Ip", ReadOnlyApiTestApplication.ALLOWED)).statusCode());
        assertEquals(200, ReadOnlyApiTestApplication.send(app.api("/devices", good).setHeader("X-Forwarded-For",
                "198.51.100.42, " + ReadOnlyApiTestApplication.ALLOWED)).statusCode());
        for (String sender : List.of("198.51.100.40", "198.51.100.41")) {
            assertEquals(1, app.count("select count(*) from api_account_usage where result = 'ADDRESS_REFUSED' "
                    + "and host(client_address) = ?", sender), "the sender is recorded, not what it wrote");
        }
    }

    @Test
    void whenTheRecordCannotBeWrittenNothingLeaves() throws Exception {
        Account account = app.account("REAL", 600, 30, 4);
        assertEquals(200, app.get("/devices", account).statusCode());
        asOwner("revoke insert on api_account_usage from ui2_app");
        try {
            for (String target : List.of("/devices", "/unknown", "/devices?x=1")) {
                var answer = app.get(target, account);
                assertEquals(503, answer.statusCode(), target);
                assertEquals("{\"error\":\"API_NOT_RECORDED\"}", answer.body(), target);
            }
            Account nobody = new Account("none", "none", "owk_" + "0".repeat(16) + account.key().substring(20));
            assertEquals(503, app.get("/devices", nobody).statusCode());
        } finally {
            asOwner("grant insert on api_account_usage to ui2_app");
        }
        assertEquals(200, app.get("/devices", account).statusCode());
        assertEquals(2, rows(account, "true"));
    }

    @Test
    void noKeyIsStoredOrPrintedWhereverACallerPutsIt() throws Exception {
        Account account = app.account("REAL", 600, 30, 4);
        String key = account.key();
        String secret = key.substring(21);
        for (HttpRequest.Builder request : List.of(app.api("/devices/" + key, account), app.api("/" + key, account),
                app.api("/devices?" + key + "=1", account), app.api("/api/v2/policy/tree?source=" + key, account),
                app.api("/api/v2/ipam/networks?page=" + key, account), app.api("/api/v2/ipam/networks?page=" + secret, account),
                app.api("/devices", account).header("X-Request-Id", key), app.api("/devices", account).header("X-Synthetic", key),
                app.api("/devices", account).setHeader("Authorization", key),
                app.api("/devices", account).setHeader("X-Forwarded-For", key))) {
            var answer = ReadOnlyApiTestApplication.send(request);
            assertFalse(answer.body().contains(secret));
            assertFalse(answer.headers().map().toString().contains(secret));
        }
        assertEquals(400, app.get("/api/v2/policy/policies/" + app.estate.policyId() + "?page=not-a-number", account).statusCode());
        String digest = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(key.getBytes(StandardCharsets.UTF_8)));
        for (String text : List.of(secret, digest)) {
            assertEquals(0, app.count("select (select count(*) from api_account_usage u where strpos(to_jsonb(u)::text, ?) > 0) "
                    + "+ (select count(*) from audit_log a where strpos(to_jsonb(a)::text, ?) > 0) "
                    + "+ (select count(*) from api_account_key_address f where strpos(to_jsonb(f)::text, ?) > 0)", text, text, text));
            synchronized (PRINTED) {
                String log = PRINTED.toString(StandardCharsets.UTF_8);
                assertTrue(log.length() > 1_000, "the log was captured");
                assertFalse(log.contains(text), "in the log");
            }
        }
        assertEquals(0, app.count("select count(*) from api_account_usage u where to_jsonb(u)::text like '%owk\\_%'"));
    }

    @Test
    void aLimitOfTheAccountCountsFromTheNextRequestAndNeverChangesTheAccount() throws Exception {
        Account account = app.account("MASKED", 3, 1, 4);
        assertEquals(200, app.get("/devices", account).statusCode());
        var list = app.get("/api/v2/generic-devices", account);
        assertEquals(429, list.statusCode(), "one whole list a minute");
        assertTrue(Integer.parseInt(list.headers().firstValue("Retry-After").orElseThrow()) > 0);
        assertEquals("{\"error\":\"API_LIMIT_REACHED\"}", list.body());
        assertEquals(200, app.get("/api/v2/policy/tree", account).statusCode());
        assertEquals(200, app.get("/api/v2/policy/tree", account).statusCode());
        assertEquals(429, app.get("/api/v2/policy/tree", account).statusCode(), "three requests a minute");
        JsonNode view = accountView(account);
        assertTrue(view.path("enabled").asBoolean());
        assertEquals(2, view.path("limit_refusals_last_day").asInt());
        app.accounts().change(Ui2Rows.ACTOR, account.accountId(), new ApiAccountService.Entry("Synthetic raised", "Synthetic test",
                "Synthetic person", "MASKED", List.of(ReadOnlyApiTestApplication.ALLOWED), null, 100, 10, 4), view.path("revision").asInt(),
                "Synthetic: raise the limits");
        assertEquals(200, app.get("/api/v2/generic-devices", account).statusCode());
        assertEquals(1, rows(account, "result = 'RATE_LIMITED' and status = 429"));
        assertEquals(1, rows(account, "result = 'DEVICE_LISTS_LIMITED' and status = 429"));
    }

    private static HttpResponse<String> getFrom(String address, String target, Account account) throws Exception {
        return ReadOnlyApiTestApplication.send(app.api(target, account).setHeader("X-Forwarded-For", address));
    }

    /**
     * Each feature opens its own routes of the running application and no other; a change counts from the next request. Each
     * account reads from an address of its own, so that every refusal has its own row here and in the other tests of this
     * application: above 60 a minute the refusals of one address share one row (contract section 7).
     */
    @Test
    void anAccountReadsOnlyTheFeaturesThatAreChosenForIt() throws Exception {
        String unknown = "{\"error\":\"API_ROUTE_NOT_ALLOWED\"}";
        for (var feature : ReadOnlyApiRoutes.Feature.values()) {
            String address = "192.0.2." + (20 + feature.ordinal());
            Account account = app.account("REAL", List.of(feature.name()), address, 6000, 600, 8);
            int refused = 0;
            int hidden = 0;
            for (var target : app.targets().entrySet()) {
                String path = target.getKey().replaceAll("#.*", "");
                var route = ReadOnlyApiRoutes.all().stream().filter(one -> one.path().equals(path)).findFirst().orElseThrow();
                // The seeded device of the single-device routes is a firewall: the other kind asks them and does not find it.
                boolean open = route.feature() == feature;
                boolean asked = route.openedBy(feature);
                var answer = getFrom(address, target.getValue(), account);
                assertEquals(open ? 200 : asked ? 404 : 403, answer.statusCode(), feature + " " + target.getKey());
                if (!asked) {
                    refused++;
                    assertEquals(unknown, answer.body(), feature + " " + target.getKey());
                } else if (!open) {
                    hidden++;
                    assertEquals("{\"error\":\"NOT_FOUND\"}", answer.body(), feature + " " + target.getKey());
                }
            }
            assertEquals(refused, rows(account, "result = 'FEATURE_NOT_ALLOWED' and status = 403 and route is not null"));
            assertEquals(hidden, rows(account, "result = 'FEATURE_NOT_ALLOWED' and status = 404 and route is not null"));
        }

        String own = "192.0.2.30";
        Account none = app.account("REAL", List.of(), own, 600, 30, 4);
        assertEquals(403, getFrom(own, "/devices", none).statusCode());
        assertEquals(403, ReadOnlyApiTestApplication.send(app.api("/devices", none).setHeader("X-Forwarded-For", own)
                .method("HEAD", HttpRequest.BodyPublishers.noBody())).statusCode());
        app.accounts().change(Ui2Rows.ACTOR, none.accountId(), new ApiAccountService.Entry("Synthetic chosen", "Synthetic test",
                "Synthetic person", "REAL", List.of(own), List.of("FIREWALLS"), 600, 30, 4),
                accountView(none).path("revision").asInt(), "Synthetic: firewalls");
        assertEquals(200, getFrom(own, "/devices", none).statusCode(), "the key still works and the next request sees the change");
        assertEquals(403, getFrom(own, "/api/v2/policy/tree", none).statusCode());
    }

    /** Status, body and headers, without the two that differ between any two requests. */
    private static String whole(HttpResponse<String> answer) {
        var headers = new TreeMap<String, List<String>>(String.CASE_INSENSITIVE_ORDER);
        headers.putAll(answer.headers().map());
        headers.remove("Date");
        headers.remove("X-Request-Id");
        return answer.statusCode() + answer.body() + headers;
    }

    private static List<String> ids(HttpResponse<String> list) throws Exception {
        List<String> ids = new ArrayList<>();
        JSON.readTree(list.body()).path("devices").forEach(device -> ids.add(device.path("device_id").asText()));
        return ids;
    }

    /**
     * Amendment A-2026-12-31: the single-device routes separate firewalls from other devices as the two lists do, for every
     * kind; a device of a kind that is not chosen is answered like one that does not exist.
     */
    @Test
    void aSingleDeviceFollowsItsKindAsTheListsDo() throws Exception {
        Map<String, String> devices = new LinkedHashMap<>();
        for (String vendor : GenericDevices.VENDORS) devices.put(app.seedDevice(vendor, null), vendor);
        for (String vendor : List.of("check_point", "palo_alto", "fortinet", "cisco_asa", "radware", "infoblox", "bluecoat")) {
            devices.put(app.seedDevice(vendor, null), vendor);
        }
        int number = 40;
        for (List<String> features : List.of(List.of("FIREWALLS"), List.of("OTHER_DEVICES"),
                List.of("FIREWALLS", "OTHER_DEVICES"), List.<String>of())) {
            String address = "192.0.2." + number++;
            Account account = app.account("REAL", features, address, 6000, 600, 8);
            boolean firewalls = features.contains("FIREWALLS");
            boolean others = features.contains("OTHER_DEVICES");
            List<String> listed = new ArrayList<>();
            if (firewalls) listed.addAll(ids(getFrom(address, "/devices", account)));
            if (others) listed.addAll(ids(getFrom(address, "/api/v2/generic-devices", account)));
            int hidden = 0;
            int unknown = 0;
            for (String suffix : List.of("", "/inventory")) {
                String none = null;
                if (firewalls || others) {
                    none = whole(getFrom(address, "/devices/no-such-device" + suffix, account));
                    assertTrue(none.startsWith("404{\"error\":\"NOT_FOUND\"}"), none);
                    unknown++;
                }
                for (var device : devices.entrySet()) {
                    boolean generic = GenericDevices.isGeneric(device.getValue());
                    boolean covered = generic ? others : firewalls;
                    String what = features + " " + device.getValue() + " " + suffix;
                    var answer = getFrom(address, "/devices/" + device.getKey() + suffix, account);
                    assertEquals(covered, listed.contains(device.getKey()), "the list " + what);
                    if (features.isEmpty()) {
                        assertEquals(403, answer.statusCode(), what);
                        assertEquals("{\"error\":\"API_ROUTE_NOT_ALLOWED\"}", answer.body(), what);
                    } else if (covered) {
                        assertEquals(200, answer.statusCode(), what);
                    } else {
                        assertEquals(none, whole(answer), what);
                        hidden++;
                    }
                }
            }
            assertEquals(hidden, rows(account, "result = 'FEATURE_NOT_ALLOWED' and status = 404 and route is not null"));
            assertEquals(unknown, rows(account, "result = 'NOT_FOUND' and status = 404"));
            if (others) {
                var none = whole(getFrom(address, "/api/v2/generic-devices/no-such-device", account));
                for (var device : devices.entrySet()) {
                    if (GenericDevices.isGeneric(device.getValue())) continue;
                    assertEquals(none, whole(getFrom(address, "/api/v2/generic-devices/" + device.getKey(), account)),
                            device.getValue());
                }
            }
        }
    }

    /** A cluster is read only when the kind of every member is chosen; otherwise it is a reference nobody carries. */
    @Test
    void aClusterFollowsTheKindOfItsMembers() throws Exception {
        String firewallPair = "cluster-synthetic-fw";
        String otherPair = "cluster-synthetic-sw";
        String mixed = "cluster-synthetic-mixed";
        app.seedDevice("check_point", firewallPair);
        app.seedDevice("check_point", firewallPair);
        app.seedDevice("cisco_nxos", otherPair);
        app.seedDevice("cisco_nxos", otherPair);
        app.seedDevice("check_point", mixed);
        app.seedDevice("f5_bigip", mixed);

        Account firewalls = app.account("REAL", List.of("FIREWALLS"), "192.0.2.50", 600, 30, 4);
        var none = whole(getFrom("192.0.2.50", "/clusters/no-such-cluster/inventory", firewalls));
        assertTrue(none.startsWith("404{\"error\":\"NOT_FOUND\"}"), none);
        assertEquals(200, getFrom("192.0.2.50", "/clusters/" + firewallPair + "/inventory", firewalls).statusCode());
        for (String cluster : List.of(otherPair, mixed)) {
            assertEquals(none, whole(getFrom("192.0.2.50", "/clusters/" + cluster + "/inventory", firewalls)), cluster);
        }
        assertEquals(2, rows(firewalls, "result = 'FEATURE_NOT_ALLOWED' and status = 404 and route = '/clusters/*/inventory'"));

        Account both = app.account("REAL", List.of("FIREWALLS", "OTHER_DEVICES"), "192.0.2.51", 600, 30, 4);
        for (String cluster : List.of(firewallPair, otherPair, mixed)) {
            assertEquals(200, getFrom("192.0.2.51", "/clusters/" + cluster + "/inventory", both).statusCode(), cluster);
        }
    }

    /** All threads of the API port wait; the screens do not notice. */
    @Test
    void peopleAreAnsweredWhileTheApiPortIsFull() throws Exception {
        Account account = app.account("MASKED", 600, 30, 8);
        assertEquals(200, app.person("/devices").statusCode());
        PolicyBulkhead bulkhead = app.context.getBean(PolicyBulkhead.class);
        List<PolicyBulkhead.Permit> places = new ArrayList<>();
        List<CompletableFuture<HttpResponse<String>>> waiting = new ArrayList<>();
        try {
            for (int i = 0; i < 4; i++) places.add(bulkhead.tryEnter());
            assertEquals(0, bulkhead.available());
            String policy = "/api/v2/policy/policies/" + app.estate.policyId() + "?page=0";
            for (int i = 0; i < API_THREADS; i++) {
                waiting.add(ReadOnlyApiTestApplication.http().sendAsync(app.api(policy, account).build(),
                        HttpResponse.BodyHandlers.ofString()));
            }
            Thread.sleep(1_500);
            assertThrows(HttpTimeoutException.class, () -> ReadOnlyApiTestApplication.send(
                    app.api("/api/v2/policy/tree", account).timeout(Duration.ofSeconds(1))), "every API thread is taken");
            assertEquals(200, app.person("/devices").statusCode());
            assertEquals(200, app.person("/api/v2/generic-devices").statusCode());
            assertTrue(waiting.stream().noneMatch(CompletableFuture::isDone), "the API port was full all the time");
        } finally {
            places.forEach(PolicyBulkhead.Permit::close);
        }
        for (var one : waiting) assertEquals(200, one.join().statusCode());
        assertEquals(API_THREADS, rows(account, "route = '/api/v2/policy/policies/*' and status = 200"));
    }

    @Test
    void theProductSwitchStopsEveryKeyFromTheNextRequest() throws Exception {
        Account account = app.account("MASKED", 600, 30, 4);
        assertEquals(200, app.get("/devices", account).statusCode());
        app.accounts().saveAccess(Ui2Rows.ACTOR, false, 180, null, "Synthetic: off");
        try {
            assertEquals(401, app.get("/devices", account).statusCode());
            assertEquals(1, rows(account, "result = 'ACCESS_OFF' and status = 401"));
        } finally {
            app.accounts().saveAccess(Ui2Rows.ACTOR, true, 180, null, "Synthetic: on again");
        }
        assertEquals(200, app.get("/devices", account).statusCode());
        JsonNode usage = JSON.valueToTree(app.accounts().usage(account.accountId(), null, null));
        assertEquals(3, usage.path("rows").size());
        assertEquals("OK", usage.path("rows").path(0).path("result").asText());
        assertFalse(usage.path("more").asBoolean());
    }
}
