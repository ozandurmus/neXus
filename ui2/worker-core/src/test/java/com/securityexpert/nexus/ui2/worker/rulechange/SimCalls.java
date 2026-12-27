package com.securityexpert.nexus.ui2.worker.rulechange;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimJson;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimXml;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;

/**
 * The plain HTTPS calls the simulator tests make, each written out as section 7 of the rule change contract writes it. Not a
 * product client.
 */
final class SimCalls {

    record Reply(int status, String body) {
        boolean ok() {
            return status == 200 && body.startsWith("<response status=\"success\"");
        }

        Map<String, Object> json() {
            return SimJson.object(body);
        }
    }

    /** Built at run time; nothing secret-shaped is in the source. */
    static final String PASSWORD = "p-" + UUID.randomUUID();

    final SimulatedManager manager;
    private final HttpClient http;
    Duration timeout = TestTimeouts.scaled(Duration.ofSeconds(10));
    /** Panorama's API key or Check Point's session id. */
    String token;

    SimCalls(SimulatedManager manager) {
        this.manager = manager;
        this.http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .sslContext(manager.certificate().clientContext()).build();
    }

    Reply send(String path, String contentType, String body, Map<String, String> headers) {
        HttpRequest.Builder request = HttpRequest.newBuilder(manager.uri().resolve(path)).timeout(timeout)
                .header("Content-Type", contentType).POST(HttpRequest.BodyPublishers.ofString(body));
        headers.forEach(request::header);
        try {
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            return new Reply(response.statusCode(), response.body());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    // ---- Panorama -----------------------------------------------------------------------------------------------

    Reply pan(String... pairs) {
        Map<String, String> form = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            form.put(pairs[i], pairs[i + 1]);
        }
        String body = form.entrySet().stream()
                .map(field -> field.getKey() + "=" + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        return send("/api/", "application/x-www-form-urlencoded", body,
                token == null ? Map.of() : Map.of("X-PAN-KEY", token));
    }

    Reply signIn(String user) {
        token = null;
        Reply reply = pan("type", "keygen", "user", user, "password", PASSWORD);
        if (reply.ok()) {
            token = SimXml.parse(reply.body()).getTextContent();
        }
        return reply;
    }

    Reply op(String cmd) {
        return pan("type", "op", "cmd", cmd);
    }

    Reply systemInfo() {
        return op("<show><system><info/></system></show>");
    }

    Reply pendingChanges() {
        return op("<check><pending-changes/></check>");
    }

    Reply changeSummary() {
        return op("<show><config><list><change-summary/></list></config></show>");
    }

    Reply configLocks() {
        return op("<show><config-locks/></show>");
    }

    Reply commitLocks() {
        return op("<show><commit-locks/></show>");
    }

    Reply job(int id) {
        return op("<show><jobs><id>" + id + "</id></jobs></show>");
    }

    Reply lockAdd(String group, String comment) {
        return pan("type", "op", "vsys", group, "cmd", "<request><config-lock><add><comment>" + SimXml.escape(comment)
                + "</comment></add></config-lock></request>");
    }

    Reply lockRemove(String group) {
        return pan("type", "op", "vsys", group, "cmd", "<request><config-lock><remove/></config-lock></request>");
    }

    static String rules(String group) {
        return "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='" + group
                + "']/pre-rulebase/security/rules";
    }

    static String entry(String group, String rule) {
        return rules(group) + "/entry[@name='" + rule + "']";
    }

    Reply candidate(String xpath) {
        return pan("type", "config", "action", "get", "xpath", xpath);
    }

    Reply running(String xpath) {
        return pan("type", "config", "action", "show", "xpath", xpath);
    }

    Reply set(String group, String rule, String element) {
        return pan("type", "config", "action", "set", "xpath", entry(group, rule), "element", element);
    }

    Reply disable(String group, String rule, String description) {
        return set(group, rule, "<disabled>yes</disabled><description>" + SimXml.escape(description) + "</description>");
    }

    Reply enable(String group, String rule) {
        return set(group, rule, "<disabled>no</disabled>");
    }

    Reply removeDescription(String group, String rule) {
        return pan("type", "config", "action", "delete", "xpath", entry(group, rule) + "/description");
    }

    Reply delete(String group, String rule) {
        return pan("type", "config", "action", "delete", "xpath", entry(group, rule));
    }

    Reply move(String group, String rule, String where, String other) {
        return pan("type", "config", "action", "move", "xpath", entry(group, rule), "where", where, "dst", other);
    }

    Reply commit(String account, String group) {
        return pan("type", "commit", "action", "partial", "cmd", "<commit><partial><admin><member>" + account
                + "</member></admin><device-group><member>" + group + "</member></device-group></partial></commit>");
    }

    // ---- Check Point --------------------------------------------------------------------------------------------

    Reply cp(String command, Object... pairs) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            body.put((String) pairs[i], pairs[i + 1]);
        }
        return send("/web_api/" + command, "application/json", SimJson.write(body),
                token == null ? Map.of() : Map.of("X-chkp-sid", token));
    }

    Reply login(String user, String domain, boolean readOnly) {
        token = null;
        Reply reply = readOnly
                ? cp("login", "user", user, "password", PASSWORD, "domain", domain, "read-only", true)
                : cp("login", "user", user, "password", PASSWORD, "domain", domain, "read-only", false,
                        "continue-last-session", false, "session-name", "job-1", "session-description",
                        "rule change job 1");
        if (reply.status() == 200) {
            token = (String) reply.json().get("sid");
        }
        return reply;
    }

    Reply showRule(String layer, String uid) {
        return cp("show-access-rule", "layer", layer, "uid", uid, "details-level", "full");
    }

    Reply showRulebase(String layer, int offset) {
        return cp("show-access-rulebase", "uid", layer, "limit", 500, "offset", offset, "details-level", "standard");
    }

    Reply disableRule(String layer, String uid, String comments) {
        return cp("set-access-rule", "layer", layer, "uid", uid, "enabled", false, "comments", comments);
    }

    Reply showTask(Object task) {
        return cp("show-task", "task-id", task, "details-level", "full");
    }

    static String taskStatus(Reply reply) {
        return (String) ((Map<?, ?>) ((java.util.List<?>) reply.json().get("tasks")).get(0)).get("status");
    }
}
