package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * CLI parity for Administration > Notifications and logging > Notifications, the per-type rows
 * (NOTIFICATION_ROUTING_CONTRACT section 5; backlog {@code notification__routes_cli}): one row per notification type with an
 * enabled switch, a recipients field, last sent, last error and a per-type "Send test". The CLI makes the screen's own calls
 * ({@code GET/PUT /api/v2/config/notifications}, {@code POST .../test-mail}) with the stored session cookie and CSRF token. The
 * server owns every check (the {@code security_admin} role, the whole document, every address); the CLI refuses only a malformed
 * command before any call and prints the server's answer.
 *
 * <p>The {@code cli} module has no JSON library. The {@code routes} array is a closed, flat shape (objects of
 * {@code type}, {@code enabled}, {@code recipients}, {@code last_sent_at}, {@code last_error}), so it is read with a small
 * string-aware scanner and a change replaces exactly the value text of one field; every other byte of the document, and every
 * other route, is sent back as read. A shape the scanner does not recognise stops the command before any write.</p>
 */
final class NotificationRoutesCli {

    static final String PATH = "/api/v2/config/notifications";
    static final String LIST_USAGE = "notifications-routes";
    static final String ROUTE_USAGE = "notifications-route <type> [enabled=true|false] [recipients=a@b.test,c@d.test|default]";
    static final String TEST_USAGE = "notifications-test <syslog|mail [<type>]>";

    /** The closed list of notification types (the server's {@code NotificationRoute.TYPES}, in its order). */
    static final List<String> TYPES = List.of("admin_event", "login_security", "backup_failure", "job_failure", "config_change",
            "compliance_regression", "device_health", "security_scan", "device_crash_file", "backup_size_anomaly",
            "log_finding_critical", "generic_device_connection", "rule_change");

    private final NexusSessionCli cli;

    NotificationRoutesCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + LIST_USAGE + "                           the notification types in the screen's order: enabled, recipients (or default recipients),");
        System.out.println("                                                 last sent (or never) and last error (or none)");
        System.out.println("  " + ROUTE_USAGE);
        System.out.println("                                                 switch one type on or off and/or set its recipients (default = use the default");
        System.out.println("                                                 recipients); only that type changes; security_admin, validated and audited by the server");
        System.out.println("  notifications-test mail [<type>]               send a test mail; with a type, that type's recent events or a sample to that type's");
        System.out.println("                                                 recipients (the answer says recent_events or sample); without, the default test mail");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "notifications-routes" -> list(args);
            case "notifications-route" -> setRoute(args);
            case "notifications-test" -> test(args);
            default -> -1;
        };
    }

    // ---- notifications-routes ----------------------------------------------------------------------------------------

    private int list(String[] args) throws IOException, InterruptedException {
        if (args.length != 1) throw new IllegalArgumentException("usage: " + LIST_USAGE);
        HttpResponse<byte[]> response = cli.call("GET", PATH, null);
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        List<Route> routes = parseRoutes(text(response));
        if (routes == null || routes.isEmpty()) return unreadable(response);
        for (Route route : routes) System.out.println(route.line());
        return 0;
    }

    /** An answer whose route list cannot be read is printed as received; it is never shown as an empty list of types. */
    private static int unreadable(HttpResponse<byte[]> response) {
        System.err.println("UNKNOWN: the notification types could not be read from the answer: " + text(response));
        return 1;
    }

    // ---- notifications-route -----------------------------------------------------------------------------------------

    private int setRoute(String[] args) throws IOException, InterruptedException {
        if (args.length < 3) throw new IllegalArgumentException("usage: " + ROUTE_USAGE);
        String type = args[1];
        if (!TYPES.contains(type)) {
            throw new IllegalArgumentException("unknown notification type: " + type + "; valid types: " + String.join(", ", TYPES)
                    + "; usage: " + ROUTE_USAGE);
        }
        String enabled = null;
        String recipients = null;
        for (int i = 2; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            if (eq <= 0) throw new IllegalArgumentException("usage: " + ROUTE_USAGE + " (got: " + args[i] + ")");
            String key = args[i].substring(0, eq);
            String value = args[i].substring(eq + 1);
            switch (key) {
                case "enabled" -> {
                    if (enabled != null) throw new IllegalArgumentException("usage: " + ROUTE_USAGE + " (key given twice: enabled)");
                    if (!"true".equals(value) && !"false".equals(value)) throw new IllegalArgumentException("enabled must be true or false, got: " + value);
                    enabled = value;
                }
                case "recipients" -> {
                    if (recipients != null) throw new IllegalArgumentException("usage: " + ROUTE_USAGE + " (key given twice: recipients)");
                    if (value.isBlank()) throw new IllegalArgumentException("recipients needs addresses or the word default; usage: " + ROUTE_USAGE);
                    recipients = value;
                }
                default -> throw new IllegalArgumentException("unknown key: " + key + "; usage: " + ROUTE_USAGE);
            }
        }
        HttpResponse<byte[]> current = cli.call("GET", PATH, null);
        if (current.statusCode() / 100 != 2) return NexusSessionCli.print(current);
        String body = text(current);
        List<Route> routes = parseRoutes(body);
        Route target = null;
        int found = 0;
        if (routes != null) {
            for (Route route : routes) {
                if (type.equals(route.type())) {
                    target = route;
                    found++;
                }
            }
        }
        if (target == null || found != 1 || target.enabled == null || target.recipients == null) {
            System.err.println("route " + type + " not found in the saved settings; nothing was sent.");
            return 1;
        }
        // Replace the later value first so the earlier offsets stay valid.
        List<int[]> spans = new ArrayList<>();
        List<String> texts = new ArrayList<>();
        if (recipients != null) {
            spans.add(target.recipients);
            texts.add("default".equals(recipients) ? "\"\"" : "\"" + escape(recipients) + "\"");
        }
        if (enabled != null) {
            spans.add(target.enabled);
            texts.add(enabled);
        }
        String updated = body;
        while (!spans.isEmpty()) {
            int latest = 0;
            for (int i = 1; i < spans.size(); i++) if (spans.get(i)[0] > spans.get(latest)[0]) latest = i;
            int[] span = spans.remove(latest);
            String replacement = texts.remove(latest);
            updated = updated.substring(0, span[0]) + replacement + updated.substring(span[1]);
        }
        List<Route> after = parseRoutes(updated);
        if (after == null || after.size() != routes.size()) {
            System.err.println("route " + type + " could not be changed safely in the saved settings; nothing was sent.");
            return 1;
        }
        HttpResponse<byte[]> saved = cli.call("PUT", PATH, updated);
        if (saved.statusCode() / 100 != 2) return NexusSessionCli.print(saved);
        List<Route> savedRoutes = parseRoutes(text(saved));
        if (savedRoutes != null) {
            for (Route route : savedRoutes) {
                if (type.equals(route.type())) {
                    System.out.println(route.line());
                    return 0;
                }
            }
        }
        System.err.println("Saved, but the answer did not carry the route of " + type + "; the server's answer follows.");
        return NexusSessionCli.print(saved);
    }

    // ---- notifications-test ------------------------------------------------------------------------------------------

    private int test(String[] args) throws IOException, InterruptedException {
        if (args.length < 2) throw new IllegalArgumentException("usage: " + TEST_USAGE);
        if (!"mail".equals(args[1])) {
            return NexusSessionCli.print(cli.call("POST", PATH + "/test-syslog", "{}"));
        }
        if (args.length > 3) throw new IllegalArgumentException("usage: " + TEST_USAGE);
        String type = args.length == 3 ? args[2] : null;
        if (type != null && !TYPES.contains(type)) {
            throw new IllegalArgumentException("unknown notification type: " + type + "; valid types: " + String.join(", ", TYPES)
                    + "; usage: " + TEST_USAGE);
        }
        HttpResponse<byte[]> response = cli.call("POST", PATH + "/test-mail", type == null ? "{}" : "{\"type\":\"" + type + "\"}");
        int code = NexusSessionCli.print(response);
        if (code == 0 && type != null) {
            String body = text(response);
            if (body.contains("\"data\":\"recent_events\"")) System.err.println("The test mail for " + type + " carried its recent events.");
            else if (body.contains("\"data\":\"sample\"")) System.err.println("The test mail for " + type + " carried sample data (no recent events).");
        }
        return code;
    }

    // ---- the routes array --------------------------------------------------------------------------------------------

    /** One row of the {@code routes} array: the value text spans (start, end) inside the whole document, and the decoded values. */
    static final class Route {
        int[] enabled;
        int[] recipients;
        String typeValue;
        String enabledValue;
        String recipientsValue;
        String lastSentValue;
        String lastErrorValue;

        String type() {
            return typeValue;
        }

        String line() {
            String shownRecipients = recipientsValue == null || recipientsValue.isBlank() ? "default recipients" : recipientsValue;
            String sent = lastSentValue == null || lastSentValue.isBlank() ? "never" : lastSentValue;
            String error = lastErrorValue == null || lastErrorValue.isBlank() ? "none" : lastErrorValue;
            return String.format("%-22s enabled: %-3s  recipients: %s  last sent: %s  last error: %s", typeValue,
                    "true".equals(enabledValue) ? "yes" : "no", oneLine(shownRecipients), oneLine(sent), oneLine(error));
        }
    }

    /**
     * The rows of the single top-level {@code routes} array, or null when the document is not that shape: no array, the key
     * more than once, a row that is not a flat object of the five known keys each given once, a type that is not text, or an
     * {@code enabled} that is not {@code true}/{@code false}. A type given twice is a shape the callers refuse separately.
     */
    static List<Route> parseRoutes(String body) {
        int key = body.indexOf("\"routes\"");
        if (key < 0 || body.indexOf("\"routes\"", key + 1) >= 0) return null;
        int pos = skipSpace(body, key + "\"routes\"".length());
        if (pos >= body.length() || body.charAt(pos) != ':') return null;
        pos = skipSpace(body, pos + 1);
        if (pos >= body.length() || body.charAt(pos) != '[') return null;
        pos = skipSpace(body, pos + 1);
        List<Route> routes = new ArrayList<>();
        if (pos < body.length() && body.charAt(pos) == ']') return routes;
        while (pos < body.length()) {
            if (body.charAt(pos) != '{') return null;
            int[] end = new int[1];
            Route route = parseRoute(body, pos, end);
            if (route == null) return null;
            routes.add(route);
            pos = skipSpace(body, end[0]);
            if (pos >= body.length()) return null;
            if (body.charAt(pos) == ']') return routes;
            if (body.charAt(pos) != ',') return null;
            pos = skipSpace(body, pos + 1);
        }
        return null;
    }

    private static Route parseRoute(String body, int open, int[] end) {
        Route route = new Route();
        Set<String> seen = new HashSet<>();
        int pos = skipSpace(body, open + 1);
        while (pos < body.length()) {
            if (body.charAt(pos) != '"') return null;
            int keyEnd = stringEnd(body, pos);
            if (keyEnd < 0) return null;
            String name = unescape(body.substring(pos + 1, keyEnd));
            pos = skipSpace(body, keyEnd + 1);
            if (pos >= body.length() || body.charAt(pos) != ':') return null;
            pos = skipSpace(body, pos + 1);
            int valueStart = pos;
            int valueEnd;
            String decoded;
            if (pos < body.length() && body.charAt(pos) == '"') {
                int close = stringEnd(body, pos);
                if (close < 0) return null;
                valueEnd = close + 1;
                decoded = unescape(body.substring(pos + 1, close));
            } else {
                valueEnd = pos;
                while (valueEnd < body.length() && ",}]{[\"".indexOf(body.charAt(valueEnd)) < 0) valueEnd++;
                if (valueEnd >= body.length() || body.charAt(valueEnd) == '{' || body.charAt(valueEnd) == '[' || body.charAt(valueEnd) == '"') return null;
                String literal = body.substring(valueStart, valueEnd).strip();
                valueEnd = valueStart + body.substring(valueStart, valueEnd).stripTrailing().length();
                if (!literal.equals("null") && !literal.equals("true") && !literal.equals("false") && !literal.matches("-?[0-9.eE+-]+")) return null;
                decoded = "null".equals(literal) ? null : literal;
            }
            if (!seen.add(name)) return null;
            switch (name) {
                case "type" -> route.typeValue = decoded;
                case "enabled" -> {
                    if (!"true".equals(decoded) && !"false".equals(decoded)) return null;
                    route.enabledValue = decoded;
                    route.enabled = new int[] {valueStart, valueEnd};
                }
                case "recipients" -> {
                    route.recipientsValue = decoded;
                    route.recipients = new int[] {valueStart, valueEnd};
                }
                case "last_sent_at" -> route.lastSentValue = decoded;
                case "last_error" -> route.lastErrorValue = decoded;
                default -> {
                    // A key outside the closed shape: the scanner does not know what it holds.
                    return null;
                }
            }
            pos = skipSpace(body, valueEnd);
            if (pos >= body.length()) return null;
            if (body.charAt(pos) == '}') {
                end[0] = pos + 1;
                return route.typeValue == null || route.enabled == null || route.recipients == null ? null : route;
            }
            if (body.charAt(pos) != ',') return null;
            pos = skipSpace(body, pos + 1);
        }
        return null;
    }

    private static int skipSpace(String s, int pos) {
        while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++;
        return pos;
    }

    /** Index of the closing quote of the string opening at {@code open}, or -1. */
    private static int stringEnd(String s, int open) {
        for (int i = open + 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') i++;
            else if (c == '"') return i;
        }
        return -1;
    }

    private static String unescape(String s) {
        if (s.indexOf('\\') < 0) return s;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 >= s.length()) {
                sb.append(c);
                continue;
            }
            char n = s.charAt(++i);
            switch (n) {
                case 'n' -> sb.append('\n');
                case 'r' -> sb.append('\r');
                case 't' -> sb.append('\t');
                case 'u' -> {
                    if (i + 4 < s.length() && s.substring(i + 1, i + 5).matches("[0-9a-fA-F]{4}")) {
                        sb.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                        i += 4;
                    } else {
                        sb.append('u');
                    }
                }
                default -> sb.append(n);
            }
        }
        return sb.toString();
    }

    private static String escape(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> sb.append(c < 0x20 ? String.format("\\u%04x", (int) c) : String.valueOf(c));
            }
        }
        return sb.toString();
    }

    private static String oneLine(String s) {
        return s.replaceAll("[\\r\\n\\t]+", " ");
    }

    private static String text(HttpResponse<byte[]> response) {
        return new String(response.body(), StandardCharsets.UTF_8);
    }
}
