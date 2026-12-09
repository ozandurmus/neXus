package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CLI parity for the Sessions panel ({@code cli_parity_for_every_ui_action}): {@code GET /sessions} and
 * {@code POST /sessions/revoke}, the two calls the screen makes. The server owns every check (role security_admin, the
 * audit row); the CLI prints its answer. The revoke needs {@code --yes}. An answer that cannot be read is printed as it is
 * and exits non-zero: it is never shown as "0 sessions".
 */
final class SessionAdminCli {

    static final String USAGE_LIST = "sessions";
    static final String USAGE_REVOKE = "session-revoke <sessionId> --yes";

    private static final Pattern SESSIONS_ARRAY = Pattern.compile("\"sessions\"\\s*:\\s*\\[");
    private static final Pattern LABELS_OBJECT = Pattern.compile("\"identity_labels\"\\s*:\\s*(\\{[^{}]*\\})");

    private final NexusSessionCli cli;

    SessionAdminCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_LIST + "                                       security_admin: the active sessions (the Sessions panel)");
        System.out.println("  " + USAGE_REVOKE + "              security_admin: end another session (the Revoke button; the server answers for the session you use)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of this class's verbs */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "sessions" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_LIST);
                yield list(cli.call("GET", "/sessions", null));
            }
            case "session-revoke" -> {
                if (args.length != 3 || !"--yes".equals(args[2]) || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_REVOKE);
                yield NexusSessionCli.print(cli.call("POST", "/sessions/revoke", NexusSessionCli.json(Map.of("sessionId", args[1]))));
            }
            default -> -1;
        };
    }

    static int list(HttpResponse<byte[]> response) {
        String body = new String(response.body(), StandardCharsets.UTF_8);
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        List<String> rows = sessionObjects(body);
        if (rows == null) {
            System.err.println("the answer of GET /sessions could not be read as a session list (no session count is stated): " + body);
            return 1;
        }
        Matcher labelsMatch = LABELS_OBJECT.matcher(body);
        String labels = labelsMatch.find() ? labelsMatch.group(1) : "";
        StringBuilder out = new StringBuilder();
        out.append(rows.size()).append(rows.size() == 1 ? " active session" : " active sessions")
                .append("; idle timeout ").append(seconds(body, "idle_timeout_seconds"))
                .append(", absolute lifetime ").append(seconds(body, "absolute_lifetime_seconds")).append('\n');
        for (String row : rows) {
            String id = NexusSessionCli.jsonString(row, "session_id").orElse("");
            out.append(id)
                    .append("  ").append(NexusSessionCli.jsonString(row, "state").orElse("state unknown"))
                    .append("  created ").append(value(row, "created_at"))
                    .append("  last seen ").append(value(row, "last_seen_at"))
                    .append("  idle deadline ").append(value(row, "idle_deadline_at"))
                    .append("  expires ").append(value(row, "absolute_expires_at"))
                    .append("  machine ").append(machine(row));
            if (!labels.isEmpty()) {
                NexusSessionCli.jsonString(labels, id).ifPresent(label -> out.append("  identity ").append(label));
            }
            out.append('\n');
        }
        System.out.print(out);
        return 0;
    }

    /** The session objects of the {@code sessions} array, or {@code null} when the answer is not a readable session list. */
    static List<String> sessionObjects(String body) {
        Matcher start = SESSIONS_ARRAY.matcher(body);
        if (!start.find()) return null;
        List<String> rows = new ArrayList<>();
        int i = start.end();
        while (i < body.length()) {
            char c = body.charAt(i);
            if (Character.isWhitespace(c) || c == ',') {
                i++;
            } else if (c == ']') {
                return rows;
            } else if (c == '{') {
                int end = objectEnd(body, i);
                if (end < 0) return null;
                String row = body.substring(i, end + 1);
                if (NexusSessionCli.jsonString(row, "session_id").filter(id -> !id.isBlank()).isEmpty()) return null;
                rows.add(row);
                i = end + 1;
            } else {
                return null;
            }
        }
        return null;
    }

    private static int objectEnd(String text, int open) {
        int depth = 0;
        boolean inString = false;
        for (int i = open; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inString) {
                if (c == '\\') i++;
                else if (c == '"') inString = false;
            } else if (c == '"') {
                inString = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}' && --depth == 0) {
                return i;
            }
        }
        return -1;
    }

    private static String value(String row, String key) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(\"((?:[^\"\\\\]|\\\\.)*)\"|-?[0-9][0-9.eE+-]*|null)").matcher(row);
        if (!m.find()) return "unknown";
        if (m.group(2) != null) return m.group(2);
        return "null".equals(m.group(1)) ? "none" : m.group(1);
    }

    private static String machine(String row) {
        Matcher m = Pattern.compile("\"machine\"\\s*:\\s*(true|false)").matcher(row);
        return m.find() ? ("true".equals(m.group(1)) ? "yes" : "no") : "unknown";
    }

    private static String seconds(String body, String key) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*([0-9]+)").matcher(body);
        return m.find() ? m.group(1) + " s" : "unknown";
    }
}
