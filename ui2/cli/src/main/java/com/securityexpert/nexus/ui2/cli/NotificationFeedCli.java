package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * CLI parity for the notification feed in the rail footer (standing directive {@code cli_parity_for_every_ui_action}): the
 * same two routes the popover calls, {@code GET /notifications} and {@code POST /notifications/read}, with the stored session
 * cookie and CSRF token. The server owns every check (the Operation Admin or Security Admin role for the write; aiview reads
 * but never writes); the CLI prints its answer. The read state is one per installation: marking a notification read marks it
 * for everyone. The write needs {@code --yes}; without it the command prints what it would do and sends nothing.
 *
 * <p>The existing {@code notifications} and {@code notifications-test} commands (the admin settings) are not this class.</p>
 */
final class NotificationFeedCli {

    static final String FEED_USAGE = "notification-feed [--unread]";
    static final String READ_USAGE = "notification-read <id>... --yes | notification-read --all --yes";
    /** A notification id is a system-generated UUID; the CLI only refuses text that cannot be one. */
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9._:-]{1,100}");
    private static final int MAX_IDS = 100;

    private final NexusSessionCli cli;

    NotificationFeedCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + FEED_USAGE + "                  the newest 50 notifications of the rail footer feed; --unread keeps those not yet read");
        System.out.println("  notification-read <id>... --yes                mark notifications read (operation_admin or security_admin; the read state is one per");
        System.out.println("  notification-read --all --yes                  installation, so it applies to everyone; without --yes it prints what it would do)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a notification feed command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "notification-feed" -> feed(args);
            case "notification-read" -> read(args);
            default -> -1;
        };
    }

    private int feed(String[] args) throws IOException, InterruptedException {
        boolean unreadOnly = false;
        if (args.length == 2 && "--unread".equals(args[1])) unreadOnly = true;
        else if (args.length != 1) throw new IllegalArgumentException("usage: " + FEED_USAGE);
        HttpResponse<byte[]> response = cli.call("GET", "/notifications", null);
        if (!unreadOnly || response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        String body = new String(response.body(), StandardCharsets.UTF_8);
        List<String> rows = notificationObjects(body);
        if (rows == null) {
            System.err.println("UNKNOWN: the notification list could not be read.");
            return 1;
        }
        List<String> unread = new ArrayList<>();
        for (String row : rows) if (readAtIsNull(row)) unread.add(row);
        System.out.println("{\"notifications\":[" + String.join(",", unread) + "]}");
        System.err.println(unread.size() + " unread of the newest " + rows.size() + " notifications (older ones are not listed).");
        return 0;
    }

    private int read(String[] args) throws IOException, InterruptedException {
        boolean yes = false;
        boolean all = false;
        List<String> ids = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--yes" -> yes = true;
                case "--all" -> all = true;
                default -> {
                    if (!ID.matcher(args[i]).matches() || !seen.add(args[i])) throw new IllegalArgumentException("usage: " + READ_USAGE);
                    ids.add(args[i]);
                }
            }
        }
        if (all == !ids.isEmpty() || ids.size() > MAX_IDS) throw new IllegalArgumentException("usage: " + READ_USAGE);
        String what = all ? "every unread notification" : ids.size() + " notification" + (ids.size() == 1 ? "" : "s");
        if (!yes) {
            System.out.println("Dry run: would mark " + what + " read. The read state is one per installation: it applies to everyone "
                    + "who uses it. Nothing was sent; repeat the command with --yes to mark.");
            return 0;
        }
        String body = all ? "{\"all\":true}" : "{\"notification_ids\":[\"" + String.join("\",\"", ids) + "\"]}";
        return NexusSessionCli.print(cli.call("POST", "/notifications/read", body));
    }

    /**
     * The top-level objects of the {@code notifications} array of the list answer, each as its own JSON text, or null when
     * the answer is not that shape. Depth- and string-aware, so braces inside a summary or a path never split a row.
     */
    static List<String> notificationObjects(String body) {
        int key = body.indexOf("\"notifications\"");
        if (key < 0) return null;
        int open = body.indexOf('[', key);
        if (open < 0) return null;
        List<String> rows = new ArrayList<>();
        int depth = 0;
        int start = -1;
        boolean inString = false;
        for (int i = open + 1; i < body.length(); i++) {
            char c = body.charAt(i);
            if (inString) {
                if (c == '\\') i++;
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '"') inString = true;
            else if (c == '{') {
                if (depth++ == 0) start = i;
            } else if (c == '}') {
                if (--depth == 0 && start >= 0) {
                    rows.add(body.substring(start, i + 1));
                    start = -1;
                }
            } else if (c == ']' && depth == 0) {
                return rows;
            }
        }
        return null;
    }

    /** True when the row's own (depth one) {@code read_at} is null; a row without that key is not counted as unread. */
    static boolean readAtIsNull(String row) {
        int depth = 0;
        boolean inString = false;
        for (int i = 0; i < row.length(); i++) {
            char c = row.charAt(i);
            if (inString) {
                if (c == '\\') i++;
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '{' || c == '[') depth++;
            else if (c == '}' || c == ']') depth--;
            else if (c == '"') {
                int end = i + 1;
                while (end < row.length() && row.charAt(end) != '"') end += row.charAt(end) == '\\' ? 2 : 1;
                String text = row.substring(i + 1, Math.min(end, row.length()));
                int after = end + 1;
                while (after < row.length() && Character.isWhitespace(row.charAt(after))) after++;
                if (depth == 1 && after < row.length() && row.charAt(after) == ':' && "read_at".equals(text)) {
                    int value = after + 1;
                    while (value < row.length() && Character.isWhitespace(row.charAt(value))) value++;
                    return row.startsWith("null", value);
                }
                i = end;
            }
        }
        return false;
    }
}
