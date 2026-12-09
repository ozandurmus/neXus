package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * CLI parity for Administration > Audit and the Roles list (standing directive {@code cli_parity_for_every_ui_action}), read
 * only: {@code GET /audit-logs} and {@code GET /roles} with the stored session cookie. The server owns the role gate
 * ({@code security_admin} for both reads), the filter validation (400 {@code PRODUCT_MODULE_INVALID} /
 * {@code CORRELATION_ID_INVALID}) and the masking; the CLI prints what it sent, in the order it sent it. There is no
 * {@code GET /roles/{id}} route, so {@code role <id>} picks one entry out of the list answer. No role write verb exists here.
 */
final class AuditRolesCli {

    static final String USAGE_AUDIT = "audit-logs [--module <wireValue>] [--correlation <uuid>]";
    static final String USAGE_ROLES = "roles";
    static final String USAGE_ROLE = "role <id>";

    private static final Object UNREADABLE = new Object();

    private final NexusSessionCli cli;

    AuditRolesCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_AUDIT);
        System.out.println("                                                 security_admin: Administration > Audit, newest events first; narrow to one module or one correlation chain");
        System.out.println("  " + USAGE_ROLES + "                                        security_admin: Roles list: name, token string, built-in, permission count");
        System.out.println("  " + USAGE_ROLE + "                                     security_admin: one role from the Roles list with its permissions");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "audit-logs" -> {
                return auditLogs(args);
            }
            case "roles" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_ROLES);
                return roles(null);
            }
            case "role" -> {
                if (args.length != 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_ROLE);
                return roles(args[1]);
            }
            default -> {
                return -1;
            }
        }
    }

    private int auditLogs(String[] args) throws IOException, InterruptedException {
        String module = null;
        String correlation = null;
        for (int i = 1; i < args.length; i += 2) {
            if (i + 1 >= args.length) throw new IllegalArgumentException("usage: " + USAGE_AUDIT);
            switch (args[i]) {
                case "--module" -> {
                    if (module != null) throw new IllegalArgumentException("usage: " + USAGE_AUDIT);
                    module = args[i + 1];
                }
                case "--correlation" -> {
                    if (correlation != null) throw new IllegalArgumentException("usage: " + USAGE_AUDIT);
                    correlation = args[i + 1];
                }
                default -> throw new IllegalArgumentException("usage: " + USAGE_AUDIT);
            }
        }
        List<String> query = new ArrayList<>();
        List<String> applied = new ArrayList<>();
        if (module != null) {
            query.add("product_module=" + PlatformReadCli.encode(module));
            applied.add("module=" + clean(module));
        }
        if (correlation != null) {
            query.add("correlation_id=" + PlatformReadCli.encode(correlation));
            applied.add("correlation=" + clean(correlation));
        }
        HttpResponse<byte[]> response = cli.call("GET", "/audit-logs" + (query.isEmpty() ? "" : "?" + String.join("&", query)), null);
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        Object parsed = parse(response);
        if (parsed == UNREADABLE) return 1;
        if (!(parsed instanceof Map<?, ?> map) || !(map.get("events") instanceof List<?> events)) {
            System.err.println("The audit answer has no events list; nothing is shown as zero events.");
            return 1;
        }
        System.out.println(events.size() + (events.size() == 1 ? " event" : " events") + ", newest first, as the server sent them (filter: "
                + (applied.isEmpty() ? "none" : String.join(" ", applied)) + ")");
        for (Object event : events) {
            if (!(event instanceof Map<?, ?> e)) {
                System.err.println("The audit answer holds an entry that is not an event object; stopped.");
                return 1;
            }
            System.out.println(text(e, "occurred_at") + "  actor=" + text(e, "actor") + "  action=" + text(e, "action")
                    + "  outcome=" + text(e, "outcome") + "  module=" + text(e, "product_module")
                    + "  correlation=" + text(e, "correlation_id") + "  target=" + text(e, "target"));
        }
        return 0;
    }

    private int roles(String id) throws IOException, InterruptedException {
        HttpResponse<byte[]> response = cli.call("GET", "/roles", null);
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        Object parsed = parse(response);
        if (parsed == UNREADABLE) return 1;
        if (!(parsed instanceof List<?> list)) {
            System.err.println("The roles answer is not a list; nothing is shown as zero roles.");
            return 1;
        }
        List<Map<?, ?>> roles = new ArrayList<>();
        for (Object entry : list) {
            if (!(entry instanceof Map<?, ?> role)) {
                System.err.println("The roles answer holds an entry that is not a role object; stopped.");
                return 1;
            }
            roles.add(role);
        }
        if (id == null) {
            System.out.println(roles.size() + (roles.size() == 1 ? " role" : " roles") + " in the Roles list");
            for (Map<?, ?> role : roles) {
                System.out.println(text(role, "name") + "  token=" + text(role, "tokenString", "token_string")
                        + "  built-in=" + builtIn(role) + "  permissions=" + permissions(role).size()
                        + "  " + text(role, "description"));
            }
            return 0;
        }
        for (Map<?, ?> role : roles) {
            if (!id.equals(String.valueOf(role.get("id")))) continue;
            List<String> permissions = permissions(role);
            System.out.println(text(role, "name") + "  token=" + text(role, "tokenString", "token_string")
                    + "  built-in=" + builtIn(role) + "  id=" + text(role, "id"));
            System.out.println("description: " + text(role, "description"));
            System.out.println(permissions.size() + (permissions.size() == 1 ? " permission" : " permissions"));
            for (String permission : permissions) System.out.println("  " + permission);
            return 0;
        }
        System.err.println("role not found: " + clean(id) + " is not in the list the server returned");
        return 1;
    }

    private static Object parse(HttpResponse<byte[]> response) {
        try {
            return MiniJson.parse(new String(response.body(), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            System.err.println("The server's answer could not be read: " + e.getMessage());
            return UNREADABLE;
        }
    }

    private static String builtIn(Map<?, ?> role) {
        Object flag = role.containsKey("isSystem") ? role.get("isSystem") : role.get("is_system");
        return flag instanceof Boolean b ? (b ? "yes" : "no") : "unknown";
    }

    private static List<String> permissions(Map<?, ?> role) {
        List<String> out = new ArrayList<>();
        if (role.get("permissions") instanceof List<?> list) for (Object p : list) out.add(clean(String.valueOf(p)));
        return out;
    }

    /** The first present key's value as one printable line; absent or null prints {@code -}. */
    private static String text(Map<?, ?> map, String... keys) {
        for (String key : keys) {
            Object value = map.get(key);
            if (value != null) return clean(String.valueOf(value));
        }
        return "-";
    }

    /** A server or operator string on one line: control characters become spaces so nothing can forge a line or escape sequence. */
    private static String clean(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (char c : value.toCharArray()) sb.append(c < 0x20 || c == 0x7f ? ' ' : c);
        return sb.toString();
    }
}
