package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * CLI parity for Administration > Access and identity > API accounts: the same routes the screen calls, with the stored
 * session cookie and CSRF token. The server owns every check; the CLI refuses a malformed command before any call. A new key
 * is in the one answer that made it, which {@code api-account-add} and {@code api-account-rotate} print once.
 */
final class ApiAccountsCli {

    static final String ACCOUNTS = "/api/v2/api-accounts";
    static final String KEYS = "/api/v2/api-account-keys";
    static final String ACCESS = "/api/v2/api-access";

    static final List<String> USAGES = List.of(
            "api-accounts",
            "api-account-add name=<text> purpose=<text> person=<text> reason=<text> [names=masked|real] [addresses=a,b] [features=ipam,firewalls,other_devices,network_map,policy] [requests=N] [device_lists=N] [parallel=N]",
            "api-account-set <accountId> reason=<text> [name=] [purpose=] [person=] [names=] [addresses=] [features=] [requests=] [device_lists=] [parallel=]",
            "api-account-switch <accountId> on|off <reason>",
            "api-account-rotate <accountId> <reason>",
            "api-account-revoke <accountId> <reason> --yes",
            "api-key-revoke <keyId> <reason> --yes",
            "api-access on|off <reason> [days=N]",
            "api-access-revoke-all <reason> --yes");

    /** Command-line key to body field. */
    private static final Map<String, String> FIELDS = Map.of("name", "display_name", "purpose", "purpose",
            "person", "responsible_person", "names", "names", "addresses", "allowed_addresses", "features", "features",
            "requests", "requests_per_minute", "device_lists", "device_lists_per_minute", "parallel", "parallel_requests",
            "reason", "reason");
    private static final Set<String> NUMBERS = Set.of("requests_per_minute", "device_lists_per_minute", "parallel_requests");

    private final NexusSessionCli cli;

    ApiAccountsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        USAGES.forEach(usage -> System.out.println("  " + usage));
    }

    /** @return exit code, or -1 when {@code args[0]} is not an API account command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "api-accounts" -> {
                exactly(args, 1, 0);
                yield send("GET", ACCOUNTS, null);
            }
            case "api-account-add" -> {
                Map<String, Object> body = pairs(args, 1, 1);
                for (String required : List.of("display_name", "purpose", "responsible_person", "reason")) {
                    if (!body.containsKey(required)) throw new IllegalArgumentException("usage: " + USAGES.get(1));
                }
                yield send("POST", ACCOUNTS, body);
            }
            case "api-account-set" -> change(args);
            case "api-account-switch" -> {
                exactly(args, 4, 3);
                yield send("POST", ACCOUNTS + "/" + segment(args[1]) + "/switch",
                        body("enabled", onOrOff(args[2], 3), "reason", args[3]));
            }
            case "api-account-rotate" -> {
                exactly(args, 3, 4);
                yield send("POST", ACCOUNTS + "/" + segment(args[1]) + "/keys", body("reason", args[2]));
            }
            case "api-account-revoke" -> {
                confirmed(args, 4, 5);
                yield send("POST", ACCOUNTS + "/" + segment(args[1]) + "/revoke", body("reason", args[2]));
            }
            case "api-key-revoke" -> {
                confirmed(args, 4, 6);
                yield send("POST", KEYS + "/" + segment(args[1]) + "/revoke", body("reason", args[2]));
            }
            case "api-access" -> access(args);
            case "api-access-revoke-all" -> {
                confirmed(args, 3, 8);
                yield send("POST", ACCESS + "/revoke-all", body("reason", args[1]));
            }
            default -> -1;
        };
    }

    /**
     * The route takes the account in full, so the stored values are read and the named ones replaced. What the account may read is
     * sent only when it is named: left out, the server keeps it.
     */
    private int change(String[] args) throws IOException, InterruptedException {
        if (args.length < 3) throw new IllegalArgumentException("usage: " + USAGES.get(2));
        String accountId = args[1];
        Map<String, Object> changes = pairs(args, 2, 2);
        if (!changes.containsKey("reason")) throw new IllegalArgumentException("usage: " + USAGES.get(2));
        HttpResponse<byte[]> current = cli.call("GET", ACCOUNTS, null);
        if (current.statusCode() / 100 != 2) return NexusSessionCli.print(current);
        Map<?, ?> account = find(MiniJson.parse(new String(current.body(), StandardCharsets.UTF_8)), accountId);
        if (account == null) {
            System.err.println("FAILED: no API account with this id");
            return 1;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        for (String field : List.of("display_name", "purpose", "responsible_person", "names", "allowed_addresses", "revision")) {
            body.put(field, account.get(field));
        }
        if (account.get("limits") instanceof Map<?, ?> limits) {
            for (String field : NUMBERS) body.put(field, limits.get(field));
        }
        body.putAll(changes);
        return send("PUT", ACCOUNTS + "/" + segment(accountId), body);
    }

    private int access(String[] args) throws IOException, InterruptedException {
        if (args.length < 3 || args.length > 4) throw new IllegalArgumentException("usage: " + USAGES.get(7));
        boolean enabled = onOrOff(args[1], 7);
        Object days = null;
        if (args.length == 4) {
            if (!args[3].startsWith("days=")) throw new IllegalArgumentException("usage: " + USAGES.get(7));
            days = number("days", args[3].substring(5));
        } else {
            HttpResponse<byte[]> current = cli.call("GET", ACCOUNTS, null);
            if (current.statusCode() / 100 != 2) return NexusSessionCli.print(current);
            if (MiniJson.parse(new String(current.body(), StandardCharsets.UTF_8)) instanceof Map<?, ?> view
                    && view.get("access") instanceof Map<?, ?> access) {
                days = access.get("key_validity_days");
            }
            if (days == null) {
                System.err.println("FAILED: the stored key validity could not be read; give days=N");
                return 1;
            }
        }
        return send("PUT", ACCESS, body("enabled", enabled, "key_validity_days", days, "reason", args[2]));
    }

    private int send(String method, String path, Map<String, Object> body) throws IOException, InterruptedException {
        return NexusSessionCli.print(cli.call(method, path, body == null ? null : write(body)));
    }

    private static Map<?, ?> find(Object view, String accountId) {
        if (view instanceof Map<?, ?> map && map.get("accounts") instanceof List<?> accounts) {
            for (Object one : accounts) {
                if (one instanceof Map<?, ?> account && accountId.equals(account.get("account_id"))) return account;
            }
        }
        return null;
    }

    private static Map<String, Object> pairs(String[] args, int from, int usage) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = from; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq <= 0 ? "" : args[i].substring(0, eq);
            String field = FIELDS.get(key);
            if (field == null || body.containsKey(field)) throw new IllegalArgumentException("usage: " + USAGES.get(usage));
            String value = args[i].substring(eq + 1);
            if (NUMBERS.contains(field)) {
                body.put(field, number(key, value));
            } else if ("allowed_addresses".equals(field)) {
                body.put(field, value.isBlank() ? List.of() : List.of(value.split(",")));
            } else if ("features".equals(field)) {
                // The server holds the closed set and refuses another word; no word at all means the account may read nothing.
                body.put(field, value.isBlank() ? List.of() : Arrays.stream(value.split(",", -1))
                        .map(word -> word.strip().toUpperCase(Locale.ROOT)).toList());
            } else if ("names".equals(field)) {
                if (!"masked".equals(value) && !"real".equals(value)) throw new IllegalArgumentException("names must be masked or real");
                body.put(field, value.equals("real") ? "REAL" : "MASKED");
            } else {
                body.put(field, value);
            }
        }
        return body;
    }

    private static Integer number(String key, String value) {
        if (!value.matches("[0-9]{1,6}")) throw new IllegalArgumentException(key + " must be a whole number");
        return Integer.valueOf(value);
    }

    private static boolean onOrOff(String value, int usage) {
        if (!"on".equals(value) && !"off".equals(value)) throw new IllegalArgumentException("usage: " + USAGES.get(usage));
        return "on".equals(value);
    }

    private static void exactly(String[] args, int count, int usage) {
        if (args.length != count) throw new IllegalArgumentException("usage: " + USAGES.get(usage));
    }

    private static void confirmed(String[] args, int count, int usage) {
        exactly(args, count, usage);
        if (!"--yes".equals(args[count - 1])) throw new IllegalArgumentException("usage: " + USAGES.get(usage));
    }

    private static String segment(String id) {
        return URLEncoder.encode(id, StandardCharsets.UTF_8);
    }

    private static Map<String, Object> body(Object... pairs) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) body.put((String) pairs[i], pairs[i + 1]);
        return body;
    }

    /** {@link NexusSessionCli#json} has no lists; the addresses and the features are. */
    private static String write(Map<String, Object> body) {
        List<String> parts = new ArrayList<>();
        body.forEach((key, value) -> {
            if (value instanceof List<?> list) {
                List<String> items = list.stream().map(item -> "\"" + NexusSessionCli.escape(String.valueOf(item)) + "\"").toList();
                parts.add("\"" + key + "\":[" + String.join(",", items) + "]");
            } else {
                String one = NexusSessionCli.json(java.util.Collections.singletonMap(key, value));
                parts.add(one.substring(1, one.length() - 1));
            }
        });
        return "{" + String.join(",", parts) + "}";
    }
}
