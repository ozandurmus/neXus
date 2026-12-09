package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI parity for binding a stored credential to a device (standing directive {@code cli_parity_for_every_ui_action}): the
 * credential list the device screen's pickers read ({@code GET /credentials}), the "Replace credential" button
 * ({@code PUT /devices/{id}/credential}) and the second-secret buttons ({@code POST /devices/{id}/secrets/{purpose}}), the
 * same calls the screen makes. A credential reference is an opaque id: this class never sends, prints or lists a secret
 * value, and the server owns every check, role and audit entry. The two writes need {@code --yes}.
 */
final class DeviceCredentialCli {

    static final String USAGE_LIST = "credentials";
    static final String USAGE_CREDENTIAL = "device-credential-set <deviceId> <credentialReferenceId> --yes";
    static final String USAGE_SECRET = "device-secret-set <deviceId> <export_passphrase|backup_receiver> <credentialReferenceId> --yes";

    private static final List<String> PURPOSES = List.of("export_passphrase", "backup_receiver");

    private final NexusSessionCli cli;

    DeviceCredentialCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_LIST + "                              list the stored credential references the device pickers offer (GET /credentials; security_admin; references and display names, never a secret)");
        System.out.println("  " + USAGE_CREDENTIAL);
        System.out.println("                                       replace a device's login credential (the Replace credential button; onboarding_admin; the next job uses it;");
        System.out.println("                                       a draft device whose confirmation failed is confirmed again from the screen or: api POST /devices/{id}/confirm)");
        System.out.println("  " + USAGE_SECRET);
        System.out.println("                                       bind a device's second secret by reference (onboarding_admin; the export passphrase or the backup receiver)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "credentials" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_LIST);
                return list();
            }
            case "device-credential-set" -> {
                if (args.length != 4 || !"--yes".equals(args[3]) || args[1].isBlank() || args[2].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_CREDENTIAL);
                }
                HttpResponse<byte[]> response = cli.call("PUT", "/devices/" + PlatformReadCli.encode(args[1]) + "/credential", body(args[2]));
                if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
                String answer = new String(response.body(), StandardCharsets.UTF_8);
                Object parsed = parse(answer);
                if (parsed instanceof Map<?, ?> map && Boolean.TRUE.equals(map.get("ok")) && map.get("changed") instanceof Boolean changed) {
                    System.out.println(changed ? "credential changed" : "already bound, nothing changed");
                    return 0;
                }
                System.err.println("the server answered " + response.statusCode() + " but the answer could not be read as {ok, changed}: " + answer);
                return 1;
            }
            case "device-secret-set" -> {
                if (args.length != 5 || !"--yes".equals(args[4]) || args[1].isBlank() || args[3].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_SECRET);
                }
                if (!PURPOSES.contains(args[2])) {
                    throw new IllegalArgumentException("unknown purpose '" + args[2] + "': use " + String.join(" or ", PURPOSES) + "; usage: " + USAGE_SECRET);
                }
                HttpResponse<byte[]> response = cli.call("POST", "/devices/" + PlatformReadCli.encode(args[1]) + "/secrets/" + args[2], body(args[3]));
                if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
                String answer = new String(response.body(), StandardCharsets.UTF_8);
                if (parse(answer) instanceof Map<?, ?> map && Boolean.TRUE.equals(map.get("ok"))) {
                    System.out.println(args[2] + " secret bound");
                    return 0;
                }
                System.err.println("the server answered " + response.statusCode() + " but the answer could not be read as {ok}: " + answer);
                return 1;
            }
            default -> {
                return -1;
            }
        }
    }

    private int list() throws IOException, InterruptedException {
        HttpResponse<byte[]> response = cli.call("GET", "/credentials", null);
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        String answer = new String(response.body(), StandardCharsets.UTF_8);
        if (!(parse(answer) instanceof Map<?, ?> map) || !(map.get("credentials") instanceof List<?> entries)) {
            System.err.println("the server answered " + response.statusCode() + " but the answer could not be read as a credential list: " + answer);
            return 1;
        }
        for (Object entry : entries) {
            if (!(entry instanceof Map<?, ?>)) {
                System.err.println("the server answered " + response.statusCode() + " but a credential entry could not be read: " + answer);
                return 1;
            }
        }
        System.out.println(entries.size() + " credentials");
        for (Object entry : entries) {
            Map<?, ?> fields = (Map<?, ?>) entry;
            StringBuilder line = new StringBuilder("  ").append(text(fields.get("credential_reference_id")))
                    .append("  ").append(text(fields.get("display_name")));
            if (fields.containsKey("kind")) line.append("  kind=").append(text(fields.get("kind")));
            if (fields.containsKey("created_at")) line.append("  created=").append(text(fields.get("created_at")));
            System.out.println(line);
        }
        return 0;
    }

    private static String body(String credentialReferenceId) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("credential_reference_id", credentialReferenceId);
        return NexusSessionCli.json(fields);
    }

    private static String text(Object value) {
        return value == null ? "-" : String.valueOf(value);
    }

    /** A small strict JSON reader (the cli module has no JSON library); {@code null} for anything that is not valid JSON. */
    static Object parse(String json) {
        try {
            Reader reader = new Reader(json);
            Object value = reader.value();
            reader.skipSpace();
            return reader.pos == json.length() ? value : null;
        } catch (IllegalStateException e) {
            return null;
        }
    }

    private static final class Reader {
        static final Object JSON_NULL = new Object();

        private final String s;
        int pos;

        Reader(String s) {
            this.s = s;
        }

        void skipSpace() {
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++;
        }

        private IllegalStateException bad() {
            return new IllegalStateException("bad json at " + pos);
        }

        Object value() {
            skipSpace();
            if (pos >= s.length()) throw bad();
            char c = s.charAt(pos);
            if (c == '{') return object();
            if (c == '[') return array();
            if (c == '"') return string();
            if (s.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (s.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            if (s.startsWith("null", pos)) { pos += 4; return JSON_NULL; }
            int start = pos;
            while (pos < s.length() && "+-0123456789.eE".indexOf(s.charAt(pos)) >= 0) pos++;
            if (start == pos) throw bad();
            return s.substring(start, pos);
        }

        Map<String, Object> object() {
            Map<String, Object> map = new LinkedHashMap<>();
            pos++;
            skipSpace();
            if (pos < s.length() && s.charAt(pos) == '}') { pos++; return map; }
            while (true) {
                skipSpace();
                if (pos >= s.length() || s.charAt(pos) != '"') throw bad();
                String key = string();
                skipSpace();
                if (pos >= s.length() || s.charAt(pos) != ':') throw bad();
                pos++;
                Object value = value();
                map.put(key, value == JSON_NULL ? null : value);
                skipSpace();
                if (pos >= s.length()) throw bad();
                char c = s.charAt(pos++);
                if (c == '}') return map;
                if (c != ',') throw bad();
            }
        }

        List<Object> array() {
            List<Object> list = new ArrayList<>();
            pos++;
            skipSpace();
            if (pos < s.length() && s.charAt(pos) == ']') { pos++; return list; }
            while (true) {
                Object value = value();
                list.add(value == JSON_NULL ? null : value);
                skipSpace();
                if (pos >= s.length()) throw bad();
                char c = s.charAt(pos++);
                if (c == ']') return list;
                if (c != ',') throw bad();
            }
        }

        String string() {
            StringBuilder sb = new StringBuilder();
            pos++;
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c != '\\') { sb.append(c); continue; }
                if (pos >= s.length()) throw bad();
                char e = s.charAt(pos++);
                switch (e) {
                    case '"', '\\', '/' -> sb.append(e);
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'u' -> {
                        if (pos + 4 > s.length()) throw bad();
                        try {
                            sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                        } catch (NumberFormatException ex) {
                            throw bad();
                        }
                        pos += 4;
                    }
                    default -> throw bad();
                }
            }
            throw bad();
        }
    }
}
