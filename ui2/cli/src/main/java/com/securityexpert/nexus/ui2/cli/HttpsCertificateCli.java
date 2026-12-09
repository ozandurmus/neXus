package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI parity for the HTTPS certificate panel on the Devices workspace (standing directive
 * {@code cli_parity_for_every_ui_action}): the same {@code GET /devices/{id}/https-certificate}, {@code POST .../accept} and
 * {@code PUT .../strict} the screen calls. The server owns every check (role, a pending entry that changed, the audit); the
 * read prints its statement of what this session may do. Accepting a changed certificate is an irreversible trust decision: the
 * exact phrase is passed as an argument, as {@code ssh-trust-accept} does, and the CLI never supplies it. The screen has no typed
 * phrase (its button is "Accept new certificate"); the phrase is the CLI's counterpart of that deliberate click.
 */
final class HttpsCertificateCli {

    static final String PHRASE = "ACCEPT NEW CERTIFICATE";
    static final String USAGE_READ = "https-cert <deviceId>";
    static final String USAGE_ACCEPT = "https-cert-accept <deviceId> <trustEntryId> \"" + PHRASE + "\" --yes";
    static final String USAGE_STRICT = "https-cert-strict <deviceId> <on|off> --yes";
    static final String NO_ENDPOINT = "no HTTPS endpoint recorded for this device";
    private static final String BASE = "/api/v2/devices/";

    private final NexusSessionCli cli;

    HttpsCertificateCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_READ + "                       Devices > HTTPS certificate: strict mode and the pinned / pending certificates of the management server");
        System.out.println("  " + USAGE_ACCEPT);
        System.out.println("                                                 security_admin: accept a changed (pending) certificate; type the phrase exactly");
        System.out.println("  " + USAGE_STRICT + "       security_admin: refuse certificate changes (strict mode) on or off");
    }

    /** @return exit code, or -1 when {@code args[0]} is not an HTTPS certificate command */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "https-cert" -> {
                if (args.length != 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_READ);
                return read(cli.call("GET", device(args[1]) + "/https-certificate", null));
            }
            case "https-cert-accept" -> {
                if (args.length != 5 || !"--yes".equals(args[4]) || !PHRASE.equals(args[3]) || args[1].isBlank() || args[2].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_ACCEPT);
                }
                return NexusSessionCli.print(cli.call("POST", device(args[1]) + "/https-certificate/accept",
                        "{\"trustEntryId\":" + DeviceOnboardingCli.quote(args[2]) + "}"));
            }
            case "https-cert-strict" -> {
                if (args.length != 4 || !"--yes".equals(args[3]) || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_STRICT);
                String value = switch (args[2]) {
                    case "on" -> "true";
                    case "off" -> "false";
                    default -> throw new IllegalArgumentException("usage: " + USAGE_STRICT);
                };
                return NexusSessionCli.print(cli.call("PUT", device(args[1]) + "/https-certificate/strict", "{\"strict\":" + value + "}"));
            }
            default -> {
                return -1;
            }
        }
    }

    private static String device(String id) {
        return BASE + PlatformReadCli.encode(id);
    }

    private static int read(HttpResponse<byte[]> response) {
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        String text = new String(response.body(), StandardCharsets.UTF_8);
        Object parsed;
        try {
            parsed = new Json(text).document();
        } catch (RuntimeException e) {
            return unreadable(text);
        }
        if (!(parsed instanceof Map<?, ?> map) || !(map.get("available") instanceof Boolean available)) return unreadable(text);
        if (!available) {
            System.out.println(NO_ENDPOINT);
            return 0;
        }
        if (!(map.get("strict") instanceof Boolean) || !(map.get("certificate_changed") instanceof Boolean)
                || !(map.get("certificates") instanceof List<?> certificates)) {
            return unreadable(text);
        }
        List<String> lines = new ArrayList<>();
        for (Object entry : certificates) {
            if (!(entry instanceof Map<?, ?> cert)) return unreadable(text);
            lines.add("  " + field(cert, "trust_entry_id") + "  " + field(cert, "status") + "  sha256=" + field(cert, "fingerprint_sha256")
                    + "  subject=" + field(cert, "subject_cn") + "  issuer=" + field(cert, "issuer_cn") + "  not_after=" + field(cert, "not_after"));
        }
        System.out.println("available: true");
        System.out.println("strict: " + map.get("strict"));
        System.out.println("certificate_changed: " + map.get("certificate_changed"));
        System.out.println("can_accept: " + map.get("can_accept") + "  can_set_strict: " + map.get("can_set_strict")
                + "  (the server's statement of what this session may do)");
        System.out.println("certificates: " + lines.size() + (lines.isEmpty() ? " (no certificate observed yet)" : ""));
        lines.forEach(System.out::println);
        return 0;
    }

    private static String field(Map<?, ?> cert, String key) {
        Object value = cert.get(key);
        return value == null ? "UNKNOWN" : String.valueOf(value);
    }

    private static int unreadable(String text) {
        System.err.println("ERROR: the server's answer could not be read as an HTTPS certificate view: "
                + (text.length() > 300 ? text.substring(0, 300) + "..." : text));
        return 1;
    }

    /** A strict, minimal JSON reader (the cli module carries no JSON library): objects, arrays, strings, numbers, booleans, null. */
    private static final class Json {
        private final String s;
        private int i;

        Json(String s) {
            this.s = s;
        }

        Object document() {
            ws();
            Object value = value();
            ws();
            if (i != s.length()) throw new IllegalStateException("trailing data");
            return value;
        }

        private void ws() {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        }

        private char peek() {
            if (i >= s.length()) throw new IllegalStateException("unexpected end");
            return s.charAt(i);
        }

        private void expect(char c) {
            if (peek() != c) throw new IllegalStateException("expected " + c);
            i++;
        }

        private Object value() {
            char c = peek();
            if (c == '{') {
                i++;
                Map<String, Object> map = new LinkedHashMap<>();
                ws();
                if (peek() == '}') {
                    i++;
                    return map;
                }
                while (true) {
                    ws();
                    String key = string();
                    ws();
                    expect(':');
                    ws();
                    map.put(key, value());
                    ws();
                    if (peek() == ',') {
                        i++;
                        continue;
                    }
                    expect('}');
                    return map;
                }
            }
            if (c == '[') {
                i++;
                List<Object> list = new ArrayList<>();
                ws();
                if (peek() == ']') {
                    i++;
                    return list;
                }
                while (true) {
                    ws();
                    list.add(value());
                    ws();
                    if (peek() == ',') {
                        i++;
                        continue;
                    }
                    expect(']');
                    return list;
                }
            }
            if (c == '"') return string();
            if (s.startsWith("true", i)) {
                i += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", i)) {
                i += 5;
                return Boolean.FALSE;
            }
            if (s.startsWith("null", i)) {
                i += 4;
                return null;
            }
            int start = i;
            while (i < s.length() && "+-.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
            if (start == i) throw new IllegalStateException("unexpected character");
            return new java.math.BigDecimal(s.substring(start, i));
        }

        private String string() {
            expect('"');
            StringBuilder out = new StringBuilder();
            while (true) {
                char c = peek();
                i++;
                if (c == '"') return out.toString();
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                char e = peek();
                i++;
                switch (e) {
                    case '"', '\\', '/' -> out.append(e);
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'u' -> {
                        if (i + 4 > s.length()) throw new IllegalStateException("bad escape");
                        out.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                    }
                    default -> throw new IllegalStateException("bad escape");
                }
            }
        }
    }
}
