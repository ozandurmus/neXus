package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI parity for Add device > discovery (standing directive {@code cli_parity_for_every_ui_action}): the same three HTTP calls
 * the screen makes ({@code POST /discovery/runs}, {@code GET /discovery/runs/{id}}, {@code POST /discovery/runs/{id}/import}),
 * with the stored session cookie and CSRF token. The server owns every check (role, vendor word, credential reference,
 * admission, what a replay viewer may see) and every audit; the CLI sends what the operator typed and prints what the server
 * answers. Credentials are references (ids) only. Trust enrolment ({@code /discovery/ssh-trust}, {@code /discovery/pan-trust})
 * is not part of these verbs: it carries fingerprints and an operator's claim, and stays with the {@code api} command.
 */
final class DiscoveryCli {

    static final String USAGE_RUN = "discovery-run <managementAddress> <vendor> <credentialReferenceId> --yes";
    static final String USAGE_READ = "discovery-run-read <runId>";
    static final String USAGE_IMPORT =
            "discovery-import <runId> <candidateId>[,<candidateId>...] [--credential <ref>] [--export-passphrase <ref>] --yes";
    private static final String BASE = "/discovery/runs";
    private static final List<String> KNOWN_OUTCOMES = List.of("new", "already_imported", "conflicting", "refused");

    private final NexusSessionCli cli;

    DiscoveryCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_RUN);
        System.out.println("                                                 onboarding_admin: Add device > discovery, start a run (reads the device through the existing controlled job path, like the button)");
        System.out.println("  " + USAGE_READ + "                       a discovery run: state, outcome and its candidates (a replay viewer gets state and counts only)");
        System.out.println("  " + USAGE_IMPORT);
        System.out.println("                                                 onboarding_admin: import the chosen candidates of a finished run; the credentials are reference ids");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a discovery command */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "discovery-run" -> {
                List<String> positional = positionalWithYes(args, USAGE_RUN);
                if (positional.size() != 3) throw new IllegalArgumentException("usage: " + USAGE_RUN);
                String body = "{\"management_address\":" + quote(positional.get(0)) + ",\"vendor\":" + quote(positional.get(1))
                        + ",\"credential_reference_id\":" + quote(positional.get(2)) + "}";
                HttpResponse<byte[]> response = cli.call("POST", BASE, body);
                if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
                Object answer = parse(response);
                if (!(answer instanceof Map<?, ?> map) || !(map.get("run_id") instanceof String)) return unreadable(response);
                return NexusSessionCli.print(response);
            }
            case "discovery-run-read" -> {
                if (args.length != 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_READ);
                HttpResponse<byte[]> response = cli.call("GET", BASE + "/" + PlatformReadCli.encode(args[1]), null);
                if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
                return printRun(response);
            }
            case "discovery-import" -> {
                return importCandidates(args);
            }
            default -> {
                return -1;
            }
        }
    }

    private int importCandidates(String[] args) throws IOException, InterruptedException {
        boolean yes = false;
        String credential = null;
        String passphrase = null;
        List<String> positional = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--yes" -> {
                    if (yes) throw new IllegalArgumentException("usage: " + USAGE_IMPORT);
                    yes = true;
                }
                case "--credential" -> {
                    if (credential != null || i + 1 >= args.length || args[i + 1].isBlank()) {
                        throw new IllegalArgumentException("usage: " + USAGE_IMPORT);
                    }
                    credential = args[++i];
                }
                case "--export-passphrase" -> {
                    if (passphrase != null || i + 1 >= args.length || args[i + 1].isBlank()) {
                        throw new IllegalArgumentException("usage: " + USAGE_IMPORT);
                    }
                    passphrase = args[++i];
                }
                default -> positional.add(args[i]);
            }
        }
        if (!yes || positional.size() != 2 || positional.get(0).isBlank()) throw new IllegalArgumentException("usage: " + USAGE_IMPORT);
        List<String> ids = new ArrayList<>();
        for (String id : positional.get(1).split(",", -1)) {
            if (id.isBlank()) throw new IllegalArgumentException("usage: " + USAGE_IMPORT + " (an empty candidate id in the list)");
            ids.add(quote(id.strip()));
        }
        StringBuilder body = new StringBuilder("{\"candidate_ids\":[").append(String.join(",", ids)).append(']');
        if (credential != null) body.append(",\"credential_reference_id\":").append(quote(credential));
        if (passphrase != null) body.append(",\"export_passphrase_credential_reference_id\":").append(quote(passphrase));
        body.append('}');
        HttpResponse<byte[]> response = cli.call("POST", BASE + "/" + PlatformReadCli.encode(positional.get(0)) + "/import", body.toString());
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        return printImport(response);
    }

    private static int printImport(HttpResponse<byte[]> response) {
        if (!(parse(response) instanceof Map<?, ?> answer) || !(answer.get("results") instanceof List<?> results)) return unreadable(response);
        Map<String, Integer> counts = new LinkedHashMap<>();
        KNOWN_OUTCOMES.forEach(o -> counts.put(o, 0));
        for (Object item : results) {
            if (!(item instanceof Map<?, ?> result) || !(result.get("candidate_id") instanceof String id)
                    || !(result.get("outcome") instanceof String outcome)) {
                return unreadable(response);
            }
            counts.merge(outcome, 1, Integer::sum);
            System.out.println(id + "  outcome=" + outcome + "  device=" + orDash(result.get("device_id")) + "  job=" + orDash(result.get("job_id"))
                    + "  reason=" + orDash(result.get("reason")));
        }
        if (results.isEmpty()) {
            System.err.println("the server returned no result for the requested candidates; nothing is known to be imported");
            return 1;
        }
        counts.forEach((outcome, n) -> {
            if (n > 0 || KNOWN_OUTCOMES.contains(outcome)) System.out.println(outcome + ": " + n);
        });
        return counts.getOrDefault("refused", 0) > 0 || counts.getOrDefault("conflicting", 0) > 0 ? 1 : 0;
    }

    private static int printRun(HttpResponse<byte[]> response) {
        if (!(parse(response) instanceof Map<?, ?> run) || !(run.get("run_id") instanceof String runId) || !(run.get("state") instanceof String state)) {
            return unreadable(response);
        }
        boolean withheld = Boolean.TRUE.equals(run.get("candidates_withheld"));
        List<?> candidates = run.get("candidates") instanceof List<?> list ? list : null;
        String count;
        if (withheld) {
            count = "candidates withheld for this role (the run has " + orDash(run.get("candidate_count")) + ")";
        } else if (candidates == null) {
            return unreadable(response);
        } else if (candidates.isEmpty() && ("REQUESTED".equals(state) || "RUNNING".equals(state))) {
            count = "candidates not listed yet (run is " + state + ")";
        } else {
            count = candidates.size() + " candidates";
        }
        System.out.println("run " + runId + "  vendor=" + orDash(run.get("vendor")) + "  state=" + state + "  job=" + orDash(run.get("job_id"))
                + "  " + count);
        if (run.get("outcome_summary") instanceof Map<?, ?> summary && !summary.isEmpty()) {
            StringBuilder line = new StringBuilder("outcome_summary:");
            summary.forEach((k, v) -> line.append("  ").append(k).append('=').append(v));
            System.out.println(line);
        }
        if (!withheld) {
            for (Object item : candidates) {
                if (!(item instanceof Map<?, ?> candidate) || !(candidate.get("candidate_id") instanceof String)) return unreadable(response);
                StringBuilder line = new StringBuilder();
                line.append(candidate.get("candidate_id"));
                for (String key : List.of("kind", "importable", "registry_state", "existing_device_id", "import_outcome", "display_name",
                        "own_address", "management_address", "cluster_reference", "parent_candidate_id", "model", "software_version",
                        "connection_state")) {
                    Object value = candidate.get(key);
                    if (value != null) line.append("  ").append(key).append('=').append(value);
                }
                System.out.println(line);
            }
        }
        return 0;
    }

    private static int unreadable(HttpResponse<byte[]> response) {
        System.err.println("HTTP " + response.statusCode() + ": the answer could not be read as the expected shape; nothing is reported as done: "
                + new String(response.body(), StandardCharsets.UTF_8));
        return 1;
    }

    /** The positional arguments after the verb, with exactly one {@code --yes} required anywhere among them. */
    private static List<String> positionalWithYes(String[] args, String usage) {
        boolean yes = false;
        List<String> positional = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if ("--yes".equals(args[i])) {
                if (yes) throw new IllegalArgumentException("usage: " + usage);
                yes = true;
            } else {
                if (args[i].isBlank()) throw new IllegalArgumentException("usage: " + usage);
                positional.add(args[i]);
            }
        }
        if (!yes) throw new IllegalArgumentException("usage: " + usage);
        return positional;
    }

    private static String orDash(Object value) {
        return value == null ? "-" : String.valueOf(value);
    }

    private static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c == '\n') out.append("\\n");
            else if (c == '\r') out.append("\\r");
            else if (c == '\t') out.append("\\t");
            else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    /** The parsed JSON value (map, list, string, number text, boolean, null), or {@code null} when the body is not valid JSON. */
    private static Object parse(HttpResponse<byte[]> response) {
        try {
            Reader reader = new Reader(new String(response.body(), StandardCharsets.UTF_8));
            Object value = reader.value();
            reader.end();
            return value;
        } catch (IllegalStateException | IllegalArgumentException | IndexOutOfBoundsException e) {
            return null;
        }
    }

    /** A small strict JSON reader for the server's answers (the cli module carries no JSON library). */
    private static final class Reader {
        private final String text;
        private int pos;

        Reader(String text) {
            this.text = text;
        }

        void end() {
            skip();
            if (pos != text.length()) throw new IllegalStateException("trailing text");
        }

        Object value() {
            skip();
            char c = text.charAt(pos);
            return switch (c) {
                case '{' -> object();
                case '[' -> array();
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                default -> number();
            };
        }

        private Map<String, Object> object() {
            Map<String, Object> map = new LinkedHashMap<>();
            pos++;
            skip();
            if (text.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (true) {
                skip();
                if (text.charAt(pos) != '"') throw new IllegalStateException("key expected");
                String key = string();
                skip();
                if (text.charAt(pos++) != ':') throw new IllegalStateException("colon expected");
                map.put(key, value());
                skip();
                char c = text.charAt(pos++);
                if (c == '}') return map;
                if (c != ',') throw new IllegalStateException("comma expected");
            }
        }

        private List<Object> array() {
            List<Object> list = new ArrayList<>();
            pos++;
            skip();
            if (text.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(value());
                skip();
                char c = text.charAt(pos++);
                if (c == ']') return list;
                if (c != ',') throw new IllegalStateException("comma expected");
            }
        }

        private String string() {
            StringBuilder out = new StringBuilder();
            pos++;
            while (true) {
                char c = text.charAt(pos++);
                if (c == '"') return out.toString();
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                char e = text.charAt(pos++);
                switch (e) {
                    case '"', '\\', '/' -> out.append(e);
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'u' -> {
                        out.append((char) Integer.parseInt(text.substring(pos, pos + 4), 16));
                        pos += 4;
                    }
                    default -> throw new IllegalStateException("bad escape");
                }
            }
        }

        private Object literal(String word, Object value) {
            if (!text.startsWith(word, pos)) throw new IllegalStateException("bad literal");
            pos += word.length();
            return value;
        }

        private String number() {
            int start = pos;
            while (pos < text.length() && "+-0123456789.eE".indexOf(text.charAt(pos)) >= 0) pos++;
            if (start == pos) throw new IllegalStateException("value expected");
            return text.substring(start, pos);
        }

        private void skip() {
            while (pos < text.length() && Character.isWhitespace(text.charAt(pos))) pos++;
        }
    }
}
