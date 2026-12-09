package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CLI parity for Administration > Access and identity > Local identities ({@code cli_parity_for_every_ui_action}): the five calls
 * the screen makes ({@code GET /local-identities}, {@code POST /local-identities}, {@code .../set-password},
 * {@code .../disable}, {@code .../enable}), with the stored session cookie and CSRF token. The server owns every check (the
 * {@code security_admin} role, the password policy, the last-security-admin refusal); the CLI prints its answer as it comes. A
 * password is never an argument: it comes from {@code --password-file} or from the console prompt (asked twice), sits in a
 * {@code char[]} that is zeroed once the request body is built, and is never printed or logged. There is no role verb here:
 * role assignment goes through {@code /role-bindings} (13G LIA-3.4).
 */
final class LocalIdentitiesCli {

    static final String USAGE_LIST = "local-identities";
    static final String USAGE_ADD = "local-identity-add <name> [--password-file <path>]";
    static final String USAGE_PASSWORD = "local-identity-password <localIdentityId> [--password-file <path>] --yes";
    static final String USAGE_DISABLE = "local-identity-deactivate <localIdentityId> --yes";
    static final String USAGE_ENABLE = "local-identity-activate <localIdentityId> --yes";

    private static final String PATH = "/local-identities";
    private static final Pattern IDENTITIES_ARRAY = Pattern.compile("\"identities\"\\s*:\\s*\\[");

    /** Where a typed password comes from; {@code null} from {@link #read} means there is no console. */
    interface PasswordPrompter {
        char[] read(String prompt);
    }

    private static final PasswordPrompter CONSOLE = prompt -> {
        java.io.Console console = System.console();
        return console == null ? null : console.readPassword("%s", prompt);
    };

    private final NexusSessionCli cli;
    private final PasswordPrompter prompter;

    LocalIdentitiesCli(NexusSessionCli cli) {
        this(cli, CONSOLE);
    }

    LocalIdentitiesCli(NexusSessionCli cli, PasswordPrompter prompter) {
        this.cli = cli;
        this.prompter = prompter;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_LIST + "                              security_admin: the local identities (the Local identities panel)");
        System.out.println("  " + USAGE_ADD + "   security_admin: add a local identity (the Add button); the initial password is read from the file or");
        System.out.println("                                                 asked twice on the console, never an argument; the server checks it against the password policy");
        System.out.println("  " + USAGE_PASSWORD + "");
        System.out.println("                                                 security_admin: set a new password (the Set password dialog asks for confirmation, so --yes is");
        System.out.println("                                                 required); the password is read as for local-identity-add, never an argument");
        System.out.println("  " + USAGE_DISABLE + "   security_admin: disable a local identity (the Disable button, confirmed with --yes; not named local-identity-disable, that verb is the database deployment tool's)");
        System.out.println("  " + USAGE_ENABLE + "    security_admin: enable a local identity (the Enable button, confirmed with --yes; not named local-identity-enable, that verb is the database deployment tool's)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of this class's verbs */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "local-identities" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_LIST);
                yield list(cli.call("GET", PATH, null));
            }
            case "local-identity-add" -> add(args);
            case "local-identity-password" -> setPassword(args);
            case "local-identity-deactivate" -> idAction(args, "disable", USAGE_DISABLE);
            case "local-identity-activate" -> idAction(args, "enable", USAGE_ENABLE);
            default -> -1;
        };
    }

    // ---- the verbs --------------------------------------------------------------------------------

    private int add(String[] args) throws IOException, InterruptedException {
        Options options = options(args, 2, false, USAGE_ADD);
        if (args.length < 2 || args[1].isBlank() || args[1].startsWith("--")) throw new IllegalArgumentException("usage: " + USAGE_ADD);
        char[] password = readPassword(options.passwordFile(), USAGE_ADD, "Initial password: ");
        String body;
        try {
            body = body("local_identity_name", args[1], "initial_password", password);
        } finally {
            Arrays.fill(password, '\0');
        }
        return mutation(cli.call("POST", PATH, body));
    }

    private int setPassword(String[] args) throws IOException, InterruptedException {
        Options options = options(args, 2, true, USAGE_PASSWORD);
        if (args.length < 2 || args[1].isBlank() || args[1].startsWith("--") || !options.yes()) {
            throw new IllegalArgumentException("usage: " + USAGE_PASSWORD);
        }
        char[] password = readPassword(options.passwordFile(), USAGE_PASSWORD, "New password: ");
        String body;
        try {
            body = body("local_identity_id", args[1], "new_password", password);
        } finally {
            Arrays.fill(password, '\0');
        }
        return mutation(cli.call("POST", PATH + "/set-password", body));
    }

    private int idAction(String[] args, String action, String usage) throws IOException, InterruptedException {
        if (args.length != 3 || !"--yes".equals(args[2]) || args[1].isBlank() || args[1].startsWith("--")) {
            throw new IllegalArgumentException("usage: " + usage);
        }
        String body = NexusSessionCli.json(java.util.Map.of("local_identity_id", args[1]));
        return mutation(cli.call("POST", PATH + "/" + action, body));
    }

    // ---- arguments and the password ----------------------------------------------------------------

    private record Options(String passwordFile, boolean yes) {
    }

    /** The {@code --password-file <path>} and (when allowed) {@code --yes} options after the positional ones; each at most once. */
    private static Options options(String[] args, int from, boolean allowYes, String usage) {
        String file = null;
        boolean yes = false;
        for (int i = from; i < args.length; i++) {
            if ("--password-file".equals(args[i]) && file == null && i + 1 < args.length && !args[i + 1].isBlank()) {
                file = args[++i];
            } else if (allowYes && "--yes".equals(args[i]) && !yes) {
                yes = true;
            } else {
                throw new IllegalArgumentException("usage: " + usage);
            }
        }
        return new Options(file, yes);
    }

    /**
     * The password from the file (one trailing newline removed) or, without a file, typed twice on the console. No source, an
     * empty password or two entries that differ is a usage error before any call; no message here ever carries the password.
     */
    private char[] readPassword(String passwordFile, String usage, String prompt) throws IOException {
        if (passwordFile != null) {
            char[] password = fromFile(Path.of(passwordFile));
            if (password.length == 0) throw new IllegalArgumentException("usage: " + usage + " (the password file is empty)");
            return password;
        }
        char[] first = prompter.read(prompt);
        if (first == null) {
            throw new IllegalArgumentException("usage: " + usage + " (no console to ask for the password: give --password-file <path>)");
        }
        char[] second = null;
        try {
            if (first.length == 0) throw new IllegalArgumentException("usage: " + usage + " (the password is empty)");
            second = prompter.read("Repeat the password: ");
            if (second == null || !Arrays.equals(first, second)) {
                throw new IllegalArgumentException("usage: " + usage + " (the two entries differ; nothing was sent)");
            }
            return first;
        } catch (RuntimeException e) {
            Arrays.fill(first, '\0');
            throw e;
        } finally {
            if (second != null) Arrays.fill(second, '\0');
        }
    }

    private static char[] fromFile(Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        CharBuffer decoded = null;
        try {
            decoded = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(bytes));
            int length = decoded.remaining();
            if (length > 0 && decoded.get(length - 1) == '\n') {
                length--;
                if (length > 0 && decoded.get(length - 1) == '\r') length--;
            }
            char[] password = new char[length];
            decoded.get(password, 0, length);
            return password;
        } finally {
            Arrays.fill(bytes, (byte) 0);
            if (decoded != null && decoded.hasArray()) Arrays.fill(decoded.array(), '\0');
        }
    }

    /** {@code {"<textKey>":"<text>","<secretKey>":"<secret>"}}, the secret escaped straight from its buffer. */
    private static String body(String textKey, String text, String secretKey, char[] secret) {
        StringBuilder sb = new StringBuilder(64 + text.length() + secret.length);
        sb.append("{\"").append(textKey).append("\":\"");
        escapeInto(sb, text);
        sb.append("\",\"").append(secretKey).append("\":\"");
        escapeInto(sb, CharBuffer.wrap(secret));
        return sb.append("\"}").toString();
    }

    private static void escapeInto(StringBuilder sb, CharSequence value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
    }

    // ---- the answers -------------------------------------------------------------------------------

    /** A write's answer: the identity view as one line, or the server's refusal as it came; never a silent success. */
    private static int mutation(HttpResponse<byte[]> response) {
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        String body = new String(response.body(), StandardCharsets.UTF_8);
        if (!isRow(body)) {
            System.err.println("the answer could not be read as a local identity view (the change may have been made; check with local-identities): " + body);
            return 1;
        }
        System.out.println(line(body));
        return 0;
    }

    static int list(HttpResponse<byte[]> response) {
        if (response.statusCode() / 100 != 2) return NexusSessionCli.print(response);
        String body = new String(response.body(), StandardCharsets.UTF_8);
        List<String> rows = rows(body);
        if (rows == null) {
            System.err.println("the answer of GET /local-identities could not be read as a local identity list (no count is stated): " + body);
            return 1;
        }
        StringBuilder out = new StringBuilder();
        out.append(rows.size()).append(rows.size() == 1 ? " local identity" : " local identities").append('\n');
        for (String row : rows) out.append(line(row)).append('\n');
        System.out.print(out);
        return 0;
    }

    /** The identity objects of the {@code identities} array, or {@code null} when the answer is not a readable list. */
    static List<String> rows(String body) {
        Matcher start = IDENTITIES_ARRAY.matcher(body);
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
                int end = SessionAdminCli.objectEnd(body, i);
                if (end < 0) return null;
                String row = body.substring(i, end + 1);
                if (!isRow(row)) return null;
                rows.add(row);
                i = end + 1;
            } else {
                return null;
            }
        }
        return null;
    }

    private static boolean isRow(String row) {
        return NexusSessionCli.jsonString(row, "local_identity_id").filter(id -> !id.isBlank()).isPresent();
    }

    private static String line(String row) {
        return NexusSessionCli.jsonString(row, "local_identity_name").orElse("name unknown")
                + "  enabled " + yesNo(row, "enabled")
                + "  must change password " + yesNo(row, "must_change_password")
                + "  created " + NexusSessionCli.jsonString(row, "created_at").orElse("unknown")
                + "  password set " + NexusSessionCli.jsonString(row, "password_set_at").orElse("unknown")
                + "  id " + NexusSessionCli.jsonString(row, "local_identity_id").orElse("unknown");
    }

    private static String yesNo(String row, String key) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(true|false)").matcher(row);
        return m.find() ? ("true".equals(m.group(1)) ? "yes" : "no") : "unknown";
    }
}
