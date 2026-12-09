package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * CLI parity for the Lifecycle sources panels (standing directive {@code cli_parity_for_every_ui_action}): the catalog sources,
 * the advisory sources and the upload of a saved vendor lifecycle page. Each command makes the same HTTP call the screen makes.
 * The server owns every check (the {@code lifecycle_catalog_write} role, the aiview refusal, the page parse); the CLI prints
 * its answer. The valid {@code page_form} values are those {@code lifecycle-sources} prints; the CLI does not list them. The
 * upload needs {@code --yes}; the file is checked (readable UTF-8, not empty, at most 2 MiB) before anything is sent.
 * The operator catalog's write buttons and the advisory fix-rule decision have named commands too ({@code lifecycle-catalog},
 * {@code -add}, {@code -set}, {@code -delete}, {@code -import}, {@code lifecycle-advisory}, {@code lifecycle-fix-rule}): the
 * same routes and bodies as {@code LifecycleCatalogPanel} and {@code LifecycleVulnerabilitiesPanel}. A malformed command (unknown
 * or repeated key, a date that is not a real calendar date, an over-long text) is refused before any call; a date written
 * {@code none} is sent as null (UNKNOWN stays UNKNOWN, no date is ever invented); the vendor word list stays the server's.
 * Delete, import and the fix-rule decision send nothing without {@code --yes} (exit 2).
 */
final class LifecycleCli {

    static final String SOURCES_USAGE = "lifecycle-sources";
    static final String ADVISORY_SOURCES_USAGE = "lifecycle-advisory-sources";
    static final String VENDOR_PAGE_USAGE = "lifecycle-vendor-page <page_form> <file> --yes";
    static final String CATALOG_USAGE = "lifecycle-catalog";
    static final String CATALOG_ADD_USAGE = "lifecycle-catalog-add vendor=<v> kind=HARDWARE|SOFTWARE product=<p> [end_of_sale=YYYY-MM-DD|none] [end_of_support=...] [end_of_engineering=...] [note=...]";
    static final String CATALOG_SET_USAGE = "lifecycle-catalog-set <catalogId> [vendor=..] [kind=..] [product=..] [end_of_sale=..] [end_of_support=..] [end_of_engineering=..] [note=..]";
    static final String CATALOG_DELETE_USAGE = "lifecycle-catalog-delete <catalogId> --yes";
    static final String CATALOG_IMPORT_USAGE = "lifecycle-catalog-import <file.csv> --yes";
    static final String ADVISORY_USAGE = "lifecycle-advisory <advisoryId>";
    static final String FIX_RULE_USAGE = "lifecycle-fix-rule <advisoryId> <product_key> <train> <take> <line_sha256> confirm|reject --yes";
    static final long MAX_PAGE_BYTES = 2L * 1024 * 1024;
    /** The screen refuses a CSV over this size before sending. */
    static final long MAX_CSV_BYTES = 1_000_000L;
    static final int MAX_PRODUCT = 200;
    static final int MAX_NOTE = 2000;
    private static final Set<String> ENTRY_KEYS = Set.of("vendor", "kind", "product", "end_of_sale", "end_of_support", "end_of_engineering", "note");
    private static final List<String> DATE_KEYS = List.of("end_of_sale", "end_of_support", "end_of_engineering");
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern WHOLE_NUMBER = Pattern.compile("[0-9]{1,9}");
    private static final String YES = "--yes";

    private final NexusSessionCli cli;

    LifecycleCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + SOURCES_USAGE + " | " + ADVISORY_SOURCES_USAGE);
        System.out.println("                                                 Lifecycle sources panels: the catalog's online source, the vendor page forms that can be uploaded, the last uploads and");
        System.out.println("                                                 the entries that need review; the advisory sources and their last fetch");
        System.out.println("  " + VENDOR_PAGE_USAGE);
        System.out.println("                                                 lifecycle_catalog_write: upload a saved vendor lifecycle page (UTF-8 text, 1 byte to 2 MiB) as one of the forms");
        System.out.println("                                                 lifecycle-sources lists; prints upload_id, parsed, needs_review, skipped (audited). Without --yes nothing is sent (exit 2)");
        System.out.println("  " + CATALOG_USAGE);
        System.out.println("                                                 Inventory > Lifecycle catalog: the operator catalog rows (catalog_id, vendor, kind, product, dates, source, note) and can_manage");
        System.out.println("  " + CATALOG_ADD_USAGE);
        System.out.println("  " + CATALOG_SET_USAGE);
        System.out.println("                                                 lifecycle_catalog_write: add a row / edit one (set keeps every key you do not give). Dates are real YYYY-MM-DD dates; none = UNKNOWN (null);");
        System.out.println("                                                 product at most " + MAX_PRODUCT + " characters, note at most " + MAX_NOTE + "; the vendor words are the server's (audited)");
        System.out.println("  " + CATALOG_DELETE_USAGE);
        System.out.println("                                                 lifecycle_catalog_write: delete one catalog row (audited). Without --yes it names the row and sends nothing (exit 2)");
        System.out.println("  " + CATALOG_IMPORT_USAGE);
        System.out.println("                                                 lifecycle_catalog_write: import a CSV (UTF-8, 1 to " + MAX_CSV_BYTES + " bytes; columns vendor,kind,product,end_of_sale,end_of_support,end_of_engineering,note);");
        System.out.println("                                                 prints imported or the server's row errors. Without --yes it prints the byte and line counts and sends nothing (exit 2)");
        System.out.println("  " + ADVISORY_USAGE);
        System.out.println("                                                 One advisory with its devices and its fix rules (state, decidable, line_sha256, can_decide_fix_rules)");
        System.out.println("  " + FIX_RULE_USAGE);
        System.out.println("                                                 advisory_fix_rule_decide (security_admin): confirm or reject one proposed fix rule; take is a whole number and line_sha256 the 64-hex form");
        System.out.println("                                                 lifecycle-advisory printed; a stale rule is refused by the server (FIX_RULE_STALE). Without --yes nothing is sent (exit 2)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a lifecycle command */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "lifecycle-sources":
                noArguments(args, SOURCES_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/lifecycle/catalog-sources", null));
            case "lifecycle-advisory-sources":
                noArguments(args, ADVISORY_SOURCES_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/lifecycle/advisory-sources", null));
            case "lifecycle-vendor-page":
                return vendorPage(args);
            case "lifecycle-catalog":
                noArguments(args, CATALOG_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/lifecycle/catalog", null));
            case "lifecycle-catalog-add":
                return catalogAdd(args);
            case "lifecycle-catalog-set":
                return catalogSet(args);
            case "lifecycle-catalog-delete":
                return catalogDelete(args);
            case "lifecycle-catalog-import":
                return catalogImport(args);
            case "lifecycle-advisory":
                if (args.length != 2) throw new IllegalArgumentException("usage: " + ADVISORY_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/lifecycle/advisories/" + segment(args[1], ADVISORY_USAGE), null));
            case "lifecycle-fix-rule":
                return fixRule(args);
            default:
                return -1;
        }
    }

    private static void noArguments(String[] args, String usage) {
        if (args.length != 1) throw new IllegalArgumentException("usage: " + usage);
    }

    private int vendorPage(String[] args) throws IOException, InterruptedException {
        boolean yes = args.length > 1 && YES.equals(args[args.length - 1]);
        if ((yes ? args.length - 2 : args.length - 1) != 2) throw new IllegalArgumentException("usage: " + VENDOR_PAGE_USAGE);
        String form = args[1];
        if (form.isBlank() || YES.equals(form) || YES.equals(args[2])) throw new IllegalArgumentException("usage: " + VENDOR_PAGE_USAGE);
        String page = readPage(Path.of(args[2]));
        if (!yes) {
            System.out.println("DRY RUN, nothing was sent. Would send: POST /api/v2/lifecycle/catalog/vendor-page with page_form " + form
                    + " and the " + page.getBytes(StandardCharsets.UTF_8).length + " bytes of " + args[2]);
            System.out.println("Repeat the command with --yes to upload the page.");
            return 2;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("page_form", form);
        body.put("page", page);
        return NexusSessionCli.print(cli.call("POST", "/api/v2/lifecycle/catalog/vendor-page", NexusSessionCli.json(body)));
    }

    // ---- operator catalog ----

    private int catalogAdd(String[] args) throws IOException, InterruptedException {
        Map<String, String> given = keyValues(args, 1, CATALOG_ADD_USAGE);
        for (String required : List.of("vendor", "kind", "product")) {
            if (!given.containsKey(required)) throw new IllegalArgumentException("usage: " + CATALOG_ADD_USAGE + " (" + required + " is required)");
        }
        return NexusSessionCli.print(cli.call("POST", "/api/v2/lifecycle/catalog", NexusSessionCli.json(entryBody(given))));
    }

    private int catalogSet(String[] args) throws IOException, InterruptedException {
        if (args.length < 3) throw new IllegalArgumentException("usage: " + CATALOG_SET_USAGE);
        String id = segment(args[1], CATALOG_SET_USAGE);
        Map<String, String> given = keyValues(args, 2, CATALOG_SET_USAGE);
        HttpResponse<byte[]> read = cli.call("GET", "/api/v2/lifecycle/catalog", null);
        if (read.statusCode() / 100 != 2) return NexusSessionCli.print(read);
        Map<String, Object> stored = findEntry(new String(read.body(), StandardCharsets.UTF_8), args[1]);
        Map<String, Object> body = new LinkedHashMap<>();
        if (stored == null) {
            // not in the list: the server answers the edit of an unknown id; the body can only be built from what was given
            for (String required : List.of("vendor", "kind", "product")) {
                if (!given.containsKey(required)) {
                    System.err.println("catalog entry " + args[1] + " is not in the catalog (lifecycle-catalog lists the ids); to ask the server anyway give vendor, kind and product");
                    return 1;
                }
            }
            body.putAll(entryBody(given));
        } else {
            for (String key : List.of("vendor", "kind", "product", "end_of_sale", "end_of_support", "end_of_engineering", "note")) {
                Object value = given.containsKey(key) ? entryValue(key, given.get(key)) : stored.get(key);
                body.put(key, value);
            }
            validateMerged(body);
        }
        return NexusSessionCli.print(cli.call("PUT", "/api/v2/lifecycle/catalog/" + id, NexusSessionCli.json(body)));
    }

    private int catalogDelete(String[] args) throws IOException, InterruptedException {
        boolean yes = args.length > 1 && YES.equals(args[args.length - 1]);
        if ((yes ? args.length - 2 : args.length - 1) != 1 || YES.equals(args[1])) throw new IllegalArgumentException("usage: " + CATALOG_DELETE_USAGE);
        String id = segment(args[1], CATALOG_DELETE_USAGE);
        if (!yes) {
            HttpResponse<byte[]> read = cli.call("GET", "/api/v2/lifecycle/catalog", null);
            if (read.statusCode() / 100 != 2) return NexusSessionCli.print(read);
            Map<String, Object> stored = findEntry(new String(read.body(), StandardCharsets.UTF_8), args[1]);
            System.out.println("DRY RUN, nothing was sent. " + (stored == null
                    ? "No catalog entry " + args[1] + " is in the catalog list (lifecycle-catalog lists the ids)."
                    : "Would delete: POST /api/v2/lifecycle/catalog/" + id + "/delete for " + stored.get("vendor") + " " + stored.get("kind") + " " + stored.get("product")));
            System.out.println("Repeat the command with --yes to delete the entry.");
            return 2;
        }
        return NexusSessionCli.print(cli.call("POST", "/api/v2/lifecycle/catalog/" + id + "/delete", null));
    }

    private int catalogImport(String[] args) throws IOException, InterruptedException {
        boolean yes = args.length > 1 && YES.equals(args[args.length - 1]);
        if ((yes ? args.length - 2 : args.length - 1) != 1 || YES.equals(args[1])) throw new IllegalArgumentException("usage: " + CATALOG_IMPORT_USAGE);
        Path file = Path.of(args[1]);
        if (!Files.isRegularFile(file) || !Files.isReadable(file)) throw new IllegalArgumentException("usage: " + file + " is not a readable file");
        long size = Files.size(file);
        if (size > MAX_CSV_BYTES) throw new IllegalArgumentException("usage: " + file + " is " + size + " bytes; a catalog CSV may be at most " + MAX_CSV_BYTES + " bytes");
        byte[] bytes = Files.readAllBytes(file);
        if (bytes.length > MAX_CSV_BYTES) throw new IllegalArgumentException("usage: " + file + " is larger than " + MAX_CSV_BYTES + " bytes");
        String csv = decodeUtf8(bytes, file);
        if (csv.isBlank()) throw new IllegalArgumentException("usage: " + file + " is empty");
        if (!yes) {
            long lines = csv.lines().count();
            System.out.println("DRY RUN, nothing was sent. Would send: POST /api/v2/lifecycle/catalog/import with the " + bytes.length + " bytes and "
                    + lines + " lines of " + args[1]);
            System.out.println("Repeat the command with --yes to import the file.");
            return 2;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("csv", csv);
        return NexusSessionCli.print(cli.call("POST", "/api/v2/lifecycle/catalog/import", NexusSessionCli.json(body)));
    }

    // ---- advisory fix rule ----

    private int fixRule(String[] args) throws IOException, InterruptedException {
        boolean yes = args.length > 1 && YES.equals(args[args.length - 1]);
        if ((yes ? args.length - 1 : args.length) != 7) throw new IllegalArgumentException("usage: " + FIX_RULE_USAGE);
        for (int i = 1; i <= 6; i++) {
            if (YES.equals(args[i])) throw new IllegalArgumentException("usage: " + FIX_RULE_USAGE);
        }
        String advisory = segment(args[1], FIX_RULE_USAGE);
        String productKey = args[2];
        String train = args[3];
        if (productKey.isBlank()) throw new IllegalArgumentException("usage: product_key must not be blank; " + FIX_RULE_USAGE);
        if (!WHOLE_NUMBER.matcher(args[4]).matches()) throw new IllegalArgumentException("usage: take must be a whole number; " + FIX_RULE_USAGE);
        if (!SHA256.matcher(args[5]).matches()) {
            throw new IllegalArgumentException("usage: line_sha256 must be the 64 lowercase hex characters lifecycle-advisory printed; " + FIX_RULE_USAGE);
        }
        String decision;
        switch (args[6]) {
            case "confirm" -> decision = "CONFIRMED";
            case "reject" -> decision = "REJECTED";
            default -> throw new IllegalArgumentException("usage: the decision is confirm or reject; " + FIX_RULE_USAGE);
        }
        int take = Integer.parseInt(args[4]);
        if (!yes) {
            System.out.println("DRY RUN, nothing was sent. Would send: POST /api/v2/lifecycle/advisories/" + advisory + "/fix-rule-decision to " + args[6]
                    + " the rule product_key " + productKey + ", train " + train + ", take " + take + ", line " + args[5]);
            System.out.println("Repeat the command with --yes to record the decision.");
            return 2;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("product_key", productKey);
        body.put("train", train);
        body.put("take", take);
        body.put("line_sha256", args[5]);
        body.put("decision", decision);
        return NexusSessionCli.print(cli.call("POST", "/api/v2/lifecycle/advisories/" + advisory + "/fix-rule-decision", NexusSessionCli.json(body)));
    }

    // ---- argument checks ----

    /** A path segment: the id as one URL-encoded segment; blank is a usage error. */
    private static String segment(String id, String usage) {
        if (id == null || id.isBlank() || id.startsWith("--")) throw new IllegalArgumentException("usage: " + usage);
        return URLEncoder.encode(id, StandardCharsets.UTF_8).replace("+", "%20");
    }

    /** {@code key=value} words from {@code from}; an unknown or repeated key, or a word without {@code =}, is a usage error. */
    private static Map<String, String> keyValues(String[] args, int from, String usage) {
        Map<String, String> given = new LinkedHashMap<>();
        for (int i = from; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            if (eq <= 0) throw new IllegalArgumentException("usage: " + usage + " (\"" + args[i] + "\" is not key=value)");
            String key = args[i].substring(0, eq);
            if (!ENTRY_KEYS.contains(key)) throw new IllegalArgumentException("usage: " + usage + " (unknown key " + key + ")");
            if (given.put(key, args[i].substring(eq + 1)) != null) throw new IllegalArgumentException("usage: " + usage + " (key " + key + " given twice)");
        }
        // checked here so the refusal comes before any call, including the read of `set`
        for (Map.Entry<String, String> entry : given.entrySet()) entryValue(entry.getKey(), entry.getValue());
        return given;
    }

    private static Map<String, Object> entryBody(Map<String, String> given) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : given.entrySet()) body.put(entry.getKey(), entryValue(entry.getKey(), entry.getValue()));
        return body;
    }

    /** The checked JSON value of one key: a date is a real calendar date or {@code none} (null). */
    private static Object entryValue(String key, String value) {
        if (DATE_KEYS.contains(key)) {
            if ("none".equals(value)) return null;
            checkDate(key, value);
            return value;
        }
        switch (key) {
            case "kind":
                if (!"HARDWARE".equals(value) && !"SOFTWARE".equals(value)) throw new IllegalArgumentException("usage: kind is HARDWARE or SOFTWARE, not \"" + value + "\"");
                return value;
            case "product":
                if (value.isBlank()) throw new IllegalArgumentException("usage: product must not be blank");
                if (value.length() > MAX_PRODUCT) throw new IllegalArgumentException("usage: product is " + value.length() + " characters; at most " + MAX_PRODUCT);
                return value;
            case "vendor":
                if (value.isBlank()) throw new IllegalArgumentException("usage: vendor must not be blank");
                return value;
            default:
                if (value.length() > MAX_NOTE) throw new IllegalArgumentException("usage: note is " + value.length() + " characters; at most " + MAX_NOTE);
                return value;
        }
    }

    private static void checkDate(String key, String value) {
        try {
            if (value.length() == 10 && LocalDate.parse(value).toString().equals(value)) return;
        } catch (DateTimeParseException e) {
            // falls through to the refusal
        }
        throw new IllegalArgumentException("usage: " + key + " must be a real calendar date YYYY-MM-DD or none, not \"" + value + "\"");
    }

    /** A stored row can come back from the server in a form the new rules would refuse (an old long note): the server then decides. */
    private static void validateMerged(Map<String, Object> body) {
        for (String key : List.of("kind", "product", "vendor")) {
            if (!(body.get(key) instanceof String)) throw new IllegalArgumentException("usage: the stored entry has no " + key + "; give " + key + "=...");
        }
    }

    private static String decodeUtf8(byte[] bytes, Path file) {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("usage: " + file + " is not UTF-8 text");
        }
    }

    // ---- reading the catalog answer ----

    /** The entry with this {@code catalog_id} from a {@code GET /api/v2/lifecycle/catalog} answer, or null. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> findEntry(String answer, String catalogId) {
        Object root;
        try {
            root = new Json(answer).value();
        } catch (RuntimeException e) {
            return null;
        }
        if (!(root instanceof Map<?, ?> map) || !(map.get("entries") instanceof List<?> entries)) return null;
        for (Object entry : entries) {
            if (entry instanceof Map<?, ?> row && catalogId.equals(row.get("catalog_id"))) return (Map<String, Object>) row;
        }
        return null;
    }

    /** A small JSON reader: objects, arrays, strings, numbers, booleans and null; enough for the catalog answer. */
    private static final class Json {
        private final String text;
        private int at;

        Json(String text) {
            this.text = text;
        }

        Object value() {
            Object v = read();
            skip();
            if (at != text.length()) throw new IllegalArgumentException("trailing text");
            return v;
        }

        private void skip() {
            while (at < text.length() && Character.isWhitespace(text.charAt(at))) at++;
        }

        private Object read() {
            skip();
            if (at >= text.length()) throw new IllegalArgumentException("end of text");
            char c = text.charAt(at);
            if (c == '{') {
                at++;
                Map<String, Object> map = new LinkedHashMap<>();
                skip();
                if (text.charAt(at) == '}') { at++; return map; }
                while (true) {
                    skip();
                    String key = string();
                    skip();
                    expect(':');
                    map.put(key, read());
                    skip();
                    if (text.charAt(at) == ',') { at++; continue; }
                    expect('}');
                    return map;
                }
            }
            if (c == '[') {
                at++;
                List<Object> list = new ArrayList<>();
                skip();
                if (text.charAt(at) == ']') { at++; return list; }
                while (true) {
                    list.add(read());
                    skip();
                    if (text.charAt(at) == ',') { at++; continue; }
                    expect(']');
                    return list;
                }
            }
            if (c == '"') return string();
            int end = at;
            while (end < text.length() && ",]} \t\r\n".indexOf(text.charAt(end)) < 0) end++;
            String word = text.substring(at, end);
            at = end;
            return switch (word) {
                case "null" -> null;
                case "true" -> Boolean.TRUE;
                case "false" -> Boolean.FALSE;
                default -> Double.valueOf(word);
            };
        }

        private void expect(char c) {
            if (at >= text.length() || text.charAt(at) != c) throw new IllegalArgumentException("expected " + c);
            at++;
        }

        private String string() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                char c = text.charAt(at++);
                if (c == '"') return sb.toString();
                if (c != '\\') { sb.append(c); continue; }
                char e = text.charAt(at++);
                switch (e) {
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'u' -> { sb.append((char) Integer.parseInt(text.substring(at, at + 4), 16)); at += 4; }
                    default -> sb.append(e);
                }
            }
        }
    }

    /** The page text; an unreadable, empty, oversized or non-UTF-8 file is a usage error before any call. */
    private static String readPage(Path file) throws IOException {
        if (!Files.isRegularFile(file) || !Files.isReadable(file)) throw new IllegalArgumentException("usage: " + file + " is not a readable file");
        long size = Files.size(file);
        if (size > MAX_PAGE_BYTES) throw new IllegalArgumentException("usage: " + file + " is " + size + " bytes; a vendor page may be at most " + MAX_PAGE_BYTES + " bytes (2 MiB)");
        byte[] bytes = Files.readAllBytes(file);
        if (bytes.length > MAX_PAGE_BYTES) throw new IllegalArgumentException("usage: " + file + " is larger than 2 MiB");
        String page;
        try {
            page = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("usage: " + file + " is not UTF-8 text");
        }
        if (page.isBlank()) throw new IllegalArgumentException("usage: " + file + " is empty");
        return page;
    }
}
