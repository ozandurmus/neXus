package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * CLI parity for the Lifecycle sources panels (standing directive {@code cli_parity_for_every_ui_action}): the catalog sources,
 * the advisory sources and the upload of a saved vendor lifecycle page. Each command makes the same HTTP call the screen makes.
 * The server owns every check (the {@code lifecycle_catalog_write} role, the aiview refusal, the page parse); the CLI prints
 * its answer. The valid {@code page_form} values are those {@code lifecycle-sources} prints; the CLI does not list them. The
 * upload needs {@code --yes}; the file is checked (readable UTF-8, not empty, at most 2 MiB) before anything is sent.
 */
final class LifecycleCli {

    static final String SOURCES_USAGE = "lifecycle-sources";
    static final String ADVISORY_SOURCES_USAGE = "lifecycle-advisory-sources";
    static final String VENDOR_PAGE_USAGE = "lifecycle-vendor-page <page_form> <file> --yes";
    static final long MAX_PAGE_BYTES = 2L * 1024 * 1024;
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
