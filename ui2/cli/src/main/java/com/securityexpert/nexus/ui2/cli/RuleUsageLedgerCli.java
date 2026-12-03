package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * CLI parity for the day upload of the rule object usage ledger ({@code RuleUsageLedgerController}, standing directive
 * {@code cli_parity_for_every_ui_action}). {@code rule-usage-ledger-upload <policyId> <mappingJson|@file> <file>...} sends the
 * same multipart request as the Daily uploads screen, once per file, strictly one after another in the order given: the next request
 * leaves only after the answer to the one before it, as the screen's queue does, because the server holds one upload at a time and the
 * wall-time budget is per upload. A day export that exceeds the limits of one file is split by gateway (origin) and its parts are
 * given together.
 *
 * <p>Each file keeps today's per-file limits and the ledger's supersede rule; the CLI adds no field and prints the server's answer for
 * each file as it came (the server's aiview projection is the output), never the file's content. A refusal that carries an outcome
 * word (409, 413, 422) does not stop the queue; anything else (not logged in, forbidden, busy, a server error) does, and the files
 * after it are reported as not sent. The exit code is 0 only when every file was answered 2xx, 3 when a file was answered 401 or 403,
 * otherwise 1.</p>
 */
final class RuleUsageLedgerCli {

    static final String NAME = "rule-usage-ledger-upload";
    static final String ROUTE = "/api/v2/policy/policies/{id}/rule-usage-ledger/uploads";
    static final String USAGE = NAME + " <policyId> <mappingJson|@file> <file.csv|file.csv.gz>...";
    static final String DESCRIPTION = "upload the files of one day of the rule object usage ledger, one after another in the order given (split a large day by gateway)";

    private final NexusSessionCli cli;

    RuleUsageLedgerCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static List<String> names() {
        return List.of(NAME);
    }

    static void printUsage() {
        System.out.println("  " + USAGE + "   " + DESCRIPTION);
    }

    /** @return exit code, or -1 when {@code args[0]} is not this command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!args[0].equals(NAME)) return -1;
        if (args.length < 4) throw new IllegalArgumentException("usage: " + USAGE);
        String route = ROUTE.replace("{id}", PathTopologyCli.opaqueId(args[1], USAGE));
        String mapping = PathTopologyCli.jsonBody(args[2], USAGE);
        List<Path> files = new ArrayList<>();
        // Every file is checked before the first is sent, so a typo never leaves half a day uploaded.
        for (int i = 3; i < args.length; i++) {
            Path file = Path.of(args[i]);
            if (!Files.isRegularFile(file)) throw new IllegalArgumentException("usage: no such file: " + file);
            files.add(file);
        }
        NexusSessionCli.Session session = cli.loadSession().orElseThrow(
                () -> new IllegalArgumentException("usage: not logged in: run 'login <baseUrl> <username>' first"));
        int exit = 0;
        boolean halted = false;
        for (int at = 0; at < files.size(); at++) {
            Path file = files.get(at);
            String label = "file " + (at + 1) + " of " + files.size() + " (" + file.getFileName() + ")";
            if (halted) {
                System.err.println(label + ": NOT SENT (an earlier file did not complete)");
                continue;
            }
            System.err.println(label + ": uploading");
            HttpResponse<byte[]> response = cli.client().send(request(session, route, mapping, file), HttpResponse.BodyHandlers.ofByteArray());
            int code = NexusSessionCli.print(response);
            if (code != 0) exit = exit == 3 ? 3 : code;
            int status = response.statusCode();
            if (status / 100 != 2 && status != 409 && status != 413 && status != 422) halted = true;
        }
        return exit;
    }

    private HttpRequest request(NexusSessionCli.Session session, String route, String mapping, Path file) throws IOException {
        String boundary = "nexus-cli-" + UUID.randomUUID();
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(session.baseUrl() + route))
                .header("Cookie", NexusSessionCli.SESSION_COOKIE + "=" + session.cookie())
                .header("X-CSRF-Token", session.csrf())
                .header("Origin", NexusSessionCli.originOf(session.baseUrl()))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary);
        if (cli.businessHoursAck()) request.header(NexusSessionCli.BUSINESS_HOURS_ACK_HEADER, "true");
        return request.POST(PathTopologyCli.multipartOfflineCsv(mapping, file, boundary)).build();
    }
}
