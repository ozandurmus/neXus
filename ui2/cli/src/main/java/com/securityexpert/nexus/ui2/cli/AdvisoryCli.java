package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * CLI parity for the confirm and reject action of a proposed Check Point fix rule on the Lifecycle Vulnerabilities screen
 * (ADVISORY_MATCHING_CONTRACT.md A.9; standing directive {@code cli_parity_for_every_ui_action}): the same HTTP call the screen
 * makes, with the stored session cookie and CSRF token. The server owns every check (the {@code security_admin} role, a stale
 * take or line, an unknown advisory); the CLI prints its answer. The write needs {@code --yes}.
 */
final class AdvisoryCli {

    static final String USAGE = "advisory-fix-rule <advisoryId> <productKey> <train> <take> <lineSha256> confirm|reject [note] --yes";
    private static final Pattern ADVISORY_ID = Pattern.compile("[a-z_]{1,20}:[A-Za-z0-9._:-]{1,200}");
    private static final Pattern PRODUCT_KEY = Pattern.compile("[a-z_]{1,20}:[a-z0-9._-]{1,60}");
    private static final Pattern TRAIN = Pattern.compile("R[0-9]{2}(\\.[0-9]{1,2})?");
    private static final Pattern HASH = Pattern.compile("[0-9a-f]{64}");

    private final NexusSessionCli cli;

    AdvisoryCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE);
        System.out.println("                                                 security_admin: confirm or reject a proposed Check Point fix rule; the take and the");
        System.out.println("                                                 SHA-256 of its vendor line are those the advisory detail shows (a changed line is refused)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not an advisory command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!"advisory-fix-rule".equals(args[0])) return -1;
        // advisory-fix-rule <id> <product> <train> <take> <hash> <confirm|reject> [note] --yes
        if ((args.length != 8 && args.length != 9) || !"--yes".equals(args[args.length - 1])) throw new IllegalArgumentException("usage: " + USAGE);
        if (!ADVISORY_ID.matcher(args[1]).matches() || !PRODUCT_KEY.matcher(args[2]).matches() || !TRAIN.matcher(args[3]).matches()
                || !HASH.matcher(args[5]).matches()) throw new IllegalArgumentException("usage: " + USAGE);
        int take;
        try {
            take = Integer.parseInt(args[4]);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("usage: " + USAGE);
        }
        String decision = switch (args[6]) {
            case "confirm" -> "CONFIRMED";
            case "reject" -> "REJECTED";
            default -> throw new IllegalArgumentException("usage: " + USAGE);
        };
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("product_key", args[2]);
        body.put("train", args[3]);
        body.put("take", take);
        body.put("line_sha256", args[5]);
        body.put("decision", decision);
        if (args.length == 9) body.put("note", args[7]);
        String id = URLEncoder.encode(args[1], StandardCharsets.UTF_8);
        return NexusSessionCli.print(cli.call("POST", "/api/v2/lifecycle/advisories/" + id + "/fix-rule-decision", NexusSessionCli.json(body)));
    }
}
