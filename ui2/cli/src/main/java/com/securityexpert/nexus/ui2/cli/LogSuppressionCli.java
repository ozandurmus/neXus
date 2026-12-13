package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * CLI parity for suppressing a finding rule (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 7.3 and 9): each command is the
 * same HTTP call the findings screen makes, with the stored session cookie and CSRF token. The server owns every check (role,
 * bounds, the markers that cannot be suppressed); the CLI only shapes the request and prints the answer. A write needs
 * {@code --yes}.
 */
final class LogSuppressionCli {
    private static final String BASE = "/api/v2/log-suppressions";
    private static final Pattern RULE_KEY = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Pattern UUID_FORM = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern COHORT = Pattern.compile("cohort:([a-z][a-z0-9_]{1,47}):([a-z][a-z0-9_]{1,39})");
    private static final String SUPPRESS_USAGE = "log-suppress <ruleKey: marker id, template id or card id (card.memory.dimm, card.disk)> <deviceId[,deviceId...]|cohort:<vendor>:<sourceKey>> <days> <reason> --yes";
    private static final String UNSUPPRESS_USAGE = "log-unsuppress <id> <reason> --yes";

    private final NexusSessionCli cli;

    LogSuppressionCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  log-suppress <ruleKey> <deviceId[,deviceId...]> <days> <reason> --yes   security_admin: hold a rule (marker id, template id or card id: card.memory.dimm, card.disk) on 1-20 devices for 1-90 days (audited;");
        System.out.println("                                                 findings are still created and counted, listed under state=SUPPRESSED; a marker with severity weight 1.0 cannot be suppressed;");
        System.out.println("                                                 a suppressed card is still derived and counted and reads SUPPRESSED; a card raised by a weight 1.0 marker is never suppressed; another card.* id is refused)");
        System.out.println("  log-suppress <ruleKey> cohort:<vendor>:<sourceKey> <days> <reason> --yes   the same for the cohort: every device of one vendor word (e.g. check_point) and one log source key");
        System.out.println("                                                 (e.g. cp_messages), devices that join later included; refused when no stored device of that vendor has coverage of that source");
        System.out.println("  log-suppressions [--expired]                   active suppressions; with --expired also the expired and revoked ones");
        System.out.println("  log-unsuppress <id> <reason> --yes             security_admin: revoke a suppression (audited); the findings read open again at once");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a suppression command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "log-suppress" -> suppress(args);
            case "log-suppressions" -> {
                if (args.length > 2 || (args.length == 2 && !"--expired".equals(args[1]))) {
                    throw new IllegalArgumentException("usage: log-suppressions [--expired]");
                }
                yield NexusSessionCli.print(cli.call("GET", BASE + (args.length == 2 ? "?include=expired" : ""), null));
            }
            case "log-unsuppress" -> unsuppress(args);
            default -> -1;
        };
    }

    private int suppress(String[] args) throws IOException, InterruptedException {
        if (args.length < 6) throw new IllegalArgumentException("usage: " + SUPPRESS_USAGE);
        if (!RULE_KEY.matcher(args[1]).matches()) throw new IllegalArgumentException("usage: " + SUPPRESS_USAGE);
        int days;
        try {
            days = Integer.parseInt(args[3]);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("usage: " + SUPPRESS_USAGE);
        }
        String reason = reasonAndYes(args, 4, SUPPRESS_USAGE);
        StringBuilder body = new StringBuilder("{\"rule_key\":").append(quote(args[1]));
        java.util.regex.Matcher cohort = COHORT.matcher(args[2]);
        if (cohort.matches()) {
            body.append(",\"scope\":\"COHORT\",\"vendor\":").append(quote(cohort.group(1)))
                    .append(",\"source_key\":").append(quote(cohort.group(2)));
        } else if (args[2].startsWith("cohort:")) {
            throw new IllegalArgumentException("usage: " + SUPPRESS_USAGE);
        } else {
            List<String> devices = new ArrayList<>();
            for (String d : args[2].split(",")) {
                if (!d.isBlank()) devices.add(NexusSessionCli.opaque(d.strip()));
            }
            if (devices.isEmpty()) throw new IllegalArgumentException("usage: " + SUPPRESS_USAGE);
            body.append(",\"device_ids\":[");
            for (int i = 0; i < devices.size(); i++) body.append(i == 0 ? "" : ",").append(quote(devices.get(i)));
            body.append(']');
        }
        body.append(",\"days\":").append(days).append(",\"reason\":").append(quote(reason)).append('}');
        return NexusSessionCli.print(cli.call("POST", BASE, body.toString()));
    }

    private int unsuppress(String[] args) throws IOException, InterruptedException {
        if (args.length < 4) throw new IllegalArgumentException("usage: " + UNSUPPRESS_USAGE);
        if (!UUID_FORM.matcher(args[1]).matches()) throw new IllegalArgumentException("usage: " + UNSUPPRESS_USAGE);
        String reason = reasonAndYes(args, 2, UNSUPPRESS_USAGE);
        return NexusSessionCli.print(cli.call("POST", BASE + "/" + args[1] + "/revoke", "{\"reason\":" + quote(reason) + "}"));
    }

    /** The words from {@code from} on, without {@code --yes}, as one reason; the write is refused without {@code --yes}. */
    private static String reasonAndYes(String[] args, int from, String usage) {
        boolean yes = false;
        List<String> words = new ArrayList<>();
        for (int i = from; i < args.length; i++) {
            if ("--yes".equals(args[i])) yes = true;
            else words.add(args[i]);
        }
        String reason = String.join(" ", words).strip();
        if (!yes || reason.isEmpty()) throw new IllegalArgumentException("usage: " + usage);
        return reason;
    }

    private static String quote(String value) {
        return NexusSessionCli.json(java.util.Map.of("v", value)).replaceFirst("^\\{\"v\":", "").replaceFirst("}$", "");
    }
}
