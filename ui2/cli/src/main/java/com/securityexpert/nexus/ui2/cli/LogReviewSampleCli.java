package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * CLI parity for the log finding review sample (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6): each command
 * is the same HTTP call the "Review sample" card makes, with the stored session cookie and CSRF token. The server owns every check
 * (role, period, seed, label words); the CLI only shapes the request and prints the answer. This is how an engineering agent
 * labels: from a CLI session, never through a model call. The label is always the signed-in actor's own.
 */
final class LogReviewSampleCli {
    private static final String BASE = "/api/v2/log-findings/review-samples";
    private static final Pattern DATE = Pattern.compile("\\d{4}-\\d{2}-\\d{2}");
    private static final Pattern UUID_FORM = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern FINDING_ID = Pattern.compile("[0-9a-f]{32}");
    private static final Set<String> LABELS = Set.of("ACTIONABLE", "INFORMATIVE", "NOISE", "CANNOT_TELL");
    private static final String DRAW_USAGE = "log-review-sample-draw <from yyyy-mm-dd> <to yyyy-mm-dd> [seed=N]";
    private static final String LABEL_USAGE = "log-review-sample-label <id> <findingId> ACTIONABLE|INFORMATIVE|NOISE|CANNOT_TELL";

    private final NexusSessionCli cli;

    LogReviewSampleCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  log-review-sample-draw <from> <to> [seed=N]    security_admin: draw the stratified review sample (40 top score decile, 40 uniform, 20 bottom half) of the findings of one closed period");
        System.out.println("                                                 that are not suppressed (audited); the same findings and seed give the same sample; a stratum that cannot be filled is named, never padded");
        System.out.println("  log-review-sample-list | log-review-sample <id>   the samples (newest first); one sample with its masked finding summaries, your own labels and who has labelled (never the other labeller's label before yours)");
        System.out.println("  log-review-sample-label <id> <findingId> ACTIONABLE|INFORMATIVE|NOISE|CANNOT_TELL   operation_admin and above: your label of one item (audited; you may change your own later)");
        System.out.println("  log-review-sample-result <id>                  precision proxy (ACTIONABLE + INFORMATIVE) / (labelled - CANNOT_TELL), actionable share per severity, labeller agreement and the PROVISIONAL targets (MET / NOT_MET / NOT_EVALUABLE)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a review sample command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "log-review-sample-draw" -> draw(args);
            case "log-review-sample-list" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: log-review-sample-list");
                yield NexusSessionCli.print(cli.call("GET", BASE, null));
            }
            case "log-review-sample" -> {
                if (args.length != 2 || !UUID_FORM.matcher(args[1]).matches()) throw new IllegalArgumentException("usage: log-review-sample <id>");
                yield NexusSessionCli.print(cli.call("GET", BASE + "/" + args[1], null));
            }
            case "log-review-sample-label" -> label(args);
            case "log-review-sample-result" -> {
                if (args.length != 2 || !UUID_FORM.matcher(args[1]).matches()) throw new IllegalArgumentException("usage: log-review-sample-result <id>");
                yield NexusSessionCli.print(cli.call("GET", BASE + "/" + args[1] + "/result", null));
            }
            default -> -1;
        };
    }

    private int draw(String[] args) throws IOException, InterruptedException {
        if (args.length < 3 || args.length > 4 || !DATE.matcher(args[1]).matches() || !DATE.matcher(args[2]).matches()) {
            throw new IllegalArgumentException("usage: " + DRAW_USAGE);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("period_from", args[1]);
        body.put("period_to", args[2]);
        if (args.length == 4) {
            if (!args[3].startsWith("seed=")) throw new IllegalArgumentException("usage: " + DRAW_USAGE);
            try {
                body.put("seed", Long.parseLong(args[3].substring("seed=".length())));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("usage: " + DRAW_USAGE);
            }
        }
        return NexusSessionCli.print(cli.call("POST", BASE, NexusSessionCli.json(body)));
    }

    private int label(String[] args) throws IOException, InterruptedException {
        if (args.length != 4 || !UUID_FORM.matcher(args[1]).matches() || !FINDING_ID.matcher(args[2]).matches()
                || !LABELS.contains(args[3])) {
            throw new IllegalArgumentException("usage: " + LABEL_USAGE);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("finding_id", args[2]);
        body.put("label", args[3]);
        return NexusSessionCli.print(cli.call("PUT", BASE + "/" + args[1] + "/label", NexusSessionCli.json(body)));
    }
}
