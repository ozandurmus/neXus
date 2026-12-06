package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI parity for the Compliance screens ({@code ComplianceController}; standing directive {@code cli_parity_for_every_ui_action}):
 * one named command per call the screens make, on the same route (several have no {@code /api/v2} prefix and are sent exactly as
 * the screen sends them), with the stored session cookie and CSRF token. The server owns every check; the CLI prints its answer
 * unchanged, a 404 included, and never computes a verdict. {@code compliance-evaluate} is a pure evaluation of the stored
 * configuration plus a background refresh: it contacts no device and therefore needs no {@code --yes}.
 */
final class ComplianceCli {

    static final String USAGE_OVERVIEW = "compliance";
    static final String USAGE_FIREWALLS = "compliance-firewalls";
    static final String USAGE_CONTROLS = "compliance-controls";
    static final String USAGE_CONTROL = "compliance-control <controlId>";
    static final String USAGE_DEVICE = "compliance-device <deviceId>";
    static final String USAGE_EVALUATE = "compliance-evaluate [deviceId]";

    private static final List<String> NAMES = List.of("compliance", "compliance-firewalls", "compliance-controls",
            "compliance-control", "compliance-device", "compliance-evaluate");

    private final NexusSessionCli cli;

    ComplianceCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision tests. */
    static List<String> names() {
        return NAMES;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_OVERVIEW + "                                     Compliance: fleet overview (GET /compliance/overview)");
        System.out.println("  " + USAGE_FIREWALLS + "                          Compliance: per-firewall results (GET /api/v2/compliance/firewalls)");
        System.out.println("  " + USAGE_CONTROLS + "                           Compliance: the control catalogue (GET /compliance/controls)");
        System.out.println("  " + USAGE_CONTROL + "              Compliance: one control (GET /api/v2/compliance/controls/{controlId}; a 404 is the server's answer)");
        System.out.println("  " + USAGE_DEVICE + "                Compliance: one device's result (GET /devices/{deviceId}/compliance)");
        System.out.println("  " + USAGE_EVALUATE + "                Compliance: Evaluate now; evaluates stored configuration, contacts no device (POST /compliance/evaluate)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a compliance command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!NAMES.contains(args[0])) return -1;
        return switch (args[0]) {
            case "compliance" -> read(args, 1, "/compliance/overview", USAGE_OVERVIEW);
            case "compliance-firewalls" -> read(args, 1, "/api/v2/compliance/firewalls", USAGE_FIREWALLS);
            case "compliance-controls" -> read(args, 1, "/compliance/controls", USAGE_CONTROLS);
            case "compliance-control" -> read(args, 2, "/api/v2/compliance/controls/" + encoded(args, USAGE_CONTROL), USAGE_CONTROL);
            case "compliance-device" -> read(args, 2, "/devices/" + encoded(args, USAGE_DEVICE) + "/compliance", USAGE_DEVICE);
            default -> evaluate(args);
        };
    }

    private int read(String[] args, int count, String path, String usage) throws IOException, InterruptedException {
        if (args.length != count) throw new IllegalArgumentException("usage: " + usage);
        return NexusSessionCli.print(cli.call("GET", path, null));
    }

    private int evaluate(String[] args) throws IOException, InterruptedException {
        if (args.length > 2) throw new IllegalArgumentException("usage: " + USAGE_EVALUATE);
        Map<String, Object> body = new LinkedHashMap<>();
        if (args.length == 2) {
            if (args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_EVALUATE);
            body.put("device_id", args[1]);
        }
        System.err.println("evaluates stored configuration; contacts no device");
        return NexusSessionCli.print(cli.call("POST", "/compliance/evaluate", NexusSessionCli.json(body)));
    }

    /** The one path argument of a two-word command, URL-encoded; a blank value is a usage error before any call. */
    private static String encoded(String[] args, String usage) {
        if (args.length != 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + usage);
        return URLEncoder.encode(args[1], StandardCharsets.UTF_8).replace("+", "%20");
    }
}
