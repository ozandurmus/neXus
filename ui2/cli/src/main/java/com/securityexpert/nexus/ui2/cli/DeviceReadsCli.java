package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * CLI parity for five single reads (standing directive {@code cli_parity_for_every_ui_action}): a device's Inventory tab, the
 * cluster view of the same tab, a device's structured Configuration view, the narrow target summary and the Project plan. Same
 * routes as the screens; the CLI prints the server's body unchanged and adds no filter, format or verdict. The raw stored
 * configuration text ({@code GET /devices/{id}/configuration/text}) is deliberately not here. Also the Generic Devices
 * commands: the list, the manual connection check of one device and the hand-started read of a switch (the worker does both;
 * the command only asks), and a switch's stored configuration: its versions and sections, the masked text the Configuration tab
 * shows (secret values are withheld by the service and no parameter returns them), the comparison of two versions, and the
 * hand-started configuration read, and the hand-started trial of the approved router read commands (its result is read with
 * {@code syslog-measurements vendor=cisco_iosxr} or {@code vendor=cisco_ios}).
 */
final class DeviceReadsCli {

    static final String USAGE_DEVICE_INVENTORY = "device-inventory <deviceId>";
    static final String USAGE_CLUSTER_INVENTORY = "cluster-inventory <clusterMemberRef>";
    static final String USAGE_DEVICE_CONFIGURATION = "device-configuration <deviceId>";
    static final String USAGE_TARGETS = "targets";
    static final String USAGE_PROJECT_PLAN = "project-plan";
    static final String USAGE_GENERIC_DEVICES = "generic-devices";
    static final String USAGE_GENERIC_DEVICE = "generic-device <deviceId> [table=<key>] [filter=<text>] [offset=<n>] [limit=<n>]";
    static final String USAGE_GENERIC_DEVICE_CHECK = "generic-device-check <deviceId>";
    static final String USAGE_GENERIC_DEVICE_READ = "generic-device-read <deviceId>";

    static final String USAGE_GENERIC_DEVICE_CONFIG = "generic-device-config <deviceId> [version=<id>]";
    static final String USAGE_GENERIC_DEVICE_CONFIG_TEXT =
            "generic-device-config-text <deviceId> [version=<id>] [section=<key>] [filter=<text>] [offset=<n>] [limit=<n>]";
    static final String USAGE_GENERIC_DEVICE_CONFIG_COMPARE = "generic-device-config-compare <deviceId> <fromVersion> <toVersion>";
    static final String USAGE_GENERIC_DEVICE_CONFIG_READ = "generic-device-config-read <deviceId>";

    static final String USAGE_ROUTER_COMMAND_TRIAL = "router-command-trial <deviceId>";

    private static final List<String> NAMES = List.of("device-inventory", "cluster-inventory", "device-configuration",
            "targets", "project-plan", "generic-devices", "generic-device", "generic-device-check", "generic-device-read",
            "generic-device-config", "generic-device-config-text", "generic-device-config-compare", "generic-device-config-read",
            "router-command-trial");

    private final NexusSessionCli cli;

    DeviceReadsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision tests. */
    static List<String> names() {
        return NAMES;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_DEVICE_INVENTORY + "   Device > Inventory (GET /devices/{deviceId}/inventory; the server's answer, printed unchanged)");
        System.out.println("  " + USAGE_CLUSTER_INVENTORY + "   Cluster view of Inventory (GET /clusters/{clusterMemberRef}/inventory; printed unchanged)");
        System.out.println("  " + USAGE_DEVICE_CONFIGURATION + "   Device > Configuration, structured view (GET /devices/{deviceId}/configuration; not the raw text)");
        System.out.println("  " + USAGE_TARGETS + "                                    Target summary (GET /api/v2/targets/summary; the narrow device list, printed unchanged)");
        System.out.println("  " + USAGE_PROJECT_PLAN + "                               Administration > Project plan (GET /project-plan; the server's body, printed unchanged)");
        System.out.println("  " + USAGE_GENERIC_DEVICES + "                            Device health > Generic Devices (GET /api/v2/generic-devices; printed unchanged)");
        System.out.println("  " + USAGE_GENERIC_DEVICE + "   One Generic Device and what was read; an F5 also its hold and missing parts (GET /api/v2/generic-devices/{deviceId}; printed unchanged)");
        System.out.println("  " + USAGE_GENERIC_DEVICE_CHECK + "   Ask for a connection check now (POST /api/v2/generic-device-checks/{deviceId}; no login, no command)");
        System.out.println("  " + USAGE_GENERIC_DEVICE_READ + "    Confirm a DRAFT switch, APIC, NetScaler or F5, or read an enrolled one (POST /api/v2/generic-device-reads/{deviceId}; security_admin or aiview)");
        System.out.println("  " + USAGE_GENERIC_DEVICE_CONFIG + "   A switch's stored configuration: versions and section line counts (GET /api/v2/generic-devices/{deviceId}/configuration)");
        System.out.println("  " + USAGE_GENERIC_DEVICE_CONFIG_TEXT + "   Its text with secret values withheld (GET .../configuration/text; as a stored firewall configuration's text)");
        System.out.println("  " + USAGE_GENERIC_DEVICE_CONFIG_COMPARE + "   Line comparison of two versions, secret values withheld (GET .../configuration/compare)");
        System.out.println("  " + USAGE_GENERIC_DEVICE_CONFIG_READ + "   Read the configuration from the switch now (POST /api/v2/generic-device-reads/{deviceId}/configuration; security_admin)");
        printRouterUsage();
    }

    private static void printRouterUsage() {
        System.out.println("  " + USAGE_ROUTER_COMMAND_TRIAL + "   One trial of the approved read commands on a Cisco router (POST /api/v2/diagnostics; security_admin or aiview); result: syslog-measurements vendor=cisco_iosxr|cisco_ios");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        if (!NAMES.contains(args[0])) return -1;
        switch (args[0]) {
            case "targets" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_TARGETS);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/targets/summary", null));
            }
            case "project-plan" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_PROJECT_PLAN);
                return NexusSessionCli.print(cli.call("GET", "/project-plan", null));
            }
            case "generic-devices" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_GENERIC_DEVICES);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/generic-devices", null));
            }
            case "generic-device" -> {
                return NexusSessionCli.print(cli.call("GET", withQuery(args, USAGE_GENERIC_DEVICE, "",
                        List.of("table", "filter", "offset", "limit")), null));
            }
            case "generic-device-config" -> {
                return NexusSessionCli.print(cli.call("GET", withQuery(args, USAGE_GENERIC_DEVICE_CONFIG, "/configuration",
                        List.of("version")), null));
            }
            case "generic-device-config-text" -> {
                return NexusSessionCli.print(cli.call("GET", withQuery(args, USAGE_GENERIC_DEVICE_CONFIG_TEXT,
                        "/configuration/text", List.of("version", "section", "filter", "offset", "limit")), null));
            }
            case "generic-device-config-compare" -> {
                if (args.length != 4 || args[1].isBlank() || args[2].isBlank() || args[3].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_GENERIC_DEVICE_CONFIG_COMPARE);
                }
                return NexusSessionCli.print(cli.call("GET", "/api/v2/generic-devices/" + PlatformReadCli.encode(args[1])
                        + "/configuration/compare?from=" + PlatformReadCli.encode(args[2]) + "&to="
                        + PlatformReadCli.encode(args[3]), null));
            }
            case "generic-device-config-read" -> {
                if (args.length != 2 || args[1].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_GENERIC_DEVICE_CONFIG_READ);
                }
                return NexusSessionCli.print(cli.call("POST",
                        "/api/v2/generic-device-reads/" + PlatformReadCli.encode(args[1]) + "/configuration", null));
            }
            case "router-command-trial" -> {
                if (args.length != 2 || args[1].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_ROUTER_COMMAND_TRIAL);
                }
                java.util.Map<String, Object> body = new java.util.LinkedHashMap<>();
                body.put("job_type", "router_command_trial");
                body.put("device_id", args[1]);
                return NexusSessionCli.print(cli.call("POST", "/api/v2/diagnostics", NexusSessionCli.json(body)));
            }
            case "generic-device-check" -> {
                if (args.length != 2 || args[1].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_GENERIC_DEVICE_CHECK);
                }
                return NexusSessionCli.print(cli.call("POST",
                        "/api/v2/generic-device-checks/" + PlatformReadCli.encode(args[1]), null));
            }
            case "generic-device-read" -> {
                if (args.length != 2 || args[1].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_GENERIC_DEVICE_READ);
                }
                return NexusSessionCli.print(cli.call("POST",
                        "/api/v2/generic-device-reads/" + PlatformReadCli.encode(args[1]), null));
            }
            case "device-inventory" -> {
                return get(args, USAGE_DEVICE_INVENTORY, "/devices/", "/inventory");
            }
            case "cluster-inventory" -> {
                return get(args, USAGE_CLUSTER_INVENTORY, "/clusters/", "/inventory");
            }
            default -> {
                return get(args, USAGE_DEVICE_CONFIGURATION, "/devices/", "/configuration");
            }
        }
    }

    /** The screen's own query parameters and no other; each at most once. */
    private static String withQuery(String[] args, String usage, String suffix, List<String> allowed) {
        if (args.length < 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + usage);
        StringBuilder path = new StringBuilder("/api/v2/generic-devices/").append(PlatformReadCli.encode(args[1])).append(suffix);
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (int i = 2; i < args.length; i++) {
            int equals = args[i].indexOf('=');
            String name = equals < 0 ? "" : args[i].substring(0, equals);
            if (!allowed.contains(name) || !seen.add(name)) {
                throw new IllegalArgumentException("usage: " + usage);
            }
            path.append(seen.size() == 1 ? '?' : '&').append(name).append('=')
                    .append(PlatformReadCli.encode(args[i].substring(equals + 1)));
        }
        return path.toString();
    }

    private int get(String[] args, String usage, String prefix, String suffix) throws IOException, InterruptedException {
        if (args.length != 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + usage);
        String id = URLEncoder.encode(args[1], StandardCharsets.UTF_8).replace("+", "%20");
        return NexusSessionCli.print(cli.call("GET", prefix + id + suffix, null));
    }
}
