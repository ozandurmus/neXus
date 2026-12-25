package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;

/**
 * The IPAM network list from the command line (PO 2026-12-23). The CSV import has no screen: {@code ipam-preview} is the dry
 * run (counts only) and {@code ipam-commit} writes the same file, named by the {@code fileSha256} the dry run answered. The
 * other commands make the calls the Networks tab of the labels page makes. The server owns every check.
 *
 * <p>The data center network table (PO 2026-12-24) is uploaded the same way ({@code ipam-dc-preview}, then
 * {@code ipam-dc-commit}); {@code ipam-vrf-mapping} lists the keys (VRF and tenant), those still unmapped per site and the
 * policies to pick from, {@code ipam-vrf-mapping-set} sets the target of a key and, apart, of its second-site network, and
 * {@code ipam-dc-lookup} says which firewall stands in front of an address or range and which site's target answered.</p>
 */
final class IpamCli {

    private static final String PREVIEW_USAGE = "ipam-preview <export.csv>";
    private static final String COMMIT_USAGE = "ipam-commit <export.csv> <fileSha256> --yes";
    private static final String NETWORKS_USAGE = "ipam-networks [query, e.g. 'role=Db&page=0']";
    private static final String ASSIGN_USAGE = "ipam-assign <json|@file>";
    private static final String DECIDE_USAGE = "ipam-decide <json|@file>";
    private static final String MAPPING_USAGE = "ipam-mapping";
    private static final String MAPPING_SET_USAGE = "ipam-mapping-set <json|@file>";

    private static final String DC_PREVIEW_USAGE = "ipam-dc-preview <table.csv>";
    private static final String DC_COMMIT_USAGE = "ipam-dc-commit <table.csv> <fileSha256> --yes";
    private static final String DC_NETWORKS_USAGE = "ipam-dc-networks [query, e.g. 'page=1&size=500']";
    private static final String DC_LOOKUP_USAGE = "ipam-dc-lookup <address | block | first-last>";
    private static final String VRF_MAPPING_USAGE = "ipam-vrf-mapping";
    private static final String VRF_MAPPING_SET_USAGE = "ipam-vrf-mapping-set <json|@file>";

    private static final Pattern ADDRESSES = Pattern.compile("[0-9./-]{1,64}");
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern QUERY = Pattern.compile("[A-Za-z0-9=&%+._~-]*");

    private final NexusSessionCli cli;

    IpamCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        for (String usage : new String[] {PREVIEW_USAGE, COMMIT_USAGE, NETWORKS_USAGE, ASSIGN_USAGE, DECIDE_USAGE, MAPPING_USAGE,
                MAPPING_SET_USAGE, DC_PREVIEW_USAGE, DC_COMMIT_USAGE, DC_NETWORKS_USAGE, DC_LOOKUP_USAGE, VRF_MAPPING_USAGE,
                VRF_MAPPING_SET_USAGE}) {
            System.err.println("  " + usage);
        }
    }

    /** -1 when the command is not one of these. */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "ipam-preview":
                require(args.length == 2, PREVIEW_USAGE);
                return upload("/api/v2/ipam/imports/preview", args[1], PREVIEW_USAGE);
            case "ipam-commit":
                require(args.length == 4 && DIGEST.matcher(args[2]).matches() && "--yes".equals(args[3]), COMMIT_USAGE);
                return upload("/api/v2/ipam/imports/commit?sha256=" + args[2], args[1], COMMIT_USAGE);
            case "ipam-networks":
                require(args.length <= 2 && (args.length == 1 || QUERY.matcher(args[1]).matches()), NETWORKS_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/ipam/networks" + (args.length == 2 ? "?" + args[1] : ""), null));
            case "ipam-assign":
                return json("POST", "/api/v2/ipam/networks/assign", args, ASSIGN_USAGE);
            case "ipam-decide":
                return json("POST", "/api/v2/ipam/networks/labels", args, DECIDE_USAGE);
            case "ipam-mapping":
                require(args.length == 1, MAPPING_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/ipam/label-mapping", null));
            case "ipam-mapping-set":
                return json("PUT", "/api/v2/ipam/label-mapping", args, MAPPING_SET_USAGE);
            case "ipam-dc-preview":
                require(args.length == 2, DC_PREVIEW_USAGE);
                return upload("/api/v2/ipam/dc-networks/preview", args[1], DC_PREVIEW_USAGE);
            case "ipam-dc-commit":
                require(args.length == 4 && DIGEST.matcher(args[2]).matches() && "--yes".equals(args[3]), DC_COMMIT_USAGE);
                return upload("/api/v2/ipam/dc-networks/commit?sha256=" + args[2], args[1], DC_COMMIT_USAGE);
            case "ipam-dc-networks":
                require(args.length <= 2 && (args.length == 1 || QUERY.matcher(args[1]).matches()), DC_NETWORKS_USAGE);
                return NexusSessionCli.print(
                        cli.call("GET", "/api/v2/ipam/dc-networks" + (args.length == 2 ? "?" + args[1] : ""), null));
            case "ipam-dc-lookup":
                require(args.length == 2 && ADDRESSES.matcher(args[1]).matches(), DC_LOOKUP_USAGE);
                return NexusSessionCli.print(cli.call("GET",
                        "/api/v2/ipam/dc-networks/lookup?address=" + URLEncoder.encode(args[1], StandardCharsets.UTF_8), null));
            case "ipam-vrf-mapping":
                require(args.length == 1, VRF_MAPPING_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/ipam/vrf-mapping", null));
            case "ipam-vrf-mapping-set":
                return json("PUT", "/api/v2/ipam/vrf-mapping", args, VRF_MAPPING_SET_USAGE);
            default:
                return -1;
        }
    }

    private int json(String method, String route, String[] args, String usage) throws IOException, InterruptedException {
        require(args.length == 2, usage);
        return NexusSessionCli.print(cli.call(method, route, PathTopologyCli.jsonBody(args[1], usage)));
    }

    private int upload(String route, String fileArg, String usage) throws IOException, InterruptedException {
        Path file = Path.of(fileArg);
        require(Files.isRegularFile(file), usage);
        NexusSessionCli.Session session = cli.loadSession().orElseThrow(
                () -> new IllegalArgumentException("usage: not logged in: run 'login <baseUrl> <username>' first"));
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(session.baseUrl() + route))
                .header("Cookie", NexusSessionCli.SESSION_COOKIE + "=" + session.cookie())
                .header("X-CSRF-Token", session.csrf())
                .header("Origin", NexusSessionCli.originOf(session.baseUrl()))
                .header("Content-Type", "text/csv");
        if (cli.businessHoursAck()) {
            request.header(NexusSessionCli.BUSINESS_HOURS_ACK_HEADER, "true");
        }
        HttpRequest built = request.POST(HttpRequest.BodyPublishers.ofFile(file)).build();
        return NexusSessionCli.print(cli.client().send(built, HttpResponse.BodyHandlers.ofByteArray()));
    }

    private static void require(boolean ok, String usage) {
        if (!ok) {
            throw new IllegalArgumentException("usage: " + usage);
        }
    }
}
