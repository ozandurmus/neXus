package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;

/**
 * CLI parity for the stored administrator accounts (ADM-01, PO 2026-11-30; standing directive
 * {@code cli_parity_for_every_ui_action}): {@code admin-accounts [--device <id>] [--csv]} sends the same two routes as the
 * device screen -- {@code GET /configuration/admin-accounts} for the fleet, {@code GET /devices/{id}/configuration/admin-accounts}
 * for one device -- with the session cookie and the {@code device_read} gate. {@code --csv} asks the server for its CSV form
 * ({@code ?format=csv}); the CLI adds no field, no default and no masking of its own.
 */
final class AdminAccountsCli {

    private final NexusSessionCli cli;

    AdminAccountsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  admin-accounts [--device <deviceId>] [--csv]     stored administrator accounts (name, role, authentication source, flags; never a password, hash or key): the fleet, or one device; --csv prints CSV");
    }

    /** @return exit code, or -1 when {@code args[0]} is not this command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!args[0].equals("admin-accounts")) return -1;
        String device = null;
        boolean csv = false;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--csv" -> csv = true;
                case "--device" -> {
                    if (i + 1 >= args.length || device != null) throw new IllegalArgumentException(USAGE);
                    device = args[++i];
                }
                default -> throw new IllegalArgumentException(USAGE);
            }
        }
        String route = device == null ? "/configuration/admin-accounts"
                : "/devices/" + java.net.URLEncoder.encode(device, java.nio.charset.StandardCharsets.UTF_8) + "/configuration/admin-accounts";
        return NexusSessionCli.print(cli.call("GET", route + (csv ? "?format=csv" : ""), null));
    }

    private static final String USAGE = "admin-accounts [--device <deviceId>] [--csv]";
}
