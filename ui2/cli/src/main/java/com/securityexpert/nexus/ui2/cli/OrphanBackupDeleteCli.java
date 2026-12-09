package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.Map;

/**
 * CLI parity for the Delete button on a backup whose device no longer exists ({@code cli_parity_for_every_ui_action}): the
 * same {@code POST /backups/{id}/delete} the screen makes. The server owns every check (role backup_admin, a backup of a
 * device that still exists answers 409 {@code DEVICE_EXISTS}, an unknown backup 404) and records who asked and why; the
 * answer 202 {@code queued} means the worker removes the file within a minute. The reason bound (8 to 300 characters) is
 * the server's own; the CLI refuses a reason outside it before any call. The write needs {@code --yes}.
 */
final class OrphanBackupDeleteCli {

    static final String USAGE = "backup-orphan-delete <artefactId> --reason \"<8 to 300 characters>\" --yes";
    static final int MIN_REASON = 8;
    static final int MAX_REASON = 300;

    private final NexusSessionCli cli;

    OrphanBackupDeleteCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE);
        System.out.println("                                                 backup_admin: queue the deletion of a backup whose device no longer exists (the Delete button);");
        System.out.println("                                                 the server answers 202 queued, 409 DEVICE_EXISTS or 404");
    }

    /** @return exit code, or -1 when {@code args[0]} is not {@code backup-orphan-delete} */
    int run(String[] args) throws IOException, InterruptedException {
        if (!"backup-orphan-delete".equals(args[0])) return -1;
        String artefactId = null;
        String reason = null;
        boolean yes = false;
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if ("--yes".equals(arg) && !yes) {
                yes = true;
            } else if ("--reason".equals(arg) && reason == null && i + 1 < args.length) {
                reason = args[++i].strip();
            } else if (!arg.startsWith("--") && artefactId == null && !arg.isBlank()) {
                artefactId = arg;
            } else {
                throw new IllegalArgumentException("usage: " + USAGE);
            }
        }
        if (artefactId == null || reason == null || !yes) throw new IllegalArgumentException("usage: " + USAGE);
        if (reason.length() < MIN_REASON || reason.length() > MAX_REASON) {
            throw new IllegalArgumentException("a reason of " + MIN_REASON + " to " + MAX_REASON + " characters is required, got "
                    + reason.length() + " (usage: " + USAGE + ")");
        }
        return NexusSessionCli.print(cli.call("POST", "/backups/" + PlatformReadCli.encode(artefactId) + "/delete",
                NexusSessionCli.json(Map.of("reason", reason))));
    }
}
