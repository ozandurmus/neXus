package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CLI parity for the Delete button on a device ({@code cli_parity_for_every_ui_action}): the same
 * {@code POST /devices/{id}/delete} the screen makes. Deleting a registration only removes records from the database; no
 * command reaches the device. The server owns every check (role onboarding_admin, the audit row). The operator chooses what
 * happens to the device's backups with {@code --backups keep|remove}; the CLI never chooses for them. The write needs {@code --yes}.
 */
final class DeviceDeleteCli {

    static final String USAGE = "device-delete <deviceId> [--backups keep|remove] --yes";

    private static final Pattern COUNT = Pattern.compile("\"backup_artefact_count\"\\s*:\\s*([0-9]+)");

    private final NexusSessionCli cli;

    DeviceDeleteCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE + "   onboarding_admin: delete a device registration (the Delete button);");
        System.out.println("                                                 a device that still has backups needs --backups keep (keep them as orphans) or remove (delete them)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not {@code device-delete} */
    int run(String[] args) throws IOException, InterruptedException {
        if (!"device-delete".equals(args[0])) return -1;
        String deviceId = null;
        String backups = null;
        boolean yes = false;
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if ("--yes".equals(arg) && !yes) {
                yes = true;
            } else if ("--backups".equals(arg) && backups == null && i + 1 < args.length) {
                backups = args[++i];
            } else if (!arg.startsWith("--") && deviceId == null && !arg.isBlank()) {
                deviceId = arg;
            } else {
                throw new IllegalArgumentException("usage: " + USAGE);
            }
        }
        if (deviceId == null || !yes) throw new IllegalArgumentException("usage: " + USAGE);
        String body = null;
        if (backups != null) {
            if (!"keep".equals(backups) && !"remove".equals(backups)) {
                throw new IllegalArgumentException("--backups takes keep or remove, got: " + backups + " (usage: " + USAGE + ")");
            }
            body = NexusSessionCli.json(Map.of("backup_disposition", backups.toUpperCase(java.util.Locale.ROOT)));
        }
        return answer(cli.call("POST", "/devices/" + PlatformReadCli.encode(deviceId) + "/delete", body));
    }

    static int answer(HttpResponse<byte[]> response) {
        String text = new String(response.body(), StandardCharsets.UTF_8);
        if (response.statusCode() == 409 && NexusSessionCli.jsonString(text, "error").filter("BACKUP_DISPOSITION_REQUIRED"::equals).isPresent()) {
            Matcher count = COUNT.matcher(text);
            System.err.println("HTTP 409: " + text);
            System.err.println("this device still has " + (count.find() ? count.group(1) : "some") + " backup artefacts: "
                    + "run again with --backups keep or --backups remove");
            return 1;
        }
        return NexusSessionCli.print(response);
    }
}
