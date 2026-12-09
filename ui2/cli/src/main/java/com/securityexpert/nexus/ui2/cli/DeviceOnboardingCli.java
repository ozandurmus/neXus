package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;

/**
 * CLI parity for the Add device dialog and the two onboarding buttons on the Devices workspace (standing directive
 * {@code cli_parity_for_every_ui_action}): the same {@code POST /api/v2/devices/add-single}, {@code .../{id}/confirm} and
 * {@code .../{id}/onboarding/retry} the screens call, with the stored session cookie and CSRF token. Credentials are
 * references only; the CLI never sees a secret value and does not validate the vendor or role words (the server owns the closed
 * lists, the role gate, the admission checks and the audit). Each write needs {@code --yes}; the server's answer, including a
 * 422 or 409 refusal, is printed as sent.
 */
final class DeviceOnboardingCli {

    static final String USAGE_ADD =
            "device-add <address> <role> <vendor> <credentialReferenceId> [--export-passphrase <credentialReferenceId>] --yes";
    static final String USAGE_CONFIRM = "device-confirm <deviceId> --yes";
    static final String USAGE_RETRY = "device-onboarding-retry <deviceId> --yes";
    private static final String BASE = "/api/v2/devices";

    private final NexusSessionCli cli;

    DeviceOnboardingCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_ADD);
        System.out.println("                                                 onboarding_admin: the Add device dialog; the server admits the confirm job (answer: device id, job id, DRAFT)");
        System.out.println("  " + USAGE_CONFIRM + "                 onboarding_admin: re-admit the confirm job of a device through the existing controlled path");
        System.out.println("  " + USAGE_RETRY + "       onboarding_admin: re-admit the one step a STOPPED onboarding flow stopped at, through the existing controlled path");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a device onboarding command */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "device-add" -> {
                return add(args);
            }
            case "device-confirm" -> {
                return deviceWrite(args, USAGE_CONFIRM, "/confirm");
            }
            case "device-onboarding-retry" -> {
                return deviceWrite(args, USAGE_RETRY, "/onboarding/retry");
            }
            default -> {
                return -1;
            }
        }
    }

    private int add(String[] args) throws IOException, InterruptedException {
        String exportRef = null;
        boolean yes = false;
        java.util.List<String> positional = new java.util.ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--yes" -> yes = true;
                case "--export-passphrase" -> {
                    if (exportRef != null || i + 1 >= args.length || args[i + 1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_ADD);
                    exportRef = args[++i];
                }
                default -> positional.add(args[i]);
            }
        }
        if (!yes || positional.size() != 4 || positional.stream().anyMatch(String::isBlank)) {
            throw new IllegalArgumentException("usage: " + USAGE_ADD);
        }
        StringBuilder body = new StringBuilder("{\"address\":").append(quote(positional.get(0)))
                .append(",\"role\":").append(quote(positional.get(1)))
                .append(",\"vendor\":").append(quote(positional.get(2)))
                .append(",\"credential_reference_id\":").append(quote(positional.get(3)));
        if (exportRef != null) body.append(",\"export_passphrase_credential_reference_id\":").append(quote(exportRef));
        body.append('}');
        return NexusSessionCli.print(cli.call("POST", BASE + "/add-single", body.toString()));
    }

    private int deviceWrite(String[] args, String usage, String suffix) throws IOException, InterruptedException {
        if (args.length != 3 || !"--yes".equals(args[2]) || args[1].isBlank()) throw new IllegalArgumentException("usage: " + usage);
        return NexusSessionCli.print(cli.call("POST", BASE + "/" + PlatformReadCli.encode(args[1]) + suffix, null));
    }

    static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        return out.append('"').toString();
    }
}
