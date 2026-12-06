package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;

/**
 * CLI parity for Administration > SSH trust (standing directive {@code cli_parity_for_every_ui_action}): the same four HTTP
 * calls the screen makes, with the stored session cookie and CSRF token. The server owns every check (role, mode word,
 * confirmation text, stale observation); the CLI prints its answer. A write needs {@code --yes}; accepting a new host key needs
 * the exact phrase the screen makes the operator type, passed as an argument, never supplied by the CLI.
 */
final class SshTrustCli {

    static final String USAGE_LIST = "ssh-trust [deviceId]";
    static final String USAGE_MODE = "ssh-trust-mode <warn|strict> --yes";
    static final String PHRASE = "ACCEPT NEW SSH KEY";
    static final String USAGE_ACCEPT = "ssh-trust-accept <observationId> \"" + PHRASE + "\" --yes";
    static final String USAGE_REJECT = "ssh-trust-reject <observationId> --yes";
    private static final String BASE = "/api/v2/ssh-trust";

    private final NexusSessionCli cli;

    SshTrustCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_LIST + "                           Administration > SSH trust: mode and host-key observations (optionally of one device)");
        System.out.println("  " + USAGE_MODE + "                 security_admin: set the host-key trust mode (WARN or STRICT)");
        System.out.println("  " + USAGE_ACCEPT);
        System.out.println("                                                 security_admin: accept a new SSH host key; type the phrase exactly as the screen asks");
        System.out.println("  " + USAGE_REJECT + "          security_admin: reject a new SSH host key observation");
    }

    /** @return exit code, or -1 when {@code args[0]} is not an SSH trust command */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "ssh-trust" -> {
                if (args.length > 2) throw new IllegalArgumentException("usage: " + USAGE_LIST);
                String query = args.length == 2 ? "?device_id=" + PlatformReadCli.encode(args[1]) : "";
                return NexusSessionCli.print(cli.call("GET", BASE + query, null));
            }
            case "ssh-trust-mode" -> {
                if (args.length != 3 || !"--yes".equals(args[2])) throw new IllegalArgumentException("usage: " + USAGE_MODE);
                String mode = switch (args[1]) {
                    case "warn" -> "WARN";
                    case "strict" -> "STRICT";
                    default -> throw new IllegalArgumentException("usage: " + USAGE_MODE);
                };
                return NexusSessionCli.print(cli.call("PUT", BASE + "/mode", "{\"mode\":\"" + mode + "\"}"));
            }
            case "ssh-trust-accept" -> {
                if (args.length != 4 || !"--yes".equals(args[3]) || !PHRASE.equals(args[2]) || args[1].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_ACCEPT);
                }
                return NexusSessionCli.print(cli.call("POST", observation(args[1]) + "/accept", "{\"confirmation\":\"" + PHRASE + "\"}"));
            }
            case "ssh-trust-reject" -> {
                if (args.length != 3 || !"--yes".equals(args[2]) || args[1].isBlank()) {
                    throw new IllegalArgumentException("usage: " + USAGE_REJECT);
                }
                return NexusSessionCli.print(cli.call("POST", observation(args[1]) + "/reject", null));
            }
            default -> {
                return -1;
            }
        }
    }

    private static String observation(String id) {
        return BASE + "/observations/" + PlatformReadCli.encode(id);
    }
}
