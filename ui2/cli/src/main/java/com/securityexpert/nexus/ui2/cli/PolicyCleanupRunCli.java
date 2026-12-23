package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * CLI parity for the Policy Insights cleanup runs (POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 16 step 7;
 * standing directive {@code cli_parity_for_every_ui_action}): one command per route of {@code PolicyCleanupRunController}. The
 * server owns every check; the CLI shapes the request and prints the answer as it came. A write needs {@code --yes}; no
 * command names an actor. Identifiers are opaque: letters, digits and {@code . _ : -}, 1 to 200 characters.
 */
final class PolicyCleanupRunCli {

    static final String BASE = "/api/v2/policy";
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9._:-]{1,200}");
    private static final String YES = "--yes";

    private record Command(String name, String method, String route, String idLabel, boolean body, boolean write, String description) {
        String usage() {
            return name + " <" + idLabel + ">" + (body ? " <json|@file>" : "") + (write ? " " + YES : "");
        }
    }

    private static final List<Command> COMMANDS = List.of(
            new Command("policy-cleanup-runs", "GET", "/policies/{id}/cleanup-runs", "policyId", false, false,
                    "the cleanup runs of a policy and the current defaults"),
            new Command("policy-cleanup-run-get", "GET", "/cleanup-runs/{id}", "runId", false, false,
                    "one cleanup run: phase, candidates or gate results, steps and the report chain"),
            new Command("policy-cleanup-run-start", "POST", "/policies/{id}/cleanup-runs", "policyId", true, true,
                    "policy_proposal_write: start a run; body: flow UNUSED|LONG_DISABLED|TIMED|SHADOWED|CONSOLIDATION|UNUSED_OBJECTS|DUPLICATE_OBJECTS|LOG_FINDINGS|NARROWING, thresholdDays (unused: at least 90; timed: expiring horizon 1-90; none for the other flows), waitDays 1-90, scopeRef (Palo Alto object flows)"),
            new Command("policy-cleanup-run-approve-stage", "POST", "/cleanup-runs/{id}/approve-stage", "runId", true, true,
                    "policy_proposal_approve (security_admin): body: stage 1 with selections[] (ruleId, option, reason) or, for a "
                            + "consolidation, groups[] (groupId, dropRuleIds[], name) or, for LOG_FINDINGS, selections[] (ruleId, option REMOVE_MEMBER|KEEP_WITH_REASON, memberIds[], reason) with objectIds[] or, for NARROWING, selections[] (ruleId, option NARROW_RULE|KEEP_WITH_REASON, reason) or, for objects, selections[] (objectId, option, reason) or clusters[] (clusterId, canonicalId, dropObjectIds[], option, reason); stage 2 (consolidation also 3) with "
                            + "overrides[] (itemId, reason) and excludeItemIds[]; optional changeTicketRef, format, projection"),
            new Command("policy-cleanup-run-report", "POST", "/cleanup-runs/{id}/reports", "runId", true, true,
                    "policy_proposal_write: generate a stage report; body: stage 0|1|2|3|\"final\", format PDF|XLSX|CSV, projection RAW|MASKED"),
            new Command("policy-cleanup-run-vendor-script", "POST", "/cleanup-runs/{id}/vendor-script", "runId", true, true,
                    "policy_proposal_write with the raw view: the Check Point mgmt_cli script of the latest approved stage; body: stage; "
                            + "the text is printed for a person to run by hand, Overwatch never runs it"),
            new Command("policy-cleanup-run-close", "POST", "/cleanup-runs/{id}/close", "runId", true, true,
                    "policy_proposal_write: close or cancel a run; body: reason (10 to 2000; required unless every change is observed)"));

    private final NexusSessionCli cli;

    PolicyCleanupRunCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static List<String> names() {
        return COMMANDS.stream().map(Command::name).toList();
    }

    static void printUsage() {
        for (Command command : COMMANDS) System.out.println("  " + command.usage() + "   " + command.description());
        System.out.println("  (policy-cleanup-run*: cleanup runs never change a device; an administrator applies each plan by hand; a write needs --yes)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a cleanup run command */
    int run(String[] all) throws IOException, InterruptedException {
        Command command = COMMANDS.stream().filter(c -> c.name().equals(all[0])).findFirst().orElse(null);
        if (command == null) return -1;
        String usage = command.usage();
        boolean yes = false;
        List<String> args = new ArrayList<>();
        for (int i = 1; i < all.length; i++) {
            if (YES.equals(all[i])) yes = true;
            else args.add(all[i]);
        }
        if (args.size() != (command.body() ? 2 : 1) || command.write() != yes) {
            throw new IllegalArgumentException("usage: " + usage);
        }
        if (!ID.matcher(args.get(0)).matches()) {
            throw new IllegalArgumentException("identifiers are opaque (letters, digits, . _ : - only, 1 to 200 characters); usage: " + usage);
        }
        String body = command.body() ? PolicyProposalCli.body(args.get(1), usage) : null;
        return NexusSessionCli.print(cli.call(command.method(), BASE + command.route().replace("{id}", args.get(0)), body));
    }
}
