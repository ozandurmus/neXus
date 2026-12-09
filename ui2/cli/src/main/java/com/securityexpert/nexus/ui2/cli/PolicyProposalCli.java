package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * CLI parity for the stored Policy Insights change proposals (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4, lanes
 * R-4 and R-5; standing directive {@code cli_parity_for_every_ui_action}): one named command per route of
 * {@code PolicyProposalController}, same routes, session cookie, CSRF token and role gates as the screen. The server owns every
 * check (role, self-approval, the digest, the drifted rule set, the lifecycle); the CLI only shapes the request and prints the
 * answer as it came, so a refusal is the server's own text with a non-zero exit code. A write needs {@code --yes}. No command
 * names an actor or an approver: the actor is the session.
 *
 * <p>A body is one JSON argument or {@code @file}; it is read locally and sent as it is, and never edited, logged or printed.
 * Identifiers are opaque: letters, digits and {@code . _ : -}, 1 to 200 characters, never a path, a query or a separator.</p>
 *
 * <p>The server records no note with an approval, so {@code policy-proposal-approve} takes none. The POL-01 report of a
 * stored proposal is not a command of this class: it is {@code report-generate} (or {@code report-preview}) with
 * {@code proposal_id}.</p>
 */
final class PolicyProposalCli {

    static final String BASE = "/api/v2/policy";
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9._:-]{1,200}");
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
    private static final String YES = "--yes";

    /** What follows the id of a command. */
    private enum Tail {
        /** Nothing. */
        NONE,
        /** One JSON argument or {@code @file}. */
        BODY,
        /** The digest the approver saw. */
        DIGEST,
        /** The words of a reason. */
        REASON
    }

    /**
     * One command. {@code route} is relative to {@link #BASE} with {@code {id}} for the single opaque id ({@code idLabel});
     * a write is refused without {@code --yes}.
     */
    private record Command(String name, String method, String route, String idLabel, Tail tail, boolean write, String description) {
        String usage() {
            StringBuilder out = new StringBuilder(name).append(" <").append(idLabel).append('>');
            switch (tail) {
                case BODY -> out.append(" <json|@file>");
                case DIGEST -> out.append(" <digest>");
                case REASON -> out.append(" <reason>");
                case NONE -> { }
            }
            if (write) out.append(' ').append(YES);
            return out.toString();
        }
    }

    private static final List<Command> COMMANDS = List.of(
            new Command("policy-proposals", "GET", "/policies/{id}/proposals", "policyId", Tail.NONE, false,
                    "the stored change proposals of a policy (newest first, with state and observation state)"),
            new Command("policy-proposal-get", "GET", "/proposals/{id}", "proposalId", Tail.NONE, false,
                    "one stored proposal: items, state, digest (the one to approve) and observation state; a MERGE_RULES item carries mergeShape: the new rule, the members to disable, the carried name, comment and description, or NOT_EVALUABLE with a closed reason"),
            new Command("policy-proposal-draft", "POST", "/policies/{id}/proposals", "policyId", Tail.BODY, true,
                    "policy_proposal_write: save a new DRAFT; body: title (1-120), changeTicketRef, summaryNote (max 2000), acrossSections, "
                            + "packageEquivalence (EQUIVALENT|CHANGES|NOT_PROVEN|MIXED_NON_EQUIVALENT), items[] (1 to 1000, the server limit: ruleId, findingQueue, insightType, "
                            + "evidenceGrade, evidenceCodes, optionKind DELETE_RULE|DISABLE_RULE|REORDER_RULE|MERGE_RULES|KEEP_WITH_REASON, targetRuleId, "
                            + "differingCell, changeEffect, policyWarnings, decisionReason, expectedRuleHash, expectedObjectsHash)"),
            new Command("policy-proposal-update", "PUT", "/proposals/{id}", "proposalId", Tail.BODY, true,
                    "policy_proposal_write: replace a DRAFT or SUBMITTED proposal's content with the same body as policy-proposal-draft"),
            new Command("policy-proposal-submit", "POST", "/proposals/{id}/submit", "proposalId", Tail.NONE, true,
                    "policy_proposal_write: DRAFT -> SUBMITTED (its author, or an approver)"),
            new Command("policy-proposal-approve", "POST", "/proposals/{id}/approve", "proposalId", Tail.DIGEST, true,
                    "policy_proposal_approve (security_admin; the server has no author check, so a security_admin may approve its own proposal, PO 2026-12-07): DRAFT or SUBMITTED -> APPROVED; <digest> is the 64 lowercase hex characters "
                            + "of proposalDigest the approver saw (policy-proposal-get); a changed proposal or rule set is refused by the server (409)"),
            new Command("policy-proposal-reject", "POST", "/proposals/{id}/reject", "proposalId", Tail.REASON, true,
                    "policy_proposal_approve: SUBMITTED -> REJECTED; the reason (10 to 2000 characters) is mandatory"),
            new Command("policy-proposal-withdraw", "POST", "/proposals/{id}/withdraw", "proposalId", Tail.NONE, true,
                    "policy_proposal_write: DRAFT or SUBMITTED -> WITHDRAWN (its author, or an approver)"),
            new Command("policy-proposal-clone", "POST", "/proposals/{id}/clone", "proposalId", Tail.NONE, true,
                    "policy_proposal_write: a new DRAFT from a stored proposal (Clone to draft)"),
            new Command("policy-proposal-propose-and-approve", "POST", "/policies/{id}/proposals/propose-and-approve", "policyId", Tail.BODY, true,
                    "policy_proposal_approve (security_admin): save and approve in one step, same body as policy-proposal-draft"));

    private final NexusSessionCli cli;

    PolicyProposalCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision test. */
    static List<String> names() {
        return COMMANDS.stream().map(Command::name).toList();
    }

    static void printUsage() {
        for (Command command : COMMANDS) System.out.println("  " + command.usage() + "   " + command.description());
        System.out.println("  (policy-proposal-*: the stored change proposals of the Policy screens; the POL-01 report of one is report-generate with proposal_id;");
        System.out.println("   the actor is the session, the server refuses a changed proposal and a drifted rule set, not self-approval; a write needs --yes)");
    }

    /** One opaque id as one path segment: safe characters only, never a path, a query or a separator. */
    private static String id(String value, String usage) {
        if (!ID.matcher(value).matches()) throw new IllegalArgumentException("identifiers are opaque (letters, digits, . _ : - only, 1 to 200 characters); usage: " + usage);
        return value;
    }

    /** A JSON argument, or {@code @file}; read locally and sent as given, the server validates it. */
    private static String body(String argument, String usage) throws IOException {
        if (argument.startsWith("@")) {
            Path file = Path.of(argument.substring(1));
            if (!Files.isRegularFile(file)) throw new IllegalArgumentException("no such file: " + file + "; usage: " + usage);
            argument = Files.readString(file);
        }
        if (argument.isBlank()) throw new IllegalArgumentException("usage: " + usage);
        return argument;
    }

    /** @return exit code, or -1 when {@code args[0]} is not a stored-proposal command */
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
        // the id, then nothing, one more argument, or (a reason) one or more words
        int expected = command.tail() == Tail.NONE ? 1 : 2;
        if (command.tail() == Tail.REASON ? args.size() < expected : args.size() != expected) throw new IllegalArgumentException("usage: " + usage);
        String path = BASE + command.route().replace("{id}", id(args.get(0), usage));
        String requestBody = switch (command.tail()) {
            case NONE -> null;
            case BODY -> body(args.get(1), usage);
            case DIGEST -> {
                if (!DIGEST.matcher(args.get(1)).matches()) throw new IllegalArgumentException("the digest is 64 lowercase hex characters; usage: " + usage);
                yield NexusSessionCli.json(Map.of("expectedProposalDigest", args.get(1)));
            }
            case REASON -> {
                String reason = String.join(" ", args.subList(1, args.size())).strip();
                if (reason.isEmpty()) throw new IllegalArgumentException("usage: " + usage);
                yield NexusSessionCli.json(Map.of("reason", reason));
            }
        };
        if (command.write() && !yes) throw new IllegalArgumentException("a write needs " + YES + "; usage: " + usage);
        if (!command.write() && yes) throw new IllegalArgumentException("usage: " + usage);
        return NexusSessionCli.print(cli.call(command.method(), path, requestBody));
    }
}
