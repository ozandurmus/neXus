package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * CLI parity for Administration > Access and identity > Password policy (backlog {@code ui2_password_policy_configurable};
 * standing rule: a configurable value has a screen and a CLI): the same {@code GET/PUT /api/v2/config/local-password-policy}
 * calls the screen makes, with the stored session cookie and CSRF token. The server owns every check (the {@code security_admin}
 * role, the bounds, an empty body); the CLI only refuses a malformed command before any call and prints the server's answer.
 */
final class LocalPasswordPolicyCli {

    static final String PATH = "/api/v2/config/local-password-policy";
    static final String USAGE_SHOW = "local-password-policy";
    static final String USAGE_SET = "local-password-policy-set key=value ...";

    private static final List<String> BOOLEAN_KEYS = List.of("enabled", "require_upper", "require_lower", "require_digit", "require_symbol");
    private static final Set<String> INTEGER_KEYS = Set.of("min_length", "history_count", "max_age_days");

    private final NexusSessionCli cli;

    LocalPasswordPolicyCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_SHOW + "                          show the local-account password policy (security_admin)");
        System.out.println("  " + USAGE_SET + "   change it; keys: enabled, min_length, require_upper, require_lower, require_digit,");
        System.out.println("                                                 require_symbol, history_count, max_age_days (booleans true|false, integers whole);");
        System.out.println("                                                 only the named keys are sent; the server checks the bounds and writes nothing if one is refused");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a password policy command */
    int run(String[] args) throws IOException, InterruptedException {
        if ("local-password-policy".equals(args[0])) {
            if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_SHOW);
            return NexusSessionCli.print(cli.call("GET", PATH, null));
        }
        if (!"local-password-policy-set".equals(args[0])) return -1;
        if (args.length < 2) throw new IllegalArgumentException("usage: " + USAGE_SET);
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            if (eq <= 0) throw new IllegalArgumentException("usage: " + USAGE_SET + " (got: " + args[i] + ")");
            String key = args[i].substring(0, eq);
            String value = args[i].substring(eq + 1);
            if (body.containsKey(key)) throw new IllegalArgumentException("usage: " + USAGE_SET + " (key given twice: " + key + ")");
            if (BOOLEAN_KEYS.contains(key)) {
                if (!"true".equals(value) && !"false".equals(value)) throw new IllegalArgumentException(key + " must be true or false, got: " + value);
                body.put(key, Boolean.valueOf(value));
            } else if (INTEGER_KEYS.contains(key)) {
                body.put(key, wholeNumber(key, value));
            } else {
                throw new IllegalArgumentException("unknown key: " + key + "; usage: " + USAGE_SET);
            }
        }
        return NexusSessionCli.print(cli.call("PUT", PATH, NexusSessionCli.json(body)));
    }

    private static Integer wholeNumber(String key, String value) {
        if (!value.matches("[0-9]{1,9}")) throw new IllegalArgumentException(key + " must be a whole number, got: " + value);
        return Integer.valueOf(value);
    }
}
