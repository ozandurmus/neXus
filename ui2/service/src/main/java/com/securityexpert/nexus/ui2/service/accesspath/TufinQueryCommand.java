package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundaryFactory;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqAccessPathStore;
import com.securityexpert.nexus.ui2.platform.CliCommand;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;
import com.securityexpert.nexus.ui2.platform.SecretFile;

/**
 * {@code overwatch-cli tufin-query}: the access path report for an operator or an assistant inside the cluster
 * (PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md). It runs the screen's own {@link AccessPathService}: the access lines
 * become a query and a queued run, the general worker asks Tufin with the stored connection, and the answer is printed as
 * JSON. This command never reads the credential store and never prints the connection, so there is no second credential path.
 */
public final class TufinQueryCommand implements CliCommand {

    static final int OK = 0;
    static final int FAILED = 1;
    static final int USAGE = 2;
    static final int OFF = 3;
    static final int NOT_SET_UP = 4;
    static final int LOGIN_REFUSED = 5;
    static final int PARTIAL = 6;

    static final Duration DEFAULT_WAIT = Duration.ofHours(1);
    private static final Duration POLL = Duration.ofSeconds(3);
    private static final Pattern ACTOR = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String HELP = """
            usage: overwatch-cli tufin-query --actor <name> [--timeout-seconds <1-86400>] < accesses.txt

            Asks Tufin, through the stored connection, about the accesses read from standard input: one per line, source,
            destination, TCP or UDP and port, in any layout, at most 200. Example line:
              192.0.2.10 198.51.100.20 TCP 443
            Prints JSON: the run, a summary per access and the rules with their group members. The named actor is written to
            the audit. The run is also kept in Overwatch.

            The output holds REAL firewall names, rule names and addresses. Keep it out of the repository, of tickets that
            leave the company and of any shared record. The Tufin server, login and credential reference are never printed.

            exit codes: 0 complete, 1 failed, 2 usage, 3 connection switched off, 4 connection not set up,
                        5 login refused, 6 partial result (a failed or unanswered access, or an unreadable line)
            """;

    /** How the command waits between two looks at the run. */
    interface Pause {
        void pause(Duration time) throws InterruptedException;
    }

    @Override
    public String name() {
        return "tufin-query";
    }

    @Override
    public String usage() {
        return "  tufin-query --actor <name> [--timeout-seconds N] < accesses.txt   inside the cluster: ask Tufin about "
                + "'source destination TCP 443' lines; prints REAL names and addresses as JSON (tufin-query --help)";
    }

    @Override
    public int run(String[] args) {
        PrintStream out = System.out;
        PrintStream err = System.err;
        String actor = null;
        Duration wait = DEFAULT_WAIT;
        for (int i = 1; i < args.length; i++) {
            if (args[i].equals("--help") || args[i].equals("-h")) {
                out.print(HELP);
                return OK;
            }
            String value = i + 1 < args.length ? args[i + 1] : null;
            if (args[i].equals("--actor") && value != null && ACTOR.matcher(value).matches()) {
                actor = value;
            } else if (args[i].equals("--timeout-seconds") && value != null && value.matches("[1-9][0-9]{0,4}")
                    && Integer.parseInt(value) <= 86_400) {
                wait = Duration.ofSeconds(Integer.parseInt(value));
            } else {
                err.print(HELP);
                return USAGE;
            }
            i++;
        }
        if (actor == null) {
            err.print(HELP);
            return USAGE;
        }
        // Library logging can quote a fetched row, the Tufin host among it: nothing but this command writes while it works.
        PrintStream silent = new PrintStream(OutputStream.nullOutputStream(), false, StandardCharsets.UTF_8);
        System.setOut(silent);
        System.setErr(silent);
        try {
            String text = readInput(System.in);
            AccessPathStore store = new JooqAccessPathStore(TransactionBoundaryFactory.fromJdbc(env("UI2_DB_URL"),
                    secret("UI2_DB_APP_USER_FILE", "cli.db_user"), secret("UI2_DB_APP_PASSWORD_FILE", "cli.db_password")));
            AccessPathService service = new AccessPathService(store, null, null);
            return execute(store, service, actor, text, wait, Thread::sleep, out, err);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            err.println("tufin-query: interrupted");
            return FAILED;
        } catch (IOException | RuntimeException failed) {
            // The class name only: a database message can quote the server address.
            err.println("tufin-query: failed (" + failed.getClass().getSimpleName() + "); run it inside the service pod");
            return FAILED;
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
    }

    private static String readInput(InputStream in) throws IOException {
        return new String(in.readNBytes(AccessPathInput.MAX_TEXT + 1), StandardCharsets.UTF_8);
    }

    private static String env(String name) {
        String value = OverwatchEnv.get(name);
        if (value == null || value.isBlank()) throw new IllegalStateException("MISSING_ENVIRONMENT");
        return value;
    }

    private static String secret(String variable, String label) {
        return SecretFile.readRequired(Path.of(env(variable)), label);
    }

    int execute(AccessPathStore store, AccessPathService service, String actor, String text, Duration wait, Pause pause,
            PrintStream out, PrintStream err) throws InterruptedException {
        var settings = store.settings().orElse(null);
        if (settings == null || settings.credentialReferenceId() == null) {
            return refused(out, err, NOT_SET_UP, "TUFIN_NOT_CONFIGURED",
                    "The Tufin connection is not set up; a Security Admin sets it up in Overwatch.");
        }
        if (!settings.enabled()) {
            return refused(out, err, OFF, "TUFIN_DISABLED", "The Tufin connection is switched off.");
        }
        if (text == null || text.isBlank()) {
            return refused(out, err, USAGE, "NO_ACCESS_READ", "Give one access per line on standard input.");
        }
        String who = "cli:" + actor;
        String queryId = null;
        try {
            Map<String, Object> query = map(service.create(who, "CLI " + Instant.now(), null, null, null, text).get("query"));
            queryId = (String) query.get("queryId");
            List<?> unreadable = (List<?>) query.get("unreadableLines");
            if (!unreadable.isEmpty()) err.println("tufin-query: unreadable input lines " + unreadable);
            Map<String, Object> run = map(service.start(who, queryId, null).get("run"));
            String runId = (String) run.get("runId");
            run = await(service, who, runId, wait, pause, err);
            print(out, report(service, actor, run, unreadable));
            return exit(run, unreadable.isEmpty(), err);
        } catch (AccessPathService.Refusal refusal) {
            return refused(out, err, "TUFIN_DISABLED".equals(refusal.body().get("error")) ? OFF : USAGE,
                    String.valueOf(refusal.body().get("error")), refusal.getMessage());
        } finally {
            // The run is kept; the one-off query does not stay in the screen's list.
            if (queryId != null) service.retire(who, queryId);
        }
    }

    private static Map<String, Object> await(AccessPathService service, String who, String runId, Duration wait, Pause pause,
            PrintStream err) throws InterruptedException {
        Duration waited = Duration.ZERO;
        Object told = null;
        while (true) {
            Map<String, Object> run = map(service.run(runId, false).get("run"));
            String state = (String) run.get("state");
            if (!"QUEUED".equals(state) && !"RUNNING".equals(state)) return run;
            if (waited.compareTo(wait) >= 0) {
                err.println("tufin-query: the wait ended; the run is cancelled and the answered accesses are printed");
                try {
                    return map(service.cancel(who, runId).get("run"));
                } catch (AccessPathService.Refusal ended) {
                    return map(service.run(runId, false).get("run"));
                }
            }
            if (!run.get("pairsDone").equals(told)) {
                told = run.get("pairsDone");
                err.println("tufin-query: " + told + "/" + run.get("pairsTotal") + " answered");
            }
            pause.pause(POLL);
            waited = waited.plus(POLL);
        }
    }

    private static Map<String, Object> report(AccessPathService service, String actor, Map<String, Object> run,
            List<?> unreadable) {
        List<Map<String, Object>> summary = new ArrayList<>();
        List<Map<String, Object>> rules = new ArrayList<>();
        int total = (Integer) run.get("pairsTotal");
        for (int page = 0; page * AccessPathService.PAGE_SIZE < total; page++) {
            for (Object item : (List<?>) service.pairs((String) run.get("runId"), page, false).get("pairs")) {
                Map<String, Object> pair = new LinkedHashMap<>(map(item));
                pair.remove("routes");
                for (Object rule : (List<?>) pair.remove("rules")) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("pairNo", pair.get("pairNo"));
                    row.putAll(map(rule));
                    rules.add(row);
                }
                summary.add(pair);
            }
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("source", AccessPathService.SOURCE);
        body.put("actor", actor);
        body.put("run", run);
        body.put("unreadableLines", unreadable);
        body.put("summary", summary);
        body.put("rules", rules);
        return body;
    }

    private static int exit(Map<String, Object> run, boolean allLinesRead, PrintStream err) {
        String failure = (String) run.get("failureCode");
        if (failure != null) err.println("tufin-query: run failed, " + failure);
        if ("AUTH_REFUSED".equals(failure)) return LOGIN_REFUSED;
        if ("TUFIN_DISABLED".equals(failure)) return OFF;
        if ("TUFIN_NOT_CONFIGURED".equals(failure) || "CREDENTIAL_UNAVAILABLE".equals(failure)) return NOT_SET_UP;
        int answered = (Integer) run.get("pairsDone") - (Integer) run.get("pairsFailed");
        if ("FAILED".equals(run.get("state"))) return answered > 0 ? PARTIAL : FAILED;
        boolean complete = "DONE".equals(run.get("state")) && (Integer) run.get("pairsFailed") == 0 && allLinesRead;
        return complete ? OK : PARTIAL;
    }

    private static int refused(PrintStream out, PrintStream err, int exit, String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("source", AccessPathService.SOURCE);
        body.put("error", code);
        body.put("message", message);
        print(out, body);
        err.println("tufin-query: " + message);
        return exit;
    }

    private static void print(PrintStream out, Map<String, Object> body) {
        try {
            out.println(MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(body));
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException("ACCESS_PATH_RESULT_NOT_WRITABLE");
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }
}
