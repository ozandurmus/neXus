package com.securityexpert.nexus.ui2.worker.backup.pan;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;

/**
 * The set-format running configuration of a PAN-OS firewall over its CLI
 * (backlog {@code pan_backup_include_set_format_config}, Product Owner P0,
 * 2026-09-22). Backbox's measured sequence (trail 34411050) is
 * {@code set cli scripting-mode on}, {@code set cli pager off},
 * {@code set cli config-output-format set}, then {@code configure} +
 * {@code show} -- the <em>candidate</em> configuration in configure mode.
 * This reader deliberately takes {@code show config running} in operational
 * mode instead: the running configuration is what the device enforces
 * (a backup, not a work in progress), and staying in operational mode keeps
 * one prompt for the whole session. Four reads, gated as
 * {@code pan_backup_ssh_*} (V43).
 */
public final class PanSetConfigReader {

    static final java.time.Duration SETTLE = java.time.Duration.ofMillis(700);

    public static final List<String> COMMANDS = List.of(
            "set cli scripting-mode on",
            "set cli pager off",
            "set cli config-output-format set",
            "show config running");

    public sealed interface Outcome {
        /** {@code hierarchical}: PAN-OS 11.1 answers `show config running` in its brace format whatever
         *  `config-output-format` says (measured 2026-09-27); the PO accepted that form (reversible, option A). */
        record Read(String setFormatText, boolean hierarchical) implements Outcome {
            public Read(String setFormatText) { this(setFormatText, false); }
        }

        /** {@code authentication}: the device rejected the SSH sign-in, so the credential failure alert applies. */
        record Unavailable(String reason, boolean authentication) implements Outcome {
            public Unavailable(String reason) { this(reason, false); }
        }
    }

    private static final String AUTH_FAILED = "AUTH_FAILED";

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration SETUP_TIMEOUT = Duration.ofSeconds(20);
    /** A real firewall's set-format configuration runs to hundreds of lines; fewer than this is a refusal or an error page. */
    private static final int MIN_SET_LINES = 5;

    private final DeviceTransport transport;
    private final Duration showTimeout;

    public PanSetConfigReader(DeviceTransport transport) {
        this(transport, Duration.ofSeconds(Long.parseLong(
                OverwatchEnv.getOrDefault("UI2_PAN_BACKUP_RUNNING_CONFIG_TIMEOUT_SECONDS", "300"))));
    }

    PanSetConfigReader(DeviceTransport transport, Duration showTimeout) {
        this.transport = Objects.requireNonNull(transport, "transport");
        this.showTimeout = Objects.requireNonNull(showTimeout, "showTimeout");
        if (showTimeout.toMillis() <= 0 || showTimeout.toMillis() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("running-config timeout must fit a positive millisecond timeout");
        }
    }

    /**
     * A fixed token for why the sign-in failed. The transport's reason can be the library's own text (with no recorded
     * host key), so it is only classified here and never copied. A rejected host key keeps its class name.
     */
    private static String connectCause(ConnectResult result) {
        if (result instanceof ConnectResult.TimedOut) return "TIMEOUT";
        if (result instanceof ConnectResult.ConnectionClosed closed) return closed.reason();
        if (result instanceof ConnectResult.AuthenticationFailed failed) {
            String reason = String.valueOf(failed.reason());
            if (AUTH_FAILED.equals(reason) || reason.startsWith("Auth fail")) return AUTH_FAILED;
            if (reason.startsWith("Algorithm negotiation fail")) return "NEGOTIATION";
            return "NOT_EVALUABLE";
        }
        return result.getClass().getSimpleName();
    }

    /** A complete brace-format running config: opens with `config {`, closes its braces, has real content. */
    static boolean isHierarchicalConfig(String text) {
        if (!text.startsWith("config {") || !text.endsWith("}")) return false;
        long open = text.chars().filter(c -> c == '{').count();
        long close = text.chars().filter(c -> c == '}').count();
        return open == close && text.lines().count() >= 20;
    }

    /** MEASURE (2026-09-27, PAN backups failing since 09-23): per command, the answer's kind and shape -- never values. */
    private static void measure(String command, ExecResult result) {
        String kind = result.getClass().getSimpleName();
        String text = result instanceof ExecResult.Completed c && c.output() != null ? c.output() : "";
        java.util.List<String> lines = text.lines().toList();
        java.util.function.Function<String, String> shape = l -> {
            String v = l.replaceAll("\"[^\"]*\"", "\"q\"").replaceAll("[A-Za-z]+", "a").replaceAll("[0-9]+", "9");
            return v.length() > 60 ? v.substring(0, 60) : v;
        };
        System.getLogger(PanSetConfigReader.class.getName()).log(System.Logger.Level.INFO,
                "[PAN] {0}: {1} chars={2} lines={3} first={4} last={5}", command, kind, text.length(), lines.size(),
                lines.stream().limit(2).map(shape).toList(), lines.isEmpty() ? "" : shape.apply(lines.get(lines.size() - 1)));
    }

    public Outcome read(ConnectionTarget sshTarget, String credentialRef, String trustRuleRef) {
        ConnectResult connectResult;
        try {
            connectResult = transport.connect(sshTarget, new ConnectSpec(credentialRef, trustRuleRef, Optional.empty()),
                    CONNECT_TIMEOUT);
        } catch (IllegalStateException credentialUnresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(credentialUnresolvable);
            return new Outcome.Unavailable("ssh credential: " + credentialUnresolvable.getMessage());
        }
        if (!(connectResult instanceof ConnectResult.Authenticated authenticated)) {
            String cause = connectCause(connectResult);
            return new Outcome.Unavailable("ssh connect: " + cause, AUTH_FAILED.equals(cause));
        }
        TransportSession session = authenticated.session();
        try {
            for (int i = 0; i < COMMANDS.size() - 1; i++) {
                // PAN-OS repaints its prompt several times after a CLI setting (measured 2026-09-27); a command typed
                // during the repaint was lost ('config-output-format set' never took effect). Wait for a quiet shell and
                // relearn the prompt before each step.
                transport.resyncPrompt(session, SETTLE);
                ExecResult setup = transport.execInteractive(session, new ExecSpec(COMMANDS.get(i)), SETUP_TIMEOUT);
                measure(COMMANDS.get(i), setup);
                if (!(setup instanceof ExecResult.Completed)) {
                    // A CLI setting answers with an empty line and the prompt; the interactive shell reports
                    // that as ChannelFailed("empty output") rather than Completed. Any other failure (timeout,
                    // CLI error, closed channel that resets session settings, or unsent command) must fail closed
                    // rather than running 'show config running' with pager still on.
                    if (setup instanceof ExecResult.TimedOut) {
                        return new Outcome.Unavailable("cli setup timed out at step " + (i + 1));
                    }
                    if (setup instanceof ExecResult.ChannelFailed failed) {
                        if (!"empty output".equals(failed.reason())) {
                            String why = failed.reason() != null && !failed.reason().isBlank()
                                    ? failed.reason() : "ChannelFailed";
                            com.securityexpert.nexus.ui2.worker.backup.BackupTranscript.note(
                                    "PAN CLI setup failed at step " + (i + 1) + ": " + why);
                            return new Outcome.Unavailable("cli setup failed at step " + (i + 1) + ": " + why);
                        }
                    } else {
                        String why = setup.getClass().getSimpleName();
                        com.securityexpert.nexus.ui2.worker.backup.BackupTranscript.note(
                                "PAN CLI setup failed at step " + (i + 1) + ": " + why);
                        return new Outcome.Unavailable("cli setup failed at step " + (i + 1) + ": " + why);
                    }
                }
            }
            transport.resyncPrompt(session, SETTLE);
            long started = System.nanoTime();
            ExecResult show = transport.execInteractive(session, new ExecSpec(COMMANDS.get(COMMANDS.size() - 1)), showTimeout);
            long durationMs = Duration.ofNanos(System.nanoTime() - started).toMillis();
            boolean streamingTimedOut = show instanceof ExecResult.TimedOut timedOut && timedOut.streaming();
            // TimedOut/ChannelFailed carry no output; count bytes returned to this reader, never infer partial bytes.
            int returnedBytes = show instanceof ExecResult.Completed c && c.output() != null
                    ? c.output().getBytes(StandardCharsets.UTF_8).length : 0;
            String counters = show instanceof ExecResult.TimedOut timedOut && timedOut.counters() != null
                    ? timedOut.counters().summary() : "";
            System.getLogger(PanSetConfigReader.class.getName()).log(System.Logger.Level.INFO,
                    "[PAN] running-config read: outcome={0} streaming={1} returned_bytes={2} duration_ms={3} timeout_ms={4} {5}",
                    show.getClass().getSimpleName(), streamingTimedOut, returnedBytes, durationMs, showTimeout.toMillis(),
                    counters);
            measure(COMMANDS.get(COMMANDS.size() - 1), show);
            if (!(show instanceof ExecResult.Completed completed)) {
                if (show instanceof ExecResult.TimedOut timedOut) {
                    String timeoutLabel = showTimeout.toMillis() % 1000 == 0
                            ? showTimeout.toSeconds() + "s" : showTimeout.toMillis() + "ms";
                    com.securityexpert.nexus.ui2.worker.backup.BackupTranscript.note(
                            "PAN running-config read timed out: streaming=" + timedOut.streaming()
                                    + " durationMs=" + durationMs + " timeoutMs=" + showTimeout.toMillis());
                    return new Outcome.Unavailable("show config running: TimedOut ("
                            + (timedOut.streaming() ? "streaming" : "idle") + ", timeout=" + timeoutLabel
                            + (counters.isEmpty() ? "" : ", " + counters) + ")");
                }
                return new Outcome.Unavailable("show config running: " + show.getClass().getSimpleName());
            }
            String text = completed.output() == null ? "" : completed.output().strip();
            long setLines = text.lines().filter(line -> line.startsWith("set ")).count();
            if (setLines < MIN_SET_LINES && isHierarchicalConfig(text)) {
                return new Outcome.Read(text + "\n", true);
            }
            if (setLines < MIN_SET_LINES) {
                // MEASURE (2026-09-27: 0 set-lines in 20 KB, then 2 MB arrived later): shapes only, never values.
                java.util.List<String> all = text.lines().toList();
                java.util.function.Function<String, String> shape = l -> l.replaceAll("[A-Za-z]+", "a")
                        .replaceAll("[0-9]+", "9").replaceAll("\"[^\"]*\"", "\"q\"");
                System.getLogger(PanSetConfigReader.class.getName()).log(System.Logger.Level.INFO,
                        "[PAN] show config running shape: lines={0} first={1} last={2}", all.size(),
                        all.stream().limit(3).map(shape).map(l -> l.length() > 80 ? l.substring(0, 80) : l).toList(),
                        all.isEmpty() ? "" : shape.apply(all.get(all.size() - 1)).substring(0,
                                Math.min(80, shape.apply(all.get(all.size() - 1)).length())));
                return new Outcome.Unavailable("show config running answered " + setLines + " set-lines (" + text.length()
                        + " chars); not a configuration");
            }
            return new Outcome.Read(text + "\n");
        } finally {
            transport.disconnect(session);
        }
    }
}
