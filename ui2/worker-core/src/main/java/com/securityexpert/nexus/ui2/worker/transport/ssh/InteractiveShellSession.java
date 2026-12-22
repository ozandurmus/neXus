package com.securityexpert.nexus.ui2.worker.transport.ssh;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import com.jcraft.jsch.ChannelShell;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Session;

/**
 * One persistent, PTY-backed interactive shell channel, ported from the
 * pre-Java product's own real-fleet-proven {@code InteractiveSshSession}
 * (its Check Point configuration collector). Some
 * Check Point Gaia Embedded / Quantum Spark appliances accept an
 * interactive shell login but reject a bare {@code exec} channel request
 * outright (measured live by the Product Owner, 2026-09-21: every literal
 * form of a plain {@code exec} identity read ran out its full timeout on
 * such a device, PTY or not) -- this mirrors a normal operator SSH session
 * instead: open one shell, learn its prompt, then send each command and
 * read until that prompt reappears.
 *
 * <p>Deliberately narrower than the Python original: no marker/exit-status
 * framing mode, since the confirm's identity/HA reads never used it there
 * either (only the prompt-synchronized path). One command at a time, never
 * concurrent, matching the one-session-per-confirm rule.</p>
 */
final class InteractiveShellSession implements AutoCloseable {

    private static final int TAIL_CHARS = 8192;
    private static final Pattern ANSI_ESCAPE = Pattern.compile("(?:[@-Z\\\\-_]|\\[[0-?]*[ -/]*[@-~])");
    private static final List<String> CLI_ERROR_PATTERNS = List.of(
            "command not found", "unknown command", "invalid command", "syntax error",
            // FortiOS
            "command fail. return code", "command parse error", "unknown action",
            "not a valid command", "permission denied", "not authorized", "authorization failed");

    private final ChannelShell channel;
    private final InputStream in;
    private final OutputStream out;
    private String prompt;
    /** True once the underlying channel is gone (closed or disconnected); a test seam for the fake-stream constructor. */
    private final java.util.function.BooleanSupplier channelGone;
    /** Confirmation questions a device may ask instead of printing its CLI prompt; never answered by runForResult. */
    private static final java.util.regex.Pattern CONFIRM_PROMPT = java.util.regex.Pattern.compile(
            "(?i)(\\(y/n\\)|\\[y/n\\]|do you want to continue\\?)\\s*:?\\s*$");
    /** The read must stall this long on a confirmation question before it is reported as unanswered. */
    private static final long PROMPT_STALL_MS = 1000;

    InteractiveShellSession(Session jschSession, int connectTimeoutMs) throws JSchException, IOException {
        this.channel = (ChannelShell) jschSession.openChannel("shell");
        this.channel.setPtyType("vt100");
        this.channel.setPtySize(4096, 10000, 0, 0);
        this.in = channel.getInputStream();
        this.out = channel.getOutputStream();
        this.channelGone = () -> channel.isClosed() || !channel.isConnected();
        this.channel.connect(connectTimeoutMs);
        // Drain the login banner, then ask the shell to repaint its prompt (never a
        // device command) and learn the prompt string from that repaint alone.
        readUntilQuiet(5000, 350);
        try {
            out.write('\n');
            out.flush();
        } catch (IOException ignored) {
            // handled by the caller's next read/write failing
        }
        String painted = readUntilQuiet(5000, 350);
        this.prompt = promptCandidateOf(painted);
    }

    InteractiveShellSession(InputStream in, OutputStream out, String prompt) {
        this(in, out, prompt, () -> false);
    }

    InteractiveShellSession(InputStream in, OutputStream out, String prompt, java.util.function.BooleanSupplier channelGone) {
        this.channelGone = channelGone;
        this.channel = null;
        this.in = in;
        this.out = out;
        this.prompt = prompt;
    }

    boolean isConnected() {
        return channel != null && channel.isConnected();
    }

    String prompt() {
        return prompt;
    }

    @Override
    public void close() {
        if (channel != null) {
            channel.disconnect();
        }
    }

    /** How one command on the shell ended: only {@link Kind#TIMED_OUT} means the prompt never came back. */
    record Result(Kind kind, String text, boolean streaming, long bytes, long firstByteMs, boolean echoSeen) {
        Result(Kind kind, String text) { this(kind, text, false, 0, -1, false); }
        enum Kind { OUTPUT, EMPTY, CLI_ERROR, TIMED_OUT, NOT_SENT, CHANNEL_CLOSED, PROMPT_PENDING }
    }

    /**
     * Runs one command on this persistent shell. Distinguishes a command that answered with its prompt and no text
     * (normal for a PAN-OS {@code set cli ...} setting) from one whose prompt never came back -- before 2026-09-23 both
     * were {@code null} and reported as a timeout, which failed every Palo Alto set-format config read.
     */
    Result runForResult(String command, int timeoutMs) {
        return runForResult(command, timeoutMs, 0);
    }

    Result runForResult(String command, int timeoutMs, long streamingExtensionMs) {
        String normalized = command == null ? "" : command.strip();
        if (normalized.isEmpty() || normalized.contains("\n") || normalized.contains("\r")) {
            return new Result(Result.Kind.NOT_SENT, null);
        }
        drainReady();
        try {
            out.write((normalized + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("ssh", "command",
                    com.securityexpert.nexus.ui2.worker.transcript.JobTranscript.safeSshCommand(normalized));
        } catch (IOException e) {
            return new Result(Result.Kind.NOT_SENT, null);
        }

        StringBuilder raw = new StringBuilder();
        long deadline = System.currentTimeMillis() + Math.max(1000, timeoutMs);
        long lastData = System.currentTimeMillis();
        long started = lastData;
        long firstData = -1;
        long bytes = 0;
        int pages = 0;
        int eraseAt = -1;
        int idlePolls = 0;
        boolean sawData = false;
        boolean completed = false;
        boolean extended = false;
        boolean streamingTimedOut = false;
        // A prompt counts as "this command finished" only after the shell echoed the command -- a late second repaint
        // of the previous prompt (PAN-OS, measured 2026-09-27) otherwise ended the next command at once with no output,
        // shifting every answer by one command. No echo within ECHO_GRACE_MS: the old rule applies.
        boolean echoSeen = false;
        byte[] buf = new byte[4096];
        while (true) {
            long now = System.currentTimeMillis();
            if (now >= deadline) {
                if (canExtendStreaming(now, lastData, sawData, extended, streamingExtensionMs)) {
                    deadline += streamingExtensionMs;
                    extended = true;
                    System.getLogger(InteractiveShellSession.class.getName()).log(System.Logger.Level.INFO,
                            "[SHELL] streaming read timeout extended once by {0}ms", streamingExtensionMs);
                } else {
                    streamingTimedOut = extended || (sawData && now - lastData < 1000);
                    break;
                }
            }
            if (Thread.currentThread().isInterrupted()) break;
            boolean got = false;
            try {
                while (System.currentTimeMillis() < deadline && !Thread.currentThread().isInterrupted() && in.available() > 0) {
                    int n = in.read(buf);
                    if (n < 0) {
                        break;
                    }
                    raw.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                    if (firstData < 0) firstData = System.currentTimeMillis();
                    bytes += n;
                    got = true;
                    sawData = true;
                }
            } catch (IOException ignored) {
                // treated as no data this iteration; the deadline still governs
            }
            if (got) {
                lastData = System.currentTimeMillis();
                String current = strippedTail(raw);
                // A paged answer left the buffer: drop the device's erase of its own prompt before anything else.
                if (eraseAt >= 0) {
                    eraseAt = resolveErase(raw, eraseAt);
                    current = strippedTail(raw);
                }
                // FortiOS pages at the terminal height with " --More-- ", the Cisco ASA with "<--- More --->", and both
                // wait: answer with a space, drop the marker (and the ASA's erase of it), keep reading. No console
                // setting is changed on the device (ASA: no "terminal pager 0", PO 2026-11-15).
                String marker = pagerMarkerAtEnd(current);
                if (marker != null) {
                    int tailStart = Math.max(0, raw.length() - TAIL_CHARS);
                    String rawTail = raw.substring(tailStart);
                    int at = rawTail.lastIndexOf(marker);
                    if (at >= 0 && stripTerminalControl(rawTail.substring(at)).stripTrailing().equals(marker)
                            && (marker.equals(MORE) || atLineStart(raw, tailStart + at))) {
                        raw.delete(tailStart + at, raw.length());
                        pages++;
                        if (pages > MAX_PAGES) {
                            return new Result(Result.Kind.TIMED_OUT, null);
                        }
                        try {
                            out.write(' ');
                            out.flush();
                        } catch (IOException e) {
                            return new Result(Result.Kind.NOT_SENT, null);
                        }
                        if (marker.equals(ASA_MORE)) {
                            eraseAt = raw.length();
                        }
                        continue;
                    }
                }
                if (!echoSeen && raw.length() < 64 * 1024 && stripTerminalControl(raw.toString()).contains(normalized)) {
                    echoSeen = true;
                }
                if (matchesPrompt(lastLine(current))
                        && (echoSeen || System.currentTimeMillis() - started >= ECHO_GRACE_MS)) {
                    completed = true;
                    break;
                }
            } else if (sawData && prompt != null && !echoSeen && System.currentTimeMillis() - started >= ECHO_GRACE_MS) {
                // No echo and nothing new: the prompt already in the buffer ends the command after the grace period.
                String current = strippedTail(raw);
                if (matchesPrompt(lastLine(current))) {
                    completed = true;
                    break;
                }
            } else if (sawData && prompt == null && System.currentTimeMillis() - lastData >= 1250) {
                // Fallback only when a stable prompt could not be learned at all.
                completed = true;
                break;
            }
            if (!got) {
                Result early = stalledEnding(sawData, lastData, raw);
                if (early != null) return early;
            }
            // Measured 2026-09-27: output arrives in ~1.3 KB pieces; a fixed 40 ms sleep between checks made a 2.7 MB read
            // take 84 s (2,099 sleeps). While output is flowing (data in the last second) poll every 2 ms; idle, 40 ms.
            if (!got) {
                idlePolls++;
                sleepQuietly(System.currentTimeMillis() - lastData < 1000 ? 2 : 40);
            }
        }
        if (!completed) {
            // MEASURE (2026-09-26: a Cisco ASA login answered no command): the shape of the learned prompt and of the
            // tail of what came back (letters a, digits 9, the rest kept) -- never values.
            String tail = strippedTail(raw);
            tail = tail.substring(Math.max(0, tail.length() - 200));
            System.getLogger(InteractiveShellSession.class.getName()).log(System.Logger.Level.INFO,
                    "[SHELL] timed out: prompt shape \"{0}\"; sawData {1}; tail shape \"{2}\"",
                    shapeOf(prompt), sawData, shapeOf(tail));
            // MEASURE (2026-11-07, the R82 management server's cpinfo: the stripped tail held only the echo): what the
            // raw bytes after the echo were, before terminal-control stripping -- counts and a control-aware shape only.
            System.getLogger(InteractiveShellSession.class.getName()).log(System.Logger.Level.INFO,
                    "[SHELL] timed out raw: {0}", rawShape(raw, normalized, firstData < 0 ? -1 : firstData - started,
                            System.currentTimeMillis() - lastData));
            return new Result(Result.Kind.TIMED_OUT, null, streamingTimedOut, bytes,
                    firstData < 0 ? -1 : firstData - started, echoSeen);
        }

        if (bytes > 512 * 1024) {
            // MEASURE (2026-09-27: a 2.6 MB FortiGate show took 86 s before and after the linear-tail change): where the time goes.
            System.getLogger(InteractiveShellSession.class.getName()).log(System.Logger.Level.INFO,
                    "[SHELL] large read: bytes={0} totalMs={1} firstByteMs={2} pages={3} idlePolls={4}",
                    bytes, System.currentTimeMillis() - started, firstData < 0 ? -1 : firstData - started, pages, idlePolls);
        }
        String text = stripTerminalControl(raw.toString());
        String observedPrompt = promptCandidateOfStripped(text);
        if (observedPrompt != null) {
            prompt = observedPrompt;
        }
        List<String> lines = new ArrayList<>(List.of(text.split("\n", -1)));
        if (!lines.isEmpty() && isEcho(lines.get(0).strip(), normalized)) {
            lines.remove(0);
        }
        while (!lines.isEmpty() && lines.get(lines.size() - 1).isBlank()) {
            lines.remove(lines.size() - 1);
        }
        if (!lines.isEmpty() && matchesPrompt(lines.get(lines.size() - 1).strip())) {
            lines.remove(lines.size() - 1);
        }
        String stdout = String.join("\n", lines).strip();
        if (stdout.isEmpty()) {
            return new Result(Result.Kind.EMPTY, "");
        }
        if (looksLikeCliError(stdout)) {
            return new Result(Result.Kind.CLI_ERROR, stdout);
        }
        return new Result(Result.Kind.OUTPUT, stdout);
    }

    static boolean canExtendStreaming(long now, long lastData, boolean sawData, boolean extended, long extensionMs) {
        return extensionMs > 0 && !extended && sawData && now - lastData < 1000;
    }

    /**
     * {@link #runForResult} for a command that asks questions before its prompt returns: when the output so far ends
     * with an answer's {@code promptSuffix} (case-insensitive), its reply is sent once. The reply is never echoed into
     * the returned text by this method (a device that echoes it is a device problem; the Cyber Controller does not).
     */
    Result runAnswering(String command, List<com.securityexpert.nexus.ui2.jobs.transport.PromptAnswer> answers, int timeoutMs) {
        String normalized = command == null ? "" : command.strip();
        if (normalized.isEmpty() || normalized.contains("\n") || normalized.contains("\r")) {
            return new Result(Result.Kind.NOT_SENT, null);
        }
        drainReady();
        try {
            out.write((normalized + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("ssh", "command",
                    com.securityexpert.nexus.ui2.worker.transcript.JobTranscript.safeSshCommand(normalized));
        } catch (IOException e) {
            return new Result(Result.Kind.NOT_SENT, null);
        }
        boolean[] answered = new boolean[answers.size()];
        StringBuilder raw = new StringBuilder();
        long deadline = System.currentTimeMillis() + Math.max(1000, timeoutMs);
        long lastAnswerData = 0;
        byte[] buf = new byte[4096];
        boolean completed = false;
        while (System.currentTimeMillis() < deadline) {
            boolean got = false;
            try {
                while (in.available() > 0) {
                    int n = in.read(buf);
                    if (n < 0) {
                        break;
                    }
                    raw.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                    got = true;
                    lastAnswerData = System.currentTimeMillis();
                }
            } catch (IOException ignored) {
                // the deadline still governs
            }
            if (got) {
                String current = strippedTail(raw).stripTrailing();
                if (prompt != null && current.endsWith(prompt)) {
                    completed = true;
                    break;
                }
                String lower = current.toLowerCase(Locale.ROOT);
                for (int i = 0; i < answers.size(); i++) {
                    if (!answered[i] && lower.endsWith(answers.get(i).promptSuffix().toLowerCase(Locale.ROOT))) {
                        try {
                            out.write((new String(answers.get(i).reply()) + "\n").getBytes(StandardCharsets.UTF_8));
                            out.flush();
                            recordPromptReply(answers.get(i).reply());
                        } catch (IOException e) {
                            return new Result(Result.Kind.NOT_SENT, null);
                        }
                        answered[i] = true;
                        raw.append('\n');
                        break;
                    }
                }
            }
            if (!got) {
                sleepQuietly(System.currentTimeMillis() - lastAnswerData < 1000 ? 2 : 40);
            }
        }
        if (!completed) {
            // MEASURE (2026-09-26: a Cisco ASA login answered no command): the shape of the learned prompt and of the
            // tail of what came back (letters a, digits 9, the rest kept) -- never values.
            String tail = strippedTail(raw);
            tail = tail.substring(Math.max(0, tail.length() - 200));
            System.getLogger(InteractiveShellSession.class.getName()).log(System.Logger.Level.INFO,
                    "[SHELL] timed out: prompt shape \"{0}\"; sawData {1}; tail shape \"{2}\"",
                    shapeOf(prompt), raw.length() > 0, shapeOf(tail));
            return new Result(Result.Kind.TIMED_OUT, null);
        }
        String text = stripTerminalControl(raw.toString());
        List<String> lines = new ArrayList<>(List.of(text.split("\n", -1)));
        if (!lines.isEmpty() && isEcho(lines.get(0).strip(), normalized)) {
            lines.remove(0);
        }
        if (prompt != null && !lines.isEmpty() && lines.get(lines.size() - 1).strip().equals(prompt)) {
            lines.remove(lines.size() - 1);
        }
        String stdout = String.join("\n", lines).strip();
        if (stdout.isEmpty()) {
            return new Result(Result.Kind.EMPTY, "");
        }
        return new Result(looksLikeCliError(stdout) ? Result.Kind.CLI_ERROR : Result.Kind.OUTPUT, stdout);
    }

    static void recordPromptReply(char[] reply) {
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("ssh", "command", "[credential]");
    }

    /** A pager prompt answered, then the device repaints the line: backspaces, carriage returns and spaces to drop. */
    private static final Pattern ERASE_RUN = Pattern.compile("^[\\x08\\r ]*[\\x08\\r][\\x08\\r ]*");
    private static final int STREAM_CLI_ERROR_WINDOW = 2048;

    /**
     * Runs one command whose answer is too large to hold: output is cut into lines as it arrives and handed to
     * {@code sink} (never accumulated), a pager prompt ending with {@code pagerMarker} is answered with a space and
     * removed, the command echo is dropped, and the command ends when the learned prompt is the last thing on screen.
     * The whole command is bounded by {@code timeoutMs}. When the sink throws, Ctrl-C is sent and the caller must
     * close the shell. Nothing of the answer is logged or recorded in the transcript.
     */
    com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult runStreaming(String command, int timeoutMs,
            String pagerMarker, com.securityexpert.nexus.ui2.jobs.transport.LineSink sink) {
        String normalized = command == null ? "" : command.strip();
        if (normalized.isEmpty() || normalized.contains("\n") || normalized.contains("\r")) {
            return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.NOT_SENT, 0, 0, 0);
        }
        drainReady();
        try {
            out.write((normalized + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("ssh", "command",
                    com.securityexpert.nexus.ui2.worker.transcript.JobTranscript.safeSshCommand(normalized));
        } catch (IOException e) {
            return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.NOT_SENT, 0, 0, 0);
        }
        long started = System.currentTimeMillis();
        long deadline = started + Math.max(1000, timeoutMs);
        StringBuilder pending = new StringBuilder();
        StringBuilder head = new StringBuilder();
        byte[] buf = new byte[8192];
        byte[] carry = new byte[0];
        long lines = 0, bytes = 0;
        int pages = 0;
        boolean echoDone = false, afterPager = false;
        long lastData = started;
        while (true) {
            long now = System.currentTimeMillis();
            if (now >= deadline) {
                interruptQuietly();
                return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.TIMED_OUT, lines, bytes, pages);
            }
            if (Thread.currentThread().isInterrupted()) {
                interruptQuietly();
                return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.SESSION_LOST, lines, bytes, pages);
            }
            boolean got = false;
            try {
                int available = in.available();
                if (available > 0) {
                    int n = in.read(buf, 0, Math.min(buf.length, available));
                    if (n < 0) {
                        return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.SESSION_LOST, lines, bytes, pages);
                    }
                    if (n > 0) {
                        byte[] joined = new byte[carry.length + n];
                        System.arraycopy(carry, 0, joined, 0, carry.length);
                        System.arraycopy(buf, 0, joined, carry.length, n);
                        int keep = incompleteUtf8Tail(joined);
                        pending.append(new String(joined, 0, joined.length - keep, StandardCharsets.UTF_8));
                        carry = java.util.Arrays.copyOfRange(joined, joined.length - keep, joined.length);
                        got = true;
                        lastData = System.currentTimeMillis();
                    }
                } else if (channel != null && !channel.isConnected()) {
                    return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.SESSION_LOST, lines, bytes, pages);
                }
            } catch (IOException e) {
                return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.SESSION_LOST, lines, bytes, pages);
            }
            if (!got) {
                sleepQuietly(System.currentTimeMillis() - lastData < 1000 ? 2 : 40);
                if (pending.length() == 0) continue;
            }
            if (afterPager) {
                var erase = ERASE_RUN.matcher(pending);
                if (erase.find()) pending.delete(0, erase.end());
                if (pending.length() > 0) afterPager = false;
            }
            // Complete lines first.
            int nl;
            while ((nl = pending.indexOf("\n")) >= 0) {
                String raw = pending.substring(0, nl);
                pending.delete(0, nl + 1);
                String line = ANSI_ESCAPE.matcher(raw).replaceAll("");
                if (line.endsWith("\r")) line = line.substring(0, line.length() - 1);
                int cr = line.lastIndexOf('\r');
                if (cr >= 0 && cr < line.length() - 1) line = line.substring(cr + 1);
                if (!echoDone) {
                    echoDone = true;
                    if (isEcho(line.strip(), normalized)) continue;
                }
                try {
                    sink.line(line);
                } catch (IOException | RuntimeException refused) {
                    interruptQuietly();
                    return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.SINK_ABORTED, lines, bytes, pages);
                }
                lines++;
                bytes += line.getBytes(StandardCharsets.UTF_8).length + 1L;
                if (head.length() < STREAM_CLI_ERROR_WINDOW) head.append(line).append('\n');
            }
            // Then what is left of the unfinished line: a pager prompt, or the prompt that ends the command.
            if (pending.length() > 0) {
                String tail = ANSI_ESCAPE.matcher(pending).replaceAll("");
                if (pagerMarker != null && !pagerMarker.isEmpty()) {
                    int at = tail.lastIndexOf(pagerMarker);
                    if (at >= 0 && tail.substring(at + pagerMarker.length()).isBlank()) {
                        pending.setLength(0);
                        String before = tail.substring(0, at);
                        pending.append(before.isBlank() ? "" : before);
                        try {
                            out.write(' ');
                            out.flush();
                        } catch (IOException e) {
                            return streamed(com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.SESSION_LOST, lines, bytes, pages);
                        }
                        pages++;
                        afterPager = true;
                        continue;
                    }
                }
                String last = tail.strip();
                if (matchesPrompt(last)
                        && (echoDone || System.currentTimeMillis() - started >= ECHO_GRACE_MS)) {
                    String all = head.toString();
                    boolean refusal = lines <= 24 && bytes <= STREAM_CLI_ERROR_WINDOW && looksLikeStreamRefusal(all);
                    return streamed(refusal ? com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.CLI_ERROR
                            : com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind.COMPLETED, lines, bytes, pages);
                }
            }
        }
    }

    private static com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult streamed(
            com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind kind, long lines, long bytes, int pages) {
        return new com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult(kind, lines, bytes, pages);
    }

    /** Ctrl-C: the terminal's interrupt character, not a device command. */
    private void interruptQuietly() {
        try {
            out.write(3);
            out.flush();
        } catch (IOException ignored) {
            // the channel is closed by the caller anyway
        }
    }

    /** How many trailing bytes are the unfinished start of a multi-byte UTF-8 character. */
    static int incompleteUtf8Tail(byte[] data) {
        int n = data.length;
        for (int back = 1; back <= Math.min(3, n); back++) {
            int b = data[n - back] & 0xff;
            if ((b & 0xC0) == 0x80) continue;
            int need = b >= 0xF0 ? 4 : b >= 0xE0 ? 3 : b >= 0xC0 ? 2 : 1;
            return need > back ? back : 0;
        }
        return 0;
    }

    /** The command's output, or {@code null} for any non-output ending (the "try the next form" contract). */
    String run(String command, int timeoutMs) {
        Result r = runForResult(command, timeoutMs);
        return r.kind() == Result.Kind.OUTPUT ? r.text() : null;
    }

    /**
     * Why a read that got no new data this poll cannot go on (kept out of the read loop so that method stays small
     * enough for the JIT): a gone channel with nothing left to read, or a stall on a confirmation question.
     * Data already buffered is read first, so only a gone channel with nothing left ends here. A confirmation
     * question is reported, never answered.
     */
    private Result stalledEnding(boolean sawData, long lastData, StringBuilder raw) {
        if (channelGone.getAsBoolean() && !hasReadable()) {
            return new Result(Result.Kind.CHANNEL_CLOSED, null);
        }
        if (sawData && System.currentTimeMillis() - lastData >= PROMPT_STALL_MS
                && CONFIRM_PROMPT.matcher(lastLine(strippedTail(raw)).stripTrailing()).find()) {
            return new Result(Result.Kind.PROMPT_PENDING, null);
        }
        return null;
    }

    private boolean hasReadable() {
        try {
            return in.available() > 0;
        } catch (IOException e) {
            return false;
        }
    }

    private void drainReady() {
        try {
            byte[] buf = new byte[4096];
            while (in.available() > 0) {
                if (in.read(buf) < 0) {
                    break;
                }
            }
        } catch (IOException ignored) {
            // nothing to drain, or the channel is already gone -- the next write/read reports that
        }
    }

    /**
     * The prompt changed on purpose (FortiGate "execute ha manage" to another cluster unit, and "exit" back): drain what
     * is pending, ask the shell to repaint its prompt (an empty line, never a device command) and learn it again.
     */
    boolean relearnPrompt(int quietMs) {
        readUntilQuiet(3000, quietMs);
        try {
            out.write('\n');
            out.flush();
        } catch (IOException e) {
            return false;
        }
        String learned = promptCandidateOf(readUntilQuiet(5000, quietMs));
        if (learned == null) {
            return false;
        }
        prompt = learned;
        return true;
    }

    private String readUntilQuiet(int timeoutMs, int quietMs) {
        StringBuilder chunks = new StringBuilder();
        long deadline = System.currentTimeMillis() + Math.max(1, timeoutMs);
        long lastData = System.currentTimeMillis();
        boolean sawData = false;
        byte[] buf = new byte[4096];
        while (System.currentTimeMillis() < deadline) {
            boolean got = false;
            try {
                while (in.available() > 0) {
                    int n = in.read(buf);
                    if (n < 0) {
                        break;
                    }
                    chunks.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                    got = true;
                    sawData = true;
                }
            } catch (IOException ignored) {
                break;
            }
            if (got) {
                lastData = System.currentTimeMillis();
            } else if (sawData && System.currentTimeMillis() - lastData >= quietMs) {
                break;
            }
            sleepQuietly(40);
        }
        return chunks.toString();
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String stripTerminalControl(String value) {
        String text = ANSI_ESCAPE.matcher(value == null ? "" : value).replaceAll("");
        return text.replace("\r\n", "\n").replace("\r", "\n");
    }

    private static String strippedTail(StringBuilder raw) {
        return stripTerminalControl(raw.substring(Math.max(0, raw.length() - TAIL_CHARS)));
    }

    /** The last plausible prompt line, for read framing only -- never used to decide Clish vs
     * Expert; command success is the only capability evidence, matching the Python original. */
    private static String promptCandidateOf(String value) {
        return promptCandidateOfStripped(stripTerminalControl(value));
    }

    private static String promptCandidateOfStripped(String value) {
        String[] lines = value.split("\n", -1);
        for (int i = lines.length - 1; i >= 0; i--) {
            String line = lines[i].strip();
            if (line.isEmpty() || line.length() > 240) {
                continue;
            }
            char last = line.charAt(line.length() - 1);
            if (last == '>' || last == '#' || last == '$') {
                return singlePrompt(line);
            }
        }
        return null;
    }

    /**
     * A repainted prompt can land twice on one line ("u@fw(active)> u@fw(active)>", PAN-OS after `set cli pager off`,
     * measured 2026-09-27); learning the doubled line made every later command wait for a prompt that never came.
     * When the line is the same prompt repeated, keep one; any other line is returned unchanged.
     */
    /** The echoed command line, bare or behind a prompt ("u@fw(active)> show config running"). */
    private boolean isEcho(String firstLine, String command) {
        if (firstLine.equals(command)) return true;
        if (!firstLine.endsWith(command)) return false;
        String before = firstLine.substring(0, firstLine.length() - command.length()).strip();
        return before.isEmpty() || (prompt != null && before.endsWith(prompt)) || promptCandidateOfStripped(before) != null;
    }

    static String singlePrompt(String line) {
        String[] parts = line.split("(?<=[>#$])\\s+");
        if (parts.length < 2) return line;
        for (String part : parts) {
            if (!part.equals(parts[0])) return line;
        }
        return parts[parts.length - 1];
    }

    /** Counts and a control-aware shape of the raw answer after the command echo; letters a, digits 9, never values. */
    static String rawShape(CharSequence raw, String command, long firstByteMs, long idleMs) {
        String text = raw == null ? "" : raw.toString();
        int echo = command == null || command.isEmpty() ? -1 : text.indexOf(command);
        String after = echo < 0 ? text : text.substring(echo + command.length());
        long esc = after.chars().filter(c -> c == 0x1b).count();
        long cr = after.chars().filter(c -> c == '\r').count();
        long nl = after.chars().filter(c -> c == '\n').count();
        long bs = after.chars().filter(c -> c == '\b').count();
        long otherControl = after.chars().filter(c -> c < 0x20 && c != 0x1b && c != '\r' && c != '\n' && c != '\b' && c != '\t').count();
        StringBuilder shape = new StringBuilder();
        String head = after.substring(0, Math.min(after.length(), 160));
        String tail = after.length() > 160 ? after.substring(Math.max(160, after.length() - 160)) : "";
        for (String part : new String[] {head, tail}) {
            if (part.isEmpty()) continue;
            if (shape.length() > 0) shape.append(" ... ");
            shape.append(controlShape(part));
        }
        return "bytes=" + text.length() + " echoSeen=" + (echo >= 0) + " afterEcho=" + after.length() + " esc=" + esc + " cr=" + cr
                + " nl=" + nl + " bs=" + bs + " otherControl=" + otherControl + " firstByteMs=" + firstByteMs + " idleMs=" + idleMs
                + " shape=\"" + shape + "\"";
    }

    static String controlShape(String value) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            String token;
            if (Character.isLetter(c)) token = "a";
            else if (Character.isDigit(c)) token = "9";
            else if (c == 0x1b) token = "<esc>";
            else if (c == '\r') token = "<cr>";
            else if (c == '\n') token = "<nl>";
            else if (c == '\b') token = "<bs>";
            else if (c == '\t') token = "<tab>";
            else if (c < 0x20) token = "<c" + (int) c + ">";
            else if (c > 0x7e) token = "<u>";
            else token = String.valueOf(c);
            if ((token.equals("a") || token.equals("9")) && out.length() > 0 && out.charAt(out.length() - 1) == token.charAt(0)) continue;
            out.append(token);
        }
        return out.toString();
    }

    static String shapeOf(String value) {
        if (value == null) {
            return "null";
        }
        return value.replaceAll("[A-Za-z]+", "a").replaceAll("[0-9]+", "9").replace("\n", " | ").replace("\r", "<cr>");
    }

    private static final String MORE = "--More--";
    /** The Cisco ASA pager prompt; the device erases it (CR-spaces-CR, or backspaces) when the space arrives. */
    static final String ASA_MORE = "<--- More --->";
    /** A bound on one command's pages (an ASA page is 24 lines: about 2.4 million lines), so a loop cannot run for ever. */
    static final int MAX_PAGES = 100_000;
    private static final Pattern ASA_ERASE = Pattern.compile(
            "\\r {1,40}\\r|\\x08{14} {14}\\x08{14}|(?:\\x08 \\x08){14}");

    /** The pager marker the stripped tail ends with (ignoring trailing blanks), or null. */
    private static String pagerMarkerAtEnd(String current) {
        String t = current.stripTrailing();
        if (t.endsWith(MORE)) {
            return MORE;
        }
        return t.endsWith(ASA_MORE) ? ASA_MORE : null;
    }

    /** The ASA prompt is a whole line of its own: text before it on the line means it is data, not the pager. */
    private static boolean atLineStart(StringBuilder raw, int index) {
        return index == 0 || raw.charAt(index - 1) == '\n' || raw.charAt(index - 1) == '\r';
    }

    /**
     * Removes the erase the ASA sends after the answered prompt, once it has arrived in full. Returns the position still
     * to watch (the erase is incomplete), or -1 (removed, or what followed is not an erase and stays as data).
     */
    private static int resolveErase(StringBuilder raw, int at) {
        if (at >= raw.length()) {
            return at;
        }
        java.util.regex.Matcher m = ASA_ERASE.matcher(raw.substring(at, Math.min(raw.length(), at + 128)));
        if (m.lookingAt()) {
            raw.delete(at, at + m.end());
            return -1;
        }
        return m.hitEnd() ? at : -1;
    }
    static final long ECHO_GRACE_MS = 1500;

    private static String lastLine(String text) {
        String t = text.stripTrailing();
        int nl = t.lastIndexOf('\n');
        return (nl < 0 ? t : t.substring(nl + 1)).strip();
    }

    boolean matchesPrompt(String line) {
        if (prompt == null || line == null || line.isEmpty()) {
            return false;
        }
        String candidate = singlePrompt(line);
        return candidate.equals(prompt) || isPromptVariant(candidate);
    }

    /**
     * The learned prompt with a mode in brackets ("FGT # " -> "FGT (global) # ", "FGT (root) # "): FortiOS shows the
     * context it is in; the host part must be the learned one, so device output is not mistaken for a prompt.
     */
    boolean isPromptVariant(String line) {
        return isPromptVariant(prompt, line);
    }

    static boolean isPromptVariant(String prompt, String line) {
        if (prompt == null || line == null || line.isEmpty()) {
            return false;
        }
        String stem = prompt.replaceAll("\\s*[#>$]\\s*$", "").replaceAll("\\s*\\([^)]*\\)$", "").strip();
        if (stem.length() < 2) {
            return false;
        }
        return line.matches(java.util.regex.Pattern.quote(stem) + "(\\s*\\([^)]*\\))?\\s*[#>$]");
    }

    /** A short whole answer that is a refusal: the shared CLI errors and the Cisco ASA ones ({@code % Invalid input}). */
    private static boolean looksLikeStreamRefusal(String stdout) {
        String lower = stdout.toLowerCase(Locale.ROOT);
        return looksLikeCliError(stdout) || lower.contains("% invalid input") || lower.contains("% incomplete command")
                || lower.contains("% ambiguous command") || lower.contains("command authorization failed");
    }

    private static boolean looksLikeCliError(String stdout) {
        String lower = stdout.toLowerCase(Locale.ROOT);
        for (String pattern : CLI_ERROR_PATTERNS) {
            if (lower.contains(pattern)) {
                return true;
            }
        }
        return false;
    }
}
