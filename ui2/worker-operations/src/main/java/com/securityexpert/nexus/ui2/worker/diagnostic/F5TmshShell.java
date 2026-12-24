package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ShellChannel;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;

/**
 * One tmsh login shell of a BIG-IP on an already open, trusted SSH session, for the SSH measurement (PO 2026-12-24). It sends
 * a command line as given, once, and reads until the learned prompt is back. No setting of the device is changed: a
 * {@code --More--} or {@code ---(less N%)---} pager prompt is answered with a space, the pager's {@code (END)} with
 * {@code q}, and the question {@code Display all N items? (y/n)} with {@code y}. The answer is held in memory only; nothing
 * of it is logged or recorded here.
 */
final class F5TmshShell implements AutoCloseable {

    /** The waits of one shell; the test uses short ones. */
    record Waits(Duration firstPrompt, Duration bannerQuiet, Duration repaintQuiet, Duration echoGrace) {
        static final Waits DEVICE = new Waits(Duration.ofSeconds(30), Duration.ofMillis(1500), Duration.ofMillis(750),
                Duration.ofMillis(1500));
    }

    enum Kind {
        /** The prompt came back. */
        COMPLETED,
        /** The deadline passed; the shell is in an unknown state and must be closed. */
        TIMED_OUT,
        /** The channel closed, or failed, before the prompt came back. */
        SESSION_LOST,
        /** The answer passed the held bound; the shell must be closed. */
        OVER_LIMIT,
        /** The command was never sent. */
        NOT_SENT
    }

    /** One answer; {@code text} is memory only and discarded by the caller after the projection. */
    record Answer(Kind kind, String text, long bytes, long lines, int pages) {
        @Override public String toString() {
            return "Answer[" + kind + ", bytes=" + bytes + ", lines=" + lines + "]";
        }
    }

    /** Why no usable shell was opened: {@code notTmsh} = the login cannot run tmsh; otherwise the session was lost. */
    static final class Unavailable extends Exception {
        private static final long serialVersionUID = 1L;
        final boolean notTmsh;

        Unavailable(boolean notTmsh) {
            super(notTmsh ? "TMSH_NOT_AVAILABLE" : "SESSION_LOST", null, false, false);
            this.notTmsh = notTmsh;
        }
    }

    private static final int MAX_PAGES = 100_000;
    private static final Pattern ANSI = Pattern.compile("\\u001b(?:\\[[0-?]*[ -/]*[@-~]|[()][A-Za-z0-9]|[=>78@-Z\\\\-_])");
    private static final Pattern MORE = Pattern.compile("(--More--|---\\(less [0-9]{1,3}%\\)---)$");
    private static final String END = "(END)";
    private static final Pattern QUESTION = Pattern.compile("(?i)display all .{0,40}items\\?\\s*\\(y/n\\)$");
    /** What a login shell without tmsh says when it cannot give a terminal at all. */
    private static final Pattern NO_TERMINAL = Pattern.compile(
            "(?i)account is currently not available|terminal access|not allowed to (?:log ?in|access)");
    private static final Pattern FOREIGN_SHELL = Pattern.compile(
            "(?im)^\\S{0,40}sh: .{0,60}\\b(?:show|list): (?:command )?not found|\\b(?:show|list): command not found");

    private final ShellChannel channel;
    private final String prompt;
    private final Waits waits;

    private F5TmshShell(ShellChannel channel, String prompt, Waits waits) {
        this.channel = channel;
        this.prompt = prompt;
        this.waits = waits;
    }

    /** True when the answer is a Unix shell saying it does not know {@code show} or {@code list}: the login is not tmsh. */
    static boolean foreignShell(String text) {
        return text != null && (FOREIGN_SHELL.matcher(text).find() || NO_TERMINAL.matcher(text).find());
    }

    /** Opens one shell and learns its prompt from a repaint (an empty line, never a command). */
    static F5TmshShell open(DeviceTransport ssh, TransportSession session, Waits waits) throws Unavailable {
        ShellChannel channel;
        try {
            channel = ssh.openShell(session, waits.firstPrompt());
        } catch (IllegalStateException refused) {
            // Logged in, but the device gives this account no shell.
            if ("SHELL_OPEN_FAILED".equals(refused.getMessage())) throw new Unavailable(true);
            throw refused;
        }
        boolean opened = false;
        try {
            Painted banner = readQuiet(channel, waits.firstPrompt(), waits.bannerQuiet());
            if (NO_TERMINAL.matcher(banner.text()).find()) throw new Unavailable(true);
            if (banner.closed()) throw new Unavailable(false);
            channel.sendLine("");
            // tmsh can take a moment to start: read on until a prompt is the last line, or nothing more comes.
            StringBuilder screen = new StringBuilder(banner.text());
            long until = System.nanoTime() + waits.firstPrompt().toNanos();
            String prompt = null;
            boolean more = true;
            while (more && System.nanoTime() < until) {
                Painted repaint = readQuiet(channel, Duration.ofNanos(until - System.nanoTime()), waits.repaintQuiet());
                screen.append(repaint.text());
                if (repaint.closed()) throw new Unavailable(NO_TERMINAL.matcher(screen).find());
                more = !repaint.text().isEmpty();
                prompt = promptOf(screen.toString());
                if (prompt != null) break;
            }
            if (prompt == null) throw new Unavailable(true);
            opened = true;
            return new F5TmshShell(channel, prompt, waits);
        } catch (IOException lost) {
            throw new Unavailable(false);
        } finally {
            if (!opened) channel.close();
        }
    }

    /** Sends {@code command} once and reads its answer until the prompt, the timeout or the bound. */
    Answer run(String command, Duration timeout, int capChars) {
        byte[] buffer = new byte[8192];
        try {
            while (channel.read(buffer, Duration.ZERO) > 0) {
                // whatever was still on screen belongs to the previous command
            }
            channel.sendLine(command);
        } catch (IOException notSent) {
            return new Answer(Kind.NOT_SENT, "", 0, 0, 0);
        }
        long started = System.nanoTime();
        long deadline = started + timeout.toNanos();
        StringBuilder text = new StringBuilder();
        StringBuilder pending = new StringBuilder();
        long bytes = 0;
        long lines = 0;
        int pages = 0;
        boolean echoSeen = false;
        boolean first = true;
        boolean asked = false;
        boolean justAnswered = false;
        while (true) {
            long now = System.nanoTime();
            if (now >= deadline) return new Answer(Kind.TIMED_OUT, text.toString(), bytes, lines, pages);
            try {
                int read = channel.read(buffer, Duration.ofNanos(Math.min(deadline - now, 100_000_000L)));
                if (read < 0) return new Answer(Kind.SESSION_LOST, text.append(clean(pending)).toString(), bytes, lines, pages);
                if (read > 0) {
                    // One byte, one char: nothing is split across reads, and every name this measurement reads is ASCII.
                    pending.append(new String(buffer, 0, read, StandardCharsets.ISO_8859_1));
                    bytes += read;
                }
                int end;
                int from = 0;
                while ((end = pending.indexOf("\n", from)) >= 0) {
                    String line = clean(pending.substring(from, end));
                    from = end + 1;
                    if (first) {
                        first = false;
                        if (line.strip().endsWith(command)) {
                            echoSeen = true;
                            continue;
                        }
                    }
                    if (justAnswered && (line.isBlank() || line.strip().equals("y"))) continue;
                    justAnswered = false;
                    if (text.length() + line.length() + 1 > capChars) return overLimit(bytes, lines, pages);
                    text.append(line).append('\n');
                    lines++;
                }
                pending.delete(0, from);
                if (pending.length() > capChars) return overLimit(bytes, lines, pages);
                if (pending.length() == 0) continue;
                String tail = clean(pending).strip();
                var more = MORE.matcher(tail);
                if (more.find() || tail.equals(END)) {
                    if (++pages > MAX_PAGES) return overLimit(bytes, lines, pages);
                    channel.sendKeys(tail.equals(END) ? "q" : " ");
                    pending.setLength(0);
                } else if (!asked && QUESTION.matcher(tail).find()) {
                    channel.sendKeys("y");
                    asked = true;
                    justAnswered = true;
                    pending.setLength(0);
                } else if (tail.equals(prompt)
                        && (echoSeen || System.nanoTime() - started >= waits.echoGrace().toNanos())) {
                    return new Answer(Kind.COMPLETED, text.toString(), bytes, lines, pages);
                }
            } catch (IOException lost) {
                return new Answer(Kind.SESSION_LOST, text.toString(), bytes, lines, pages);
            }
        }
    }

    private Answer overLimit(long bytes, long lines, int pages) {
        try {
            channel.interrupt();
        } catch (IOException ignored) {
            // the caller closes the shell
        }
        return new Answer(Kind.OVER_LIMIT, "", bytes, lines, pages);
    }

    @Override
    public void close() {
        channel.close();
    }

    /** Terminal sequences, the overwritten part of a repainted line and control characters removed. */
    static String clean(CharSequence raw) {
        String line = ANSI.matcher(raw).replaceAll("");
        int end = line.length();
        while (end > 0 && line.charAt(end - 1) == '\r') end--;
        line = line.substring(line.lastIndexOf('\r', end - 1) + 1, end);
        StringBuilder out = new StringBuilder(line.length());
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\b') {
                if (out.length() > 0) out.setLength(out.length() - 1);
            } else if (c >= 0x20 && c != 0x7f || c == '\t') {
                out.append(c);
            }
        }
        return out.toString();
    }

    private record Painted(String text, boolean closed) {}

    /** Everything until the screen is quiet after some data, or the wait ends. */
    private static Painted readQuiet(ShellChannel channel, Duration wait, Duration quiet) throws IOException {
        byte[] buffer = new byte[4096];
        StringBuilder text = new StringBuilder();
        long deadline = System.nanoTime() + wait.toNanos();
        while (System.nanoTime() < deadline && text.length() < 64 * 1024) {
            int read = channel.read(buffer, text.length() == 0 ? Duration.ofNanos(deadline - System.nanoTime()) : quiet);
            if (read < 0) return new Painted(text.toString(), true);
            if (read == 0) break;
            text.append(new String(buffer, 0, read, StandardCharsets.ISO_8859_1));
        }
        return new Painted(text.toString(), false);
    }

    /** The last non-blank line when it ends like a prompt. */
    private static String promptOf(String painted) {
        String[] lines = painted.split("\n", -1);
        for (int i = lines.length - 1; i >= 0; i--) {
            String line = clean(lines[i]).strip();
            if (line.isEmpty()) continue;
            char last = line.charAt(line.length() - 1);
            return line.length() <= 240 && (last == '#' || last == '>' || last == '$') ? line : null;
        }
        return null;
    }
}
