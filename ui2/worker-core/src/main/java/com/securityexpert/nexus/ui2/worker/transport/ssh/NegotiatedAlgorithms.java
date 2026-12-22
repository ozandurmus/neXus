package com.securityexpert.nexus.ui2.worker.transport.ssh;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.jcraft.jsch.Logger;
import com.jcraft.jsch.Session;

/**
 * The server-to-client cipher and MAC names one SSH session agreed on. JSch has no accessor for them; it only states
 * them in its own key-exchange log line, so this is that session's logger and keeps the two names and nothing else --
 * every other message is dropped. The {@code @openssh.com} suffix is left off so a name is never read as an address.
 */
final class NegotiatedAlgorithms implements Logger {

    private static final Pattern SERVER_TO_CLIENT = Pattern.compile(
            "kex: server->client cipher: (\\S+) MAC: (\\S+) compression: \\S+");
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9._-]{1,40}");

    private volatile String cipher = "unknown";
    private volatile String mac = "unknown";

    /** The names kept by the logger installed on {@code session}; "unknown" when none was installed. */
    static NegotiatedAlgorithms of(Session session) {
        return session != null && session.getLogger() instanceof NegotiatedAlgorithms kept
                ? kept : new NegotiatedAlgorithms();
    }

    String cipher() {
        return cipher;
    }

    String mac() {
        return mac;
    }

    @Override
    public boolean isEnabled(int level) {
        return level == Logger.INFO;
    }

    @Override
    public void log(int level, String message) {
        Matcher line = message == null ? null : SERVER_TO_CLIENT.matcher(message);
        if (line != null && line.matches()) {
            cipher = name(line.group(1));
            mac = name(line.group(2));
        }
    }

    /** An AEAD cipher carries its own integrity: JSch writes its MAC as {@code <implicit>}. */
    private static String name(String value) {
        String plain = value.equals("<implicit>") ? "implicit" : value.replace("@openssh.com", "");
        return NAME.matcher(plain).matches() ? plain : "unknown";
    }
}
