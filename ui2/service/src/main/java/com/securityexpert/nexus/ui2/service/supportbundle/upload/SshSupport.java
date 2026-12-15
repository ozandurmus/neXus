package com.securityexpert.nexus.ui2.service.supportbundle.upload;

import java.io.IOException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import com.jcraft.jsch.HostKey;
import com.jcraft.jsch.HostKeyRepository;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UserInfo;

/**
 * The JSch session shared by SFTP and SCP: password login. The server's host key is compared with the recorded one during
 * the key exchange, BEFORE the password is sent (Mythos M-06, PO 2026-12-15): a first sight is accepted and recorded (PO rule
 * of 2026-11-15), a key that differs from the recorded one refuses the upload before any credential leaves.
 */
final class SshSupport {
    private SshSupport() {}

    static final class Opened {
        final Session session; final String fingerprint; final boolean changed;
        Opened(Session session, String fingerprint, boolean changed) { this.session = session; this.fingerprint = fingerprint; this.changed = changed; }
    }

    static Opened open(UploadTarget target, char[] password, HostKeyLog hostKeys) throws UploadException {
        byte[] secret = utf8(password);
        Session session = null;
        HostKeyGate gate = null;
        try {
            session = new JSch().getSession(target.user(), target.host(), target.port());
            session.setPassword(secret);
            // The repository answers during the key exchange, so a changed key stops the connection before password
            // authentication. "yes" makes JSch act on that answer; a first sight is answered OK by the gate itself.
            gate = new HostKeyGate(target, hostKeys);
            session.setHostKeyRepository(gate);
            session.setConfig("StrictHostKeyChecking", "yes");
            session.setConfig("PreferredAuthentications", "password,keyboard-interactive");
            session.setTimeout((int) UploadTarget.STALL_TIMEOUT.toMillis());
            session.setServerAliveInterval(15_000);
            session.connect((int) UploadTarget.CONNECT_TIMEOUT.toMillis());
            HostKey key = session.getHostKey();
            String fp = fingerprint(key);
            boolean changed = fp != null && hostKeys.record(target.host(), target.port(), key.getType(), fp);
            return new Opened(session, fp, changed);
        } catch (JSchException e) {
            if (session != null) session.disconnect();
            if (gate != null && gate.unverifiable) {
                throw new UploadException("HOST_KEY_UNVERIFIED", "The recorded host key of " + target.host() + ":" + target.port()
                        + " could not be read, so no password was sent. Try again shortly.", true);
            }
            if (gate != null && gate.changed) {
                throw new UploadException("HOST_KEY_CHANGED", "The host key presented by " + target.host() + ":" + target.port()
                        + " differs from the one recorded for it. The upload was refused before any password was sent;"
                        + " confirm with the owner of the destination that its key changed on purpose.", false);
            }
            throw classify(e, target);
        } finally {
            java.util.Arrays.fill(secret, (byte) 0);
        }
    }

    static String fingerprint(HostKey key) {
        if (key == null) return null;
        try {
            return fingerprint(Base64.getDecoder().decode(key.getKey()));
        } catch (Exception e) {
            return null;
        }
    }

    static String fingerprint(byte[] blob) {
        try {
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(blob));
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The host key check JSch runs after the key exchange and before any authentication. It never stores anything: a first
     * sight is answered OK (and recorded after the connection), a key that differs from the recorded one is answered CHANGED,
     * which makes JSch end the connection. A comparison that cannot be made also ends it: unverified is not accepted.
     */
    private static final class HostKeyGate implements HostKeyRepository {
        private final UploadTarget target;
        private final HostKeyLog hostKeys;
        volatile boolean changed;
        volatile boolean unverifiable;

        HostKeyGate(UploadTarget target, HostKeyLog hostKeys) { this.target = target; this.hostKeys = hostKeys; }

        @Override public int check(String host, byte[] key) {
            String fp = key == null ? null : fingerprint(key);
            if (fp == null) { unverifiable = true; return CHANGED; }
            try {
                if (hostKeys.changedSinceRecorded(target.host(), target.port(), fp)) { changed = true; return CHANGED; }
            } catch (RuntimeException e) {
                unverifiable = true;
                return CHANGED;
            }
            return OK;
        }
        @Override public void add(HostKey hostkey, UserInfo ui) { }
        @Override public void remove(String host, String type) { }
        @Override public void remove(String host, String type, byte[] key) { }
        @Override public String getKnownHostsRepositoryID() { return "overwatch-upload-host-keys"; }
        @Override public HostKey[] getHostKey() { return new HostKey[0]; }
        @Override public HostKey[] getHostKey(String host, String type) { return new HostKey[0]; }
    }

    /** A connection failure says plainly where it stopped; the egress hint is deliberate, the firewall opening is the likely cause. */
    static UploadException classify(Throwable e, UploadTarget target) {
        String where = target.host() + ":" + target.port();
        String hint = " The bank firewall may need an opening for this destination from the Overwatch host.";
        Throwable cause = e.getCause() == null ? e : e.getCause();
        String message = String.valueOf(e.getMessage()).toLowerCase(java.util.Locale.ROOT);
        if (message.contains("auth fail") || message.contains("auth cancel") || message.contains("userauth")) {
            return new UploadException("AUTH_FAILED", "The destination " + where + " refused the credential.", false);
        }
        if (cause instanceof UnknownHostException) {
            return new UploadException("HOST_NOT_FOUND", "The name " + target.host() + " does not resolve from the Overwatch host.", true);
        }
        if (cause instanceof ConnectException || cause instanceof NoRouteToHostException) {
            return new UploadException("CONNECTION_FAILED", "Could not reach " + where + " (" + cause.getClass().getSimpleName() + ")." + hint, true);
        }
        if (cause instanceof SocketTimeoutException || message.contains("timeout") || message.contains("timed out")) {
            return new UploadException("CONNECTION_TIMEOUT", "No answer from " + where + " in time." + hint, true);
        }
        return new UploadException("CONNECTION_FAILED", "The SSH connection to " + where + " failed (" + cause.getClass().getSimpleName() + ")." + hint, true);
    }

    static byte[] utf8(char[] chars) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] out = new byte[buffer.remaining()];
        buffer.get(out);
        if (buffer.hasArray()) java.util.Arrays.fill(buffer.array(), (byte) 0);
        return out;
    }

    static UploadException writeFailed(IOException e) {
        return new UploadException("WRITE_FAILED", "The destination stopped accepting data (" + e.getClass().getSimpleName() + ").", false);
    }
}
