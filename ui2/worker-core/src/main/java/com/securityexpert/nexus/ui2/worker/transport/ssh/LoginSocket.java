package com.securityexpert.nexus.ui2.worker.transport.ssh;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

import com.jcraft.jsch.SocketFactory;

/**
 * The one TCP connection of one login. The transport connects it (the pre-connect), then hands it to the library through
 * {@link SocketFactory}; a second connection is refused. While the library uses it, it keeps what tells a connection the
 * other side ended from a refused login: whether the peer ended it, whether the host key had been accepted, and whether
 * the library had sent a credential by then. Nothing that passes through is kept.
 */
final class LoginSocket implements SocketFactory {

    private final Socket socket = new Socket();
    private boolean handedOver;
    private volatile boolean endedByPeer;
    private volatile boolean hostKeyAccepted;
    /** Whether the library is in its {@code password} method, whose packets carry the credential. */
    private volatile boolean sendingPassword;
    private volatile boolean credentialSent;

    void connect(InetSocketAddress address, int timeoutMillis) throws IOException {
        socket.connect(address, timeoutMillis);
    }

    void close() {
        try {
            socket.close();
        } catch (IOException alreadyGone) {
            // nothing is left to release
        }
    }

    void hostKeyAccepted() {
        hostKeyAccepted = true;
    }

    boolean isHostKeyAccepted() {
        return hostKeyAccepted;
    }

    boolean endedByPeer() {
        return endedByPeer;
    }

    void authenticationMethod(String name) {
        sendingPassword = "password".equals(name);
    }

    /**
     * Whether the {@code password} method wrote to a connection the peer had not ended. It is the only method that can
     * send the credential here: the library tries {@code keyboard-interactive} only for the answering login
     * ({@link PasswordQuestionLogin}), which says itself whether it handed the credential over.
     */
    boolean credentialSent() {
        return credentialSent;
    }

    private void written() {
        // What is written after the peer ended the connection (the library's goodbye) reaches nobody.
        if (sendingPassword && !endedByPeer) credentialSent = true;
    }

    private void ended() {
        // A read that fails because this side closed the socket says nothing about the other side.
        if (!socket.isClosed()) endedByPeer = true;
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        if (handedOver || !socket.isConnected()) throw new IOException("one connection per login");
        handedOver = true;
        return socket;
    }

    @Override
    public InputStream getInputStream(Socket connected) throws IOException {
        return new FilterInputStream(connected.getInputStream()) {
            @Override
            public int read() throws IOException {
                try {
                    int value = in.read();
                    if (value < 0) ended();
                    return value;
                } catch (InterruptedIOException timeout) {
                    throw timeout;
                } catch (IOException broken) {
                    ended();
                    throw broken;
                }
            }

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                try {
                    int count = in.read(buffer, offset, length);
                    if (count < 0) ended();
                    return count;
                } catch (InterruptedIOException timeout) {
                    throw timeout;
                } catch (IOException broken) {
                    ended();
                    throw broken;
                }
            }
        };
    }

    @Override
    public OutputStream getOutputStream(Socket connected) throws IOException {
        return new FilterOutputStream(connected.getOutputStream()) {
            @Override
            public void write(int value) throws IOException {
                write(new byte[] {(byte) value}, 0, 1);
            }

            @Override
            public void write(byte[] buffer, int offset, int length) throws IOException {
                written();
                try {
                    out.write(buffer, offset, length);
                } catch (InterruptedIOException timeout) {
                    throw timeout;
                } catch (IOException broken) {
                    ended();
                    throw broken;
                }
            }
        };
    }
}
