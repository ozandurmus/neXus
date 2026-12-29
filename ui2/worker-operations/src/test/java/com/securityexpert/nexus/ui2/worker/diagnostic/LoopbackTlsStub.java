package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

import com.securityexpert.nexus.ui2.testsupport.TestCertificate;

/**
 * A TLS server on the loopback address for the measurement channel tests: it records every request it actually reads (line,
 * headers, body) and its certificate can be changed on the same port. Certificates come from {@link TestCertificate}; nothing secret-shaped is
 * in the source.
 */
final class LoopbackTlsStub implements AutoCloseable {
    record Request(String line, Map<String, String> headers, String body) {
    }

    /** {@code declaredLength} above the body's length: the answer stalls after the bytes it has. */
    record Response(int status, Map<String, String> headers, String body, int declaredLength) {
        static Response json(String body) {
            return new Response(200, Map.of(), body, body.getBytes(StandardCharsets.UTF_8).length);
        }
    }

    final List<Request> requests = new CopyOnWriteArrayList<>();
    /** {@code null}: the connection is closed after the request, without an answer. */
    volatile Function<Request, Response> answer;
    private final ServerSocket server;
    private volatile SSLContext context;

    LoopbackTlsStub(SSLContext certificate, Function<Request, Response> answer) throws IOException {
        this.context = certificate;
        this.answer = answer;
        this.server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread accept = new Thread(this::accept, "loopback-tls-stub");
        accept.setDaemon(true);
        accept.start();
    }

    String host() {
        return InetAddress.getLoopbackAddress().getHostAddress();
    }

    int port() {
        return server.getLocalPort();
    }

    void present(SSLContext certificate) {
        this.context = certificate;
    }

    /** A server context with the self-signed certificate of this number: another number is another certificate. */
    static SSLContext certificate(int number) throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(TestCertificate.of("CN=FW-TANGO-04", null, number).keyManagers(), null, null);
        return context;
    }

    private void accept() {
        while (!server.isClosed()) {
            try {
                Socket plain = server.accept();
                SSLContext current = context;
                Thread connection = new Thread(() -> serve(current, plain), "loopback-tls-connection");
                connection.setDaemon(true);
                connection.start();
            } catch (IOException closed) {
                return;
            }
        }
    }

    private void serve(SSLContext certificate, Socket plain) {
        try (Socket raw = plain;
                SSLSocket socket = (SSLSocket) certificate.getSocketFactory().createSocket(raw, null, true)) {
            socket.setSoTimeout(30_000);
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            while (!head.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n")) {
                int next = in.read();
                if (next < 0) return;
                head.write(next);
            }
            String[] lines = head.toString(StandardCharsets.ISO_8859_1).split("\r\n");
            Map<String, String> headers = new LinkedHashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon > 0) headers.put(lines[i].substring(0, colon).toLowerCase(java.util.Locale.ROOT),
                        lines[i].substring(colon + 1).strip());
            }
            int length = Integer.parseInt(headers.getOrDefault("content-length", "0"));
            Request request = new Request(lines[0], headers, new String(in.readNBytes(length), StandardCharsets.UTF_8));
            requests.add(request);
            Function<Request, Response> script = answer;
            Response response = script == null ? null : script.apply(request);
            if (response == null) return;
            StringBuilder top = new StringBuilder("HTTP/1.1 ").append(response.status()).append(" Stub\r\n")
                    .append("Content-Type: application/json\r\nConnection: close\r\nContent-Length: ")
                    .append(response.declaredLength()).append("\r\n");
            response.headers().forEach((name, value) -> top.append(name).append(": ").append(value).append("\r\n"));
            OutputStream out = socket.getOutputStream();
            out.write(top.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1));
            out.write(response.body().getBytes(StandardCharsets.UTF_8));
            out.flush();
            // A stalled answer: hold the connection until the client gives up.
            if (response.declaredLength() > response.body().getBytes(StandardCharsets.UTF_8).length) in.read();
        } catch (IOException refusedOrGone) {
            // A refused handshake records nothing: that is what the tests look at.
        }
    }

    @Override public void close() throws IOException {
        server.close();
    }
}
