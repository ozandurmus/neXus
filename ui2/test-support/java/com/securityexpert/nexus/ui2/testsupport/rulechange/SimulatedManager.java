package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLSocket;

/**
 * The part both simulators share: a real HTTPS server on the loopback address, the record of requests, ordered faults and
 * hooks by request number (1 is the first request the simulator reads), jobs that end after later requests, and the list of
 * violations. A request outside section 7 of the contract is a violation, and {@link #close()} fails the test for it unless
 * the test took the violations itself ({@link #takeViolations()}).
 *
 * <p>The state lives here and not in the connection: a client that dies and comes back finds it unchanged. Every answer
 * closes its connection, so each request makes its own handshake and a changed certificate is seen at once. After
 * {@link #keepConnections()} a connection stays open for further requests until the client ends it, a request gets no
 * answer, or the certificate changes: an answer after that change closes it.</p>
 */
public abstract class SimulatedManager implements AutoCloseable {

    /**
     * One request as it arrived. {@code kind} is {@code null} for a violation; {@code account} is {@code null} when the request
     * named none. {@code params} holds the form fields (Panorama) or the JSON body's fields (Check Point).
     */
    public record Request(int number, RuleChangeRequestKind kind, String account, String path, Map<String, String> headers,
            String body, Map<String, Object> params) {
    }

    record Http(String method, String path, Map<String, String> headers, String body) {
    }

    record Answer(int status, String contentType, String body) {
    }

    /** Thrown by a simulator for a request that is not one of section 7. */
    static final class Violation extends RuntimeException {
        Violation(String message) {
            super(message);
        }
    }

    private final ServerSocket server;
    private final Set<Socket> open = ConcurrentHashMap.newKeySet();
    private final Set<Thread> serving = ConcurrentHashMap.newKeySet();
    private final List<Request> requests = new ArrayList<>();
    private final List<String> violations = new ArrayList<>();
    private final Map<Integer, SimFault> faultsByNumber = new LinkedHashMap<>();
    private final Map<String, SimFault> faultsByKind = new LinkedHashMap<>();
    private final Map<RuleChangeRequestKind, Integer> seen = new LinkedHashMap<>();
    private final Map<Integer, List<Runnable>> before = new LinkedHashMap<>();
    private final Map<Integer, List<Runnable>> after = new LinkedHashMap<>();
    private final Map<String, List<Runnable>> beforeKind = new LinkedHashMap<>();
    /** A new simulator shows certificate 0; each change takes the next number, so it is never one shown here before. */
    private int certificateNumber;
    private volatile SimCertificate certificate = SimCertificate.of(0);
    private volatile boolean keepConnections;
    private final AtomicInteger accepted = new AtomicInteger();
    private int counter;
    private int jobLength = 1;

    SimulatedManager() {
        try {
            server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        } catch (IOException e) {
            throw new IllegalStateException("simulator could not listen", e);
        }
        Thread accept = new Thread(this::accept, "rule-change-simulator");
        accept.setDaemon(true);
        accept.start();
    }

    public URI uri() {
        return URI.create("https://127.0.0.1:" + server.getLocalPort());
    }

    public String host() {
        return "127.0.0.1";
    }

    public int port() {
        return server.getLocalPort();
    }

    public SimCertificate certificate() {
        return certificate;
    }

    /** From the next handshake on, another certificate is shown on the same port. */
    public synchronized void presentOtherCertificate() {
        certificate = SimCertificate.of(++certificateNumber);
    }

    /** As a real manager: a connection serves further requests. */
    public void keepConnections() {
        keepConnections = true;
    }

    /** How many connections were opened to this simulator, from its start. */
    public int connectionsOpened() {
        return accepted.get();
    }

    /** How many connections are open now; one the client closed leaves this shortly after. */
    public int connectionsOpen() {
        return open.size();
    }

    public synchronized void fault(int requestNumber, SimFault fault) {
        faultsByNumber.put(requestNumber, fault);
    }

    /** The fault of the {@code occurrence}-th request (from 1) of this kind, counted from the simulator's start. */
    public synchronized void fault(RuleChangeRequestKind kind, int occurrence, SimFault fault) {
        faultsByKind.put(kind + "#" + occurrence, fault);
    }

    /** Ordered faults no request has met yet; a test that ordered one normally asserts this is empty. */
    public synchronized List<String> unfiredFaults() {
        List<String> left = new ArrayList<>();
        faultsByNumber.keySet().forEach(number -> left.add("#" + number));
        left.addAll(faultsByKind.keySet());
        return left;
    }

    /** Runs when request {@code requestNumber} has arrived, before it is carried out (a foreign lock or edit). */
    public synchronized void beforeRequest(int requestNumber, Runnable action) {
        before.computeIfAbsent(requestNumber, key -> new ArrayList<>()).add(action);
    }

    /** Runs when the {@code occurrence}-th request (from 1) of this kind has arrived, before it is carried out. */
    public synchronized void beforeRequest(RuleChangeRequestKind kind, int occurrence, Runnable action) {
        beforeKind.computeIfAbsent(kind + "#" + occurrence, key -> new ArrayList<>()).add(action);
    }

    /** Runs when request {@code requestNumber} is carried out, before its answer leaves. */
    public synchronized void afterRequest(int requestNumber, Runnable action) {
        after.computeIfAbsent(requestNumber, key -> new ArrayList<>()).add(action);
    }

    /**
     * How many later requests (of any kind) a commit or publish stays unfinished for. 1, the default: the first poll sees it
     * running, the second sees its end. 0: the first later request finds it ended.
     */
    public synchronized void jobLength(int laterRequests) {
        jobLength = laterRequests;
    }

    synchronized int jobLength() {
        return jobLength;
    }

    public synchronized List<Request> requests() {
        return List.copyOf(requests);
    }

    public synchronized List<RuleChangeRequestKind> kinds() {
        return requests.stream().map(Request::kind).toList();
    }

    public synchronized List<String> violations() {
        return List.copyOf(violations);
    }

    /** For the tests of the simulator itself and of a client's refusal: returns the violations and forgets them. */
    public synchronized List<String> takeViolations() {
        List<String> taken = List.copyOf(violations);
        violations.clear();
        return taken;
    }

    /** Contract section 7: {@code null} never; a request that fits none throws {@link Violation}. */
    abstract RuleChangeRequestKind classify(Http http, Map<String, Object> params);

    abstract Map<String, Object> parameters(Http http);

    abstract String accountOf(Http http, Map<String, Object> params);

    /** Carries the request out. {@code jobFault} is the job fault ordered for it, or {@code null}. */
    abstract Answer handle(RuleChangeRequestKind kind, Http http, Map<String, Object> params, SimFault jobFault);

    abstract Answer refusal(SimFault fault);

    abstract Answer httpFailure(int status);

    abstract Answer violationAnswer();

    /** Called once before each request is carried out: jobs and tasks move on. */
    abstract void tick();

    @Override
    public void close() {
        try {
            server.close();
        } catch (IOException ignored) {
            // closing a test server
        }
        serving.forEach(Thread::interrupt);
        open.forEach(SimulatedManager::quietly);
        List<String> left = violations();
        if (!left.isEmpty()) {
            throw new AssertionError("requests outside the contract reached the simulator: " + left);
        }
    }

    private static void quietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // closing a test connection
        }
    }

    private void accept() {
        while (!server.isClosed()) {
            try {
                Socket plain = server.accept();
                accepted.incrementAndGet();
                open.add(plain);
                Thread connection = new Thread(() -> serve(plain), "rule-change-simulator-connection");
                connection.setDaemon(true);
                serving.add(connection);
                connection.start();
            } catch (IOException closed) {
                return;
            }
        }
    }

    private void serve(Socket plain) {
        SimCertificate shown = certificate;
        try (Socket raw = plain;
                SSLSocket socket = (SSLSocket) shown.serverContext().getSocketFactory().createSocket(raw, null, true)) {
            socket.setSoTimeout(30_000);
            // No answer waits for the client's delayed acknowledgement of an earlier packet (some 40 ms a request).
            raw.setTcpNoDelay(true);
            // Buffered for the whole connection: the header block is read byte by byte.
            InputStream in = new BufferedInputStream(socket.getInputStream());
            boolean kept;
            do {
                Http http = read(in);
                if (http == null) {
                    return;
                }
                Outcome outcome = carryOut(http);
                if (outcome.delayMillis() > 0) {
                    Thread.sleep(outcome.delayMillis());
                }
                Answer answer = outcome.answer();
                if (answer == null) {
                    return;
                }
                kept = keepConnections && shown == certificate;
                byte[] body = answer.body().getBytes(StandardCharsets.UTF_8);
                String top = "HTTP/1.1 " + answer.status() + " Simulated\r\nContent-Type: " + answer.contentType()
                        + "\r\nConnection: " + (kept ? "keep-alive" : "close") + "\r\nContent-Length: " + body.length
                        + "\r\n\r\n";
                // Header and body in one write, so a short answer leaves as one TLS record.
                ByteArrayOutputStream whole = new ByteArrayOutputStream();
                whole.writeBytes(top.getBytes(StandardCharsets.ISO_8859_1));
                whole.writeBytes(body);
                OutputStream out = socket.getOutputStream();
                out.write(whole.toByteArray());
                out.flush();
            } while (kept);
        } catch (IOException refusedOrGone) {
            // A refused handshake records nothing: that is what certificate tests look at.
        } catch (InterruptedException closing) {
            Thread.currentThread().interrupt();
        } finally {
            open.remove(plain);
            serving.remove(Thread.currentThread());
        }
    }

    private record Outcome(Answer answer, long delayMillis) {
    }

    private synchronized Outcome carryOut(Http http) {
        int number = ++counter;
        run(before.remove(number));
        tick();
        Map<String, Object> params = Map.of();
        RuleChangeRequestKind kind;
        try {
            params = parameters(http);
            kind = classify(http, params);
        } catch (RuntimeException outside) {
            requests.add(new Request(number, null, null, http.path(), http.headers(), http.body(), params));
            violations.add("#" + number + " " + http.method() + " " + http.path() + ": " + outside.getMessage());
            return new Outcome(violationAnswer(), 0);
        }
        requests.add(new Request(number, kind, accountOf(http, params), http.path(), http.headers(), http.body(), params));
        int occurrence = seen.merge(kind, 1, Integer::sum);
        run(beforeKind.remove(kind + "#" + occurrence));
        SimFault fault = faultsByNumber.remove(number);
        SimFault byKind = faultsByKind.remove(kind + "#" + occurrence);
        if (fault == null) {
            fault = byKind;
        }
        SimFault.Type type = fault == null ? null : fault.type();
        if (type == SimFault.Type.ANSWER_LOST_BEFORE) {
            return new Outcome(null, 0);
        }
        if (type == SimFault.Type.HTTP_ERROR_BEFORE) {
            return new Outcome(httpFailure(fault.httpStatus()), 0);
        }
        if (type == SimFault.Type.ERROR_CODE) {
            return new Outcome(refusal(fault), 0);
        }
        Answer answer;
        if (type == SimFault.Type.BROKEN_BODY_BEFORE) {
            return new Outcome(broken(new Answer(200, "application/octet-stream", "{<broken answer of the simulator")), 0);
        }
        if (fault != null && fault.concernsJob() && kind != RuleChangeRequestKind.PAN_COMMIT
                && kind != RuleChangeRequestKind.PAN_COMMIT_ALL
                && kind != RuleChangeRequestKind.PAN_VALIDATE && kind != RuleChangeRequestKind.CP_PUBLISH) {
            violations.add("#" + number + " " + kind + ": a job fault was ordered for a request that starts no job");
        }
        try {
            answer = handle(kind, http, params, fault != null && fault.concernsJob() ? fault : null);
        } catch (RuntimeException outside) {
            violations.add("#" + number + " " + kind + ": " + outside.getMessage());
            return new Outcome(violationAnswer(), 0);
        }
        run(after.remove(number));
        if (type == SimFault.Type.ANSWER_LOST_AFTER) {
            return new Outcome(null, 0);
        }
        if (type == SimFault.Type.HTTP_ERROR_AFTER) {
            return new Outcome(httpFailure(fault.httpStatus()), 0);
        }
        if (type == SimFault.Type.BROKEN_BODY_AFTER) {
            return new Outcome(broken(answer), 0);
        }
        return new Outcome(answer, type == SimFault.Type.SLOW ? fault.delay().toMillis() : 0);
    }

    private static Answer broken(Answer answer) {
        return new Answer(200, answer.contentType(), answer.body().substring(0, answer.body().length() / 2));
    }

    private void run(List<Runnable> actions) {
        if (actions == null) {
            return;
        }
        try {
            actions.forEach(Runnable::run);
        } catch (RuntimeException broken) {
            violations.add("a hook of the test failed: " + broken);
        }
    }

    private static Http read(InputStream in) throws IOException {
        String head = headerBlock(in);
        if (head == null) {
            return null;
        }
        String[] lines = head.split("\r\n");
        String[] first = lines[0].split(" ");
        Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                headers.put(lines[i].substring(0, colon).toLowerCase(Locale.ROOT), lines[i].substring(colon + 1).strip());
            }
        }
        byte[] body;
        if ("chunked".equalsIgnoreCase(headers.get("transfer-encoding"))) {
            body = chunked(in);
        } else {
            body = in.readNBytes(Integer.parseInt(headers.getOrDefault("content-length", "0")));
        }
        return new Http(first[0], first.length > 1 ? first[1] : "", headers, new String(body, StandardCharsets.UTF_8));
    }

    private static String headerBlock(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        while (matched < 4) {
            int next = in.read();
            if (next < 0) {
                return null;
            }
            head.write(next);
            matched = next == "\r\n\r\n".charAt(matched) ? matched + 1 : next == '\r' ? 1 : 0;
        }
        return head.toString(StandardCharsets.ISO_8859_1);
    }

    private static byte[] chunked(InputStream in) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        while (true) {
            StringBuilder size = new StringBuilder();
            for (int next = in.read(); next >= 0 && next != '\n'; next = in.read()) {
                size.append((char) next);
            }
            int length = Integer.parseInt(size.toString().strip(), 16);
            body.write(in.readNBytes(length));
            in.readNBytes(2);
            if (length == 0) {
                return body.toByteArray();
            }
        }
    }
}
