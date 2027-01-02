package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.stream.Collectors;

import javax.net.ssl.SSLHandshakeException;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Certificate;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRefusal;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.worker.rulechange.ManagerCertificateTrust;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;

/**
 * The closed Check Point client of rule changes: the requests C1-C7 of {@code RULE_CHANGE_JOBS_CONTRACT} section 7 and
 * W1-W10 of {@code RULE_CHANGE_JOBS_CONTRACT_V2} section 3, and nothing else. No request carries {@code ignore-warnings},
 * {@code ignore-errors} or {@code set-if-exists}; there is no install. One instance serves one domain of one manager.
 *
 * <p>Every request passes {@link RuleChangeRequestGate} and goes out on a connection that completes only against the
 * accepted certificate (section 8). No redirect is followed. Nothing is sent twice; the one exception is the sign-in answered
 * "too many logins", repeated after 15, 30 and 60 seconds. Nothing is logged.</p>
 *
 * <p>The requests of one instance share one HTTP/1.1 connection. Before each request on a kept connection the stored
 * acceptance of the certificate its handshake showed is asked again. The connection is dropped after any failure, after
 * {@link #IDLE_LIMIT} without a request, and by {@link #close()}; the next request opens a new one.</p>
 *
 * <p>After a publish was sent, the reads that follow it to its end (task, new read-only sign-in, rules, sign-out) no longer
 * ask the switches; every change still does.</p>
 */
public final class CpRuleChangeClient implements AutoCloseable {

    static final List<Duration> SIGN_IN_WAITS =
            List.of(Duration.ofSeconds(15), Duration.ofSeconds(30), Duration.ofSeconds(60));
    static final int PAGE_SIZE = 500;
    private static final int MAX_ANSWER_BYTES = 32 * 1024 * 1024;
    /** A connection idle for longer is not used again: the manager may be closing it while the next request leaves. */
    static final Duration IDLE_LIMIT = Duration.ofSeconds(2);
    /** How long the end of a dropped connection's threads is waited for. */
    private static final Duration CLOSE_WAIT = Duration.ofSeconds(5);

    /** Section 7: sign-in 60 s, read 120 s, change 60 s. */
    record Timeouts(Duration signIn, Duration read, Duration change) {
        static final Timeouts CONTRACT =
                new Timeouts(Duration.ofSeconds(60), Duration.ofSeconds(120), Duration.ofSeconds(60));
    }

    interface Pause {
        void pause(Duration time) throws InterruptedException;
    }

    /**
     * The answer of a request that returns nothing to keep. {@code warnings}: what a delete answer said against itself,
     * in the manager's words; a delete that carries any is not a success.
     */
    public record Done(List<String> warnings) {
        public Done {
            warnings = List.copyOf(warnings);
        }

        public Done() {
            this(List.of());
        }

        /** The manager's words may hold names: never in a log or an exception. */
        @Override
        public String toString() {
            return "Done[warnings=" + warnings.size() + "]";
        }
    }

    /**
     * The rule a disable, an enable or an add answered with. {@code warnings}: what the same answer said against itself,
     * in the manager's words; a change that carries any is not a success.
     */
    public record Changed(CpRule rule, List<String> warnings) {
        public Changed {
            warnings = List.copyOf(warnings);
        }

        /** The manager's words may hold names: never in a log or an exception. */
        @Override
        public String toString() {
            return "Changed[warnings=" + warnings.size() + "]";
        }
    }

    private final RuleChangeRequestGate gate;
    private final ManagerCertificateTrust trust;
    private final RuleChangeRequestGate.Scope scope;
    private final String host;
    private final int port;
    private final Timeouts timeouts;
    private final Pause pause;
    private final LongSupplier nanoTime;
    /** The kept connection, or {@code null}; guarded by this. */
    private Held held;
    private long answeredAt;
    private volatile boolean followingPublish;
    private volatile Consumer<String> journal = digest -> {
    };

    public CpRuleChangeClient(RuleChangeRequestGate gate, ManagerCertificateTrust trust,
            RuleChangeRequestGate.Scope scope, String host, int port) {
        this(gate, trust, scope, host, port, Timeouts.CONTRACT, Thread::sleep);
    }

    CpRuleChangeClient(RuleChangeRequestGate gate, ManagerCertificateTrust trust, RuleChangeRequestGate.Scope scope,
            String host, int port, Timeouts timeouts, Pause pause) {
        this(gate, trust, scope, host, port, timeouts, pause, System::nanoTime);
    }

    /** {@code nanoTime}: a monotonic clock for the idle limit. */
    CpRuleChangeClient(RuleChangeRequestGate gate, ManagerCertificateTrust trust, RuleChangeRequestGate.Scope scope,
            String host, int port, Timeouts timeouts, Pause pause, LongSupplier nanoTime) {
        this.nanoTime = Objects.requireNonNull(nanoTime, "nanoTime");
        this.gate = Objects.requireNonNull(gate, "gate");
        this.trust = Objects.requireNonNull(trust, "trust");
        this.scope = Objects.requireNonNull(scope, "scope");
        this.host = Objects.requireNonNull(host, "host");
        this.port = port;
        this.timeouts = Objects.requireNonNull(timeouts, "timeouts");
        this.pause = Objects.requireNonNull(pause, "pause");
        if (scope.vendor() != RuleChangeVendor.CHECK_POINT) {
            throw new IllegalArgumentException("not a Check Point scope");
        }
    }

    /** For a run that reads after a restart: the ledger holds a publish that was sent and not yet followed to its end. */
    public void followPublishSentEarlier() {
        followingPublish = true;
    }

    /**
     * Called with the SHA-256 of the body just before a changing request leaves, so a ledger row can be written first. A
     * body holds no secret. What it throws stops the request.
     */
    public void journal(Consumer<String> journal) {
        this.journal = Objects.requireNonNull(journal, "journal");
    }

    // ---- C1 -----------------------------------------------------------------------------------------------------

    /**
     * Signs in to the domain of the scope with a new session; no earlier session is continued. The session name and
     * description go with a write sign-in only: the manager refuses a read-only sign-in that carries them.
     */
    public CpResult<CpSession> login(String user, char[] password, String sessionName, String sessionDescription,
            boolean readOnly) {
        if ("global".equalsIgnoreCase(scope.targetName().strip())) {
            return new CpResult.Refused<>("GLOBAL_DOMAIN_REFUSED", "the global domain is never signed in to", false);
        }
        if (!readOnly) {
            followingPublish = false;
        }
        ObjectNode body = body().put("user", user).put("password", new String(password))
                .put("domain", scope.targetName()).put("read-only", readOnly);
        if (!readOnly) {
            body.put("continue-last-session", false).put("session-name", sessionName).put("session-description", sessionDescription);
        }
        for (int attempt = 0;; attempt++) {
            Optional<RuleChangeRefusal> refusal = admit(RuleChangeRequestLine.C1, !readOnly);
            if (refusal.isPresent()) {
                return refused(refusal.get());
            }
            Exchange exchange = exchange("login", body, null, timeouts.signIn());
            if (!tooManyLogins(exchange)) {
                return result(exchange, answer -> {
                    JsonNode sid = answer.path("sid");
                    JsonNode uid = answer.path("uid");
                    return sid.isTextual() && !sid.asText().isEmpty()
                            ? Optional.of(new CpSession(sid.asText(), readOnly, uid.isTextual() ? uid.asText() : null))
                            : Optional.empty();
                });
            }
            if (attempt == SIGN_IN_WAITS.size()) {
                return new CpResult.Refused<>("TOO_MANY_LOGINS", "the manager refused four sign-ins", true);
            }
            try {
                pause.pause(SIGN_IN_WAITS.get(attempt));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return new CpResult.Refused<>("INTERRUPTED", "stopped while waiting to sign in again", false);
            }
        }
    }

    public CpResult<Done> logout(CpSession session) {
        return send(RuleChangeRequestLine.C1, "logout", body(), session, timeouts.signIn(), CpRuleChangeClient::ok);
    }

    // ---- C2 -----------------------------------------------------------------------------------------------------

    public CpResult<CpRule> showAccessRule(CpSession session, String layerUid, String ruleUid) {
        ObjectNode body = body().put("layer", layerUid).put("uid", ruleUid).put("details-level", "full");
        return send(RuleChangeRequestLine.C2, "show-access-rule", body, session, timeouts.read(),
                answer -> CpParsers.rule(answer).filter(rule -> isThe(rule, layerUid, ruleUid)));
    }

    /** One page of 500; the next starts at {@link CpRulebasePage#to()} until {@link CpRulebasePage#last()}. */
    public CpResult<CpRulebasePage> showAccessRulebase(CpSession session, String layerUid, int offset) {
        ObjectNode body = body().put("uid", layerUid).put("limit", PAGE_SIZE).put("offset", offset)
                .put("details-level", "standard");
        return send(RuleChangeRequestLine.C2, "show-access-rulebase", body, session, timeouts.read(),
                answer -> CpParsers.page(answer, layerUid, offset));
    }

    public CpResult<CpPackage> showPackage(CpSession session, String name) {
        return send(RuleChangeRequestLine.C2, "show-package", body().put("name", name), session, timeouts.read(),
                answer -> CpParsers.policyPackage(answer, name));
    }

    public CpResult<CpTask> showTask(CpSession session, String taskId) {
        ObjectNode body = body().put("task-id", taskId).put("details-level", "full");
        return send(RuleChangeRequestLine.C2, "show-task", body, session, timeouts.read(),
                answer -> CpParsers.task(answer, taskId));
    }

    // ---- C3, C4, C5, C6 -----------------------------------------------------------------------------------------

    /** The answer carries the rule as it now stands: the caller compares the comment, which a manager may have cut. */
    public CpResult<Changed> disableRule(CpSession session, String layerUid, String ruleUid, String comments) {
        return setRule(RuleChangeRequestLine.C3, session, layerUid, ruleUid, false, comments);
    }

    public CpResult<Changed> enableRule(CpSession session, String layerUid, String ruleUid, String oldComments) {
        return setRule(RuleChangeRequestLine.C4, session, layerUid, ruleUid, true, oldComments);
    }

    /** The body of C3 and C4. */
    static ObjectNode enabledBody(String layerUid, String ruleUid, boolean enabled, String comments) {
        return body().put("layer", layerUid).put("uid", ruleUid).put("enabled", enabled)
                .put("comments", Objects.requireNonNull(comments, "comments"));
    }

    private CpResult<Changed> setRule(RuleChangeRequestLine line, CpSession session, String layerUid, String ruleUid,
            boolean enabled, String comments) {
        ObjectNode body = enabledBody(layerUid, ruleUid, enabled, comments);
        return send(line, "set-access-rule", body, session, timeouts.change(), answer -> CpParsers.rule(answer)
                .filter(rule -> isThe(rule, layerUid, ruleUid) && rule.enabled() == enabled)
                .map(rule -> new Changed(rule, complaints(answer))));
    }

    public CpResult<Done> deleteRule(CpSession session, String layerUid, String ruleUid) {
        ObjectNode body = body().put("layer", layerUid).put("uid", ruleUid);
        return send(RuleChangeRequestLine.C5, "delete-access-rule", body, session, timeouts.change(),
                answer -> ok(answer).map(done -> new Done(complaints(answer))));
    }

    /**
     * Creates the stored rule again; the manager gives it a new UID. A copy with a field this program does not know, or
     * without one it needs, or of another layer, is refused here and nothing is sent.
     */
    public CpResult<Changed> addRule(CpSession session, String layerUid, CpPosition position, CpStoredRule stored) {
        if (!layerUid.equals(stored.layerUid())) {
            return new CpResult.Refused<>("STORED_OTHER_LAYER", "the copy is of another layer", false);
        }
        if (!stored.unknownFields().isEmpty()) {
            return new CpResult.Refused<>("STORED_FIELD_UNKNOWN", String.join(",", stored.unknownFields()), false);
        }
        if (!stored.missingFields().isEmpty()) {
            return new CpResult.Refused<>("STORED_FIELD_MISSING", String.join(",", stored.missingFields()), false);
        }
        Optional<ObjectNode> fields = stored.addFields();
        if (fields.isEmpty()) {
            return new CpResult.Refused<>("STORED_REFERENCE_UNREADABLE", "a reference of the copy has no UID", false);
        }
        ObjectNode body = body().put("layer", layerUid);
        body.putObject("position").put(position.side() == CpPosition.Side.ABOVE ? "above" : "below",
                position.neighbourUid());
        body.setAll(fields.get());
        return send(RuleChangeRequestLine.C6, "add-access-rule", body, session, timeouts.change(),
                answer -> CpParsers.rule(answer).filter(rule -> rule.layerUid().equals(layerUid))
                        .map(rule -> new Changed(rule, complaints(answer))));
    }

    // ---- C7 -----------------------------------------------------------------------------------------------------

    /** Returns the task id; the publish is done only when {@link #showTask} says {@code SUCCEEDED}. */
    public CpResult<String> publish(CpSession session) {
        CpResult<String> result = send(RuleChangeRequestLine.C7, "publish", body(), session, timeouts.change(),
                answer -> answer.path("task-id").isTextual() && !answer.path("task-id").asText().isEmpty()
                        ? Optional.of(answer.path("task-id").asText()) : Optional.empty());
        if (!(result instanceof CpResult.Refused<String>)) {
            followingPublish = true;
        }
        return result;
    }

    /** Discards the changes of this session only (no session is named); returns how many the manager counted. */
    public CpResult<Integer> discard(CpSession session) {
        return send(RuleChangeRequestLine.C7, "discard", body(), session, timeouts.change(), answer -> {
            JsonNode number = answer.path("number-of-discarded-changes");
            return number.isIntegralNumber() ? Optional.of(number.asInt()) : Optional.empty();
        });
    }

    // ---- W1, W2, W10: the reads of a job that writes new rules --------------------------------------------------

    /** The objects a search returned; {@code total} above the returned number means the manager holds more. */
    record Found(int total, List<CpObject> objects) {
        Found {
            objects = List.copyOf(objects);
        }
    }

    /** A creation the manager accepted. {@code warned}: the answer carried a warning, which is never passed over. */
    record Created(String uid, boolean warned) {
    }

    record AddedRule(CpRule rule, boolean warned) {
    }

    /** One session of {@code show-sessions}: which, whose and how many changes it holds; {@code uid} may be null. */
    record SessionSeen(String uid, String userName, int changes) {
        @Override
        public String toString() {
            return "SessionSeen[changes=" + changes + "]";
        }
    }

    /**
     * The new rule of W8. {@code fromOld} holds {@code action}, {@code track}, {@code install-on} and
     * {@code action-settings} as read from the narrowed rule; no other key of it is sent.
     */
    record NewAccessRule(String layerUid, String aboveUid, String name, List<String> source, List<String> destination,
            List<String> service, ObjectNode fromOld, String comments) {
        @Override
        public String toString() {
            return "NewAccessRule";
        }
    }

    /** What of the narrowed rule a new rule is given. */
    static final List<String> TAKEN_FROM_OLD = List.of("action", "track", "install-on", "action-settings");

    /** W1 by name: the manager's filter also finds names that only hold the word, so the caller compares exactly. */
    CpResult<Found> showObjectsNamed(CpSession session, String name) {
        ObjectNode body = body().put("filter", name).put("limit", PAGE_SIZE).put("offset", 0)
                .put("details-level", "standard");
        return send(RuleChangeRequestLine.W1, "show-objects", body, session, timeouts.read(),
                CpRuleChangeClient::found);
    }

    /** W1 by address: {@code type} is {@code host} or {@code network}. */
    CpResult<Found> showObjectsAt(CpSession session, String type, String address) {
        ObjectNode body = body().put("type", type).put("filter", address).put("ip-only", true)
                .put("details-level", "full").put("limit", PAGE_SIZE);
        return send(RuleChangeRequestLine.W1, "show-objects", body, session, timeouts.read(),
                CpRuleChangeClient::found);
    }

    /** W2. */
    CpResult<CpObject> showObject(CpSession session, String uid) {
        ObjectNode body = body().put("uid", uid).put("details-level", "full");
        return send(RuleChangeRequestLine.W2, "show-object", body, session, timeouts.read(),
                answer -> object(answer.path("object").isObject() ? answer.path("object") : answer)
                        .filter(found -> found.uid().equals(uid)));
    }

    /**
     * W10. Not understood: no {@code total} or one that is not the number of sessions given, or a session without its
     * account or its number of changes.
     */
    CpResult<List<SessionSeen>> showSessions(CpSession session) {
        ObjectNode body = body().put("limit", PAGE_SIZE).put("details-level", "full");
        return send(RuleChangeRequestLine.W10, "show-sessions", body, session, timeouts.read(), answer -> {
            JsonNode list = answer.path("objects");
            if (!list.isArray() || !answer.path("total").isIntegralNumber() || answer.path("total").asInt() != list.size()) {
                return Optional.empty();
            }
            List<SessionSeen> sessions = new ArrayList<>();
            for (JsonNode one : list) {
                if (!one.path("user-name").isTextual() || one.path("user-name").asText().isEmpty()
                        || !one.path("changes").isIntegralNumber()) {
                    return Optional.empty();
                }
                sessions.add(new SessionSeen(one.path("uid").isTextual() ? one.path("uid").asText() : null,
                        one.path("user-name").asText(), one.path("changes").asInt()));
            }
            return Optional.of(List.copyOf(sessions));
        });
    }

    /** The narrowed rule when the order knows its layer by name only; the answer says the layer's UID. */
    CpResult<CpRule> showAnchorRule(CpSession session, String layer, String ruleUid) {
        ObjectNode body = body().put("layer", layer).put("uid", ruleUid).put("details-level", "full");
        return send(RuleChangeRequestLine.C2, "show-access-rule", body, session, timeouts.read(),
                answer -> CpParsers.rule(answer).filter(rule -> rule.uid().equals(ruleUid)));
    }

    // ---- W3-W9: the changes of a job that writes new rules ------------------------------------------------------

    /** The line that creates an object of this type; {@code host}, {@code network}, {@code address-range} or a service. */
    static RuleChangeRequestLine createLine(String type) {
        return switch (type) {
            case "host" -> RuleChangeRequestLine.W3;
            case "network" -> RuleChangeRequestLine.W4;
            case "address-range" -> RuleChangeRequestLine.W5;
            case "service-tcp" -> RuleChangeRequestLine.W6;
            case "service-udp" -> RuleChangeRequestLine.W7;
            default -> throw new IllegalArgumentException("no request line creates this object type");
        };
    }

    static ObjectNode objectBody(String type, String name, String value) {
        ObjectNode body = body().put("name", name);
        switch (type) {
            case "host" -> body.put("ip-address", value);
            case "network" -> body.put("subnet", value.substring(0, value.indexOf('/')))
                    .put("mask-length", Integer.parseInt(value.substring(value.indexOf('/') + 1)));
            case "address-range" -> body.put("ip-address-first", value.substring(0, value.indexOf('-')))
                    .put("ip-address-last", value.substring(value.indexOf('-') + 1));
            default -> body.put("port", value).put("match-for-any", false);
        }
        return body;
    }

    /**
     * W3-W7. {@code value} is the address, {@code address/length}, {@code first-last} or the port or port range of the
     * plan.
     */
    CpResult<Created> createObject(CpSession session, String type, String name, String value) {
        RuleChangeRequestLine line = createLine(type);
        ObjectNode body = objectBody(type, name, value);
        return send(line, "add-" + type, body, session, timeouts.change(),
                answer -> object(answer).filter(made -> made.name().equals(name))
                        .map(made -> new Created(made.uid(), warned(answer))));
    }

    static ObjectNode ruleBody(NewAccessRule rule) {
        ObjectNode body = body().put("layer", rule.layerUid());
        body.putObject("position").put("above", rule.aboveUid());
        body.put("name", rule.name());
        rule.source().forEach(body.putArray("source")::add);
        rule.destination().forEach(body.putArray("destination")::add);
        rule.service().forEach(body.putArray("service")::add);
        for (String key : TAKEN_FROM_OLD) {
            if (rule.fromOld().has(key)) {
                body.set(key, rule.fromOld().get(key).deepCopy());
            }
        }
        return body.put("enabled", true).put("comments", rule.comments());
    }

    /** W8: enabled, directly above the narrowed rule. */
    CpResult<AddedRule> addRuleAbove(CpSession session, NewAccessRule rule) {
        ObjectNode body = ruleBody(rule);
        return send(RuleChangeRequestLine.W8, "add-access-rule", body, session, timeouts.change(),
                answer -> CpParsers.rule(answer).filter(made -> made.layerUid().equals(rule.layerUid()))
                        .map(made -> new AddedRule(made, warned(answer))));
    }

    static ObjectNode commentBody(String layerUid, String ruleUid, String comments) {
        return body().put("layer", layerUid).put("uid", ruleUid)
                .put("comments", Objects.requireNonNull(comments, "comments"));
    }

    /** W9: the comment of the narrowed rule and nothing else of it. */
    CpResult<AddedRule> setComment(CpSession session, String layerUid, String ruleUid, String comments) {
        ObjectNode body = commentBody(layerUid, ruleUid, comments);
        return send(RuleChangeRequestLine.W9, "set-access-rule", body, session, timeouts.change(),
                answer -> CpParsers.rule(answer).filter(rule -> isThe(rule, layerUid, ruleUid))
                        .map(rule -> new AddedRule(rule, warned(answer))));
    }

    private static boolean warned(JsonNode answer) {
        return !complaints(answer).isEmpty();
    }

    private static Optional<CpObject> object(JsonNode one) {
        return one instanceof ObjectNode node && node.path("uid").isTextual() && node.path("name").isTextual()
                && node.path("type").isTextual()
                        ? Optional.of(new CpObject(node.path("uid").asText(), node.path("name").asText(),
                                node.path("type").asText(), node))
                        : Optional.empty();
    }

    private static Optional<Found> found(JsonNode answer) {
        JsonNode list = answer.path("objects");
        if (!list.isArray() || !answer.path("total").isIntegralNumber()) {
            return Optional.empty();
        }
        List<CpObject> objects = new ArrayList<>();
        for (JsonNode one : list) {
            Optional<CpObject> found = object(one);
            if (found.isEmpty()) {
                return Optional.empty();
            }
            objects.add(found.get());
        }
        return Optional.of(new Found(answer.path("total").asInt(), objects));
    }

    // ---- sending ------------------------------------------------------------------------------------------------

    /** Either an answer ({@code status} above 0) or why there is none; {@code sent} false: no request byte left. */
    private record Exchange(int status, JsonNode body, String failure, boolean sent) {
        static Exchange none(String failure, boolean sent) {
            return new Exchange(0, null, failure, sent);
        }
    }

    private static ObjectNode body() {
        return CpParsers.JSON.createObjectNode();
    }

    private static boolean isThe(CpRule rule, String layerUid, String ruleUid) {
        return rule.uid().equals(ruleUid) && rule.layerUid().equals(layerUid);
    }

    private static Optional<Done> ok(JsonNode answer) {
        return "OK".equals(answer.path("message").asText(null)) ? Optional.of(new Done()) : Optional.empty();
    }

    /** Every warning, error and blocking error of an answer, whatever its shape; an empty list or none says nothing. */
    private static List<String> complaints(JsonNode answer) {
        List<String> said = new ArrayList<>();
        for (String kind : List.of("warnings", "errors", "blocking-errors")) {
            JsonNode node = answer.path(kind);
            if (node.isMissingNode() || node.isNull() || node.isContainerNode() && node.isEmpty()) {
                continue;
            }
            for (JsonNode one : node.isArray() ? node : List.of(node)) {
                said.add(kind + ": " + (one.path("message").isTextual() ? one.path("message").asText()
                        : one.isTextual() ? one.asText() : "no text"));
            }
        }
        return said;
    }

    private static <T> CpResult<T> refused(RuleChangeRefusal refusal) {
        return new CpResult.Refused<>(refusal.name(), "", false);
    }

    private Optional<RuleChangeRefusal> admit(RuleChangeRequestLine line, boolean change) {
        return !change && followingPublish ? gate.admitFollowUp(scope, line) : gate.admit(scope, line);
    }

    private <T> CpResult<T> send(RuleChangeRequestLine line, String command, ObjectNode body, CpSession session,
            Duration timeout, Function<JsonNode, Optional<T>> parser) {
        Objects.requireNonNull(session, "session");
        Optional<RuleChangeRefusal> refusal = admit(line, line.isWrite());
        if (refusal.isPresent()) {
            return refused(refusal.get());
        }
        if (line.isWrite()) {
            journal.accept(sha256(body));
        }
        Exchange exchange = exchange(command, body, session.sid(), timeout);
        CpResult<T> result = result(exchange, parser);
        return line.isWrite() && result instanceof CpResult.Refused<T> refused && refused.sent()
                ? new CpResult.Refused<>(refused.code(), words(exchange.body(), session.sid()), true) : result;
    }

    /**
     * What the manager said to a refused change: its message, then the texts of its warnings, errors and blocking errors.
     * One line without control characters and without the session's own id, cut at the length that is kept.
     */
    private static String words(JsonNode answer, String sid) {
        List<String> said = new ArrayList<>();
        said.add(answer.path("message").asText(""));
        said.addAll(complaints(answer));
        String text = said.stream().map(one -> one.replace(sid, "[session]")
                .replaceAll("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]+", " ").strip()).filter(one -> !one.isEmpty())
                .collect(Collectors.joining("; "));
        if (text.length() <= RuleChangeLiveLines.REFUSAL_TEXT) {
            return text;
        }
        int end = RuleChangeLiveLines.REFUSAL_TEXT;
        return text.substring(0, Character.isHighSurrogate(text.charAt(end - 1)) ? end - 1 : end);
    }

    private static String sha256(ObjectNode body) {
        try {
            return HexFormat.of()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(CpParsers.JSON.writeValueAsBytes(body)));
        } catch (NoSuchAlgorithmException | JsonProcessingException e) {
            throw new IllegalStateException(e.getClass().getSimpleName());
        }
    }

    private static <T> CpResult<T> result(Exchange exchange, Function<JsonNode, Optional<T>> parser) {
        if (exchange.status() == 0) {
            return exchange.sent() ? new CpResult.Unclear<>(exchange.failure())
                    : new CpResult.Refused<>(exchange.failure(), "", false);
        }
        JsonNode body = exchange.body();
        if (exchange.status() == 200) {
            Optional<T> value = body == null ? Optional.empty() : parser.apply(body);
            return value.<CpResult<T>>map(CpResult.Accepted::new)
                    .orElseGet(() -> new CpResult.Unclear<>("ANSWER_NOT_UNDERSTOOD"));
        }
        // Only the manager's own error answer of a refused request says that nothing was done.
        if (exchange.status() >= 400 && exchange.status() < 500 && body != null && body.path("code").isTextual()) {
            String message = body.path("message").asText("");
            return new CpResult.Refused<>(body.path("code").asText(),
                    message.length() > 500 ? message.substring(0, 500) : message, true);
        }
        return new CpResult.Unclear<>("HTTP_" + exchange.status());
    }

    private static boolean tooManyLogins(Exchange exchange) {
        return exchange.status() == 429
                || exchange.body() != null && "err_too_many_requests".equals(exchange.body().path("code").asText(null));
    }

    /** One connection: its client and what its handshake showed. */
    private record Held(HttpClient client, ManagerCertificateTrust.Connection tls) {
    }

    private synchronized Exchange exchange(String command, ObjectNode body, String sid, Duration timeout) {
        byte[] request = null;
        ManagerCertificateTrust.Connection tls = null;
        boolean keep = false;
        try {
            if (held != null && nanoTime.getAsLong() - answeredAt > IDLE_LIMIT.toNanos()) {
                drop();
            }
            if (held != null) {
                Optional<String> refusal = askPinAgain(held.tls());
                if (refusal.isPresent()) {
                    return Exchange.none(refusal.get(), false);
                }
            } else {
                held = open();
            }
            HttpClient client = held.client();
            tls = held.tls();
            // The refusal of an earlier handshake says nothing about this request.
            tls.refusal().set(null);
            request = CpParsers.JSON.writeValueAsBytes(body);
            URI uri = new URI("https", null, host, port, "/web_api/" + command, null, null);
            HttpRequest.Builder builder = HttpRequest.newBuilder(uri).timeout(timeout)
                    .header("Content-Type", "application/json")
                    .POST(once(HttpRequest.BodyPublishers.ofByteArray(request)));
            if (sid != null) {
                builder.header("X-chkp-sid", sid);
            }
            // The request timeout ends at the answer's headers; a body that stalls is cut off by closing the client.
            CompletableFuture<Void> deadline = new CompletableFuture<>();
            deadline.orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS).whenComplete((done, expired) -> {
                if (expired != null) {
                    client.shutdownNow();
                }
            });
            try {
                HttpResponse<InputStream> response =
                        client.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream in = response.body()) {
                    byte[] read = in.readNBytes(MAX_ANSWER_BYTES + 1);
                    if (read.length > MAX_ANSWER_BYTES) {
                        client.shutdownNow();
                        return Exchange.none("ANSWER_TOO_LARGE", true);
                    }
                    // Not kept when the deadline has already closed the client, or the manager ends the connection: the
                    // next one then makes a full handshake of its own.
                    keep = deadline.complete(null)
                            && !response.headers().allValues("connection").stream().anyMatch("close"::equalsIgnoreCase);
                    answeredAt = nanoTime.getAsLong();
                    return new Exchange(response.statusCode(), tree(read), null, true);
                }
            } finally {
                deadline.complete(null);
            }
        } catch (ConnectException | HttpConnectTimeoutException notConnected) {
            return Exchange.none("NOT_CONNECTED", false);
        } catch (SSLHandshakeException handshake) {
            RuleChangeRefusal pin = tls.refusal().get();
            return Exchange.none(pin == null ? "TLS_REFUSED" : pin.name(), false);
        } catch (IOException failed) {
            RuleChangeRefusal pin = tls == null ? null : tls.refusal().get();
            return pin == null ? Exchange.none("ANSWER_LOST", true) : Exchange.none(pin.name(), false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Exchange.none("INTERRUPTED", true);
        } catch (URISyntaxException e) {
            return Exchange.none("MANAGER_ADDRESS_UNUSABLE", false);
        } catch (IllegalArgumentException e) {
            // Its text would quote the header value.
            return Exchange.none("REQUEST_NOT_BUILT", false);
        } finally {
            if (!keep) {
                drop();
            }
            if (request != null) {
                Arrays.fill(request, (byte) 0);
            }
        }
    }

    /** Why nothing may be sent on the kept connection; empty: its certificate is still accepted. */
    private Optional<String> askPinAgain(ManagerCertificateTrust.Connection tls) {
        Certificate shown = tls.shown().get();
        try {
            // No certificate would mean a connection nothing was checked for.
            return shown == null ? Optional.of("TLS_REFUSED")
                    : trust.askAgain(scope.managerDeviceId(), shown).map(RuleChangeRefusal::name);
        } catch (RuntimeException unavailable) {
            // As a handshake that could not ask.
            return Optional.of("TLS_REFUSED");
        }
    }

    private Held open() {
        ManagerCertificateTrust.Connection tls = trust.forManager(scope.managerDeviceId());
        Duration connect = min(min(timeouts.signIn(), timeouts.read()),
                min(timeouts.change(), Duration.ofSeconds(15)));
        return new Held(HttpClient.newBuilder().sslContext(tls.context()).version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(connect).build(), tls);
    }

    /**
     * Drops the kept connection; a later request opens a new one. Called when the run is done with this client.
     * {@code HttpClient.close()} is not used: it waits without a bound for what still runs.
     */
    @Override
    public synchronized void close() {
        drop();
    }

    private void drop() {
        if (held == null) {
            return;
        }
        HttpClient client = held.client();
        held = null;
        client.shutdownNow();
        try {
            client.awaitTermination(CLOSE_WAIT);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * A body that can be read once. The JDK client does not repeat a POST unless a system property asks it to; a repeat
     * then finds no body and fails, so the manager never gets a second whole request.
     */
    static HttpRequest.BodyPublisher once(HttpRequest.BodyPublisher body) {
        AtomicBoolean read = new AtomicBoolean();
        return HttpRequest.BodyPublishers.fromPublisher(subscriber -> {
            if (read.compareAndSet(false, true)) {
                body.subscribe(subscriber);
                return;
            }
            subscriber.onSubscribe(new Flow.Subscription() {
                @Override
                public void request(long n) {
                }

                @Override
                public void cancel() {
                }
            });
            subscriber.onError(new IOException("a request is not sent twice"));
        }, body.contentLength());
    }

    /** {@code null} when the answer is not one JSON object; the text of a parse error would quote the answer. */
    private static JsonNode tree(byte[] read) {
        try {
            JsonNode tree = CpParsers.JSON.reader()
                    .with(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS).readTree(read);
            return tree != null && tree.isObject() ? tree : null;
        } catch (IOException notJson) {
            return null;
        }
    }

    private static Duration min(Duration a, Duration b) {
        return a.compareTo(b) <= 0 ? a : b;
    }
}
