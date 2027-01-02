package com.securityexpert.nexus.ui2.service.apiaccount;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.SQLTransientConnectionException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Check;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Holder;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Usage;
import com.securityexpert.nexus.ui2.service.policy.PolicyBulkhead;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiCaller;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/**
 * The read-only API port (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md sections 2 to 7). It stands before every other part of
 * the service that reads a path, and acts on this port only; on every other port it does nothing and reads no key.
 *
 * <p>Order, first failure wins: product switch, key, account switch, address, limits of the account, method, route, query. Then
 * the request waits for a place, runs through the security chain and Spring MVC like any other, and its answer is held in memory
 * until the usage row is stored: no record, no answer.</p>
 *
 * <p>No key, digest or answer reaches a log, an error or an exception text.</p>
 */
public final class ReadOnlyApiFilter extends OncePerRequestFilter implements Ordered {

    private static final System.Logger LOG = System.getLogger(ReadOnlyApiFilter.class.getName());

    private static final Pattern KEY = Pattern.compile("owk_[0-9a-f]{16}_[A-Za-z0-9_-]{43}");
    /** Compared with when the key id is unknown, and looked up when there is none: the same work for every refusal. */
    private static final String NO_DIGEST = "0".repeat(64);
    private static final String NO_KEY_ID = "none";
    private static final String SESSION_COOKIE = "ui2_session";
    private static final Set<String> METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE");

    /** What the caller gets. {@code answer} null: a refusal, whose body is its closed code. */
    private record Reply(int status, String code, long retryAfter, ReadOnlyApiAnswer answer, boolean masked) {
        static Reply refusal(int status, String code, long retryAfter) {
            return new Reply(status, code, retryAfter, null, false);
        }

        private byte[] refusalBody() {
            return ("{\"error\":\"" + code + "\"}").getBytes(StandardCharsets.UTF_8);
        }

        private long bytes() {
            return answer != null ? answer.size() : refusalBody().length;
        }
    }

    /** What is known of the request while it is decided; it becomes the usage row. */
    private static final class Call {
        private final Instant came;
        private final long started = System.nanoTime();
        private final String method;
        private final ClientAddress address;
        private final String presentedKey;
        private final ReadOnlyApiTarget.Path path;
        private final ReadOnlyApiRoutes.Route route;
        private final ReadOnlyApiTarget.Query query;
        private String accountId;
        private String keyId;

        private Call(Instant came, HttpServletRequest request, List<AllowedNetwork> proxies, int tableLimit) {
            this.came = came;
            this.method = request.getMethod();
            this.address = ClientAddress.of(request, proxies);
            this.presentedKey = bearer(request);
            this.path = ReadOnlyApiTarget.path(request.getRequestURI());
            this.route = path == null ? null : ReadOnlyApiRoutes.resolve("GET", path.decoded()).orElse(null);
            this.query = route == null ? null : ReadOnlyApiTarget.query(request.getQueryString(), route.parameters(), tableLimit);
        }

        private boolean head() {
            return "HEAD".equals(method);
        }

        private Usage usage(String result, Reply reply, Integer rows) {
            boolean nothingSent = head();
            return new Usage(came, (int) Math.min(Integer.MAX_VALUE, (System.nanoTime() - started) / 1_000_000), accountId, keyId,
                    address.text(), METHODS.contains(method) ? method : "OTHER", route == null ? null : route.key().substring(4),
                    route == null ? List.of() : route.ids(path.decoded()).stream()
                            .map(id -> ReadOnlyApiRecorder.storable(id, presentedKey)).toList(),
                    query == null ? "{}" : ReadOnlyApiRecorder.parameters(query.sent(), presentedKey), result, reply.status(),
                    nothingSent ? null : rows, nothingSent ? 0 : reply.bytes(), 1);
        }

        /** An id or a value with a key in it is not looked up: a type error of Spring would write it to the log. */
        private boolean holdsKey() {
            return route.ids(path.decoded()).stream().anyMatch(this::holdsKey)
                    || query != null && query.sent().values().stream().anyMatch(this::holdsKey);
        }

        private boolean holdsKey(String text) {
            return ApiKeys.isIn(text) || ReadOnlyApiRecorder.holdsSecret(text, presentedKey);
        }
    }

    /** The places one request holds. At most one of key check and answer, so the API holds at most that many connections. */
    private final class Places implements AutoCloseable {
        private boolean keyCheck;
        private boolean policyRead;
        private boolean answer;
        private String account;

        private boolean keyCheck(Duration wait) {
            return keyCheck = take(keyChecks, wait);
        }

        private void leaveKeyCheck() {
            if (keyCheck) keyChecks.release();
            keyCheck = false;
        }

        private boolean policyRead() {
            return policyRead = take(policyReads, settings.policyWait());
        }

        private boolean answer(Duration wait) {
            return answer = take(answers, wait);
        }

        private boolean mayUseTheDatabase() {
            return keyCheck || answer || keyCheck(Duration.ZERO) || answer(Duration.ZERO);
        }

        @Override
        public void close() {
            leaveKeyCheck();
            if (answer) answers.release();
            if (policyRead) policyReads.release();
            if (account != null) limits.leave(account);
        }
    }

    private final ReadOnlyApiSettings settings;
    private final ApiAccessRepository repository;
    private final ReadOnlyApiRecorder recorder;
    private final Clock clock;
    private final List<AllowedNetwork> proxies;
    private final Semaphore keyChecks;
    private final Semaphore answers;
    private final Semaphore policyReads;
    private final FailedKeyAttempts failures = new FailedKeyAttempts();
    private final AccountLimits limits = new AccountLimits();

    public ReadOnlyApiFilter(ReadOnlyApiSettings settings, ApiAccessRepository repository, ReadOnlyApiRecorder recorder,
            Clock clock) {
        this.settings = settings;
        this.repository = repository;
        this.recorder = recorder;
        this.clock = clock;
        this.proxies = settings.proxyNetworks().stream().map(AllowedNetwork::read).toList();
        this.keyChecks = new Semaphore(settings.keyChecks(), true);
        this.answers = new Semaphore(settings.answers(), true);
        this.policyReads = new Semaphore(settings.policyReads(), true);
    }

    /** Behind the correlation id and the HTTP metrics, before the filter of the internal port and Spring Security. */
    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 15;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (settings.port() == 0 || request.getLocalPort() != settings.port()) {
            chain.doFilter(request, response);
            return;
        }
        Call call = new Call(clock.instant(), request, proxies, settings.tableLimit());
        try (Places places = new Places()) {
            Reply reply;
            try {
                reply = decide(call, places, request, response, chain);
            } catch (ReadOnlyApiRecorder.NotRecorded notRecorded) {
                reply = Reply.refusal(503, "API_NOT_RECORDED", 5);
            } catch (RuntimeException failure) {
                LOG.log(System.Logger.Level.ERROR, "[READ_API_FAILED] {0}", failure.getClass().getSimpleName());
                reply = Reply.refusal(503, "API_NOT_RECORDED", 5);
            }
            send(call, reply, response);
        }
    }

    private Reply decide(Call call, Places places, HttpServletRequest request, HttpServletResponse response, FilterChain chain) {
        if (!places.keyCheck(settings.keyCheckWait())) return refuse(call, places, 429, "API_BUSY", "KEY_CHECKS_BUSY", 2);

        boolean readableKey = call.presentedKey != null && KEY.matcher(call.presentedKey).matches();
        Check check;
        try {
            check = repository.check(readableKey ? call.presentedKey.substring(4, 20) : NO_KEY_ID, call.address.text()).orElse(null);
        } catch (RuntimeException unreadable) {
            LOG.log(System.Logger.Level.ERROR, "[READ_API_ACCESS_UNREADABLE] {0}", unreadable.getClass().getSimpleName());
            check = null;
        }
        // A switch that cannot be read is never "on".
        if (check == null) return refuse(call, places, 503, "API_ACCESS_UNREADABLE", "ACCESS_UNREADABLE", 5);

        Holder holder = check.holder().orElse(null);
        String refusal = keyRefusal(call, check, holder, sessionCookie(request));
        if (holder != null) {
            call.accountId = holder.accountId();
            call.keyId = holder.keyId();
        }
        if (refusal != null) {
            long wait = failures.failed(call.address.text(), clock.instant());
            return wait > 0 ? refuse(call, places, 429, "API_TOO_MANY_FAILURES", refusal, wait)
                    : refuse(call, places, 401, "API_KEY_REFUSED", refusal, 0);
        }

        boolean read = "GET".equals(call.method) || call.head();
        AccountLimits.Decision limit = limits.enter(holder, read && call.route != null && call.route.wholeDeviceList(),
                clock.instant());
        if (limit.refusal() != null) {
            return refuse(call, places, 429, "API_LIMIT_REACHED", limit.refusal(), limit.retryAfterSeconds());
        }
        places.account = holder.accountId();

        if (!read) return refuse(call, places, 403, ReadOnlyApiRoutes.REFUSED, "METHOD_NOT_ALLOWED", 0);
        if (call.path == null) return refuse(call, places, 403, ReadOnlyApiRoutes.REFUSED, "PATH_NOT_PLAIN", 0);
        if (call.route == null) return refuse(call, places, 403, ReadOnlyApiRoutes.REFUSED, "ROUTE_NOT_ALLOWED", 0);
        ReadOnlyApiCaller caller = new ReadOnlyApiCaller(holder.accountId(), holder.keyId(), holder.realNames(),
                ReadOnlyApiRoutes.Feature.stored(holder.allowedFeatures()));
        // The caller gets the answer of an unknown route; only the usage row says that the feature is not chosen.
        if (!caller.mayRead(call.route)) return refuse(call, places, 403, ReadOnlyApiRoutes.REFUSED, "FEATURE_NOT_ALLOWED", 0);
        if (call.query == null) return refuse(call, places, 400, "API_PARAMETER_NOT_ALLOWED", "PARAMETER_NOT_ALLOWED", 0);
        if (call.holdsKey()) return refuse(call, places, 400, "API_PARAMETER_NOT_ALLOWED", "KEY_IN_REQUEST", 0);

        places.leaveKeyCheck();
        // Waits here, holding no database connection, and only then enters the bulkhead it shares with people.
        if (call.route.policyRead() && !places.policyRead()) {
            return refuse(call, places, 429, "API_BUSY", "POLICY_READS_BUSY", 5);
        }
        if (!places.answer(settings.answerWait())) return refuse(call, places, 429, "API_BUSY", "ANSWERS_BUSY", 2);

        recorder.firstUse(caller, call.address.text());
        return answer(call, caller, request, response, chain);
    }

    /** The real reason of a 401, in the order of the contract; null for a key that opens. Only the usage row ever says it. */
    private static String keyRefusal(Call call, Check check, Holder holder, boolean sessionCookie) {
        String digest = ApiKeys.digest(call.presentedKey == null ? "" : call.presentedKey);
        boolean same = MessageDigest.isEqual(digest.getBytes(StandardCharsets.US_ASCII),
                (holder == null ? NO_DIGEST : holder.digest()).getBytes(StandardCharsets.US_ASCII));
        if (!check.accessOn()) return "ACCESS_OFF";
        if (sessionCookie) return "SESSION_COOKIE";
        if (call.presentedKey == null) return "KEY_MISSING";
        if (holder == null) return "KEY_UNKNOWN";
        if (!same) return "KEY_WRONG";
        if (holder.revoked()) return "KEY_REVOKED";
        if (holder.expired()) return "KEY_EXPIRED";
        if (!holder.accountOn()) return "ACCOUNT_OFF";
        if (call.address.refusal() != null) return call.address.refusal();
        return holder.addressAllowed() ? null : "ADDRESS_REFUSED";
    }

    private Reply answer(Call call, ReadOnlyApiCaller caller, HttpServletRequest request, HttpServletResponse response,
            FilterChain chain) {
        ReadOnlyApiAnswer answer = new ReadOnlyApiAnswer(settings.maxAnswerBytes(), call.route.rowLists(), call.query.limitCutTo());
        ReadOnlyApiRequest inner = new ReadOnlyApiRequest(request, call.path, call.query);
        ReadOnlyApiResponse held = new ReadOnlyApiResponse(response, answer);
        inner.setAttribute(ReadOnlyApiCaller.ATTRIBUTE, caller);
        Throwable failure = null;
        try {
            chain.doFilter(inner, held);
            held.finish();
        } catch (Exception | StackOverflowError | OutOfMemoryError thrown) {
            failure = thrown;
        }
        boolean complete = answer.complete();
        int status = held.getStatus();

        String result;
        Reply reply;
        if (answer.tooLarge()) {
            result = "ANSWER_TOO_LARGE";
            reply = Reply.refusal(413, "API_ANSWER_TOO_LARGE", 0);
        } else if (failure != null) {
            boolean busy = causedBy(failure, SQLTransientConnectionException.class);
            LOG.log(System.Logger.Level.WARNING, "[READ_API_ANSWER_FAILED] {0}", failure.getClass().getSimpleName());
            result = busy ? "BUSY" : "ANSWER_FAILED";
            reply = busy ? Reply.refusal(503, "DATABASE_BUSY", 5) : Reply.refusal(500, "API_ANSWER_FAILED", 0);
        } else if (status >= 200 && status < 300) {
            if (!servedBy(inner, call.route)) {
                result = "ROUTE_NOT_ALLOWED";
                reply = Reply.refusal(403, ReadOnlyApiRoutes.REFUSED, 0);
            } else if (!complete) {
                LOG.log(System.Logger.Level.WARNING, "[READ_API_ANSWER_FAILED] the answer is no JSON");
                result = "ANSWER_FAILED";
                reply = Reply.refusal(500, "API_ANSWER_FAILED", 0);
            } else {
                result = "OK";
                reply = new Reply(status, null, 0, answer, "true".equals(held.getHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER)));
            }
        } else {
            // A refusal of the service itself: its closed code goes on, nothing else of its body.
            String code = complete ? Optional.ofNullable(answer.errorCode()).orElse("REQUEST_REFUSED") : "REQUEST_REFUSED";
            result = switch (status) {
                case 400, 406, 422 -> "REQUEST_INVALID";
                case 403 -> "REFUSED_BY_SERVICE";
                case 404 -> "NOT_FOUND";
                case 409 -> "CONFLICT";
                case 503 -> PolicyBulkhead.BUSY.equals(code) || "DATABASE_BUSY".equals(code) ? "BUSY" : "UNAVAILABLE";
                default -> "ANSWER_FAILED";
            };
            reply = "ANSWER_FAILED".equals(result) ? Reply.refusal(500, "API_ANSWER_FAILED", 0)
                    : Reply.refusal(status, code, status == 503 ? retryAfter(held) : 0);
        }
        // A device of a kind the account may not read got the answer of an unknown one; only the record says why.
        if (status == 404 && inner.getAttribute(ReadOnlyApiCaller.HIDDEN_DEVICE_ATTRIBUTE) != null) {
            recorder.refused(call.usage("FEATURE_NOT_ALLOWED", reply, null));
        } else {
            recorder.accepted(call.usage(result, reply, reply.answer() == null ? null : answer.rows()));
        }
        return reply;
    }

    /** The handler Spring selected is the one of the listed route, whatever the two lookups may differ in one day. */
    private static boolean servedBy(HttpServletRequest request, ReadOnlyApiRoutes.Route route) {
        Object pattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        return pattern != null && route.path().equals(pattern.toString().replaceAll("\\{[^/}]*}", "*"));
    }

    private Reply refuse(Call call, Places places, int status, String code, String result, long retryAfter) {
        Reply reply = Reply.refusal(status, code, retryAfter);
        if (!places.mayUseTheDatabase()) throw new ReadOnlyApiRecorder.NotRecorded(null);
        recorder.refused(call.usage(result, reply, null));
        return reply;
    }

    private static void send(Call call, Reply reply, HttpServletResponse response) {
        response.setStatus(reply.status());
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Content-Type-Options", "nosniff");
        if (reply.status() == 401) response.setHeader("WWW-Authenticate", "Bearer");
        if (reply.retryAfter() > 0) response.setHeader("Retry-After", Long.toString(reply.retryAfter()));
        if (reply.masked()) response.setHeader(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER, "true");
        response.setContentLengthLong(reply.bytes());
        if (call.head()) return;
        try {
            if (reply.answer() != null) reply.answer().writeTo(response.getOutputStream());
            else response.getOutputStream().write(reply.refusalBody());
            response.flushBuffer();
        } catch (IOException callerLeft) {
            LOG.log(System.Logger.Level.DEBUG, "[READ_API_CALLER_LEFT]");
        }
    }

    private static boolean take(Semaphore places, Duration wait) {
        try {
            return wait.isZero() ? places.tryAcquire() : places.tryAcquire(wait.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** The key text of the one {@code Authorization: Bearer} header, unchecked; null for none, for two and for another scheme. */
    private static String bearer(HttpServletRequest request) {
        List<String> lines = Collections.list(request.getHeaders("Authorization"));
        if (lines.size() != 1 || !lines.get(0).regionMatches(true, 0, "Bearer ", 0, 7)) return null;
        return lines.get(0).substring(7).strip();
    }

    private static boolean sessionCookie(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return false;
        for (Cookie cookie : cookies) {
            if (SESSION_COOKIE.equalsIgnoreCase(cookie.getName())) return true;
        }
        return false;
    }

    private static long retryAfter(ReadOnlyApiResponse held) {
        String value = held.getHeader("Retry-After");
        return value != null && value.matches("\\d{1,4}") ? Long.parseLong(value) : 5;
    }

    private static boolean causedBy(Throwable failure, Class<? extends Throwable> type) {
        for (Throwable t = failure; t != null; t = t.getCause() == t ? null : t.getCause()) {
            if (type.isInstance(t)) return true;
        }
        return false;
    }
}
