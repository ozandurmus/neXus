package com.securityexpert.nexus.ui2.service.apiaccount;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.mockito.Mockito;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.servlet.HandlerMapping;

import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Check;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Holder;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Usage;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/** The filter of the API port with an account in memory, a clock that is moved by hand and a service that answers as told. */
final class ReadOnlyApiPort {

    static final int PORT = 18_087;
    static final String ALLOWED = "192.0.2.10";

    /** The service behind the filter. */
    interface Service {
        void answer(HttpServletRequest request, HttpServletResponse response) throws Exception;
    }

    static final class MovedClock extends Clock {
        volatile Instant now = Instant.parse("2026-12-30T10:00:00Z");

        void plus(Duration time) {
            now = now.plus(time);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    final MovedClock clock = new MovedClock();
    final ApiAccessRepository repository = Mockito.mock(ApiAccessRepository.class);
    final List<Usage> rows = java.util.Collections.synchronizedList(new ArrayList<>());
    final List<String> served = java.util.Collections.synchronizedList(new ArrayList<>());
    final Map<String, Holder> holders = new HashMap<>();
    final ApiKeys.Minted minted = ApiKeys.mint();
    final String key = minted.key().text();
    final ReadOnlyApiSettings settings;
    final ReadOnlyApiRecorder recorder;
    final ReadOnlyApiFilter filter;
    volatile boolean accessOn = true;
    volatile RuntimeException recordFails;
    volatile Service service = (request, response) -> json(response, 200, "{\"ok\":true}");

    ReadOnlyApiPort() {
        this(settings(2, 8, 1, 1_000_000));
    }

    ReadOnlyApiPort(ReadOnlyApiSettings settings) {
        this.settings = settings;
        holders.put(minted.keyId(), holder(minted, "account-1", false, 600, 30, 4));
        Mockito.when(repository.check(Mockito.any(), Mockito.any())).thenAnswer(call -> {
            Holder holder = holders.get((String) call.getArgument(0));
            String address = call.getArgument(1);
            return Optional.of(new Check(accessOn, Optional.ofNullable(holder).map(h -> new Holder(h.keyId(), h.digest(), h.revoked(),
                    h.expired(), h.accountId(), h.accountOn(), h.addressAllowed() && ALLOWED.equals(address), h.realNames(), h.allowedFeatures(),
                    h.requestsPerMinute(), h.deviceListsPerMinute(), h.parallelRequests()))));
        });
        Mockito.doAnswer(call -> {
            if (recordFails != null) throw recordFails;
            rows.add(call.getArgument(0));
            return null;
        }).when(repository).record(Mockito.any());
        recorder = new ReadOnlyApiRecorder(repository, settings, clock);
        filter = new ReadOnlyApiFilter(settings, repository, recorder, clock);
    }

    /** Short waits, so that a test of a full place ends soon. */
    static ReadOnlyApiSettings settings(int keyChecks, int answers, int policyReads, int maxBytes) {
        return new ReadOnlyApiSettings(PORT, 16, keyChecks, Duration.ofMillis(100), answers, Duration.ofMillis(100), policyReads,
                Duration.ofMillis(100), maxBytes, 5_000, 60, 600, List.of("10.42.0.0/16", "10.43.0.0/16"));
    }

    /** Every feature there is, as stored. */
    static List<String> everyFeature() {
        return java.util.Arrays.stream(ReadOnlyApiRoutes.Feature.values()).map(Enum::name).toList();
    }

    /** Stores what the account of the good key may read. */
    void allow(List<String> features) {
        holders.computeIfPresent(minted.keyId(), (id, h) -> new Holder(id, h.digest(), h.revoked(), h.expired(), h.accountId(),
                h.accountOn(), h.addressAllowed(), h.realNames(), features, h.requestsPerMinute(), h.deviceListsPerMinute(),
                h.parallelRequests()));
    }

    static Holder holder(ApiKeys.Minted key, String account, boolean realNames, int perMinute, int listsPerMinute, int parallel) {
        return new Holder(key.keyId(), key.digest(), false, false, account, true, true, realNames, everyFeature(), perMinute,
                listsPerMinute, parallel);
    }

    static void json(HttpServletResponse response, int status, String body) throws java.io.IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }

    /** A request of the good key from the allowed address; {@code target} is what follows the prefix. */
    MockHttpServletRequest request(String method, String target) {
        String[] parts = target.split("\\?", 2);
        var request = new MockHttpServletRequest(method, ReadOnlyApiRoutes.PREFIX + parts[0]);
        request.setServletPath(ReadOnlyApiRoutes.PREFIX + parts[0]);
        request.setQueryString(parts.length > 1 ? parts[1] : null);
        request.setLocalPort(PORT);
        request.addHeader("Authorization", "Bearer " + key);
        request.addHeader("X-Forwarded-For", ALLOWED);
        return request;
    }

    MockHttpServletResponse send(MockHttpServletRequest request) throws Exception {
        var response = new MockHttpServletResponse();
        // What SentAddressValve does in the server, before anything else reads the request.
        request.setAttribute(SentAddressValve.ATTRIBUTE, java.util.Collections.list(request.getHeaders("X-Forwarded-For")));
        filter.doFilter(request, response, (inner, answer) -> {
            var asked = (HttpServletRequest) inner;
            served.add(asked.getServletPath());
            ReadOnlyApiRoutes.resolve(asked.getMethod(), asked.getServletPath())
                    .ifPresent(route -> asked.setAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE, route.path().replace("*", "{id}")));
            try {
                service.answer(asked, (HttpServletResponse) answer);
            } catch (java.io.IOException | RuntimeException thrown) {
                throw thrown;
            } catch (Exception thrown) {
                throw new jakarta.servlet.ServletException(thrown);
            }
        });
        return response;
    }

    MockHttpServletResponse get(String target) throws Exception {
        return send(request("GET", target));
    }

    MockHttpServletResponse get(String target, Consumer<MockHttpServletRequest> change) throws Exception {
        var request = request("GET", target);
        change.accept(request);
        return send(request);
    }

    static Consumer<MockHttpServletRequest> header(String name, String... values) {
        return request -> {
            request.removeHeader(name);
            for (String value : values) request.addHeader(name, value);
        };
    }

    Usage last() {
        return rows.get(rows.size() - 1);
    }
}
