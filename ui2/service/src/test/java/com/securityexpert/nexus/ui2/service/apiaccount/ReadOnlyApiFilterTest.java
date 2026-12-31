package com.securityexpert.nexus.ui2.service.apiaccount;

import static com.securityexpert.nexus.ui2.service.apiaccount.ReadOnlyApiPort.header;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Holder;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Usage;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiCaller;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/** Key, address, limits and record of the API port (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md sections 2, 4, 5 and 7). */
class ReadOnlyApiFilterTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Set<ReadOnlyApiRoutes.Feature> EVERY = Set.of(ReadOnlyApiRoutes.Feature.values());

    private final ReadOnlyApiPort port = new ReadOnlyApiPort();

    private Holder changed(boolean revoked, boolean expired, boolean accountOn, boolean allowed) {
        Holder h = port.holders.get(port.minted.keyId());
        return new Holder(h.keyId(), h.digest(), revoked, expired, h.accountId(), accountOn, allowed, h.realNames(),
                h.allowedFeatures(), h.requestsPerMinute(), h.deviceListsPerMinute(), h.parallelRequests());
    }

    private void account(boolean realNames, int perMinute, int listsPerMinute, int parallel) {
        port.holders.put(port.minted.keyId(), ReadOnlyApiPort.holder(port.minted, "account-1", realNames, perMinute, listsPerMinute,
                parallel));
    }

    private static String everything(MockHttpServletResponse answer) throws Exception {
        StringBuilder all = new StringBuilder().append(answer.getStatus()).append(answer.getContentAsString());
        for (String name : new java.util.TreeSet<>(answer.getHeaderNames())) all.append(name).append(answer.getHeaders(name));
        return all.toString();
    }

    // ------------------------------------------------------------------ key and address

    @Test
    void everyReasonGivesOneIdenticalRefusalAndTheRecordHoldsTheRealOne() throws Exception {
        String key = port.key;
        String other = key.substring(0, 42) + (key.charAt(42) == 'A' ? 'B' : 'A') + key.substring(43);
        Set<String> answers = new HashSet<>();
        List<String> reasons = new ArrayList<>();
        List<java.util.function.Consumer<MockHttpServletRequest>> requests = List.of(
                request -> request.removeHeader("Authorization"),
                header("Authorization", "Bearer " + key, "Bearer " + key),
                header("Authorization", "Basic " + key),
                header("Authorization", "Bearer "),
                header("Authorization", "Bearer owk_" + "0".repeat(16) + key.substring(20)),
                header("Authorization", "Bearer " + key + "A"),
                header("Authorization", "Bearer " + other),
                request -> request.setCookies(new Cookie("ui2_session", "synthetic")),
                header("X-Forwarded-For"),
                header("X-Forwarded-For", "not an address"),
                header("X-Forwarded-For", "10.42.3.4"),
                header("X-Forwarded-For", "127.0.0.1"),
                header("X-Forwarded-For", "192.0.2.11"));
        for (var request : requests) {
            answers.add(everything(port.get("/devices", request)));
            reasons.add(port.last().result());
            port.clock.plus(Duration.ofMinutes(6));
        }
        for (Holder ended : List.of(changed(true, false, true, true), changed(false, true, true, true),
                changed(false, false, false, true))) {
            port.holders.put(ended.keyId(), ended);
            answers.add(everything(port.get("/devices")));
            reasons.add(port.last().result());
            port.clock.plus(Duration.ofMinutes(6));
        }
        port.holders.put(port.minted.keyId(), changed(false, false, true, true));
        port.accessOn = false;
        answers.add(everything(port.get("/devices")));
        reasons.add(port.last().result());

        assertEquals(1, answers.size(), "one identical refusal");
        String one = answers.iterator().next();
        assertTrue(one.startsWith("401{\"error\":\"API_KEY_REFUSED\"}") && one.contains("WWW-Authenticate[Bearer]"));
        assertEquals(List.of("KEY_MISSING", "KEY_MISSING", "KEY_MISSING", "KEY_UNKNOWN", "KEY_UNKNOWN", "KEY_UNKNOWN", "KEY_WRONG",
                "SESSION_COOKIE", "ADDRESS_MISSING", "ADDRESS_UNREADABLE", "ADDRESS_OF_A_PROXY", "ADDRESS_OF_A_PROXY",
                "ADDRESS_REFUSED", "KEY_REVOKED", "KEY_EXPIRED", "ACCOUNT_OFF", "ACCESS_OFF"), reasons);
        assertEquals(List.of(), port.served);
        // The same work for each of them: one check in the database, also when there is nothing to look up.
        verify(port.repository, times(reasons.size())).check(any(), any());
        port.accessOn = true;
        assertEquals(200, port.get("/devices").getStatus());
    }

    @Test
    void theAddressIsTheLastElementOverAllLinesAndNoOtherHeaderCounts() throws Exception {
        assertEquals(200, port.get("/devices", header("X-Forwarded-For", "198.51.100.7, 192.0.2.10")).getStatus());
        assertEquals("192.0.2.10", port.last().clientAddress());
        assertEquals(200, port.get("/devices", header("X-Forwarded-For", "198.51.100.7", "203.0.113.9,192.0.2.10")).getStatus());
        for (String[] forged : new String[][] {{"192.0.2.10, 198.51.100.7"}, {"192.0.2.10", "198.51.100.7"}}) {
            assertEquals(401, port.get("/devices", header("X-Forwarded-For", forged)).getStatus());
            assertEquals("198.51.100.7", port.last().clientAddress());
            assertEquals("ADDRESS_REFUSED", port.last().result());
        }
        assertEquals(401, port.get("/devices", request -> {
            request.removeHeader("X-Forwarded-For");
            request.addHeader("X-Real-Ip", "192.0.2.10");
            request.addHeader("Forwarded", "for=192.0.2.10");
            request.setRemoteAddr("192.0.2.10");
        }).getStatus());
        for (String unreadable : List.of("", "192.0.2.10,", "192.0.2.10/32", "192.0.2.10:443", "unknown", "[2001:db8::1]")) {
            port.clock.plus(Duration.ofMinutes(6));
            assertEquals(401, port.get("/devices", header("X-Forwarded-For", unreadable)).getStatus(), unreadable);
            assertEquals("ADDRESS_UNREADABLE", port.last().result(), unreadable);
            assertNull(port.last().clientAddress());
        }
    }

    /** The header alone may have been rewritten by the server; only what the valve kept counts. */
    @Test
    void aHeaderThatTheValveDidNotKeepIsNoAddress() throws Exception {
        var response = new MockHttpServletResponse();
        port.filter.doFilter(port.request("GET", "/devices"), response, (inner, answer) -> port.served.add("served"));
        assertEquals(401, response.getStatus());
        assertEquals("ADDRESS_MISSING", port.last().result());
        assertEquals(List.of(), port.served);
    }

    @Test
    void tenFailuresThrottleTheAddressAndTheGoodKeyIsStillServed() throws Exception {
        var wrong = header("Authorization", "Bearer owk_" + "0".repeat(16) + port.key.substring(20));
        for (int i = 0; i < 10; i++) assertEquals(401, port.get("/devices", wrong).getStatus());
        var throttled = port.get("/devices", wrong);
        assertEquals(429, throttled.getStatus());
        assertEquals("{\"error\":\"API_TOO_MANY_FAILURES\"}", throttled.getContentAsString());
        assertEquals("900", throttled.getHeader("Retry-After"));
        assertEquals("KEY_UNKNOWN", port.last().result(), "the real reason is still recorded");
        assertEquals(200, port.get("/devices").getStatus(), "a good key is served while its address is throttled");
        assertEquals(401, port.get("/devices", request -> {
            wrong.accept(request);
            header("X-Forwarded-For", "198.51.100.7").accept(request);
        }).getStatus(), "another address has its own count");
        port.clock.plus(Duration.ofMinutes(15));
        assertEquals(401, port.get("/devices", wrong).getStatus());
    }

    @Test
    void failuresAreForgottenAfterFiveMinutesAndTheOldestAddressLeavesFirst() {
        var attempts = new FailedKeyAttempts();
        var now = port.clock.now;
        for (int i = 0; i < 30; i++) {
            assertEquals(0, attempts.failed("192.0.2.1", now));
            now = now.plusSeconds(34);
        }
        for (int i = 0; i < FailedKeyAttempts.ADDRESSES + 5; i++) attempts.failed("address-" + i, now);
        assertEquals(FailedKeyAttempts.ADDRESSES, attempts.addresses());
    }

    @Test
    void aSwitchThatCannotBeReadIsNeverOn() throws Exception {
        when(port.repository.check(any(), any())).thenThrow(new IllegalStateException("synthetic"));
        assertEquals(503, port.get("/devices").getStatus());
        assertEquals("ACCESS_UNREADABLE", port.last().result());
        org.mockito.Mockito.reset(port.repository);
        when(port.repository.check(any(), any())).thenReturn(java.util.Optional.empty());
        assertEquals(503, port.get("/devices").getStatus());
        assertEquals(List.of(), port.served);
    }

    @Test
    void onEveryOtherPortTheFilterDoesNothingAndReadsNoKey() throws Exception {
        var request = org.mockito.Mockito.spy(port.request("GET", "/devices"));
        request.setLocalPort(8080);
        var passed = new ArrayList<Object>();
        port.filter.doFilter(request, new MockHttpServletResponse(), (inner, answer) -> passed.add(inner));
        assertEquals(1, passed.size());
        assertTrue(passed.get(0) == request, "the request itself goes on");
        verify(request, never()).getHeaders("Authorization");
        verify(request, never()).getHeader("Authorization");
        verify(port.repository, never()).check(any(), any());
        assertNull(request.getAttribute(ReadOnlyApiCaller.ATTRIBUTE));

        var closed = new ReadOnlyApiPort(ReadOnlyApiSettings.startingValues(0));
        var zero = closed.request("GET", "/devices");
        zero.setLocalPort(0);
        closed.filter.doFilter(zero, new MockHttpServletResponse(), (inner, answer) -> passed.add(inner));
        assertEquals(2, passed.size(), "port 0 is no port, also for a request that says 0");
        verify(closed.repository, never()).check(any(), any());
    }

    // ------------------------------------------------------------------ what the service sees

    @Test
    void theServiceGetsTheAccountAndOnlyTheListedPartsOfTheRequest() throws Exception {
        var seen = new ArrayList<HttpServletRequest>();
        port.service = (request, response) -> {
            seen.add(request);
            assertEquals("/devices/one", request.getRequestURI());
            assertEquals("/devices/one", request.getServletPath());
            assertEquals("GET", request.getMethod());
            assertNull(request.getHeader("Authorization"));
            assertNull(request.getHeader("X-Synthetic"));
            assertNull(request.getCookies());
            assertNull(request.getQueryString());
            assertNull(request.getSession(false));
            assertEquals(List.of("Accept"), java.util.Collections.list(request.getHeaderNames()));
            ReadOnlyApiPort.json(response, 200, "{}");
        };
        account(true, 600, 30, 4);
        var head = port.request("HEAD", "/devices/one");
        head.addHeader("X-Synthetic", "value");
        head.setCookies(new Cookie("other", "value"));
        assertEquals(200, port.send(head).getStatus());
        assertEquals(new ReadOnlyApiCaller("account-1", port.minted.keyId(), true, EVERY), seen.get(0).getAttribute("ui2.gate.apiAccount"));
        account(false, 600, 30, 4);
        port.get("/devices/one");
        assertEquals(new ReadOnlyApiCaller("account-1", port.minted.keyId(), false, EVERY), seen.get(1).getAttribute("ui2.gate.apiAccount"));
        assertEquals("api:account-1", new ReadOnlyApiCaller("account-1", "key", false, EVERY).actor());
    }

    @Test
    void theRowLimitOfADeviceTableIsCutToFiveThousandAndTheAnswerSaysSo() throws Exception {
        var limits = new ArrayList<String>();
        port.service = (request, response) -> {
            limits.add(request.getParameter("limit"));
            ReadOnlyApiPort.json(response, 200, "{\"tables\":[]}");
        };
        assertEquals("{\"limit_cut_to\":5000,\"tables\":[]}",
                port.get("/api/v2/generic-devices/one?table=routes&limit=100000").getContentAsString());
        assertEquals("{\"tables\":[]}", port.get("/api/v2/generic-devices/one?table=routes&limit=5000").getContentAsString());
        assertEquals("{\"tables\":[]}", port.get("/api/v2/generic-devices/one").getContentAsString());
        assertEquals(java.util.Arrays.asList("5000", "5000", null), limits);
        assertEquals(400, port.get("/api/v2/generic-devices/one?limit=many").getStatus());
        assertTrue(port.rows.get(0).parametersJson().contains("\"limit\":\"100000\""), "recorded as the caller sent it");
    }

    // ------------------------------------------------------------------ limits

    @Test
    void theLimitsComeFromTheAccountWithEachRequestAndOnlyRefuse() throws Exception {
        account(false, 3, 1, 4);
        assertEquals(200, port.get("/devices").getStatus());
        var list = port.get("/api/v2/generic-devices");
        assertEquals(429, list.getStatus());
        assertEquals("60", list.getHeader("Retry-After"));
        assertEquals("DEVICE_LISTS_LIMITED", port.last().result());
        assertEquals(200, port.get("/devices/one").getStatus());
        assertEquals(200, port.get("/api/v2/policy/tree").getStatus());
        port.clock.plus(Duration.ofSeconds(20));
        var third = port.get("/devices/one");
        assertEquals(429, third.getStatus());
        assertEquals("{\"error\":\"API_LIMIT_REACHED\"}", third.getContentAsString());
        assertEquals("40", third.getHeader("Retry-After"));
        assertEquals("RATE_LIMITED", port.last().result());

        account(false, 4, 1, 4);
        assertEquals(200, port.get("/devices/one").getStatus(), "a raised limit counts from the next request");
        assertEquals(429, port.get("/devices/one").getStatus());
        port.clock.plus(Duration.ofSeconds(40));
        assertEquals(200, port.get("/devices").getStatus(), "after Retry-After the account goes on");
        // Nothing but reads, records and the first use: a limit never touches an account or a key.
        verify(port.repository, times(1)).firstUse(any(), any(), any());
        verify(port.repository, times(port.rows.size())).record(any());
        verify(port.repository, times(port.rows.size())).check(any(), any());
        org.mockito.Mockito.verifyNoMoreInteractions(port.repository);
    }

    /** A request that waits inside the service until it is let go. */
    private CompletableFuture<MockHttpServletResponse> held(ReadOnlyApiPort on, String target, CountDownLatch inside,
            CountDownLatch go) {
        on.service = (request, response) -> {
            inside.countDown();
            assertTrue(go.await(20, TimeUnit.SECONDS));
            ReadOnlyApiPort.json(response, 200, "{}");
        };
        return CompletableFuture.supplyAsync(() -> {
            try {
                return on.get(target);
            } catch (Exception failure) {
                throw new IllegalStateException(failure);
            }
        });
    }

    @Test
    void theParallelLimitOfTheAccountRefusesOneMoreAndIsGivenBack() throws Exception {
        account(false, 600, 30, 1);
        var inside = new CountDownLatch(1);
        var go = new CountDownLatch(1);
        var first = held(port, "/devices", inside, go);
        assertTrue(inside.await(20, TimeUnit.SECONDS));
        assertEquals(429, port.get("/devices/one").getStatus());
        assertEquals("PARALLEL_LIMITED", port.last().result());
        go.countDown();
        assertEquals(200, first.join().getStatus());
        assertEquals(200, port.get("/devices/one").getStatus());
        assertEquals(403, port.get("/unknown").getStatus());
        assertEquals(200, port.get("/devices/one").getStatus(), "a refused request gives its place back too");
    }

    @Test
    void onlyOnePolicyReadRunsAndTheNextWaitsBeforeTheBulkheadAndThenGets429() throws Exception {
        var inside = new CountDownLatch(1);
        var go = new CountDownLatch(1);
        var first = held(port, "/api/v2/policy/policies/one", inside, go);
        assertTrue(inside.await(20, TimeUnit.SECONDS));
        var second = port.get("/api/v2/policy/policies/two");
        assertEquals(429, second.getStatus());
        assertEquals("{\"error\":\"API_BUSY\"}", second.getContentAsString());
        assertTrue(Integer.parseInt(second.getHeader("Retry-After")) > 0);
        assertEquals("POLICY_READS_BUSY", port.last().result());
        assertEquals(1, port.served.size(), "the second one never entered the service");
        port.service = (request, response) -> ReadOnlyApiPort.json(response, 200, "{}");
        assertEquals(200, port.get("/devices").getStatus(), "other reads go on");
        go.countDown();
        assertEquals(200, first.join().getStatus());
        assertEquals(200, port.get("/api/v2/policy/policies/two").getStatus());
    }

    @Test
    void moreAnswersThanPlacesGet429AfterTheirWait() throws Exception {
        var small = new ReadOnlyApiPort(ReadOnlyApiPort.settings(1, 1, 1, 1_000_000));
        var inside = new CountDownLatch(1);
        var go = new CountDownLatch(1);
        var first = held(small, "/devices", inside, go);
        assertTrue(inside.await(20, TimeUnit.SECONDS));
        assertEquals(429, small.get("/devices/one").getStatus());
        assertEquals("ANSWERS_BUSY", small.last().result());
        assertEquals(1, small.served.size());
        go.countDown();
        assertEquals(200, first.join().getStatus());
        assertEquals(200, small.get("/devices/one").getStatus());
    }

    @Test
    void moreKeyChecksThanPlacesGet429AfterTheirWait() throws Exception {
        var small = new ReadOnlyApiPort(ReadOnlyApiPort.settings(1, 2, 1, 1_000_000));
        var inside = new CountDownLatch(1);
        var go = new CountDownLatch(1);
        Holder good = small.holders.get(small.minted.keyId());
        when(small.repository.check(any(), any())).thenAnswer(call -> {
            inside.countDown();
            assertTrue(go.await(20, TimeUnit.SECONDS));
            return java.util.Optional.of(new com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Check(true,
                    java.util.Optional.of(good)));
        });
        var first = CompletableFuture.supplyAsync(() -> {
            try {
                return small.get("/devices");
            } catch (Exception failure) {
                throw new IllegalStateException(failure);
            }
        });
        assertTrue(inside.await(20, TimeUnit.SECONDS));
        assertEquals(429, small.get("/devices").getStatus());
        assertEquals("KEY_CHECKS_BUSY", small.last().result());
        go.countDown();
        assertEquals(200, first.join().getStatus());
    }

    @Test
    void theStartingValuesAreThoseOfTheContract() {
        var settings = ReadOnlyApiSettings.startingValues(18_087);
        assertEquals(List.of(16, 2, 8, 1, 32 * 1024 * 1024, 5_000, 60, 600), List.of(settings.threads(), settings.keyChecks(),
                settings.answers(), settings.policyReads(), settings.maxAnswerBytes(), settings.tableLimit(),
                settings.refusalsPerAddress(), settings.refusalsTotal()));
        assertEquals(List.of(2L, 5L), List.of(settings.keyCheckWait().toSeconds(), settings.policyWait().toSeconds()));
    }

    // ------------------------------------------------------------------ the record

    @Test
    void oneRowForEachRequestWithIdsParametersRowsAndBytes() throws Exception {
        port.service = (request, response) -> {
            port.clock.plus(Duration.ofMillis(5));
            ReadOnlyApiPort.json(response, 200, "{\"sections\":[{\"rules\":[{},{}]},{\"rules\":[{}]}],\"total\":900}");
        };
        var answer = port.get("/api/v2/policy/policies/policy%201?page=2&q=web");
        Usage row = port.last();
        assertEquals(1, port.rows.size());
        assertEquals(List.of("account-1", port.minted.keyId(), "192.0.2.10", "GET", "/api/v2/policy/policies/*", List.of("policy 1"),
                "{\"page\":\"2\",\"q\":\"web\"}", "OK", 200, 3, (long) answer.getContentAsByteArray().length, 1),
                List.of(row.accountId(), row.keyId(), row.clientAddress(), row.method(), row.route(), row.routeIds(),
                        row.parametersJson(), row.result(), row.status(), row.rows(), row.bytes(), row.requests()));

        var head = port.send(port.request("HEAD", "/api/v2/policy/policies/one"));
        assertEquals(200, head.getStatus());
        assertEquals(0, head.getContentAsByteArray().length);
        assertEquals("HEAD", port.last().method());
        assertEquals(0, port.last().bytes());
        assertNull(port.last().rows());

        assertEquals(403, port.get("/unknown/path").getStatus());
        assertNull(port.last().route(), "the text of an unknown path is not stored");
        assertEquals(List.of(), port.last().routeIds());
        assertEquals(3, port.rows.size());
        verify(port.repository, times(1)).firstUse(eq("api:account-1"), eq(port.minted.keyId()), eq("192.0.2.10"));
    }

    @Test
    void noRecordNoAnswerForAnAcceptedAndForARefusedRequest() throws Exception {
        port.recordFails = new IllegalStateException("synthetic");
        for (String target : List.of("/devices", "/unknown", "/devices?x=1")) {
            var answer = port.get(target);
            assertEquals(503, answer.getStatus(), target);
            assertEquals("{\"error\":\"API_NOT_RECORDED\"}", answer.getContentAsString(), target);
        }
        assertEquals(503, port.get("/devices", header("Authorization", "Bearer x")).getStatus());
        port.recordFails = null;
        assertEquals(200, port.get("/devices").getStatus());

        var other = new ReadOnlyApiPort();
        doThrow(new IllegalStateException("synthetic")).when(other.repository).firstUse(any(), any(), any());
        assertEquals(503, other.get("/devices").getStatus());
        assertEquals(List.of(), other.served, "nothing is read for a key whose first use cannot be stored");
    }

    @Test
    void refusalsAboveTheLimitsOfAMinuteShareOneRowWithTheirExactNumber() throws Exception {
        var unknown = header("Authorization", "Bearer none");
        for (int i = 0; i < 100; i++) port.get("/devices", unknown);
        assertEquals(60, port.rows.size(), "60 a minute from one address, one by one");
        for (int i = 0; i < 70; i++) assertEquals(200, port.get("/devices/one").getStatus());
        assertEquals(130, port.rows.size(), "accepted requests are never summed up");
        port.clock.plus(Duration.ofMinutes(1));
        port.recorder.storeEndedMinutes();
        Usage summary = port.last();
        assertEquals(131, port.rows.size());
        assertEquals(List.of("REFUSALS_SUMMED", 40), List.of(summary.result(), summary.requests()));
        assertNull(summary.accountId());
        assertNull(summary.clientAddress());
        assertEquals(java.time.Instant.parse("2026-12-30T10:00:00Z"), summary.occurredAt());

        // 600 a minute from all addresses together.
        int before = port.rows.size();
        for (int address = 0; address < 13; address++) {
            for (int i = 0; i < 50; i++) port.get("/devices", header("X-Forwarded-For", "198.51.100." + (100 + address)));
        }
        assertEquals(before + 600, port.rows.size());
        port.recorder.destroy();
        assertEquals(50, port.last().requests(), "the running minute is stored when the service stops");
    }

    @Test
    void aSummaryRowThatCannotBeStoredIsKeptAndMeanwhileNoRefusalPassesUnrecorded() throws Exception {
        var unknown = header("Authorization", "Bearer none");
        for (int i = 0; i < 61; i++) port.get("/devices", unknown);
        port.recordFails = new IllegalStateException("synthetic");
        port.clock.plus(Duration.ofMinutes(1));
        assertEquals(503, port.get("/devices", unknown).getStatus());
        port.recordFails = null;
        port.recorder.storeEndedMinutes();
        assertEquals("REFUSALS_SUMMED", port.last().result());
        assertEquals(1, port.last().requests());
    }

    @Test
    void valuesAreCutCleanedAndNeverHoldAKey() throws Exception {
        String secret = port.key.substring(21);
        assertEquals(200, port.get("/api/v2/ipam/networks?description=" + "a".repeat(250)).getStatus());
        assertEquals("{\"description\":\"" + "a".repeat(200) + "\"}", port.last().parametersJson());
        assertEquals(200, port.get("/api/v2/ipam/networks?description=a%0d%0ab%7f").getStatus());
        assertEquals("{\"description\":\"ab\"}", port.last().parametersJson());
        for (String target : List.of("/devices/" + port.key, "/devices/" + secret, "/api/v2/ipam/networks?description=x" + port.key,
                "/api/v2/ipam/networks?description=" + secret, "/" + port.key, "/devices?" + port.key + "=1")) {
            assertTrue(port.get(target).getStatus() >= 400, "refused before anything looks it up");
        }
        port.get("/api/v2/ipam/networks?description=owk_old");
        assertEquals("{\"description\":\"[key removed]\"}", port.last().parametersJson());
        for (Usage row : port.rows) {
            String all = row.routeIds() + row.parametersJson() + row.route() + row.method() + row.clientAddress() + row.result();
            assertFalse(all.contains(secret) || all.contains("owk_") || all.contains(port.minted.digest()));
        }
        assertFalse(port.rows.toString().contains(port.minted.keyId()), "a printed row says nothing");
    }

    @Test
    void noKeyIsInALogOrAnAnswerWhenSomethingFails() throws Exception {
        List<String> logged = java.util.Collections.synchronizedList(new ArrayList<>());
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                logged.add(record.getMessage() + java.util.Arrays.toString(record.getParameters()) + record.getThrown());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger logger = Logger.getLogger("com.securityexpert.nexus.ui2.service.apiaccount");
        logger.addHandler(handler);
        try {
            port.service = (request, response) -> {
                throw new IllegalStateException("failed for " + port.key);
            };
            assertEquals("{\"error\":\"API_ANSWER_FAILED\"}", port.get("/devices").getContentAsString());
            port.recordFails = new IllegalStateException("failed for " + port.key);
            assertEquals(503, port.get("/devices").getStatus());
            when(port.repository.check(any(), any())).thenThrow(new IllegalStateException("failed for " + port.key));
            assertEquals(503, port.get("/devices").getStatus());
        } finally {
            logger.removeHandler(handler);
        }
        assertTrue(logged.size() >= 3, "the failures are logged");
        assertFalse(logged.toString().contains(port.key.substring(21)));
    }

    // ------------------------------------------------------------------ the answer

    @Test
    void anAnswerAboveTheSizeLimitIs413AndRecorded() throws Exception {
        var small = new ReadOnlyApiPort(ReadOnlyApiPort.settings(2, 8, 1, 200_000));
        small.service = (request, response) -> ReadOnlyApiPort.json(response, 200, "{\"x\":\"" + "a".repeat(199_992) + "\"}");
        var fits = small.get("/devices/one");
        assertEquals(200, fits.getStatus());
        assertEquals(200_000, fits.getContentAsByteArray().length);
        small.service = (request, response) -> ReadOnlyApiPort.json(response, 200, "{\"x\":\"" + "a".repeat(199_993) + "\"}");
        var large = small.get("/devices/one");
        assertEquals(413, large.getStatus());
        assertEquals("{\"error\":\"API_ANSWER_TOO_LARGE\"}", large.getContentAsString());
        assertEquals("ANSWER_TOO_LARGE", small.last().result());
        assertEquals(413, small.last().status());
    }

    @Test
    void withheldFieldsAreLeftOutAtEveryDepthAndTheRestIsUntouched() throws Exception {
        String kept = "{\"devices\":[{\"device_id\":\"0012\",\"n\":1.10,\"big\":123456789012345678901234567890,\"t\":\"\u00e7\\\"\\n\","
                + "\"deep\":{\"list\":[[],{},null,true,{\"a\":1}]}}],\"total\":1}";
        String sent = "{\"onboarding\":null,\"devices\":[{\"device_id\":\"0012\",\"job\":{\"hold\":[1,{\"x\":[]}]},\"n\":1.10,"
                + "\"big\":123456789012345678901234567890,\"t\":\"\u00e7\\\"\\n\",\"deep\":{\"last_job\":[{}],\"list\":[[],{},null,true,"
                + "{\"login_held\":true,\"a\":1}]}}],\"total\":1,\"hold\":{\"code\":\"X\"}}";
        port.service = (request, response) -> ReadOnlyApiPort.json(response, 200, sent);
        assertEquals(JSON.readTree(kept), JSON.readTree(port.get("/devices").getContentAsByteArray()));
        assertTrue(port.get("/devices").getContentAsString(java.nio.charset.StandardCharsets.UTF_8).contains("\"n\":1.10,"));
        assertEquals(1, port.last().rows());
        // The same in pieces of one byte, as a server may hand it over.
        port.service = (request, response) -> {
            for (byte one : sent.getBytes(java.nio.charset.StandardCharsets.UTF_8)) response.getOutputStream().write(one);
        };
        JsonNode slow = JSON.readTree(port.get("/devices").getContentAsByteArray());
        assertEquals(JSON.readTree(kept), slow);
    }

    @Test
    void whatIsNoAnswerOfTheListedRouteNeverLeaves() throws Exception {
        for (String body : List.of("<html>synthetic</html>", "{\"a\":1", "{} {}", "", "a,b\n1,2")) {
            port.service = (request, response) -> ReadOnlyApiPort.json(response, 200, body);
            var answer = port.get("/devices");
            assertEquals(500, answer.getStatus(), body);
            assertEquals("{\"error\":\"API_ANSWER_FAILED\"}", answer.getContentAsString());
        }
        port.service = (request, response) -> {
            request.setAttribute(org.springframework.web.servlet.HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE, "/devices/{id}/other");
            ReadOnlyApiPort.json(response, 200, "{}");
        };
        assertEquals(403, port.get("/devices/one").getStatus(), "Spring selected another handler than the list");
        port.service = (request, response) -> response.sendRedirect("https://example.invalid/");
        var redirect = port.get("/devices");
        assertEquals(500, redirect.getStatus());
        assertNull(redirect.getHeader("Location"));
    }

    @Test
    void aRefusalOfTheServiceGoesOnWithItsClosedCodeOnly() throws Exception {
        port.service = (request, response) -> ReadOnlyApiPort.json(response, 404, "{\"error\":\"NOT_FOUND\",\"message\":\"text\"}");
        var missing = port.get("/devices/one");
        assertEquals("404{\"error\":\"NOT_FOUND\"}", missing.getStatus() + missing.getContentAsString());
        assertEquals("NOT_FOUND", port.last().result());
        port.service = (request, response) -> ReadOnlyApiPort.json(response, 400, "{\"error\":\"free text with a name\"}");
        assertEquals("{\"error\":\"REQUEST_REFUSED\"}", port.get("/devices/one").getContentAsString());
        assertEquals("REQUEST_INVALID", port.last().result());
        port.service = (request, response) -> {
            response.setHeader("Retry-After", "7");
            ReadOnlyApiPort.json(response, 503, "{\"error\":\"POLICY_BUSY\"}");
        };
        var busy = port.get("/api/v2/policy/policies/one");
        assertEquals("503{\"error\":\"POLICY_BUSY\"}7", busy.getStatus() + busy.getContentAsString() + busy.getHeader("Retry-After"));
        assertEquals("BUSY", port.last().result());
        port.service = (request, response) -> {
            throw new IllegalStateException(new SQLTransientConnectionException("synthetic"));
        };
        var database = port.get("/devices");
        assertEquals("503{\"error\":\"DATABASE_BUSY\"}", database.getStatus() + database.getContentAsString());
        assertEquals("BUSY", port.last().result());
    }
}
