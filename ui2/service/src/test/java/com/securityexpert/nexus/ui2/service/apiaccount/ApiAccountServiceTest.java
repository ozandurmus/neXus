package com.securityexpert.nexus.ui2.service.apiaccount;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Access;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Account;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.NewKey;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Settings;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** What the administration of API accounts accepts, answers and refuses; storage is ReadOnlyApiAccountStoreTest. Synthetic values. */
class ApiAccountServiceTest {

    private static final String ACTOR = "actor-synthetic";
    private static final String REASON = "Synthetic reason";

    private final ApiAccountRepository repository = mock(ApiAccountRepository.class);
    private final ApiAccessRepository usage = mock(ApiAccessRepository.class);
    private final ApiAccountService service = new ApiAccountService(repository, usage, actor -> "name of " + actor);

    @BeforeEach
    void stored() {
        when(repository.access()).thenReturn(new Access(false, 180, 180, "Starting value: off", "migration", Instant.EPOCH));
        when(repository.accounts()).thenReturn(List.of());
    }

    private static ApiAccountService.Entry entry(String... addresses) {
        return new ApiAccountService.Entry("Synthetic reporting system", "Trying the connection", "Synthetic person", null,
                List.of(addresses), null, null, null, null);
    }

    private static ApiAccountService.Entry reading(List<String> features) {
        return new ApiAccountService.Entry("Synthetic reporting system", "Trying the connection", "Synthetic person", "MASKED",
                List.of(), features, 600, 30, 4);
    }

    private static String code(org.junit.jupiter.api.function.Executable work) {
        return assertThrows(ApiAccountService.Refusal.class, work).code();
    }

    @Test
    void aKeyHasTheShapeOfTheContractAndOnlyItsDigestIsStored() throws Exception {
        Map<String, Object> answer = service.create(ACTOR, entry("192.0.2.10"), REASON);
        String key = new ObjectMapper().readTree(new ObjectMapper().writeValueAsString(answer)).get("key").asText();
        assertTrue(key.matches("owk_[0-9a-f]{16}_[A-Za-z0-9_-]{43}"), "the shape is read by position");
        assertEquals(answer.get("key_id"), key.substring(4, 20));

        var stored = ArgumentCaptor.forClass(NewKey.class);
        var settings = ArgumentCaptor.forClass(Settings.class);
        verify(repository).create(eq(ACTOR), eq((String) answer.get("account_id")), settings.capture(), stored.capture(),
                eq(REASON));
        assertEquals(key.substring(4, 20), stored.getValue().keyId());
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(key.getBytes(StandardCharsets.UTF_8))), stored.getValue().digest());

        // Printed anywhere but in the JSON of this answer, neither the key nor its digest shows.
        String printed = answer + " " + stored.getValue() + " " + ApiKeys.mint();
        assertFalse(printed.contains(key.substring(21)) || printed.contains(stored.getValue().digest()));
        assertFalse(ApiKeys.isIn(printed));

        assertFalse(settings.getValue().realNames(), "masked is the default");
        assertEquals(List.of(600, 30, 4), List.of(settings.getValue().requestsPerMinute(),
                settings.getValue().deviceListsPerMinute(), settings.getValue().parallelRequests()));
        assertNotEquals(ApiKeys.mint().digest(), ApiKeys.mint().digest());
    }

    @Test
    void addressesAreReadAsNetworksAndNeverLookedUp() {
        service.create(ACTOR, entry("192.0.2.10", " 198.51.100.77/24 ", "", "192.0.2.10/32", "2001:db8::7/64"), REASON);
        var settings = ArgumentCaptor.forClass(Settings.class);
        verify(repository).create(anyString(), anyString(), settings.capture(), any(), anyString());
        assertEquals(List.of("192.0.2.10/32", "198.51.100.0/24", "2001:db8:0:0:0:0:0:0/64"),
                settings.getValue().allowedAddresses());

        for (String bad : List.of("server.example", "192.0.2", "192.0.2.256", "192.0.2.010", "192.0.2.1/33", "192.0.2.1/",
                "192.0.2.1/-1", "192.0.2.1/24/2", "2001:db8::/129", "1:2", "::ffff:192.0.2.1", "a b")) {
            assertEquals("ADDRESS_NOT_READABLE", code(() -> service.create(ACTOR, entry(bad), REASON)), bad);
        }
    }

    @Test
    void anEmptyListAndAVeryWideNetworkAreWarnedAboutNotRefused() {
        service.create(ACTOR, entry("0.0.0.0/0"), REASON);
        when(repository.accounts()).thenReturn(List.of(account(), account("0.0.0.0/0", "192.0.0.0/16", "2001:db8::/32")));
        String view = service.view().toString();
        assertTrue(view.contains("NO_ADDRESS"));
        assertEquals(3, view.split("WIDE_NETWORK", -1).length, "two of the three networks are wide");
        assertTrue(view.contains("name of " + ACTOR));
    }

    @Test
    void whatAnAccountMayReadIsAClosedSetAndNothingUntilItIsChosen() {
        var settings = ArgumentCaptor.forClass(Settings.class);
        service.create(ACTOR, entry(), REASON);
        service.create(ACTOR, reading(List.of("POLICY", "IPAM", "POLICY")), REASON);
        verify(repository, org.mockito.Mockito.times(2)).create(anyString(), anyString(), settings.capture(), any(), anyString());
        assertEquals(List.of(), settings.getAllValues().get(0).allowedFeatures(), "nothing is chosen for the person");
        assertEquals(List.of("IPAM", "POLICY"), settings.getAllValues().get(1).allowedFeatures());

        when(repository.change(any(), any(), anyInt(), any(), any())).thenReturn(Outcome.DONE);
        service.change(ACTOR, "account", reading(null), 1, REASON);
        service.change(ACTOR, "account", reading(List.of()), 1, REASON);
        var changed = ArgumentCaptor.forClass(Settings.class);
        verify(repository, org.mockito.Mockito.times(2)).change(any(), any(), anyInt(), changed.capture(), any());
        assertEquals(null, changed.getAllValues().get(0).allowedFeatures(), "not sent: the stored ones stay");
        assertEquals(List.of(), changed.getAllValues().get(1).allowedFeatures());

        for (String bad : Arrays.asList("SESSIONS", "ipam", "", null)) {
            var refusal = assertThrows(ApiAccountService.Refusal.class,
                    () -> service.change(ACTOR, "account", reading(Arrays.asList("IPAM", bad)), 1, REASON));
            assertEquals(List.of(400, "FEATURE_UNKNOWN"), List.of(refusal.status(), refusal.code()));
            assertFalse(refusal.getMessage().contains("SESSIONS"), "the word is not repeated");
        }
        assertEquals("FEATURE_UNKNOWN", code(() -> service.create(ACTOR, reading(List.of("ALL")), REASON)));
    }

    @Test
    void theViewNamesTheFeaturesAndWarnsWhenNothingIsChosen() {
        when(repository.accounts()).thenReturn(List.of(account(), account("192.0.2.10/32")));
        List<?> accounts = (List<?>) service.view().get("accounts");
        assertEquals(List.of(), ((Map<?, ?>) accounts.get(0)).get("features"));
        assertTrue(((Map<?, ?>) accounts.get(0)).get("warnings").toString().contains("NO_FEATURE"));
        assertEquals(List.of("IPAM"), ((Map<?, ?>) accounts.get(1)).get("features"));
        assertEquals(List.of(), ((Map<?, ?>) accounts.get(1)).get("warnings"));
    }

    private static Account account(String... addresses) {
        return new Account("account-" + addresses.length, new Settings("Synthetic", "Synthetic", "Synthetic person", false,
                List.of(addresses), addresses.length == 0 ? List.of() : List.of("IPAM"), 600, 30, 4), false, 1, REASON, ACTOR, Instant.EPOCH, ACTOR, Instant.EPOCH, List.of());
    }

    @Test
    void everyWriteNeedsAReasonAndRefusesATextWithAKeyInIt() {
        assertEquals("REASON_REQUIRED", code(() -> service.create(ACTOR, entry(), " ")));
        assertEquals("REASON_REQUIRED", code(() -> service.rotate(ACTOR, "account", null)));
        assertEquals("REASON_REQUIRED", code(() -> service.revokeKey(ACTOR, "key", "")));
        assertEquals("REASON_REQUIRED", code(() -> service.revokeAccount(ACTOR, "account", null)));
        assertEquals("REASON_REQUIRED", code(() -> service.switchAccount(ACTOR, "account", true, null)));
        assertEquals("REASON_REQUIRED", code(() -> service.saveAccess(ACTOR, true, 180, null, null)));
        assertEquals("REASON_REQUIRED", code(() -> service.revokeAll(ACTOR, "x".repeat(501))));
        String pasted = "old key was " + ApiKeys.mint().key().text();
        assertEquals("TEXT_HOLDS_A_KEY", code(() -> service.revokeAll(ACTOR, pasted)));
        verifyNoInteractions(repository);
    }

    @Test
    void valuesOutsideTheRangesOfTheContractAreNotStored() {
        for (int[] limits : new int[][] {{0, 30, 4}, {6001, 30, 4}, {600, 0, 4}, {600, 601, 4}, {600, 30, 0}, {600, 30, 9}}) {
            assertTrue(code(() -> service.create(ACTOR, new ApiAccountService.Entry("Synthetic", "Synthetic", "Synthetic",
                    "MASKED", List.of(), List.of(), limits[0], limits[1], limits[2]), REASON)).endsWith("_INVALID"), Arrays.toString(limits));
        }
        // "Never" does not exist.
        for (Integer days : new Integer[] {null, 0, -1, 3651}) {
            assertEquals("KEY_VALIDITY_INVALID", code(() -> service.saveAccess(ACTOR, false, days, null, REASON)));
        }
        // A change replaces all values, so none may be left out and masked or real is never decided by silence.
        assertEquals("NAMES_INVALID", code(() -> service.change(ACTOR, "account", entry(), 1, REASON)));
        assertEquals("REVISION_REQUIRED", code(() -> service.change(ACTOR, "account", entry(), null, REASON)));
        verify(repository, never()).create(any(), any(), any(), any(), any());
        verify(repository, never()).change(any(), any(), anyInt(), any(), any());
    }

    @Test
    void outcomesOfTheStoreAreToldAndNoKeyIsAnsweredWhenNoneWasMade() {
        when(repository.rotate(any(), any(), any(), any())).thenReturn(Outcome.TWO_LIVE_KEYS);
        assertEquals("TWO_LIVE_KEYS", code(() -> service.rotate(ACTOR, "account", REASON)));
        when(repository.revokeKey(any(), any(), any())).thenReturn(Outcome.NOT_FOUND);
        assertEquals("NOT_FOUND", code(() -> service.revokeKey(ACTOR, "key", REASON)));
    }

    /** The controller on its own, behind the route gate whose table is route-authorization-platform-shared.golden.txt. */
    @Test
    void everyRoleButSecurityAdminAndAiviewIsRefusedOnEveryRoute() {
        var mocked = mock(ApiAccountService.class);
        when(mocked.view()).thenReturn(Map.of());
        var rbac = mock(RbacEvaluator.class);
        for (String role : RoleToken.values()) {
            when(rbac.evaluateAny(eq(role), any(), any())).thenAnswer(call -> new RbacEvaluator.Decision(
                    ((Set<?>) call.getArgument(1)).contains(role) ? AuthzOutcome.PERMITTED : AuthzOutcome.DENIED,
                    Optional.empty(), Optional.empty(), Optional.empty()));
        }
        var controller = new ApiAccountController(mocked, new ActionRegistry(true), rbac);
        for (String role : RoleToken.values()) {
            boolean admin = role.equals(RoleToken.SECURITY_ADMIN);
            for (var answer : everyRoute(controller, request(role, false))) {
                assertEquals(admin ? 200 : 403, answer.getStatusCode().value(), role);
                assertEquals("no-store", answer.getHeaders().getCacheControl(), role);
            }
        }
        for (MockHttpServletRequest refused : List.of(request(RoleToken.SECURITY_ADMIN, true), new MockHttpServletRequest())) {
            for (var answer : everyRoute(controller, refused)) assertEquals(403, answer.getStatusCode().value());
        }
    }

    private static MockHttpServletRequest request(String actor, boolean aiview) {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, actor);
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, aiview);
        return request;
    }

    private static List<ResponseEntity<Map<String, Object>>> everyRoute(ApiAccountController controller,
            MockHttpServletRequest request) {
        var account = new ApiAccountController.AccountRequest(null, null, null, null, null, null, null, null, null, null,
                null);
        var reason = new ApiAccountController.ReasonRequest(REASON);
        return List.of(controller.accounts(request), controller.create(account, request),
                controller.change("account", account, request),
                controller.switchAccount("account", new ApiAccountController.SwitchRequest(true, REASON), request),
                controller.rotate("account", reason, request), controller.revokeKey("key", reason, request),
                controller.revokeAccount("account", reason, request),
                controller.saveAccess(new ApiAccountController.AccessRequest(true, 180, 180, REASON), request),
                controller.revokeAll(reason, request), controller.usage(null, null, null, request));
    }

    @Test
    void theRetentionHasTheRangeOfTheContractAndMayBeLeftOut() {
        for (int days : new int[] {29, 731, 0}) {
            assertEquals("USAGE_RETENTION_INVALID", code(() -> service.saveAccess(ACTOR, false, 180, days, REASON)));
        }
        verify(repository, never()).saveAccess(any(), org.mockito.ArgumentMatchers.anyBoolean(), anyInt(), any(), any());
        service.saveAccess(ACTOR, false, 180, 30, REASON);
        verify(repository).saveAccess(ACTOR, false, 180, 30, REASON);
        service.saveAccess(ACTOR, false, 180, null, REASON);
        verify(repository).saveAccess(ACTOR, false, 180, null, REASON);
    }

    @Test
    void theUsageIsReadInPagesOfTwoHundredNewestFirst() {
        var row = new ApiAccessRepository.StoredUsage(7, new ApiAccessRepository.Usage(Instant.EPOCH, 3, "account", "0123456789abcdef",
                "192.0.2.10", "GET", "/devices/*", List.of("device-1"), "{\"page\":\"1\"}", "OK", 200, null, 10, 1));
        when(usage.usage(any())).thenReturn(java.util.Collections.nCopies(201, row));
        Map<String, Object> page = service.usage("account", "2026-12-30T10:00:00Z", 9L);
        assertEquals(200, ((List<?>) page.get("rows")).size());
        assertEquals(true, page.get("more"));
        verify(usage).usage(new ApiAccessRepository.UsageQuery("account", Instant.parse("2026-12-30T10:00:00Z"), 9L, 201));
        Map<?, ?> first = (Map<?, ?>) ((List<?>) page.get("rows")).get(0);
        assertEquals(Map.of("page", "1"), first.get("parameters"));
        assertEquals(List.of("device-1"), first.get("route_ids"));
        assertEquals("BEFORE_INVALID", code(() -> service.usage(null, "yesterday", null)));
    }
}
