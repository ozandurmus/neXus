package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.CleanupValues;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository.Settings;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/**
 * The V465 protected sites setting: empty by default, chosen from the IPAM locations, active non-Test networks smaller than
 * /16 protect, a failed list read is UNREADABLE (never "none"), security_admin writes it, and aiview sees counts only.
 * Synthetic locations and documentation or private addresses only.
 */
class ProtectedSitesSettingTest {
    private static final String SITE_A = "SITE-TEST-A", SITE_B = "SITE-TEST-B", GONE = "SITE-TEST-GONE";
    private static final Instant T0 = Instant.parse("2026-12-01T12:00:00Z");

    private Settings stored;
    private boolean failSettings;
    private final List<String> writes = new ArrayList<>();
    private final IpamNetworkRepository ipam = mock(IpamNetworkRepository.class);
    private PolicyScheduleSettingsService settings;
    private ProtectedSitesService sites;
    private PolicyScheduleSettingsController controller;
    private String role;

    @BeforeEach
    void setUp() {
        stored = new Settings(14, 180, T0, "policy-schedule-settings-migration");
        settings = new PolicyScheduleSettingsService(new PolicyScheduleSettingsService.Store() {
            @Override public Settings read() {
                if (failSettings) throw new IllegalStateException("database unavailable");
                return stored;
            }
            @Override public Settings write(String actor, Integer days, Integer unused, Integer stale, Integer old) {
                writes.add("without sites");
                return stored;
            }
            @Override public Settings write(String actor, Integer days, Integer unused, Integer stale, Integer old, Integer cap,
                    CleanupValues cleanup, List<String> names) {
                writes.add(actor + ":" + names);
                stored = new Settings(14, unused == null ? stored.unusedDays() : unused, 24, 7, 200, CleanupValues.DEFAULTS, names, T0, actor);
                return stored;
            }
        }, Clock.fixed(T0, ZoneOffset.UTC));
        var rows = List.of(network("198.51.100.0/24", SITE_A, null, false), network("10.0.0.0/8", SITE_A, null, false),
                network("192.0.2.0/24", SITE_A, "Test", false), network("10.7.7.0/24", SITE_B, "Production", false),
                network("10.8.8.0/24", SITE_B, null, true), network("10.9.9.0/24", null, null, false));
        when(ipam.all()).thenReturn(rows);
        when(ipam.revision()).thenReturn("r1");
        sites = new ProtectedSitesService(settings::protectedSites, () -> ipam);
        var rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.empty(), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any(Instant.class))).thenAnswer(call ->
                ((Set<?>) call.getArgument(1)).contains(role) ? permitted : denied);
        controller = new PolicyScheduleSettingsController(settings, new ActionRegistry(), rbac);
        controller.setProtectedSitesService(sites);
    }

    private static IpamNetworkRepository.Network network(String block, String location, String environment, boolean disabled) {
        var attributes = new IpamNetworkRepository.Attributes(null, null, environment, null, null, null, location, null, null, null);
        var none = IpamNetworkRepository.Assigned.NONE;
        return new IpamNetworkRepository.Network(block, IpamNetworkRepository.SOURCE_CSV,
                new IpamNetworkRepository.ImportRow("default", block, disabled, null, null, attributes), none, none, none, null, null,
                environment, null, T0, null);
    }

    private static long address(int a, int b, int c, int d) {
        return ((long) a << 24) | (b << 16) | (c << 8) | d;
    }

    private static boolean covers(ProtectedSites protectedSites, int a, int b, int c) {
        return protectedSites.covers(address(a, b, c, 1), address(a, b, c, 1));
    }

    private void choose(String... names) {
        stored = new Settings(14, 180, 24, 7, 200, CleanupValues.DEFAULTS, List.of(names), T0, "actor");
    }

    private MockHttpServletRequest request(String roleToken, boolean replayViewer) {
        role = roleToken;
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-" + roleToken);
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static Map<String, Object> body(Object value) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("protected_sites", value);
        return body;
    }

    @Test void anEmptySettingIsNotSetAndDoesNotReadTheList() {
        assertEquals(ProtectedSites.State.NOT_SET, sites.current().state());
        verify(ipam, never()).all();
    }

    @Test void aChosenSiteProtectsItsSmallNetworksButNoSlash8AndNoTestNetwork() {
        choose(SITE_A);
        var current = sites.current();
        assertEquals(ProtectedSites.State.SET, current.state());
        assertTrue(covers(current, 198, 51, 100), "a contained object");
        assertFalse(covers(current, 10, 1, 1), "a /8 protects nothing");
        assertFalse(covers(current, 192, 0, 2), "a Test network protects nothing");
        assertFalse(covers(current, 10, 7, 7), "another site");
        choose(SITE_B);
        assertTrue(covers(sites.current(), 10, 7, 7));
        assertFalse(covers(sites.current(), 10, 8, 8), "a disabled network");
    }

    @Test void theRangesAreBuiltOncePerImportAndPerChoice() {
        choose(SITE_A);
        var first = sites.current();
        assertTrue(first == sites.current(), "same list, same choice");
        verify(ipam, times(1)).all();
        choose(SITE_B);
        assertFalse(first == sites.current(), "a new choice");
        verify(ipam, times(1)).all();
        when(ipam.revision()).thenReturn("r2");
        sites.current();
        verify(ipam, times(2)).all();
    }

    @Test void aFailedReadIsUnreadableAndTheDecisionsStillAnswer() {
        var query = new PolicyQueryService(mock(TransactionBoundary.class), new ObjectMapper(), new TopologyNamePseudonymizer(new byte[32]));
        query.setProtectedSitesService(sites);
        var snapshot = new PolicySnapshot(new PolicySnapshot.Metadata("p1", "s1", "MGR-BRAVO-01", "CP", "c1", "DOM-TANGO-01", "POL-ALPHA-01",
                T0.toString(), "a1", List.of()), List.of(), Map.of());
        assertEquals("NOT_SET", decisionsSites(query, snapshot));
        choose(SITE_A);
        assertEquals("SET", decisionsSites(query, snapshot));
        when(ipam.revision()).thenThrow(new IllegalStateException("database unavailable"));
        assertThrows(IllegalStateException.class, sites::current);
        assertEquals("UNREADABLE", decisionsSites(query, snapshot));
        failSettings = true;
        assertThrows(IllegalStateException.class, sites::current, "an unreadable choice is never none");
        assertEquals("UNREADABLE", decisionsSites(query, snapshot));
    }

    private static String decisionsSites(PolicyQueryService query, PolicySnapshot snapshot) {
        return new ObjectMapper().valueToTree(query.ruleDecisions(snapshot, "", 0, "", 180, false).body()).path("protectedSites").asText();
    }

    @Test void theReadListsTheLocationsWithTheirCountsAndKeepsAChosenNameTheListLost() {
        choose(SITE_A, GONE);
        var view = controller.read(request(RoleToken.OPERATOR, false)).getBody();
        assertEquals(List.of(SITE_A, GONE), view.get("protected_sites"));
        assertEquals(2, view.get("protected_sites_count"));
        assertEquals(2, view.get("protected_site_location_count"), "a network without a location is left out");
        assertEquals(1, view.get("protected_site_networks"), "only the /24 that is not Test");
        assertEquals(1, view.get("protected_sites_not_in_list"));
        assertEquals(List.of(
                Map.of("name", SITE_A, "networks", 3, "protecting_networks", 1, "in_list", true),
                Map.of("name", SITE_B, "networks", 1, "protecting_networks", 1, "in_list", true),
                Map.of("name", GONE, "networks", 0, "protecting_networks", 0, "in_list", false)), view.get("protected_site_options"));
    }

    @Test void anUnreadableListGivesNoCountsAndAnUnreadableChoiceSaysSo() {
        choose(SITE_A);
        when(ipam.revision()).thenThrow(new IllegalStateException("database unavailable"));
        var view = controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody();
        assertEquals(false, view.get("ipam_locations_readable"));
        assertNull(view.get("protected_site_networks"));
        assertNull(view.get("protected_site_location_count"));
        assertEquals(List.of(SITE_A), view.get("protected_sites"));
        failSettings = true;
        view = controller.read(request(RoleToken.SECURITY_ADMIN, false)).getBody();
        assertEquals(false, view.get("protected_sites_readable"));
        assertNull(view.get("protected_sites_count"));
    }

    @Test void aiviewSeesCountsOnlyAndCannotChangeTheSetting() {
        choose(SITE_A, GONE);
        var view = controller.read(request(RoleToken.SECURITY_ADMIN, true)).getBody();
        assertEquals(List.of(), view.get("protected_sites"));
        assertEquals(List.of(), view.get("protected_site_options"));
        assertEquals(2, view.get("protected_sites_count"));
        assertEquals(true, view.get("protected_sites_masked"));
        assertEquals(1, view.get("protected_site_networks"));
        assertEquals(false, view.get("can_write"));
        assertFalse(view.toString().contains("SITE-TEST"), "no location name reaches the masked view");
        assertEquals(403, controller.write(body(List.of()), request(RoleToken.SECURITY_ADMIN, true)).getStatusCode().value());
        assertTrue(writes.isEmpty());
    }

    @Test void onlyTheSecurityAdminWritesAListThatIsStrippedSortedAndAuditedOnce() {
        var refused = controller.write(body(List.of(SITE_A)), request(RoleToken.OPERATOR, false));
        assertEquals(403, refused.getStatusCode().value());
        assertTrue(writes.isEmpty());
        var answer = controller.write(body(List.of(" " + SITE_B + " ", SITE_A, SITE_B)), request(RoleToken.SECURITY_ADMIN, false));
        assertEquals(200, answer.getStatusCode().value());
        assertEquals(List.of(SITE_A, SITE_B), answer.getBody().get("protected_sites"));
        assertEquals(List.of("actor-" + RoleToken.SECURITY_ADMIN + ":[" + SITE_A + ", " + SITE_B + "]"), writes);
        assertEquals(200, controller.write(body(List.of(SITE_B, SITE_A)), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(1, writes.size(), "the same choice writes nothing");
        assertEquals(200, controller.write(body(List.of()), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
        assertEquals(List.of(), stored.protectedSites());
        // A name the list does not hold is accepted as typed; it is shown as not in the list.
        assertEquals(200, controller.write(body(List.of(GONE)), request(RoleToken.SECURITY_ADMIN, false)).getStatusCode().value());
    }

    @Test void aValueThatIsNotAListOfNamesStoresNothing() {
        List<String> many = new ArrayList<>();
        for (int i = 0; i <= 200; i++) many.add("SITE-TEST-" + i);
        for (Object bad : Arrays.asList(SITE_A, 1, true, null, List.of(1), List.of(" "), List.of("x".repeat(257)), List.of("a\nb"), many)) {
            var refused = controller.write(body(bad), request(RoleToken.SECURITY_ADMIN, false));
            assertEquals(400, refused.getStatusCode().value(), String.valueOf(bad));
            assertEquals("POLICY_SCHEDULE_SETTINGS_INVALID", refused.getBody().get("code"));
        }
        assertTrue(writes.isEmpty());
    }
}
