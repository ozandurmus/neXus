package com.securityexpert.nexus.ui2.service.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.platform.RoleToken;

class AccessPathServiceTest {

    private static final String QUERY = UUID.randomUUID().toString();
    private static final String RUN = UUID.randomUUID().toString();
    private static final Instant READ = Instant.parse("2026-12-23T10:00:00Z");

    private static final List<String> SECRETS = List.of("192.0.2.10", "198.51.100.20", "203.0.113.5", "FW-TANGO-04",
            "RTR-ALFA-01", "synthetic-rule-name", "synthetic-object", "synthetic-service", "synthetic-list",
            "synthetic query name", "0f0f0f0f-1111-2222-3333-444444444444");

    private static final class Store implements AccessPathStore {
        private final List<String> writes = new ArrayList<>();
        private boolean enabled = true;

        @Override public Optional<Settings> settings() {
            return Optional.of(new Settings("tufin.example", 443, enabled, "cred-1", READ));
        }

        @Override public void saveSettings(String actor, String host, int port, boolean on, String credentialReferenceId) {
            writes.add("settings");
        }

        @Override public List<Query> queries() {
            return List.of(query(QUERY).orElseThrow());
        }

        @Override public Optional<Query> query(String queryId) {
            return QUERY.equals(queryId) ? Optional.of(new Query(QUERY, "synthetic query name", List.of("192.0.2.10"),
                    List.of("198.51.100.20"), "any", READ, null)) : Optional.empty();
        }

        @Override public String create(String actor, String name, List<String> sources, List<String> destinations, String service) {
            writes.add("create");
            return QUERY;
        }

        @Override public boolean update(String actor, String queryId, String name, List<String> sources, List<String> destinations,
                String service) {
            return true;
        }

        @Override public boolean retire(String actor, String queryId) {
            return true;
        }

        @Override public Optional<String> queueRun(String actor, String queryId, String source) {
            writes.add("run:" + source);
            return Optional.of(RUN);
        }

        @Override public boolean resumeRun(String actor, String queryId, String runId) {
            return false;
        }

        @Override public Optional<String> openRun(String queryId) {
            return Optional.empty();
        }

        @Override public List<Run> runs(String queryId) {
            return List.of(run(RUN).orElseThrow());
        }

        @Override public Optional<Run> run(String runId) {
            return RUN.equals(runId) ? Optional.of(new Run(RUN, QUERY, "TUFIN", "DONE", null, "any", READ, READ, false, 1, 1, 0,
                    Map.of("BLOCKED", 1), 2, 3, READ, READ)) : Optional.empty();
        }

        @Override public List<Pair> pairs(String runId, int offset, int limit) {
            String detail = """
                    {"routes":[{"verdict":"BLOCKED","hops":[{"name":"RTR-ALFA-01","type":"router","vendor":"Synthetic"}],
                      "firewalls":[{"name":"FW-TANGO-04","vendor":"Checkpoint","mandatory":true,"verdict":"BLOCKS"}]}],
                     "blockingFirewalls":["FW-TANGO-04"],"pathIncomplete":false}
                    """;
            String values = "[{\"name\":\"synthetic-object\",\"type\":\"host\"},{\"name\":\"203.0.113.5\",\"type\":null},"
                    + "{\"name\":\"Any\",\"type\":null}]";
            RuleRow rule = new RuleRow("FW-TANGO-04", "Checkpoint", "BLOCKING", "12", "synthetic-rule-name",
                    "0f0f0f0f-1111-2222-3333-444444444444", values, false, values, false,
                    "[{\"name\":\"synthetic-service\",\"type\":\"service-tcp\"}]", false, "[]", "Drop", "synthetic-list",
                    "BLOCKS_REMAINING", false);
            return List.of(new Pair(1, "192.0.2.10", "198.51.100.20", "DONE", null, "BLOCKED", READ, detail, 2, 3, 0,
                    List.of(rule)));
        }

        @Override public boolean cancel(String actor, String runId) {
            return false;
        }

        @Override public Optional<Claim> claim(Duration lease) {
            throw new UnsupportedOperationException();
        }

        @Override public boolean proceed(Claim claim, Duration lease) {
            throw new UnsupportedOperationException();
        }

        @Override public List<PendingPair> pendingPairs(String runId) {
            throw new UnsupportedOperationException();
        }

        @Override public boolean savePair(Claim claim, Pair pair) {
            throw new UnsupportedOperationException();
        }

        @Override public void finish(Claim claim, String state, String failureCode) {
            throw new UnsupportedOperationException();
        }

        @Override public void release(Claim claim) {
            throw new UnsupportedOperationException();
        }
    }

    private final Store store = new Store();

    private AccessPathService service() {
        var certificates = new AccessPathService.Certificates() {
            @Override public List<HttpsCertificateTrustRepository.Entry> entries(String host, int port) {
                return List.of();
            }

            @Override public boolean accept(String host, int port, String pendingId, String actor) {
                return false;
            }
        };
        return new AccessPathService(store, certificates, "cred-1"::equals, new TopologyNamePseudonymizer(new byte[32]),
                new SubnetPreservingIpMasker(new byte[32]));
    }

    private static String json(Object body) throws Exception {
        return new ObjectMapper().writeValueAsString(body);
    }

    @Test
    void theUnmaskedAnswerNamesItsSourceReadTimeAndCounts() throws Exception {
        Map<String, Object> body = service().pairs(RUN, 0, false);
        assertEquals("TUFIN", body.get("source"));
        String text = json(body);
        for (String value : SECRETS.subList(0, 9)) assertTrue(text.contains(value), value);
        assertTrue(text.contains("\"readAt\":\"2026-12-23T10:00:00Z\""));
        assertTrue(text.contains("\"excludedUserRules\":2"));
        assertTrue(text.contains("\"ciscoListsIgnored\":3"));
        assertTrue(text.contains("\"pairsFailed\":0"));
    }

    @Test
    void theAiviewAnswerHoldsNoAddressNameOrRule() throws Exception {
        AccessPathService service = service();
        for (Map<String, Object> body : List.of(service.list(true, true), service.runs(QUERY, true), service.run(RUN, true),
                service.pairs(RUN, 0, true))) {
            String text = json(body);
            for (String value : SECRETS) assertFalse(text.contains(value), value);
            assertEquals("TUFIN", body.get("source"));
        }
        String pairs = json(service.pairs(RUN, 0, true));
        assertTrue(pairs.contains("\"name\":\"Any\""));
        assertTrue(pairs.contains("\"action\":\"Drop\""));
        assertEquals(false, service.list(true, true).get("canRun"));
    }

    @Test
    void withoutMaskersTheMaskedViewIsRefused() {
        var service = new AccessPathService(store, null, reference -> true, null, null);
        assertEquals(503, assertThrows(AccessPathService.Refusal.class, () -> service.pairs(RUN, 0, true)).status());
    }

    @Test
    void theConnectionIsForSecurityAdminOnlyAndRunningNeverForAiview() {
        ActionRegistry actions = new ActionRegistry(false);
        var settings = actions.find(ActionRegistry.ACCESS_PATH_SETTINGS).orElseThrow().requiredRoleTokens();
        assertEquals(java.util.Set.of(RoleToken.SECURITY_ADMIN), java.util.Set.copyOf(settings));
        var run = actions.find(ActionRegistry.ACCESS_PATH_REPORT_RUN).orElseThrow().requiredRoleTokens();
        assertEquals(java.util.Set.of(RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN), java.util.Set.copyOf(run));
        var read = actions.find(ActionRegistry.ACCESS_PATH_REPORT_READ).orElseThrow().requiredRoleTokens();
        assertFalse(read.contains(RoleToken.OPERATOR));
    }

    @Test
    void anInvalidQueryAndASwitchedOffConnectionAreRefusedBeforeAnyWrite() {
        AccessPathService service = service();
        assertEquals(400, assertThrows(AccessPathService.Refusal.class,
                () -> service.create("actor", "q", List.of("192.0.2.10"), List.of("198.51.100.20"), "tcp:22")).status());
        assertEquals(404, assertThrows(AccessPathService.Refusal.class, () -> service.start("actor", "not-an-id", null)).status());
        store.enabled = false;
        assertEquals(409, assertThrows(AccessPathService.Refusal.class, () -> service.start("actor", QUERY, null)).status());
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void aHostWithASchemeOrAPathIsRefused() {
        AccessPathService service = service();
        assertEquals(400, assertThrows(AccessPathService.Refusal.class,
                () -> service.saveSettings("actor", "https://tufin.example/x", 443, false, null, null)).status());
        assertEquals(400, assertThrows(AccessPathService.Refusal.class,
                () -> service.saveSettings("actor", "tufin.example", 443, true, "unknown-reference", null)).status());
        assertTrue(store.writes.isEmpty());
    }
}
