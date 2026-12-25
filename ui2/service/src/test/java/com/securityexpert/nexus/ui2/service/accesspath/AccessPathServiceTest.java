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
            "synthetic query name", "0f0f0f0f-1111-2222-3333-444444444444", "synthetic-group", "synthetic-inner",
            "synthetic-member", "203.0.113.77", "203.0.113.88", "2001:db8::7", "synthetic-fqdn.example", "4711");

    private static final String MEMBERS = """
            {"sources":{"total":2501,"members":[{"group":"synthetic-group","member":"synthetic-member","value":"203.0.113.77",
              "path":["synthetic-group","synthetic-inner"]},
              {"group":"","member":"203.0.113.88","value":"203.0.113.77 - 203.0.113.88","path":[]},
              {"group":"","member":"synthetic-member","value":"2001:db8::7","path":[]},
              {"group":"","member":"synthetic-member","value":"synthetic-fqdn.example","path":[]},
              {"group":"","member":"synthetic-member","value":null,"path":[]}]},
             "destinations":{"total":1,"members":[{"group":"","member":"synthetic-member","value":"203.0.113.88/29","path":[]}]},
             "services":{"total":1,"members":[{"group":"","member":"synthetic-service","value":"tcp 443","path":[]}]}}
            """;

    static final class Store implements AccessPathStore {
        final List<String> writes = new ArrayList<>();
        final List<String> actors = new ArrayList<>();
        boolean enabled = true;
        String reference = "cred-1";
        String state = "DONE";
        String failure;
        int failedPairs;
        List<Integer> unreadable = List.of(4);

        @Override public Optional<Settings> settings() {
            return Optional.of(new Settings("tufin.example", 443, enabled, reference, READ));
        }

        @Override public void saveSettings(String actor, String host, int port, boolean on, String credentialReferenceId) {
            writes.add("settings");
        }

        @Override public List<Query> queries() {
            return List.of(query(QUERY).orElseThrow());
        }

        @Override public Optional<Query> query(String queryId) {
            return QUERY.equals(queryId) ? Optional.of(new Query(QUERY, "synthetic query name", List.of("192.0.2.10"),
                    List.of("198.51.100.20"), "tcp:443", READ, null, "[[\"192.0.2.10\",\"198.51.100.20\",\"tcp:443\"],"
                    + "[\"203.0.113.5\",\"198.51.100.20\",\"udp:53\"]]",
                    unreadable)) : Optional.empty();
        }

        @Override public String create(String actor, String name, List<String> sources, List<String> destinations, String service,
                String accessesJson, List<Integer> unreadableLines) {
            writes.add("create");
            actors.add(actor);
            return QUERY;
        }

        @Override public boolean update(String actor, String queryId, String name, List<String> sources, List<String> destinations,
                String service, String accessesJson, List<Integer> unreadableLines) {
            return true;
        }

        @Override public void markUnsaved(String actor, String queryId) {
            writes.add("unsaved");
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
            return RUN.equals(runId) ? Optional.of(new Run(RUN, QUERY, "TUFIN", state, failure, "any", READ, READ, false, 1, 1,
                    failedPairs, Map.of("BLOCKED", 1), 2, 3, READ, READ)) : Optional.empty();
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
                    "BLOCKS_REMAINING", false, "4711", null, MEMBERS);
            return List.of(new Pair(1, "192.0.2.10", "198.51.100.20", "tcp:443", "DONE", null, "BLOCKED", READ, detail, 2, 3, 0,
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
        return new AccessPathService(store, new TopologyNamePseudonymizer(new byte[32]), new SubnetPreservingIpMasker(new byte[32]));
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
        for (String value : SECRETS.subList(11, SECRETS.size())) assertTrue(text.contains(value), value);
        assertTrue(text.contains("\"service\":\"tcp:443\""));
        assertTrue(text.contains("\"tufinRuleId\":\"4711\""));
        assertTrue(text.contains("\"total\":2501"));
        assertTrue(text.contains("\"firewallCount\":1"));
        Map<?, ?> pair = (Map<?, ?>) ((List<?>) body.get("pairs")).get(0);
        assertEquals("12", ((Map<?, ?>) ((List<?>) pair.get("blockingRules")).get(0)).get("ruleNumber"));
        assertEquals(List.of(), pair.get("permittingRules"));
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
        assertTrue(pairs.contains("\"value\":\"tcp 443\""), "a port is no identity");
        assertTrue(pairs.contains("\"value\":\"withheld\""), "what cannot be classified is withheld");
        assertTrue(pairs.contains("\"total\":2501"));
        assertEquals(false, service.list(true, true).get("canRun"));
    }

    @Test
    void theExportHoldsEveryPairAndItsMaskedFormNoAddressNameOrRule() throws Exception {
        AccessPathService service = service();
        assertTrue(service.runExists(RUN));
        assertFalse(service.runExists(UUID.randomUUID().toString()));
        String raw = json(service.export(RUN, false));
        assertTrue(raw.contains("synthetic query name"));
        assertTrue(raw.contains("synthetic-rule-name"));
        Map<String, Object> masked = service.export(RUN, true);
        String text = json(masked);
        for (String value : SECRETS) assertFalse(text.contains(value), value);
        assertEquals(1, ((List<?>) masked.get("pairs")).size());
        assertEquals("TUFIN", masked.get("source"));
    }

    @Test
    void anUnnamedCheckIsMarkedUnsavedAndASavedQueryIsNot() {
        AccessPathService service = service();
        service.create("actor", "Check", null, null, null, "192.0.2.10 198.51.100.20 TCP 443", false);
        assertEquals(List.of("create", "unsaved"), store.writes);
        store.writes.clear();
        service.create("actor", "Named", null, null, null, "192.0.2.10 198.51.100.20 TCP 443");
        assertEquals(List.of("create"), store.writes);
    }

    @Test
    void withoutMaskersTheMaskedViewIsRefused() {
        var service = new AccessPathService(store, null, null);
        assertEquals(503, assertThrows(AccessPathService.Refusal.class, () -> service.pairs(RUN, 0, true)).status());
    }

    @Test
    void theConnectionIsForSecurityAdminOnlyAndRunningNeverForAiview() {
        ActionRegistry actions = new ActionRegistry(false);
        var settings = actions.find(ActionRegistry.ACCESS_PATH_SETTINGS).orElseThrow().requiredRoleTokens();
        assertEquals(java.util.Set.of(RoleToken.SECURITY_ADMIN), java.util.Set.copyOf(settings));
        var run = actions.find(ActionRegistry.ACCESS_PATH_REPORT_RUN).orElseThrow().requiredRoleTokens();
        assertEquals(java.util.Set.of(RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN), java.util.Set.copyOf(run));
        // PO 2026-12-25: aiview compares stored results, and still never starts, cancels or retires a Tufin run.
        var compare = actions.find(ActionRegistry.ACCESS_PATH_COMPARISON_RUN).orElseThrow().requiredRoleTokens();
        assertEquals(java.util.Set.of(RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER),
                java.util.Set.copyOf(compare));
        var read = actions.find(ActionRegistry.ACCESS_PATH_REPORT_READ).orElseThrow().requiredRoleTokens();
        assertFalse(read.contains(RoleToken.OPERATOR));
    }

    @Test
    void anInvalidQueryAndASwitchedOffConnectionAreRefusedBeforeAnyWrite() {
        AccessPathService service = service();
        assertEquals(400, assertThrows(AccessPathService.Refusal.class,
                () -> service.create("actor", "q", List.of("192.0.2.10"), List.of("198.51.100.20"), "tcp:0", null)).status());
        assertEquals(404, assertThrows(AccessPathService.Refusal.class, () -> service.start("actor", "not-an-id", null)).status());
        store.enabled = false;
        assertEquals(409, assertThrows(AccessPathService.Refusal.class, () -> service.start("actor", QUERY, null)).status());
        assertTrue(store.writes.isEmpty());
    }

    @Test
    void aLineQueryIsShownWithAllItsAddresses() throws Exception {
        String list = json(service().list(false, true));
        assertTrue(list.contains("\"sources\":[\"192.0.2.10\",\"203.0.113.5\"]"), list);
        assertTrue(list.contains("\"service\":\"lines\""));
        assertTrue(list.contains("\"unreadableLines\":[4]"));
    }

    @Test
    void pastedLinesBecomeAQueryAndNoReadableLineNamesTheLines() {
        AccessPathService service = service();
        service.create("actor", "q", null, null, null, "192.0.2.10 198.51.100.20 TCP 443");
        assertEquals(List.of("create"), store.writes);
        var refusal = assertThrows(AccessPathService.Refusal.class,
                () -> service.create("actor", "q", null, null, null, "synthetic words\n192.0.2.10 TCP 443"));
        assertEquals(400, refusal.status());
        assertEquals("No line could be read. Unreadable lines: 1, 2.", refusal.getMessage());
    }
}
