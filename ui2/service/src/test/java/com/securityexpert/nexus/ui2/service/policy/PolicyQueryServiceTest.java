package com.securityexpert.nexus.ui2.service.policy;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.*;
import java.util.stream.IntStream;

class PolicyQueryServiceTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names);
    private PolicySnapshot snapshot() {
        var meta = new Metadata("policy-1", "source-1", "Synthetic manager", "CP", "domain-1", "Synthetic domain",
                "Synthetic policy", "2026-10-01T12:00:00Z", "artifact-1", List.of());
        var empty = new Cell(List.of(), false);
        var rules = IntStream.range(0, 5000).mapToObj(i -> new Rule("rule-" + i, "uuid-" + i, i + 1, "Synthetic rule " + i,
                true, empty, empty, empty, empty, "Accept", "Log", "Sensitive synthetic comment", Map.<String, List<String>>of())).toList();
        return new PolicySnapshot(meta, List.of(new Section("section-1", "Synthetic section", "CP access layer", null, rules)),
                Map.of("a", new PolicyObject("a", "Synthetic group", "group", List.of("b", "c"), List.of(), "RESOLVED"),
                        "b", new PolicyObject("b", "Synthetic nested", "group", List.of("a", "c"), List.of(), "RESOLVED"),
                        "c", new PolicyObject("c", "Synthetic leaf", "address", List.of(), List.of("192.0.2.8"), "RESOLVED")));
    }
    @Test void immutableSnapshotRoundTripsAndPagesFiveThousandRules() throws Exception {
        var snapshot = mapper.readValue(mapper.writeValueAsString(snapshot()), PolicySnapshot.class);
        var body = mapper.valueToTree(query.page(snapshot, 24, "", false).body());
        assertEquals(5000, body.path("total").asInt());
        assertEquals(200, body.path("sections").get(0).path("rules").size());
        assertEquals("rule-4800", body.path("sections").get(0).path("rules").get(0).path("id").asText());
        assertEquals(0, mapper.valueToTree(query.page(snapshot, Integer.MAX_VALUE, "", false).body()).path("sections").get(0).path("rules").size());
    }
    @Test void aRuleWithoutAVendorUuidStillPages() {
        // Cisco ASA and FortiGate rules carry no vendor uuid: the page must render them with the identity fallback.
        var meta = new Metadata("policy-asa", "source-1", "Synthetic manager", "ASA", "single", "single",
                "ASA access rules", "2026-11-17T12:00:00Z", "artifact-1", List.of());
        var empty = new Cell(List.of(), false);
        var rule = new Rule("rule-1", null, 1, "Synthetic rule", true, empty, empty, empty, empty, "Accept", "Log", "",
                Map.<String, List<String>>of());
        var snapshot = new PolicySnapshot(meta, List.of(new Section("section-1", "Synthetic section", "ASA access list", null, List.of(rule))), Map.of());
        var body = mapper.valueToTree(query.page(snapshot, 0, "", false).body());
        assertEquals(1, body.path("total").asInt());
        assertTrue(body.path("sections").get(0).path("rules").get(0).path("identityFallback").asBoolean());
    }
    @Test void maskedSearchCannotBeUsedAsAnOracleForRawNamesOrComments() {
        var snapshot = snapshot();
        assertEquals(0, query.page(snapshot, 0, "Sensitive synthetic", true).body().get("total"));
        assertEquals(0, query.page(snapshot, 0, "Synthetic rule", true).body().get("total"));
        assertEquals(5000, query.page(snapshot, 0, "Sensitive synthetic", false).body().get("total"));
        assertEquals(1, query.page(snapshot, 0, names.maskPolicyName("rule", "Synthetic rule 42"), true).body().get("total"));
    }
    @Test void expandsSharedDagNodesButStopsCyclesAndMissingObjects() {
        var body = mapper.valueToTree(query.object(snapshot(), "a").body()).path("object");
        assertEquals("CYCLE", body.path("children").get(0).path("children").get(0).path("status").asText());
        assertEquals("RESOLVED", body.path("children").get(0).path("children").get(1).path("status").asText());
        assertEquals("RESOLVED", body.path("children").get(1).path("status").asText());
        assertEquals("UNRESOLVED", mapper.valueToTree(query.object(snapshot(), "missing").body()).path("object").path("status").asText());
    }    @Test void localPolicyBadgeSurvivesAIViewProjection() {
        var base = snapshot();
        var local = new PolicySnapshot(base.metadata(), List.of(new Section("local-1", "Local rules", "vsys1", null, List.of())), Map.of());
        var page = query.page(local, 0, "", true).body();
        assertEquals("LOCAL_FIREWALL", page.get("policyKind"));
        var masked = (Map<?, ?>) PolicyPrivacy.mask(page, "", names, new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]));
        assertEquals("LOCAL_FIREWALL", masked.get("policyKind"));
    }

    @Test void partialSnapshotFailureSurvivesPagingAndAIView() {
        var base = snapshot();
        var partial = new PolicySnapshot(base.metadata(), base.sections(), base.objects(),
            List.of(new CollectionFailure("layer-1", "access target=layer-1: TIMEOUT", "Synthetic layer", 4000),
                new CollectionFailure("nat-1", VENDOR_NAME_NOT_UNIQUE, "NAT", 0, UID_REJECTED)));
        // The record refuses a non-enum probe outcome; the AIView mask still turns any stray value into UNKNOWN.
        assertThrows(IllegalArgumentException.class, () -> new CollectionFailure("nat-2", VENDOR_NAME_NOT_UNIQUE, "NAT", 0, "unexpected-raw-text"));
        var body = query.page(partial, 0, "", true).body();
        var masked = mapper.valueToTree(PolicyPrivacy.mask(body, "", names,
            new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32])));
        assertEquals("layer-1", masked.path("failures").get(0).path("layerRef").asText());
        assertEquals(4000, masked.path("failures").get(0).path("offset").asInt());
        assertEquals(names.maskPolicyName("layerName", "Synthetic layer"), masked.path("failures").get(0).path("layerName").asText());
        assertEquals("access target=layer-1: TIMEOUT", masked.path("failures").get(0).path("reason").asText());
        assertTrue(masked.path("failures").get(0).path("natUidProbe").isNull());
        assertEquals(UID_REJECTED, masked.path("failures").get(1).path("natUidProbe").asText());
        var stray = mapper.valueToTree(PolicyPrivacy.mask(Map.of("natUidProbe", "unexpected-raw-text"), "", names,
            new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32])));
        assertEquals("UNKNOWN", stray.path("natUidProbe").asText());
    }

    @Test void numericPolicyLabelsAreMaskedAsWholeValuesOnly() {
        names.maskVirtualSystem("2", null);
        var body = Map.of("name", "2", "collectedAt", "2026-10-02T03:50:21Z",
                "id", "build-20261002-123", "total", 122);
        var masked = (Map<?, ?>) PolicyPrivacy.mask(body, "", names,
                new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]));
        assertEquals(names.maskPolicyName("name", "2"), masked.get("name"));
        for (String field : List.of("collectedAt", "id", "total")) assertEquals(body.get(field), masked.get(field));
    }

    @Test void incrementalStatusAndPendingReasonPassThroughAIViewWithoutLayerNames() {
        var masked = mapper.valueToTree(PolicyPrivacy.mask(Map.of("layer", 2, "layers", 5, "rulesFetched", 4000,
            "reason", "COLLECTION_PENDING", "layerName", "Synthetic layer"), "", names,
            new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32])));
        assertEquals(2, masked.path("layer").asInt());
        assertEquals(5, masked.path("layers").asInt());
        assertEquals(4000, masked.path("rulesFetched").asInt());
        assertEquals("COLLECTION_PENDING", masked.path("reason").asText());
        assertNotEquals("Synthetic layer", masked.path("layerName").asText());
    }

    @Test void catalogRuleCountsComeFromStoredSectionsAndSurviveAIView() throws Exception {
        var create = org.jooq.impl.DSL.using(org.jooq.SQLDialect.POSTGRES);
        String metadata = mapper.writeValueAsString(snapshot().metadata());
        List<String> sql = new ArrayList<>();
        var tx = new com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary(org.jooq.impl.DSL.using(
            new org.jooq.tools.jdbc.MockConnection(context -> {
                sql.add(context.sql());
                // the catalog read (id, row version, metadata), then one row per section of each policy not yet counted at its version
                return new org.jooq.tools.jdbc.MockResult[]{new org.jooq.tools.jdbc.MockResult(1, context.sql().contains("jsonb_array_elements")
                    ? create.fetchFromStringData(new String[]{"policy_id", "version", "vendor", "container", "name", "source", "inline_parent", "rules"},
                        new String[]{"policy-1", "v1", "CP", "DOM-1", "SEC-ALPHA", "CP access layer", "false", "5000"},
                        new String[]{"policy-1", "v1", "CP", "DOM-1", "NAT", "CP NAT rulebase", "false", "20"})
                    : create.fetchFromStringData(new String[]{"policy_id", "version", "metadata"}, new String[]{"policy-1", "v1", metadata}))};
            }), org.jooq.SQLDialect.POSTGRES));
        var catalog = new PolicyQueryService(tx, mapper, names).catalogViews();
        assertEquals("policy-1", catalog.get(0).get("id"));
        assertEquals(5020, catalog.get(0).get("ruleCount"), "the one number for code is the sum of the rulebases");
        // never one mixed total on a screen: access and NAT rules are counted apart (PO 2026-12-09, section 9 item 4)
        assertEquals(5000, catalog.get(0).get("accessRuleCount"));
        assertEquals(20, catalog.get(0).get("natRuleCount"));
        assertEquals(0, catalog.get(0).get("inlineLayerRuleCount"));
        var masked = mapper.valueToTree(PolicyPrivacy.mask(Map.of("policies", catalog), "", names,
            new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32])));
        assertEquals(5020, masked.path("policies").get(0).path("ruleCount").asInt());
        assertEquals(5000, masked.path("policies").get(0).path("accessRuleCount").asInt());
        assertEquals(20, masked.path("policies").get(0).path("natRuleCount").asInt());
        assertEquals("domain-1", masked.path("policies").get(0).path("containerId").asText());
        assertFalse(sql.get(0).contains("jsonb_array_elements"), "the catalog read never opens a snapshot document");
        assertTrue(sql.get(1).contains("jsonb_array_elements(snapshot->'sections')"));
        assertTrue(sql.get(1).contains("jsonb_array_length(s->'rules')"));
        // a second read at the same row version counts nothing again
        sql.clear();
        var service = new PolicyQueryService(tx, mapper, names);
        service.catalogViews();
        service.catalogViews();
        assertEquals(1, sql.stream().filter(q -> q.contains("jsonb_array_elements")).count());
    }

    /** UI review 2026-10-18 F-2: the tree (collection sources) and the container table (catalog) name a source alike. */
    @Test void policySourceNameIsTheSourceDevicesHostnameOnTreeTableAndSnapshot() throws Exception {
        var meta = new Metadata("policy-1", "source-1", "Panorama source-1", "PAN", "dg-1", "Synthetic group",
                "Synthetic policy", "2026-10-01T12:00:00Z", "artifact-1", List.of());
        String metadata = mapper.writeValueAsString(meta);
        var create = org.jooq.impl.DSL.using(org.jooq.SQLDialect.POSTGRES);
        var tx = new com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary(org.jooq.impl.DSL.using(
            new org.jooq.tools.jdbc.MockConnection(context -> new org.jooq.tools.jdbc.MockResult[]{new org.jooq.tools.jdbc.MockResult(1,
                context.sql().contains("jsonb_array_elements")
                    ? create.fetchFromStringData(new String[]{"policy_id", "version", "vendor", "container", "name", "source", "inline_parent", "rules"}, new String[]{"policy-1", "v1", "CP", "DOM-1", "SEC-ALPHA", "CP access layer", "false", "3"})
                    : context.sql().contains("pg_column_size")
                    ? create.fetchFromStringData(new String[]{"policy_id", "version", "metadata"}, new String[]{"policy-1", "v1", metadata})
                    : create.fetchFromStringData(new String[]{"metadata"}, new String[]{metadata}))}),
            org.jooq.SQLDialect.POSTGRES));
        var devices = mock(com.securityexpert.nexus.ui2.persistence.device.DeviceRepository.class);
        org.mockito.Mockito.when(devices.listNameIdentities()).thenReturn(List.of(
            new com.securityexpert.nexus.ui2.persistence.device.DeviceRepository.NameIdentity("source-1",
                Optional.of("synthetic-panorama"), Optional.empty())));
        var service = new PolicyQueryService(tx, mapper, names);
        service.setDeviceRepository(devices);

        var table = service.catalogViews();
        assertEquals("synthetic-panorama", table.get(0).get("sourceName"));
        var ips = new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]);
        var maskedTable = mapper.valueToTree(PolicyPrivacy.mask(Map.of("policies", table), "", names, ips));
        // The tree's source row as PolicyCollectionService builds it.
        var tree = Map.of("sources", List.of(Map.of("sourceId", "source-1",
            "sourceName", PolicySources.displayName(Optional.of("synthetic-panorama")), "vendor", "PAN")));
        var maskedTree = mapper.valueToTree(PolicyPrivacy.mask(tree, "", names, ips));
        String masked = maskedTree.path("sources").get(0).path("sourceName").asText();
        assertEquals(masked, maskedTable.path("policies").get(0).path("sourceName").asText());
        assertEquals(names.maskDeviceName("synthetic-panorama", null, "source-1"), masked);
        assertNotEquals(names.maskDeviceName("Panorama source-1", null), masked);
        // A device without a hostname reads as the tree's own fallback, never the stored "Panorama <id>" label.
        org.mockito.Mockito.when(devices.listNameIdentities()).thenReturn(List.of());
        service.setDeviceRepository(devices);
        assertEquals(PolicySources.UNNAMED, service.catalog().get(0).sourceName());
    }

    @Test void structuredAIViewQueryCannotProbeRawNamesIpsUsersOrZones() {
        var ips = new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32]);
        var query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);
        var base = snapshot(); var cell = new Cell(List.of("leaf"), false);
        var rule = new Rule("r1", "uuid-1", 1, "Synthetic rule", true, cell, cell, cell, cell, "Accept", "Log", "Synthetic comment",
                Map.of("from", List.of("Synthetic zone"), "source-user", List.of("Synthetic user")));
        var snapshot = new PolicySnapshot(base.metadata(), List.of(new Section("s1", "Pre rules", "Shared", null, List.of(rule))),
                Map.of("leaf", new PolicyObject("leaf", "Synthetic object", "address", List.of(), List.of("ipv4-address: 192.0.2.8"), "RESOLVED")));
        for (String q : List.of("source.ip='192.0.2.8'", "name='Synthetic rule'", "zone.from='Synthetic zone'", "user='Synthetic user'"))
            assertEquals(0, query.page(snapshot, 0, q, true).body().get("total"));
        assertEquals(1, query.page(snapshot, 0, "source.ip='" + ips.mask("192.0.2.8") + "' AND action='accept'", true).body().get("total"));
    }
    @Test void schedulesHistoryAndMetricsRetainSafeSemanticsAndMaskIdentityValues() {
        var schedule = Map.of("kind", "recurring", "timezone", "UTC", "timezoneKnown", false,
                "windows", List.of(Map.of("days", List.of(1,2,3,4,5), "monthDays", List.of(), "start", "08:00", "end", "18:00")));
        var revision = Map.of("changeType", "modified", "changedBy", "Synthetic editor", "changedOn", "2026-10-01T12:00:00Z",
                "changes", List.of(Map.of("field", "source", "before", Map.of("refs", List.of(Map.of("id", "object-1", "name", "Synthetic object"))),
                        "after", Map.of("refs", List.of())), Map.of("field", "action", "before", "Accept", "after", "Drop")));
        var masked = mapper.valueToTree(PolicyPrivacy.mask(Map.of("schedule", schedule, "revisions", List.of(revision),
                "permissiveness", Map.of("level", "High", "reasons", List.of("Any source", "Any service"))), "", names,
                new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(new byte[32])));
        assertFalse(masked.toString().contains("Synthetic"));
        assertEquals("08:00", masked.path("schedule").path("windows").get(0).path("start").asText());
        assertEquals("High", masked.path("permissiveness").path("level").asText());
        assertEquals("modified", masked.path("revisions").get(0).path("changeType").asText());
        assertEquals("Drop", masked.path("revisions").get(0).path("changes").get(1).path("after").asText());
    }

    @Test void ruleSortOrdersAcrossPagesWithNullsLastPrimaryKeyTiebreakAndRejectsUnknownColumns() {
        var meta = snapshot().metadata();
        var empty = new Cell(List.of(), false);
        var r1 = new Rule("rule-b", "u-b", 1, "Bravo", true, empty, empty, empty, empty, "Accept", "Log", "",
                Map.of(), new HitCounts(10L, "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z", "mds", "2026-10-05T00:00:00Z", "low", List.of()));
        var r2 = new Rule("rule-a", "u-a", 2, "Bravo", true, empty, empty, empty, empty, "Drop", "Log", "",
                Map.of(), new HitCounts(50L, "2026-10-01T00:00:00Z", "2026-10-03T00:00:00Z", "mds", "2026-10-05T00:00:00Z", "medium", List.of()));
        var r3 = new Rule("rule-c", "u-c", 3, "", true, empty, empty, empty, empty, "Accept", "None", "",
                Map.of(), null);
        var snap = new PolicySnapshot(meta, List.of(new Section("s-1", "Access", "Layer", null, List.of(r1, r2, r3))), Map.of());

        // Default preserves evaluation order (rule-b #1, rule-a #2, rule-c #3).
        var defaultRules = mapper.valueToTree(query.page(snap, 0, "", false, "", 90, "", "").body()).path("sections").get(0).path("rules");
        assertEquals(List.of("rule-b", "rule-a", "rule-c"),
                List.of(defaultRules.get(0).path("id").asText(), defaultRules.get(1).path("id").asText(), defaultRules.get(2).path("id").asText()));

        // Name asc: equal "Bravo" rules tiebreak by primary key (rule-a before rule-b), blank name is null and goes last.
        var nameAsc = mapper.valueToTree(query.page(snap, 0, "", false, "", 90, "name", "asc").body()).path("sections").get(0).path("rules");
        assertEquals(List.of("rule-a", "rule-b", "rule-c"),
                List.of(nameAsc.get(0).path("id").asText(), nameAsc.get(1).path("id").asText(), nameAsc.get(2).path("id").asText()));

        // Usage asc and desc both keep null hitCounts last (rule-c last in both directions).
        var usageAsc = mapper.valueToTree(query.page(snap, 0, "", false, "", 90, "usage", "asc").body()).path("sections").get(0).path("rules");
        assertEquals(List.of("rule-b", "rule-a", "rule-c"),
                List.of(usageAsc.get(0).path("id").asText(), usageAsc.get(1).path("id").asText(), usageAsc.get(2).path("id").asText()));
        var usageDesc = mapper.valueToTree(query.page(snap, 0, "", false, "", 90, "usage", "desc").body()).path("sections").get(0).path("rules");
        assertEquals(List.of("rule-a", "rule-b", "rule-c"),
                List.of(usageDesc.get(0).path("id").asText(), usageDesc.get(1).path("id").asText(), usageDesc.get(2).path("id").asText()));

        // Sorting spans the whole 5000-rule snapshot before paging: number desc puts rule-4999 (#5000) first on page 0.
        var fullDesc = mapper.valueToTree(query.page(snapshot(), 0, "", false, "", 90, "number", "desc").body()).path("sections").get(0).path("rules");
        assertEquals("rule-4999", fullDesc.get(0).path("id").asText());

        assertThrows(IllegalArgumentException.class, () -> query.page(snap, 0, "", false, "", 90, "unknown", "asc"));
        assertThrows(IllegalArgumentException.class, () -> query.page(snap, 0, "", false, "", 90, "name", "sideways"));
        assertThrows(IllegalArgumentException.class, () -> query.page(snap, 0, "", false, "", 90, "", "asc"));
    }

}
