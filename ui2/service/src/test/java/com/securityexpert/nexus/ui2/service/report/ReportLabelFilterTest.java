package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.service.policy.PolicyLabelFilter;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/** Reports filtered by label (PO 2026-12-23): the parameter, the narrowed counts, the header and the refusals. Synthetic data only. */
class ReportLabelFilterTest {

    static final String PURPOSE = "10000000-0000-0000-0000-000000000001";
    static final String DMZ = "20000000-0000-0000-0000-000000000001";
    static final String ACTOR = "synthetic-secadmin";

    @TempDir Path root;
    InMemoryReportRunStore runs;
    ReportService service;
    /** The labels in use; replaced to retire one. */
    final AtomicReference<Map<String, Object>> catalog = new AtomicReference<>(Map.of("groups", List.of(
            Map.of("id", PURPOSE, "name", "Purpose", "labels", List.of(Map.of("id", DMZ, "name", "DMZ"))))));

    static Set<String> only(Collection<String> population, String kept) {
        Set<String> out = new LinkedHashSet<>(population);
        out.retainAll(Set.of(kept));
        return out;
    }

    private ReportService build(InMemoryReportRunStore store) {
        return new ReportService(new ReportFixtures.Data(), store, ReportServiceTest.store(root), ReportFixtures.masker(),
                ReportServiceTest.direct(), new ReportAccess(ReportServiceTest.rbac(), new ActionRegistry()),
                Clock.fixed(Instant.now(), ZoneOffset.UTC));
    }

    @BeforeEach
    void setUp() {
        runs = new InMemoryReportRunStore();
        service = build(runs).withLabelFilter(PolicyLabelFilter.over(masked -> catalog.get(),
                (ids, labels) -> Set.of(), (ids, labels) -> only(ids, "dev-a")));
    }

    private ReportParameters params(ReportTemplate t, String labels) {
        return ReportParameters.parse(t, null, null, null, service.now()).withLabels(t, labels);
    }

    private ReportDocument preview(ReportTemplate t, String labels) {
        return service.preview(ACTOR, false, t, params(t, labels), ProjectionMode.MASKED);
    }

    @Test
    void aDeviceReportCountsOnlyTheDevicesThatPassAndNamesTheFilterInItsHeader() {
        var all = preview(ReportTemplate.RPT_03, "");
        var filtered = preview(ReportTemplate.RPT_03, DMZ);

        assertTrue(ReportFixtures.rows(all, "targets").size() > 1);
        assertEquals(1, ReportFixtures.rows(filtered, "targets").size());
        assertEquals("1", ReportFixtures.kpis(filtered, "coverage").get("Backup targets"));
        // every size alert of the fixture belongs to a device outside the filter
        assertFalse(ReportFixtures.rows(all, "size_alerts").isEmpty());
        assertTrue(ReportFixtures.rows(filtered, "size_alerts").isEmpty());
        assertTrue(filtered.parameters().get(ReportParameters.LABELS).contains("DMZ"), filtered.parameters().toString());
        assertFalse(filtered.parameters().containsKey(ReportParameters.LABEL_IDS));
        assertTrue(filtered.notices().get(0).startsWith("Filtered by label: "), filtered.notices().toString());
        assertTrue(filtered.notices().get(0).contains("1 of 5 registered devices"), filtered.notices().get(0));
    }

    @Test
    void withNoLabelChosenTheReportIsTheOneItWas() {
        var plain = build(new InMemoryReportRunStore());
        for (ReportTemplate t : List.of(ReportTemplate.RPT_02, ReportTemplate.RPT_03, ReportTemplate.RPT_17)) {
            var parameters = ReportParameters.parse(t, null, null, null, plain.now());
            assertEquals(parameters, parameters.withLabels(t, null));
            assertEquals(parameters, parameters.withLabels(t, " , "));
            var without = plain.preview(ACTOR, false, t, parameters, ProjectionMode.MASKED);
            var wired = service.preview(ACTOR, false, t,
                    ReportParameters.parse(t, null, null, null, service.now()), ProjectionMode.MASKED);
            assertEquals(without.parameters().keySet(), wired.parameters().keySet(), t.id());
            assertEquals(without.notices(), wired.notices(), t.id());
            assertEquals(without.sections(), wired.sections(), t.id());
        }
    }

    @Test
    void everyDeviceReportNamesNoFirewallOutsideTheFilter() {
        for (ReportTemplate t : ReportTemplate.values()) {
            if (t.labelTargets() != ReportTemplate.LabelTargets.DEVICE) continue;
            var filtered = preview(t, DMZ);
            var named = filtered.sections().stream().flatMap(s -> s.tables().stream()).flatMap(table -> table.rows().stream())
                    .flatMap(List::stream).filter(c -> c.kind() == ReportDocument.CellKind.DEVICE)
                    .map(ReportDocument.Cell::text).collect(java.util.stream.Collectors.toSet());
            assertTrue(named.size() <= 1, t.id() + " " + named);
            assertTrue(filtered.notices().get(0).contains("1 of 5 registered devices"), t.id());
        }
    }

    @Test
    void theRunKeepsTheChosenIdsAndALabelRemovedSinceIsRefusedWithNoRunRow() {
        var row = service.submit(ACTOR, false, ReportTemplate.RPT_03, params(ReportTemplate.RPT_03, DMZ),
                ProjectionMode.MASKED, ReportFormat.CSV);
        assertEquals("SUCCEEDED", row.state());
        assertTrue(row.parametersJson().contains(DMZ), row.parametersJson());
        assertTrue(row.parametersJson().contains("DMZ"), row.parametersJson());

        catalog.set(Map.of("groups", List.of()));
        var refused = assertThrows(ReportService.Refusal.class, () -> preview(ReportTemplate.RPT_03, DMZ));
        assertEquals(PolicyLabelFilter.UNKNOWN_LABEL, refused.code());
        assertEquals(PolicyLabelFilter.UNKNOWN_LABEL_MESSAGE, refused.getMessage());
        assertThrows(ReportService.Refusal.class, () -> service.submit(ACTOR, false, ReportTemplate.RPT_03,
                params(ReportTemplate.RPT_03, DMZ), ProjectionMode.MASKED, ReportFormat.CSV));
        assertEquals(1, runs.rows.size(), "no run row for a refused choice");
    }

    @Test
    void aReportThatCannotBeFilteredRefusesTheParameterAndWithoutTheLabelReadsNothingIsBuilt() {
        for (ReportTemplate t : ReportTemplate.values()) {
            if (t.labelTargets() != ReportTemplate.LabelTargets.NONE) continue;
            var base = ReportParameters.parse(ReportTemplate.RPT_03, null, null, null, service.now());
            var refused = assertThrows(ReportParameters.Invalid.class, () -> base.withLabels(t, DMZ), t.id());
            assertEquals("This report takes no label filter", refused.getMessage());
        }
        var unwired = build(runs);
        var refused = assertThrows(ReportService.Refusal.class, () -> unwired.preview(ACTOR, false, ReportTemplate.RPT_03,
                params(ReportTemplate.RPT_03, DMZ), ProjectionMode.MASKED));
        assertEquals("LABELS_UNAVAILABLE", refused.code());
        assertTrue(runs.rows.isEmpty());
    }
}
