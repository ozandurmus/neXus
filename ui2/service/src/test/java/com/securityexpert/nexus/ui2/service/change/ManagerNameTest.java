package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Found;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Policy;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Rule;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** A rule change answer names a manager by the Policy page's hostname, never by its id. */
class ManagerNameTest {

    private static final String ID = "device-0001";
    private static final String UID = "aaaaaaaa-0000-4000-8000-000000000001";
    private static final Map<String, String> KNOWN = Map.of(ID, "MGR-TANGO-01");

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);

    @Test
    void theNameIsTheHostnameOrSaidToBeNotKnown() {
        assertEquals("MGR-TANGO-01", ManagerName.of(KNOWN, ID, ID));
        assertEquals("name not known", ManagerName.of(Map.of(), ID, "stored-name"));
        assertEquals("name not known", ManagerName.of(null, ID, ID));
        assertEquals("name not known", ManagerName.of(null, ID, ""));
        assertEquals("stored-name", ManagerName.of(null, ID, "stored-name"));
    }

    @Test
    void aJobsManagerIsNamedPlainAndMasked() {
        var part = new RuleChangeJobRepository.Part(1, "p1", "CP", ID, ID, "domain-one", "standard", null, true, "DELIVERED");

        var plain = new RuleChangeJobView(null, KNOWN).part(part, 1, 1);
        var masked = new RuleChangeJobView(names, KNOWN).part(part, 1, 1);

        assertEquals("MGR-TANGO-01", plain.manager());
        assertEquals(names.maskDeviceName("MGR-TANGO-01", null, ID), masked.manager());
        assertEquals(ID, masked.managerId(), "the stored id is what comparisons keep");
        assertEquals("name not known", new RuleChangeJobView(null, Map.of()).part(part, 1, 1).manager());
        assertEquals("name not known", new RuleChangeJobView(names, Map.of()).part(part, 1, 1).manager());
    }

    @Test
    void aResolvedListNamesTheManagerTheSameWay() {
        var found = new Found(List.of(new Policy("p1", "CP", ID, ID, "domain-1", "domain-one", "standard", false, 1,
                "2026-12-26T06:00:00Z")),
                List.of(new Rule("p1", 0, UID, "allow-web", 1, true, "Accept", "Network", "CP access layer")));
        var answer = RuleListResolver.resolve(RuleListResolver.parse(List.of(UID)), null, found, Map.of());

        String plain = new RuleListView(null, KNOWN).render(answer).toString();
        String masked = new RuleListView(names, KNOWN).render(answer).toString();
        String unknown = new RuleListView(null, Map.of()).render(answer).toString();

        assertTrue(plain.contains("manager=MGR-TANGO-01"), plain);
        assertFalse(plain.contains("manager=" + ID), plain);
        assertTrue(masked.contains("manager=" + names.maskDeviceName("MGR-TANGO-01", null, ID)), masked);
        assertFalse(masked.contains("MGR-TANGO-01"), masked);
        assertTrue(unknown.contains("manager=name not known"), unknown);
    }

    @Test
    void theExportedColumnsNameNoManager() {
        assertEquals(List.of("Domain", "Policy Package", "Rule UID"), RuleChangeExport.CP_COLUMNS);
        assertEquals(List.of("Device Group", "Rule Name"), RuleChangeExport.PAN_COLUMNS);
    }
}
