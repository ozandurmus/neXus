package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;

/** The rule reference both sides of the actor join compute: synthetic names only, no key material beyond zero bytes. */
class PanRuleRefTest {
    private static final String DG = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG-EXAMPLE']";
    private static final HostnameFingerprint KEY = HostnameFingerprint.fromBase64Key(Base64.getEncoder().encodeToString(new byte[32]));

    @Test void aDeviceGroupRulePathAndTheSnapshotSectionGiveTheSameReference() {
        var fromPath = PanRuleRef.fromPath(DG + "/pre-rulebase/security/rules/entry[@name='Rule-EXAMPLE']").orElseThrow();
        var fromSnapshot = PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule-EXAMPLE").orElseThrow();
        assertEquals(fromSnapshot, fromPath);
        assertEquals(PanRuleRef.hmac(KEY, fromSnapshot), PanRuleRef.hmac(KEY, fromPath));
        assertTrue(PanRuleRef.hmac(KEY, fromPath).matches("[0-9a-f]{64}"));
    }

    @Test void theSharedScopePostAndNatRulebasesAreDistinct() {
        var shared = PanRuleRef.fromPath("/config/shared/post-rulebase/nat/rules/entry[@name='Rule-EXAMPLE']").orElseThrow();
        assertEquals(shared, PanRuleRef.fromSnapshot("Shared", "Post NAT rules", "Rule-EXAMPLE").orElseThrow());
        assertNotEquals(PanRuleRef.hmac(KEY, shared), PanRuleRef.hmac(KEY, PanRuleRef.fromSnapshot("Shared", "Post rules", "Rule-EXAMPLE").orElseThrow()));
        assertNotEquals(PanRuleRef.hmac(KEY, shared), PanRuleRef.hmac(KEY, PanRuleRef.fromSnapshot("DG-EXAMPLE", "Post NAT rules", "Rule-EXAMPLE").orElseThrow()));
    }

    /** Root cause of 2026-12-16: a config-log edit names a FIELD of the rule; every such entry was refused as "no rule". */
    @Test void aFieldPathBelowTheRuleEntryNamesThatRule() {
        var rule = PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "R").orElseThrow();
        for (String field : List.of("/source", "/source/member[1]", "/action", "/target/devices/entry[@name='FW-TANGO-04']", "/description"))
            assertEquals(rule, PanRuleRef.fromPath(DG + "/pre-rulebase/security/rules/entry[@name='R']" + field).orElseThrow(), field);
        assertEquals(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Post NAT rules", "R").orElseThrow(),
                PanRuleRef.fromPath(DG + "/post-rulebase/nat/rules/entry[@name='R']/destination-translation/translated-address").orElseThrow());
        assertEquals(PanRuleRef.fromSnapshot("Shared", "Post rules", "R").orElseThrow(),
                PanRuleRef.fromPath("/config/shared/post-rulebase/security/rules/entry[@name='R']/service").orElseThrow());
        assertEquals(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Name with spaces and 'quote'").orElseThrow(),
                PanRuleRef.fromPath(DG + "/pre-rulebase/security/rules/entry[@name=\"Name with spaces and 'quote'\"]/application").orElseThrow());
    }

    @Test void aDeeperPathStillNamesNoRuleWhenTheRuleEntryIsNotComplete() {
        assertTrue(PanRuleRef.fromPath(DG + "/pre-rulebase/security/rules/entry[@name='R").isEmpty(), "cut at 512 bytes inside the name");
        assertTrue(PanRuleRef.fromPath(DG + "/pre-rulebase/security/rules/entry[@name='R']source").isEmpty(), "no step boundary");
        assertTrue(PanRuleRef.fromPath(DG + "/pre-rulebase/security/rules").isEmpty());
        assertTrue(PanRuleRef.fromPath(DG + "/address/entry[@name='obj']").isEmpty());
        assertTrue(PanRuleRef.fromPath("").isEmpty());
        assertTrue(PanRuleRef.fromPath(null).isEmpty());
    }

    @Test void localAndDefaultSectionsAndRedactedNamesAreNotReferences() {
        assertTrue(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Local rules", "R").isEmpty());
        assertTrue(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre default rules", "R").isEmpty());
        assertTrue(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "").isEmpty());
        assertTrue(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", PanLogRedactor.REDACTED).isEmpty());
        assertTrue(PanRuleRef.fromPath(DG.replace("DG-EXAMPLE", PanLogRedactor.REDACTED) + "/pre-rulebase/security/rules/entry[@name='R']").isEmpty());
    }

    @Test void bothQuoteStylesAreRead() {
        assertEquals(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Name 'quoted'").orElseThrow(),
                PanRuleRef.fromPath(DG + "/pre-rulebase/security/rules/entry[@name=\"Name 'quoted'\"]").orElseThrow());
    }

    @Test void pathKindsAreCountedWithoutKeepingAnyPart() {
        assertEquals("RULE_PATH", PanRuleRef.shape(DG + "/pre-rulebase/security/rules/entry[@name='R']"));
        assertEquals("SHARED_RULE_PATH", PanRuleRef.shape("/config/shared/post-rulebase/nat/rules/entry[@name='R']"));
        assertEquals("RULE_FIELD_PATH", PanRuleRef.shape(DG + "/pre-rulebase/security/rules/entry[@name='R']/source"));
        assertEquals("RULE_FIELD_PATH", PanRuleRef.shape("/config/shared/pre-rulebase/security/rules/entry[@name='R']/action"));
        assertEquals("OTHER_OBJECT", PanRuleRef.shape(DG + "/address/entry[@name='obj']"));
        assertEquals("OTHER_OBJECT", PanRuleRef.shape(DG + "/pre-rulebase/security/rules"));
        assertEquals("UNMATCHED", PanRuleRef.shape(""));
        assertEquals("UNMATCHED", PanRuleRef.shape(null));
        assertEquals("UNMATCHED", PanRuleRef.shape("synthetic text that is not a path"));
    }
    // ---- root cause of 2026-12-17 (design section 15): the vendor's path field is the CLI form --------------------------

    @Test void theCliFormNamesTheSameRuleAsTheXpathForm() {
        var rule = PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule-EXAMPLE").orElseThrow();
        for (String path : List.of("device-group  DG-EXAMPLE pre-rulebase security rules  Rule-EXAMPLE",
                "device-group DG-EXAMPLE pre-rulebase security rules Rule-EXAMPLE",
                "  device-group\tDG-EXAMPLE  pre-rulebase  security  rules  Rule-EXAMPLE  ",
                "devices  localhost.localdomain device-group  DG-EXAMPLE pre-rulebase security rules  Rule-EXAMPLE",
                "device-group  \"DG-EXAMPLE\" pre-rulebase security rules  'Rule-EXAMPLE'",
                "device-group  DG-EXAMPLE pre-rulebase security rules  Rule-EXAMPLE source",
                "device-group  DG-EXAMPLE pre-rulebase security rules  Rule-EXAMPLE target devices  FW-TANGO-04"))
            assertEquals(rule, PanRuleRef.fromPath(path).orElseThrow(), path);
        assertEquals(PanRuleRef.fromSnapshot("Shared", "Post NAT rules", "R").orElseThrow(),
                PanRuleRef.fromPath("shared post-rulebase nat rules  R destination-translation").orElseThrow());
        assertEquals(PanRuleRef.fromSnapshot("DG EXAMPLE", "Post rules", "Name with spaces and 'quote'").orElseThrow(),
                PanRuleRef.fromPath("device-group  \"DG EXAMPLE\" post-rulebase security rules  \"Name with spaces and 'quote'\" action").orElseThrow());
    }

    @Test void aCliPathThatCannotBeReadWithoutAGuessNamesNoRule() {
        assertTrue(PanRuleRef.fromPath("device-group DG-EXAMPLE pre-rulebase security rules Web Servers").isEmpty(),
                "an unquoted name with a space: never the rule 'Web'");
        assertTrue(PanRuleRef.fromPath("device-group DG-EXAMPLE pre-rulebase security rules R \"quoted\"").isEmpty());
        assertTrue(PanRuleRef.fromPath("device-group DG EXAMPLE pre-rulebase security rules R").isEmpty(), "unquoted group with a space");
        assertTrue(PanRuleRef.fromPath("device-group DG-EXAMPLE pre-rulebase security rules").isEmpty(), "the rulebase container");
        assertTrue(PanRuleRef.fromPath("device-group DG-EXAMPLE pre-rulebase security rules \"R").isEmpty(), "cut inside a quoted name");
        assertTrue(PanRuleRef.fromPath("device-group DG-EXAMPLE address obj").isEmpty());
        assertTrue(PanRuleRef.fromPath("device-group DG-EXAMPLE rulebase security rules R").isEmpty(), "a firewall rulebase is not Panorama's");
        assertTrue(PanRuleRef.fromPath("vsys vsys1 rulebase security rules R").isEmpty());
        assertTrue(PanRuleRef.fromPath("device-group DG-EXAMPLE pre-rulebase decryption rules R").isEmpty());
        assertTrue(PanRuleRef.fromPath("template T config devices localhost.localdomain vsys vsys1 rulebase security rules R").isEmpty());
        assertTrue(PanRuleRef.fromPath("device-group " + PanLogRedactor.REDACTED + " pre-rulebase security rules R").isEmpty());
        assertTrue(PanRuleRef.fromPath("synthetic text that is not a path").isEmpty());
    }

    @Test void fullPathWinsAndPathIsTheFallback() {
        String xpath = DG + "/pre-rulebase/security/rules/entry[@name='Rule 1']/source";
        var rule = PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule 1").orElseThrow();
        assertEquals(rule, PanRuleRef.fromEntry(xpath, "device-group  DG-EXAMPLE pre-rulebase security rules  Rule 1 source").orElseThrow());
        assertEquals(rule, PanRuleRef.fromEntry("", "device-group  DG-EXAMPLE pre-rulebase security rules  \"Rule 1\"").orElseThrow());
        assertEquals(rule, PanRuleRef.fromEntry(null, xpath).orElseThrow());
        assertEquals(rule, PanRuleRef.fromEntry(DG + "/address/entry[@name='obj']", "device-group DG-EXAMPLE pre-rulebase security rules \"Rule 1\"").orElseThrow());
        assertTrue(PanRuleRef.fromEntry(null, null).isEmpty());
        assertEquals("RULE_FIELD_PATH", PanRuleRef.shape(xpath, "device-group  DG-EXAMPLE pre-rulebase security rules  Rule 1 source"));
        assertEquals("RULE_PATH", PanRuleRef.shape(null, "device-group  DG-EXAMPLE pre-rulebase security rules  R"));
        assertEquals("SHARED_RULE_PATH", PanRuleRef.shape("", "shared pre-rulebase security rules  R"));
        assertEquals("OTHER_OBJECT", PanRuleRef.shape(null, "device-group  DG-EXAMPLE address  obj"));
        assertEquals("UNMATCHED", PanRuleRef.shape(null, ""));
    }

    /** Every text the relink recognises a stored path hash by reads back as that rule, and as the rule entry itself. */
    @Test void everyEntryPathTextReadsBackAsItsRule() {
        for (var parts : List.of(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule-EXAMPLE").orElseThrow(),
                PanRuleRef.fromSnapshot("DG EXAMPLE", "Post NAT rules", "Rule with space").orElseThrow(),
                PanRuleRef.fromSnapshot("Shared", "Post rules", "O'Name").orElseThrow(),
                PanRuleRef.fromSnapshot("Shared", "Pre NAT rules", "R").orElseThrow())) {
            List<String> texts = PanRuleRef.entryPaths(parts);
            assertTrue(texts.size() >= 3, parts + " " + texts);
            for (String text : texts) {
                assertEquals(parts, PanRuleRef.fromPath(text).orElseThrow(), text);
                assertFalse(PanRuleRef.shape(text).equals("RULE_FIELD_PATH"), text);
            }
        }
        assertTrue(PanRuleRef.entryPaths(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule-EXAMPLE").orElseThrow())
                .contains("device-group  DG-EXAMPLE pre-rulebase security rules  Rule-EXAMPLE"));
        assertTrue(PanRuleRef.entryPaths(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule-EXAMPLE").orElseThrow())
                .contains(DG + "/pre-rulebase/security/rules/entry[@name='Rule-EXAMPLE']"));
        assertTrue(PanRuleRef.entryPaths(PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule with space").orElseThrow())
                .stream().noneMatch(t -> t.endsWith(" Rule with space")), "an unquoted name with a space is never a text of it");
    }
}
