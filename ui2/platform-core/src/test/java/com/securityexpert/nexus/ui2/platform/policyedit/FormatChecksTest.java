package com.securityexpert.nexus.ui2.platform.policyedit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats.Kind;
import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats.LabelEntry;

class FormatChecksTest {

    private static EditFormats with(String host, String service, String ruleName) {
        NameFormats d = NameFormats.DEFAULTS;
        return new EditFormats(new NameFormats(host, d.network(), service, d.portRange(), d.addressRange(), ruleName),
                EditFormats.DEFAULT_LABEL_TEXT, List.of(), EditFormats.DEFAULTS.notExistingAccess());
    }

    private static List<String> errors(EditFormats settings) {
        return FormatChecks.check(settings).errors().stream().map(p -> p.field() + ":" + p.code()).toList();
    }

    @Test
    void theDefaultsPassWithoutAWarningAndRenderForBothVendors() {
        var result = FormatChecks.check(EditFormats.DEFAULTS);

        assertTrue(result.errors().isEmpty(), result.errors().toString());
        assertTrue(result.warnings().isEmpty(), result.warnings().toString());
        var examples = FormatChecks.examples(NameFormats.DEFAULTS);
        assertEquals("H_192.0.2.10", examples.get("host").get("check_point").text());
        assertEquals("N_192.0.2.0s24", examples.get("network").get("palo_alto").text());
        assertEquals("TCP443", examples.get("service").get("palo_alto").text());
        assertEquals("TCP8080-8090", examples.get("port_range").get("check_point").text());
        assertEquals("OCO-0a1b2c3d-1", examples.get("rule_name").get("palo_alto").text());
    }

    @Test
    void aBadFormatIsRefusedAndNamed() {
        NameFormats d = NameFormats.DEFAULTS;
        assertEquals(List.of("host:UNKNOWN_PLACEHOLDER"), errors(with("H_{ip}", d.service(), d.ruleName())));
        assertEquals(List.of("host:PLACEHOLDER_MISSING"), errors(with("H_fixed", d.service(), d.ruleName())));
        assertEquals(List.of("host:BAD_FORMAT"), errors(with("H_{address}}", d.service(), d.ruleName())));
        assertEquals(List.of("host:DOES_NOT_FIT"),
                errors(with("{address}" + "x".repeat(60), d.service(), d.ruleName())));
        assertEquals(List.of("host:CHARACTER_REFUSED"), errors(with("H {address}", d.service(), d.ruleName())));
        assertEquals(List.of("rule_name:PLACEHOLDER_MISSING"), errors(with(d.host(), d.service(), "R-{n}")));
    }

    @Test
    void aServiceWithoutProtocolOnlyWarns() {
        var result = FormatChecks.check(with(NameFormats.DEFAULTS.host(), "P{port}", NameFormats.DEFAULTS.ruleName()));

        assertTrue(result.ok());
        assertEquals("PROTOCOL_NOT_IN_NAME", result.warnings().get(0).code());
    }

    @Test
    void aShortLabelWarnsAndAWordWithASpaceIsRefused() {
        var settings = new EditFormats(NameFormats.DEFAULTS, "NRW",
                List.of(new LabelEntry(Kind.RULE_NAME, "a*")), List.of(new LabelEntry(Kind.WORD, "NRW")));
        var result = FormatChecks.check(settings);
        assertTrue(result.ok());
        assertEquals(3, result.warnings().size());

        var bad = new EditFormats(NameFormats.DEFAULTS, "two words", List.of(), List.of());
        assertEquals(List.of("label_text:BAD_LABEL"), errors(bad));
    }
}
