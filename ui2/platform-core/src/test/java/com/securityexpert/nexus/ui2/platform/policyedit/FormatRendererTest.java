package com.securityexpert.nexus.ui2.platform.policyedit;

import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor.CHECK_POINT;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor.PALO_ALTO;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class FormatRendererTest {

    private final FormatRenderer renderer = new FormatRenderer(NameFormats.DEFAULTS);

    private static EditRefusedException refused(EditRefusal reason, Executable executable) {
        EditRefusedException refusal = assertThrows(EditRefusedException.class, executable);
        assertEquals(reason, refusal.reason());
        return refusal;
    }

    private String name(CellTerm term) {
        return renderer.objectName(CHECK_POINT, term).text();
    }

    @Test
    void theDefaultNames() {
        assertEquals("H_192.0.2.10", name(new CellTerm.Address("192.0.2.10")));
        assertEquals("N_192.0.2.0s24", name(new CellTerm.Network("192.0.2.0", 24)));
        assertEquals("TCP443", name(new CellTerm.Port(CellTerm.Protocol.TCP, 443)));
        assertEquals("UDP53", name(new CellTerm.Port(CellTerm.Protocol.UDP, 53)));
        assertEquals("TCP8000-8010", name(new CellTerm.Port(CellTerm.Protocol.TCP, 8000, 8010)));
        assertEquals("R_192.0.2.1-192.0.2.9", name(new CellTerm.Range("192.0.2.1", "192.0.2.9")));
        assertEquals("OCO-0a1b2c3d-2",
                renderer.ruleName(CHECK_POINT, "0a1b2c3d-4e5f-6789-abcd-ef0123456789", 2).text());
        assertEquals("OCO-ab-1", renderer.ruleName(PALO_ALTO, "ab", 1).text());
        assertThrows(IllegalArgumentException.class, () -> renderer.objectName(CHECK_POINT, new CellTerm.Same()));
    }

    @Test
    void anUnknownLimitIsReportedAsUnknown() {
        NameLimit comment = renderer.newRuleComment(CHECK_POINT, "REQ-1").limit();
        assertFalse(comment.known());
        assertEquals(NameLimit.Certainty.UNKNOWN, comment.certainty());
        assertEquals(63, renderer.objectName(PALO_ALTO, new CellTerm.Address("192.0.2.10")).limit().max().getAsInt());
    }

    @Test
    void aNewRuleCarriesTheRequestNumberAlone() {
        assertEquals("REQ-1", renderer.newRuleComment(PALO_ALTO, "REQ-1").text());
        refused(EditRefusal.BAD_REQUEST_NUMBER, () -> renderer.newRuleComment(PALO_ALTO, "REQ 1"));
    }

    @Test
    void anExistingCommentGetsOneSpaceAndTheWord() {
        assertEquals("web access REQ-1", renderer.appendedComment(CHECK_POINT, "web access", "REQ-1").text());
        assertEquals("web access REQ-1", renderer.appendedComment(CHECK_POINT, "web access ", "REQ-1").text());
        assertEquals("REQ-1", renderer.appendedComment(CHECK_POINT, "", "REQ-1").text());
        assertEquals("REQ-1", renderer.appendedComment(CHECK_POINT, null, "REQ-1").text());
    }

    @Test
    void theSameWordIsNeverWrittenTwice() {
        for (String old : new String[] {"REQ-1", "a REQ-1 b", "a,REQ-1;b", "(REQ-1)", "see REQ-1.", "x\nREQ-1"}) {
            FormatRenderer.Comment comment = renderer.appendedComment(PALO_ALTO, old, "REQ-1");
            assertFalse(comment.changed(), old);
            assertEquals(old, comment.text());
        }
        for (String old : new String[] {"REQ-10", "XREQ-1", "req-1", "REQ-1/2"}) {
            assertTrue(renderer.appendedComment(PALO_ALTO, old, "REQ-1").changed(), old);
        }
    }

    @Test
    void aFullCommentIsRefusedAndNeverCut() {
        String old = "x".repeat(1018);
        assertEquals(1024, renderer.appendedComment(PALO_ALTO, old, "REQ-1").text().length());

        EditRefusedException refusal = refused(EditRefusal.DOES_NOT_FIT,
                () -> renderer.appendedComment(PALO_ALTO, old + "x", "REQ-1"));
        assertEquals(old + "x REQ-1", refusal.refused());

        String full = "x".repeat(1018) + " REQ-1";
        assertFalse(renderer.appendedComment(PALO_ALTO, full, "REQ-1").changed());
    }

    @Test
    void aNameOverTheLimitOrAWrongFormatIsRefused() {
        FormatRenderer longName = new FormatRenderer(new NameFormats("h".repeat(60) + "{address}", "{nothing}",
                "{protocol}{port", "", "r", "n"));
        refused(EditRefusal.DOES_NOT_FIT,
                () -> longName.objectName(PALO_ALTO, new CellTerm.Address("192.0.2.10")));
        refused(EditRefusal.BAD_FORMAT,
                () -> longName.objectName(PALO_ALTO, new CellTerm.Network("192.0.2.0", 24)));
        refused(EditRefusal.BAD_FORMAT,
                () -> longName.objectName(PALO_ALTO, new CellTerm.Port(CellTerm.Protocol.TCP, 1)));
        refused(EditRefusal.BAD_FORMAT,
                () -> longName.objectName(PALO_ALTO, new CellTerm.Port(CellTerm.Protocol.TCP, 1, 2)));
    }
}
