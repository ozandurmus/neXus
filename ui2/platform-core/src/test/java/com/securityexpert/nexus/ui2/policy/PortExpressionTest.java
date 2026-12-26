package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;

import org.junit.jupiter.api.Test;

class PortExpressionTest {

    @Test
    void theComparisonFormsAreExclusiveOfTheirNumber() {
        assertEquals(new PortExpression.Range(1024, 65535), PortExpression.read(">1023", true));
        assertEquals(new PortExpression.Range(0, 1023), PortExpression.read("<1024", true));
        assertEquals(new PortExpression.Range(1, 65535), PortExpression.read(" >0 ", true));
        assertEquals(new PortExpression.Range(80, 90), PortExpression.read("80-90", true));
    }

    @Test
    void anEmptyOrOutOfBoundsRangeIsInvalid() {
        for (String text : List.of(">65535", "<0", ">70000", "<65536", "90-80", "65536", ">99999999999"))
            assertThrows(NumberFormatException.class, () -> PortExpression.read(text, true), text);
    }

    @Test
    void otherFormsAndOtherVendorsAreNotRead() {
        for (String text : List.of(">=1023", "<=1023", "!=1023", "> 1023", ">10-20", "10->20", ">10>20", ">", "<-1", "http", ""))
            assertNull(PortExpression.read(text, true), text);
        assertNull(PortExpression.read(">1023", false));
        assertNull(PortExpression.read("<1024", false));
        for (String vendor : List.of("PAN", "FGT", "ASA"))
            assertEquals(false, PortExpression.readsComparisons(vendor, "tcp"), vendor);
        assertEquals(false, PortExpression.readsComparisons("CP", "sctp"));
    }
}
