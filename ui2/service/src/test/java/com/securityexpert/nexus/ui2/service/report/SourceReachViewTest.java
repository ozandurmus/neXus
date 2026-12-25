package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Cell;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.CellValue;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortResult;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.Row;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RowState;

/** The result of one screen row over the entry policy and the firewall the destination sits behind. */
class SourceReachViewTest {

    private static final String SERVER = "198.51.100.7";

    private static PortResult port(PortVerdict verdict, String... ports) {
        return new PortResult(verdict, List.of(ports), SERVER, null, null);
    }

    private static Cell cell(String policy, CellValue value, PortResult... ports) {
        return new Cell(policy, policy, value, "", List.of(), List.of(ports));
    }

    private static Row row(Cell entry, Cell... others) {
        return new Row(null, true, "server", SERVER, List.of("tcp/443"), RowState.COMPARED, entry, List.of(others));
    }

    private static final Cell PASS = cell("entry", CellValue.PASSES, port(PortVerdict.PASSES, "any"));

    @Test
    void unknownNeverBecomesPasses() {
        Cell unknown = cell("edge", CellValue.UNKNOWN);
        assertEquals(CellValue.UNKNOWN, SourceReachView.overall(row(PASS, unknown), "entry", "edge"));
        assertEquals(CellValue.UNKNOWN, SourceReachView.overall(row(PASS, unknown), "entry", null));
        assertEquals(CellValue.UNKNOWN, SourceReachView.overall(row(PASS), "entry", "a policy that was not read"));
        assertEquals(CellValue.UNKNOWN, SourceReachView.overall(row(cell("entry", CellValue.UNKNOWN)), "entry", null));
    }

    @Test
    void aBlockAnywhereOnTheProvenWayBlocks() {
        Cell blocked = cell("edge", CellValue.BLOCKED, port(PortVerdict.DROPPED, "any"));
        assertEquals(CellValue.BLOCKED, SourceReachView.overall(row(PASS, blocked), "entry", "edge"));
        assertEquals(CellValue.BLOCKED,
                SourceReachView.overall(row(cell("entry", CellValue.BLOCKED), PASS), "entry", null));
    }

    @Test
    void theEntryFirewallAloneDecidesWhatSitsBehindIt() {
        Cell blocked = cell("edge", CellValue.BLOCKED);
        assertEquals(CellValue.PASSES, SourceReachView.overall(row(PASS, blocked), "entry", "entry"));
    }

    @Test
    void twoPartlyAnswersCountOnlyForWhatBothLetThrough() {
        Cell web = cell("entry", CellValue.PARTLY, port(PortVerdict.PASSES, "tcp/80"), port(PortVerdict.DROPPED, "tcp/443"));
        Cell secure = cell("edge", CellValue.PARTLY, port(PortVerdict.PASSES, "tcp/443"), port(PortVerdict.DROPPED, "tcp/80"));
        Cell both = cell("edge", CellValue.PARTLY, port(PortVerdict.PASSES, "tcp/70-90"), port(PortVerdict.DROPPED, "udp/53"));
        assertEquals(CellValue.BLOCKED, SourceReachView.overall(row(web, secure), "entry", "edge"));
        assertEquals(CellValue.PARTLY, SourceReachView.overall(row(web, both), "entry", "edge"));
        assertEquals(CellValue.PARTLY, SourceReachView.overall(row(web, PASS), "entry", "entry"));
    }

    @Test
    void aRowThatIsNotComparedHasNoResult() {
        Row icmp = new Row(null, true, "server", SERVER, List.of("icmp"), RowState.ICMP_ONLY, null, List.of());
        assertNull(SourceReachView.overall(icmp, "entry", null));
    }
}
