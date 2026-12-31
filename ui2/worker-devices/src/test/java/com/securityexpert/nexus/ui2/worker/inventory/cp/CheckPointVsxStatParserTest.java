package com.securityexpert.nexus.ui2.worker.inventory.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.worker.inventory.Fixtures;
import com.securityexpert.nexus.ui2.worker.inventory.cp.CheckPointVsxStatParser.VsxDevice;
import com.securityexpert.nexus.ui2.worker.inventory.cp.CheckPointVsxStatParser.VsxStatResult;

/** AC-4: {@code vsx stat -v} -- VSX detection by text (CF-4), VSIDs including VS0, type letter kept. */
class CheckPointVsxStatParserTest {

    @Test
    void parsesEveryVsidIncludingVs0WithItsTypeLetter() {
        VsxStatResult result = CheckPointVsxStatParser.parse(Fixtures.read("cp/vsx_stat_v.txt"));

        assertTrue(result.vsx());
        assertEquals(List.of(new VsxDevice("0", "S", "VS0"), new VsxDevice("2", "S", "vs-finance"), new VsxDevice("5", "S", "vs-hr")),
                result.devices());
        assertEquals(List.of("0", "2", "5"), CheckPointVsxStatParser.parseVsids(Fixtures.read("cp/vsx_stat_v.txt")));
    }

    /** Measured live, 2026-09-22: a Quantum Spark appliance's Clish answers {@code vsx stat -v}
     * with a short CLI error, not CF-4's "not supported" text -- and a VSX gateway always lists at
     * least VS0, so output with no parsable row must never count as VSX (it made every later read
     * get wrapped in "vsenv 0 &&", which that shell cannot run). */
    @Test
    void outputWithNoVirtualDeviceRowIsNotVsxEvenWithoutTheNotSupportedText() {
        VsxStatResult result = CheckPointVsxStatParser.parse("Invalid command: vsx stat -v\n");

        assertFalse(result.vsx());
        assertEquals(List.of(), result.devices());
    }

    @Test
    void nonVsxTextYieldsNotVsxWithoutError() {
        VsxStatResult result = CheckPointVsxStatParser.parse(Fixtures.read("cp/vsx_stat_v_not_vsx.txt"));

        assertFalse(result.vsx());
        assertEquals(List.of(), result.devices());
    }

    private static final String HEADER =
            " ID  | Type & Name | Access Control Policy | Installed at    | Threat Prevention Policy | SIC Stat\n";
    private static final String RULE =
            "-----+-------------+-----------------------+-----------------+--------------------------+---------\n";

    private static final String FULL_TABLE = "VSX Gateway Status\n==================\n"
            + "Name:            VSX-TANGO\n"
            + "Access Control Policy:  Policy-Zero\n"
            + "Installed at:    20Sep2019 22:06:33\n\n"
            + "Virtual Devices Status\n======================\n" + HEADER + RULE
            + "   1 | S VS-TANGO  | Policy-A              | 20Sep2019 22:07 | <No Policy>              | Trust\n"
            + "   2 | S VS-BRAVO  | <No Policy>           |                 | Policy-T                 | Trust\n"
            + "   3 | R VR-TANGO  | -                     | -               | <No Policy>              | Trust\n"
            + "   4 | W VW-TANGO  |                       |                 | <No Policy>              | Trust\n"
            + "   5 | S VS-DELTA  | Policy-Long-Na...     | 5Sep2019 09:01  | <No Policy>              | Trust\n";

    @Test
    void thePolicyAndInstallTimeCellsAreTakenFromTheColumnsTheHeaderNames() {
        List<VsxDevice> devices = CheckPointVsxStatParser.parse(FULL_TABLE).devices();

        assertEquals(List.of("1", "2", "3", "4", "5"), devices.stream().map(VsxDevice::vsid).toList(),
                "the VS 0 block above the table is not a row");
        assertEquals(List.of("S", "S", "R", "W", "S"), devices.stream().map(VsxDevice::type).toList());
        assertEquals("VS-TANGO", devices.get(0).name());
        assertEquals(List.of("Policy-A", "<No Policy>", "-", "", "Policy-Long-Na..."),
                devices.stream().map(d -> d.policyName().orElseThrow()).toList());
        assertEquals(List.of("20Sep2019 22:07", "", "-", "", "5Sep2019 09:01"),
                devices.stream().map(d -> d.installedAtText().orElseThrow()).toList());
    }

    @Test
    void theOlderSecurityPolicyHeaderIsReadInWhateverOrderItsColumnsStand() {
        VsxDevice device = CheckPointVsxStatParser.parse("ID | Type & Name | installed AT | SecurityPolicy | SIC Stat\n"
                + "7 | S VS-TANGO | 20Sep2019 22:07 | Policy-A | Trust\n").devices().get(0);

        assertEquals(Optional.of("Policy-A"), device.policyName());
        assertEquals(Optional.of("20Sep2019 22:07"), device.installedAtText());
    }

    @Test
    void withoutARecognisedHeaderOrWithAnotherCellCountNothingIsTaken() {
        String row = "1 | S VS-TANGO | Policy-A | 20Sep2019 22:07 | <No Policy> | Trust\n";
        for (String output : new String[] {row,
                "ID | Type & Name | Threat Prevention Policy | Installed at | X | SIC Stat\n" + row,
                "ID | Type & Name | Access Control Policy | Date | X | SIC Stat\n" + row,
                HEADER + "1 | S VS-TANGO | Policy-A | 20Sep2019 22:07 | Trust\n",
                HEADER + "1 | S VS-TANGO\n"}) {
            VsxDevice device = CheckPointVsxStatParser.parse(output).devices().get(0);
            assertEquals(new VsxDevice("1", "S", "VS-TANGO"), device, output);
        }
    }
}
