package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.worker.rulechange.cp.CpRunDriver;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRunDriver;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.VendorDriver;

/** What an approval digests is what the run of the job's action admits (contract section 5). */
class RuleChangeRequestLinesTest {

    @Test
    void theApprovedLinesAreTheLinesTheActionCanSend() {
        List<VendorDriver> drivers = List.of(new CpRunDriver((job, domain) -> null), new PanRunDriver((job, switchedOn) -> null));
        for (VendorDriver driver : drivers) {
            for (ApprovedJobs.Action action : ApprovedJobs.Action.values()) {
                assertEquals(driver.lines(action).stream().map(RuleChangeRequestLine::gateId).toList(),
                        RuleChangeRequestLines.gateIds(driver.vendor(), action.name()));
            }
        }
        assertEquals(List.of("rule_change_c1", "rule_change_c2", "rule_change_c5", "rule_change_c7"),
                RuleChangeRequestLines.gateIds(drivers.get(0).vendor(), "DELETE"));
    }
}
