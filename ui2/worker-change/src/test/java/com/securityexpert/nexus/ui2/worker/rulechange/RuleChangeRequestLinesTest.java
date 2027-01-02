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
                // A write job and its take back name their own lines in their approval.
                if (action == ApprovedJobs.Action.WRITE || action == ApprovedJobs.Action.TAKE_BACK) {
                    continue;
                }
                assertEquals(driver.lines(action).stream().map(RuleChangeRequestLine::gateId).toList(),
                        RuleChangeRequestLines.gateIds(driver.vendor(), action.name()));
            }
        }
        assertEquals(List.of("rule_change_c1", "rule_change_c2", "rule_change_c5", "rule_change_c7"),
                RuleChangeRequestLines.gateIds(drivers.get(0).vendor(), "DELETE"));
    }

    /** The lines the Product Owner approved for merging on 2026-12-30: no object is searched, created or changed. */
    @Test
    void aMergeAndItsTakeBackNameOnlyTheLinesApprovedForMerging() {
        assertEquals(List.of("rule_change_c1", "rule_change_c2", "rule_change_c7", "rule_change_w10", "rule_change_w2",
                "rule_change_w8", "rule_change_c3"), RuleChangeRequestLines.merge());
        assertEquals(List.of("rule_change_c1", "rule_change_c2", "rule_change_c4", "rule_change_c5", "rule_change_c7"),
                RuleChangeRequestLines.mergeTakeBack());
    }
}
