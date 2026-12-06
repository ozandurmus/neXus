package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * PO 2026-11-30 B10: FortiGate and ASA schedule objects never claim a zone: whatever the stored configuration says, the
 * schedule they build is UNKNOWN-zone (never "UTC"), so expiry needs the 26 h margin. Only Check Point and Palo Alto take a
 * configured zone (see DeviceTimezones). The rule's time constraint stays the schedule name. Synthetic configurations only.
 */
class PolicyScheduleVendorZoneTest {
    private static String fortiGate(String systemGlobal) {
        return systemGlobal + """
            config firewall address
                edit "HOST-APP-01"
                    set subnet 192.0.2.10 255.255.255.255
                next
            end
            config firewall schedule onetime
                edit "WORK-ONCE"
                    set start 08:00 2026/10/01
                    set end 18:00 2026/10/02
                next
            end
            config firewall policy
                edit 2
                    set name "SCHEDULED-POLICY"
                    set srcintf "port2"
                    set dstintf "port1"
                    set action accept
                    set srcaddr "HOST-APP-01"
                    set dstaddr "all"
                    set schedule "WORK-ONCE"
                    set service "ALL"
                next
            end
            """;
    }
    private static String asa(String clock) {
        return """
            : Saved
            ASA Version 9.18(4)22
            !
            interface GigabitEthernet0/0
             nameif outside
             security-level 0
            !
            """ + clock + """
            time-range TR-MAINT
             absolute end 18:00 02 October 2026
            !
            access-list ACL-OUTSIDE extended permit tcp host 192.0.2.10 host 198.51.100.20 eq 443 time-range TR-MAINT
            !
            access-group ACL-OUTSIDE in interface outside
            """;
    }
    private static void assertNoScheduleClaimed(PolicySnapshot snapshot, String timeRangeName) {
        assertTrue(snapshot.objects().values().stream().filter(o -> o.schedule() != null)
            .allMatch(o -> !o.schedule().timezoneKnown() && PolicySchedule.UNKNOWN_ZONE.equals(o.schedule().timezone())),
            "a built schedule claims no zone");
        assertEquals(List.of(timeRangeName), snapshot.sections().get(0).rules().get(0).extras().get("time"));
    }

    @Test void fortiGateWithAndWithoutAStoredTimezoneClaimsNoZone() {
        for (String system : List.of("config system global\n    set timezone 04\nend\n", "config system global\n    set hostname \"FW-TANGO-04\"\nend\n")) {
            var snapshots = FortiGatePolicyMapper.map("dev-fgt-tango-04", "FGT-TANGO-04", "2026-11-14T10:00:00Z", "cas-fgt-0001",
                FortiGateConfigPolicyParser.parse(fortiGate(system)));
            assertNoScheduleClaimed(snapshots.get(0), "WORK-ONCE");
        }
    }
    @Test void asaWithAndWithoutAStoredClockTimezoneClaimsNoZone() {
        for (String clock : List.of("clock timezone UTC 0\n!\n", "!\n")) {
            var snapshot = AsaPolicyMapper.map("dev-asa-01", "FW-TANGO-04", "2026-11-14T10:00:00Z", "artefact-01",
                AsaConfigPolicyParser.parse(asa(clock)));
            assertNoScheduleClaimed(snapshot, "TR-MAINT");
        }
    }
}
