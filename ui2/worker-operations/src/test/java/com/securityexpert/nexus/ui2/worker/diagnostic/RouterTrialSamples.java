package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Synthetic router answers: every name, address and serial here is made up (FW-TANGO-04 style, documentation address
 * ranges). The secret-shaped line is built at run time.
 */
final class RouterTrialSamples {
    private RouterTrialSamples() {}

    /** Words that must never be stored. */
    static final List<String> NEVER_STORED = List.of("TANGO", "ROMEO", "JULIET", "BRAVO", "SYNTHSER", "192.0.2", "198.51.100",
            "2001:db8", "00:11:22", "0011.2233");

    static final String XR_SUMMARY = """
            Sat Dec 26 10:00:00.123 UTC
            Route Source                     Routes     Backup     Deleted     Memory(bytes)
            connected                        4          1          0           1200
            local                            5          0          0           1200
            ospf FW-BRAVO-01                 9          0          0           2100
            Total                            18         1          0           4500""";

    static final String XR_SUMMARY_ALL = """
            Sat Dec 26 10:00:01.000 UTC
            VRF: CUST-ROMEO-01

            Route Source                     Routes     Backup     Deleted     Memory(bytes)
            connected                        4          1          0           1200
            Total                            4          1          0           1200

            VRF: MGMT-JULIET
            Route Source                     Routes     Backup     Deleted     Memory(bytes)
            static                           2          0          0           400
            Total                            2          0          0           400""";

    static final String IOS_SUMMARY = """
            IP routing table name is default (0x0)
            IP routing table maximum-paths is 32
            Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)
            connected       0           4           0           240         656
            static          1           0           0           60          164
            Total           1           4           0           300         820""";

    /** The IOS table keeps its indentation: entries are indented two spaces, further interfaces of one table deeper. */
    static final String IOS_VRF = String.join("\n",
            "  Name                             Default RD            Protocols   Interfaces",
            "  CUST-ROMEO-01                    65000:1               ipv4        Gi0/0",
            "                                                                     Gi0/1",
            "  Internet                         <not set>             ipv4,ipv6");

    static String routes(long total) {
        return XR_SUMMARY.replace("Total                            18 ", "Total                            " + total + " ");
    }

    static String vrfs(int tables) {
        StringBuilder text = new StringBuilder(IOS_VRF.lines().findFirst().orElseThrow());
        for (int i = 0; i < tables; i++) text.append("\n  CUST-").append(i).append("  <not set>  ipv4");
        return text.toString();
    }

    /** A plausible answer for each literal, with names, addresses and serials in every place a router prints them. */
    static Map<String, String> answers() {
        Map<String, String> answers = new LinkedHashMap<>();
        answers.put("show version", """
                Sat Dec 26 10:00:00 UTC
                Cisco IOS XR Software, Version 7.3.2
                FW-TANGO-04 uptime is 1 week, 2 days, 3 hours
                System image file is "bootflash:FW-TANGO-04.bin"
                cisco ASR9K () processor
                Processor board ID SYNTHSER0001""");
        answers.put("show inventory", """
                NAME: "module 0/RSP0/CPU0 FW-TANGO-04", DESCR: "Route Switch Processor TANGO"
                PID: SYNTH-RSP , VID: V01, SN: SYNTHSER0002""");
        answers.put("show vrf all", """
                VRF                  RD                  RT                         AFI   SAFI
                CUST-ROMEO-01        65000:1
                                                         import  65000:1            IPV4  Unicast
                Active               not set""");
        answers.put("show ipv4 interface", """
                GigabitEthernet0/0/0/1 is Up, ipv4 protocol is Up
                  Vrf is BRAVO (vrfid 0x60000000)
                  Internet address is 192.0.2.1/24
                  Outgoing access list is ACL-TANGO-IN
                  Inbound  access list is not set
                  Helper address is 198.51.100.9""");
        answers.put("show ipv4 vrf all interface", """
                Bundle-Ether10.100 is Up, ipv4 protocol is Down
                  Vrf is default (vrfid 0x60000000)
                  Secondary address 2001:db8::1/64
                  MAC 0011.2233.4455 00:11:22:33:44:55""");
        answers.put("show route ipv4 unicast summary", XR_SUMMARY);
        answers.put("show route vrf all ipv4 unicast summary", XR_SUMMARY_ALL);
        answers.put("show route ipv4 unicast", """
                Codes: C - connected, S - static, L - local, O - OSPF
                Gateway of last resort is 192.0.2.254 to network 0.0.0.0
                S*   0.0.0.0/0 [1/0] via 192.0.2.254, 1d02h
                O    198.51.100.0/24 [110/2] via 192.0.2.2 (nexthop in vrf CUST-ROMEO-01), 00:01:02, GigabitEthernet0/0/0/1""");
        answers.put("show route vrf all ipv4 unicast", """
                VRF: CUST-ROMEO-01
                C    192.0.2.0/24 is directly connected, 3w4d, TenGigE0/1/0/0.100
                S    198.51.100.0/24 is directly connected, 00:00:05, Null0""");
        answers.put("show hsrp brief", """
                Interface   Grp  Pri P State    Active addr     Standby addr    Group addr
                Gi0/0/0/1   1    100 P Active   local           192.0.2.3       192.0.2.1""");
        answers.put("show vrrp brief", """
                Interface   vrID Pri A P State   Master addr     VRouter addr
                BE10.100    2    100     Backup  198.51.100.2    198.51.100.1""");
        answers.put("show vrf", IOS_VRF);
        answers.put("show ip interface", """
                GigabitEthernet0/0 is up, line protocol is up
                  Internet address is 192.0.2.1/24
                  VPN Routing/Forwarding "CUST-ROMEO-01"
                  Outgoing access list is TANGO""");
        answers.put("show ip route summary", IOS_SUMMARY);
        answers.put("show ip route", "C        192.0.2.0/24 is directly connected, Loopback0");
        answers.put("show ip route vrf *", "Routing Table: CUST-ROMEO-01\nC        192.0.2.0/24 is directly connected, Vlan100");
        answers.put("show standby brief", "Vl100   1    100  P Active  local           192.0.2.2       192.0.2.1");
        answers.put("show vrrp brief", "Vl100              1   100 3609       Y  Master  192.0.2.3       192.0.2.1");
        return answers;
    }
}
