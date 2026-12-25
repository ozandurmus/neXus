package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

/**
 * The masked form of a synthetic NX-OS configuration (PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT section 3): every
 * secret value is built at run time and is absent from every form that leaves the service; a secret-like line that is not
 * understood is withheld whole; ordinary lines stay as they are.
 */
class NxosConfigMaskerTest {

    /** A secret-shaped word, a secret-shaped hex key and two local names, all built at run time. */
    static final String SECRET = "Zq" + UUID.randomUUID().toString().replace("-", "");
    static final String HEX = UUID.randomUUID().toString().replace("-", "");
    static final String LOCAL_NAME = "op" + UUID.randomUUID().toString().substring(0, 8);

    static String join(String... lines) {
        return String.join("\n", lines) + "\n";
    }

    private static final List<String> SECRET_LINES = List.of(
            // local users
            "username " + LOCAL_NAME + " password 5 $5$" + SECRET + "  role network-admin",
            "username " + LOCAL_NAME + " sshkey ssh-rsa " + SECRET,
            "username " + LOCAL_NAME + " passphrase lifetime 99 warntime 14 gracetime 3",
            "username " + LOCAL_NAME + " role network-operator",
            // SNMP
            "snmp-server user " + LOCAL_NAME + " network-operator auth md5 0x" + SECRET + " priv 0x" + SECRET + " localizedkey",
            "snmp-server community " + SECRET + " group network-operator",
            "snmp-server community " + SECRET + " use-acl SYNTH-ACL",
            "snmp-server host 192.0.2.50 traps version 2c " + SECRET,
            "snmp-server host 192.0.2.50 informs version 3 priv " + SECRET + " udp-port 162",
            "snmp-server mib community-map " + SECRET + " context SYNTH",
            "rmon event 1 log trap " + SECRET + " description FATAL(1) owner PMON@FATAL",
            // TACACS+, RADIUS, LDAP
            "tacacs-server key 7 \"" + SECRET + "\"",
            "tacacs-server host 192.0.2.60 key 7 \"" + SECRET + "\" timeout 5",
            "radius-server key 7 \"" + SECRET + "\"",
            "radius-server host 192.0.2.61 key 7 \"" + SECRET + "\" authentication accounting",
            "ldap-server host 192.0.2.62 rootDN \"cn=admin,dc=synthetic\" password 7 " + SECRET + " port 389",
            "radius-server host 192.0.2.63 test username " + LOCAL_NAME + " password 7 " + SECRET + " idle-time 3",
            "radius-server key 6 \"" + SECRET + "\"",
            "enable secret 5 " + SECRET,
            // routing protocols, HSRP, VRRP, vPC
            "  password 3 " + SECRET,
            "  neighbor 192.0.2.2 password " + SECRET,
            "  ip ospf authentication-key 3 " + SECRET,
            "  ip ospf message-digest-key 1 md5 3 " + SECRET,
            "  area 0.0.0.1 virtual-link 192.0.2.9 message-digest-key 1 md5 3 " + SECRET,
            "  isis password " + SECRET,
            "  isis authentication-key " + SECRET,
            "  area-password " + SECRET,
            "  domain-password " + SECRET,
            "  ip authentication mode eigrp SYNTH hmac-sha-256 7 " + SECRET,
            "  ip msdp password 192.0.2.1 " + SECRET,
            "  ip pim hello-authentication ah-md5 3 " + SECRET,
            "  bfd authentication keyed-SHA1 key-id 1 hex-key " + SECRET,
            "    authentication md5 key-string 7 " + SECRET + " timeout 5",
            "    authentication md5 key-string 7 " + SECRET + " compatibility timeout 30",
            "    authentication text " + SECRET,
            "    authentication " + SECRET,
            // key chains, MACsec, tunnels, NTP
            "    key-string 7 " + SECRET,
            "  key " + HEX,
            "    key-octet-string 7 " + HEX + " cryptographic-algorithm AES_256_CMAC",
            "  tunnel key " + SECRET,
            "  pre-shared-key " + SECRET,
            "crypto isakmp key " + SECRET + " address 192.0.2.7",
            "  sap pmk " + HEX,
            "cts device-id SYNTH password 7 " + SECRET,
            "vtp password " + SECRET,
            "ntp authentication-key 5 md5 " + SECRET + " 7",
            "ntp authentication-key 6 aes128cmac " + SECRET + " 7",
            // not understood: withheld whole
            "wccp 61 password 7 " + SECRET,
            "email-contact password " + SECRET,
            "action 1.0 cli copy running-config ftp://synthetic:" + SECRET + "@192.0.2.5/x",
            "  description the old password was " + SECRET,
            "snmp-server location community " + SECRET);

    /** Built here so that no key block is written in the source. */
    private static String keyLine(String edge) {
        return "-----" + edge + " RSA PRIVATE" + " KEY-----";
    }

    static String secretConfiguration() {
        return join(SECRET_LINES.toArray(String[]::new))
                + join("crypto ca certificate chain SYNTH-TP", "  certificate 01", "    " + HEX + HEX, "  quit",
                        keyLine("BEGIN"), SECRET, keyLine("END"),
                        "banner motd @", "the console password is " + SECRET, "@",
                        "interface Ethernet1/9");
    }

    private static String shown(NxosConfigMasker.Masked masked) {
        return masked.lines().stream().map(NxosConfigMasker.Line::text).collect(Collectors.joining("\n"));
    }

    @Test
    void noSecretValueOfAnyKindLeaves() {
        NxosConfigMasker.Masked masked = NxosConfigMasker.mask(secretConfiguration());

        for (String form : List.of(shown(masked), masked.toString())) {
            assertFalse(form.contains(SECRET), "the secret word");
            assertFalse(form.contains(HEX), "the hex key");
            assertFalse(form.contains(LOCAL_NAME), "the local user's name");
        }
        assertTrue(masked.withheldValues() > 30, "values counted: " + masked.withheldValues());
        assertTrue(masked.withheldLines() > 5, "lines counted: " + masked.withheldLines());
        assertTrue(masked.lines().stream().anyMatch(l -> l.text().equals("interface Ethernet1/9")),
                "the text after the blocks is read again");
    }

    @Test
    void aKnownCommandKeepsItsWordsAndGetsTheMark() {
        String shown = shown(NxosConfigMasker.mask(join(
                "snmp-server community " + SECRET + " group network-operator",
                "username " + LOCAL_NAME + " password 5 " + SECRET + " role network-admin",
                "    key-string 7 " + SECRET,
                "    authentication md5 key-string 7 " + SECRET + " compatibility timeout 30")));

        assertEquals("""
                snmp-server community <withheld> group network-operator
                username <withheld> password 5 <withheld> role network-admin
                    key-string 7 <withheld>
                    authentication md5 key-string 7 <withheld> compatibility timeout 30""", shown);
    }

    @Test
    void aSecretLikeLineThatIsNotUnderstoodIsWithheldWhole() {
        NxosConfigMasker.Masked masked = NxosConfigMasker.mask("  wccp 61 password 7 " + SECRET + "\n");

        assertEquals("  " + NxosConfigMasker.LINE, masked.lines().get(0).text());
        assertEquals(1, masked.withheldLines());
        assertEquals(0, masked.withheldValues());
    }

    @Test
    void ordinaryLinesStayAsTheyAreAndStandInTheirSection() {
        List<String> ordinary = List.of(
                "!Command: show running-config",
                "version 9.3(1)",
                "feature tacacs+",
                "feature hsrp",
                "aaa group server tacacs+ SYNTH-GROUP",
                "ntp server 192.0.2.5 prefer use-vrf management",
                "snmp-server enable traps link cisco-xcvr-mon-status-chg",
                "vrf context VRF-TANGO",
                "  ip route 0.0.0.0/0 192.0.2.1",
                "ip access-list ACL-TANGO",
                "  10 permit tcp 192.0.2.0/24 198.51.100.0/24 eq 443",
                "  20 deny ip any any log",
                "interface Ethernet1/1",
                "  description SYNTH-UPLINK",
                "  ip address 192.0.2.2/24",
                "  ip ospf authentication message-digest",
                "ip route 198.51.100.0/24 192.0.2.1",
                "key chain KC-SYNTH",
                "  key 1");
        NxosConfigMasker.Masked masked = NxosConfigMasker.mask(join(ordinary.toArray(String[]::new)));

        assertEquals(String.join("\n", ordinary), shown(masked));
        assertEquals(0, masked.withheldValues());
        assertEquals(0, masked.withheldLines());
        assertEquals(List.of("other", "other", "other", "other", "other", "other", "other", "vrfs", "vrfs", "access_lists",
                        "access_lists", "access_lists", "interfaces", "interfaces", "interfaces", "interfaces", "routes", "other",
                        "other"),
                masked.lines().stream().map(l -> l.section().key()).toList());
    }

    @Test
    void blankLinesAreLeftOutAndNumberingKeepsTheStoredLineNumbers() {
        NxosConfigMasker.Masked masked = NxosConfigMasker.mask("\nversion 9.3(1)\n\ninterface Ethernet1/1\n");

        assertEquals(List.of(2, 4), masked.lines().stream().map(NxosConfigMasker.Line::number).toList());
    }

    @Test
    void anUnclosedBannerWithholdsTheRest() {
        NxosConfigMasker.Masked masked = NxosConfigMasker.mask(join("banner motd #", "password " + SECRET, "more " + SECRET));

        assertFalse(shown(masked).contains(SECRET));
    }
}
