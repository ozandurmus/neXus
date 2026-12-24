package com.securityexpert.nexus.ui2.service.overview;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.FilterReader;
import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.lang.management.ManagementFactory;
import java.util.List;
import java.util.Optional;
import java.util.Random;

import org.junit.jupiter.api.Test;

/** The stream projection gives the rows of the former DOM projection, in the same order, within a small heap. */
class PaloAltoStreamProjectionTest {

    private static final String FULL = """
            <?xml version="1.0"?>
            <response status="success"><result><config>
              <devices><entry name="localhost.localdomain">
                <deviceconfig><system>
                  <hostname>FW-TANGO-04</hostname><timezone>Europe/Istanbul</timezone>
                  <dns-setting><servers><primary>192.0.2.53</primary><secondary>192.0.2.54</secondary></servers></dns-setting>
                  <ntp-servers><primary-ntp-server><ntp-server-address>192.0.2.10</ntp-server-address></primary-ntp-server>
                    <secondary-ntp-server><ntp-server-address>192.0.2.11</ntp-server-address></secondary-ntp-server></ntp-servers>
                  <permitted-ip><entry name="192.0.2.0/24"/><entry name="198.51.100.0/24"/></permitted-ip>
                  <login-banner>  two
              lines &amp; a &lt;tag&gt; &#x41;  </login-banner>
                  <service><disable-telnet>yes</disable-telnet></service>
                </system>
                <high-availability><enabled>yes</enabled><group><group-id>20</group-id>
                  <election-option><device-priority>90</device-priority></election-option></group></high-availability>
                <setting><management><idle-timeout>10</idle-timeout></management><config><rematch>yes</rematch></config></setting>
                </deviceconfig>
                <network><interface><ethernet><entry name="ethernet1/1"><layer3><units><entry name="ethernet1/1.5"/></units></layer3></entry>
                    <entry name="ethernet1/2"><layer3/></entry></ethernet>
                    <loopback><units><entry name="loopback.1"/></units></loopback></interface>
                  <virtual-router><entry name="default"/><entry name="second"/></virtual-router></network>
                <vsys><entry name="vsys1"><zone><entry name="trust"/><entry name="untrust"/></zone></entry>
                  <entry name="vsys2"><display-name>Synthetic context</display-name></entry></vsys>
              </entry></devices>
              <mgt-config><users><entry name="admin"><phash>[REDACTED]</phash>
                <permissions><role-based><superuser>yes</superuser></role-based></permissions></entry></users>
                <password-complexity><minimum-length>14</minimum-length></password-complexity></mgt-config>
              <shared><log-settings><syslog><entry name="s1"/></syslog></log-settings></shared>
            </config></result></response>
            """;

    private static final List<String> CASES = List.of(
            FULL,
            "<config><mgt-config><users><entry name=\"admin\"><phash>[REDACTED]</phash></entry></users></mgt-config></config>",
            "<config><a> [REDACTED]\n </a><b>[REDACTED] x</b><c name=\"x\">[REDACTED]</c></config>",
            // attributes: empty, absent, other, prefixed, undeclared prefix, entity and line break inside
            "<config xmlns:p=\"urn:synthetic\"><entry name=\"\"><v>1</v></entry><entry p:name=\"no\"><v>2</v></entry>"
                    + "<entry other=\"x\" name=\"A &amp;\n B\"><v>3</v></entry><q:entry name=\"C\"><q:v>4</q:v></q:entry></config>",
            // empty elements, whitespace only, and the three counted-only tags themselves as leaves
            "<config><empty/><empty></empty><blank>   </blank><network/><vsys></vsys><shared>text</shared></config>",
            "<network><a>1</a></network>",
            "<a>root leaf</a>",
            "<a/>",
            // mixed text, comments, processing instructions, CDATA
            "<config>before<a>1</a>between<b>x<!-- c -->y<?pi z?>z</b>after</config>",
            "<config><a><![CDATA[<not> & markup]]></a><b>p<![CDATA[q]]>r</b><c><![CDATA[  [REDACTED]  ]]></c><d><![CDATA[]]></d></config>",
            "<config><a><!-- only a comment --></a><b>x\r\ny&#13;z</b><c>çğ €</c></config>",
            // nested names of the dropped and counted tags
            "<config><vsys><entry><vsys><entry><network><vsys><entry/></vsys></network></entry></vsys></entry></vsys><after>1</after>"
                    + "<zone><entry/></zone><network><virtual-router><entry/></virtual-router><network><interface><vlan><units>"
                    + "<entry/></units></vlan></interface></network></network><not-network><v>1</v></not-network></config>",
            "<config><a name=\"n1\"><a name=\"n2\"><a name=\"n1\">1</a></a><a>2</a></a><a>3</a></config>",
            // malformed or refused: no rows at all
            "", "   ", "text only", "<config>", "<config><a>1</a>", "<config><a></b></config>", "<a></a><b></b>", "<a></a>junk",
            "<a b=\"1\" b=\"2\"/>", "<a>&undefined;</a>", "<a>\u0001</a>", "<a attr=\"<\"/>", " <?xml version=\"1.0\"?><a/>",
            "<!DOCTYPE x><x><a>1</a></x>", "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>",
            "<!DOCTYPE x SYSTEM \"http://192.0.2.1/x.dtd\"><x><a>1</a></x>");

    @Test
    void theStreamGivesTheRowsOfTheDomOnFixturesAndCorners() {
        for (String xml : CASES) {
            assertEquals(DomPaloAltoProjection.paloAlto(xml), ConfigurationProjection.paloAlto(xml), xml);
        }
    }

    @Test
    void anUnreadableDocumentIsToldApartFromOneWithoutSettings() {
        assertEquals(Optional.empty(), ConfigurationProjection.paloAltoIfReadable("<config><a>1</a>"));
        assertEquals(Optional.empty(), ConfigurationProjection.paloAltoIfReadable("<!DOCTYPE x><x/>"));
        assertEquals(Optional.empty(), ConfigurationProjection.paloAltoIfReadable((String) null));
        assertEquals(List.of(), ConfigurationProjection.paloAlto(null));
        assertTrue(ConfigurationProjection.paloAltoIfReadable("<config/>").isPresent());
        // the fixture really produces rows (two empty lists would also compare equal)
        assertTrue(ConfigurationProjection.paloAlto(FULL).size() > 20);
    }

    private static final String[] TAGS = {"config", "devices", "entry", "entry", "entry", "deviceconfig", "system", "dns-setting",
            "servers", "primary", "secondary", "ntp-servers", "primary-ntp-server", "high-availability", "interface", "ha1",
            "ip-address", "network", "virtual-router", "ethernet", "units", "zone", "vsys", "shared", "log-settings",
            "mgt-config", "users", "hostname", "setting", "management"};
    private static final String[] NAMES = {"", "localhost.localdomain", "vsys1", "ethernet1/1", "OBJ &amp; x", "system", "admin"};
    private static final String[] TEXTS = {"", " ", "yes", "192.0.2.7", "[REDACTED]", " [REDACTED] ", "<![CDATA[a<b]]>",
            "a<!-- c -->b", "x&amp;y&#13;", "<?pi z?>q"};

    private static void randomElement(Random random, StringBuilder out, String tag, int depth) {
        out.append('<').append(tag);
        if (random.nextInt(3) == 0) {
            out.append(" name=\"").append(NAMES[random.nextInt(NAMES.length)]).append('"');
        }
        out.append('>');
        int children = depth >= 8 || random.nextInt(4) == 0 ? 0 : 1 + random.nextInt(3);
        if (children == 0 || random.nextInt(6) == 0) {
            out.append(TEXTS[random.nextInt(TEXTS.length)]);
        }
        for (int i = 0; i < children; i++) {
            randomElement(random, out, TAGS[random.nextInt(TAGS.length)], depth + 1);
        }
        out.append("</").append(tag).append('>');
    }

    @Test
    void theStreamGivesTheRowsOfTheDomOnGeneratedDocuments() {
        Random random = new Random(20261224L);
        int rows = 0;
        for (int i = 0; i < 3000; i++) {
            StringBuilder xml = new StringBuilder();
            randomElement(random, xml, "config", 0);
            String document = xml.toString();
            List<ConfigurationProjection.Row> expected = DomPaloAltoProjection.paloAlto(document);
            assertEquals(expected, ConfigurationProjection.paloAlto(document), document);
            rows += expected.size();
        }
        assertTrue(rows > 20_000, "generated documents carry rows: " + rows);
    }

    private static long usedAfterGc() {
        System.gc();
        return ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();
    }

    /** Measures the live heap at every 8 MB of input and once at its end, while the projection holds what it holds. */
    private static final class SamplingReader extends FilterReader {
        private static final long EVERY = 8L << 20;
        private long read;
        private long next = EVERY;
        long peak;
        int samples;

        SamplingReader(Reader in) {
            super(in);
        }

        @Override
        public int read(char[] buffer, int offset, int length) throws IOException {
            int n = super.read(buffer, offset, length);
            read += Math.max(n, 0);
            if (n < 0 || read >= next) {
                next = read + EVERY;
                peak = Math.max(peak, usedAfterGc());
                samples++;
            }
            return n;
        }

        @Override
        public int read() throws IOException {
            char[] one = new char[1];
            return read(one, 0, 1) < 0 ? -1 : one[0];
        }
    }

    /** At least 80 MB, nearly all of it under /vsys/ and /shared/, like the live document that filled a 6 GiB heap. */
    private static String largeDocument() {
        int target = 80 << 20;
        StringBuilder xml = new StringBuilder(target + (1 << 20));
        xml.append("<response status=\"success\"><result><config><devices><entry name=\"localhost.localdomain\">")
                .append("<deviceconfig><system><hostname>FW-TANGO-04</hostname></system></deviceconfig>")
                .append("<network><interface><ethernet><entry name=\"ethernet1/1\"/></ethernet></interface></network>")
                .append("<vsys><entry name=\"vsys1\"><zone><entry name=\"trust\"/></zone><address>");
        for (int i = 0; xml.length() < target / 2; i++) {
            xml.append("<entry name=\"OBJ-SYNTHETIC-").append(i).append("\"><ip-netmask>192.0.2.").append(i % 250)
                    .append("/32</ip-netmask><description>synthetic address object</description></entry>");
        }
        xml.append("</address></entry></vsys></entry></devices><shared><address>");
        for (int i = 0; xml.length() < target; i++) {
            xml.append("<entry name=\"OBJ-SHARED-").append(i).append("\"><fqdn>host-").append(i)
                    .append(".example.test</fqdn></entry>");
        }
        return xml.append("</address></shared></config></result></response>").toString();
    }

    @Test
    void anEightyMegabyteDocumentIsProjectedWithinASmallExtraHeap() {
        String xml = largeDocument();
        assertTrue(xml.length() >= 80 << 20);
        long before = usedAfterGc();
        SamplingReader reader = new SamplingReader(new StringReader(xml));
        List<ConfigurationProjection.Row> rows = ConfigurationProjection.paloAltoIfReadable(reader).orElseThrow();
        assertEquals(List.of("FW-TANGO-04", "1", "0", "1", "1"), rows.stream().map(ConfigurationProjection.Row::value).toList());
        assertTrue(reader.samples >= 8, "sampled during the whole read: " + reader.samples);
        long extra = reader.peak - before;
        System.out.println("[palo-alto-stream] input MB=" + (xml.length() >> 20) + " peak extra heap KB=" + (extra >> 10));
        // A DOM of this document needs well over 500 MB; the stream holds the open elements and the rows.
        assertTrue(extra < 48L << 20, "extra live heap during the projection: " + (extra >> 20) + " MB");
    }
}
