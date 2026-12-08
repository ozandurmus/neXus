package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Synthetic Panorama log-query answers the diagnostic tests of worker-operations and worker-policy share (module
 * independence phase 2, step 3: one worker module's tests no longer read another worker module's test classes).
 * Synthetic values only (FW-TANGO-04, 192.0.2.x).
 */
public final class PanLogTestData {
    private static final DateTimeFormatter PAN_TIME = DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss");
    private static final LocalDateTime BASE = LocalDateTime.of(2026, 10, 15, 10, 0, 0);

    public static final String ACTIVE = "<response status=\"success\"><result><job><id>41</id><status>ACT</status></job>"
            + "<log><logs count=\"0\" progress=\"20\"/></log></result></response>";
    public static final String ENQUEUED = "<response status=\"success\"><result><msg><line>query job enqueued with jobid 41</line></msg>"
            + "<job>41</job></result></response>";

    private PanLogTestData() {
    }

    public static String ts(int secondsFromBase) {
        return BASE.plusSeconds(secondsFromBase).format(PAN_TIME);
    }

    public static String entry(String time, String seqno, String... extra) {
        StringBuilder xml = new StringBuilder("<entry logid=\"7000000000000000001\"><receive_time>").append(time)
                .append("</receive_time><serial>SYNTHSERIAL0001</serial><seqno>").append(seqno)
                .append("</seqno><type>SYSTEM</type><device_name>FW-TANGO-04</device_name><eventid>general</eventid>")
                .append("<opaque>User synthetic-user logged in from 192.0.2.15</opaque>");
        for (int i = 0; i + 1 < extra.length; i += 2) {
            xml.append('<').append(extra[i]).append('>').append(extra[i + 1]).append("</").append(extra[i]).append('>');
        }
        return xml.append("</entry>").toString();
    }

    public static String fin(List<String> entries) {
        return "<response status=\"success\"><result><job><tenq>2026/10/15 10:15:00</tenq><id>41</id><status>FIN</status></job>"
                + "<log><logs count=\"" + entries.size() + "\" progress=\"100\">" + String.join("", entries)
                + "</logs></log></result></response>";
    }
}
