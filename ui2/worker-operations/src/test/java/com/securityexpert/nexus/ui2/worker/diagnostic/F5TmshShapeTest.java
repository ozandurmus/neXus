package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The limits and the closed value classes of the S8 to S10 shape; synthetic text only. */
class F5TmshShapeTest {

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> paths(Map<String, Object> projection) {
        return (List<Map<String, Object>>) projection.get("paths");
    }

    @Test
    void aValueIsOnlyOneOfTheClosedClasses() {
        Map<String, String> classes = Map.ofEntries(Map.entry("192.0.2.1", "address"), Map.entry("192.0.2.0/24", "address"),
                Map.entry("2001:db8::1", "address"), Map.entry("192.0.2.1%2", "address%number"),
                Map.entry("2001:db8::1%12", "address%number"), Map.entry("https", "port word"), Map.entry("8443", "number"),
                Map.entry("no", "yes/no word"), Map.entry("disabled", "enabled/disabled word"), Map.entry("none", "none"),
                Map.entry("zz-tango", "other"), Map.entry("999.0.0.1", "other"), Map.entry("192.0.2.1:http", "other"),
                Map.entry("Common/192.0.2.1", "other"));
        classes.forEach((value, expected) -> assertEquals(expected, F5TmshShape.valueClass(List.of(value)), value));
        assertEquals("other", F5TmshShape.valueClass(List.of("192.0.2.1", "192.0.2.2")));
        assertTrue(F5TmshShape.CLASSES.containsAll(classes.values()));
    }

    @Test
    void moreThanFourHundredPathsIsOverTheLimit() {
        StringBuilder text = new StringBuilder("ltm pool zz {\n");
        for (int i = 0; i < F5TmshShape.MAX_PATHS; i++) text.append("    prop").append(i).append(" 1\n");
        var atTheLimit = F5TmshShape.read(text + "}").projection();
        assertEquals("LISTED", atTheLimit.get("state"));
        assertEquals(F5TmshShape.MAX_PATHS, paths(atTheLimit).size());

        var over = F5TmshShape.read(text + "    one-more 1\n    prop0 2\n}").projection();
        assertEquals("OVER_LIMIT", over.get("state"));
        assertEquals(F5TmshShape.MAX_PATHS, paths(over).size());
    }

    @Test
    void nothingBelowTheSixthLevelIsListed() {
        var shape = F5TmshShape.read("""
                ltm pool zz {
                    members {
                        zz-node:80 {
                            aa {
                                zz-one:1 {
                                    bb {
                                        zz-two:2 {
                                            cc 1
                                        }
                                    }
                                }
                            }
                        }
                    }
                }""").projection();

        assertEquals(List.of("members", "members > <item>", "members > <item> > aa", "members > <item> > aa > <item>",
                "members > <item> > aa > <item> > bb", "members > <item> > aa > <item> > bb > <item>"),
                paths(shape).stream().map(entry -> entry.get("path")).toList());
        assertEquals(1L, shape.get("deeperNotListed"));
    }
}
