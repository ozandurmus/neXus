package com.securityexpert.nexus.ui2.service.splunk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/** Only the commands of the closed list are started; whatever can be read two ways is refused (synthetic searches only). */
class SplunkSearchGuardTest {

    private static String sent(String search) {
        try {
            return SplunkSearchGuard.check(search).text();
        } catch (SplunkSearchGuard.Refused refused) {
            throw new AssertionError(search + " -> " + refused.getMessage());
        }
    }

    private static String refusal(String search) {
        return assertThrows(SplunkSearchGuard.Refused.class, () -> SplunkSearchGuard.check(search), search).getMessage();
    }

    @Test
    void theExampleSearchesAreSent() {
        String rule = "index=checkpoint sourcetype=cp_log rule_uid=\"11111111-2222-4333-8444-555555555555\" action=allowed "
                + "(proto=6 OR proto=17) | bin _time span=1d | stats count by _time src dest dest_port proto rule_uid action "
                + "| eval time=floor(_time) | table time src dest dest_port proto rule_uid action count";
        assertEquals("search " + rule, sent(rule));
        sent("index=checkpoint sourcetype=cp_log rule_uid=\"<UID>\" action=allowed | stats count by dest dest_port proto "
                + "| sort - count | head 20");
        sent("index=checkpoint sourcetype=cp_log | head 100 | fieldsummary | table field count distinct_count");
    }

    @Test
    void theFirstWordsAreSentAsTheyAreRead() {
        assertEquals("search index=a", sent("  search index=a  "));
        assertEquals("| tstats count where index=a by host", sent("| tstats count where index=a by host"));
        assertEquals("| inputlookup zones.csv", sent("| inputlookup zones.csv"));
        // A first word that looks like a command is only a term of the search.
        assertEquals("search delete", sent("delete"));
        assertEquals("search Search", sent("search Search"));
    }

    @Test
    void commandsThatWriteSendOrRunAreRefusedByName() {
        for (String command : List.of("delete", "outputlookup", "outputcsv", "collect", "sendemail", "script", "map",
                "rest", "savedsearch", "makeresults", "dbxquery", "tscollect", "mcollect", "meventcollect", "run", "from")) {
            String message = refusal("index=a | " + command + " x");
            assertTrue(message.contains("'" + command + "'"), message);
            refusal("| " + command);
        }
        assertTrue(refusal("index=a | DeLeTe").contains("'DeLeTe'"));
        refusal("index=a |\n\t delete");
        refusal("index=a|delete");
        refusal("index=a | eval x=1 |\r\n outputlookup y.csv");
        refusal("index=a | delete(x)");
        refusal("index=a | \"delete\"");
    }

    @Test
    void quotedTextIsNeverReadAsACommand() {
        sent("index=a msg=\"x | delete [ outputcsv ] ` \\\" | rest\" | stats count");
        sent("index=a | rex field=_raw \"(?<ip>\\d+)|(?<x>[^|]+)\" | table ip");
        sent("index=a | where like('field name', \"a|b\")");
        refusal("index=a msg=\"x\" | delete");
        refusal("index=a msg=\"x\\\\\" | delete");
        refusal("index=a msg=\"unclosed | delete");
    }

    @Test
    void whatSplunkCouldReadAnotherWayIsRefused() {
        refusal("index=a | eval x='a\"b' | delete | eval y=\"c\"");
        refusal("index=a | eval x='a|b'");
        refusal("index=a x=\\\" | delete | search y=\\\"");
        refusal("index=a x=a\\| delete");
        refusal("index=a \u0007");
        // An apostrophe alone hides nothing.
        sent("index=a user=O'Brien");
        refusal("index=a user=O'Brien | delete");
    }

    @Test
    void subsearchesAreReadTheSameWay() {
        sent("index=a [ search index=b | dedup src | fields src ] | stats count");
        sent("index=a [ search index=b [ | inputlookup z.csv | fields dest ] | fields src ]");
        sent("index=a | append [ search index=b | stats count ] | appendpipe [ stats sum(count) as count ]");
        sent("index=a | join type=left src [ search index=b | table src dest ]");
        refusal("index=a [ search index=b | delete ]");
        refusal("index=a [ search index=b [ | rest /services ] ]");
        refusal("index=a | append [ | outputcsv x ]");
        refusal("index=a | appendpipe [ delete ]");
        refusal("index=a | appendpipe [ [ search x ] ]");
        refusal("index=a | [ search x ]");
        refusal("index=a | append [ search x");
        refusal("index=a | append search x ]");
        refusal("index=a [ ]");
    }

    @Test
    void aSubsearchCannotWriteRawTextIntoTheSearch() {
        refusal("index=a [ search index=b | eval q=\"| delete\" | return $q ]");
        refusal("index=a [ search index=b | eval search=\"x\" ]");
        refusal("index=a [ search index=b | rename x as query ]");
        refusal("index=a [ search index=b | rename x as \"search\" ]");
        refusal("index=a [ search index=b | format \"\" \"\" \"\" \"\" \"x\" \"\" ]");
        refusal("index=a [ search index=b | rex \"(?<search>.*)\" ]");
        refusal("index=a [ search index=b | transpose ]");
        refusal("index=a [ search index=b | append [ search x | return $y ] ]");
        sent("index=a [ search index=b | return 10 src ]");
        sent("index=a [ search index=b | fields src | format ]");
    }

    @Test
    void macrosCommentsAndEmptyCommandsAreHandled() {
        assertTrue(refusal("index=a | `my_macro(1)`").contains("'my_macro(1)'"));
        refusal("index=a [ `m` ]");
        refusal("index=a ` | delete");
        // A comment is cut out, so what was read is what is sent.
        assertEquals("search index=a   | stats count", sent("index=a ``` | delete \" [ ``` | stats count"));
        refusal("index=a ``` not closed | stats count");
        refusal("index=a ```x``` | delete");
        refusal("index=a |");
        refusal("index=a || stats count");
        refusal("   ");
        refusal("index=a savedsearch=nightly");
        refusal("index=a | search savedsplunk = x");
        refusal("x".repeat(SplunkSearchGuard.MAX_LENGTH + 1));
    }
}
