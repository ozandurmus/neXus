package com.securityexpert.nexus.ui2.service.failover;

import java.time.Instant;
import java.util.Map;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ReadinessCheckViewTest {
    private static final ObjectMapper JSON=new ObjectMapper();
    private static final Instant OBSERVED=Instant.parse("2026-09-30T12:00:00Z");
    private static Map<String,Object> row(boolean pan,int no,String status,String derived) throws Exception {
        return ReadinessCheckView.fields(pan?"palo_alto":"check_point",no,"Member 1",status,JSON.readTree(derived),OBSERVED);
    }
    /** G2368: an unconfirmed FortiGate switch names the condition its last poll lacked; older evidence keeps its words. */
    @Test void fgtUnconfirmedSwitchNamesTheLastUnsettledCondition() throws Exception {
        String base="\"reason\":\"SWITCH_NOT_CONFIRMED\",\"writeAnswer\":\"REPLIED\",\"sessionDropped\":\"false\","
            +"\"settleSeconds\":\"UNKNOWN\",\"polls\":30,\"unreachablePolls\":0,\"budgetSeconds\":300";
        var single=ReadinessCheckView.fields("fortinet",11,"Member 1","UNKNOWN",
            JSON.readTree("{"+base+",\"lastUnsettled\":\"ANSWERED_BY_FORMER_PRIMARY\",\"basis\":\"PRIMARY_REPORT\"}"),OBSERVED);
        String words=(String)single.get("summary");
        assertTrue(words.startsWith("New roles not confirmed within 300 s"),words);
        assertTrue(words.contains("last poll: the former primary answered on this address and reports the new roles"),words);
        assertEquals(false,single.get("blocking"));
        var older=ReadinessCheckView.fields("fortinet",11,"Member 1","UNKNOWN",JSON.readTree("{"+base+",\"basis\":\"PRIMARY_REPORT\"}"),OBSERVED);
        assertEquals("New roles not confirmed within 300 s; the device answered the command; 30 polls, 0 without an answer",older.get("summary"));
        var pair=ReadinessCheckView.fields("fortinet",11,"Member 1","UNKNOWN",JSON.readTree("{"+base
            +",\"unreachablePollsNewPrimary\":0,\"unreachablePollsFormerPrimary\":0,\"newPrimaryDirect\":false,\"formerPrimaryDirect\":true"
            +",\"lastUnsettledNewPrimary\":\"HEALTH_NOT_OK\",\"lastUnsettledFormerPrimary\":\"NONE\",\"basis\":\"BOTH_MEMBERS_DIRECT\"}"),OBSERVED);
        String pairWords=(String)pair.get("summary");
        assertTrue(pairWords.endsWith("; last poll, new primary: HA health was not OK"),pairWords);
    }
    @Test void cpDerivedFixturesHaveReadableSentences() throws Exception {
        Object[][] cases={
            {1,"{\"role\":\"ACTIVE\"}","Active"},
            {2,"{\"entries\":4}","4 cluster IP entries, same on both members"},
            {3,"{\"up\":3,\"required\":3}","3 of 3 required interfaces up"},
            {5,"{\"count\":4}","4 ARP entries"},
            {6,"{\"count\":100,\"peak\":150}","100 connections, 150 peak"},
            {8,"{\"bytesPerSecond\":400}","400 bytes/s"},
            {9,"{\"sentRejectNotifications\":4554}","Sync OK, 0 lost updates (4554 sent rejects)"},
            {10,"{\"installedAt\":\"10Sep2018 14:01:25\"}","Same policy on both members"},
            {11,"{\"pnotes\":[]}","No pnotes in problem state"},
            {12,"{\"noneConfigured\":true}","No bonds configured"},
            {13,"{\"lastFailoverAt\":\"2026-01-11T12:00:00Z\"}","Last failover 11 Jan 2026 (262 days before this check)"},
            {14,"{\"defaultRoute\":true,\"routeCount\":4}","Default route present, 4 routes"}
        };
        for (Object[] c:cases) {
            var view=row(false,(int)c[0],"PASS",(String)c[1]);
            assertEquals(c[2],view.get("summary"));
            assertEquals((int)c[0]!=5 && (int)c[0]!=13,view.get("blocking"));
            assertEquals("Member 1",view.get("member"));
            assertEquals("PASS",view.get("result"));
        }
    }
    /** Pilot 2026-10-21/22: a measured traffic rate stored as a double is shown in human units, never "Count unavailable". */
    @Test void trafficRateShowsTheMeasuredRateInHumanUnits() throws Exception {
        Object[][] cases={
            {"{\"bytesPerSecond\":1.4E9,\"selectedCount\":2,\"reason\":\"NONE\"}","PASS","1.4 GB/s"},
            {"{\"bytesPerSecond\":400.0}","PASS","400 bytes/s"},
            {"{\"bytesPerSecond\":1500}","PASS","1.5 KB/s"},
            {"{\"bytesPerSecond\":2000000.0}","PASS","2 MB/s"},
            {"{\"bytesPerSecond\":999999.0}","PASS","1 MB/s"},
            {"{\"bytesPerSecond\":120.0}","FAIL","120 bytes/s, below tolerance"},
            {"{\"bytesPerSecond\":-1.0}","FAIL","Rate unavailable"},
            {"{}","PASS","Rate unavailable"},
        };
        for(Object[] c:cases) assertEquals(c[2],row(false,8,(String)c[1],(String)c[0]).get("summary"),(String)c[0]);
    }
    /** VSX chassis (2026-10-24): check 8 is not applicable in VS0 and never blocks; a plain cluster stays blocking. */
    @Test void chassisTrafficIsMeasuredPerVirtualSystemAndNonBlocking() throws Exception {
        String derived="{\"reason\":\"TRAFFIC_MEASURED_PER_VIRTUAL_SYSTEM\",\"selectedCount\":0}";
        var view=row(false,8,"NOT_EVALUATED",derived);
        assertEquals("Measured per Virtual System",view.get("summary"));
        assertEquals(false,view.get("blocking"));
        assertEquals(true,row(false,8,"UNKNOWN","{\"reason\":\"NO_TRAFFIC_INTERFACES\",\"selectedCount\":0}").get("blocking"));
    }
    @Test void panConfigSyncDisabledOnTheDeviceIsNamed() throws Exception {
        String off="{\"first\":{\"running-sync\":\"not synchronized\",\"running-sync-enabled\":\"no\"},"
            + "\"second\":{\"running-sync\":\"not synchronized\",\"running-sync-enabled\":\"no\"},\"missing\":[],\"unrecognised\":[]}";
        assertTrue(String.valueOf(row(true,4,"UNKNOWN",off).get("summary")).startsWith("Config sync is disabled on this HA pair"));
        assertEquals("Configuration sync field missing or not recognised",
            row(true,4,"UNKNOWN","{\"missing\":[\"first.running-sync\"],\"unrecognised\":[]}").get("summary"));
    }
    @Test void panConfigSyncDisabledFailIsNamedWithCount() throws Exception {
        assertEquals("Config sync is disabled on 2 member(s): the running configurations are not kept equal",
            row(true,4,"FAIL","{\"reason\":\"CONFIG_SYNC_DISABLED\",\"membersDisabled\":2}").get("summary"));
        assertEquals("Configuration not synchronized",row(true,4,"FAIL","{\"first\":{}}").get("summary"));
    }
    @Test void panConfigSyncOffIsNamedPerMember() throws Exception {
        String map="\"syncEnabledByMember\":{\"first\":\"yes\",\"second\":\"no\"}";
        var first=row(true,4,"FAIL","{\"reason\":\"CONFIG_SYNC_DISABLED\",\"membersDisabled\":1,"+map+",\"self\":\"first\"}");
        var second=row(true,4,"FAIL","{\"reason\":\"CONFIG_SYNC_DISABLED\",\"membersDisabled\":1,"+map+",\"self\":\"second\"}");
        assertEquals("Config sync enabled on this member; its peer has it off",first.get("summary"));
        assertEquals("on",first.get("memberSync"));
        assertEquals("Config sync is OFF on this member (Device > High Availability > General > Setup > Enable Config Sync)",second.get("summary"));
        assertEquals("off",second.get("memberSync"));
        assertEquals("FAIL",second.get("result"));
        assertEquals("FAIL",first.get("result"));
        var both=row(true,4,"FAIL","{\"reason\":\"CONFIG_SYNC_DISABLED\",\"membersDisabled\":2,"
            +"\"syncEnabledByMember\":{\"first\":\"no\",\"second\":\"no\"},\"self\":\"first\"}");
        assertEquals("off",both.get("memberSync"));
    }
    @Test void panConfigSyncUnknownMemberIsNeverShownAsEnabled() throws Exception {
        String d="{\"reason\":\"CONFIG_SYNC_DISABLED\",\"membersDisabled\":1,"
            +"\"syncEnabledByMember\":{\"first\":\"unknown\",\"second\":\"no\"},\"self\":\"first\"}";
        var unknown=row(true,4,"FAIL",d);
        assertEquals("unknown",unknown.get("memberSync"));
        assertEquals("Config sync setting of this member is not known; its peer has it off",unknown.get("summary"));
    }
    @Test void panConfigSyncOldEvidenceKeepsThePairWideText() throws Exception {
        // No per-member map, or a map without the row's own marker: today's wording, and no memberSync field.
        var old=row(true,4,"FAIL","{\"reason\":\"CONFIG_SYNC_DISABLED\",\"membersDisabled\":1}");
        assertEquals("Config sync is disabled on 1 member(s): the running configurations are not kept equal",old.get("summary"));
        assertFalse(old.containsKey("memberSync"));
        var noSelf=row(true,4,"FAIL","{\"reason\":\"CONFIG_SYNC_DISABLED\",\"membersDisabled\":1,"
            +"\"syncEnabledByMember\":{\"first\":\"yes\",\"second\":\"no\"}}");
        assertEquals("Config sync is disabled on 1 member(s): the running configurations are not kept equal",noSelf.get("summary"));
        assertFalse(noSelf.containsKey("memberSync"));
    }
    /** PO decision 2026-10-20 item 2: the "Recovery mode" row the PO picks a pilot unit by. */
    @Test void recoveryModeRowIsBlockingAndNamesTheObservedMode() throws Exception {
        var active=row(false,15,"PASS","{\"recoveryMode\":\"ACTIVE_UP\",\"reason\":\"ACTIVE_UP\"}");
        assertEquals("Recovery mode",active.get("title"));
        assertEquals(true,active.get("blocking"));
        assertEquals("Active Up: the former active returns as standby",active.get("summary"));
        assertEquals("Primary Up: the return step could preempt; failover is refused",
            row(false,15,"FAIL","{\"recoveryMode\":\"PRIMARY_UP\"}").get("summary"));
        assertEquals("Recovery mode not recognised; failover is refused unless both members report Active Up",
            row(false,15,"UNKNOWN","{\"recoveryMode\":\"UNKNOWN\"}").get("summary"));
    }
    @Test void syncFailureExplainsStatusAndEveryNonzeroCounter() throws Exception {
        for(String state:new String[]{"Off - Full-sync failure","Fullsync in progress"})
            assertEquals("Sync status: "+state,row(false,9,"FAIL","{\"syncStatus\":\""+state+"\"}").get("summary"));
        assertEquals("Sync OK but 12 lost bulk update events (counter since boot)",
            row(false,9,"FAIL","{\"syncStatus\":\"OK\",\"lostUpdates\":0,\"lostBulkUpdateEvents\":12}").get("summary"));
        assertEquals("Sync OK but 2 lost updates (counter since boot); 3 unsynchronized updates (counter since boot)",
            row(false,9,"FAIL","{\"syncStatus\":\"OK\",\"lostUpdates\":2,\"unsynchronizedUpdates\":3}").get("summary"));
        assertEquals("Sync not ready",row(false,9,"FAIL","{}").get("summary"));
    }

    @Test void panChecksAndUnknownReasonsAreReadable() throws Exception {
        String[] summaries={"Active","Reciprocal peer relationship verified","Required HA links up on both members",
            "Running configuration synchronized on both members","Sessions synchronized on both members",
            "100 active sessions","Software and content versions match on both members"};
        for (int no=1;no<=7;no++) {
            assertEquals(summaries[no-1],row(true,no,"PASS","{\"role\":\"active\",\"count\":100}").get("summary"));
            assertTrue((boolean)row(true,no,"UNKNOWN","{}").get("blocking"));
            assertFalse(row(true,no,"UNKNOWN","{}").get("summary").toString().contains("{"));
        }
        assertEquals("Interface table not recognised",row(false,3,"UNKNOWN","{\"up\":0}").get("summary"));
    }
    @Test void unknownChecksWithMissingFieldsNeverRenderJsonFragments() throws Exception {
        assertEquals("Session sync fields missing or not recognised: /response/result/enabled and messages/entry fields enable, sent, recv and desc",
            row(true,5,"UNKNOWN","{}").get("summary"));
        for (boolean pan:new boolean[]{false,true}) for (int no=1;no<=14;no++)
            for (String derived:new String[]{"{}","null","[]"}) {
                var view=row(pan,no,"UNKNOWN",derived);
                String summary=view.get("summary").toString();
                assertFalse(summary.isBlank());
                assertFalse(summary.contains("{") || summary.contains("}")
                    || summary.contains("[") || summary.contains("]"));
                assertEquals("UNKNOWN",view.get("result"));
            }
    }
    @Test void readinessSyncReportsBaselineAndIncrementInsteadOfLifetimeLoss() throws Exception {
        assertEquals("Sync OK, baseline recorded",row(false,9,"PASS",
            "{\"lostUpdates\":853745,\"baselineRecorded\":true}").get("summary"));
        assertEquals("Sync OK, no lost-counter increase",row(false,9,"PASS",
            "{\"lostUpdates\":853745,\"baselineAt\":\"2026-09-30T12:00:00Z\"}").get("summary"));
        assertEquals("Sync OK but +2 lost updates since 2026-09-30T12:00:00Z",row(false,9,"FAIL",
            "{\"syncStatus\":\"OK\",\"lostUpdates\":853747,\"lostUpdatesIncrease\":2,"
            +"\"baselineAt\":\"2026-09-30T12:00:00Z\"}").get("summary"));
    }
    /** PO 2026-11-23: the VS0 policy row of a VSX chassis warns, never blocks; the worker nests the parity per source. */
    @Test void vs0PolicySkewOfAVsxChassisIsANonBlockingWarning() throws Exception {
        var warn=row(false,10,"WARN","{\"fwStat\":{\"reason\":\"VS0_INSTALL_TIMES_DIFFER\",\"installSkewSeconds\":"
            +62L*86_400+",\"policyNamesMatch\":true}}");
        assertEquals("Same VS0 policy name; install times differ by 62 days -- reinstall the VSX gateway policy to align",
            warn.get("summary"));
        assertEquals(false,warn.get("blocking"));
        assertEquals("WARN",warn.get("result"));
        assertTrue(row(false,10,"WARN","{\"reason\":\"VS0_INSTALL_TIMES_DIFFER\",\"installSkewSeconds\":86400}")
            .get("summary").toString().contains("differ by 1 day --"));
        assertTrue(row(false,10,"WARN","{\"reason\":\"VS0_INSTALL_TIMES_DIFFER\",\"installSkewSeconds\":7200}")
            .get("summary").toString().contains("differ by 2 h --"));
        // A failover row nests both sources: the source that is not a plain match explains the row.
        assertEquals("Policy names differ between members",row(false,10,"FAIL","{\"fwStat\":{\"reason\":\"POLICY_MATCH\"},"
            +"\"cpstat\":{\"reason\":\"POLICY_NAMES_DIFFER\"}}").get("summary"));
        // A FAIL row is never explained by a plain match, and a FAIL reason outranks a WARN one.
        assertEquals("Policy install continuity check failed",row(false,10,"FAIL","{\"fwStat\":{\"reason\":\"POLICY_MATCH\"},"
            +"\"cpstat\":{\"reason\":\"POLICY_MATCH\"},\"installContinuity\":\"FAIL\"}").get("summary"));
        assertEquals("Policy names differ between members",row(false,10,"FAIL","{\"fwStat\":{\"reason\":\"VS0_INSTALL_TIMES_DIFFER\","
            +"\"installSkewSeconds\":7200},\"cpstat\":{\"reason\":\"POLICY_NAMES_DIFFER\"}}").get("summary"));
        // Non-VSX skew keeps FAIL, blocking, with the existing text, also when nested.
        var fail=row(false,10,"FAIL","{\"fwStat\":{\"reason\":\"INSTALL_TIMES_DIFFER\",\"installSkewSeconds\":601}}");
        assertEquals("Same policy, installed 601 s apart (limit 10 min)",fail.get("summary"));
        assertEquals(true,fail.get("blocking"));
        assertEquals(true,row(false,10,"UNKNOWN","{\"fwStat\":{\"reason\":\"POLICY_UNRECOGNIZED\"}}").get("blocking"));
        assertEquals("Same policy on both members; installed within 10 min",
            row(false,10,"PASS","{\"fwStat\":{\"reason\":\"POLICY_MATCH\"}}").get("summary"));
    }
    @Test void smallLostUpdateIncreaseIsAWarningWithRateText() throws Exception {
        var warn=row(false,9,"WARN","{\"syncStatus\":\"OK\",\"lostUpdates\":36,\"lostUpdatesIncrease\":35,"
            +"\"elapsedSeconds\":21600,\"warnPerHour\":10,\"baselineAt\":\"2026-09-30T12:00:00Z\"}");
        assertEquals("Sync OK; +35 lost updates in 6 h (below 10 per hour)",warn.get("summary"));
        assertEquals("WARN",warn.get("result"));
        assertEquals("Sync OK; +1 lost updates in 4.1 h (below 10 per hour)",row(false,9,"WARN",
            "{\"lostUpdatesIncrease\":1,\"elapsedSeconds\":14760,\"warnPerHour\":10}").get("summary"));
    }
    @Test void tunedRulesExplainFailuresAndMaskTableAddresses() throws Exception {
        assertEquals("Same policy, installed 2 h apart (limit 10 min)",row(false,10,"FAIL",
            "{\"reason\":\"INSTALL_TIMES_DIFFER\",\"installSkewSeconds\":7200}").get("summary"));
        assertEquals("Same policy, installed 601 s apart (limit 10 min)",row(false,10,"FAIL",
            "{\"reason\":\"INSTALL_TIMES_DIFFER\",\"installSkewSeconds\":601}").get("summary"));
        assertEquals("Policy names differ between members",row(false,10,"FAIL",
            "{\"reason\":\"POLICY_NAMES_DIFFER\"}").get("summary"));
        assertEquals("Policy install time missing or invalid",row(false,10,"UNKNOWN",
            "{\"reason\":\"INSTALL_TIME_UNRECOGNIZED\"}").get("summary"));
        String counts="{\"count\":2285,\"peak\":56528,\"activeCount\":3127,\"comparedCount\":2285,"
            +"\"ratio\":0.7307,\"rule\":\"LOW_VOLUME_ABSOLUTE_OR_RATIO\"}";
        String connections=row(false,6,"PASS",counts).get("summary").toString();
        assertTrue(connections.contains("73.1%") && connections.contains("difference < 2000 or ratio >= 50%"));
        for(String rule:new String[]{"RATIO_80","POST_RATIO_80"})
            assertTrue(row(false,6,"FAIL",counts.replace("LOW_VOLUME_ABSOLUTE_OR_RATIO",rule))
                .get("summary").toString().contains(">= 80%"));
        String differences="{\"entries\":5,\"reason\":\"tables differ\",\"differences\":["
            +"{\"member\":\"01\",\"interface\":\"006\",\"reason\":\"ADDRESS_MISMATCH\",\"firstAddress\":1,\"secondAddress\":2},"
            +"{\"member\":\"1\",\"interface\":\"28\",\"reason\":\"MISSING_ON_SECOND\"}]}";
        for(String status:new String[]{"FAIL","UNKNOWN"}) {
            String table=row(false,2,status,differences).get("summary").toString();
            assertTrue(table.contains("interface 006: address differs (masked address 1 / masked address 2)"));
            assertTrue(table.contains("interface 28: missing on second observer"));
        }
        String malicious=differences.replace("\"firstAddress\":1","\"firstAddress\":\"192.0.2.1\"")
            .replace("\"interface\":\"28\"","\"interface\":\"192.0.2.2\"");
        assertFalse(row(false,2,"FAIL",malicious).get("summary").toString().contains("192.0.2."));
    }
    @Test void missingMemberAddressExplainsTheObserverWithoutAnInterfaceIndex() throws Exception {
        String derived="{\"entries\":4,\"differences\":[{\"member\":\"01\","
            +"\"reason\":\"MISSING_ON_SECOND\",\"firstAddress\":2,\"secondAddress\":0}]}";
        assertTrue(row(false,2,"FAIL",derived).get("summary").toString()
            .contains("table member 01: missing on second observer"));
        assertTrue(row(true,5,"UNKNOWN","{}").get("summary").toString().contains("messages/entry"));
        assertFalse(row(true,5,"UNKNOWN","{}").get("summary").toString().contains("Complete"));
    }
    @Test void missingPanSessionCountNamesTheCurrentAndLegacyFields() throws Exception {
        assertEquals("Session count missing or not recognised: /response/result/num-active or active-sessions",
            row(true,6,"UNKNOWN","{}").get("summary"));
    }
    /** PO 2026-10-24: on PAN-OS 12 or later check 6 reads show session meter; the view names that source. */
    @Test void panSessionMeterCountNamesItsSourceAndBelow12StaysAsItWas() throws Exception {
        assertEquals("100 active sessions (source: session meter)",
            row(true,6,"PASS","{\"count\":100,\"source\":\"session meter\"}").get("summary"));
        assertEquals("70 active sessions, below carry tolerance (source: session meter)",
            row(true,6,"FAIL","{\"count\":70,\"source\":\"session meter\"}").get("summary"));
        assertEquals("100 active sessions",row(true,6,"PASS","{\"count\":100}").get("summary"));
        assertEquals("Session count missing or not recognised (session meter): /response/result/entry/current",
            row(true,6,"UNKNOWN","{\"reason\":\"field not found\",\"source\":\"session meter\"}").get("summary"));
        assertEquals("Session counts not comparable: read with show session meter and show session info",
            row(true,6,"UNKNOWN","{\"reason\":\"mixed_sources\",\"source\":\"session meter\",\"other_source\":\"session info\"}")
                .get("summary"));
        assertEquals(true,row(true,6,"UNKNOWN","{\"reason\":\"mixed_sources\"}").get("blocking"));
    }
    @Test void panSessionSyncDisplaysOnlySafeEvidence() throws Exception {
        String facts="{\"active\":{\"enabled\":false,\"messages\":{\"session setup\":{\"enable\":true,\"sent\":1234,\"recv\":0}}},"
            +"\"passive\":{\"enabled\":false},\"missing\":[\"SYNTHETIC-PRIVATE-NAME\"],"
            +"\"unrecognised\":[\"SYNTHETIC-PRIVATE-NAME\"]}";
        String failed=row(true,5,"FAIL",facts).get("summary").toString();
        assertTrue(failed.contains("active sync disabled"));
        assertTrue(failed.contains("active session setup enabled, sent 1234, recv 0"));
        String unknown=row(true,5,"UNKNOWN",facts).get("summary").toString();
        assertTrue(unknown.contains("missing fields: 1") && unknown.contains("unrecognised values: 1"));
        assertFalse(unknown.contains("SYNTHETIC-PRIVATE-NAME"));
    }
    /** PO_DECISION_RECORD_2026_11_23_PAN_IDLE_SESSION_SYNC.md: the idle-pair warning text, still blocking-check row. */
    @Test void panIdleSessionSyncWarningIsNamedWithItsCounters() throws Exception {
        String facts="{\"reason\":\"NO_SESSIONS_TO_SYNCHRONIZE\",\"missing\":[],\"unrecognised\":[],"
            +"\"active\":{\"enabled\":true,\"messages\":{\"session setup\":{\"enable\":true,\"sent\":0,\"recv\":0}}},"
            +"\"passive\":{\"enabled\":false,\"messages\":{\"session setup\":{\"enable\":true,\"sent\":0,\"recv\":0}}}}";
        var warn=row(true,5,"WARN",facts);
        String summary=warn.get("summary").toString();
        assertTrue(summary.startsWith("No sessions to synchronize (0 active sessions on both members); "
            +"the session sync path is not proven by traffic."),summary);
        assertTrue(summary.contains("active sync enabled"));
        assertTrue(summary.contains("active session setup enabled, sent 0, recv 0"));
        assertFalse(summary.contains("failed or disabled"));
        assertEquals("WARN",warn.get("result"));
        assertEquals(true,warn.get("blocking"));
        assertFalse(row(true,5,"FAIL",facts).get("summary").toString().startsWith("No sessions to synchronize"));
    }
    @Test void sensitiveDerivedStringsNeverEnterSummaries() throws Exception {
        String derived="{\"role\":\"SYNTHETIC-PRIVATE-NAME\",\"reason\":\"SYNTHETIC-PRIVATE-NAME\","
            +"\"policy\":\"SYNTHETIC-PRIVATE-NAME\",\"up\":\"SYNTHETIC-PRIVATE-NAME\"}";
        for (boolean pan:new boolean[]{false,true}) for (int no=1;no<=14;no++)
            for (String status:new String[]{"PASS","FAIL","WARN","UNKNOWN"})
                assertFalse(row(pan,no,status,derived).get("summary").toString().contains("SYNTHETIC-PRIVATE-NAME"));
    }

    /** Cisco ASA (PO_DECISION_REQUEST_2026_11_13_ASA_FAILOVER_READINESS.md): own titles, check 9 informational. */
    @Test void ciscoAsaChecksHaveTheirOwnTitlesAndOnlyTheLastFailoverIsInformational() throws Exception {
        String[] titles={"Failover state and roles","Pair identity","Failover and state links","Monitored interfaces",
            "Configuration sync","Stateful replication","Sessions carried","Version parity","Last failover (information)"};
        for (int no=1;no<=9;no++) {
            var view=ReadinessCheckView.fields("cisco_asa",no,"Member 1","PASS",JSON.readTree("{\"reason\":\"X\",\"monitoredNormal\":3}"),OBSERVED);
            assertEquals(titles[no-1],view.get("title"));
            assertEquals(no!=9,view.get("blocking"));
            assertFalse(((String)view.get("summary")).isBlank());
        }
        assertEquals("Not read: the command is not approved yet",
            ReadinessCheckView.fields("cisco_asa",3,"Member 1","UNKNOWN",JSON.readTree("{\"reason\":\"GATE_NOT_SIGNED_OFF\"}"),OBSERVED).get("summary"));
        assertEquals("Failover groups or multiple contexts are not supported",
            ReadinessCheckView.fields("cisco_asa",1,"Member 1","UNKNOWN",JSON.readTree("{\"reason\":\"UNSUPPORTED_MODE\"}"),OBSERVED).get("summary"));
        // Check Point and Palo Alto output is untouched.
        assertEquals("Cluster state",row(false,1,"PASS","{\"role\":\"ACTIVE\"}").get("title"));
        assertEquals("HA mode and roles",row(true,1,"PASS","{\"role\":\"active\"}").get("title"));
    }

    /** FortiGate (PO_DECISION_RECORD_2026_11_17_FGT_FAILOVER_READINESS_READS.md): own titles, checks 6 and 9 never decide. */
    @Test void fortigateChecksHaveTheirOwnTitlesAndOnlySessionsAndLastFailoverAreNonBlocking() throws Exception {
        for (int no=1;no<=9;no++) {
            var view=ReadinessCheckView.fields("fortinet",no,"Member 1","PASS",JSON.readTree("{\"reason\":\"X\",\"heartbeatUp\":2,\"monitoredUp\":4}"),OBSERVED);
            assertFalse(((String)view.get("title")).isBlank());
            assertEquals(no!=6 && no!=9,view.get("blocking"),"check "+no);
            assertFalse(((String)view.get("summary")).isBlank());
        }
        assertEquals("HA mode and members",ReadinessCheckView.fields("fortinet",1,"Member 1","PASS",JSON.readTree("{}"),OBSERVED).get("title"));
        assertEquals("Not read: the command is not approved yet",
            ReadinessCheckView.fields("fortinet",4,"Member 1","UNKNOWN",JSON.readTree("{\"reason\":\"GATE_NOT_SIGNED_OFF\"}"),OBSERVED).get("summary"));
        var summary=(String)ReadinessCheckView.fields("fortinet",1,"Member 1","FAIL",JSON.readTree("{\"reason\":\"IDENTITY_MISMATCH\"}"),OBSERVED).get("summary");
        assertFalse(summary.matches(".*FGT.*"));
    }

    /** Check 6 states why it is not evaluated; the other vendors' check 6 rows and the other FortiGate rows are untouched. */
    @Test void fortigateSessionsRowStatesItsCauseAndNoOtherRowChanges() throws Exception {
        String cause="Not evaluated - session continuity is not measured on FortiGate (non-blocking)";
        for (String status:new String[]{"PASS","UNKNOWN","WARN"}) {
            var row=vendorRow("fortinet",6,status,"{}");
            assertEquals(cause,row.get("summary"));
            assertEquals(false,row.get("blocking"));
        }
        assertFalse(((String)vendorRow("fortinet",5,"PASS","{}").get("summary")).contains("session continuity"));
        assertFalse(((String)vendorRow("palo_alto",6,"PASS","{}").get("summary")).contains("FortiGate"));
        assertFalse(((String)row(false,6,"PASS","{}").get("summary")).contains("FortiGate"));
    }

    @Test void fortigateVersionParityShowsTheDerivationOnPassAndTheLimitOtherwise() throws Exception {
        assertEquals("Same software version on both members (derived: health OK and both in sync, as the primary reports)",
            vendorRow("fortinet",7,"PASS","{\"reason\":\"PARITY_DERIVED_FROM_HA_SYNC\"}").get("summary"));
        assertEquals("The primary cannot report its secondary's software version",
            vendorRow("fortinet",7,"UNKNOWN","{\"reason\":\"SECONDARY_VERSION_NOT_OBSERVED\"}").get("summary"));
    }

    private static Map<String,Object> vendorRow(String vendor,int no,String status,String derived) throws Exception {
        return ReadinessCheckView.fields(vendor,no,"Member 1",status,JSON.readTree(derived),OBSERVED);
    }
    /** "Traffic and ARP (information)": check 10 of Cisco ASA and FortiGate, check 8 of Palo Alto; numbers and ratios, never blocking. */
    @Test void trafficAndArpIsAnInformationRowForTheThreeVendors() throws Exception {
        String now="{\"reason\":\"TRAFFIC_AND_ARP_PRESENT\",\"trafficBytesPerSecond\":2500,\"arpEntries\":3}";
        for (Object[] c:new Object[][]{{"cisco_asa",10},{"fortinet",10},{"palo_alto",8}}) {
            var view=vendorRow((String)c[0],(int)c[1],"PASS",now);
            assertEquals("Traffic and ARP (information)",view.get("title"));
            assertEquals(false,view.get("blocking"),(String)c[0]);
            String summary=(String)view.get("summary");
            assertTrue(summary.startsWith("2.5 KB/s, 3 ARP entries"),summary);
        }
        // The other checks of the same vendors are as blocking as before.
        assertEquals(true,vendorRow("palo_alto",7,"PASS","{}").get("blocking"));
        assertEquals(true,vendorRow("cisco_asa",8,"PASS","{}").get("blocking"));
        assertEquals(true,vendorRow("fortinet",8,"PASS","{}").get("blocking"));
        // Check Point's own check 10 is untouched.
        assertEquals("Installed policy parity",row(false,10,"PASS","{}").get("title"));
    }
    @Test void trafficAndArpShowsTheEarlierRunTheRatiosAndAFlag() throws Exception {
        String derived="{\"reason\":\"TRAFFIC_AND_ARP_PRESENT\",\"trafficBytesPerSecond\":4000,\"arpEntries\":10,"
            +"\"previousTrafficBytesPerSecond\":10000,\"previousArpEntries\":10,\"trafficRatio\":0.4,\"trafficDropped\":true,"
            +"\"arpRatio\":1.0,\"arpDropped\":false,\"averageSessions\":1234}";
        assertEquals("4 KB/s, 10 ARP entries, 1234 average sessions; earlier run: 10 KB/s, 10 ARP entries; traffic 40% of the earlier run; "
            +"ARP 100% of the earlier run; traffic below 50% of the earlier run (as the primary reports)",
            vendorRow("fortinet",10,"PASS",derived).get("summary"));
        assertEquals("4 KB/s, 10 ARP entries, 1234 average sessions; earlier run: 10 KB/s, 10 ARP entries; traffic 40% of the earlier run; "
            +"ARP 100% of the earlier run; traffic below 50% of the earlier run",
            vendorRow("cisco_asa",10,"PASS",derived).get("summary"));
    }
    @Test void trafficAndArpUnknownCasesAreExplainedNotBlocking() throws Exception {
        assertEquals("Read on the active member only",
            vendorRow("palo_alto",8,"NOT_EVALUATED","{\"reason\":\"NOT_ACTIVE_MEMBER\"}").get("summary"));
        assertEquals("Not read: the command is not approved yet",
            vendorRow("palo_alto",8,"UNKNOWN","{\"reason\":\"GATE_NOT_SIGNED_OFF\"}").get("summary"));
        assertEquals("Not read: the command is not approved yet",
            vendorRow("cisco_asa",10,"UNKNOWN","{\"reason\":\"GATE_NOT_SIGNED_OFF\"}").get("summary"));
        assertEquals("Configuration synchronised on both members",
            vendorRow("cisco_asa",5,"PASS","{\"reason\":\"SYNC_SKIPPED_CONFIG_MATCH\",\"observersSkipped\":1}").get("summary"));
        assertEquals("Configuration state not recognised",
            vendorRow("cisco_asa",5,"UNKNOWN","{\"reason\":\"SYNC_STATE_NOT_RECOGNISED\",\"unrecognised\":1}").get("summary"));
        assertEquals("Not read: the active member could not be determined",
            vendorRow("cisco_asa",10,"UNKNOWN","{\"reason\":\"ACTIVE_MEMBER_NOT_DETERMINED\"}").get("summary"));
        assertEquals("0 bytes/s, 0 ARP entries (a zero may be a quiet window or an empty table)",
            vendorRow("cisco_asa",10,"UNKNOWN","{\"reason\":\"TRAFFIC_AND_ARP_ZERO\",\"trafficBytesPerSecond\":0,\"arpEntries\":0}").get("summary"));
        assertEquals("Traffic rate unavailable, 5 ARP entries",
            vendorRow("palo_alto",8,"UNKNOWN","{\"reason\":\"TRAFFIC_UNAVAILABLE\",\"arpEntries\":5}").get("summary"));
        assertEquals("Traffic rate and ARP count unavailable",
            vendorRow("palo_alto",8,"UNKNOWN","{\"reason\":\"TRAFFIC_AND_ARP_UNAVAILABLE\"}").get("summary"));
    }
    @Test void multiVdomTrafficAndArpShowsCountsByOrdinalTheBoxScopeAndUnreadVdoms() throws Exception {
        assertEquals("2.5 KB/s, 10 ARP entries in 3 VDOMs (2, 5, 3); traffic is box-wide (as the primary reports)",
            vendorRow("fortinet",10,"PASS","{\"reason\":\"TRAFFIC_AND_ARP_PRESENT\",\"trafficBytesPerSecond\":2500,\"arpEntries\":10,"
                +"\"trafficScope\":\"BOX\",\"arpByVdom\":{\"1\":2,\"2\":5,\"3\":3},\"arpVdomCount\":3,\"arpVdomUnknown\":0}").get("summary"));
        assertEquals("2.5 KB/s, ARP count unavailable in 3 VDOMs (2, unread, 3); traffic is box-wide (as the primary reports)",
            vendorRow("fortinet",10,"UNKNOWN","{\"reason\":\"ARP_UNAVAILABLE\",\"trafficBytesPerSecond\":2500,\"trafficScope\":\"BOX\","
                +"\"arpByVdom\":{\"1\":2,\"2\":null,\"3\":3},\"arpVdomUnknown\":1}").get("summary"));
        String withDrop=(String)vendorRow("fortinet",10,"PASS","{\"trafficBytesPerSecond\":2500,\"arpEntries\":10,\"previousTrafficBytesPerSecond\":2500,"
            +"\"previousArpEntries\":20,\"arpRatio\":0.5,\"arpDropped\":false,\"arpDroppedVdoms\":1}").get("summary");
        assertTrue(withDrop.contains("1 VDOM ARP tables below 50% of the earlier run"),withDrop);
    }
}
