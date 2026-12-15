package com.securityexpert.nexus.ui2.service.notification;

import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.script.ScriptCredentialKinds;
import com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics;

/**
 * Credential-in-script notices over the existing syslog notification target (PO 2026-12-15, Mythos M-01). When a script
 * version is saved whose scan found a user name or password in clear text (the {@code ScriptCredentialPatterns} scan of the script package), one
 * WARNING line goes out, once per script version, from the same forwarder tick that sends the script-run lines:
 * <ul>
 * <li>the line names the script by its opaque id, its title (masked like every other name for the notification
 * identity) and the version, and says what the warning on the screen says; never a matched value, a line number, a
 * body fragment or the pattern kinds;</li>
 * <li>a notice is recorded in {@code notification_state} (key {@code script_credential_notified:<id>:<version>}) only after
 * the line was sent, so a failed send is retried on the next tick and a version is announced once;</li>
 * <li>with syslog off or without a host nothing is sent and nothing is recorded, so enabling it later reports the
 * versions that still hold a credential;</li>
 * <li>only versions saved with these patterns can be announced: an older version's findings hold none of the kinds.</li>
 * </ul>
 * Best effort: a failed scan or send never fails the forwarder tick or the save of the script.
 */
final class ScriptCredentialNotifier {

    private static final System.Logger LOG = System.getLogger(ScriptCredentialNotifier.class.getName());

    static final String STATE_KEY_PREFIX = "script_credential_notified:";
    static final String TAG = "SCRIPT_CREDENTIAL";
    static final int MAX_PER_TICK = 50;

    /** One script version that holds a credential and was not announced yet. */
    record Notice(String scriptId, String scriptName, int version) {
    }

    private final TransactionBoundary transactionBoundary;
    private final NotificationForwarder.SyslogSink syslog;

    ScriptCredentialNotifier(TransactionBoundary transactionBoundary, NotificationForwarder.SyslogSink syslog) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
        this.syslog = Objects.requireNonNull(syslog, "syslog");
    }

    /** One pass; returns the number of notices sent and recorded. */
    int forward(NotificationSettings settings, NotificationIdentity identity) {
        if (!settings.syslogEnabled() || settings.syslogHost() == null || settings.syslogHost().isBlank()) {
            return 0;
        }
        List<Notice> notices;
        try {
            notices = transactionBoundary.inTransaction(dsl -> {
                identity.warm(dsl);
                return dsl.fetch("select v.script_id, v.version, s.name from script_version v "
                        + "join script s on s.script_id = v.script_id "
                        + "where exists (select 1 from jsonb_array_elements(v.secret_findings -> 'findings') f "
                        + "where f ->> 'pattern_class' = any({0}::text[])) "
                        + "and not exists (select 1 from notification_state n "
                        + "where n.key = {1}::text || v.script_id || ':' || v.version::text) "
                        + "order by v.created_at, v.script_id, v.version limit {2}",
                        ScriptCredentialKinds.ALL.toArray(String[]::new), STATE_KEY_PREFIX, MAX_PER_TICK)
                        .stream()
                        .map(row -> new Notice(row.get("script_id", String.class), row.get("name", String.class),
                                row.get("version", Integer.class)))
                        .toList();
            });
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "[NOTIFY_SCRIPT_CREDENTIAL_SCAN_FAILED] {0}", e.getClass().getSimpleName());
            return 0;
        }
        int recorded = 0;
        for (Notice notice : notices) {
            try {
                syslog.send(settings, SyslogSender.Severity.WARNING, TAG, message(notice, identity));
                NexusMetrics.recordNotificationSend("syslog_script_credential", "success");
            } catch (Exception e) {
                NexusMetrics.recordNotificationSend("syslog_script_credential", "failure");
                LOG.log(System.Logger.Level.WARNING, "[NOTIFY_SCRIPT_CREDENTIAL_SEND_FAILED] {0}", e.getClass().getSimpleName());
                continue;
            }
            try {
                transactionBoundary.inTransaction(dsl -> dsl.execute("insert into notification_state(key, value) "
                        + "values ({0}, {1}) on conflict (key) do nothing",
                        STATE_KEY_PREFIX + notice.scriptId() + ":" + notice.version(), "sent"));
                recorded++;
            } catch (RuntimeException e) {
                // The next pass sends the line again; one repeated notice is better than a lost one.
                LOG.log(System.Logger.Level.WARNING, "[NOTIFY_SCRIPT_CREDENTIAL_RECORD_FAILED] {0}", e.getClass().getSimpleName());
                break;
            }
        }
        return recorded;
    }

    /** The syslog line: opaque id, title and version only. */
    static String message(Notice notice, NotificationIdentity identity) {
        return "script " + notice.scriptId() + " \"" + title(notice, identity) + "\" version " + notice.version()
                + " " + ScriptCredentialKinds.WARNING.substring(ScriptCredentialKinds.WARNING.indexOf("contains"));
    }

    static String title(Notice notice, NotificationIdentity identity) {
        String masked = identity.text(notice.scriptName());
        String flat = masked == null ? "" : masked.replaceAll("[\\r\\n\"]", " ").strip();
        return flat.isEmpty() ? "-" : flat;
    }
}
