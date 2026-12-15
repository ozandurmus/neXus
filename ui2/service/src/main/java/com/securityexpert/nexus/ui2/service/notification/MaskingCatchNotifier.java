package com.securityexpert.nexus.ui2.service.notification;

import java.io.IOException;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import com.securityexpert.nexus.ui2.service.privacy.UnmappedBodyListener;

/**
 * The notification of the aiview masking catch (PO decision 2026-12-15, Mythos M-04): a response body type that the masking
 * advice does not list reached a replay viewer through the generic masking pass, so a lane has to add masking for the type.
 * The advice calls this at most once per endpoint and body type per hour.
 *
 * <p>It uses the existing syslog notification target: one WARNING line, msg-id {@value #TAG}, carrying the route pattern
 * and the body class name only -- never a value. With syslog disabled nothing is sent (the advice's own warning log line is
 * the record then). The send runs on a single daemon thread, so a slow or unreachable syslog host never delays the
 * response; a failure is logged and dropped (the next hour's occurrence tries again).</p>
 */
@Component
public class MaskingCatchNotifier implements UnmappedBodyListener {

    private static final System.Logger LOG = System.getLogger(MaskingCatchNotifier.class.getName());

    static final String TAG = "AIVIEW_MASKING_CATCH";

    private final NotificationSettingsStore settingsStore;
    private final Executor executor;
    private NotificationForwarder.SyslogSink syslog = SyslogSender::send;

    @Autowired
    public MaskingCatchNotifier(NotificationSettingsStore settingsStore) {
        this(settingsStore, (Executor) Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "masking-catch-notifier");
            thread.setDaemon(true);
            return thread;
        }));
    }

    MaskingCatchNotifier(NotificationSettingsStore settingsStore, Executor executor) {
        this.settingsStore = Objects.requireNonNull(settingsStore, "settingsStore");
        this.executor = Objects.requireNonNull(executor, "executor");
    }

    /** The syslog send, replaceable in tests. */
    MaskingCatchNotifier withSyslog(NotificationForwarder.SyslogSink sink) {
        this.syslog = Objects.requireNonNull(sink, "sink");
        return this;
    }

    @Override
    public void onUnmappedBody(String endpoint, String bodyType) {
        try {
            executor.execute(() -> send(endpoint, bodyType));
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "[AIVIEW_MASKING_CATCH] notification not queued: {0}", e.getClass().getSimpleName());
        }
    }

    private void send(String endpoint, String bodyType) {
        try {
            NotificationSettings settings = settingsStore.read();
            if (!settings.syslogEnabled()) {
                return;
            }
            syslog.send(settings, SyslogSender.Severity.WARNING, TAG,
                    "aiview response body type is not masked by the advice; generic masking applied: type=" + bodyType
                            + " endpoint=" + endpoint);
        } catch (IOException e) {
            LOG.log(System.Logger.Level.WARNING, "[NOTIFY_SYSLOG_FAILED] masking catch: {0}", e.getMessage());
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "[AIVIEW_MASKING_CATCH_NOTIFY_FAILED] {0}", e.getClass().getSimpleName());
        }
    }
}
