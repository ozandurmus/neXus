package com.securityexpert.nexus.ui2.worker.configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.time.Duration;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchResult;
import com.securityexpert.nexus.ui2.jobs.transport.FetchSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.worker.configuration.pan.PanoramaCrossCheckPort;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

/** Regression: ConfigurationCapabilityExecutor must preserve typed PAN keygen failure causes instead of swallowing them. */
class ConfigurationPanKeygenFailureTest {

    private static ConfigurationCapabilityExecutor executorReturning(XmlApiResult keygenResult) {
        DeviceTransport transport = new DeviceTransport() {
            @Override public ConnectResult connect(ConnectionTarget t, ConnectSpec s, Duration d) { throw new UnsupportedOperationException(); }
            @Override public ExecResult exec(TransportSession s, ExecSpec e, Duration d) { throw new UnsupportedOperationException(); }
            @Override public FetchResult fetch(TransportSession s, FetchSpec f, Duration d) { throw new UnsupportedOperationException(); }
            @Override public void disconnect(TransportSession s) {}
            @Override public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) { return keygenResult; }
        };
        char[] pw = ("p-" + System.nanoTime()).toCharArray();
        return new ConfigurationCapabilityExecutor(
                transport,
                ref -> new PanCredentialMaterial("fw-tango-user", pw),
                Mockito.mock(ArtefactStore.class),
                PanoramaCrossCheckPort.NONE);
    }

    @Test
    void preservesTypedTransportAndTimeoutFailureReason() {
        var req = ConfigurationRequest.paloAlto(new ApiTarget("ep-tango-04", "192.0.2.14"), "cred-ref-1");
        ConfigurationResult res = executorReturning(new XmlApiResult.Failed(
                "pan keygen TRANSPORT_ERROR [TLS_CERT_EXPIRED]: no usable key after 3 attempt(s)"))
                .collect(req, "dev-tango-04", "job-1", Optional.empty(), false);

        var failed = assertInstanceOf(ConfigurationResult.ConnectFailed.class, res);
        assertEquals("palo alto key generation failed: pan keygen TRANSPORT_ERROR [TLS_CERT_EXPIRED]: no usable key after 3 attempt(s)",
                failed.reason());
    }

    @Test
    void preservesHttpStatusAndNumericCodeWithoutLeakingDeviceMessageText() {
        var req = ConfigurationRequest.paloAlto(new ApiTarget("ep-tango-04", "192.0.2.14"), "cred-ref-1");
        ConfigurationResult res = executorReturning(new XmlApiResult.Completed(403,
                "<response status=\"error\" code=\"403\"><msg>Invalid credentials for fw-tango-user</msg></response>"))
                .collect(req, "dev-tango-04", "job-2", Optional.empty(), false);

        var failed = assertInstanceOf(ConfigurationResult.ConnectFailed.class, res);
        assertEquals("palo alto key generation failed: HTTP 403 code 403", failed.reason());
        assertFalse(failed.reason().contains("fw-tango-user"));
    }
}
