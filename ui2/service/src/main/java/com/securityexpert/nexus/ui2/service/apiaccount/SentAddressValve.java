package com.securityexpert.nexus.ui2.service.apiaccount;

import java.io.IOException;
import java.util.Collections;
import java.util.List;

import jakarta.servlet.ServletException;

import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;

/**
 * Keeps the {@code X-Forwarded-For} lines of a request on the API port as the proxy sent them. In Kubernetes Spring Boot switches
 * on Tomcat's {@code RemoteIpValve} by itself; it takes the address our proxy wrote out of the header and leaves what the caller
 * had put before it, so a filter that reads the header would take a forged address for the real one. This valve stands first, and
 * {@link ClientAddress} reads only what it kept. The header itself and every other port stay as they are.
 */
public final class SentAddressValve extends ValveBase {

    /** Without it no address is known and the request is refused. */
    static final String ATTRIBUTE = "ui2.readApi.sentForwardedFor";

    private final int port;

    public SentAddressValve(int port) {
        super(true);
        this.port = port;
    }

    @Override
    public void invoke(Request request, Response response) throws IOException, ServletException {
        if (request.getLocalPort() == port) {
            request.setAttribute(ATTRIBUTE, List.copyOf(Collections.list(request.getHeaders("X-Forwarded-For"))));
        }
        getNext().invoke(request, response);
    }
}
