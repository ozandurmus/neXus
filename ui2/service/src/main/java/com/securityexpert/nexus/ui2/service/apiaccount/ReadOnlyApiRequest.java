package com.securityexpert.nexus.ui2.service.apiaccount;

import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpSession;

/**
 * An admitted request as the service sees it: the prefix is gone from the request URI and the servlet path alike, so the gate
 * and Spring judge the same path (a wrapper, never a forward). Of the caller's text only the path and the listed parameters are
 * left; the key, cookies and every other header end at the filter. {@code HEAD} runs as its {@code GET}.
 */
final class ReadOnlyApiRequest extends HttpServletRequestWrapper {

    private static final String ACCEPT = "Accept";

    private final ReadOnlyApiTarget.Path path;
    private final Map<String, String[]> parameters;

    ReadOnlyApiRequest(HttpServletRequest request, ReadOnlyApiTarget.Path path, ReadOnlyApiTarget.Query query) {
        super(request);
        this.path = path;
        Map<String, String[]> values = new LinkedHashMap<>();
        query.sent().forEach((name, value) -> values.put(name, new String[] {value}));
        if (query.limitCutTo() != null) values.put("limit", new String[] {query.limitCutTo().toString()});
        this.parameters = Collections.unmodifiableMap(values);
    }

    @Override
    public String getMethod() {
        return "GET";
    }

    @Override
    public String getRequestURI() {
        return path.raw();
    }

    @Override
    public StringBuffer getRequestURL() {
        return new StringBuffer(getScheme()).append("://").append(getServerName()).append(':').append(getServerPort())
                .append(path.raw());
    }

    @Override
    public String getContextPath() {
        return "";
    }

    @Override
    public String getServletPath() {
        return path.decoded();
    }

    @Override
    public String getPathInfo() {
        return null;
    }

    @Override
    public String getPathTranslated() {
        return null;
    }

    @Override
    public String getQueryString() {
        return null;
    }

    @Override
    public String getParameter(String name) {
        String[] values = parameters.get(name);
        return values == null ? null : values[0];
    }

    @Override
    public String[] getParameterValues(String name) {
        String[] values = parameters.get(name);
        return values == null ? null : values.clone();
    }

    @Override
    public Map<String, String[]> getParameterMap() {
        return parameters;
    }

    @Override
    public Enumeration<String> getParameterNames() {
        return Collections.enumeration(parameters.keySet());
    }

    @Override
    public String getHeader(String name) {
        return ACCEPT.equalsIgnoreCase(name) ? "application/json" : null;
    }

    @Override
    public Enumeration<String> getHeaders(String name) {
        String value = getHeader(name);
        return Collections.enumeration(value == null ? List.of() : List.of(value));
    }

    @Override
    public Enumeration<String> getHeaderNames() {
        return Collections.enumeration(List.of(ACCEPT));
    }

    @Override
    public int getIntHeader(String name) {
        return -1;
    }

    @Override
    public long getDateHeader(String name) {
        return -1;
    }

    @Override
    public Cookie[] getCookies() {
        return null;
    }

    @Override
    public HttpSession getSession(boolean create) {
        if (create) throw new IllegalStateException("no session on the API port");
        return null;
    }

    @Override
    public HttpSession getSession() {
        return getSession(true);
    }

    @Override
    public String getRequestedSessionId() {
        return null;
    }

    @Override
    public boolean isAsyncSupported() {
        return false;
    }

    @Override
    public AsyncContext startAsync() {
        throw new IllegalStateException("no asynchronous answers on the API port");
    }

    @Override
    public AsyncContext startAsync(ServletRequest request, ServletResponse response) {
        return startAsync();
    }
}
