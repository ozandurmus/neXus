package com.securityexpert.nexus.ui2.service.apiaccount;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Supplier;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

/**
 * What the service answers on the API port, kept away from the wire: body, status and headers stay here, and the filter decides
 * after the usage row is stored what the caller gets. Nothing of this class ever touches the real response.
 */
final class ReadOnlyApiResponse extends HttpServletResponseWrapper {

    private final ReadOnlyApiAnswer answer;
    private final Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    private int status = SC_OK;
    private String contentType;
    private String encoding = "UTF-8";
    private Locale locale = Locale.ROOT;
    private ServletOutputStream stream;
    private PrintWriter writer;

    ReadOnlyApiResponse(HttpServletResponse response, ReadOnlyApiAnswer answer) {
        super(response);
        this.answer = answer;
    }

    @Override
    public ServletOutputStream getOutputStream() {
        if (stream == null) {
            stream = new ServletOutputStream() {
                @Override
                public void write(int one) throws IOException {
                    answer.write(one);
                }

                @Override
                public void write(byte[] bytes, int from, int length) throws IOException {
                    answer.write(bytes, from, length);
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setWriteListener(WriteListener listener) {
                    throw new IllegalStateException("no asynchronous answers on the API port");
                }
            };
        }
        return stream;
    }

    @Override
    public PrintWriter getWriter() {
        if (writer == null) writer = new PrintWriter(new OutputStreamWriter(getOutputStream(), StandardCharsets.UTF_8), false);
        return writer;
    }

    /** Hands over what a writer still holds. */
    void finish() {
        if (writer != null) writer.flush();
    }

    @Override
    public void flushBuffer() {
        // Nothing leaves before the usage row is stored.
    }

    @Override
    public boolean isCommitted() {
        return false;
    }

    @Override
    public void resetBuffer() {
        writer = null;
        answer.restart();
    }

    @Override
    public void reset() {
        resetBuffer();
        headers.clear();
        status = SC_OK;
        contentType = null;
    }

    @Override
    public int getBufferSize() {
        return 0;
    }

    @Override
    public void setBufferSize(int size) {
        // The answer has its own limit.
    }

    @Override
    public void setStatus(int status) {
        this.status = status;
    }

    @Override
    public int getStatus() {
        return status;
    }

    @Override
    public void sendError(int status) {
        resetBuffer();
        this.status = status;
    }

    @Override
    public void sendError(int status, String message) {
        sendError(status);
    }

    @Override
    public void sendRedirect(String location) {
        sendError(SC_FOUND);
    }

    @Override
    public void sendRedirect(String location, int status) {
        sendError(status);
    }

    @Override
    public void sendRedirect(String location, boolean clearBuffer) {
        sendError(SC_FOUND);
    }

    @Override
    public void sendRedirect(String location, int status, boolean clearBuffer) {
        sendError(status);
    }

    @Override
    public void setHeader(String name, String value) {
        if (value == null) headers.remove(name);
        else headers.put(name, new ArrayList<>(List.of(value)));
    }

    @Override
    public void addHeader(String name, String value) {
        if (value != null) headers.computeIfAbsent(name, key -> new ArrayList<>()).add(value);
    }

    @Override
    public void setIntHeader(String name, int value) {
        setHeader(name, Integer.toString(value));
    }

    @Override
    public void addIntHeader(String name, int value) {
        addHeader(name, Integer.toString(value));
    }

    @Override
    public void setDateHeader(String name, long millis) {
        setHeader(name, Instant.ofEpochMilli(millis).toString());
    }

    @Override
    public void addDateHeader(String name, long millis) {
        addHeader(name, Instant.ofEpochMilli(millis).toString());
    }

    @Override
    public boolean containsHeader(String name) {
        return headers.containsKey(name);
    }

    @Override
    public String getHeader(String name) {
        List<String> values = headers.get(name);
        return values == null ? null : values.get(0);
    }

    @Override
    public Collection<String> getHeaders(String name) {
        return List.copyOf(headers.getOrDefault(name, List.of()));
    }

    @Override
    public Collection<String> getHeaderNames() {
        return List.copyOf(headers.keySet());
    }

    @Override
    public void addCookie(Cookie cookie) {
        // An API account has no session and gets no cookie.
    }

    @Override
    public void setContentType(String type) {
        contentType = type;
    }

    @Override
    public String getContentType() {
        return contentType;
    }

    @Override
    public void setCharacterEncoding(String name) {
        encoding = name == null ? "UTF-8" : name;
    }

    @Override
    public String getCharacterEncoding() {
        return encoding;
    }

    @Override
    public void setContentLength(int length) {
        // Counted by the filter, after the withheld fields are gone.
    }

    @Override
    public void setContentLengthLong(long length) {
        // As above.
    }

    @Override
    public void setLocale(Locale locale) {
        this.locale = locale;
    }

    @Override
    public Locale getLocale() {
        return locale;
    }

    @Override
    public void setTrailerFields(Supplier<Map<String, String>> supplier) {
        // None.
    }
}
