package com.securityexpert.nexus.ui2.service.apiaccount;

import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.async.ByteArrayFeeder;

import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/**
 * The answer of one request on the API port, held in memory until its usage row is stored. The JSON passes through token by
 * token: withheld fields are left out at every depth, the rows are counted, and the size limit counts what is left. Everything
 * else is copied as the controller wrote it. A body that is no JSON never gets out.
 */
final class ReadOnlyApiAnswer extends OutputStream {

    /** The answer passed the size limit; whatever is written afterwards is dropped. */
    static final class TooLarge extends IOException {
        TooLarge() {
            super("the answer is larger than the limit of the read-only API");
        }
    }

    static final Pattern CODE = Pattern.compile("[A-Z][A-Z0-9_]{1,59}");
    private static final int CHUNK = 64 * 1024;
    private static final JsonFactory JSON = new JsonFactory();

    /** {@code path}: the field names from the root joined by a dot; arrays add nothing. */
    private record Container(boolean array, String path, boolean counted) {
    }

    /** The bytes in pieces, so that growing never needs a second copy of a large answer. */
    private final class Body extends OutputStream {
        @Override
        public void write(int one) throws IOException {
            write(new byte[] {(byte) one}, 0, 1);
        }

        @Override
        public void write(byte[] bytes, int from, int length) throws IOException {
            if (size + length > limit) {
                tooLarge = true;
                chunks.clear();
                size = 0;
                throw new TooLarge();
            }
            int left = length;
            while (left > 0) {
                int used = (int) (size % CHUNK);
                if (used == 0) chunks.add(new byte[CHUNK]);
                int part = Math.min(left, CHUNK - used);
                System.arraycopy(bytes, from + length - left, chunks.get(chunks.size() - 1), used, part);
                size += part;
                left -= part;
            }
        }
    }

    private final int limit;
    private final Set<String> rowLists;
    private final Integer limitCutTo;

    private final List<byte[]> chunks = new ArrayList<>();
    private long size;
    private boolean tooLarge;
    private boolean unreadable;
    private boolean finished;

    private JsonParser parser;
    private JsonGenerator generator;
    private final Deque<Container> open = new ArrayDeque<>();
    private String field;
    private boolean dropNext;
    private int dropDepth;
    private int roots;
    private Integer rows;
    private String error;
    private String code;

    /** {@code limitCutTo} not null: the answer says at its root that the caller's row limit was cut to this number. */
    ReadOnlyApiAnswer(int limit, Set<String> rowLists, Integer limitCutTo) {
        this.limit = limit;
        this.rowLists = rowLists;
        this.limitCutTo = limitCutTo;
        restart();
    }

    /** Forgets what was written; an answer that was too large stays too large. */
    void restart() {
        chunks.clear();
        size = 0;
        unreadable = false;
        finished = false;
        open.clear();
        field = null;
        dropNext = false;
        dropDepth = 0;
        roots = 0;
        rows = null;
        error = null;
        code = null;
        try {
            parser = JSON.createNonBlockingByteArrayParser();
            generator = JSON.createGenerator(new Body());
        } catch (IOException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    @Override
    public void write(int one) throws IOException {
        write(new byte[] {(byte) one}, 0, 1);
    }

    @Override
    public void write(byte[] bytes, int from, int length) throws IOException {
        if (tooLarge) throw new TooLarge();
        if (unreadable || finished || length == 0) return;
        try {
            ((ByteArrayFeeder) parser.getNonBlockingInputFeeder()).feedInput(bytes, from, from + length);
            drain();
        } catch (TooLarge passed) {
            throw passed;
        } catch (IOException | RuntimeException noJson) {
            unreadable = true;
        }
    }

    /** True when one complete JSON value was written and it fits. Nothing is accepted afterwards. */
    boolean complete() {
        if (!finished && !tooLarge && !unreadable) {
            try {
                parser.getNonBlockingInputFeeder().endOfInput();
                drain();
                generator.close();
                if (roots != 1 || !open.isEmpty()) unreadable = true;
            } catch (IOException | RuntimeException noJson) {
                unreadable = !tooLarge;
            }
        }
        finished = true;
        return !tooLarge && !unreadable;
    }

    private void drain() throws IOException {
        for (JsonToken token = parser.nextToken(); token != null && token != JsonToken.NOT_AVAILABLE; token = parser.nextToken()) {
            if (dropDepth > 0) {
                if (token.isStructStart()) dropDepth++;
                if (token.isStructEnd()) dropDepth--;
            } else if (dropNext) {
                dropNext = false;
                if (token.isStructStart()) dropDepth = 1;
            } else {
                copy(token);
            }
        }
    }

    private void copy(JsonToken token) throws IOException {
        if (token == JsonToken.FIELD_NAME) {
            field = parser.currentName();
            if (ReadOnlyApiRoutes.WITHHELD_FIELDS.contains(field)) dropNext = true;
            else generator.writeFieldName(field);
            return;
        }
        if (token.isStructEnd()) {
            open.pop();
            if (token == JsonToken.END_ARRAY) generator.writeEndArray();
            else generator.writeEndObject();
            return;
        }
        Container in = open.peek();
        if (in == null && ++roots > 1) throw new IOException("a second JSON value");
        if (in != null && in.counted()) rows++;
        if (token.isStructStart()) {
            boolean array = token == JsonToken.START_ARRAY;
            String path = in == null ? "" : in.array() ? in.path() : in.path().isEmpty() ? field : in.path() + "." + field;
            boolean counted = array && (in == null || !in.array()) && rowLists.contains(path);
            if (counted && rows == null) rows = 0;
            open.push(new Container(array, path, counted));
            if (array) {
                generator.writeStartArray();
            } else {
                generator.writeStartObject();
                if (in == null && limitCutTo != null) generator.writeNumberField("limit_cut_to", limitCutTo);
            }
            return;
        }
        if (token == JsonToken.VALUE_STRING) {
            String text = parser.getText();
            if (open.size() == 1 && !in.array() && CODE.matcher(text).matches()) {
                if ("error".equals(field)) error = text;
                if ("code".equals(field)) code = text;
            }
            generator.writeString(text);
        } else if (token.isNumeric()) {
            // As written: 1.10 stays 1.10 and a long identifier keeps every digit.
            generator.writeNumber(parser.getText());
        } else if (token.isBoolean()) {
            generator.writeBoolean(token == JsonToken.VALUE_TRUE);
        } else {
            generator.writeNull();
        }
    }

    boolean tooLarge() {
        return tooLarge;
    }

    long size() {
        return size;
    }

    /** Null when the answer is no list. */
    Integer rows() {
        return rows;
    }

    /** The closed code of a controller's refusal, or null. Never any other text of the body. */
    String errorCode() {
        return code != null ? code : error;
    }

    void writeTo(OutputStream out) throws IOException {
        long left = size;
        for (byte[] chunk : chunks) {
            int part = (int) Math.min(left, CHUNK);
            out.write(chunk, 0, part);
            left -= part;
        }
    }
}
