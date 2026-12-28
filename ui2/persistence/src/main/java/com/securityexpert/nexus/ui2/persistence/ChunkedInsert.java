package com.securityexpert.nexus.ui2.persistence;

import java.util.ArrayList;
import java.util.List;

import org.jooq.DSLContext;

/** Many rows of one table in few statements, for records that hold one row per rule of a large job. */
public final class ChunkedInsert {

    /** Rows per statement; with the widest table here far below the 32,767 bind values one PostgreSQL statement takes. */
    static final int ROWS = 500;

    private ChunkedInsert() {
    }

    /**
     * @param into  {@code insert into table(column, ...)}
     * @param casts per column the cast written after its value, or the empty string
     * @param rows  one value per column; they are bound, never written into the statement
     */
    public static void insert(DSLContext db, String into, List<String> casts, List<Object[]> rows) {
        for (int from = 0; from < rows.size(); from += ROWS) {
            List<Object[]> chunk = rows.subList(from, Math.min(from + ROWS, rows.size()));
            StringBuilder sql = new StringBuilder(into).append(" values ");
            List<Object> values = new ArrayList<>(chunk.size() * casts.size());
            for (Object[] row : chunk) {
                if (row.length != casts.size()) throw new IllegalArgumentException("one value per column");
                sql.append(values.isEmpty() ? "(" : ", (");
                for (int column = 0; column < row.length; column++) {
                    if (column > 0) sql.append(", ");
                    sql.append('{').append(values.size()).append('}').append(casts.get(column));
                    values.add(row[column]);
                }
                sql.append(')');
            }
            db.execute(sql.toString(), values.toArray());
        }
    }
}
