-- barrier-release: V434 replaces search_inet only to test the text without an EXCEPTION block; name, arguments, result and volatility stay the same and it returns the same value for every input, so an older image and the two indexes on it keep working on this schema.
-- V434 -- search_inet works inside a parallel plan (recurring failure 3dce6b0ad8f0).
-- V127 declared it PARALLEL SAFE with an EXCEPTION block; that block starts a subtransaction, which PostgreSQL refuses in a
-- parallel plan ("cannot start subtransactions during a parallel operation"), so every IP search over the routes failed
-- once the table was large enough for one. pg_input_is_valid (PostgreSQL 16) tests the text without an exception.
-- Same results for every input, so the two expression indexes on it stay valid; expand-safe for the older image.
CREATE OR REPLACE FUNCTION search_inet(value TEXT) RETURNS INET
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
BEGIN
    IF pg_input_is_valid(value, 'inet') THEN
        RETURN value::inet;
    END IF;
    RETURN NULL;
END;
$$;
