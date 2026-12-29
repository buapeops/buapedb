\set ON_ERROR_STOP on
-- Run as a DB administrator in the target database. Create buapedb_broker (LOGIN,
-- password provisioned separately), buapedb_ro and buapedb_rw (NOLOGIN) first.
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
CREATE ROLE buapedb_owner NOLOGIN NOSUPERUSER NOCREATEDB CREATEROLE NOINHERIT;
GRANT buapedb_ro, buapedb_rw TO buapedb_owner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
GRANT pg_signal_backend TO buapedb_owner WITH INHERIT TRUE, SET FALSE;
GRANT SET ON PARAMETER log_statement TO buapedb_owner;
CREATE SCHEMA buapedb AUTHORIZATION buapedb_owner;
REVOKE ALL ON SCHEMA buapedb FROM PUBLIC;
GRANT USAGE ON SCHEMA buapedb TO buapedb_broker;
SET LOCAL ROLE buapedb_owner;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
RESET ROLE;

CREATE TABLE buapedb.leases (
    id uuid PRIMARY KEY,
    username name NOT NULL UNIQUE,
    subject text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('ro', 'rw')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    disabled boolean NOT NULL DEFAULT false
);
CREATE INDEX ON buapedb.leases (expires_at);
CREATE TABLE buapedb.outbox (
    id uuid PRIMARY KEY,
    actor text NOT NULL,
    username name NOT NULL,
    mode text NOT NULL,
    issued_at timestamptz NOT NULL,
    available_at timestamptz NOT NULL,
    delivery uuid,
    attempts integer NOT NULL DEFAULT 0
);
CREATE INDEX ON buapedb.outbox (available_at);

CREATE FUNCTION buapedb.issue(p_id uuid, p_subject text, p_actor text, p_mode text, p_password text, p_ttl integer)
RETURNS TABLE(username name, expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET log_statement = 'none'
AS $$
DECLARE
    v_login name := 'buapedb_' || replace(p_id::text, '-', '');
    v_now timestamptz := statement_timestamp();
    v_expiry timestamptz := v_now + make_interval(secs => p_ttl);
BEGIN
    IF p_mode NOT IN ('ro', 'rw') OR p_mode IS NULL OR p_ttl IS NULL OR p_ttl NOT BETWEEN 30 AND 3600
        OR p_password IS NULL OR p_password !~ '^[A-Za-z0-9_-]{43}$' OR coalesce(p_subject, '') = ''
        OR coalesce(length(p_actor), 0) NOT BETWEEN 1 AND 200 THEN
        RAISE EXCEPTION 'Invalid lease parameters';
    END IF;
    EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L VALID UNTIL %L', v_login, p_password, v_expiry);
    EXECUTE format('GRANT %I TO %I WITH INHERIT TRUE, SET FALSE', 'buapedb_' || p_mode, v_login);
    INSERT INTO buapedb.leases VALUES (p_id, v_login, p_subject, p_mode, v_now, v_expiry, false);
    INSERT INTO buapedb.outbox (id, actor, username, mode, issued_at, available_at)
    VALUES (p_id, p_actor, v_login, p_mode, v_now, v_now);
    RETURN QUERY SELECT v_login, v_expiry;
EXCEPTION WHEN OTHERS THEN
    -- Don't expose dynamic SQL or its password through database error context.
    RAISE EXCEPTION 'Credential issuance failed' USING ERRCODE = SQLSTATE;
END;
$$;

CREATE FUNCTION buapedb.renew(p_id uuid, p_subject text, p_modes text[], p_ttl integer)
RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_lease buapedb.leases;
    v_expiry timestamptz;
BEGIN
    IF p_ttl IS NULL OR p_ttl NOT BETWEEN 30 AND 3600 OR p_modes IS NULL OR p_subject IS NULL THEN
        RAISE EXCEPTION 'Invalid renewal parameters';
    END IF;
    SELECT * INTO v_lease FROM buapedb.leases WHERE id = p_id AND subject = p_subject AND mode = ANY(p_modes) FOR UPDATE;
    IF NOT FOUND OR v_lease.disabled OR v_lease.expires_at <= clock_timestamp() THEN RETURN NULL; END IF;
    v_expiry := greatest(v_lease.expires_at, least(clock_timestamp() + make_interval(secs => p_ttl), v_lease.created_at + interval '1 hour'));
    EXECUTE format('ALTER ROLE %I VALID UNTIL %L', v_lease.username, v_expiry);
    UPDATE buapedb.leases SET expires_at = v_expiry WHERE id = p_id;
    RETURN v_expiry;
END;
$$;

CREATE FUNCTION buapedb.disable(p_id uuid, p_subject text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_lease buapedb.leases;
BEGIN
    -- A NULL subject is used only by the scheduled expiry sweep.
    SELECT * INTO v_lease FROM buapedb.leases WHERE id = p_id AND
        ((p_subject IS NOT NULL AND subject = p_subject) OR (p_subject IS NULL AND expires_at <= clock_timestamp())) FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF NOT v_lease.disabled THEN
        EXECUTE format('ALTER ROLE %I NOLOGIN', v_lease.username);
        UPDATE buapedb.leases SET disabled = true WHERE id = p_id;
    END IF;
    RETURN true;
END;
$$;

CREATE FUNCTION buapedb.drop_disabled(p_id uuid)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_login name;
    v_pid integer;
BEGIN
    SELECT username INTO v_login FROM buapedb.leases WHERE id = p_id AND disabled FOR UPDATE;
    IF NOT FOUND THEN RETURN true; END IF;
    FOR v_pid IN SELECT pid FROM pg_stat_activity WHERE usesysid = to_regrole(v_login)::oid LOOP
        IF NOT pg_terminate_backend(v_pid, 1000) AND EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = v_pid AND usesysid = to_regrole(v_login)::oid) THEN
            RETURN false;
        END IF;
    END LOOP;
    EXECUTE format('DROP ROLE IF EXISTS %I', v_login);
    DELETE FROM buapedb.leases WHERE id = p_id;
    RETURN true;
END;
$$;

CREATE FUNCTION buapedb.expired()
RETURNS SETOF uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id FROM buapedb.leases WHERE disabled OR expires_at <= now() ORDER BY expires_at LIMIT 100;
$$;

CREATE FUNCTION buapedb.claim_notifications()
RETURNS SETOF buapedb.outbox
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE buapedb.outbox SET delivery = gen_random_uuid(), available_at = now() + interval '2 minutes', attempts = attempts + 1
    WHERE id IN (SELECT id FROM buapedb.outbox WHERE available_at <= now() ORDER BY available_at FOR UPDATE SKIP LOCKED LIMIT 10)
    RETURNING *;
$$;

CREATE FUNCTION buapedb.finish_notification(p_id uuid, p_delivery uuid, p_retry_seconds integer)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_retry_seconds IS NULL THEN
        DELETE FROM buapedb.outbox WHERE id = p_id AND delivery = p_delivery;
    ELSE
        UPDATE buapedb.outbox SET available_at = now() + make_interval(secs => greatest(1, least(p_retry_seconds, 86400))), delivery = NULL
        WHERE id = p_id AND delivery = p_delivery;
    END IF;
END;
$$;

ALTER TABLE buapedb.leases OWNER TO buapedb_owner;
ALTER TABLE buapedb.outbox OWNER TO buapedb_owner;
ALTER FUNCTION buapedb.issue(uuid, text, text, text, text, integer) OWNER TO buapedb_owner;
ALTER FUNCTION buapedb.renew(uuid, text, text[], integer) OWNER TO buapedb_owner;
ALTER FUNCTION buapedb.disable(uuid, text) OWNER TO buapedb_owner;
ALTER FUNCTION buapedb.drop_disabled(uuid) OWNER TO buapedb_owner;
ALTER FUNCTION buapedb.expired() OWNER TO buapedb_owner;
ALTER FUNCTION buapedb.claim_notifications() OWNER TO buapedb_owner;
ALTER FUNCTION buapedb.finish_notification(uuid, uuid, integer) OWNER TO buapedb_owner;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA buapedb FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA buapedb TO buapedb_broker;
COMMIT;
