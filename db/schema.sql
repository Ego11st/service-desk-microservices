BEGIN;

CREATE TABLE IF NOT EXISTS tickets (
    id bigserial PRIMARY KEY,
    title varchar(200) NOT NULL CHECK (length(trim(title)) > 0),
    status varchar(16) NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS outbox (
    id uuid PRIMARY KEY,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz
);
CREATE INDEX IF NOT EXISTS outbox_pending ON outbox(created_at) WHERE published_at IS NULL;
CREATE TABLE IF NOT EXISTS processed_events (event_id uuid PRIMARY KEY, processed_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS notifications (
    id bigserial PRIMARY KEY,
    event_id uuid NOT NULL UNIQUE,
    ticket_id bigint NOT NULL,
    message text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Preserve the generation across upgrades. New UUIDs are committed together
-- with ticket changes, independently of Redis availability or eviction.
CREATE TABLE IF NOT EXISTS ticket_cache_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    generation uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO ticket_cache_state(singleton) VALUES (true) ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION bump_ticket_cache_generation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.ticket_cache_state SET generation = gen_random_uuid() WHERE singleton;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE TRIGGER ticket_cache_generation_changed
AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON tickets
FOR EACH STATEMENT EXECUTE FUNCTION bump_ticket_cache_generation();

CREATE TABLE IF NOT EXISTS desk_users (
    id bigserial PRIMARY KEY,
    username varchar(64) NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9_.-]{2,63}$'),
    password_hash text NOT NULL,
    role varchar(16) NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS desk_sessions (
    token_hash varchar(64) PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    user_id bigint NOT NULL REFERENCES desk_users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS desk_sessions_user ON desk_sessions(user_id);
CREATE INDEX IF NOT EXISTS desk_sessions_expiry ON desk_sessions(expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app;
COMMIT;
