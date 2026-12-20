-- Deterministic fingerprints for the small, quiescent demonstration database.
-- Raw ticket and notification content is not emitted.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL TIME ZONE 'UTC';
WITH fingerprints AS (
    SELECT 'tickets' AS relation, count(*) AS row_count,
           coalesce(string_agg(to_jsonb(t)::text, E'\n' ORDER BY id), '') AS content FROM tickets t
    UNION ALL
    SELECT 'outbox', count(*), coalesce(string_agg(to_jsonb(o)::text, E'\n' ORDER BY id), '') FROM outbox o
    UNION ALL
    SELECT 'processed_events', count(*), coalesce(string_agg(to_jsonb(p)::text, E'\n' ORDER BY event_id), '') FROM processed_events p
    UNION ALL
    SELECT 'notifications', count(*), coalesce(string_agg(to_jsonb(n)::text, E'\n' ORDER BY id), '') FROM notifications n
    UNION ALL
    SELECT 'ticket_cache_state', count(*), coalesce(string_agg(to_jsonb(c)::text, E'\n' ORDER BY singleton), '') FROM ticket_cache_state c
    UNION ALL
    SELECT 'desk_users', count(*), coalesce(string_agg(to_jsonb(u)::text, E'\n' ORDER BY id), '') FROM desk_users u
    UNION ALL
    SELECT 'desk_sessions', count(*), coalesce(string_agg(to_jsonb(s)::text, E'\n' ORDER BY token_hash), '') FROM desk_sessions s
)
SELECT jsonb_build_object(
    'tables', (SELECT jsonb_object_agg(relation, jsonb_build_object(
        'rows', row_count, 'sha256', encode(sha256(convert_to(content, 'UTF8')), 'hex'))) FROM fingerprints),
    'sequences', jsonb_build_object(
        'tickets_id_seq', (SELECT jsonb_build_object('last_value', last_value, 'is_called', is_called) FROM tickets_id_seq),
        'notifications_id_seq', (SELECT jsonb_build_object('last_value', last_value, 'is_called', is_called) FROM notifications_id_seq),
        'desk_users_id_seq', (SELECT jsonb_build_object('last_value', last_value, 'is_called', is_called) FROM desk_users_id_seq)));
COMMIT;
