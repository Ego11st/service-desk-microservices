#!/usr/bin/env python3
"""Functional test against a real running application. Python stdlib only."""
import argparse
import getpass
import http.client
import json
import os
import subprocess
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = 'https://localhost:8080'
report = []
AUTO_AUTH = object()
AUTH_TOKEN = None
PUBLIC_PATHS = {'hello', 'ready', 'live', 'auth/login'}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        # Never forward credentials to a redirected destination.
        return None


class VerifiedHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, request):
        # Load the current local CA and CRL on every new HTTPS connection.
        # Plain HTTP remains available for explicitly selected local test stubs.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=str(ROOT / 'pki/public/trust.pem'))
        context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
        return self.do_open(http.client.HTTPSConnection,
                            request, context=context)


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), VerifiedHTTPS())
REQUEST_INTERVAL = 7.0
LAST_REQUEST_STARTED = None


def open_http(request, timeout=20):
    """Pace functional checks through the local WAF's shared 10/min quota."""
    global LAST_REQUEST_STARTED
    url = request.full_url if isinstance(request, urllib.request.Request) else request
    endpoint = urllib.parse.urlsplit(url)
    if endpoint.scheme == 'https' and endpoint.hostname in ('localhost', '127.0.0.1') and endpoint.port == 8080:
        if LAST_REQUEST_STARTED is not None:
            delay = REQUEST_INTERVAL - (time.monotonic() - LAST_REQUEST_STARTED)
            if delay > 0:
                time.sleep(delay)
        LAST_REQUEST_STARTED = time.monotonic()
    return HTTP.open(request, timeout=timeout)


def auth_token(force=False):
    global AUTH_TOKEN
    if AUTH_TOKEN is None or force:
        username = os.getenv('DESK_ADMIN_USERNAME', 'admin')
        password = os.getenv('DESK_ADMIN_PASSWORD')
        if password is None:
            with warnings.catch_warnings():
                warnings.simplefilter('error', getpass.GetPassWarning)
                password = getpass.getpass(f'Password for {username}: ')
        result, _ = req('auth/login', 'POST', {'username': username, 'password': password}, token=None)
        if result['user']['role'] != 'admin':
            raise RuntimeError('The functional checks require an administrator account')
        AUTH_TOKEN = result['access_token']
    return AUTH_TOKEN


def req(path, method='GET', body=None, expected=200, token=AUTO_AUTH):
    automatic = token is AUTO_AUTH and path not in PUBLIC_PATHS
    if token is AUTO_AUTH:
        token = auth_token() if automatic else None
    data = json.dumps(body).encode() if body is not None else None
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    request = urllib.request.Request(BASE + '/api/' + path, data=data, method=method, headers=headers)
    try:
        response = open_http(request, timeout=20)
    except urllib.error.HTTPError as error:
        if automatic and error.code == 401 and expected != 401:
            error.close()
            return req(path, method, body, expected, token=auth_token(force=True))
        if error.code != expected:
            raise
        response = error
    with response as r:
        assert r.status == expected, (method, path, r.status)
        raw = r.read()
        return json.loads(raw) if raw else None, r.headers


def record(check, result):
    report.append({'check': check, 'result': result})
    print(check + ': ' + json.dumps(result, ensure_ascii=False), flush=True)


def compose_exec(service, command, sql=None):
    result = subprocess.run(['docker', 'compose', 'exec', '-T', service, *command],
        cwd=ROOT, input=sql, text=True, encoding='utf-8', stdout=subprocess.PIPE,
        check=True, timeout=20)
    return result.stdout.strip()


def storage_snapshot(ticket_id, *, target=None, database='desk'):
    if target is None:
        target = (ROOT / 'runtime/db-host').read_text(encoding='utf-8').strip()
    assert target in ('db', 'db-standby'), target
    # ticket_id is the integer returned by our POST. All reads are scoped to
    # this test ticket, except for the singleton cache generation.
    ticket_id = int(ticket_id)
    sql = f"""
        SELECT json_build_object(
            'generation', (SELECT generation FROM ticket_cache_state WHERE singleton),
            'ticket', (SELECT json_build_object('id', id, 'title', title, 'status', status)
                       FROM tickets WHERE id = {ticket_id}),
            'events', (SELECT coalesce(json_agg(json_build_object(
                'event_id', o.id, 'payload', o.payload, 'published_at', o.published_at,
                'processed', p.event_id IS NOT NULL, 'notification', n.message)), '[]'::json)
                FROM outbox o LEFT JOIN processed_events p ON p.event_id = o.id
                LEFT JOIN notifications n ON n.event_id = o.id AND n.ticket_id = {ticket_id}
                WHERE o.payload->>'ticket_id' = '{ticket_id}')
        );
    """
    return json.loads(compose_exec(target, ['psql', '-XAtq', '-U', 'postgres', '-d', database,
                                           '-v', 'ON_ERROR_STOP=1'], sql))


def verify_cache(generation, rows):
    key = 'tickets:list:' + generation
    # The password stays in the Redis container's environment.
    def redis_read(command):
        return compose_exec('redis', ['sh', '-c',
            'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli --raw "$1" "$2"',
            'sh', command, key])
    assert json.loads(redis_read('GET')) == rows
    ttl = int(redis_read('TTL'))
    assert 0 < ttl <= 30, ttl
    record('Redis storage', {'key': key, 'ttl_seconds': ttl, 'rows': len(rows)})


def verify_ticket(snapshot, ticket):
    expected = {key: ticket[key] for key in ('id', 'title', 'status')} if ticket else None
    assert snapshot['ticket'] == expected, snapshot


def read_ticket_list(ticket, expected_cache):
    rows, headers = req('tickets')
    assert ticket in rows, f"Ticket {ticket['id']} missing or different"
    assert headers.get('X-Cache') == expected_cache, headers
    return rows


def check_notification(ticket, verify_storage):
    ticket_id = ticket['id']
    message = 'Заявка принята в обработку: ' + ticket['title']
    deadline = time.monotonic() + 35
    while True:
        notifications, _ = req('notifications')
        found = [x for x in notifications if x['ticket_id'] == ticket_id]
        if found:
            assert len(found) == 1
            assert found[0]['message'] == message, found
            if not verify_storage:
                return found[0]
            events = storage_snapshot(ticket_id)['events']
            assert len(events) == 1, events
            event = events[0]
            assert event['event_id'] == found[0]['event_id'], event
            assert event['payload'] == {'event_id': event['event_id'], 'ticket_id': ticket_id,
                                        'title': ticket['title']}, event
            if event['published_at'] and event['processed'] and event['notification'] == message:
                record('SQL outbox and processed event', event)
                return found[0]
        if time.monotonic() > deadline:
            raise AssertionError('No confirmed notification from worker after 35 seconds')
        time.sleep(1)


def main():
    global BASE, AUTH_TOKEN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', nargs='?', default=BASE)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--verify-storage', action='store_true',
                        help='Also check PostgreSQL and Redis directly in the local Compose project')
    mode.add_argument('--diagnostics-only', action='store_true', help='Print authenticated component diagnostics')
    args = parser.parse_args()
    BASE = args.base.rstrip('/')
    if args.diagnostics_only:
        diagnostic, _ = req('diagnostics')
        req('auth/logout', 'POST', expected=204, token=AUTH_TOKEN)
        AUTH_TOKEN = None
        print(json.dumps(diagnostic, ensure_ascii=False, indent=2))
        return
    hello, _ = req('hello')
    assert hello == {'message': 'Hello, World!'}, hello
    record('hello', hello)
    assert req('ready')[0] == {'status': 'ready'}
    if args.verify_storage:
        with open_http(BASE + '/', timeout=10) as response:
            assert response.status == 200 and 'Диспетчер заявок' in response.read().decode('utf-8')
        record('frontend', {'status': 200})

    title = 'Демонстрационная заявка ' + str(uuid.uuid4())
    ticket, _ = req('tickets', 'POST', {'title': title, 'status': 'open'}, expected=201)
    ticket_id = ticket['id']
    path = 'tickets/' + str(ticket_id)
    deleted = False
    try:
        assert ticket['title'] == title and ticket['status'] == 'open', ticket
        record('INSERT', ticket)
        if args.verify_storage:
            initial = storage_snapshot(ticket_id)
            verify_ticket(initial, ticket)
            record('SQL INSERT', initial['ticket'])

        rows = read_ticket_list(ticket, 'MISS')
        record('SELECT and cache fill', {'X-Cache': 'MISS'})
        read_ticket_list(ticket, 'HIT')
        record('cache read', {'X-Cache': 'HIT'})
        if args.verify_storage:
            verify_cache(initial['generation'], rows)

        updated, _ = req(path, 'PUT', {'title': title + ' изменена', 'status': 'closed'})
        assert updated['title'] == title + ' изменена' and updated['status'] == 'closed', updated
        record('UPDATE', updated)
        rows = read_ticket_list(updated, 'MISS')
        read_ticket_list(updated, 'HIT')
        record('cache invalidation after update', {'first': 'MISS', 'second': 'HIT'})
        if args.verify_storage:
            current = storage_snapshot(ticket_id)
            verify_ticket(current, updated)
            assert current['generation'] != initial['generation']
            record('SQL UPDATE', current['ticket'])
            verify_cache(current['generation'], rows)

        record('worker notification', check_notification(ticket, args.verify_storage))
        req(path, 'DELETE', expected=204)
        deleted = True
        rows, headers = req('tickets')
        assert all(x['id'] != ticket_id for x in rows)
        assert headers.get('X-Cache') == 'MISS', headers
        cached_rows, headers = req('tickets')
        assert cached_rows == rows and headers.get('X-Cache') == 'HIT', headers
        record('DELETE and cache invalidation', {'deleted_id': ticket_id, 'first': 'MISS', 'second': 'HIT'})
        if args.verify_storage:
            final = storage_snapshot(ticket_id)
            verify_ticket(final, None)
            assert final['generation'] != current['generation']
            assert len(final['events']) == 1 and final['events'][0]['processed']
            record('SQL DELETE', {'ticket': final['ticket'], 'deleted_id': ticket_id})
            verify_cache(final['generation'], rows)
            deadline = time.monotonic() + 15
            while True:
                diagnostic, _ = req('diagnostics')
                consumer = diagnostic['broker'].get('consumer', {})
                if (consumer.get('status') == 'ok' and consumer['ack_floor'] > 0
                        and consumer['pending'] == consumer['ack_pending'] == 0):
                    record('JetStream durable consumer', consumer)
                    break
                if time.monotonic() > deadline:
                    raise AssertionError('JetStream durable consumer has unacknowledged or pending messages')
                time.sleep(1)
        record('diagnostics', req('diagnostics')[0])
    finally:
        if not deleted:
            try:
                req(path, 'DELETE', expected=204)
            except Exception as exc:
                print(f'Cleanup failed for test ticket {ticket_id}: {exc}', flush=True)

    evidence = ROOT / 'evidence'
    evidence.mkdir(exist_ok=True)
    req('auth/logout', 'POST', expected=204, token=AUTH_TOKEN)
    AUTH_TOKEN = None
    (evidence / 'functional.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print('PASS: CRUD, cache, invalidation and broker delivery')


if __name__ == '__main__':
    main()
