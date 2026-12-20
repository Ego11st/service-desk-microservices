"""T05 acceptance checks against the dedicated local Compose project."""
import argparse
import http.client
import json
import secrets
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

import smoke
from reliability import active_db, compose, require, running_services, sql, verify_project_directory, wait_for

# Fixed connections from the declared topology. No external targets.
APIS = ('api', 'api2')
FIREWALLS = ('firewall-api', 'firewall-api2', 'firewall-worker')
TARGETS = [('172.30.20.10', 5432), ('172.30.20.11', 5432),
           ('172.30.40.10', 4222), ('172.30.40.11', 4222), ('172.30.40.12', 4222)]
SOCKET_CHECK = '''import socket, sys
host, port, allowed = sys.argv[1:]
try:
    with socket.create_connection((host, int(port)), timeout=3):
        if allowed != 'yes':
            raise SystemExit('Forbidden connection succeeded')
except TimeoutError:
    if allowed == 'yes':
        raise
else:
    if allowed != 'yes':
        raise SystemExit('Expected packet drop')
print('PASS')
'''
PROBE = '''import http.client, socket, ssl
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cafile='/trust/trust.pem')
context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
with socket.create_connection(('172.30.10.5', 8443), 5) as raw:
    with context.wrap_socket(raw, server_hostname='localhost') as tls:
        tls.sendall(b'GET /api/hello HTTP/1.1\\r\\nHost: localhost\\r\\nX-Forwarded-For: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n')
        response = http.client.HTTPResponse(tls)
        response.begin()
        print(response.status)
        if response.status != 403:
            raise SystemExit('IP ACL did not reject the edge probe')
for addr in ('172.30.10.20', '172.30.10.22'):
    try:
        with socket.create_connection((addr, 8000), 3):
            raise SystemExit('Direct API access succeeded')
    except TimeoutError:
        print('Direct API dropped:', addr)
'''


def policy_drops(service, chain):
    line = compose('exec', '-T', service, 'iptables', '-L', chain, '-n', '-v', '-x').splitlines()[0]
    parts = line.split()
    require(parts[:4] == ['Chain', chain, '(policy', 'DROP'], f'{service}: {line}')
    return int(parts[4])


def socket_check(service, host, port, allowed):
    compose('exec', '-T', service, 'python', '-c', SOCKET_CHECK, host, str(port), 'yes' if allowed else 'no')


def request_status(path, method='GET', body=None, token=None):
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(smoke.BASE + '/api/' + path, data=data, method=method, headers=headers)
    try:
        response = smoke.open_http(request, timeout=20)
    except urllib.error.HTTPError as error:
        if error.headers.get('X-WAF-Rule'):
            raise
        response = error
    with response:
        raw = response.read()
        return response.status, raw, response.headers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--temporary-admin', action='store_true',
                        help='Use a unique bootstrap fixture only when the account table is empty, then remove it')
    args = parser.parse_args()
    verify_project_directory()
    required = {'haproxy', 'frontend', 'api', 'api2', 'worker', 'db', 'db-standby', 'redis',
                'nats1', 'nats2', 'nats3', *FIREWALLS}
    require(required <= running_services() and active_db() == 'db', 'Start the original local topology')
    run = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    directory = smoke.ROOT / 'evidence/t05'
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f'network-{run}.json'
    report = {'run': run, 'status': 'running', 'checks': []}

    def save():
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')

    def record(check, value):
        report['checks'].append({'check': check, 'result': value})
        save()
        print(check, json.dumps(value, ensure_ascii=False), flush=True)

    installed = []
    token = None
    ticket_ids = []
    temporary_user = None
    baseline_title = 'T05 baseline ' + run
    write_title = 'T05 write ' + run
    # Unique label confines cleanup to this specific test rule.
    rule = ['-p', 'tcp', '-d', '172.30.20.10', '--dport', '5432', '-m', 'comment', '--comment', 't05-' + run, '-j', 'DROP']
    save()
    try:
        compose('exec', '-T', 'haproxy', 'haproxy', '-c', '-f', '/usr/local/etc/haproxy/haproxy.cfg')
        for service in FIREWALLS:
            record(service + ' rules', compose('exec', '-T', service, 'iptables', '-S'))
        for service in (*APIS, 'worker'):
            for host, port in TARGETS + ([('172.30.30.10', 6379)] if service in APIS else []):
                socket_check(service, host, port, True)
                record('allow', {'service': service, 'host': host, 'port': port})
        # Prove the forbidden service is actually running before testing the drop.
        compose('exec', '-T', 'nats1', 'wget', '-qO-', 'http://127.0.0.1:8222/healthz')
        for service, firewall in zip((*APIS, 'worker'), FIREWALLS):
            before = policy_drops(firewall, 'OUTPUT')
            socket_check(service, '172.30.40.10', 8222, False)
            after = policy_drops(firewall, 'OUTPUT')
            require(after > before, f'{firewall}: OUTPUT drop counter did not increase')
            record('deny monitoring port', {'service': service, 'before': before, 'after': after})

        with smoke.open_http(smoke.BASE + '/', timeout=10) as response:
            require(response.status == 200 and 'Диспетчер заявок' in response.read().decode('utf-8'), 'Frontend inaccessible')
        distribution = dict.fromkeys(APIS, 0)
        for _ in range(12):
            result, headers = smoke.req('ready')
            instance = headers.get('X-Backend-Instance')
            require(result == {'status': 'ready'} and instance in distribution, 'Unexpected API readiness result')
            distribution[instance] += 1
        require(all(distribution.values()), 'Both ready backends must serve requests')
        record('TLS ingress and allowed ACL, backend distribution', distribution)

        connection = http.client.HTTPConnection('127.0.0.1', 8080, timeout=5)
        try:
            connection.request('GET', '/api/hello')
            response = connection.getresponse()
            require(response.status >= 400, 'Plain HTTP accepted')
            record('plain HTTP rejected', response.status)
        except (ConnectionError, http.client.BadStatusLine):
            record('plain HTTP rejected', 'connection closed')
        finally:
            connection.close()

        before = {name: policy_drops(name, 'INPUT') for name in FIREWALLS[:2]}
        output = compose('run', '-T', '--rm', '--no-deps', '--pull', 'never',
                         'network-check', 'python', '-c', PROBE)
        after = {name: policy_drops(name, 'INPUT') for name in FIREWALLS[:2]}
        require(all(after[name] > before[name] for name in before), 'Direct API drop counters did not increase')
        record('denied IP ACL and direct API ingress', {'probe': output, 'before': before, 'after': after})

        if args.temporary_admin:
            require(sql('db', 'SELECT count(*) FROM desk_users') == '0', 'Temporary bootstrap requires an empty account table')
            temporary_user = 't05-' + uuid.uuid4().hex[:16]
            password = secrets.token_urlsafe(32)
            smoke.compose_exec('api', ['python', '-c',
                'import json, sys; from auth import bootstrap_admin; bootstrap_admin(**json.load(sys.stdin))'],
                json.dumps({'username': temporary_user, 'password': password}))
            login, _ = smoke.req('auth/login', 'POST', {'username': temporary_user, 'password': password}, token=None)
            require(login['user']['role'] == 'admin', 'Bootstrap fixture did not authenticate as administrator')
            token = login['access_token']
            del password, login
            record('temporary bootstrap fixture authenticated', True)
        else:
            token = smoke.auth_token()

        # Distinct controlled titles make each result observable in SQL without reading other tickets.
        def ticket_count(title):
            return int(sql('db', f"SELECT count(*) FROM tickets WHERE title = '{title}'"))

        status, raw, _ = request_status('tickets', 'POST', {'title': baseline_title, 'status': 'open'}, token)
        require(status == 201, f'Baseline authorized write: HTTP {status}')
        ticket_ids.append(int(json.loads(raw)['id']))
        require(ticket_count(baseline_title) == 1, 'Baseline write not committed')
        record('authorized write before SQL block', {'http_status': status, 'sql_rows': 1, 'ticket_id': ticket_ids[-1]})
        for firewall in FIREWALLS[:2]:
            compose('exec', '-T', firewall, 'iptables', '-I', 'OUTPUT', '1', *rule)
            installed.append(firewall)
        wait_for('readiness failure', lambda: request_status('ready')[0] == 503, timeout=40)
        status, raw, _ = request_status('tickets', 'POST', {'title': write_title, 'status': 'open'}, token)
        if status == 201:
            ticket_ids.append(int(json.loads(raw)['id']))
        require(status == 503, f'Expected database outage to return HTTP 503, got {status}')
        require(ticket_count(write_title) == 0, 'Rejected write unexpectedly committed')
        dropped = {}
        for firewall in installed:
            lines = compose('exec', '-T', firewall, 'iptables', '-L', 'OUTPUT', '-n', '-v', '-x').splitlines()
            matching = [line for line in lines if 't05-' + run in line]
            require(len(matching) == 1 and int(matching[0].split()[0]) > 0, f'SQL drop not observed for {firewall}')
            dropped[firewall] = int(matching[0].split()[0])
        record('required DB connection blocked on both APIs', {'write_status': status, 'sql_rows': 0, 'drop_packets': dropped})
        for firewall in installed[:]:
            compose('exec', '-T', firewall, 'iptables', '-D', 'OUTPUT', *rule)
            installed.remove(firewall)
        wait_for('ready frontend after firewall restoration', lambda: smoke.req('ready')[0] == {'status': 'ready'})
        status, raw, _ = request_status('tickets', 'POST', {'title': write_title, 'status': 'open'}, token)
        require(status == 201, f'DB write after restoration: HTTP {status}')
        ticket_ids.append(int(json.loads(raw)['id']))
        require(ticket_count(write_title) == 1, 'Recovered write not committed')
        record('write restored with same session', {'status': status, 'ticket_id': ticket_ids[-1], 'sql_rows': 1})
        for ticket_id in ticket_ids[:]:
            smoke.req(f'tickets/{ticket_id}', 'DELETE', expected=204, token=token)
            ticket_ids.remove(ticket_id)
        smoke.req('auth/logout', 'POST', expected=204, token=token)
        token = None
        report['status'] = 'pass'
    except BaseException as error:
        report['status'] = 'fail'
        report['error'] = str(error)
        raise
    finally:
        cleanup_errors = []
        for firewall in installed:
            try:
                compose('exec', '-T', firewall, 'iptables', '-D', 'OUTPUT', *rule)
            except Exception as error:
                cleanup_errors.append(f'{firewall}: {error}')
        if token:
            try:
                wait_for('ready after cleanup', lambda: smoke.req('ready')[0] == {'status': 'ready'})
                for ticket_id in ticket_ids:
                    smoke.req(f'tickets/{ticket_id}', 'DELETE', expected=204, token=token)
                smoke.req('auth/logout', 'POST', expected=204, token=token)
            except Exception as error:
                cleanup_errors.append(str(error))
        if temporary_user is not None:
            try:
                # The username was generated solely for this test on an empty
                # table. Never remove an existing account or the last admin if
                # another account appeared during the exclusive test.
                remaining = sql('db', f"""
                    BEGIN;
                    LOCK TABLE desk_users IN SHARE ROW EXCLUSIVE MODE;
                    DELETE FROM desk_users WHERE username = '{temporary_user}' AND role = 'admin'
                      AND NOT EXISTS (SELECT 1 FROM desk_users WHERE username <> '{temporary_user}');
                    SELECT count(*) FROM desk_users WHERE username = '{temporary_user}';
                    COMMIT;
                """)
                require(remaining == '0', 'Temporary account cleanup needs operator review')
                record('temporary bootstrap fixture removed', True)
            except Exception as error:
                cleanup_errors.append('temporary account: ' + type(error).__name__)
        if cleanup_errors:
            report['cleanup_errors'] = cleanup_errors
            report['status'] = 'fail'
        save()
        print('Evidence:', path)
        if cleanup_errors:
            raise RuntimeError('Network test cleanup incomplete; see report')


if __name__ == '__main__':
    main()
