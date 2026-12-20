#!/usr/bin/env python3
"""Verify live T07 targets, Grafana provisioning and metric changes on the local stand."""
import argparse
import base64
import getpass
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings

import smoke
from reliability import active_db, now, require, sql, verify_project_directory, wait_for

EXPECTED = {'api', 'api2', 'worker', 'firewall-api', 'firewall-api2', 'firewall-worker',
            'db', 'db-standby', 'redis', 'nats1', 'nats2', 'nats3', 'frontend',
            'metrics-collector', 'haproxy', 'prometheus', 'grafana',
            'elasticsearch', 'logstash', 'kibana', 'security-agent'}
REPRESENTATIVE = {
    'desk_http_requests_total': {'api', 'api2'},
    'desk_worker_acks_total': {'worker'},
    'desk_postgres_in_recovery': {'db', 'db-standby'},
    'desk_redis_used_memory': {'redis'},
    'desk_nats_jetstream_store_bytes': {'nats1', 'nats2', 'nats3'},
    'desk_nginx_requests_total': {'frontend'},
    'desk_firewall_policy_drop': {'firewall-api', 'firewall-api2', 'firewall-worker'},
    'haproxy_frontend_http_responses_total': {'haproxy'},
    'prometheus_tsdb_head_series': {'prometheus'},
    'process_resident_memory_bytes{job="collector"}': {'metrics-collector'},
    'process_resident_memory_bytes{job="grafana"}': {'grafana'},
    'desk_security_es_heap_bytes': {'elasticsearch'},
    'desk_security_logstash_events_in_total': {'logstash'},
    'desk_security_kibana_available': {'kibana'},
    'process_resident_memory_bytes{job="security",instance="security-agent"}': {'security-agent'},
}
COUNTERS = {
    'hello': 'sum(desk_http_requests_total{route="/api/hello",status="200"})',
    'created': 'sum(desk_ticket_mutations_total{operation="create"})',
    'cache_hit': 'sum(desk_cache_reads_total{result="hit"})',
    'published': 'sum(desk_outbox_published_total)',
    'processed': 'sum(desk_worker_events_total{result="processed"})',
    'acknowledged': 'sum(desk_worker_acks_total)',
    'frontend': 'sum(desk_nginx_requests_total)',
    'ingress_success': 'sum(haproxy_frontend_http_responses_total{proxy="https_in",code="2xx"})',
}
PROM_QUERY = '''
import sys, urllib.parse, urllib.request
url='http://prometheus:9090/api/v1/query?' + urllib.parse.urlencode({'query':sys.argv[1]})
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=8) as response:
    sys.stdout.write(response.read().decode('utf-8'))
'''


def prom_result(payload):
    require(payload['status'] == 'success' and payload['data']['resultType'] == 'vector',
            'Unexpected Prometheus query response')
    return payload['data']['result']


def prom_query(expression):
    payload = json.loads(smoke.compose_exec('metrics-collector', ['python', '-c', PROM_QUERY, expression]))
    return prom_result(payload)


def grafana_client():
    password = os.getenv('GRAFANA_ADMIN_PASSWORD')
    if password is None:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            password = getpass.getpass('Grafana admin password: ')
    token = base64.b64encode(('admin:' + password).encode()).decode('ascii')

    def get(path):
        request = urllib.request.Request('https://localhost:3000' + path,
                                         headers={'Authorization': 'Basic ' + token})
        with smoke.HTTP.open(request, timeout=15) as response:
            return json.load(response)

    return get


def grafana_query(get, expression):
    path = '/api/datasources/proxy/uid/desk-prometheus/api/v1/query?' + urllib.parse.urlencode({'query': expression})
    return prom_result(get(path))


def expect_rejected(path, codes):
    try:
        with smoke.HTTP.open('https://localhost:3000' + path, timeout=15):
            raise RuntimeError('Unexpected public access to Grafana ' + path)
    except urllib.error.HTTPError as error:
        try:
            require(error.code in codes, f'Unexpected Grafana rejection HTTP {error.code}')
            return error.code
        finally:
            error.close()


def all_targets():
    values = {row['metric']['instance']: float(row['value'][1]) for row in prom_query('up')}
    return values if EXPECTED <= values.keys() and all(value == 1 for value in values.values()) else None


def counters(get):
    return {name: float(grafana_query(get, expression + ' or vector(0)')[0]['value'][1])
            for name, expression in COUNTERS.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--temporary-admin', action='store_true',
                        help='Use a unique bootstrap fixture only when the account table is empty, then remove it')
    args = parser.parse_args()
    run_id = uuid.uuid4().hex[:12]
    directory = smoke.ROOT / 'evidence/t07'
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ('monitoring-' + run_id + '.json')
    report = {'started_utc': now(), 'status': 'running', 'checks': []}

    def save():
        temporary = path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(temporary, path)

    def record(check, value):
        report['checks'].append({'utc': now(), 'check': check, 'result': value})
        save()
        print(check + ': ' + json.dumps(value, ensure_ascii=False), flush=True)

    ticket = None
    temporary_user = None
    database = None
    save()
    try:
        verify_project_directory()
        values = wait_for('all deployed monitoring targets', all_targets, timeout=90)
        record('Prometheus up', values)
        for expression, expected in REPRESENTATIVE.items():
            instances = {row['metric']['instance'] for row in prom_query(expression)}
            require(expected <= instances, 'Missing metric: ' + expression)
            record('native metric ' + expression, sorted(instances))

        record('Grafana metrics unavailable via ingress', expect_rejected('/metrics', {403}))
        record('Grafana datasource requires login', expect_rejected('/api/datasources/uid/desk-prometheus', {401, 403, 302}))
        get = grafana_client()
        datasource = get('/api/datasources/uid/desk-prometheus')
        require(datasource['type'] == 'prometheus' and datasource['url'] == 'http://prometheus:9090',
                'Grafana datasource differs from provisioning')
        for uid in ('desk-service', 'desk-infra'):
            dashboard = get('/api/dashboards/uid/' + uid)['dashboard']
            require(dashboard['uid'] == uid and len(dashboard['panels']) > 0, 'Grafana dashboard missing')
            record('Grafana dashboard', {'uid': uid, 'panels': len(dashboard['panels'])})
        grafana_up = {row['metric']['instance']: float(row['value'][1]) for row in grafana_query(get, 'up')}
        require(EXPECTED <= grafana_up.keys() and all(v == 1 for v in grafana_up.values()),
                'Grafana cannot query all monitoring targets')
        record('Grafana datasource live query', grafana_up)
        before = counters(get)
        record('counters before test (Grafana datasource)', before)

        if args.temporary_admin:
            database = active_db()
            require(sql(database, 'SELECT count(*) FROM desk_users') == '0',
                    'Temporary bootstrap requires an empty account table')
            temporary_user = 't07-' + uuid.uuid4().hex[:16]
            password = secrets.token_urlsafe(32)
            smoke.compose_exec('api', ['python', '-c',
                'import json, sys; from auth import bootstrap_admin; bootstrap_admin(**json.load(sys.stdin))'],
                json.dumps({'username': temporary_user, 'password': password}))
            login, _ = smoke.req('auth/login', 'POST', {'username': temporary_user, 'password': password}, token=None)
            require(login['user']['role'] == 'admin', 'Bootstrap fixture did not authenticate as administrator')
            smoke.AUTH_TOKEN = login['access_token']
            del password, login
            record('temporary bootstrap fixture authenticated', True)

        # All Service Desk requests follow the existing WAF-paced HTTPS client.
        with smoke.open_http(smoke.BASE + '/') as response:
            require(response.status == 200, 'Frontend unavailable')
        for _ in range(2):
            require(smoke.req('hello')[0] == {'message': 'Hello, World!'}, 'Hello endpoint differs')
        ticket, _ = smoke.req('tickets', 'POST', {'title': 'T07 monitoring ' + run_id, 'status': 'open'}, expected=201)
        for _ in range(2):
            rows, _ = smoke.req('tickets')
            require(ticket in rows, 'Created monitoring ticket not readable')
        smoke.check_notification(ticket, verify_storage=True)

        def increased():
            after = counters(get)
            return after if all(after[key] > value for key, value in before.items()) else None

        after = wait_for('all tested counters to rise through Grafana datasource', increased, timeout=60)
        record('counters after test (Grafana datasource)', after)
        record('counter deltas', {key: after[key] - value for key, value in before.items()})
        smoke.req('tickets/' + str(ticket['id']), 'DELETE', expected=204)
        ticket = None
        smoke.req('auth/logout', 'POST', expected=204)
        smoke.AUTH_TOKEN = None
        report['status'] = 'pass'
    except (Exception, KeyboardInterrupt) as error:
        report['status'] = 'fail'
        report['error'] = str(error) or type(error).__name__
        raise
    finally:
        if ticket is not None:
            try:
                smoke.req('tickets/' + str(ticket['id']), 'DELETE', expected=204)
            except Exception as error:
                record('cleanup failed for test ticket', {'id': ticket['id'], 'error': type(error).__name__})
        if smoke.AUTH_TOKEN is not None:
            try:
                smoke.req('auth/logout', 'POST', expected=204, token=smoke.AUTH_TOKEN)
            except Exception as error:
                record('logout cleanup failed', type(error).__name__)
            finally:
                smoke.AUTH_TOKEN = None
        if temporary_user is not None:
            try:
                remaining = sql(database, f"""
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
                report['status'] = 'fail'
                record('temporary account cleanup failed', type(error).__name__)
        report['finished_utc'] = now()
        save()
        print('Evidence:', path.relative_to(smoke.ROOT), flush=True)

    require(report['status'] == 'pass', 'Monitoring check failed; see report')
    print('PASS: live metrics, Grafana dashboards and observed counter changes')


if __name__ == '__main__':
    main()
