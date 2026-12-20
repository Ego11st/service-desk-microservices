"""Local ELK bootstrap, validated ingestion relay, query and metrics adapter."""
import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from security_events import HEX_ID, SOURCES, TIMESTAMP, validate

ES = 'http://elasticsearch:9200'
KIBANA = 'http://kibana:5601'
LOGSTASH = 'http://logstash:9600'
INGEST = 'http://172.30.71.10:8080'
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
INDEXES = ['desk-logs-*', 'desk-alerts-*']


def request(base, path, method='GET', value=None, user=None, password=None, kibana=False):
    headers = {'Content-Type': 'application/json'}
    if user is not None:
        token = base64.b64encode(f'{user}:{password}'.encode()).decode('ascii')
        headers['Authorization'] = 'Basic ' + token
    if kibana:
        headers['kbn-xsrf'] = 'desk-security'
    data = json.dumps(value, separators=(',', ':')).encode() if value is not None else None
    req = urllib.request.Request(base + path, headers=headers, data=data, method=method)
    with OPENER.open(req, timeout=6) as response:
        return json.load(response)


def admin(path, method='GET', value=None):
    return request(ES, path, method, value, 'elastic', os.environ['ELASTIC_PASSWORD'])


def read(path, method='GET', value=None):
    return request(ES, path, method, value, 'desk_security_reader', os.environ['SECURITY_READER_PASSWORD'])


def bootstrap():
    deadline = time.monotonic() + 90
    while True:
        try:
            health = admin('/_cluster/health?wait_for_status=yellow&timeout=5s')
            if not health.get('timed_out') and health['status'] in ('yellow', 'green'):
                break
        except urllib.error.HTTPError as error:
            if error.code < 500 and error.code != 429:
                raise
        except OSError:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError('Elasticsearch initialization timed out')
        time.sleep(3)
    for role, privileges, cluster in (
            ('desk_log_writer', ['create_index', 'index', 'view_index_metadata'], ['monitor']),
            ('desk_log_reader', ['read', 'view_index_metadata'], ['monitor'])):
        admin('/_security/role/' + role, 'PUT', {'cluster': cluster,
              'indices': [{'names': INDEXES, 'privileges': privileges}]})
    for user, roles, variable in (
            ('desk_security_writer', ['desk_log_writer'], 'SECURITY_WRITER_PASSWORD'),
            ('desk_security_reader', ['desk_log_reader'], 'SECURITY_READER_PASSWORD'),
            ('desk_analyst', ['viewer', 'desk_log_reader'], 'SECURITY_ANALYST_PASSWORD')):
        admin('/_security/user/' + user, 'PUT', {'roles': roles, 'password': os.environ[variable]})
    admin('/_security/user/kibana_system/_password', 'POST', {'password': os.environ['KIBANA_SYSTEM_PASSWORD']})
    admin('/_ilm/policy/desk-retention', 'PUT', {'policy': {'phases': {
        'hot': {'actions': {}}, 'delete': {'min_age': '7d', 'actions': {'delete': {}}}}}})
    fields = {name: {'type': 'keyword'} for name in (
        'event_id', 'source', 'container_id', 'event_type', 'severity', 'waf_rule', 'backend', 'server',
        'alert_rule', 'alert_level')}
    fields.update({'@timestamp': {'type': 'date'}, 'event_time': {'type': 'date_nanos'},
                   'http_status': {'type': 'short'}, 'client_ip': {'type': 'ip'}})
    admin('/_index_template/desk-security', 'PUT', {'index_patterns': INDEXES, 'priority': 200,
        'template': {'settings': {'number_of_shards': 1, 'number_of_replicas': 0,
                                   'index.lifecycle.name': 'desk-retention'},
                     'mappings': {'dynamic': 'strict', 'properties': fields}}})
    print('security_init_complete', flush=True)


def views():
    deadline = time.monotonic() + 180
    while True:
        try:
            for name in ('logs', 'alerts'):
                request(KIBANA, '/api/data_views/data_view', 'POST', {'override': True, 'data_view': {
                    'id': 'desk-' + name, 'title': 'desk-' + name + '-*', 'name': 'Desk ' + name, 'allowNoIndex': True,
                    'timeFieldName': '@timestamp'}}, 'elastic', os.environ['ELASTIC_PASSWORD'], kibana=True)
            print('security_views_complete', flush=True)
            return
        except urllib.error.HTTPError as error:
            if error.code < 500 and error.code != 429:
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError('Kibana data view provisioning timed out')
            time.sleep(3)
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                raise RuntimeError('Kibana data view provisioning timed out')
            time.sleep(3)


def views_check():
    result = {}
    for name in ('logs', 'alerts'):
        uid = 'desk-' + name
        data_view = request(KIBANA, '/api/data_views/data_view/' + uid, user='desk_analyst',
                            password=os.environ['SECURITY_ANALYST_PASSWORD'])['data_view']
        if data_view['id'] != uid or data_view['title'] != uid + '-*' or data_view['timeFieldName'] != '@timestamp':
            raise RuntimeError('Unexpected Kibana data view')
        result[uid] = data_view['title']
    print(json.dumps(result))


def ingest():
    raw = sys.stdin.buffer.read(512 * 1024 + 1)
    if len(raw) > 512 * 1024:
        raise ValueError('Batch too large')
    events = json.loads(raw)
    if not isinstance(events, list) or not 1 <= len(events) <= 100:
        raise ValueError('Invalid event batch size')
    for event in events:
        validate(event)
    req = urllib.request.Request(INGEST + '/', data=json.dumps(events).encode(), method='POST',
                                 headers={'Content-Type': 'application/json'})
    with OPENER.open(req, timeout=8) as response:
        if response.status != 200:
            raise RuntimeError('Logstash rejected batch')
    print(json.dumps({'accepted': len(events)}))


def query_filter(since=None, filters=()):
    clauses = list(filters)
    if since is not None:
        if not isinstance(since, str) or not TIMESTAMP.fullmatch(since):
            raise ValueError('Time must be RFC3339 UTC')
        datetime.fromisoformat(since[:19])
        clauses.append({'range': {'@timestamp': {'gte': since}}})
    return {'bool': {'filter': clauses}}


def count(index, filters=(), since=None):
    result = read('/' + index + '/_count?allow_no_indices=true&ignore_unavailable=true',
                  'POST', {'query': query_filter(since, filters)})
    return result['count']


def summary(since=None):
    result = read('/desk-logs-*/_search?allow_no_indices=true&ignore_unavailable=true', 'POST', {
        'size': 0, 'aggs': {'sources': {'terms': {'field': 'source', 'size': 128},
                                      'aggs': {'last': {'max': {'field': '@timestamp'}}}}}})
    buckets = result.get('aggregations', {}).get('sources', {}).get('buckets', [])
    sources = {item['key']: {'events': item['doc_count'], 'last_utc': item['last'].get('value_as_string')}
               for item in buckets}
    alerts = {}
    for name, filters in (
            ('api-backend-down', [{'term': {'server': 'api2'}}]),
            ('waf-policy-denial', [{'term': {'waf_rule': 'method'}}])):
        response = read('/desk-alerts-*/_search?allow_no_indices=true&ignore_unavailable=true', 'POST', {
            'query': query_filter(since, [{'term': {'alert_rule': name}}, *filters]),
            'size': 1, 'track_total_hits': True, 'sort': [{'@timestamp': {'order': 'desc'}}],
            '_source': ['event_id', 'event_time', 'source', 'server', 'waf_rule', 'alert_rule', 'alert_level']})
        hits = response['hits']
        alerts[name] = {'count': hits['total']['value'], 'latest': hits['hits'][0]['_source'] if hits['hits'] else None}
    recovered = count('desk-logs-*', [{'term': {'source': 'haproxy'}},
                                     {'term': {'event_type': 'api_backend_up'}}, {'term': {'server': 'api2'}}], since)
    return {'sources': sources, 'alerts': alerts, 'api2_recovered': recovered}


def audit_samples(containers):
    # Inspect one current-container document per source and per alert rule.
    # Return only coverage metadata; failures are reported without document content.
    if not isinstance(containers, dict) or not containers or len(containers) > len(SOURCES):
        raise ValueError('Invalid source inventory')
    if any(not HEX_ID.fullmatch(identity) or source not in SOURCES for identity, source in containers.items()):
        raise ValueError('Invalid source inventory')

    def samples(index, field):
        result = read('/' + index + '/_search?allow_no_indices=true&ignore_unavailable=true', 'POST', {
            'size': 0, 'query': {'terms': {'container_id': list(containers)}},
            'aggs': {'coverage': {'terms': {'field': field, 'size': 128}, 'aggs': {
                'sample': {'top_hits': {'size': 1, 'sort': [{'event_time': {'order': 'desc'}}]}}}}}})
        return result.get('aggregations', {}).get('coverage', {}).get('buckets', [])

    coverage = {'sources': {}, 'alerts': {}}
    for index, field, kind in (('desk-logs-*', 'source', 'sources'),
                               ('desk-alerts-*', 'alert_rule', 'alerts')):
        for bucket in samples(index, field):
            event = dict(bucket['sample']['hits']['hits'][0]['_source'])
            timestamp = event.pop('@timestamp')
            if not isinstance(timestamp, str) or not TIMESTAMP.fullmatch(timestamp):
                raise ValueError('Invalid indexed timestamp')
            rule = event.pop('alert_rule', None)
            level = event.pop('alert_level', None)
            validate(event)
            if containers.get(event['container_id']) != event['source']:
                raise ValueError('Unexpected indexed source')
            expected = {'api_backend_down': ('api-backend-down', 'critical'),
                        'waf_block': ('waf-policy-denial', 'warning')}.get(event['event_type'], (None, None))
            if expected != (rule, level) or (kind == 'alerts' and rule is None):
                raise ValueError('Invalid indexed alert metadata')
            key = event['source'] if kind == 'sources' else rule
            if key != bucket['key']:
                raise ValueError('Indexed sample does not match coverage bucket')
            coverage[kind][key] = {'documents': bucket['doc_count'], 'sample_utc': event['event_time']}
    return coverage


def metrics(target):
    if target == 'self':
        return generate_latest()
    if target == 'elasticsearch':
        stats = read('/_nodes/stats/jvm,indices?filter_path=nodes.*.jvm.mem.heap_used_in_bytes,nodes.*.indices.indexing.index_total,nodes.*.indices.indexing.index_failed')
        nodes = list(stats['nodes'].values())
        if not nodes:
            raise ValueError('Missing Elasticsearch node metrics')
        values = {'desk_security_es_heap_bytes': sum(n['jvm']['mem']['heap_used_in_bytes'] for n in nodes),
                  'desk_security_es_indexed_total': sum(n['indices']['indexing']['index_total'] for n in nodes),
                  'desk_security_es_index_failed_total': sum(n['indices']['indexing']['index_failed'] for n in nodes),
                  'desk_security_log_documents': count('desk-logs-*'),
                  'desk_security_failure_alerts': count('desk-alerts-*', [{'term': {'alert_level': 'critical'}}]),
                  'desk_security_waf_warnings': count('desk-alerts-*', [{'term': {'alert_level': 'warning'}}])}
    elif target == 'logstash':
        pipeline = request(LOGSTASH, '/_node/stats/pipelines')['pipelines']['main']
        values = {'desk_security_logstash_events_in_total': pipeline['events']['in'],
                  'desk_security_logstash_events_out_total': pipeline['events']['out'],
                  'desk_security_logstash_queue_events': pipeline['queue']['events_count']}
    elif target == 'kibana':
        if request(KIBANA, '/api/status', user='desk_analyst', password=os.environ['SECURITY_ANALYST_PASSWORD'])['status']['overall']['level'] != 'available':
            raise RuntimeError('Kibana unavailable')
        values = {'desk_security_kibana_available': 1}
    else:
        raise ValueError('Unknown metric endpoint')
    return ''.join(f'# TYPE {name} {"counter" if name.endswith("_total") else "gauge"}\n{name} {value}\n'
                   for name, value in values.items()).encode('ascii')


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        target = self.path.removeprefix('/metrics/')
        if self.path != '/metrics/' + target or target not in ('self', 'elasticsearch', 'logstash', 'kibana'):
            self.send_error(404)
            return
        try:
            payload = metrics(target)
        except Exception:
            self.send_error(503, 'Security metrics source unavailable')
            return
        self.send_response(200)
        self.send_header('Content-Type', CONTENT_TYPE_LATEST)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['init', 'views', 'views-check', 'ingest', 'summary', 'audit-samples', 'serve'])
    args = parser.parse_args()
    if args.action == 'summary':
        payload = json.loads(sys.stdin.read(4096) or '{}')
        print(json.dumps(summary(payload.get('since'))))
    elif args.action == 'audit-samples':
        print(json.dumps(audit_samples(json.loads(sys.stdin.read(4096)))))
    elif args.action == 'serve':
        print('security_agent_started', flush=True)
        ThreadingHTTPServer(('172.30.60.24', 9181), Handler).serve_forever()
    else:
        {'init': bootstrap, 'views': views, 'views-check': views_check, 'ingest': ingest}[args.action]()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Exceptions may contain internal URLs or request details; only type is logged.
        print('Security stack operation failed: ' + type(error).__name__, file=sys.stderr)
        sys.exit(1)
