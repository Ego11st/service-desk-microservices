"""One read-only adapter for the stand's native infrastructure statistics."""
import json
import logging
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, CollectorRegistry, generate_latest
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily


def gauge(name, value, description):
    return GaugeMetricFamily(name, description, value=float(value))


def counter(name, value, description):
    return CounterMetricFamily(name, description, value=float(value))


def postgres_metrics(host):
    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(host=host, dbname='desk', user='desk_monitor',
                         password=os.environ['MONITOR_PASSWORD'], connect_timeout=3,
                         application_name='metrics-collector',
                         options='-c statement_timeout=2000', row_factory=dict_row) as conn:
        state = conn.execute('''
            SELECT pg_is_in_recovery() AS standby, numbackends, xact_commit, xact_rollback,
                   blks_read, blks_hit, tup_inserted, tup_updated, tup_deleted, deadlocks,
                   pg_database_size(current_database()) AS database_bytes
            FROM pg_stat_database WHERE datname=current_database()
        ''').fetchone()
        if state['standby']:
            lag = conn.execute('''
                SELECT pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()) AS bytes,
                       EXISTS (SELECT 1 FROM pg_stat_wal_receiver WHERE status='streaming') AS streaming
            ''').fetchone()
        else:
            lag = conn.execute('''
                SELECT max(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)) FILTER (WHERE state='streaming') AS bytes,
                       count(*) FILTER (WHERE state='streaming') AS streaming
                FROM pg_stat_replication
            ''').fetchone()
    yield gauge('desk_postgres_in_recovery', state['standby'], 'PostgreSQL recovery role')
    yield gauge('desk_postgres_connections', state['numbackends'], 'Connections to desk database')
    yield gauge('desk_postgres_database_bytes', state['database_bytes'], 'Database size in bytes')
    if lag['bytes'] is not None:
        yield gauge('desk_postgres_replication_lag_bytes', max(0, lag['bytes']), 'Received or primary WAL minus replay position')
    yield gauge('desk_postgres_streaming_peers', lag['streaming'], 'Streaming replication peers or active receiver')
    for field in ('xact_commit', 'xact_rollback', 'blks_read', 'blks_hit', 'tup_inserted',
                  'tup_updated', 'tup_deleted', 'deadlocks'):
        yield counter('desk_postgres_' + field, state[field], 'pg_stat_database ' + field)


def redis_metrics():
    import redis
    from redis.backoff import NoBackoff
    from redis.retry import Retry

    with redis.Redis(host='redis', password=os.environ['REDIS_PASSWORD'], socket_connect_timeout=2,
                     socket_timeout=2, decode_responses=True, retry=Retry(NoBackoff(), 0)) as client:
        stats = client.info()
    for field in ('used_memory', 'maxmemory', 'connected_clients', 'instantaneous_ops_per_sec'):
        yield gauge('desk_redis_' + field, stats[field], 'Redis INFO ' + field)
    for field in ('total_commands_processed', 'keyspace_hits', 'keyspace_misses', 'evicted_keys', 'expired_keys'):
        yield counter('desk_redis_' + field, stats[field], 'Redis INFO ' + field)
    yield gauge('desk_redis_keys', stats.get('db0', {}).get('keys', 0), 'Keys in cache database zero')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def get_text(url):
    # URLs are fixed by the local target list; never accept arbitrary scrape URLs.
    with HTTP.open(url, timeout=3) as response:
        return response.read().decode('utf-8')


def nats_metrics(host):
    stats = json.loads(get_text(f'http://{host}:8222/varz'))
    js = json.loads(get_text(f'http://{host}:8222/jsz'))
    for field in ('connections', 'routes', 'mem', 'cpu'):
        yield gauge('desk_nats_' + field, stats[field], 'NATS varz ' + field)
    for field in ('in_msgs', 'out_msgs', 'in_bytes', 'out_bytes', 'slow_consumers'):
        yield counter('desk_nats_' + field, stats[field], 'NATS varz ' + field)
    # jsz reports local JetStream resource use, including replicas; do not sum as unique messages.
    # NATS 2.11 reports storage; older responses may use store. Missing
    # statistics must still fail the scrape instead of reporting a false zero.
    storage = js['storage'] if 'storage' in js else js['store']
    yield gauge('desk_nats_jetstream_store_bytes', storage, 'Local JetStream file storage bytes')
    yield gauge('desk_nats_jetstream_memory_bytes', js['memory'], 'Local JetStream memory bytes')
    for field in ('streams', 'consumers', 'messages', 'bytes', 'ha_assets'):
        if field in js:
            yield gauge('desk_nats_jetstream_' + field, js[field], 'NATS jsz ' + field)
    for field in ('total', 'errors'):
        if field in js.get('api', {}):
            yield counter('desk_nats_jetstream_api_' + field, js['api'][field], 'NATS JetStream API ' + field)


def nginx_metrics():
    page = get_text('http://frontend:8081/stub_status')
    active = re.search(r'Active connections:\s+(\d+)', page)
    totals = re.search(r'(?m)^\s*(\d+)\s+(\d+)\s+(\d+)\s*$', page)
    connections = re.search(r'Reading:\s+(\d+)\s+Writing:\s+(\d+)\s+Waiting:\s+(\d+)', page)
    if not (active and totals and connections):
        raise ValueError('Incomplete nginx stub_status response')
    yield gauge('desk_nginx_active_connections', active[1], 'NGINX active connections')
    for field, value in zip(('accepts', 'handled', 'requests'), totals.groups()):
        yield counter('desk_nginx_' + field, value, 'NGINX stub_status ' + field)
    for field, value in zip(('reading', 'writing', 'waiting'), connections.groups()):
        yield gauge('desk_nginx_' + field, value, 'NGINX stub_status ' + field)


class TargetCollector:
    def __init__(self, target):
        self.target = target

    def collect(self):
        if self.target in ('db', 'db-standby'):
            yield from postgres_metrics(self.target)
        elif self.target == 'redis':
            yield from redis_metrics()
        elif self.target in ('nats1', 'nats2', 'nats3'):
            yield from nats_metrics(self.target)
        elif self.target == 'frontend':
            yield from nginx_metrics()


TARGETS = {'db', 'db-standby', 'redis', 'nats1', 'nats2', 'nats3', 'frontend'}


def scrape(target):
    if target == 'self':
        return generate_latest(REGISTRY)
    registry = CollectorRegistry()
    registry.register(TargetCollector(target))
    return generate_latest(registry)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        target = self.path.removeprefix('/metrics/')
        if self.path != '/metrics/' + target or target not in TARGETS | {'self'}:
            self.send_error(404)
            return
        try:
            body = scrape(target)
        except Exception as exc:
            # Per-target HTTP 503 makes Prometheus up=0 without stale or fabricated zeroes.
            logging.warning('Scrape unavailable target=%s type=%s', target, type(exc).__name__)
            self.send_error(503, 'Metrics source unavailable')
            return
        self.send_response(200)
        self.send_header('Content-Type', CONTENT_TYPE_LATEST)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    logging.info('metrics_collector_started')
    ThreadingHTTPServer(('172.30.60.22', 9180), Handler).serve_forever()
