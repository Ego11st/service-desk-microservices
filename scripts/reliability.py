#!/usr/bin/env python3
"""T03 acceptance checks for the dedicated local Compose stand."""
import argparse
import hashlib
import json
import os
import subprocess
import time
import urllib.error
import uuid
from datetime import datetime, timezone

from smoke import ROOT, compose_exec, req, storage_snapshot

NODES = {'nats1', 'nats2', 'nats3'}
ROUTE = ROOT / 'runtime/db-host'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


class Evidence:
    def __init__(self, scenario):
        self.run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
        directory = ROOT / 'evidence/t03'
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / f'{scenario}-{self.run_id}.json'
        self.result = {'scenario': scenario, 'run_id': self.run_id, 'started_utc': now(),
                       'status': 'running', 'observations': []}
        self.save()

    def save(self):
        temporary = self.path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(self.result, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(temporary, self.path)

    def record(self, check, value):
        self.result['observations'].append({'utc': now(), 'check': check, 'result': value})
        self.save()
        print(f'{check}: {json.dumps(value, ensure_ascii=False)}', flush=True)


def compose(*args, timeout=60, stdout=subprocess.PIPE, stdin=None):
    result = subprocess.run(['docker', 'compose', *args], cwd=ROOT, timeout=timeout,
                            check=True, stdout=stdout, stdin=stdin)
    return result.stdout.decode('utf-8').strip() if stdout == subprocess.PIPE else None


def running_services():
    return set(compose('ps', '--status', 'running', '--services').splitlines())


def verify_project_directory():
    # Compose project names can collide across checkouts. Check only the
    # working-directory label of containers belonging to the selected project.
    containers = compose('ps', '--all', '--quiet').splitlines()
    require(containers, 'No containers in the selected Compose project')
    labels = subprocess.run(['docker', 'inspect', '--format',
                             '{{index .Config.Labels "com.docker.compose.project.working_dir"}}',
                             *containers], cwd=ROOT, timeout=30, check=True,
                            stdout=subprocess.PIPE, text=True, encoding='utf-8').stdout.splitlines()
    expected = os.path.normcase(os.path.normpath(str(ROOT)))
    require(len(labels) == len(containers) and all(os.path.normcase(os.path.normpath(label)) == expected
                                                  for label in labels),
            'Compose containers do not all belong to this workspace')


def sql(service, query, database='desk'):
    return compose_exec(service, ['psql', '-XAtq', '-U', 'postgres', '-d', database,
                                  '-v', 'ON_ERROR_STOP=1'], query)


def wait_for(description, probe, timeout=90):
    deadline = time.monotonic() + timeout
    while True:
        try:
            result = probe()
            if result:
                return result
        except urllib.error.HTTPError as error:
            if error.headers.get('X-WAF-Rule'):
                # A WAF rejection cannot establish unavailability of the dependency.
                raise
        except (urllib.error.URLError, TimeoutError):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError(f'Timed out waiting for {description}')
        time.sleep(1)


def active_db():
    target = ROUTE.read_text(encoding='utf-8').strip()
    require(target in ('db', 'db-standby'), 'Database route is not active')
    require(sql(target, 'SELECT pg_is_in_recovery()') == 'f', 'Selected database is read-only')
    return target


def diagnostic():
    return req('diagnostics')[0]


def cluster_current(cluster, failed=None):
    leader = cluster.get('leader')
    expected = NODES - ({failed} if failed else set())
    if cluster.get('status') != 'ok' or leader not in expected:
        return False
    current = {leader} | {r['name'] for r in cluster.get('replica_nodes', [])
                          if r['current'] and not r['offline']}
    return expected <= current


def broker_ready(failed=None, minimum_ack=None):
    broker = diagnostic()['broker']
    consumer = broker.get('consumer', {})
    if not (broker.get('replicas') == 3 and cluster_current(broker, failed)
            and cluster_current(consumer, failed)):
        return None
    if minimum_ack is not None and not (
            consumer['ack_floor'] > minimum_ack
            and consumer['ack_floor'] >= broker['last_sequence']
            and consumer['pending'] == consumer['ack_pending'] == 0):
        return None
    return broker


def create_marker(evidence, label):
    title = f'T03 {evidence.run_id} {label}'
    ticket, _ = req('tickets', 'POST', {'title': title, 'status': 'open'}, expected=201)
    require(ticket['title'] == title and ticket['status'] == 'open', 'Unexpected POST result')
    evidence.record(label + ' POST', ticket)
    return ticket


def read_marker(ticket):
    rows, _ = req('tickets')
    require(ticket in rows, f"Test ticket {ticket['id']} was lost or changed")
    return ticket


def marker_delivered(ticket):
    snapshot = storage_snapshot(ticket['id'])
    expected = {key: ticket[key] for key in ('id', 'title', 'status')}
    require(snapshot['ticket'] == expected, 'Test ticket differs in PostgreSQL')
    events = snapshot['events']
    require(len(events) == 1, 'Expected exactly one outbox event per test ticket')
    event = events[0]
    require(event['payload'] == {'event_id': event['event_id'], 'ticket_id': ticket['id'],
                                 'title': ticket['title']}, 'Unexpected event payload')
    if not (event['published_at'] and event['processed'] and event['notification']):
        return None
    notifications, _ = req('notifications')
    matching = [item for item in notifications if item['ticket_id'] == ticket['id']]
    require(len(matching) == 1 and matching[0]['event_id'] == event['event_id']
            and matching[0]['message'] == event['notification'], 'Worker notification differs')
    require(event['notification'] == 'Заявка принята в обработку: ' + ticket['title'],
            'Unexpected notification text')
    return snapshot


def deliver_marker(evidence, ticket, minimum_ack, failed=None):
    snapshot = wait_for('outbox publication and worker notification', lambda: marker_delivered(ticket))
    broker = wait_for('durable consumer ACK and replica quorum', lambda: broker_ready(failed, minimum_ack))
    evidence.record('marker delivered', snapshot)
    evidence.record('JetStream after marker ACK', broker)
    return broker


def baseline(evidence):
    require({'haproxy', 'frontend', 'api', 'api2', 'worker', 'redis', *NODES} <= running_services(),
            'Start the dedicated local Compose stand before the check')
    require(req('ready')[0] == {'status': 'ready'}, 'Application is not ready')
    target = active_db()
    broker = wait_for('three current stream and durable consumer replicas', broker_ready)
    evidence.record('initial database and broker', {'database': target, 'broker': broker})
    marker = create_marker(evidence, 'before fault or backup')
    broker = deliver_marker(evidence, marker, broker['consumer']['ack_floor'])
    return target, marker, broker


def set_route(route, run_id):
    # Replace the directory-mounted file atomically so concurrent API/worker
    # connections see a complete old or new value. The pending value fences db.
    temporary = ROUTE.with_name(f'db-host.{run_id}.tmp')
    temporary.write_bytes((route + '\n').encode('ascii'))
    temporary.chmod(0o644)
    os.replace(temporary, ROUTE)


def database_failover(evidence):
    require(active_db() == 'db' and {'db', 'db-standby'} <= running_services(),
            'Database failover requires the original running topology')
    compose('exec', '-T', 'db', 'sh', '-c', 'test -r /primary.sh && test -r /runtime/db-host')
    require(sql('db-standby', 'SELECT pg_is_in_recovery()') == 't', 'Standby is not in recovery')
    replication = json.loads(sql('db', """
        SELECT coalesce(json_agg(json_build_object('application', application_name,
            'state', state, 'sync_state', sync_state, 'replay_lsn', replay_lsn)), '[]'::json)
        FROM pg_stat_replication WHERE application_name = 'standby1';
    """))
    require(len(replication) == 1 and replication[0]['state'] == 'streaming', 'No streaming standby')
    evidence.record('initial PostgreSQL roles', {'db_in_recovery': False,
                    'db_standby_in_recovery': True, 'replication': replication})
    _, marker, broker = baseline(evidence)
    lsn = sql('db', 'SELECT pg_current_wal_lsn()')

    # The probe must return falsy while replication is behind the sampled WAL.
    def replay_position():
        state = json.loads(sql('db-standby', f"""
            SELECT json_build_object('replay_lsn', pg_last_wal_replay_lsn(),
                'caught_up', coalesce(pg_last_wal_replay_lsn() >= '{lsn}'::pg_lsn, false));
        """))
        return state if state['caught_up'] else None

    replay = wait_for('standby replay of committed test data', replay_position, timeout=45)
    replica_marker = storage_snapshot(marker['id'], target='db-standby')
    require(replica_marker == storage_snapshot(marker['id'], target='db'), 'Baseline data not replicated')
    evidence.record('pre-fault WAL and replica test data', {'primary_lsn': lsn, **replay, 'marker': replica_marker})

    # Fence before killing the primary; even an interrupted promotion cannot
    # accidentally restart it through Docker Compose or scripts/start.sh.
    evidence.record('fault injection', {'service': 'db', 'signal': 'SIGKILL', 'route': 'pending'})
    start = time.monotonic()
    set_route('pending', evidence.run_id)
    compose('kill', '-s', 'SIGKILL', 'db')
    require('db' not in running_services(), 'Former primary is still running')
    evidence.record('former primary stopped', True)
    try:
        req('ready')
    except urllib.error.HTTPError as error:
        require(error.code == 503, f'Unexpected readiness status {error.code}')
        evidence.record('readiness during fault', {'http_status': error.code})
    else:
        raise RuntimeError('Application reported ready with the database fenced')

    compose('exec', '-T', '-u', 'postgres', 'db-standby', 'pg_ctl', '-D',
            '/var/lib/postgresql/data/standby', 'promote', '-w')
    require(sql('db-standby', 'SELECT pg_is_in_recovery()') == 'f', 'Promotion did not complete')
    set_route('db-standby', evidence.run_id)
    wait_for('writable API on promoted database', lambda: req('ready')[0] == {'status': 'ready'})
    read_marker(marker)
    require(storage_snapshot(marker['id']) == replica_marker, 'Pre-fault test data changed after promotion')
    after = create_marker(evidence, 'after database failover')
    read_marker(after)
    evidence.record('database recovery sample seconds', round(time.monotonic() - start, 3))
    evidence.record('database reads after promotion', {'before_fault_ticket': marker['id'],
                    'after_fault_ticket': after['id'], 'route': 'db-standby'})
    require('db' not in running_services(), 'Former primary restarted after promotion')
    deliver_marker(evidence, after, broker['consumer']['ack_floor'])
    evidence.record('database end-to-end recovery sample seconds', round(time.monotonic() - start, 3))
    running = running_services()
    require('db' not in running and 'db-standby' in running, 'Unexpected final PostgreSQL containers')
    evidence.record('final PostgreSQL roles', {'db_running': False, 'db_standby_in_recovery': False,
                                              'route': active_db()})


def broker_failover(evidence):
    require(active_db() == 'db' and {'db', 'db-standby'} <= running_services(),
            'Run the broker check separately with the original database topology')
    require(sql('db-standby', 'SELECT pg_is_in_recovery()') == 't', 'Standby is not in recovery')
    _, marker, broker = baseline(evidence)
    leader = broker['leader']
    require(leader in NODES, 'No active stream leader')
    killed = False
    try:
        evidence.record('fault injection', {'service': leader, 'signal': 'SIGKILL'})
        start = time.monotonic()
        compose('kill', '-s', 'SIGKILL', leader)
        killed = True
        running = running_services() & NODES
        require(running == NODES - {leader}, 'Expected exactly two remaining broker containers')
        evidence.record('failed broker stopped', {'stopped': leader, 'running': sorted(running)})
        # Submit immediately after the kill. The outbox survives an election.
        ticket = create_marker(evidence, 'during broker failover')
        recovered = deliver_marker(evidence, ticket, broker['consumer']['ack_floor'], failed=leader)
        elapsed = round(time.monotonic() - start, 3)
        require(recovered['leader'] != leader, 'Stream leader did not change')
        require(running_services() & NODES == NODES - {leader}, 'Unexpected brokers during recovery check')
        read_marker(marker)
        read_marker(ticket)
        evidence.record('broker recovery sample seconds', elapsed)
        evidence.record('broker failover', {'old_leader': leader, 'new_leader': recovered['leader'],
                                           'failed_node_running': False})
    finally:
        if killed:
            compose('start', leader)
            restored = wait_for('all three stream and consumer replicas after rejoin', broker_ready, timeout=120)
            require(NODES <= running_services(), 'Broker containers not fully restored')
            evidence.record('broker topology restored', restored)


def data_fingerprint(service, database='desk'):
    query = (ROOT / 'db/verify-data.sql').read_text(encoding='utf-8')
    return json.loads(sql(service, query, database))


def backup_restore(evidence):
    target, marker, _ = baseline(evidence)
    source = storage_snapshot(marker['id'])
    fingerprint = data_fingerprint(target)
    backup_dir = ROOT / 'backups'
    backup_dir.mkdir(exist_ok=True)
    backup = backup_dir / f'desk_{evidence.run_id}.dump'
    partial = backup.with_suffix('.dump.partial')
    require(not backup.exists(), 'Backup filename already exists')
    restored_db = 'verify_' + evidence.run_id.lower().replace('-', '_')
    start = time.monotonic()
    # Binary subprocess streams also work on Windows; no shell text encoding.
    with partial.open('xb') as output:
        compose('exec', '-T', target, 'pg_dump', '-U', 'postgres', '-d', 'desk', '-Fc',
                stdout=output, timeout=180)
    require(partial.stat().st_size > 0, 'Empty database dump')
    os.replace(partial, backup)
    digest = hashlib.sha256()
    with backup.open('rb') as data:
        for block in iter(lambda: data.read(1024 * 1024), b''):
            digest.update(block)
    evidence.record('backup created', {'path': str(backup.relative_to(ROOT)), 'bytes': backup.stat().st_size,
                                       'sha256': digest.hexdigest(), 'source': target,
                                       'seconds': round(time.monotonic() - start, 3)})
    restore_start = time.monotonic()
    compose('exec', '-T', target, 'createdb', '-U', 'postgres', restored_db)
    with backup.open('rb') as data:
        compose('exec', '-T', target, 'pg_restore', '-U', 'postgres', '-d', restored_db,
                '--single-transaction', '--exit-on-error', stdin=data, timeout=180)
    restored = storage_snapshot(marker['id'], target=target, database=restored_db)
    restored_fingerprint = data_fingerprint(target, restored_db)
    require(source == restored, 'Restored test ticket, outbox, notification or cache generation differs')
    require(fingerprint == restored_fingerprint == data_fingerprint(target),
            'Table fingerprints or sequences differ; check for concurrent writes')
    evidence.record('restored database verified', {'database': restored_db, 'source': source,
                    'restored': restored, 'source_fingerprint': fingerprint,
                    'restored_fingerprint': restored_fingerprint,
                    'restore_and_verify_seconds': round(time.monotonic() - restore_start, 3)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scenario', choices=('db', 'broker', 'backup'))
    args = parser.parse_args()
    evidence = Evidence(args.scenario)
    checks = {'db': database_failover, 'broker': broker_failover, 'backup': backup_restore}
    try:
        verify_project_directory()
        evidence.record('Compose project directory verified', True)
        checks[args.scenario](evidence)
    except (Exception, KeyboardInterrupt) as error:
        evidence.result['status'] = 'fail'
        evidence.result['error'] = str(error) or type(error).__name__
        raise
    else:
        evidence.result['status'] = 'pass'
        print('PASS:', args.scenario, flush=True)
    finally:
        evidence.result['finished_utc'] = now()
        evidence.save()
        print('Evidence:', evidence.path.relative_to(ROOT), flush=True)


if __name__ == '__main__':
    main()
