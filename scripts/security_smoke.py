#!/usr/bin/env python3
"""Observe real central logs, rule outputs and resource usage on the local stand."""
import argparse
import json
import os
import time
import urllib.error
import urllib.request
import uuid

import smoke
from reliability import compose, require, running_services, verify_project_directory, wait_for
from security_collect import Collector, agent, docker, project_sources, utc
from monitoring_smoke import prom_query

PLATFORM = {'elasticsearch', 'logstash', 'kibana', 'security-agent'}
EXPECTED = PLATFORM | {'security-init', 'security-ui-init', 'haproxy', 'frontend', 'api', 'api2', 'worker',
                       'db', 'db-standby', 'redis', 'nats1', 'nats2', 'nats3', 'firewall-api',
                       'firewall-api2', 'firewall-worker', 'metrics-collector', 'prometheus', 'grafana'}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    run = uuid.uuid4().hex[:12]
    folder = smoke.ROOT / 'evidence/t08'
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f'security-{run}.json'
    report = {'started_utc': utc(), 'status': 'running', 'checks': []}
    collector = Collector(state_path=None)
    stopped = False

    def save():
        temporary = path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(temporary, path)

    def record(label, value):
        report['checks'].append({'check': label, 'utc': utc(), 'result': value})
        save()
        print(label + ': ' + json.dumps(value, ensure_ascii=False), flush=True)

    def observed(since=None):
        collector.collect()
        return agent('summary', {'since': since} if since else {})

    save()
    try:
        verify_project_directory()
        require(EXPECTED - {'security-init', 'security-ui-init'} <= running_services(), 'Start the complete local stack')
        def all_sources():
            collector.collect()
            result = agent('audit-samples', project_sources())
            return result['sources'] if EXPECTED <= result['sources'].keys() else None
        record('current container journal sources and validated sample timestamps',
               wait_for('all component journal sources', all_sources, timeout=120))
        record('security metrics up', wait_for('security scrapes', lambda: security_targets(), timeout=90))
        try:
            with smoke.HTTP.open('https://localhost:15601/api/data_views', timeout=10):
                raise RuntimeError('Unauthenticated Kibana API unexpectedly accessible')
        except urllib.error.HTTPError as error:
            with error:
                require(error.code in (401, 403, 302), 'Unexpected Kibana authentication response')
                record('verified TLS Kibana authentication gate', error.code)
        record('Kibana analyst data views', agent('views-check', {}))
        counters_before = alert_metrics()
        record('alert metrics before events', counters_before)

        # No additional clients should use the Service Desk IP during this check.
        time.sleep(65)
        warning_since = utc()
        request = urllib.request.Request(smoke.BASE + '/api/hello', method='OPTIONS')
        try:
            with smoke.open_http(request, timeout=10):
                raise RuntimeError('The disallowed method passed WAF')
        except urllib.error.HTTPError as error:
            with error:
                require(error.code == 405 and error.headers.get('X-WAF-Rule') == 'method', 'Unexpected WAF warning response')
                record('controlled rejected method', {'status': error.code, 'rule': 'method'})
        record('warning alert in ELK', wait_for('WAF warning indexed', lambda: alert_seen(observed(warning_since), 'waf-policy-denial'), timeout=120))

        failure_since = utc()
        require('api2' in running_services() and 'api' in running_services(), 'Both backends must be running before fault')
        backend_ids = [identity for identity, source in project_sources().items() if source in ('api', 'api2')]
        health = docker(['inspect', '--format', '{{.State.Health.Status}}', *backend_ids]).splitlines()
        require(len(backend_ids) == 2 and health == ['healthy', 'healthy'], 'Both backends must be healthy before fault')
        stopped = True
        compose('stop', '-t', '10', 'api2')
        record('controlled loss of second backend', {'service': 'api2', 'running': 'api2' in running_services()})
        require('api2' not in running_services(), 'Backend stop was not observed')
        record('failure alert in ELK', wait_for('API2 down alert indexed', lambda: alert_seen(observed(failure_since), 'api-backend-down'), timeout=120))
        compose('start', 'api2')
        record('backend recovery journal', wait_for('API2 up event indexed', lambda: observed(failure_since)['api2_recovered'], timeout=120))
        stopped = False
        def increased():
            observed_counts = alert_metrics()
            return observed_counts if all(observed_counts[name] > value for name, value in counters_before.items()) else None
        record('security alert metric increases', wait_for('both alert metrics to increase', increased, timeout=60))

        audit = agent('audit-samples', project_sources())
        require(EXPECTED <= audit['sources'].keys() and
                {'api-backend-down', 'waf-policy-denial'} <= audit['alerts'].keys(),
                'Missing current-container journal or alert samples')
        record('indexed event field and value allowlist (one sample per source and alert rule)', audit)

        identifiers = {identity: service for identity, service in project_sources().items() if service in PLATFORM}
        require(len(identifiers) == len(PLATFORM), 'Unexpected number of platform components')
        stats = docker(['stats', '--no-stream', '--format', '{{.ID}}|{{.CPUPerc}}|{{.MemUsage}}', *identifiers])
        resources = {}
        for line in stats.splitlines():
            identity, cpu, memory = line.split('|')
            names = [name for full_id, name in identifiers.items() if full_id.startswith(identity)]
            require(len(names) == 1 and cpu.endswith('%') and '/' in memory, 'Invalid resource observation')
            resources[names[0]] = {'cpu': cpu, 'memory_usage_and_limit': memory}
        require(resources.keys() == PLATFORM, 'Missing resource observations')
        record('observed ELK and adapter resources', resources)
        report['status'] = 'pass'
    except (Exception, KeyboardInterrupt) as error:
        report['status'] = 'fail'
        report['error_type'] = type(error).__name__
        raise
    finally:
        if stopped:
            try:
                compose('start', 'api2')
                record('backend restored after interrupted check', 'api2' in running_services())
            except Exception:
                record('backend restoration failed', 'api2')
        report['finished_utc'] = utc()
        save()
        print('Evidence:', path.relative_to(smoke.ROOT), flush=True)


def alert_seen(result, rule):
    alert = result['alerts'][rule]
    if not alert['count']:
        return None
    latest = alert['latest']
    expected_level = 'critical' if rule == 'api-backend-down' else 'warning'
    require(latest and latest['source'] == 'haproxy' and latest['alert_rule'] == rule and
            latest['alert_level'] == expected_level and latest.get('event_time') and latest.get('event_id'),
            'Incomplete or inconsistent alert record')
    if rule == 'api-backend-down':
        require(latest.get('server') == 'api2', 'Unexpected failed backend')
    else:
        require(latest.get('waf_rule') == 'method', 'Unexpected WAF warning')
    return {'alert_rule': rule, 'observed_count': alert['count'], 'latest': latest}


def security_targets():
    values = {row['metric']['instance']: float(row['value'][1]) for row in prom_query('up{job="security"}')}
    return values if PLATFORM <= values.keys() and all(values[name] == 1 for name in PLATFORM) else None


def alert_metrics():
    result = {}
    for metric in ('desk_security_failure_alerts', 'desk_security_waf_warnings'):
        rows = prom_query(metric)
        require(len(rows) == 1, 'Missing ELK alert metric ' + metric)
        result[metric] = float(rows[0]['value'][1])
    return result


if __name__ == '__main__':
    main()
