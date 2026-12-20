#!/usr/bin/env python3
"""Bounded acceptance check of the WAF on this project's local HTTPS ingress."""
import argparse
import http.client
import json
import math
import os
import statistics
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone

import smoke
from reliability import require, running_services, verify_project_directory

BASE = 'https://localhost:8080'
BACKENDS = {'api', 'api2'}
WAF_STATUS = {'rate-limit': 429, 'method': 405, 'content-type': 415}
QUIET_SECONDS = 65
TIMEOUT_SECONDS = 4
RETRY_AFTER_SECONDS = 61


def now():
    return datetime.now(timezone.utc).isoformat()


def classify(status, rule, backend):
    if rule:
        if rule in WAF_STATUS and WAF_STATUS[rule] == status and backend is None:
            return 'waf_block'
        return 'unexpected_response'
    if status is None:
        return 'transport_error'
    if 200 <= status < 300:
        return 'success'
    if backend in BACKENDS:
        return 'application_http_error'
    return 'gateway_http_error'


def send(path='/api/hello', method='GET', body=None, content_type=None):
    # No configurable or redirected destination, credentials, or parallel work.
    headers = {'Content-Type': content_type} if content_type else {}
    request = urllib.request.Request(BASE + path, data=body, method=method, headers=headers)
    sample = {'utc': now(), 'method': method, 'path': path, 'status': None,
              'waf_rule': None, 'backend': None, 'retry_after': None, 'hello_valid': False}
    began = time.monotonic()
    try:
        try:
            response = smoke.HTTP.open(request, timeout=TIMEOUT_SECONDS)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            sample.update(status=response.status, waf_rule=response.headers.get('X-WAF-Rule'),
                          backend=response.headers.get('X-Backend-Instance'),
                          retry_after=response.headers.get('Retry-After'))
            raw = response.read(16384)
            if path == '/api/hello' and response.status == 200:
                try:
                    sample['hello_valid'] = json.loads(raw) == {'message': 'Hello, World!'}
                except (ValueError, UnicodeError):
                    pass
            sample['category'] = classify(sample['status'], sample['waf_rule'], sample['backend'])
    except (OSError, http.client.HTTPException) as error:
        sample['category'] = 'transport_error'
        sample['error_type'] = type(error).__name__
    sample['latency_ms'] = round((time.monotonic() - began) * 1000, 3)
    return sample


def latency_summary(samples):
    values = sorted(item['latency_ms'] for item in samples)
    if not values:
        return None
    return {'min': values[0], 'mean': round(statistics.mean(values), 3),
            'p50': values[math.ceil(0.50 * len(values)) - 1],
            'p95': values[math.ceil(0.95 * len(values)) - 1], 'max': values[-1]}


def summarize(samples, duration):
    categories = Counter(s['category'] for s in samples)
    successful = [s for s in samples if s['category'] == 'success']
    blocked = [s for s in samples if s['category'] == 'waf_block']
    errors = [s for s in samples if s['category'] not in ('success', 'waf_block')]
    total = len(samples)
    return {'requests': total, 'duration_seconds': round(duration, 3),
            'offered_rps': round(total / duration, 4) if duration else None,
            'successful_rps': round(len(successful) / duration, 4) if duration else None,
            'categories': dict(categories),
            'waf_block_percent': round(100 * len(blocked) / total, 2) if total else None,
            'error_percent': round(100 * len(errors) / total, 2) if total else None,
            'application_http_errors': categories['application_http_error'],
            'gateway_or_transport_errors': categories['gateway_http_error'] + categories['transport_error'],
            'latency_ms': {'success': latency_summary(successful), 'waf_block': latency_summary(blocked),
                           'error': latency_summary(errors)},
            'backend_successes': dict(Counter(s['backend'] for s in successful if s['backend'] in BACKENDS))}


def expect(sample, status, rule=None, backend=False):
    require(sample['category'] != 'transport_error', 'Incomplete HTTP exchange')
    require(sample['status'] == status and sample['waf_rule'] == rule,
            f"Unexpected response: {sample['method']} {sample['path']} status={sample['status']} rule={sample['waf_rule']}")
    if rule:
        require(sample['category'] == 'waf_block' and sample['backend'] is None,
                'WAF block must originate at the gateway')
    if backend:
        require(sample['backend'] in BACKENDS, 'Expected response from a known API instance')
    if status == 200 and sample['path'] == '/api/hello':
        require(sample['hello_valid'], 'Incorrect hello-world response')
    if rule == 'rate-limit':
        require(sample['retry_after'] == str(RETRY_AFTER_SECONDS),
                f'Missing Retry-After: {RETRY_AFTER_SECONDS}')


def run_phase(name, paths, interval, max_duration, save):
    samples = []
    started = time.monotonic()
    next_start = started
    phase = {'name': name, 'planned_requests': len(paths), 'min_start_interval_seconds': interval,
             'parallelism': 1, 'max_schedule_seconds': max_duration, 'samples': samples}
    save(phase)
    try:
        for path in paths:
            delay = next_start - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            dispatch = time.monotonic()
            require(dispatch - started + TIMEOUT_SECONDS <= max_duration,
                    'Scheduled phase deadline reached')
            next_start = dispatch + interval
            sample = send(path)
            sample['start_offset_seconds'] = round(dispatch - started, 3)
            samples.append(sample)
            save(phase)
            print(name, len(samples), sample['status'], sample['category'], sample['backend'], flush=True)
    finally:
        phase['summary'] = summarize(samples, time.monotonic() - started)
        save(phase)
    return phase


def quiet():
    print(f'Wait {QUIET_SECONDS}s without requests from this IP.', flush=True)
    time.sleep(QUIET_SECONDS)


def run_minute_boundary(save):
    """Check a staggered window without relying on aligned minute counters."""
    started = time.monotonic()
    samples = []
    phase = {'name': 'minute_boundary', 'planned_requests': 13, 'parallelism': 1,
             'max_schedule_seconds': 85, 'samples': samples}
    save(phase)

    def probe(label, status, earliest, latest=None):
        delay = earliest - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        dispatch = time.monotonic()
        require(dispatch - started + TIMEOUT_SECONDS <= phase['max_schedule_seconds'],
                'Minute boundary phase deadline reached')
        if latest is not None:
            require(dispatch < latest, f'{label}: scheduled boundary already passed')
        sample = send()
        completed = time.monotonic()
        sample.update(check=label, start_offset_seconds=round(dispatch - started, 3),
                      completed_offset_seconds=round(completed - started, 3), expected_status=status)
        samples.append(sample)
        save(phase)
        if latest is not None:
            require(completed < latest, f'{label}: response arrived too late to verify the boundary')
        expect(sample, status, 'rate-limit' if status == 429 else None, backend=status == 200)
        print('minute_boundary', label, sample['status'], flush=True)
        return dispatch, completed

    try:
        first_start, first_done = probe('first lease', 200, started)
        # Leave a gap between the first and the other nine admissions, so it is
        # possible to observe release of exactly one slot at the minute boundary.
        second_start, _ = probe('second lease', 200, first_done + 10, first_start + 57)
        previous = second_start
        for index in range(3, 11):
            previous, _ = probe(f'lease {index}', 200, previous + 1, first_start + 57)

        probe('before first minute expires', 429, first_start + 57, first_start + 60)
        _, renewed_done = probe('first lease expired', 200, first_done + 63, second_start + 60)
        probe('only one expired slot was released', 429, renewed_done + 1, second_start + 60)
    finally:
        phase['summary'] = summarize(samples, time.monotonic() - started)
        save(phase)
    return phase


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    directory = smoke.ROOT / 'evidence/t06'
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f'waf-{run_id}.json'
    report = {'started_utc': now(), 'status': 'running', 'target': BASE, 'phases': [], 'rule_checks': []}

    def save():
        temporary = path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(temporary, path)

    def save_phase(phase):
        if not any(item is phase for item in report['phases']):
            report['phases'].append(phase)
        save()

    def check(label, status, rule=None, backend=False, **request):
        sample = send(**request)
        report['rule_checks'].append({'check': label, 'expected_status': status, 'expected_rule': rule,
                                     'observation': sample})
        save()
        expect(sample, status, rule, backend)
        print(label, sample['status'], sample['category'], flush=True)
        time.sleep(1)

    save()
    try:
        verify_project_directory()
        require({'haproxy', *BACKENDS} <= running_services(), 'Start this project before testing')
        quiet()
        steady = run_phase('within_quota', ['/api/hello'] * 8, 7, 65, save_phase)
        for sample in steady['samples']:
            expect(sample, 200, backend=True)
        require(set(steady['summary']['backend_successes']) == BACKENDS, 'Both APIs must serve requests')

        quiet()
        burst = run_phase('above_quota', ['/api/hello'] * 10 + ['/', '/api/hello'], 2, 45, save_phase)
        for sample in burst['samples'][:10]:
            expect(sample, 200, backend=True)
        for sample in burst['samples'][10:]:
            expect(sample, 429, 'rate-limit')
        require(set(burst['summary']['backend_successes']) == BACKENDS, 'Both APIs must serve requests')

        quiet()
        check('quota restored after idle interval', 200, backend=True)
        check('allowed GET method', 200, backend=True)
        check('disallowed OPTIONS method', 405, 'method', method='OPTIONS')
        # Empty JSON intentionally fails application validation without credentials or state changes.
        login = {'path': '/api/auth/login', 'method': 'POST', 'body': b'{}'}
        check('JSON reaches application validation', 422, backend=True, content_type='application/json', **login)
        check('JSON with charset reaches application validation', 422, backend=True,
              content_type='application/json; charset=utf-8', **login)
        check('non-JSON write rejected at WAF', 415, 'content-type', content_type='text/plain', **login)
        check('missing Content-Type rejected at WAF', 415, 'content-type', path='/api/auth/login', method='POST')
        check('bodyless logout reaches application authentication', 401, backend=True,
              path='/api/auth/logout', method='POST')
        quiet()
        run_minute_boundary(save_phase)
        report['status'] = 'pass'
    except (Exception, KeyboardInterrupt) as error:
        report['status'] = 'fail'
        report['error'] = str(error) or type(error).__name__
        raise
    finally:
        report['finished_utc'] = now()
        save()
        print('Evidence:', path.relative_to(smoke.ROOT), flush=True)

    print('PASS: WAF rules, controlled load and backend distribution')


if __name__ == '__main__':
    main()
