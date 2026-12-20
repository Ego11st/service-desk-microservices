"""Allowlisted journal normalization. Never persist free-form log messages."""
import hashlib
import ipaddress
import json
import re
from datetime import datetime

SOURCES = frozenset({
    'haproxy', 'frontend', 'api', 'api2', 'worker', 'db', 'db-standby', 'redis',
    'nats1', 'nats2', 'nats3', 'firewall-api', 'firewall-api2', 'firewall-worker',
    'metrics-collector', 'prometheus', 'grafana', 'elasticsearch', 'logstash', 'kibana',
    'security-agent', 'security-init', 'security-ui-init', 'network-check',
})
EVENTS = {
    'journal': 'info', 'journal_warning': 'warning', 'journal_error': 'error',
    'http_request': 'info', 'http_error': 'warning', 'waf_block': 'warning',
    'api_backend_down': 'critical', 'api_backend_up': 'info',
    'login_failed': 'warning', 'login_succeeded': 'info', 'access_denied': 'warning',
    'user_created': 'info', 'user_updated': 'info', 'database_unavailable': 'error',
    'outbox_retry': 'warning', 'worker_retry': 'warning', 'event_published': 'info',
    'event_processed': 'info', 'firewall_active': 'info', 'scrape_unavailable': 'warning',
    'service_started': 'info',
}
WAF_STATUS = {'rate-limit': 429, 'method': 405, 'content-type': 415}
TIMESTAMP = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$')
HEX_ID = re.compile(r'^[a-f0-9]{64}$')
HTTP = re.compile(r'^desk_http src=(\S+) frontend=(\S+) backend=(\S+) server=(\S+) status=(\d{3}) waf=(\S+)$')
BACKENDS = {'api_pool', 'web', 'grafana_ui', 'kibana_ui', 'https_in', 'prometheus_metrics', 'other'}
SERVERS = {'api', 'api2', 'frontend', 'grafana', 'kibana', 'none', 'other'}
REQUIRED = {'event_id', 'event_time', 'source', 'container_id', 'event_type', 'severity'}
OPTIONAL = {'http_status', 'waf_rule', 'backend', 'server', 'client_ip'}


def generic_type(message):
    try:
        value = json.loads(message)
    except (ValueError, TypeError):
        value = None
    if isinstance(value, dict):
        level = value.get('log.level', value.get('level', ''))
        if isinstance(level, str):
            if level.lower() in ('error', 'fatal', 'critical', 'panic'):
                return 'journal_error'
            if level.lower() in ('warn', 'warning'):
                return 'journal_warning'
    if re.search(r'\b(ERROR|FATAL|PANIC|CRITICAL)\b', message):
        return 'journal_error'
    if re.search(r'\b(WARNING|WARN)\b', message):
        return 'journal_warning'
    return 'journal'


def classify(source, message):
    if source == 'haproxy':
        match = HTTP.fullmatch(message.strip())
        if match:
            address, frontend, backend, server, status, rule = match.groups()
            status = int(status)
            if not 100 <= status <= 599:
                return 'journal_warning', {}
            details = {'http_status': status, 'backend': backend if backend in BACKENDS else 'other',
                       'server': 'none' if server == '<NOSRV>' else server if server in SERVERS else 'other'}
            try:
                details['client_ip'] = str(ipaddress.IPv4Address(address))
            except ValueError:
                pass
            if frontend.rstrip('~') == 'https_in' and server == '<NOSRV>' and WAF_STATUS.get(rule) == status:
                details['waf_rule'] = rule
                return 'waf_block', details
            return ('http_error' if status >= 400 else 'http_request'), details
        match = re.match(r'^(?:\[(?:WARNING|NOTICE|ALERT)\]\s+\(\d+\)\s*:\s*)?Server api_pool/(api2?) is (DOWN|UP)\b', message.strip())
        if match:
            return ('api_backend_down' if match[2] == 'DOWN' else 'api_backend_up'), {'backend': 'api_pool', 'server': match[1]}
    if source == 'frontend':
        match = re.fullmatch(r'desk_web status=(\d{3})', message.strip())
        if match:
            status = int(match[1])
            if not 100 <= status <= 599:
                return 'journal_warning', {}
            return ('http_error' if status >= 400 else 'http_request'), {'http_status': status}
    if source in ('api', 'api2', 'worker'):
        for marker, event in (('login_failed', 'login_failed'), ('login_succeeded', 'login_succeeded'),
                              ('access_denied', 'access_denied'), ('user_created', 'user_created'),
                              ('user_updated', 'user_updated'), ('database unavailable', 'database_unavailable'),
                              ('outbox retry', 'outbox_retry'), ('worker retry', 'worker_retry'),
                              ('published event=', 'event_published'), ('processed event=', 'event_processed'),
                              ('worker_started', 'service_started')):
            if re.search(r'\b(?:INFO|WARNING|ERROR) ' + re.escape(marker), message):
                return event, {}
    if source.startswith('firewall-') and message.startswith('Firewall active for '):
        return 'firewall_active', {}
    if source == 'metrics-collector' and 'Scrape unavailable target=' in message:
        return 'scrape_unavailable', {}
    if message.strip() in ('security_agent_started', 'security_init_complete', 'security_views_complete'):
        return 'service_started', {}
    return generic_type(message), {}


def normalize(source, container, timestamp, ordinal, message):
    if source not in SOURCES or not HEX_ID.fullmatch(container) or not TIMESTAMP.fullmatch(timestamp):
        raise ValueError('Invalid source metadata')
    event_type, details = classify(source, message)
    identity = hashlib.sha256(f'{container}/{timestamp}/{ordinal}'.encode('ascii')).hexdigest()
    event = {'event_id': identity, 'event_time': timestamp, 'source': source, 'container_id': container,
             'event_type': event_type, 'severity': EVENTS[event_type], **details}
    validate(event)
    return event


def validate(event):
    if not isinstance(event, dict) or not REQUIRED <= event.keys() or event.keys() - REQUIRED - OPTIONAL:
        raise ValueError('Invalid event fields')
    if event['source'] not in SOURCES or event['event_type'] not in EVENTS:
        raise ValueError('Unknown event type or source')
    if event['severity'] != EVENTS[event['event_type']]:
        raise ValueError('Invalid severity')
    if not HEX_ID.fullmatch(event['event_id']) or not HEX_ID.fullmatch(event['container_id']) or not TIMESTAMP.fullmatch(event['event_time']):
        raise ValueError('Invalid event identity or time')
    # Docker emits nanoseconds; Python 3.10 only accepts shorter fractional
    # seconds. Validate the calendar fields and retain the original precision.
    datetime.fromisoformat(event['event_time'][:19])
    if 'http_status' in event and (type(event['http_status']) is not int or not 100 <= event['http_status'] <= 599):
        raise ValueError('Invalid HTTP status')
    if 'waf_rule' in event and (event['event_type'] != 'waf_block' or WAF_STATUS.get(event['waf_rule']) != event.get('http_status')):
        raise ValueError('Invalid WAF marker')
    if event['event_type'] == 'waf_block' and (event['source'] != 'haproxy' or 'waf_rule' not in event or event.get('server') != 'none'):
        raise ValueError('Invalid WAF origin')
    if event['event_type'] in ('api_backend_down', 'api_backend_up') and (event['source'] != 'haproxy' or event.get('backend') != 'api_pool' or event.get('server') not in ('api', 'api2')):
        raise ValueError('Invalid backend event origin')
    if ('backend' in event and event['backend'] not in BACKENDS) or ('server' in event and event['server'] not in SERVERS):
        raise ValueError('Invalid backend metadata')
    if 'client_ip' in event:
        if not isinstance(event['client_ip'], str):
            raise ValueError('Invalid source IP')
        ipaddress.IPv4Address(event['client_ip'])
