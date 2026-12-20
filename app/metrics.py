"""Process-local, bounded-cardinality application metrics."""
import os

from prometheus_client import Counter, Histogram, start_http_server

HTTP_REQUESTS = Counter('desk_http_requests', 'Completed HTTP requests', ['method', 'route', 'status'])
HTTP_DURATION = Histogram('desk_http_request_duration_seconds', 'HTTP request duration', ['method', 'route'])
CACHE_READS = Counter('desk_cache_reads', 'Ticket list cache results', ['result'])
TICKET_MUTATIONS = Counter('desk_ticket_mutations', 'Committed ticket changes', ['operation'])
PUBLISHED = Counter('desk_outbox_published', 'Committed outbox publication confirmations')
RETRIES = Counter('desk_background_retries', 'Background processing retries', ['component'])
WORKER_EVENTS = Counter('desk_worker_events', 'Committed event processing attempts', ['result'])
WORKER_ACKS = Counter('desk_worker_acks', 'Confirmed consumer acknowledgements')
WORKER_DURATION = Histogram('desk_worker_processing_seconds', 'Time from delivery to confirmed ACK')

for result in ('hit', 'miss', 'bypass'):
    CACHE_READS.labels(result)
for operation in ('create', 'update', 'delete'):
    TICKET_MUTATIONS.labels(operation)
for component in ('publisher', 'worker'):
    RETRIES.labels(component)
for result in ('processed', 'duplicate'):
    WORKER_EVENTS.labels(result)


def start_metrics():
    # Bind only to the monitoring interface shared with the firewall container.
    return start_http_server(9100, addr=os.getenv('METRICS_ADDR', '127.0.0.1'))
