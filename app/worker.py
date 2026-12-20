import asyncio
import json
import logging
import time

from nats.js.api import ConsumerConfig, AckPolicy
from nats.errors import TimeoutError as NatsTimeoutError
from common import db, broker, STREAM, SUBJECT, CONSUMER
from metrics import WORKER_EVENTS, WORKER_ACKS, WORKER_DURATION, RETRIES, start_metrics

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("desk-worker")


def consume(event):
    with db() as conn:
        inserted = conn.execute("INSERT INTO processed_events(event_id) VALUES (%s) ON CONFLICT DO NOTHING RETURNING event_id",
                                (event["event_id"],)).fetchone()
        if inserted:
            conn.execute("INSERT INTO notifications(event_id,ticket_id,message) VALUES (%s,%s,%s)",
                         (event["event_id"], event["ticket_id"], "Заявка принята в обработку: " + event["title"]))
    # Both writes commit before the broker ACK. A repeated delivery is harmless.
    WORKER_EVENTS.labels('processed' if inserted else 'duplicate').inc()


async def main():
    log.info("worker_started")
    while True:
        nc = None
        try:
            nc = await broker()
            js = nc.jetstream(timeout=4)
            await js.stream_info(STREAM)
            sub = await js.pull_subscribe(SUBJECT, durable=CONSUMER, stream=STREAM,
                config=ConsumerConfig(durable_name=CONSUMER, ack_policy=AckPolicy.EXPLICIT,
                                      ack_wait=30, max_ack_pending=20))
            while True:
                try:
                    messages = await sub.fetch(1, timeout=2)
                except (asyncio.TimeoutError, NatsTimeoutError):
                    continue
                for msg in messages:
                    started = time.monotonic()
                    event = json.loads(msg.data)
                    await asyncio.to_thread(consume, event)
                    await msg.ack_sync(timeout=3)
                    WORKER_ACKS.inc()
                    WORKER_DURATION.observe(time.monotonic() - started)
                    log.info("processed event=%s ticket=%s", event["event_id"], event["ticket_id"])
        except Exception as exc:
            RETRIES.labels('worker').inc()
            log.warning("worker retry type=%s", type(exc).__name__)
            await asyncio.sleep(2)
        finally:
            if nc:
                await nc.close()


if __name__ == "__main__":
    server, _ = start_metrics()
    try:
        asyncio.run(main())
    finally:
        server.shutdown()
        server.server_close()
