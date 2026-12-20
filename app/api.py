import asyncio
import contextlib
import json
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager

import psycopg
import redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Literal

from common import db, async_db, db_host, broker, json_safe, STREAM, SUBJECT, CONSUMER
from auth import require, router as auth_router
from metrics import (HTTP_REQUESTS, HTTP_DURATION, CACHE_READS, TICKET_MUTATIONS,
                     PUBLISHED, RETRIES, start_metrics)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("desk-api")
cache = redis.Redis(host=os.getenv("REDIS_HOST", "redis"), port=int(os.getenv("REDIS_PORT", "6379")),
                    password=os.environ["REDIS_PASSWORD"], decode_responses=True,
                    socket_connect_timeout=2, socket_timeout=2, retry=Retry(NoBackoff(), 0))


async def publish_next(js):
    # Keep the row locked until JetStream confirms publication. Other API
    # instances can publish different rows without waiting for this one.
    async with await async_db() as conn:
        cursor = await conn.execute("""
            SELECT id, payload FROM outbox WHERE published_at IS NULL
            ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
        """)
        event = await cursor.fetchone()
        if event is None:
            return False
        await js.publish(SUBJECT, json.dumps(event["payload"]).encode(), timeout=4,
                         headers={"Nats-Msg-Id": str(event["id"])})
        await conn.execute("UPDATE outbox SET published_at=clock_timestamp() WHERE id=%s", (event["id"],))
    PUBLISHED.inc()
    log.info("published event=%s", event["id"])
    return True


async def publisher():
    # Ticket creation commits before publication. A crash before marking the
    # outbox row may resend an event; the consumer deduplicates it by event ID.
    from nats.js.api import StreamConfig, StorageType
    from nats.js.errors import NotFoundError
    while True:
        nc = None
        try:
            nc = await broker()
            js = nc.jetstream(timeout=4)
            try:
                await js.stream_info(STREAM)
            except NotFoundError:
                await js.add_stream(config=StreamConfig(name=STREAM, subjects=[SUBJECT],
                    storage=StorageType.FILE, num_replicas=int(os.getenv("NATS_REPLICAS", "3")),
                    max_age=86400))
            while True:
                if not await publish_next(js):
                    await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            RETRIES.labels('publisher').inc()
            log.warning("outbox retry type=%s", type(exc).__name__)
            await asyncio.sleep(2)
        finally:
            if nc is not None:
                await nc.close()


@asynccontextmanager
async def lifespan(app):
    metrics_server, _ = start_metrics()
    task = asyncio.create_task(publisher())
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        metrics_server.shutdown()
        metrics_server.server_close()


app = FastAPI(title="Service Desk API", version="1.0", lifespan=lifespan)
app.include_router(auth_router)


@app.middleware("http")
async def no_store(request, call_next):
    started = time.monotonic()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Backend-Instance"] = os.getenv("SERVICE_NAME", "api")
        cache_result = response.headers.get('X-Cache', '').lower()
        if cache_result in ('hit', 'miss', 'bypass'):
            CACHE_READS.labels(cache_result).inc()
        return response
    finally:
        route = getattr(request.scope.get('route'), 'path', 'unmatched')
        method = request.method if request.method in ('GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH') else 'OTHER'
        HTTP_REQUESTS.labels(method, route, str(status)).inc()
        HTTP_DURATION.labels(method, route).observe(time.monotonic() - started)


@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    # Validation errors otherwise echo request inputs, including passwords.
    errors = [{key: error[key] for key in ("loc", "msg", "type")} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(psycopg.Error)
async def database_error(request, exc):
    log.warning("database unavailable type=%s sqlstate=%s", type(exc).__name__, getattr(exc, "sqlstate", None))
    return JSONResponse(status_code=503, content={"detail": "Database unavailable"})


class TicketInput(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    status: Literal["open", "closed"] = "open"


@app.get("/api/hello")
def hello():
    return {"message": "Hello, World!"}


@app.get("/api/live")
def live():
    return {"status": "alive"}


@app.get("/api/ready")
def ready():
    with db() as conn:
        state = conn.execute("""
            SELECT pg_is_in_recovery() OR current_setting('transaction_read_only') = 'on' AS read_only,
                   to_regclass('public.desk_users') IS NOT NULL AND
                   to_regclass('public.desk_sessions') IS NOT NULL AS auth_ready
            FROM ticket_cache_state WHERE singleton
        """).fetchone()
    if state is None or state["read_only"] or not state["auth_ready"]:
        raise HTTPException(503, "Writable database not ready")
    return {"status": "ready"}


@app.get("/api/tickets", dependencies=[Depends(require("tickets:read"))])
def tickets(response: Response):
    # Read the generation and any uncached rows from the same DB snapshot.
    # The generation changes transactionally with every ticket mutation.
    # Old cache keys can expire naturally, even if a concurrent reader fills
    # one after a write or Redis is unavailable during the write.
    with db() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        state = conn.execute("SELECT generation FROM ticket_cache_state WHERE singleton").fetchone()
        if state is None:
            raise HTTPException(503, "Ticket cache state not initialized")
        cache_key = "tickets:list:" + str(state["generation"])
        try:
            cached = cache.get(cache_key)
            if cached is not None:
                rows = json.loads(cached)
                if isinstance(rows, list):
                    response.headers["X-Cache"] = "HIT"
                    return rows
        except redis.RedisError:
            cache_key = None
        except ValueError:
            log.warning("Invalid cached ticket list")
        rows = json_safe(conn.execute("SELECT id,title,status,created_at FROM tickets ORDER BY id DESC").fetchall())
    response.headers["X-Cache"] = "BYPASS"
    if cache_key is None:
        return rows
    try:
        cache.setex(cache_key, 30, json.dumps(rows))
        response.headers["X-Cache"] = "MISS"
    except redis.RedisError:
        pass
    return rows


@app.post("/api/tickets", status_code=201, dependencies=[Depends(require("tickets:create"))])
def create_ticket(body: TicketInput):
    title = body.title.strip()
    if not title:
        raise HTTPException(422, "Title must contain text")
    event_id = str(uuid.uuid4())
    with db() as conn:
        row = conn.execute("INSERT INTO tickets(title,status) VALUES (%s,%s) RETURNING id,title,status,created_at",
                           (title, body.status)).fetchone()
        payload = {"event_id": event_id, "ticket_id": row["id"], "title": title}
        conn.execute("INSERT INTO outbox(id,payload) VALUES (%s,%s::jsonb)", (event_id, json.dumps(payload)))
    TICKET_MUTATIONS.labels('create').inc()
    return json_safe(row)


@app.put("/api/tickets/{ticket_id}", dependencies=[Depends(require("tickets:update"))])
def update_ticket(ticket_id: int, body: TicketInput):
    title = body.title.strip()
    if not title:
        raise HTTPException(422, "Title must contain text")
    with db() as conn:
        row = conn.execute("UPDATE tickets SET title=%s,status=%s WHERE id=%s RETURNING id,title,status,created_at",
                           (title,body.status,ticket_id)).fetchone()
        if row is None:
            raise HTTPException(404, "Ticket not found")
    TICKET_MUTATIONS.labels('update').inc()
    return json_safe(row)


@app.delete("/api/tickets/{ticket_id}", status_code=204, dependencies=[Depends(require("tickets:delete"))])
def delete_ticket(ticket_id: int):
    with db() as conn:
        row = conn.execute("DELETE FROM tickets WHERE id=%s RETURNING id", (ticket_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Ticket not found")
    TICKET_MUTATIONS.labels('delete').inc()
    return Response(status_code=204)


@app.get("/api/notifications", dependencies=[Depends(require("notifications:read"))])
def notifications():
    with db() as conn:
        return json_safe(conn.execute("SELECT id,event_id,ticket_id,message,created_at FROM notifications ORDER BY id DESC LIMIT 30").fetchall())


@app.get("/api/diagnostics", dependencies=[Depends(require("diagnostics:read"))])
async def diagnostics():
    result = {"database": {"host": db_host()}, "cache": {}, "broker": {}}
    try:
        def inspect_db():
            with db() as conn:
                meta = conn.execute("SELECT pg_is_in_recovery() AS standby, inet_server_addr()::text AS address").fetchone()
                counts = conn.execute("SELECT (SELECT count(*) FROM tickets) AS tickets, (SELECT count(*) FROM outbox WHERE published_at IS NULL) AS pending_events, (SELECT count(*) FROM notifications) AS notifications").fetchone()
                return {**meta, **counts, "status": "ok"}
        result["database"].update(await asyncio.to_thread(inspect_db))
    except Exception:
        result["database"]["status"] = "unavailable"
    try:
        await asyncio.to_thread(cache.ping)
        result["cache"] = {"status": "ok", "ttl_seconds": 30}
    except redis.RedisError:
        result["cache"] = {"status": "unavailable"}
    nc = None
    try:
        nc = await broker()
        js = nc.jetstream(timeout=3)
        info = await js.stream_info(STREAM)
        result["broker"] = {"status": "ok", "stream": STREAM,
            "replicas": info.config.num_replicas,
            "leader": info.cluster.leader if info.cluster else "standalone",
            "messages": info.state.messages,
            "last_sequence": info.state.last_seq,
            "replica_nodes": [{"name": r.name, "current": r.current, "offline": r.offline}
                              for r in (info.cluster.replicas or [])] if info.cluster else []}
        try:
            consumer = await js.consumer_info(STREAM, CONSUMER)
            result["broker"]["consumer"] = {"status": "ok", "name": consumer.name,
                "pending": consumer.num_pending, "ack_pending": consumer.num_ack_pending,
                "ack_floor": consumer.ack_floor.stream_seq,
                "leader": consumer.cluster.leader if consumer.cluster else "standalone",
                "replica_nodes": [{"name": r.name, "current": r.current, "offline": r.offline}
                                  for r in (consumer.cluster.replicas or [])] if consumer.cluster else []}
        except Exception:
            result["broker"]["consumer"] = {"status": "unavailable", "name": CONSUMER}
    except Exception:
        result["broker"] = {"status": "unavailable"}
    finally:
        if nc:
            await nc.close()
    return result
