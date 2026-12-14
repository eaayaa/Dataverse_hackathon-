"""API HK 2026 — Chronique de confiance (équipe keycare)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import multiprocessing
import os
import re
import time
import uuid
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import urllib3
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg_pool import AsyncConnectionPool

from . import audit, hklib, ingest_worker
from .crypto_privacy import (
    SubjectKeyManager,
    cached_pseudonym,
    decrypt_personal_payload,
)
from .storage import (
    BUCKET,
    NODES,
    IntegrityVerifier,
    ReplicationManager,
    _get_bytes,
)
from .validation import KeyCache, SlidingWindowPoW, validate_batch_ordered

MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"
    ))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


# --- Métriques Prometheus (noms exacts imposés par le contrat) ----------------

class metrics:  # noqa: N801
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds",
        "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5),
    )
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge(
        "hk_integrity_last_verification_timestamp",
        "Horodatage Unix de la dernière vérification",
    )
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # Tableau de bord
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds",
        "Durée des requêtes HTTP par route",
        ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
    )
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")

    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds",
        "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0),
    )
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    metrics.pow_window_events.set(0)
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for act in ("search", "decrypt", "erase", "verify", "restore"):
        for res in ("success", "failed", "denied"):
            metrics.audit_entries.labels(action=act, result=res)
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="202")
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="429")
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="403")
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="409")
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="422")


class RejectionWriter:
    """Enregistre les rejets en base : synchrone sous faible charge, regroupé en rafale DDoS."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool
        self._queue: asyncio.Queue[tuple[str | None, str, str, int, asyncio.Future[None] | None]] = asyncio.Queue(maxsize=16384)
        self._task: asyncio.Task[Any] | None = None
        self._stopped = False

    def start(self) -> None:
        self._stopped = False
        self._task = asyncio.create_task(self._worker())

    async def stop(self) -> None:
        self._stopped = True
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def record(self, batch_id: str | None, sender_pseudo: str, cause: str, http_code: int) -> None:
        # Sous rafale PoW, écriture asynchrone regroupée pour préserver le temps de réponse.
        await_flush = self._queue.qsize() < 12 and cause != "pow"
        fut: asyncio.Future[None] | None = asyncio.get_running_loop().create_future() if await_flush else None
        try:
            self._queue.put_nowait((batch_id, sender_pseudo, cause, http_code, fut))
        except asyncio.QueueFull:
            return
        if fut is not None:
            try:
                await asyncio.wait_for(fut, timeout=1.0)
            except asyncio.TimeoutError:
                pass

    async def _worker(self) -> None:
        while not self._stopped:
            first = await self._queue.get()
            batch = [first]
            while len(batch) < 100:
                try:
                    batch.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            rows = [(bid, sp, cause, code) for bid, sp, cause, code, _ in batch]
            try:
                async with self._pool.connection() as conn:
                    async with conn.cursor() as cur:
                        await cur.executemany(
                            "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
                            rows,
                        )
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass
            finally:
                for _, _, _, _, fut in batch:
                    self._queue.task_done()
                    if fut is not None and not fut.done():
                        fut.set_result(None)


def _reject_nan(constant: str) -> Any:
    raise ValueError(f"constante JSON interdite: {constant}")


def _copy_escape(val: str) -> str:
    if "\x00" in val:
        val = val.replace("\x00", "")
    if "\\" in val:
        val = val.replace("\\", "\\\\")
    if "\n" in val:
        val = val.replace("\n", "\\n")
    if "\r" in val:
        val = val.replace("\r", "\\r")
    if "\t" in val:
        val = val.replace("\t", "\\t")
    return val


class EventsBatchWriter:
    """Regroupe les lots acceptés pour exécuter des COPY massifs dans TimescaleDB."""

    _COPY_SQL = (
        "COPY events (log_id, batch_id, event_ts, source_type, source_node, "
        "src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, "
        "action, status, event_type, content_masked, leaf_index, leaf_hash) "
        "FROM STDIN"
    )

    def __init__(self, pool: AsyncConnectionPool, workers: int = 2) -> None:
        self._pool = pool
        self._workers_count = workers
        self._queue: asyncio.Queue[tuple[int, bytes]] = asyncio.Queue(maxsize=4096)
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopped = False
        self._in_flight_flushes = 0
        self._drained = asyncio.Event()
        self._drained.set()

    def start(self) -> None:
        self._stopped = False
        self._tasks = [asyncio.create_task(self._worker()) for _ in range(self._workers_count)]

    async def stop(self) -> None:
        self._stopped = True
        await self.wait_drained(timeout=5.0)
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    def enqueue(self, row_count: int, tsv_bytes: bytes) -> None:
        self._drained.clear()
        try:
            self._queue.put_nowait((row_count, tsv_bytes))
        except asyncio.QueueFull:
            asyncio.create_task(self._queue.put((row_count, tsv_bytes)))

    async def wait_drained(self, timeout: float = 5.0) -> None:
        if self._queue.empty() and self._in_flight_flushes == 0:
            return
        try:
            await asyncio.wait_for(self._drained.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            pass

    async def _flush_chunks(self, chunks: list[bytes]) -> None:
        payload = b"".join(chunks)
        if not payload:
            return
        async with self._pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    async with cur.copy(self._COPY_SQL) as copy:
                        await copy.write(payload)

    async def _worker(self) -> None:
        while not self._stopped or not self._queue.empty():
            try:
                first_rows, first_bytes = await asyncio.wait_for(self._queue.get(), timeout=0.1)
            except asyncio.TimeoutError:
                continue
            self._in_flight_flushes += 1
            chunks = [first_bytes]
            total_rows = first_rows
            popped = 1
            try:
                deadline = time.monotonic() + 0.025
                while total_rows < 8000:
                    try:
                        rc, tb = self._queue.get_nowait()
                        chunks.append(tb)
                        total_rows += rc
                        popped += 1
                    except asyncio.QueueEmpty:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            break
                        try:
                            rc, tb = await asyncio.wait_for(self._queue.get(), timeout=rem)
                            chunks.append(tb)
                            total_rows += rc
                            popped += 1
                        except asyncio.TimeoutError:
                            break
                await self._flush_chunks(chunks)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass
            finally:
                for _ in range(popped):
                    self._queue.task_done()
                self._in_flight_flushes -= 1
                if self._queue.empty() and self._in_flight_flushes == 0:
                    self._drained.set()


class CustodyGroupWriter:
    """Sérialise et regroupe les insertions custody pour tenir < 50 ms sous forte concurrence."""

    def __init__(self, app: FastAPI, events_writer: EventsBatchWriter) -> None:
        self._app = app
        self._events_writer = events_writer
        self._queue: asyncio.Queue[tuple[dict[str, Any], bytes, int, asyncio.Future[str]]] = asyncio.Queue(maxsize=4096)
        self._in_flight: set[str] = set()
        self._task: asyncio.Task[Any] | None = None
        self._stopped = False

    def start(self) -> None:
        self._stopped = False
        self._task = asyncio.create_task(self._worker())

    async def stop(self) -> None:
        self._stopped = True
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def submit(self, meta: dict[str, Any], tsv_bytes: bytes, row_count: int) -> tuple[bool, str]:
        batch_id = meta["batch_id"]
        if batch_id in self._app.state.seen_batch_ids or batch_id in self._in_flight:
            return False, ""
        self._in_flight.add(batch_id)
        fut: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        try:
            await self._queue.put((meta, tsv_bytes, row_count, fut))
            curr_hash = await fut
            return True, curr_hash
        finally:
            self._in_flight.discard(batch_id)

    async def _worker(self) -> None:
        while not self._stopped:
            first = await self._queue.get()
            batch = [first]
            while len(batch) < 64:
                try:
                    batch.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            try:
                async with self._app.state.db.connection() as conn:
                    if self._app.state.last_custody_hash is None:
                        cur0 = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
                        row0 = await cur0.fetchone()
                        self._app.state.last_custody_hash = row0[0] if row0 else hklib.GENESIS_HASH

                    prev_hash = self._app.state.last_custody_hash
                    flat_params: list[Any] = []
                    placeholders: list[str] = []
                    computed_hashes: list[str] = []
                    for meta, _, _, _ in batch:
                        curr_hash = hklib.custody_hash(
                            prev_hash,
                            meta["batch_id"],
                            meta["payload_hash"],
                            meta["merkle_root"],
                            meta["created_at"],
                            meta["source_module"],
                            meta["pow_nonce"],
                            meta["pow_difficulty"],
                        )
                        computed_hashes.append(curr_hash)
                        placeholders.append("(%s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s)")
                        flat_params.extend([
                            meta["batch_id"],
                            meta["source_module"],
                            meta["key_fingerprint"],
                            meta["created_at"],
                            meta["event_count"],
                            meta["payload_hash"],
                            meta["merkle_root"],
                            prev_hash,
                            curr_hash,
                            meta["pow_nonce"],
                            meta["pow_difficulty"],
                        ])
                        prev_hash = curr_hash

                    sql = (
                        "INSERT INTO custody ("
                        "batch_id, source_module, key_fingerprint, created_at, event_count, "
                        "payload_hash, merkle_root, previous_hash, current_hash, "
                        "signature_valid, pow_nonce, pow_difficulty"
                        f") VALUES {', '.join(placeholders)}"
                    )
                    async with conn.transaction():
                        await conn.execute(sql, flat_params)

                    self._app.state.last_custody_hash = prev_hash
                    for (meta, tsv_bytes, row_count, fut), curr_hash in zip(batch, computed_hashes):
                        self._app.state.seen_batch_ids.add(meta["batch_id"])
                        self._events_writer.enqueue(row_count, tsv_bytes)
                        if not fut.done():
                            fut.set_result(curr_hash)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                for _, _, _, fut in batch:
                    if not fut.done():
                        fut.set_exception(exc)
            finally:
                for _ in batch:
                    self._queue.task_done()


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _extract_bearer(request: Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return auth[7:].strip()


def _check_jury_token(request: Request, settings: Settings) -> tuple[bool, int]:
    token = _extract_bearer(request)
    if token is None:
        return False, 401
    if not settings.jury_token or not hmac.compare_digest(token, settings.jury_token):
        return False, 403
    return True, 200


# --- Watchers -----------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        if hasattr(app.state, "replication"):
            app.state.replication.node_healthy[node] = bool(ok)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        if hasattr(app.state, "replication"):
            app.state.replication.node_healthy[node] = False
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(3)


async def db_watch(app: FastAPI) -> None:
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')"
                )
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(10)


async def pow_decay_watch(app: FastAPI) -> None:
    while True:
        difficulty, window_events = app.state.pow_window.refresh()
        metrics.pow_difficulty.set(difficulty)
        metrics.pow_window_events.set(window_events)
        await asyncio.sleep(0.25)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(
        settings.db_dsn,
        min_size=4,
        max_size=40,
        open=False,
        kwargs={"autocommit": True},
    )
    await app.state.db.open(wait=False)

    http_pools = {
        node: urllib3.PoolManager(
            maxsize=32,
            timeout=urllib3.Timeout(connect=1.5, read=5.0),
            retries=urllib3.Retry(total=0),
        )
        for node in NODES
    }
    app.state.minio = {
        node: Minio(
            MINIO_HOSTS[node],
            access_key=settings.minio_user,
            secret_key=settings.minio_password,
            secure=False,
            http_client=http_pools[node],
        )
        for node in NODES
    }

    _init_label_sets()

    app.state.pow_window = SlidingWindowPoW(threshold_events=20000, window_seconds=1.0)
    app.state.key_cache = KeyCache()
    app.state.subject_keys = SubjectKeyManager(settings.master_key)
    app.state.audit = audit.AuditLogger(metrics)
    app.state.custody_lock = asyncio.Lock()
    app.state.seen_batch_ids: set[str] = set()
    app.state.last_custody_hash: str | None = None
    app.state.erased_pseudos: set[str] = set()
    app.state.forensic_export_window: deque[tuple[float, int]] = deque()

    # Charge l'état initial de custody si la base est déjà peuplée (redémarrage)
    for _ in range(15):
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute("SELECT batch_id::text FROM custody")
                app.state.seen_batch_ids = {row[0] for row in await cur.fetchall()}
                cur = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
                row = await cur.fetchone()
                app.state.last_custody_hash = row[0] if row else hklib.GENESIS_HASH
                cur = await conn.execute("SELECT subject_pseudo FROM subject_keys WHERE destroyed_at IS NOT NULL")
                app.state.erased_pseudos = {row[0] for row in await cur.fetchall()}
            break
        except Exception:  # noqa: BLE001
            await asyncio.sleep(1)

    app.state.rejections = RejectionWriter(app.state.db)
    app.state.events_writer = EventsBatchWriter(app.state.db, workers=2)
    app.state.custody_writer = CustodyGroupWriter(app, app.state.events_writer)
    app.state.cpu_pool = ProcessPoolExecutor(
        max_workers=3,
        mp_context=multiprocessing.get_context("fork"),
        initializer=ingest_worker.init_worker,
        initargs=(settings.generator_key_fingerprint, settings.hmac_key, settings.db_dsn, settings.master_key),
    )
    loop = asyncio.get_running_loop()
    await asyncio.gather(
        *(loop.run_in_executor(app.state.cpu_pool, ingest_worker.process_raw_batch, b"{}", 6) for _ in range(3))
    )
    app.state.replication = ReplicationManager(
        app.state.db,
        app.state.minio,
        metrics,
        worm_retention_days=settings.worm_retention_days,
        http_pools=http_pools,
        minio_hosts=MINIO_HOSTS,
        access_key=settings.minio_user,
        secret_key=settings.minio_password,
    )
    app.state.verifier = IntegrityVerifier(
        app.state.db,
        app.state.minio,
        app.state.replication,
        app.state.audit,
        metrics,
        interval_seconds=settings.integrity_interval_s,
    )

    app.state.events_writer.start()
    app.state.custody_writer.start()
    app.state.rejections.start()
    app.state.replication.start()
    app.state.verifier.start()
    watchers = [
        asyncio.create_task(storage_watch(app)),
        asyncio.create_task(db_watch(app)),
        asyncio.create_task(pow_decay_watch(app)),
    ]
    yield
    for watcher in watchers:
        watcher.cancel()
    await asyncio.gather(*watchers, return_exceptions=True)
    await app.state.verifier.stop()
    await app.state.custody_writer.stop()
    await app.state.events_writer.stop()
    await app.state.replication.stop()
    await app.state.rejections.stop()
    app.state.cpu_pool.shutdown(wait=False)
    await app.state.db.close()


class HttpMetricsMiddleware:
    """Middleware ASGI brut (sans surcoût BaseHTTPMiddleware/anyio)."""

    def __init__(self, asgi_app: Any) -> None:
        self.app = asgi_app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        start = time.perf_counter()
        code = 500

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal code
            if message["type"] == "http.response.start":
                code = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            route = getattr(scope.get("route"), "path", "autre")
            method = scope.get("method", "GET")
            metrics.http_requests.labels(route=route, method=method, code=str(code)).inc()
            metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)
app.add_middleware(HttpMetricsMiddleware)


@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {
        "status": status,
        "timestamp": _iso_utc(datetime.now(timezone.utc)),
        "dependencies": dependencies,
    }
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# --- Partie 2 & 3 : Ingestion, nettoyage, stockage, preuves --------------------

@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    settings: Settings = request.app.state.settings
    client_ip = request.client.host if request.client else "unknown"
    raw_body = await request.body()
    ingest_started = time.perf_counter()

    pow_hint, _ = request.app.state.pow_window.refresh()
    erased_tuple = tuple(request.app.state.erased_pseudos) if request.app.state.erased_pseudos else ()
    loop = asyncio.get_running_loop()
    res = await loop.run_in_executor(
        request.app.state.cpu_pool,
        ingest_worker.process_raw_batch,
        raw_body,
        pow_hint,
        erased_tuple,
    )

    status_kind = res["status"]
    if status_kind == "json_error":
        sender_pseudo = cached_pseudonym(settings.hmac_key, f"unknown|{client_ip}")
        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause="structure").inc()
        await request.app.state.rejections.record(None, sender_pseudo, "structure", 422)
        return JSONResponse({"detail": "JSON invalide", "cause": "structure"}, status_code=422)

    log_count = res["log_count"]
    if log_count:
        metrics.logs_received.inc(log_count)

    if status_kind == "fail" and not res["structure_ok"]:
        sender_pseudo = cached_pseudonym(settings.hmac_key, f"{res['source_module']}|{client_ip}")
        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause="structure").inc()
        await request.app.state.rejections.record(res["batch_id"], sender_pseudo, "structure", 422)
        return JSONResponse({"detail": res["detail"], "cause": "structure"}, status_code=422)

    # Structure valide : enregistre le volume dans la fenêtre glissante PoW (contrôle 2)
    req_bits, win_events = request.app.state.pow_window.record(log_count)
    metrics.pow_difficulty.set(req_bits)
    metrics.pow_window_events.set(win_events)

    if status_kind == "fail":
        cause = res["cause"]
        http_code = res["http_code"]
        detail = res["detail"]
        pow_ok_val = res["pow_passed"]
        if cause != "pow" and req_bits > pow_hint and res.get("pow_tuple") is not None:
            chal, ph_val, nonce_val = res["pow_tuple"]
            if not hklib.pow_ok(chal, ph_val, nonce_val, req_bits):
                cause = "pow"
                http_code = 429
                detail = f"PoW insuffisant (< {req_bits} bits)"
                pow_ok_val = False
        if pow_ok_val is not None:
            metrics.pow_validations.labels(result="accepted" if pow_ok_val else "rejected").inc()
        sender_pseudo = cached_pseudonym(settings.hmac_key, f"{res['source_module']}|{client_ip}")
        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause=cause).inc()
        await request.app.state.rejections.record(res["batch_id"], sender_pseudo, cause, http_code)
        return JSONResponse({"detail": detail, "cause": cause}, status_code=http_code)

    # Si le seuil vient de basculer à 8 bits pendant l'exécution worker, revérifie le PoW en O(1)
    if req_bits > pow_hint:
        chal, ph_val, nonce_val = res["pow_tuple"]
        if not hklib.pow_ok(chal, ph_val, nonce_val, req_bits):
            metrics.pow_validations.labels(result="rejected").inc()
            m_info = res["meta"]
            sender_pseudo = cached_pseudonym(settings.hmac_key, f"{m_info['source_module']}|{client_ip}")
            metrics.batches.labels(result="rejected").inc()
            metrics.rejections.labels(cause="pow").inc()
            await request.app.state.rejections.record(m_info["batch_id"], sender_pseudo, "pow", 429)
            return JSONResponse({"detail": f"PoW insuffisant (< {req_bits} bits)", "cause": "pow"}, status_code=429)

    metrics.pow_validations.labels(result="accepted").inc()

    for kind, count in res["redaction_totals"].items():
        if count:
            metrics.secret_redactions.labels(kind=kind).inc(count)

    meta = res["meta"]
    batch_id = meta["batch_id"]
    m_root = meta["merkle_root"]

    accepted, curr_hash = await request.app.state.custody_writer.submit(meta, res["tsv_bytes"], log_count)
    if not accepted:
        sender_pseudo = cached_pseudonym(settings.hmac_key, f"{meta['source_module']}|{client_ip}")
        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause="replay").inc()
        await request.app.state.rejections.record(batch_id, sender_pseudo, "replay", 409)
        return JSONResponse({"detail": "batch_id déjà accepté", "cause": "replay"}, status_code=409)

    metrics.ingestion_seconds.observe(time.perf_counter() - ingest_started)
    metrics.batches.labels(result="accepted").inc()
    metrics.logs_accepted.inc(log_count)

    # Réplication asynchrone vers N1, N2 et N3 (< 5 s en temps normal)
    request.app.state.replication.enqueue_batch(
        batch_id=batch_id,
        object_key=f"batches/{batch_id}.json",
        manifest_key=f"manifests/{batch_id}.json",
        object_bytes=res["object_bytes"],
        manifest_bytes=res["manifest_bytes"],
        object_sha256=res["object_sha256"],
        manifest_sha256=res["manifest_sha256"],
    )

    return JSONResponse(
        {
            "status": "accepted",
            "batch_id": batch_id,
            "event_count": log_count,
            "merkle_root": m_root,
            "custody_hash": curr_hash,
        },
        status_code=202,
    )


@app.get("/storage/status")
async def storage_status(request: Request):
    return await request.app.state.replication.get_storage_status()


# --- Partie 4 : Intégrité et auto-réparation ---------------------------------

@app.get("/integrity/status")
async def integrity_status(request: Request):
    return await request.app.state.verifier.get_status()


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    ok, code = _check_jury_token(request, request.app.state.settings)
    if not ok:
        return JSONResponse({"detail": "authentification jury requise"}, status_code=code)
    return await request.app.state.verifier.verify_now(full=True)


# --- Partie 5 : Forensique, audit chaîné et crypto-effacement ---------------

async def _deny_forensic(
    request: Request,
    *,
    reason_code: str,
    http_code: int,
    detail: str,
    role: str | None = None,
    case_id: str | None = None,
    reason_text: str | None = None,
    action: str = "forensic_denied",
) -> JSONResponse:
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason_code).inc()
    await request.app.state.audit.append(
        request.app.state.db,
        action=action,
        result="denied",
        role=role,
        case_id=case_id,
        reason=reason_text[:300] if reason_text else None,
        details={"denial_reason": reason_code},
    )
    return JSONResponse({"detail": detail, "reason": reason_code}, status_code=http_code)


async def _fetch_archive_json(app: FastAPI, key: str) -> dict[str, Any] | None:
    rep: ReplicationManager = app.state.replication
    for node in ("n2", "n3", "n1"):
        try:
            raw = await rep._to_minio(_get_bytes, app.state.minio[node], key)
            return json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            continue
    return None


@app.get("/forensics/search")
async def forensics_search(
    request: Request,
    q: str = Query(..., min_length=1, max_length=256),
    limit: int = Query(20),
    offset: int = Query(0, ge=0),
):
    settings: Settings = request.app.state.settings
    role = request.headers.get("X-HK-Role")
    case_id = request.headers.get("X-HK-Case-ID")
    reason_text = request.headers.get("X-HK-Reason")

    if role != "investigator":
        return await _deny_forensic(
            request,
            reason_code="role",
            http_code=403,
            detail="rôle investigator requis",
            role=role,
            case_id=case_id,
            reason_text=reason_text,
        )
    if not case_id or not case_id.strip() or len(case_id.strip()) > 128:
        return await _deny_forensic(
            request,
            reason_code="case",
            http_code=403,
            detail="X-HK-Case-ID requis",
            role=role,
            case_id=case_id,
            reason_text=reason_text,
        )
    case_clean = case_id.strip()
    reason_clean = (reason_text or "").strip()
    if not (20 <= len(reason_clean) <= 300):
        return await _deny_forensic(
            request,
            reason_code="reason",
            http_code=403,
            detail="X-HK-Reason doit contenir entre 20 et 300 caractères",
            role=role,
            case_id=case_clean,
            reason_text=reason_clean,
        )

    # Protection anti-export massif
    qp = request.query_params
    if (
        limit < 1
        or limit > 100
        or offset >= 500
        or qp.get("export", "").lower() in ("1", "true", "yes", "all")
        or qp.get("all", "").lower() in ("1", "true", "yes")
    ):
        return await _deny_forensic(
            request,
            reason_code="export",
            http_code=403,
            detail="export massif interdit (limite 100 résultats par page, offset < 500)",
            role=role,
            case_id=case_clean,
            reason_text=reason_clean,
            action="export",
        )

    # Limite glissante d'export : 1 000 événements / 60 s
    now_mono = time.monotonic()
    win: deque[tuple[float, int]] = request.app.state.forensic_export_window
    while win and win[0][0] < now_mono - 60.0:
        win.popleft()
    recent_exported = sum(n for _, n in win)
    if recent_exported + limit > 1000:
        return await _deny_forensic(
            request,
            reason_code="export",
            http_code=429,
            detail="quota d'export forensique dépassé (max 1000 événements / 60 s)",
            role=role,
            case_id=case_clean,
            reason_text=reason_clean,
            action="export",
        )

    # Double approbation pour le déchiffrement
    app_a = request.headers.get("X-HK-Approval-A")
    app_b = request.headers.get("X-HK-Approval-B")
    want_decrypt = qp.get("decrypt", "").lower() in ("1", "true", "yes")
    if app_a is not None or app_b is not None or want_decrypt:
        a_ok = bool(app_a and settings.approval_a and hmac.compare_digest(app_a, settings.approval_a))
        b_ok = bool(app_b and settings.approval_b and hmac.compare_digest(app_b, settings.approval_b))
        if not (a_ok and b_ok):
            return await _deny_forensic(
                request,
                reason_code="approval",
                http_code=403,
                detail="double approbation valide requise (X-HK-Approval-A et X-HK-Approval-B)",
                role=role,
                case_id=case_clean,
                reason_text=reason_clean,
            )
        decrypted = True
    else:
        decrypted = False

    q_clean = q.strip()
    if _UUID_RE.fullmatch(q_clean):
        q_uuid = q_clean.lower()
        where_sql = "(e.log_id = %s::uuid OR e.batch_id = %s::uuid)"
        params: tuple[Any, ...] = (q_uuid, q_uuid, limit, offset)
    elif _HEX64_RE.fullmatch(q_clean):
        q_hex = q_clean.lower()
        where_sql = "(e.leaf_hash = %s OR c.merkle_root = %s OR c.payload_hash = %s OR c.current_hash = %s)"
        params = (q_hex, q_hex, q_hex, q_hex, limit, offset)
    else:
        q_ps = q_clean.lower()
        where_sql = "(e.src_ip_pseudo = %s OR e.dst_ip_pseudo = %s OR e.subject_pseudo = %s OR e.actor_pseudo = %s)"
        params = (q_ps, q_ps, q_ps, q_ps, limit, offset)

    sql = (
        "SELECT e.log_id::text, e.batch_id::text, e.event_ts, e.source_type, e.source_node, "
        "e.src_ip_pseudo, e.dst_ip_pseudo, e.subject_pseudo, e.actor_pseudo, "
        "e.action, e.status, e.event_type, e.content_masked, e.leaf_index, e.leaf_hash, "
        "c.source_module, c.received_at, c.merkle_root, c.storage, c.signature_valid, c.integrity_status "
        f"FROM events e JOIN custody c ON e.batch_id = c.batch_id "
        f"WHERE {where_sql} ORDER BY e.received_at DESC, e.leaf_index ASC LIMIT %s OFFSET %s"
    )

    await request.app.state.events_writer.wait_drained(timeout=3.0)
    async with request.app.state.db.connection() as conn:
        cur = await conn.execute(sql, params)
        rows = await cur.fetchall()

        chain_ok = (
            request.app.state.verifier.last_custody_valid
            if request.app.state.verifier.last_custody_valid is not None
            else True
        )
        manifest_cache: dict[str, dict[str, Any] | None] = {}
        archive_cache: dict[str, dict[str, Any] | None] = {}
        dek_cache: dict[str, tuple[bytes | None, bool]] = {}
        subject_keys: SubjectKeyManager = request.app.state.subject_keys

        results: list[dict[str, Any]] = []
        for row in rows:
            (
                log_id,
                bid,
                event_ts,
                source_type,
                source_node,
                src_p,
                dst_p,
                subj_p,
                act_p,
                action_name,
                status_code,
                event_type,
                content_masked,
                leaf_index,
                leaf_hash,
                source_module,
                received_at,
                merkle_root,
                storage_json,
                signature_valid,
                integrity_st,
            ) = row

            if subj_p not in dek_cache:
                dek_cache[subj_p] = await subject_keys.get_dek_from_db(conn, subj_p)
            dek, is_erased = dek_cache[subj_p]

            if bid not in manifest_cache:
                manifest_cache[bid] = await _fetch_archive_json(request.app, f"manifests/{bid}.json")
            manifest = manifest_cache[bid]

            siblings: list[dict[str, str]] = []
            proof_valid = False
            if manifest and isinstance(manifest.get("merkle_leaves"), list):
                leaves_bytes = [bytes.fromhex(h) for h in manifest["merkle_leaves"]]
                if 0 <= leaf_index < len(leaves_bytes):
                    siblings = hklib.merkle_proof(leaves_bytes, leaf_index)
                    proof_valid = hklib.verify_merkle_proof(leaf_hash, siblings, merkle_root)

            log_entry: dict[str, Any] = {
                "log_id": log_id,
                "timestamp": _iso_utc(event_ts),
                "source_type": source_type,
                "source_node": source_node,
                "src_ip_pseudo": src_p,
                "dst_ip_pseudo": dst_p,
                "subject_pseudo": subj_p,
                "actor_pseudo": act_p,
                "action": action_name,
                "status": status_code,
                "event_type": event_type,
                "content": "[ERASED]" if is_erased else (content_masked or ""),
                "erased": is_erased,
                "decrypted": False,
            }

            if decrypted and not is_erased and dek is not None:
                if bid not in archive_cache:
                    archive_cache[bid] = await _fetch_archive_json(request.app, f"batches/{bid}.json")
                archive = archive_cache[bid]
                if archive and isinstance(archive.get("events"), list):
                    ev_match = next(
                        (e for e in archive["events"] if e.get("log_id") == log_id),
                        None,
                    )
                    sealed = ev_match.get("sealed_payload") if ev_match else None
                    if sealed:
                        try:
                            personal = decrypt_personal_payload(dek, log_id, sealed)
                            log_entry.update(
                                {
                                    "src_ip": personal["src_ip"],
                                    "dst_ip": personal["dst_ip"],
                                    "subject_id": personal["subject_id"],
                                    "actor": personal["actor"],
                                    "content": json.dumps(personal, ensure_ascii=False),
                                    "decrypted": True,
                                }
                            )
                        except Exception:  # noqa: BLE001
                            pass

            storage_nodes = sorted([n for n in NODES if n in (storage_json or {})])
            results.append(
                {
                    "log": log_entry,
                    "merkle_proof": {
                        "leaf_hash": leaf_hash,
                        "siblings": siblings,
                        "root": merkle_root,
                        "valid": proof_valid,
                    },
                    "custody": {
                        "batch_id": bid,
                        "source_module": source_module,
                        "received_at": _iso_utc(received_at),
                        "storage_nodes": storage_nodes,
                        "chain_valid": bool(chain_ok),
                        "signature_valid": bool(signature_valid),
                        "integrity_status": "erased" if is_erased else integrity_st,
                    },
                }
            )

    win.append((now_mono, len(results)))
    metrics.forensic_access.labels(result="allowed").inc()
    await request.app.state.audit.append(
        request.app.state.db,
        action="forensic_search",
        result="allowed",
        role=role,
        case_id=case_clean,
        reason=reason_clean,
        details={
            "decrypted": decrypted,
            "result_count": len(results),
            "query_sha256": hashlib.sha256(q_clean.encode("utf-8")).hexdigest()[:16],
        },
    )

    payload: dict[str, Any] = {
        "query": q_clean,
        "count": len(results),
        "decrypted": decrypted,
        "results": results,
    }
    if results:
        payload["log"] = results[0]["log"]
        payload["merkle_proof"] = results[0]["merkle_proof"]
        payload["custody"] = results[0]["custody"]
    return payload


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    settings: Settings = request.app.state.settings
    ok, code = _check_jury_token(request, settings)
    if not ok:
        metrics.privacy_erasure.labels(result="failed").inc()
        await request.app.state.audit.append(
            request.app.state.db,
            action="erase",
            result="denied",
            details={"denial_reason": "jury_token"},
        )
        return JSONResponse({"detail": "jeton jury requis"}, status_code=code)

    app_a = request.headers.get("X-HK-Approval-A")
    app_b = request.headers.get("X-HK-Approval-B")
    a_ok = bool(app_a and settings.approval_a and hmac.compare_digest(app_a, settings.approval_a))
    b_ok = bool(app_b and settings.approval_b and hmac.compare_digest(app_b, settings.approval_b))
    if not (a_ok and b_ok):
        metrics.forensic_denials.labels(reason="approval").inc()
        metrics.privacy_erasure.labels(result="failed").inc()
        await request.app.state.audit.append(
            request.app.state.db,
            action="erase",
            result="denied",
            details={"denial_reason": "approval"},
        )
        return JSONResponse({"detail": "double approbation requise pour l'effacement", "reason": "approval"}, status_code=403)

    await request.app.state.events_writer.wait_drained(timeout=3.0)
    subject_pseudo = cached_pseudonym(settings.hmac_key, subject_id)
    key_ref = f"dek:{subject_pseudo}"
    request.app.state.erased_pseudos.add(subject_pseudo)
    async with request.app.state.db.connection() as conn:
        async with conn.transaction():
            destroyed_at = await request.app.state.subject_keys.erase_subject(conn, subject_pseudo)
            await conn.execute(
                "UPDATE events SET content_masked = '[ERASED]' WHERE subject_pseudo = %s",
                (subject_pseudo,),
            )

    metrics.privacy_erasure.labels(result="success").inc()
    seq, audit_hash = await request.app.state.audit.append(
        request.app.state.db,
        action="erase",
        result="success",
        role="jury",
        case_id=request.headers.get("X-HK-Case-ID"),
        reason="crypto-erasure",
        details={"subject_pseudo": subject_pseudo, "key_ref": key_ref, "destroyed_at": destroyed_at},
    )
    return {
        "erased": True,
        "subject_pseudo": subject_pseudo,
        "key_ref": key_ref,
        "destroyed_at": destroyed_at,
        "audit_seq": seq,
        "audit_hash": audit_hash,
    }


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    settings: Settings = request.app.state.settings
    subject_pseudo = cached_pseudonym(settings.hmac_key, subject_id)
    async with request.app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT created_at, destroyed_at FROM subject_keys WHERE subject_pseudo = %s",
            (subject_pseudo,),
        )
        row = await cur.fetchone()
    if row is None:
        return {
            "subject_pseudo": subject_pseudo,
            "known": False,
            "erased": False,
            "destroyed_at": None,
        }
    _created_at, destroyed_at = row
    return {
        "subject_pseudo": subject_pseudo,
        "known": True,
        "erased": destroyed_at is not None,
        "destroyed_at": _iso_utc(destroyed_at),
    }


@app.get("/audit/access")
async def audit_access(
    request: Request,
    action: str | None = Query(None),
    result: str | None = Query(None),
    case_id: str | None = Query(None),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    role = request.headers.get("X-HK-Role")
    if role != "investigator":
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="role").inc()
        await request.app.state.audit.append(
            request.app.state.db,
            action="audit_access",
            result="denied",
            role=role,
            details={"denial_reason": "role"},
        )
        return JSONResponse({"detail": "rôle investigator requis", "reason": "role"}, status_code=403)

    clauses: list[str] = []
    params: list[Any] = []
    if action:
        clauses.append("action = %s")
        params.append(action)
    if result:
        clauses.append("result = %s")
        params.append(result)
    if case_id:
        clauses.append("case_id = %s")
        params.append(case_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    async with request.app.state.db.connection() as conn:
        cur = await conn.execute(f"SELECT count(*) FROM audit_log {where}", params)
        (total,) = await cur.fetchone()
        cur = await conn.execute(
            f"SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash "
            f"FROM audit_log {where} ORDER BY seq DESC LIMIT %s OFFSET %s",
            [*params, limit, offset],
        )
        rows = await cur.fetchall()
        chain_valid = await audit.verify_audit_chain(conn)

    entries = [
        {
            "seq": int(seq),
            "at": _iso_utc(at_dt),
            "action": act,
            "role": r_val,
            "case_id": c_id,
            "reason": rsn,
            "result": res,
            "details": det if isinstance(det, dict) else json.loads(det),
            "previous_hash": prev_h,
            "current_hash": curr_h,
        }
        for seq, at_dt, act, r_val, c_id, rsn, res, det, prev_h, curr_h in rows
    ]
    return {
        "total": int(total or 0),
        "limit": limit,
        "offset": offset,
        "chain_valid": chain_valid,
        "entries": entries,
    }
