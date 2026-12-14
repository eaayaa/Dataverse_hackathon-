"""Réplication N1/N2/N3, résilience aux pannes (Épreuve F) et vérification/réparation (Épreuve C)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any

from minio import Minio

from . import audit, hklib
from .crypto_privacy import encrypt_personal_with_cipher

BUCKET = "logs"
NODES = ("n1", "n2", "n3")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@lru_cache(maxsize=16)
def _sigv4_signing_key(secret_key: str, date_stamp: str) -> bytes:
    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, "us-east-1")
    k_service = _sign(k_region, "s3")
    return _sign(k_service, "aws4_request")


def _s3_put_fast(
    http_pool: Any,
    host: str,
    access_key: str,
    secret_key: str,
    key: str,
    data: bytes,
    sha256_hex: str,
) -> str:
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    canonical_uri = f"/{BUCKET}/{key}"
    canonical_headers = f"host:{host}\nx-amz-content-sha256:{sha256_hex}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = f"PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{sha256_hex}"
    credential_scope = f"{date_stamp}/us-east-1/s3/aws4_request"
    req_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{req_hash}"
    signing_key = _sigv4_signing_key(secret_key, date_stamp)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    resp = http_pool.request(
        "PUT",
        f"http://{host}{canonical_uri}",
        body=data,
        headers={
            "Host": host,
            "Content-Type": "application/json",
            "x-amz-content-sha256": sha256_hex,
            "x-amz-date": amz_date,
            "Authorization": auth,
        },
        retries=False,
    )
    if resp.status not in (200, 201, 204):
        raise RuntimeError(f"MinIO PUT {host}{canonical_uri} HTTP {resp.status}: {resp.data[:120]!r}")
    return (resp.headers.get("etag") or resp.headers.get("ETag") or "").strip('"')


def _put_pair_fast_sync(
    http_pool: Any,
    host: str,
    access_key: str,
    secret_key: str,
    obj_key: str,
    obj_bytes: bytes,
    obj_sha: str,
    man_key: str,
    man_bytes: bytes,
    man_sha: str,
) -> tuple[str, str]:
    etag_obj = _s3_put_fast(http_pool, host, access_key, secret_key, obj_key, obj_bytes, obj_sha)
    etag_man = _s3_put_fast(http_pool, host, access_key, secret_key, man_key, man_bytes, man_sha)
    return etag_obj, etag_man


def _put_bytes(client: Minio, key: str, data: bytes, content_type: str = "application/json") -> str:
    res = client.put_object(
        BUCKET,
        key,
        io.BytesIO(data),
        length=len(data),
        content_type=content_type,
    )
    return (res.etag or "").strip('"')


def _get_bytes(client: Minio, key: str) -> bytes:
    resp = client.get_object(BUCKET, key)
    try:
        return resp.read()
    finally:
        resp.close()
        resp.release_conn()


def _as_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() == "true"
    return default if val is None else bool(val)


def _build_archive_blobs_sync(
    batch_id: str,
    created_at: str,
    source_module: str,
    payload_hash: str,
    m_root: str,
    leaves_hex: list[str],
    archive_items: list[tuple[Any, ...]],
    ciphers: dict[str, Any],
) -> tuple[bytes, str, bytes, str]:
    archive_events: list[dict[str, Any]] = []
    for (
        log_id,
        ts,
        stype,
        snode,
        src_p,
        dst_p,
        subj_p,
        act_p,
        action_name,
        status_i,
        etype,
        idx,
        lhex,
        raw_sip,
        raw_dip,
        raw_subj,
        raw_act,
        masked,
    ) in archive_items:
        cipher = ciphers.get(subj_p)
        sealed = (
            encrypt_personal_with_cipher(
                cipher,
                log_id,
                {
                    "src_ip": raw_sip,
                    "dst_ip": raw_dip,
                    "subject_id": raw_subj,
                    "actor": raw_act,
                    "content_masked": masked,
                },
            )
            if cipher is not None
            else None
        )
        archive_events.append(
            {
                "log_id": log_id,
                "timestamp": ts,
                "source_type": stype,
                "source_node": snode,
                "src_ip_pseudo": src_p,
                "dst_ip_pseudo": dst_p,
                "subject_pseudo": subj_p,
                "actor_pseudo": act_p,
                "action": action_name,
                "status": status_i,
                "event_type": etype,
                "leaf_index": idx,
                "leaf_hash": lhex,
                "sealed_payload": sealed,
            }
        )

    object_bytes = json.dumps(
        {
            "batch_id": batch_id,
            "created_at": created_at,
            "source_module": source_module,
            "payload_hash": payload_hash,
            "merkle_root": m_root,
            "events": archive_events,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    object_sha256 = hashlib.sha256(object_bytes).hexdigest()

    manifest_bytes = json.dumps(
        {
            "batch_id": batch_id,
            "created_at": created_at,
            "source_module": source_module,
            "payload_hash": payload_hash,
            "merkle_root": m_root,
            "merkle_leaves": leaves_hex,
            "object_key": f"batches/{batch_id}.json",
            "object_sha256": object_sha256,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    return object_bytes, object_sha256, manifest_bytes, manifest_sha256


def _list_objects_sync(client: Minio, prefix: str = "") -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for obj in client.list_objects(BUCKET, prefix=prefix, recursive=True, include_version=True):
        items.append(
            {
                "name": obj.object_name,
                "size": obj.size or 0,
                "etag": (obj.etag or "").strip('"'),
                "is_latest": _as_bool(getattr(obj, "is_latest", None), True),
                "is_delete_marker": _as_bool(getattr(obj, "is_delete_marker", None), False),
            }
        )
    return items


def _list_latest_sync(client: Minio, prefix: str = "") -> list[dict[str, Any]]:
    return [
        {
            "name": obj.object_name,
            "size": obj.size or 0,
            "etag": (obj.etag or "").strip('"'),
        }
        for obj in client.list_objects(BUCKET, prefix=prefix, recursive=True, include_version=False)
    ]


class ReplicationManager:
    """Réplique les lots nettoyés et manifestes vers N1, N2 et N3 sans bloquer /ingest/batch."""

    def __init__(
        self,
        pool: Any,
        minio_clients: dict[str, Minio],
        metrics_obj: Any,
        worm_retention_days: int = 365,
        *,
        http_pools: dict[str, Any] | None = None,
        minio_hosts: dict[str, str] | None = None,
        access_key: str = "",
        secret_key: str = "",
    ) -> None:
        self._pool = pool
        self._minio = minio_clients
        self._metrics = metrics_obj
        self._worm_retention_days = worm_retention_days
        self._http_pools = http_pools
        self._minio_hosts = minio_hosts
        self._access_key = access_key
        self._secret_key = secret_key
        self._executor = ThreadPoolExecutor(max_workers=12, thread_name_prefix="hk-minio")

        self._fast_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=4096)
        self._storage_updates: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=8192)
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopped = False

        # Suivi par nœud pour /storage/status et métriques
        self.node_healthy: dict[str, bool] = {n: True for n in NODES}
        self.node_last_sync: dict[str, str | None] = {n: None for n in NODES}
        self.node_lag_s: dict[str, float] = {n: 0.0 for n in NODES}
        self.node_pending_batches: dict[str, int] = {n: 0 for n in NODES}
        self._in_flight_batches: dict[str, int] = {n: 0 for n in NODES}
        self._outbox_pending: dict[str, int] = {n: 0 for n in NODES}
        self._oldest_outbox_ts: dict[str, float | None] = {n: None for n in NODES}
        self.expected_etags: dict[str, str] = {}  # object_key -> etag attendu sur n1

    def start(self) -> None:
        self._stopped = False
        # 4 workers parallèles pour absorber 30+ lots/s sans saturer les nœuds 0.25 vCPU
        for _ in range(4):
            self._tasks.append(asyncio.create_task(self._fast_worker()))
        self._tasks.append(asyncio.create_task(self._storage_update_worker()))
        for node in NODES:
            self._tasks.append(asyncio.create_task(self._outbox_recovery_worker(node)))

    async def stop(self) -> None:
        self._stopped = True
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        self._executor.shutdown(wait=False)

    async def _to_minio(self, fn: Any, *args: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._executor, fn, *args)

    def _refresh_pending_metric(self, node: str) -> None:
        total_objects = (self._in_flight_batches[node] + self._outbox_pending[node]) * 2
        self.node_pending_batches[node] = self._in_flight_batches[node] + self._outbox_pending[node]
        self._metrics.replication_pending.labels(node=node).set(total_objects)

    def enqueue_raw_batch(
        self,
        *,
        batch_id: str,
        created_at: str,
        source_module: str,
        payload_hash: str,
        merkle_root: str,
        leaves_hex: list[str],
        archive_items: list[tuple[Any, ...]],
        subject_pseudos: set[str],
        subject_keys: Any,
    ) -> None:
        job = {
            "raw": True,
            "batch_id": batch_id,
            "created_at": created_at,
            "source_module": source_module,
            "payload_hash": payload_hash,
            "merkle_root": merkle_root,
            "leaves_hex": leaves_hex,
            "archive_items": archive_items,
            "subject_pseudos": subject_pseudos,
            "subject_keys": subject_keys,
            "object_key": f"batches/{batch_id}.json",
            "manifest_key": f"manifests/{batch_id}.json",
            "queued_mono": time.monotonic(),
        }
        for node in NODES:
            self._in_flight_batches[node] += 1
            self._refresh_pending_metric(node)
        try:
            self._fast_queue.put_nowait(job)
        except asyncio.QueueFull:
            asyncio.create_task(self._fast_queue.put(job))

    def enqueue_batch(
        self,
        *,
        batch_id: str,
        object_key: str,
        manifest_key: str,
        object_bytes: bytes,
        manifest_bytes: bytes,
        object_sha256: str,
        manifest_sha256: str,
    ) -> None:
        job = {
            "batch_id": batch_id,
            "object_key": object_key,
            "manifest_key": manifest_key,
            "object_bytes": object_bytes,
            "manifest_bytes": manifest_bytes,
            "object_sha256": object_sha256,
            "manifest_sha256": manifest_sha256,
            "queued_mono": time.monotonic(),
        }
        for node in NODES:
            self._in_flight_batches[node] += 1
            self._refresh_pending_metric(node)
        try:
            self._fast_queue.put_nowait(job)
        except asyncio.QueueFull:
            # En cas de pic extrême, déporte en tâche asynchrone
            asyncio.create_task(self._fast_queue.put(job))

    async def _write_node(
        self,
        node: str,
        object_key: str,
        manifest_key: str,
        object_bytes: bytes,
        manifest_bytes: bytes,
        object_sha256: str = "",
        manifest_sha256: str = "",
    ) -> tuple[bool, str, str]:
        try:
            if self._http_pools and self._minio_hosts and self._access_key and object_sha256 and manifest_sha256:
                etag_obj, etag_man = await self._to_minio(
                    _put_pair_fast_sync,
                    self._http_pools[node],
                    self._minio_hosts[node],
                    self._access_key,
                    self._secret_key,
                    object_key,
                    object_bytes,
                    object_sha256,
                    manifest_key,
                    manifest_bytes,
                    manifest_sha256,
                )
            else:
                client = self._minio[node]
                etag_obj = await self._to_minio(_put_bytes, client, object_key, object_bytes)
                etag_man = await self._to_minio(_put_bytes, client, manifest_key, manifest_bytes)
            self._metrics.replication_writes.labels(node=node, result="ok").inc(2)
            self.node_healthy[node] = True
            self.node_last_sync[node] = _utc_now_iso()
            return True, etag_obj, etag_man
        except Exception:  # noqa: BLE001
            self._metrics.replication_writes.labels(node=node, result="failed").inc()
            self.node_healthy[node] = False
            return False, "", ""

    async def _fast_worker(self) -> None:
        while not self._stopped:
            job = await self._fast_queue.get()
            try:
                if job.get("raw"):
                    sk = job["subject_keys"]
                    pseudos = job["subject_pseudos"]
                    ciphers = sk.get_cached_ciphers(pseudos)
                    if ciphers is None:
                        async with self._pool.connection() as conn:
                            ciphers = await sk.ensure_ciphers(conn, pseudos)
                    obj_bytes, obj_sha, man_bytes, man_sha = await self._to_minio(
                        _build_archive_blobs_sync,
                        job["batch_id"],
                        job["created_at"],
                        job["source_module"],
                        job["payload_hash"],
                        job["merkle_root"],
                        job["leaves_hex"],
                        job["archive_items"],
                        ciphers,
                    )
                    job["object_bytes"] = obj_bytes
                    job["object_sha256"] = obj_sha
                    job["manifest_bytes"] = man_bytes
                    job["manifest_sha256"] = man_sha

                results = await asyncio.gather(
                    *(
                        self._write_node(
                            node,
                            job["object_key"],
                            job["manifest_key"],
                            job["object_bytes"],
                            job["manifest_bytes"],
                            job.get("object_sha256", ""),
                            job.get("manifest_sha256", ""),
                        )
                        for node in NODES
                    )
                )
                elapsed = max(0.0, time.monotonic() - job["queued_mono"])
                node_done: dict[str, bool] = {}
                storage_meta: dict[str, Any] = {}
                for node, (ok, etag_obj, _etag_man) in zip(NODES, results):
                    self._in_flight_batches[node] = max(0, self._in_flight_batches[node] - 1)
                    node_done[node] = ok
                    if ok:
                        if self._outbox_pending[node] == 0:
                            self.node_lag_s[node] = round(elapsed, 4)
                            self._metrics.replication_lag.labels(node=node).set(elapsed)
                        if node == "n1" and etag_obj:
                            self.expected_etags[job["object_key"]] = etag_obj
                        storage_meta[node] = {
                            "key": job["object_key"],
                            "manifest_key": job["manifest_key"],
                            "sha256": job["object_sha256"],
                            "manifest_sha256": job["manifest_sha256"],
                            "etag": etag_obj,
                            "size_bytes": len(job["object_bytes"]),
                        }
                    else:
                        self._outbox_pending[node] += 1
                        if self._oldest_outbox_ts[node] is None:
                            self._oldest_outbox_ts[node] = time.time()
                    self._refresh_pending_metric(node)

                if storage_meta:
                    await self._storage_updates.put((job["batch_id"], storage_meta))

                if not all(node_done.values()):
                    await self._persist_outbox(job, node_done)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass
            finally:
                self._fast_queue.task_done()

    async def _persist_outbox(self, job: dict[str, Any], node_done: dict[str, bool]) -> None:
        async with self._pool.connection() as conn:
            await conn.execute(
                "INSERT INTO replication_outbox "
                "(batch_id, object_key, manifest_key, object_bytes, manifest_bytes, "
                "object_sha256, manifest_sha256, n1_done, n2_done, n3_done) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (batch_id) DO UPDATE SET "
                "n1_done = replication_outbox.n1_done OR EXCLUDED.n1_done, "
                "n2_done = replication_outbox.n2_done OR EXCLUDED.n2_done, "
                "n3_done = replication_outbox.n3_done OR EXCLUDED.n3_done",
                (
                    job["batch_id"],
                    job["object_key"],
                    job["manifest_key"],
                    job["object_bytes"],
                    job["manifest_bytes"],
                    job["object_sha256"],
                    job["manifest_sha256"],
                    node_done["n1"],
                    node_done["n2"],
                    node_done["n3"],
                ),
            )

    async def _storage_update_worker(self) -> None:
        while not self._stopped:
            first = await self._storage_updates.get()
            batch = [first]
            while len(batch) < 50:
                try:
                    batch.append(self._storage_updates.get_nowait())
                except asyncio.QueueEmpty:
                    break
            try:
                params = [(json.dumps(meta), bid) for bid, meta in batch]
                async with self._pool.connection() as conn:
                    async with conn.cursor() as cur:
                        await cur.executemany(
                            "UPDATE custody SET storage = storage || %s::jsonb WHERE batch_id = %s",
                            params,
                        )
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass
            finally:
                for _ in batch:
                    self._storage_updates.task_done()

    async def _outbox_recovery_worker(self, node: str) -> None:
        col = f"{node}_done"
        while not self._stopped:
            try:
                async with self._pool.connection() as conn:
                    cur = await conn.execute(
                        f"SELECT count(*), min(EXTRACT(EPOCH FROM created_at)) "
                        f"FROM replication_outbox WHERE NOT {col}"
                    )
                    pending_count, oldest_epoch = await cur.fetchone()
                    self._outbox_pending[node] = int(pending_count or 0)
                    if self._outbox_pending[node] > 0 and oldest_epoch is not None:
                        lag = max(0.0, time.time() - float(oldest_epoch))
                        self.node_lag_s[node] = round(lag, 3)
                        self._metrics.replication_lag.labels(node=node).set(lag)
                    elif self._outbox_pending[node] == 0:
                        self._oldest_outbox_ts[node] = None
                        if not self.node_healthy[node]:
                            # Même sans pending, vérifie l'état du nœud
                            try:
                                ok = await self._to_minio(self._minio[node].bucket_exists, BUCKET)
                                self.node_healthy[node] = bool(ok)
                            except Exception:  # noqa: BLE001
                                self.node_healthy[node] = False
                        if self.node_healthy[node] and self._in_flight_batches[node] == 0:
                            self._metrics.replication_lag.labels(node=node).set(0.0)
                    self._refresh_pending_metric(node)

                    if not self._outbox_pending[node]:
                        await asyncio.sleep(1.5)
                        continue

                    cur = await conn.execute(
                        f"SELECT batch_id::text, object_key, manifest_key, object_bytes, manifest_bytes, "
                        f"object_sha256, manifest_sha256 "
                        f"FROM replication_outbox WHERE NOT {col} ORDER BY created_at ASC LIMIT 25"
                    )
                    rows = await cur.fetchall()

                # Vérifie d'abord si le nœud répond pour éviter de gonfler les échecs inutiles
                try:
                    alive = await self._to_minio(self._minio[node].bucket_exists, BUCKET)
                    if not alive:
                        self.node_healthy[node] = False
                        await asyncio.sleep(1.5)
                        continue
                    self.node_healthy[node] = True
                except Exception:  # noqa: BLE001
                    self.node_healthy[node] = False
                    await asyncio.sleep(1.5)
                    continue

                for bid, obj_key, man_key, obj_bytes, man_bytes, obj_sha, man_sha in rows:
                    ok, etag_obj, _ = await self._write_node(
                        node, obj_key, man_key, bytes(obj_bytes), bytes(man_bytes)
                    )
                    if not ok:
                        break
                    if node == "n1" and etag_obj:
                        self.expected_etags[obj_key] = etag_obj
                    meta = {
                        node: {
                            "key": obj_key,
                            "manifest_key": man_key,
                            "sha256": obj_sha,
                            "manifest_sha256": man_sha,
                            "etag": etag_obj,
                            "size_bytes": len(obj_bytes),
                        }
                    }
                    async with self._pool.connection() as conn:
                        await conn.execute(
                            f"UPDATE replication_outbox SET {col} = true WHERE batch_id = %s",
                            (bid,),
                        )
                        await conn.execute(
                            "UPDATE custody SET storage = storage || %s::jsonb WHERE batch_id = %s",
                            (json.dumps(meta), bid),
                        )
                        await conn.execute(
                            "DELETE FROM replication_outbox "
                            "WHERE batch_id = %s AND n1_done AND n2_done AND n3_done",
                            (bid,),
                        )
                    self._outbox_pending[node] = max(0, self._outbox_pending[node] - 1)
                    self._refresh_pending_metric(node)
                if len(rows) < 25:
                    await asyncio.sleep(0.2)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                await asyncio.sleep(1.5)

    async def get_storage_status(self) -> dict[str, Any]:
        """Construit la réponse /storage/status conforme à storage-status.schema.json."""
        nodes_status: dict[str, Any] = {}
        retention_dt = (
            datetime.now(timezone.utc) + timedelta(days=self._worm_retention_days)
        ).isoformat().replace("+00:00", "Z")

        async def inspect_node(node: str) -> tuple[str, dict[str, Any]]:
            client = self._minio[node]
            worm = node in ("n2", "n3")
            try:
                objs = await asyncio.wait_for(
                    self._to_minio(_list_objects_sync, client),
                    timeout=3.0,
                )
                latest = [o for o in objs if o["is_latest"] and not o["is_delete_marker"]]
                total_size = sum(o["size"] for o in objs)
                self.node_healthy[node] = True
                self._metrics.storage_healthy.labels(node=node).set(1)
                return node, {
                    "healthy": True,
                    "object_count": len(latest),
                    "version_count": len(objs),
                    "size_bytes": total_size,
                    "replication_lag_seconds": self.node_lag_s[node],
                    "last_sync_at": self.node_last_sync[node],
                    "object_lock_mode": "COMPLIANCE" if worm else None,
                    "retention_until": retention_dt if worm else None,
                }
            except Exception:  # noqa: BLE001
                self.node_healthy[node] = False
                self._metrics.storage_healthy.labels(node=node).set(0)
                return node, {
                    "healthy": False,
                    "object_count": 0,
                    "version_count": 0,
                    "size_bytes": 0,
                    "replication_lag_seconds": self.node_lag_s[node],
                    "last_sync_at": self.node_last_sync[node],
                    "object_lock_mode": "COMPLIANCE" if worm else None,
                    "retention_until": retention_dt if worm else None,
                }

        results = await asyncio.gather(*(inspect_node(n) for n in NODES))
        for node, payload in results:
            nodes_status[node] = payload
        return {"timestamp": _utc_now_iso(), "nodes": nodes_status}


class IntegrityVerifier:
    """Vérifie périodiquement la chaîne de garde, le journal d'audit et les objets N1."""

    def __init__(
        self,
        pool: Any,
        minio_clients: dict[str, Minio],
        replication: ReplicationManager,
        audit_logger: audit.AuditLogger,
        metrics_obj: Any,
        interval_seconds: int = 10,
    ) -> None:
        self._pool = pool
        self._minio = minio_clients
        self._rep = replication
        self._audit = audit_logger
        self._metrics = metrics_obj
        # Intervalle ≤ 4 s pour détecter toute corruption en moins de 15 s
        self._interval = max(1, min(interval_seconds, 4))
        self._task: asyncio.Task[Any] | None = None
        self._verify_lock = asyncio.Lock()
        self._stopped = False

        self.last_verified_at: str | None = None
        self.last_custody_valid: bool | None = None
        self.last_audit_valid: bool | None = None
        self.last_duration_s: float = 0.0
        self._verified_custody_seq: int = 0
        self._verified_custody_hash: str = hklib.GENESIS_HASH
        self._verified_audit_seq: int = 0
        self._verified_audit_hash: str = hklib.GENESIS_HASH
        self._clean_n1_cache: dict[str, tuple[str, str]] = {}  # bid -> (obj_key, expected_etag)

    def start(self) -> None:
        self._stopped = False
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._stopped = True
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def _loop(self) -> None:
        await asyncio.sleep(1.0)
        while not self._stopped:
            try:
                await self.verify_now(full=False)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(self._interval)

    async def _verify_custody_chain(self, conn: Any, *, full: bool = True) -> bool:
        after_seq = 0 if full else self._verified_custody_seq
        expected_prev = hklib.GENESIS_HASH if full else self._verified_custody_hash
        cur = await conn.execute(
            "SELECT seq, batch_id::text, payload_hash, merkle_root, created_at, source_module, "
            "pow_nonce, pow_difficulty, previous_hash, current_hash "
            "FROM custody WHERE seq > %s ORDER BY seq ASC",
            (after_seq,),
        )
        rows = await cur.fetchall()
        last_seq = after_seq
        for seq, bid, ph, mr, ca, sm, nonce, diff, prev_h, curr_h in rows:
            if prev_h != expected_prev:
                return False
            recomputed = hklib.custody_hash(prev_h, bid, ph, mr, ca, sm, int(nonce), int(diff))
            if recomputed != curr_h:
                return False
            expected_prev = curr_h
            last_seq = int(seq)
        self._verified_custody_seq = last_seq
        self._verified_custody_hash = expected_prev
        return True

    async def _fetch_authoritative_object(
        self, batch_id: str, key: str, expected_sha: str
    ) -> tuple[bytes | None, str]:
        """Lit la copie saine depuis N2 (repli sur N3 si N2 indisponible), jamais N1."""
        for source in ("n2", "n3"):
            try:
                data = await self._rep._to_minio(_get_bytes, self._minio[source], key)
                if hklib.sha256_hex(data) == expected_sha:
                    return data, source
            except Exception:  # noqa: BLE001
                continue
        return None, ""

    async def _repair_object(
        self,
        *,
        batch_id: str,
        object_key: str,
        expected_sha: str,
        found_sha: str | None,
        is_primary_object: bool,
    ) -> bool:
        if is_primary_object:
            self._metrics.integrity_incidents.inc()
            async with self._pool.connection() as conn:
                cur = await conn.execute(
                    "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256, status) "
                    "VALUES (%s, 'n1', %s, %s, %s, 'open') RETURNING id",
                    (batch_id, object_key, expected_sha, found_sha),
                )
                (incident_id,) = await cur.fetchone()
                await conn.execute(
                    "UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s",
                    (batch_id,),
                )
            await self._audit.append(
                self._pool,
                action="integrity_incident",
                result="failed",
                details={
                    "batch_id": batch_id,
                    "node": "n1",
                    "object_key": object_key,
                    "expected_sha256": expected_sha[:16],
                    "found_sha256": (found_sha or "missing")[:16],
                },
            )
        else:
            incident_id = None

        healthy_bytes, source_node = await self._fetch_authoritative_object(batch_id, object_key, expected_sha)
        if healthy_bytes is None:
            if incident_id is not None:
                async with self._pool.connection() as conn:
                    await conn.execute(
                        "UPDATE integrity_incidents SET status = 'failed' WHERE id = %s",
                        (incident_id,),
                    )
                    await conn.execute(
                        "UPDATE custody SET integrity_status = 'failed' WHERE batch_id = %s",
                        (batch_id,),
                    )
            return False

        new_etag = await self._rep._to_minio(_put_bytes, self._minio["n1"], object_key, healthy_bytes)
        if is_primary_object:
            self._rep.expected_etags[object_key] = new_etag
            # Toujours réparer aussi le manifeste associé sur N1 si besoin
            self._metrics.restorations.labels(source=source_node, target="n1").inc()
            async with self._pool.connection() as conn:
                await conn.execute(
                    "UPDATE integrity_incidents SET status = 'restored', resolved_at = now() WHERE id = %s",
                    (incident_id,),
                )
                await conn.execute(
                    "UPDATE custody SET integrity_status = 'restored', last_verified_at = now(), "
                    "storage = jsonb_set(storage, '{n1,etag}', to_jsonb(%s::text), true) "
                    "WHERE batch_id = %s",
                    (new_etag, batch_id),
                )
            await self._audit.append(
                self._pool,
                action="restore",
                result="success",
                details={
                    "batch_id": batch_id,
                    "source": source_node,
                    "target": "n1",
                    "object_key": object_key,
                },
            )
        return True

    async def verify_now(self, full: bool = True) -> dict[str, Any]:
        async with self._verify_lock:
            started = time.perf_counter()
            verified_count = 0
            incidents_detected = 0
            restored_count = 0

            async with self._pool.connection() as conn:
                custody_ok = await self._verify_custody_chain(conn, full=full)
                if full:
                    audit_ok, a_seq, a_hash = await audit.verify_audit_chain_incremental(conn, 0, hklib.GENESIS_HASH)
                else:
                    audit_ok, a_seq, a_hash = await audit.verify_audit_chain_incremental(
                        conn, self._verified_audit_seq, self._verified_audit_hash
                    )
                if audit_ok:
                    self._verified_audit_seq = a_seq
                    self._verified_audit_hash = a_hash
                self.last_custody_valid = custody_ok
                self.last_audit_valid = audit_ok
                self._metrics.chain_valid.labels(chain="custody").set(1 if custody_ok else 0)
                self._metrics.chain_valid.labels(chain="audit").set(1 if audit_ok else 0)

                if full:
                    self._clean_n1_cache.clear()
                    cur = await conn.execute(
                        "SELECT batch_id::text, storage, integrity_status FROM custody "
                        "WHERE storage ? 'n1' OR storage ? 'n2' OR storage ? 'n3' "
                        "ORDER BY received_at DESC"
                    )
                    all_rows = await cur.fetchall()
                else:
                    all_rows = []
                    for q in (
                        "SELECT batch_id::text, storage, integrity_status FROM custody "
                        "WHERE last_verified_at IS NULL AND (storage ? 'n1' OR storage ? 'n2') "
                        "ORDER BY received_at DESC LIMIT 3",
                        "SELECT batch_id::text, storage, integrity_status FROM custody "
                        "WHERE storage ? 'n1' OR storage ? 'n2' "
                        "ORDER BY last_verified_at ASC NULLS FIRST LIMIT 3",
                    ):
                        cur = await conn.execute(q)
                        all_rows.extend(await cur.fetchall())

            # Détection rapide sur TOUS les objets N1 via list_objects (ETag/taille)
            flagged_batch_ids: set[str] = set()
            n1_index: dict[str, dict[str, Any]] = {}
            try:
                n1_objs = await self._rep._to_minio(_list_latest_sync, self._minio["n1"])
                for item in n1_objs:
                    n1_index[item["name"]] = item
            except Exception:  # noqa: BLE001
                n1_objs = []

            if n1_index:
                if not full and self._clean_n1_cache:
                    # Vérifie d'abord les lots déjà connus en mémoire (0 requête SQL)
                    for bid, (obj_key, expected_etag) in list(self._clean_n1_cache.items()):
                        actual = n1_index.get(obj_key)
                        man_key = f"manifests/{bid}.json"
                        if actual is None or (expected_etag and actual["etag"] != expected_etag) or man_key not in n1_index:
                            flagged_batch_ids.add(bid)
                    # Ne récupère de la base que les nouveaux lots pas encore mis en cache
                    async with self._pool.connection() as conn:
                        cur = await conn.execute(
                            "SELECT batch_id::text, storage FROM custody "
                            "WHERE storage ? 'n1' AND NOT (batch_id::text = ANY(%s))",
                            (list(self._clean_n1_cache.keys()),),
                        )
                        stored_rows = await cur.fetchall()
                else:
                    async with self._pool.connection() as conn:
                        cur = await conn.execute(
                            "SELECT batch_id::text, storage FROM custody WHERE storage ? 'n1'"
                        )
                        stored_rows = await cur.fetchall()
                for bid, storage in stored_rows:
                    n1_meta = storage.get("n1") or {}
                    obj_key = n1_meta.get("key") or f"batches/{bid}.json"
                    man_key = n1_meta.get("manifest_key") or f"manifests/{bid}.json"
                    expected_etag = self._rep.expected_etags.get(obj_key) or n1_meta.get("etag") or ""
                    actual = n1_index.get(obj_key)
                    if actual is None or (expected_etag and actual["etag"] != expected_etag) or man_key not in n1_index:
                        flagged_batch_ids.add(bid)
                    elif expected_etag:
                        self._clean_n1_cache[bid] = (obj_key, expected_etag)

            # Fusionne les lots signalés avec l'échantillon rotatif pour relecture SHA-256 réelle
            candidates: dict[str, tuple[dict[str, Any], str]] = {
                bid: (storage, st) for bid, storage, st in all_rows
            }
            if flagged_batch_ids:
                missing_flagged = [b for b in flagged_batch_ids if b not in candidates]
                if missing_flagged:
                    async with self._pool.connection() as conn:
                        cur = await conn.execute(
                            "SELECT batch_id::text, storage, integrity_status FROM custody "
                            "WHERE batch_id::text = ANY(%s)",
                            (missing_flagged,),
                        )
                        for bid, storage, st in await cur.fetchall():
                            candidates[bid] = (storage, st)

            sem = asyncio.Semaphore(16)
            verified_ok_bids: list[str] = []

            async def verify_one(bid: str, storage: dict[str, Any], current_status: str) -> None:
                nonlocal verified_count, incidents_detected, restored_count
                ref_meta = storage.get("n2") or storage.get("n3") or storage.get("n1") or {}
                obj_key = ref_meta.get("key") or f"batches/{bid}.json"
                man_key = ref_meta.get("manifest_key") or f"manifests/{bid}.json"
                expected_sha = ref_meta.get("sha256")
                expected_man_sha = ref_meta.get("manifest_sha256")
                if not expected_sha:
                    return

                async with sem:
                    found_sha: str | None = None
                    corrupt = False
                    try:
                        data = await self._rep._to_minio(_get_bytes, self._minio["n1"], obj_key)
                        found_sha = hklib.sha256_hex(data)
                        if found_sha != expected_sha:
                            corrupt = True
                    except Exception:  # noqa: BLE001
                        corrupt = True

                    verified_count += 1
                    self._metrics.integrity_objects_verified.inc()

                    if corrupt:
                        incidents_detected += 1
                        ok = await self._repair_object(
                            batch_id=bid,
                            object_key=obj_key,
                            expected_sha=expected_sha,
                            found_sha=found_sha,
                            is_primary_object=True,
                        )
                        if ok:
                            restored_count += 1
                            new_etag = self._rep.expected_etags.get(obj_key)
                            if new_etag:
                                self._clean_n1_cache[bid] = (obj_key, new_etag)
                            else:
                                self._clean_n1_cache.pop(bid, None)
                    elif current_status != "restored":
                        verified_ok_bids.append(bid)
                    else:
                        verified_ok_bids.append(bid)

                    # Vérifie et répare aussi le manifeste associé sur N1 silencieusement si altéré
                    if expected_man_sha:
                        man_corrupt = False
                        try:
                            mdata = await self._rep._to_minio(_get_bytes, self._minio["n1"], man_key)
                            if hklib.sha256_hex(mdata) != expected_man_sha:
                                man_corrupt = True
                        except Exception:  # noqa: BLE001
                            man_corrupt = True
                        if man_corrupt:
                            await self._repair_object(
                                batch_id=bid,
                                object_key=man_key,
                                expected_sha=expected_man_sha,
                                found_sha=None,
                                is_primary_object=False,
                            )

            await asyncio.gather(
                *(verify_one(bid, storage, st) for bid, (storage, st) in candidates.items())
            )

            if verified_ok_bids:
                async with self._pool.connection() as conn:
                    await conn.execute(
                        "UPDATE custody SET "
                        "integrity_status = CASE WHEN integrity_status = 'restored' THEN 'restored' ELSE 'valid' END, "
                        "last_verified_at = now() "
                        "WHERE batch_id::text = ANY(%s)",
                        (verified_ok_bids,),
                    )

            duration = time.perf_counter() - started
            self.last_duration_s = round(duration, 4)
            self.last_verified_at = _utc_now_iso()
            self._metrics.integrity_last_verification.set(time.time())
            self._metrics.integrity_verification_seconds.observe(duration)

            return {
                "timestamp": self.last_verified_at,
                "duration_seconds": self.last_duration_s,
                "objects_verified": verified_count,
                "incidents_detected": incidents_detected,
                "restorations": restored_count,
                "chains": {"custody": custody_ok, "audit": audit_ok},
            }

    async def get_status(self) -> dict[str, Any]:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT "
                "  (SELECT count(*) FROM integrity_incidents WHERE status = 'open'), "
                "  (SELECT count(*) FROM integrity_incidents), "
                "  (SELECT count(*) FROM integrity_incidents WHERE status = 'restored')"
            )
            open_inc, total_inc, restored_inc = await cur.fetchone()
            cur = await conn.execute(
                "SELECT id, detected_at, batch_id::text, node, object_key, "
                "expected_sha256, found_sha256, status, resolved_at "
                "FROM integrity_incidents ORDER BY id DESC LIMIT 20"
            )
            rows = await cur.fetchall()

        incidents = [
            {
                "id": int(iid),
                "detected_at": det.isoformat().replace("+00:00", "Z"),
                "batch_id": bid,
                "node": node,
                "object_key": okey,
                "expected_sha256": exp,
                "found_sha256": found,
                "status": st,
                "resolved_at": res.isoformat().replace("+00:00", "Z") if res else None,
            }
            for iid, det, bid, node, okey, exp, found, st, res in rows
        ]
        return {
            "last_verified_at": self.last_verified_at,
            "interval_seconds": self._interval,
            "last_duration_seconds": self.last_duration_s,
            "chains": {
                "custody": self.last_custody_valid,
                "audit": self.last_audit_valid,
            },
            "incidents": {
                "open": int(open_inc or 0),
                "total": int(total_inc or 0),
                "restored": int(restored_inc or 0),
                "recent": incidents,
            },
        }
