"""Journal d'audit chaîné (table audit_log) sans donnée personnelle en clair."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from . import hklib


def compute_audit_hash(
    previous_hash: str,
    action: str,
    role: str | None,
    case_id: str | None,
    reason: str | None,
    result: str,
    details: dict[str, Any],
) -> str:
    """Calcule le maillon SHA-256 déterministe d'une entrée audit_log."""
    payload = {
        "action": action,
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "result": result,
        "details": details,
    }
    raw = previous_hash.encode("utf-8") + b":" + hklib.canonical_json(payload)
    return hklib.sha256_hex(raw)


class AuditLogger:
    """Écrivain sérialisé pour garantir une chaîne audit_log sans aucune rupture."""

    def __init__(self, metrics_obj: Any = None) -> None:
        self._lock = asyncio.Lock()
        self._metrics = metrics_obj
        self._last_hash: str | None = None

    async def _ensure_head(self, conn: Any) -> str:
        if self._last_hash is not None:
            return self._last_hash
        cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        row = await cur.fetchone()
        self._last_hash = row[0] if row else hklib.GENESIS_HASH
        return self._last_hash

    async def append(
        self,
        pool: Any,
        *,
        action: str,
        result: str,
        role: str | None = None,
        case_id: str | None = None,
        reason: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> tuple[int, str]:
        safe_details = details or {}
        async with self._lock:
            async with pool.connection() as conn:
                async with conn.transaction():
                    prev = await self._ensure_head(conn)
                    curr = compute_audit_hash(prev, action, role, case_id, reason, result, safe_details)
                    cur = await conn.execute(
                        "INSERT INTO audit_log (action, role, case_id, reason, result, details, previous_hash, current_hash) "
                        "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s) RETURNING seq",
                        (action, role, case_id, reason, result, json.dumps(safe_details, ensure_ascii=False), prev, curr),
                    )
                    (seq,) = await cur.fetchone()
                    self._last_hash = curr
            if self._metrics is not None:
                self._metrics.audit_entries.labels(action=action, result=result).inc()
            return int(seq), curr


async def verify_audit_chain_incremental(
    conn: Any, after_seq: int = 0, start_hash: str = hklib.GENESIS_HASH
) -> tuple[bool, int, str]:
    """Vérifie incrémentalement audit_log depuis after_seq."""
    cur = await conn.execute(
        "SELECT seq, action, role, case_id, reason, result, details, previous_hash, current_hash "
        "FROM audit_log WHERE seq > %s ORDER BY seq ASC",
        (after_seq,),
    )
    rows = await cur.fetchall()
    expected_prev = start_hash
    last_seq = after_seq
    for seq, action, role, case_id, reason, result, details, prev_hash, curr_hash in rows:
        if prev_hash != expected_prev:
            return False, last_seq, expected_prev
        parsed_details = details if isinstance(details, dict) else json.loads(details)
        expected_curr = compute_audit_hash(prev_hash, action, role, case_id, reason, result, parsed_details)
        if expected_curr != curr_hash:
            return False, last_seq, expected_prev
        expected_prev = curr_hash
        last_seq = int(seq)
    return True, last_seq, expected_prev


async def verify_audit_chain(conn: Any) -> bool:
    """Recalcule et vérifie l'intégrité complète du journal audit_log."""
    ok, _, _ = await verify_audit_chain_incremental(conn, 0, hklib.GENESIS_HASH)
    return ok
