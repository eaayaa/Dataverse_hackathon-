"""Validation stricte des lots (7 contrôles ordonnés) et fenêtre glissante PoW."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

try:
    from _json import encode_basestring as _encode_json_str
except ImportError:  # pragma: no cover
    from json.encoder import encode_basestring as _encode_json_str

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import hklib

BATCH_KEYS = frozenset({
    "batch_id",
    "created_at",
    "source_module",
    "public_key",
    "payload_hash",
    "signature",
    "pow_challenge",
    "pow_nonce",
    "pow_difficulty",
    "logs",
})

EVENT_KEYS = frozenset({
    "log_id",
    "timestamp",
    "source_type",
    "source_node",
    "src_ip",
    "dst_ip",
    "subject_id",
    "actor",
    "action",
    "status",
    "free_text",
    "event_type",
})

SOURCE_TYPES = frozenset({"http", "ssh", "db"})
EVENT_TYPES = frozenset({"normal", "ddos", "brute_force", "sqli", "secret_leak"})

_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


@lru_cache(maxsize=16384)
def _parse_iso_cached(value: str) -> datetime | None:
    if len(value) < 19 or ("T" not in value and "t" not in value and " " not in value):
        return None
    try:
        normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def parse_iso_utc(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    return _parse_iso_cached(value)


def _valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and _UUID_RE.fullmatch(value) is not None


def _valid_str(value: Any, min_len: int, max_len: int) -> bool:
    return isinstance(value, str) and min_len <= len(value) <= max_len


def validate_batch_structure(batch: Any) -> tuple[bool, datetime | None, str]:
    """Contrôle 1 : conforme à batch.schema.json et event.schema.json, 1..500 événements."""
    if not isinstance(batch, dict):
        return False, None, "enveloppe JSON objet attendue"
    if set(batch.keys()) != BATCH_KEYS:
        return False, None, "champs d'enveloppe manquants ou superflus"
    if not _valid_uuid(batch["batch_id"]):
        return False, None, "batch_id UUID invalide"
    created_dt = parse_iso_utc(batch["created_at"])
    if created_dt is None:
        return False, None, "created_at ISO-8601 invalide"
    if not _valid_str(batch["source_module"], 1, 64):
        return False, None, "source_module invalide"
    pub = batch["public_key"]
    if not _valid_str(pub, 80, 1024) or not _B64_RE.fullmatch(pub):
        return False, None, "public_key invalide"
    ph = batch["payload_hash"]
    if not isinstance(ph, str) or not _HEX64_RE.fullmatch(ph):
        return False, None, "payload_hash invalide"
    sig = batch["signature"]
    if not _valid_str(sig, 80, 256) or not _B64_RE.fullmatch(sig):
        return False, None, "signature format invalide"
    if not _valid_str(batch["pow_challenge"], 8, 128):
        return False, None, "pow_challenge invalide"
    nonce = batch["pow_nonce"]
    if type(nonce) is not int or nonce < 0:
        return False, None, "pow_nonce invalide"
    diff = batch["pow_difficulty"]
    if type(diff) is not int or diff not in (6, 8):
        return False, None, "pow_difficulty invalide"

    logs = batch["logs"]
    if not isinstance(logs, list) or not (1 <= len(logs) <= 500):
        return False, None, "logs doit contenir 1 à 500 événements"

    parse_ts = _parse_iso_cached
    uuid_match = _UUID_RE.fullmatch
    src_types = SOURCE_TYPES
    ev_types = EVENT_TYPES
    for ev in logs:
        if type(ev) is not dict or len(ev) != 12:
            return False, None, "événement mal structuré"
        try:
            log_id = ev["log_id"]
            ts = ev["timestamp"]
            stype = ev["source_type"]
            snode = ev["source_node"]
            sip = ev["src_ip"]
            dip = ev["dst_ip"]
            subj = ev["subject_id"]
            act_or = ev["actor"]
            act = ev["action"]
            status = ev["status"]
            ft = ev["free_text"]
            etype = ev["event_type"]
        except KeyError:
            return False, None, "événement mal structuré"
        if type(log_id) is not str or len(log_id) != 36 or uuid_match(log_id) is None:
            return False, None, "log_id UUID invalide"
        if type(ts) is not str or parse_ts(ts) is None:
            return False, None, "timestamp événement invalide"
        if stype not in src_types:
            return False, None, "source_type invalide"
        if type(snode) is not str or not (1 <= len(snode) <= 64):
            return False, None, "source_node invalide"
        if type(sip) is not str or not (2 <= len(sip) <= 45) or type(dip) is not str or not (2 <= len(dip) <= 45):
            return False, None, "src_ip ou dst_ip invalide"
        if type(subj) is not str or not (1 <= len(subj) <= 128) or type(act_or) is not str or not (1 <= len(act_or) <= 128):
            return False, None, "subject_id ou actor invalide"
        if type(act) is not str or not (1 <= len(act) <= 512):
            return False, None, "action invalide"
        if type(status) is not int or not (0 <= status <= 599):
            return False, None, "status événement invalide"
        if type(ft) is not str or len(ft) > 4096:
            return False, None, "free_text invalide"
        if etype not in ev_types:
            return False, None, "event_type invalide"

    return True, created_dt, ""


def _canonical_event_bytes(ev: dict[str, Any]) -> bytes:
    """Sérialisation canonique UTF-8 exacte pour un événement validé (12 clés connues)."""
    enc = _encode_json_str
    return (
        f'{{"action":{enc(ev["action"])},"actor":{enc(ev["actor"])},'
        f'"dst_ip":{enc(ev["dst_ip"])},"event_type":"{ev["event_type"]}",'
        f'"free_text":{enc(ev["free_text"])},"log_id":"{ev["log_id"]}",'
        f'"source_node":{enc(ev["source_node"])},"source_type":"{ev["source_type"]}",'
        f'"src_ip":{enc(ev["src_ip"])},"status":{ev["status"]},'
        f'"subject_id":{enc(ev["subject_id"])},"timestamp":"{ev["timestamp"]}"}}'
    ).encode("utf-8")


class SlidingWindowPoW:
    """Fenêtre glissante de 1 000 ms pour la difficulté PoW adaptative (6 ou 8 bits)."""

    def __init__(self, threshold_events: int = 20000, window_seconds: float = 1.0) -> None:
        self._threshold = threshold_events
        self._window_seconds = window_seconds
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0

    def _prune(self, now: float) -> None:
        cutoff = now - self._window_seconds
        while self._entries and self._entries[0][0] < cutoff:
            _, count = self._entries.popleft()
            self._total -= count
        if self._total < 0:
            self._total = 0

    def record(self, event_count: int) -> tuple[int, int]:
        now = time.monotonic()
        self._prune(now)
        self._entries.append((now, event_count))
        self._total += event_count
        difficulty = 8 if self._total > self._threshold else 6
        return difficulty, self._total

    def refresh(self) -> tuple[int, int]:
        now = time.monotonic()
        self._prune(now)
        difficulty = 8 if self._total > self._threshold else 6
        return difficulty, self._total


class KeyCache:
    """Cache borné des clés publiques ECDSA P-256 décodées."""

    def __init__(self, max_entries: int = 128) -> None:
        self._max = max_entries
        self._items: dict[str, tuple[str, ec.EllipticCurvePublicKey]] = {}

    def resolve(self, public_key_b64: str) -> tuple[str, ec.EllipticCurvePublicKey] | None:
        cached = self._items.get(public_key_b64)
        if cached is not None:
            return cached
        try:
            fp = hklib.key_fingerprint(public_key_b64)
            key = hklib.load_public_key(public_key_b64)
        except (ValueError, binascii.Error):
            return None
        if len(self._items) >= self._max:
            self._items.clear()
        self._items[public_key_b64] = (fp, key)
        return fp, key


@dataclass(frozen=True)
class ValidationFailure:
    http_code: int
    cause: str
    detail: str


@dataclass
class ValidatedBatch:
    batch: dict[str, Any]
    created_dt: datetime
    canonical_logs: bytes
    leaves_bytes: list[bytes]
    key_fingerprint: str
    required_pow_bits: int


def validate_batch_ordered(
    batch: Any,
    *,
    expected_fingerprint: str,
    pow_window: SlidingWindowPoW,
    key_cache: KeyCache,
    seen_batch_ids: set[str],
    clock_skew_seconds: float = 120.0,
    now_utc: datetime | None = None,
) -> tuple[ValidatedBatch | None, ValidationFailure | None, tuple[int, int] | None, bool | None]:
    """Exécute les 7 contrôles dans l'ordre exact de SUJET.md.

    Retourne (validated, failure, pow_snapshot, pow_passed).
    """
    # 1. Structure -> 422
    ok, created_dt, err = validate_batch_structure(batch)
    if not ok or created_dt is None:
        return None, ValidationFailure(422, "structure", err), None, None

    # 2. Preuve de travail sur le payload_hash annoncé -> 429
    required_bits, window_events = pow_window.record(len(batch["logs"]))
    pow_snapshot = (required_bits, window_events)
    if not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], required_bits):
        return None, ValidationFailure(429, "pow", f"PoW insuffisant (< {required_bits} bits)"), pow_snapshot, False

    # 3. Hash canonique de logs (sérialisation unique réutilisée pour Merkle + signature) -> 422
    try:
        enc_fn = _canonical_event_bytes
        sha256_fn = hashlib.sha256
        event_canonicals = [enc_fn(ev) for ev in batch["logs"]]
        canonical_logs = b"[" + b",".join(event_canonicals) + b"]"
    except (TypeError, ValueError):
        return None, ValidationFailure(422, "hash", "JSON non canonique (NaN/Infinity)"), pow_snapshot, True
    if hashlib.sha256(canonical_logs).hexdigest() != batch["payload_hash"]:
        return None, ValidationFailure(422, "hash", "payload_hash différent du SHA-256 canonique"), pow_snapshot, True
    leaves_bytes = [sha256_fn(b).digest() for b in event_canonicals]

    # 4. Empreinte de clé publique -> 403
    resolved = key_cache.resolve(batch["public_key"])
    if resolved is None:
        return None, ValidationFailure(403, "key", "clé publique ECDSA P-256 invalide"), pow_snapshot, True
    fp, pub_key = resolved
    if not hmac.compare_digest(fp, expected_fingerprint):
        return None, ValidationFailure(403, "key", "empreinte de clé non autorisée"), pow_snapshot, True

    # 5. Signature ECDSA P-256/SHA-256 sur les octets canoniques -> 403
    try:
        sig_bytes = base64.b64decode(batch["signature"], validate=True)
        pub_key.verify(sig_bytes, canonical_logs, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, binascii.Error):
        return None, ValidationFailure(403, "signature", "signature ECDSA invalide"), pow_snapshot, True

    # 6. Fraîcheur de created_at (±120 s) -> 422
    ref_now = now_utc or datetime.now(timezone.utc)
    if abs((ref_now - created_dt).total_seconds()) > clock_skew_seconds:
        return None, ValidationFailure(422, "clock", "horodatage hors fenêtre (±120 s)"), pow_snapshot, True

    # 7. Rejeu (batch_id déjà accepté) -> 409
    if batch["batch_id"] in seen_batch_ids:
        return None, ValidationFailure(409, "replay", "batch_id déjà accepté"), pow_snapshot, True

    return (
        ValidatedBatch(
            batch=batch,
            created_dt=created_dt,
            canonical_logs=canonical_logs,
            leaves_bytes=leaves_bytes,
            key_fingerprint=fp,
            required_pow_bits=required_bits,
        ),
        None,
        pow_snapshot,
        True,
    )
