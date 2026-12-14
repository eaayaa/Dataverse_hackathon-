"""Exécution multi-cœur (sans contention GIL) de validation, chiffrement et préparation."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

import psycopg

try:
    from _json import encode_basestring as _encode_json_str
except ImportError:  # pragma: no cover
    from json.encoder import encode_basestring as _encode_json_str

from . import hklib
from .crypto_privacy import (
    SubjectKeyManager,
    cached_pseudonym,
    encrypt_personal_fast,
    redact_secrets,
    scrub_pii_in_text,
)
from .validation import KeyCache, SlidingWindowPoW, validate_batch_ordered

_EXPECTED_FINGERPRINT: str = ""
_HMAC_KEY: str = ""
_DB_DSN: str = ""
_KEY_CACHE: KeyCache | None = None
_SUBJECT_KEYS: SubjectKeyManager | None = None
_DB_CONN: psycopg.Connection[Any] | None = None
_EMPTY_SEEN: set[str] = set()
_PSEUDO_MAP: dict[str, str] = {}
_HMAC_KEY_BYTES: bytes = b""


def init_worker(expected_fingerprint: str, hmac_key: str, db_dsn: str = "", master_key: str = "") -> None:
    """Initialise l'état par processus worker."""
    global _EXPECTED_FINGERPRINT, _HMAC_KEY, _HMAC_KEY_BYTES, _DB_DSN, _KEY_CACHE, _SUBJECT_KEYS, _DB_CONN, _PSEUDO_MAP
    _EXPECTED_FINGERPRINT = expected_fingerprint.lower()
    _HMAC_KEY = hmac_key
    _HMAC_KEY_BYTES = hmac_key.encode("utf-8")
    _DB_DSN = db_dsn
    _KEY_CACHE = KeyCache(max_entries=256)
    _SUBJECT_KEYS = SubjectKeyManager(master_key) if master_key else None
    _DB_CONN = None
    _PSEUDO_MAP.clear()


def _fast_pseudo(val: str) -> str:
    cached = _PSEUDO_MAP.get(val)
    if cached is not None:
        return cached
    import hmac as _hmac
    p = _hmac.new(_HMAC_KEY_BYTES, val.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    if len(_PSEUDO_MAP) >= 65536:
        _PSEUDO_MAP.clear()
    _PSEUDO_MAP[val] = p
    return p


def _get_sync_conn() -> psycopg.Connection[Any]:
    global _DB_CONN
    if _DB_CONN is None or _DB_CONN.closed:
        _DB_CONN = psycopg.Connection.connect(_DB_DSN, autocommit=True)
    return _DB_CONN


def _ensure_ciphers_sync(subject_keys: SubjectKeyManager, subject_pseudos: set[str]) -> dict[str, Any]:
    ciphers = subject_keys.get_cached_ciphers(subject_pseudos)
    if ciphers is not None:
        return ciphers
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from .crypto_privacy import unwrap_dek, wrap_dek

    missing = [sp for sp in subject_pseudos if sp not in subject_keys._ciphers]
    if missing:
        conn = _get_sync_conn()
        candidates = [(sp, wrap_dek(subject_keys._kek, sp, os.urandom(32))) for sp in missing]
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s) "
                "ON CONFLICT (subject_pseudo) DO NOTHING",
                candidates,
            )
            cur.execute(
                "SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                (missing,),
            )
            for sp, wrapped, destroyed_at in cur.fetchall():
                if wrapped is None or destroyed_at is not None:
                    subject_keys._cache[sp] = None
                    subject_keys._ciphers[sp] = None
                else:
                    dek = unwrap_dek(subject_keys._kek, sp, bytes(wrapped))
                    subject_keys._cache[sp] = dek
                    subject_keys._ciphers[sp] = AESGCM(dek)
    return {sp: subject_keys._ciphers.get(sp) for sp in subject_pseudos}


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


def process_raw_batch(
    raw_body: bytes,
    pow_bits_hint: int,
    erased_pseudos: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Parse JSON, exécute contrôles 1..6, calcule Merkle, scelle AES-GCM et construit TSV/blobs."""
    try:
        body = json.loads(raw_body.decode("utf-8"), parse_constant=_reject_nan)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {
            "status": "json_error",
            "log_count": 0,
            "source_module": "unknown",
            "batch_id": None,
            "cause": "structure",
            "http_code": 422,
            "detail": "JSON invalide",
        }

    is_dict = isinstance(body, dict)
    raw_logs = body.get("logs") if is_dict else None
    log_count = len(raw_logs) if isinstance(raw_logs, list) else 0
    raw_sm = body.get("source_module") if is_dict else None
    sm_pseudo = raw_sm[:64] if isinstance(raw_sm, str) and raw_sm else "unknown"
    raw_bid = body.get("batch_id") if is_dict else None
    bid_rej = raw_bid[:64] if isinstance(raw_bid, str) else None

    if _KEY_CACHE is None:
        init_worker(_EXPECTED_FINGERPRINT, _HMAC_KEY, _DB_DSN)
    assert _KEY_CACHE is not None

    fixed_pow = SlidingWindowPoW(threshold_events=0 if pow_bits_hint >= 8 else 10_000_000)
    if pow_bits_hint >= 8:
        fixed_pow.record(1)

    validated, failure, _snap, pow_passed = validate_batch_ordered(
        body,
        expected_fingerprint=_EXPECTED_FINGERPRINT,
        pow_window=fixed_pow,
        key_cache=_KEY_CACHE,
        seen_batch_ids=_EMPTY_SEEN,
    )

    if failure is not None or validated is None:
        assert failure is not None
        pow_tuple = None
        if failure.cause != "structure" and is_dict:
            pow_tuple = (body["pow_challenge"], body["payload_hash"], body["pow_nonce"])
        return {
            "status": "fail",
            "log_count": log_count,
            "structure_ok": failure.cause != "structure",
            "pow_passed": pow_passed,
            "pow_tuple": pow_tuple,
            "source_module": sm_pseudo,
            "batch_id": bid_rej,
            "cause": failure.cause,
            "http_code": failure.http_code,
            "detail": failure.detail,
        }

    batch = validated.batch
    batch_id = batch["batch_id"]
    logs = batch["logs"]
    hmac_key = _HMAC_KEY

    leaves_bytes = validated.leaves_bytes
    leaves_hex = [leaf.hex() for leaf in leaves_bytes]
    m_root = hklib.merkle_root(leaves_bytes)

    redaction_totals = {"token": 0, "password": 0, "cookie": 0, "key": 0}
    subject_pseudos: set[str] = set()
    cleaned_rows: list[tuple[Any, ...]] = []
    tsv_lines: list[str] = []

    pseudo_fn = _fast_pseudo
    redact_fn = redact_secrets
    scrub_fn = scrub_pii_in_text
    copy_esc = _copy_escape

    for idx, ev in enumerate(logs):
        sip = ev["src_ip"]
        dip = ev["dst_ip"]
        subj = ev["subject_id"]
        actor = ev["actor"]
        src_p = pseudo_fn(sip)
        dst_p = pseudo_fn(dip)
        subj_p = pseudo_fn(subj)
        act_p = pseudo_fn(actor)
        subject_pseudos.add(subj_p)

        masked, red_counts = redact_fn(ev["free_text"])
        if red_counts["token"] or red_counts["password"] or red_counts["cookie"] or red_counts["key"]:
            for kind, count in red_counts.items():
                if count:
                    redaction_totals[kind] += count
        masked = scrub_fn(masked, sip, dip, subj, actor, hmac_key)

        snode = ev["source_node"]
        act = ev["action"]
        lhex = leaves_hex[idx]
        lid = ev["log_id"]
        ts = ev["timestamp"]
        stype = ev["source_type"]
        st_code = ev["status"]
        etype = ev["event_type"]

        tsv_lines.append(
            f"{lid}\t{batch_id}\t{ts}\t{stype}\t"
            f"{copy_esc(snode)}\t{src_p}\t{dst_p}\t{subj_p}\t{act_p}\t"
            f"{copy_esc(act)}\t{st_code}\t{etype}\t"
            f"{copy_esc(masked)}\t{idx}\t{lhex}"
        )
        cleaned_rows.append(
            (
                lid, ts, stype, snode, src_p, dst_p, subj_p, act_p,
                act, st_code, etype, idx, lhex,
                sip, dip, subj, actor, masked,
            )
        )

    assert _SUBJECT_KEYS is not None
    for sp in erased_pseudos:
        _SUBJECT_KEYS.mark_erased(sp)
    ciphers = _ensure_ciphers_sync(_SUBJECT_KEYS, subject_pseudos)

    # Construit directement object_bytes & manifest_bytes sans allouer 500 dicts ni appels os.urandom répétés
    enc = _encode_json_str
    nonces = os.urandom(12 * len(cleaned_rows))
    ev_json_parts: list[str] = []
    for idx, (
        lid, ts, stype, snode, src_p, dst_p, subj_p, act_p,
        act, st_code, etype, lidx, lhex,
        raw_sip, raw_dip, raw_subj, raw_act, masked,
    ) in enumerate(cleaned_rows):
        cipher = ciphers.get(subj_p)
        if cipher is not None:
            off = idx * 12
            sealed_val = f'"{encrypt_personal_fast(cipher, nonces[off : off + 12], lid, raw_sip, raw_dip, raw_subj, raw_act, masked)}"'
        else:
            sealed_val = "null"
        ev_json_parts.append(
            f'{{"log_id":"{lid}","timestamp":"{ts}","source_type":"{stype}",'
            f'"source_node":{enc(snode)},"src_ip_pseudo":"{src_p}","dst_ip_pseudo":"{dst_p}",'
            f'"subject_pseudo":"{subj_p}","actor_pseudo":"{act_p}","action":{enc(act)},'
            f'"status":{st_code},"event_type":"{etype}","leaf_index":{lidx},'
            f'"leaf_hash":"{lhex}","sealed_payload":{sealed_val}}}'
        )

    object_bytes = (
        f'{{"batch_id":"{batch_id}","created_at":{enc(batch["created_at"])},'
        f'"source_module":{enc(batch["source_module"])},"payload_hash":"{batch["payload_hash"]}",'
        f'"merkle_root":"{m_root}","events":[{",".join(ev_json_parts)}]}}'
    ).encode("utf-8")
    object_sha256 = hashlib.sha256(object_bytes).hexdigest()

    leaves_json = '","'.join(leaves_hex)
    manifest_bytes = (
        f'{{"batch_id":"{batch_id}","created_at":{enc(batch["created_at"])},'
        f'"source_module":{enc(batch["source_module"])},"payload_hash":"{batch["payload_hash"]}",'
        f'"merkle_root":"{m_root}","merkle_leaves":["{leaves_json}"],'
        f'"object_key":"batches/{batch_id}.json","object_sha256":"{object_sha256}"}}'
    ).encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    return {
        "status": "ok",
        "log_count": len(logs),
        "pow_tuple": (batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"]),
        "meta": {
            "batch_id": batch_id,
            "source_module": batch["source_module"],
            "key_fingerprint": validated.key_fingerprint,
            "created_at": batch["created_at"],
            "event_count": len(logs),
            "payload_hash": batch["payload_hash"],
            "merkle_root": m_root,
            "pow_nonce": batch["pow_nonce"],
            "pow_difficulty": batch["pow_difficulty"],
        },
        "tsv_bytes": ("\n".join(tsv_lines) + "\n").encode("utf-8"),
        "object_bytes": object_bytes,
        "manifest_bytes": manifest_bytes,
        "object_sha256": object_sha256,
        "manifest_sha256": manifest_sha256,
        "redaction_totals": redaction_totals,
    }
