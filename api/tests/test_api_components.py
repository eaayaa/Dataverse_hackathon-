"""Tests unitaires des composants de sécurité, vie privée et validation (HK 2026 keycare)."""

from __future__ import annotations

import base64
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import audit, hklib  # noqa: E402
from app.crypto_privacy import (  # noqa: E402
    decrypt_personal_payload,
    derive_kek,
    encrypt_personal_payload,
    redact_secrets,
    unwrap_dek,
    wrap_dek,
)
from app.storage import _as_bool  # noqa: E402
from app.validation import KeyCache, SlidingWindowPoW, _canonical_event_bytes, validate_batch_ordered  # noqa: E402

# Regex exacte de monitoring/exporters/postgres-queries.yaml (hk_db_secret_scan)
SQL_SECRET_SCAN_RE = re.compile(
    r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*[^\s\[]|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})",
    re.IGNORECASE,
)


def _make_signed_batch(
    *,
    private_key: ec.EllipticCurvePrivateKey,
    created_at: datetime | None = None,
    difficulty: int = 6,
    tamper_hash: bool = False,
    tamper_sig: bool = False,
    invalid_pow: bool = False,
    batch_id: str = "11111111-1111-4111-8111-111111111111",
) -> dict:
    dt = created_at or datetime.now(timezone.utc)
    logs = [
        {
            "log_id": "22222222-2222-4222-8222-222222222222",
            "timestamp": dt.isoformat().replace("+00:00", "Z"),
            "source_type": "http",
            "source_node": "node-01",
            "src_ip": "198.51.100.10",
            "dst_ip": "203.0.113.20",
            "subject_id": "subject-001",
            "actor": "user-001",
            "action": "read_profile",
            "status": 200,
            "free_text": "test normal",
            "event_type": "normal",
        }
    ]
    canonical = hklib.canonical_json(logs)
    ph = hklib.sha256_hex(canonical)
    if tamper_hash:
        ph = "f" * 64
    pub_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    sig = private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    if tamper_sig:
        sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])
    challenge = "hk2026-test-challenge"
    nonce = 0
    if invalid_pow:
        while hklib.pow_ok(challenge, ph, nonce, 6):
            nonce += 1
    else:
        while not hklib.pow_ok(challenge, ph, nonce, difficulty):
            nonce += 1
    return {
        "batch_id": batch_id,
        "created_at": dt.isoformat().replace("+00:00", "Z"),
        "source_module": "pytest-gen",
        "public_key": base64.b64encode(pub_der).decode("ascii"),
        "payload_hash": ph,
        "signature": base64.b64encode(sig).decode("ascii"),
        "pow_challenge": challenge,
        "pow_nonce": nonce,
        "pow_difficulty": difficulty,
        "logs": logs,
    }


def test_secret_redaction_covers_all_families_and_passes_sql_scan():
    samples = [
        ("debug: Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9", "token"),
        ("login failed for admin password=HKDEV-pass-1001!", "password"),
        ("upstream error, Cookie: session_id=HKDEV-cookie-1002; Path=/; HttpOnly", "cookie"),
        ("config dump api_key=HKDEV-apikey-1003-sk_test_51Hx", "key"),
        ("stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-1004 -----END PRIVATE KEY-----", "key"),
        ("aws AKIAIOSFODNN7EXAMPLE secret=mytopsecret https://alice:s3cr3t@db.local", "key"),
    ]
    for raw, expected_kind in samples:
        masked, counts = redact_secrets(raw)
        assert counts[expected_kind] >= 1, f"{expected_kind} non compté dans: {raw}"
        assert "HKDEV" not in masked
        assert not SQL_SECRET_SCAN_RE.search(masked), f"suspect restant: {masked}"


def test_ordered_seven_controls_and_priority():
    priv = ec.generate_private_key(ec.SECP256R1())
    other = ec.generate_private_key(ec.SECP256R1())
    pub_der = priv.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    expected_fp = hklib.sha256_hex(pub_der)

    # 1. Structure -> 422
    _, fail, _, _ = validate_batch_ordered(
        {"batch_id": "bad"},
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids=set(),
    )
    assert fail and fail.http_code == 422 and fail.cause == "structure"

    # 2. Cumul PoW invalide + vieille date + mauvaise signature -> PoW (429) doit passer en premier
    multi_bad = _make_signed_batch(
        private_key=other,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=10),
        invalid_pow=True,
        tamper_sig=True,
    )
    _, fail, _, pow_ok = validate_batch_ordered(
        multi_bad,
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids=set(),
    )
    assert pow_ok is False
    assert fail and fail.http_code == 429 and fail.cause == "pow"

    # 3. Hash altéré (avec PoW recalculé) -> 422 hash
    bad_hash = _make_signed_batch(private_key=priv, tamper_hash=True)
    _, fail, _, _ = validate_batch_ordered(
        bad_hash,
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids=set(),
    )
    assert fail and fail.http_code == 422 and fail.cause == "hash"

    # 4. Autre clé valide -> 403 key
    other_key_batch = _make_signed_batch(private_key=other)
    _, fail, _, _ = validate_batch_ordered(
        other_key_batch,
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids=set(),
    )
    assert fail and fail.http_code == 403 and fail.cause == "key"

    # 5. Signature invalide -> 403 signature
    bad_sig = _make_signed_batch(private_key=priv, tamper_sig=True)
    _, fail, _, _ = validate_batch_ordered(
        bad_sig,
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids=set(),
    )
    assert fail and fail.http_code == 403 and fail.cause == "signature"

    # 6. Horloge décalée -> 422 clock
    old_batch = _make_signed_batch(
        private_key=priv,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    _, fail, _, _ = validate_batch_ordered(
        old_batch,
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids=set(),
    )
    assert fail and fail.http_code == 422 and fail.cause == "clock"

    # 7. Rejeu -> 409 replay
    good = _make_signed_batch(private_key=priv)
    ok_batch, fail, _, _ = validate_batch_ordered(
        good,
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids=set(),
    )
    assert ok_batch is not None and fail is None
    _, fail, _, _ = validate_batch_ordered(
        good,
        expected_fingerprint=expected_fp,
        pow_window=SlidingWindowPoW(),
        key_cache=KeyCache(),
        seen_batch_ids={good["batch_id"]},
    )
    assert fail and fail.http_code == 409 and fail.cause == "replay"


def test_sliding_window_pow_threshold():
    win = SlidingWindowPoW(threshold_events=20000, window_seconds=1.0)
    diff, total = win.record(15000)
    assert diff == 6 and total == 15000
    diff, total = win.record(6000)
    assert diff == 8 and total == 21000


def test_per_subject_encryption_and_audit_hash():
    kek = derive_kek("test-master-key")
    sp = hklib.pseudonym("test-hmac", "subject-001")
    dek = b"\x42" * 32
    wrapped = wrap_dek(kek, sp, dek)
    assert unwrap_dek(kek, sp, wrapped) == dek

    sealed = encrypt_personal_payload(dek, "log-1", {"src_ip": "198.51.100.1", "subject_id": "subject-001"})
    assert "198.51.100.1" not in sealed
    assert decrypt_personal_payload(dek, "log-1", sealed)["src_ip"] == "198.51.100.1"

    h1 = audit.compute_audit_hash(hklib.GENESIS_HASH, "forensic_search", "investigator", "C-1", "x" * 20, "allowed", {"n": 1})
    h2 = audit.compute_audit_hash(hklib.GENESIS_HASH, "forensic_search", "investigator", "C-1", "x" * 20, "allowed", {"n": 1})
    assert h1 == h2 and len(h1) == 64


def test_fast_canonical_and_helpers():
    ev = {
        "log_id": "22222222-2222-4222-8222-222222222222",
        "timestamp": "2026-12-14T12:00:00Z",
        "source_type": "http",
        "source_node": 'node-"01"',
        "src_ip": "198.51.100.10",
        "dst_ip": "203.0.113.20",
        "subject_id": "subject-001",
        "actor": "user\\001",
        "action": "GET /a?x=1&y=\"2\"",
        "status": 200,
        "free_text": "Motif SQL suspect détecté: UNION SELECT\naccent éàù",
        "event_type": "sqli",
    }
    assert _canonical_event_bytes(ev) == hklib.canonical_json(ev)
    _, counts = redact_secrets(ev["free_text"])
    assert sum(counts.values()) == 0
    assert _as_bool("true", False) is True
    assert _as_bool("false", True) is False
    assert _as_bool(None, True) is True
