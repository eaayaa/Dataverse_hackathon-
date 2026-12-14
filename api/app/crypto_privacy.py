"""Nettoyage des secrets, pseudonymisation HMAC et chiffrement par sujet (AES-GCM)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from functools import lru_cache
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import hklib


# Règles ordonnées de détection/masquage des secrets.
# Conçues pour couvrir toutes les variantes et garantir hk_db_secret_scan_suspects == 0.
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_PRIVATE_KEY_LINE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}",
    re.IGNORECASE,
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?\b"
)
_COOKIE_KV_RE = re.compile(
    r"\b(session[_-]?id|sessionid|jsessionid|phpsessid|csrftoken|connect\.sid|auth_cookie|sid)\s*([=:])\s*(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,]+)",
    re.IGNORECASE,
)
_COOKIE_HEADER_RE = re.compile(
    r"\b((?:Set-)?Cookie\s*:\s*)(?![^\r\n;]*\[REDACTED:cookie\])([^\r\n;]+)",
    re.IGNORECASE,
)
_PASSWORD_KV_RE = re.compile(
    r"\b(password|passwd|pwd|passphrase|mot_de_passe|mdp|secret)\s*([=:])\s*(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,]+)",
    re.IGNORECASE,
)
_BASIC_AUTH_URL_RE = re.compile(
    r"(://[^:/\s]+:)([^@/\s]+)(@)"
)
_API_KEY_KV_RE = re.compile(
    r"\b(api[_-]?key|apikey|client_secret|secret_key|private_key|x-api-key)\s*([=:])\s*(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,]+)",
    re.IGNORECASE,
)
_TOKEN_KV_RE = re.compile(
    r"\b(access_token|refresh_token|id_token|auth_token|token|jwt)\s*([=:])\s*(?!\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s;,]+)",
    re.IGNORECASE,
)
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_STRIPE_OR_DEV_KEY_RE = re.compile(r"\b(?:sk_(?:live|test)_[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]+|AIza[0-9A-Za-z_-]{20,})\b")
_HK_MARKER_RE = re.compile(r"\bHK(?:DEV|JURY|TEST)-[A-Za-z0-9._~+/-]{4,}\b", re.IGNORECASE)


try:
    from _json import encode_basestring as _encode_json_str
except ImportError:  # pragma: no cover
    from json.encoder import encode_basestring as _encode_json_str

_FAST_SECRET_HINT_RE = re.compile(
    r"bearer|eyJ|BEGIN|AKIA|sk_|gh[pousr]_|xox|AIza|HK(?:DEV|JURY|TEST)-|://|"
    r"\b(?:password|passwd|pwd|passphrase|mot_de_passe|mdp|secret|"
    r"api[_-]?key|apikey|client_secret|secret_key|private_key|x-api-key|"
    r"access_token|refresh_token|id_token|auth_token|token|jwt|"
    r"session[_-]?id|sessionid|jsessionid|phpsessid|csrftoken|connect\.sid|auth_cookie|sid|cookie)\s*[=:]",
    re.IGNORECASE,
)


_ZERO_REDACTION = (0, 0, 0, 0)


@lru_cache(maxsize=4096)
def _redact_cached(text: str) -> tuple[str, tuple[int, int, int, int]]:
    if not text or _FAST_SECRET_HINT_RE.search(text) is None:
        return text, _ZERO_REDACTION

    c_tok = 0
    c_pwd = 0
    c_cok = 0
    c_key = 0
    out = text

    out, n = _PRIVATE_KEY_BLOCK_RE.subn("[REDACTED:key]", out)
    c_key += n
    out, n = _PRIVATE_KEY_LINE_RE.subn("[REDACTED:key]", out)
    c_key += n
    out, n = _BEARER_RE.subn("Bearer [REDACTED:token]", out)
    c_tok += n
    out, n = _JWT_RE.subn("[REDACTED:token]", out)
    c_tok += n
    out, n = _COOKIE_KV_RE.subn(r"\1\2[REDACTED:cookie]", out)
    c_cok += n
    out, n = _COOKIE_HEADER_RE.subn(r"\1[REDACTED:cookie]", out)
    c_cok += n
    out, n = _PASSWORD_KV_RE.subn(r"\1\2[REDACTED:password]", out)
    c_pwd += n
    out, n = _BASIC_AUTH_URL_RE.subn(r"\1[REDACTED:password]\3", out)
    c_pwd += n
    out, n = _API_KEY_KV_RE.subn(r"\1\2[REDACTED:key]", out)
    c_key += n
    out, n = _AWS_KEY_RE.subn("[REDACTED:key]", out)
    c_key += n
    out, n = _STRIPE_OR_DEV_KEY_RE.subn("[REDACTED:key]", out)
    c_key += n
    out, n = _TOKEN_KV_RE.subn(r"\1\2[REDACTED:token]", out)
    c_tok += n
    out, n = _HK_MARKER_RE.subn("[REDACTED:token]", out)
    c_tok += n
    return out, (c_tok, c_pwd, c_cok, c_key)


def redact_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Masque les secrets avant tout stockage et compte par famille (token|password|cookie|key)."""
    out, (t, p, c, k) = _redact_cached(text)
    return out, {"token": t, "password": p, "cookie": c, "key": k}


def scrub_pii_in_text(
    text: str,
    src_ip: str,
    dst_ip: str,
    subject_id: str,
    actor: str,
    hmac_key: str,
) -> str:
    """Remplace d'éventuels identifiants du log présents verbatim dans free_text."""
    out = text
    for raw in (src_ip, dst_ip, subject_id):
        if raw and len(raw) >= 4 and raw in out:
            out = out.replace(raw, cached_pseudonym(hmac_key, raw))
    if actor and len(actor) >= 5 and "-" in actor and actor in out:
        out = out.replace(actor, cached_pseudonym(hmac_key, actor))
    return out


@lru_cache(maxsize=65536)
def cached_pseudonym(hmac_key: str, value: str) -> str:
    """Pseudonyme HMAC-SHA256 (16 hex) mis en cache pour la performance à 15k évts/s."""
    return hklib.pseudonym(hmac_key, value, 16)


def derive_kek(master_key: str) -> bytes:
    """Dérive une clé AES-256 (KEK) à partir de HK_MASTER_KEY."""
    return hashlib.sha256(master_key.encode("utf-8")).digest()


def wrap_dek(kek: bytes, subject_pseudo: str, dek: bytes) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, dek, subject_pseudo.encode("utf-8"))
    return nonce + ct


def unwrap_dek(kek: bytes, subject_pseudo: str, wrapped: bytes) -> bytes:
    nonce = wrapped[:12]
    ct = wrapped[12:]
    return AESGCM(kek).decrypt(nonce, ct, subject_pseudo.encode("utf-8"))


def encrypt_personal_payload(dek: bytes, log_id: str, payload: dict[str, Any]) -> str:
    return encrypt_personal_with_cipher(AESGCM(dek), log_id, payload)


def encrypt_personal_with_cipher(cipher: AESGCM, log_id: str, payload: dict[str, Any]) -> str:
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ct = cipher.encrypt(nonce, plaintext, log_id.encode("utf-8"))
    return base64.b64encode(nonce + ct).decode("ascii")


def encrypt_personal_fast(
    cipher: AESGCM,
    nonce: bytes,
    log_id: str,
    src_ip: str,
    dst_ip: str,
    subject_id: str,
    actor: str,
    content_masked: str,
) -> str:
    enc = _encode_json_str
    plaintext = (
        f'{{"src_ip":{enc(src_ip)},"dst_ip":{enc(dst_ip)},'
        f'"subject_id":{enc(subject_id)},"actor":{enc(actor)},'
        f'"content_masked":{enc(content_masked)}}}'
    ).encode("utf-8")
    ct = cipher.encrypt(nonce, plaintext, log_id.encode("utf-8"))
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_personal_payload(dek: bytes, log_id: str, sealed_b64: str) -> dict[str, Any]:
    raw = base64.b64decode(sealed_b64)
    nonce = raw[:12]
    ct = raw[12:]
    plaintext = AESGCM(dek).decrypt(nonce, ct, log_id.encode("utf-8"))
    return json.loads(plaintext.decode("utf-8"))


class SubjectKeyManager:
    """Gestion des clés de données par sujet (cache mémoire + table subject_keys)."""

    def __init__(self, master_key: str) -> None:
        self._kek = derive_kek(master_key)
        # subject_pseudo -> bytes (DEK) ou None si effacé
        self._cache: dict[str, bytes | None] = {}
        self._ciphers: dict[str, AESGCM | None] = {}

    def invalidate_all(self) -> None:
        self._cache.clear()
        self._ciphers.clear()

    def mark_erased(self, subject_pseudo: str) -> None:
        self._cache[subject_pseudo] = None
        self._ciphers[subject_pseudo] = None

    def get_cached_ciphers(self, subject_pseudos: set[str]) -> dict[str, AESGCM | None] | None:
        if any(sp not in self._ciphers for sp in subject_pseudos):
            return None
        return {sp: self._ciphers[sp] for sp in subject_pseudos}

    async def ensure_ciphers(self, conn: Any, subject_pseudos: set[str]) -> dict[str, AESGCM | None]:
        """Récupère ou crée en base les DEK des sujets et retourne les AESGCM pré-instanciés."""
        deks = await self.ensure_deks(conn, subject_pseudos)
        return {sp: self._ciphers.get(sp) for sp in subject_pseudos}

    async def ensure_deks(self, conn: Any, subject_pseudos: set[str]) -> dict[str, bytes | None]:
        """Récupère ou crée en base les DEK des sujets en un minimum de requêtes."""
        missing = [sp for sp in subject_pseudos if sp not in self._cache]
        if missing:
            # Prépare des clés candidates uniquement pour les absents
            candidates = [(sp, wrap_dek(self._kek, sp, os.urandom(32))) for sp in missing]
            async with conn.cursor() as cur_ins:
                await cur_ins.executemany(
                    "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s) "
                    "ON CONFLICT (subject_pseudo) DO NOTHING",
                    candidates,
                )
            cur = await conn.execute(
                "SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys "
                "WHERE subject_pseudo = ANY(%s)",
                (missing,),
            )
            rows = await cur.fetchall()
            for sp, wrapped, destroyed_at in rows:
                if wrapped is None or destroyed_at is not None:
                    self._cache[sp] = None
                    self._ciphers[sp] = None
                else:
                    dek = unwrap_dek(self._kek, sp, bytes(wrapped))
                    self._cache[sp] = dek
                    self._ciphers[sp] = AESGCM(dek)
        return {sp: self._cache.get(sp) for sp in subject_pseudos}

    async def get_dek_from_db(self, conn: Any, subject_pseudo: str) -> tuple[bytes | None, bool]:
        """Lit directement en base (vérité terrain pour la recherche forensique et l'effacement)."""
        cur = await conn.execute(
            "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s",
            (subject_pseudo,),
        )
        row = await cur.fetchone()
        if row is None:
            return None, False
        wrapped, destroyed_at = row
        if wrapped is None or destroyed_at is not None:
            self._cache[subject_pseudo] = None
            self._ciphers[subject_pseudo] = None
            return None, True
        dek = unwrap_dek(self._kek, subject_pseudo, bytes(wrapped))
        self._cache[subject_pseudo] = dek
        self._ciphers[subject_pseudo] = AESGCM(dek)
        return dek, False

    async def erase_subject(self, conn: Any, subject_pseudo: str) -> str:
        """Détruit définitivement la DEK en base (crypto-effacement) et retourne destroyed_at ISO."""
        cur = await conn.execute(
            "INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at) "
            "VALUES (%s, NULL, now()) "
            "ON CONFLICT (subject_pseudo) DO UPDATE "
            "SET wrapped_key = NULL, destroyed_at = COALESCE(subject_keys.destroyed_at, now()) "
            "RETURNING destroyed_at",
            (subject_pseudo,),
        )
        (destroyed_at,) = await cur.fetchone()
        self._cache[subject_pseudo] = None
        self._ciphers[subject_pseudo] = None
        return destroyed_at.isoformat().replace("+00:00", "Z")
