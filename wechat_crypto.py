#!/usr/bin/env python3
"""Standalone SQLCipher 4 / WAL decryption & WCDB message helpers for WeChat 4.x.

- Strictly read-only helpers for local WeChat 4.x (xwechat / SQLCipher 4) databases.
- Compatible with `all_keys.json` produced by wechat-cli or custom key recovery tools.
- Uses `pycryptodome` when available, with automatic fallback to system OpenSSL 3
  `libcrypto` via ctypes (so macOS system Python 3.9+ + Homebrew OpenSSL works even
  without installing pycryptodome).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import posixpath
import re
import sqlite3
import struct
from pathlib import Path
from typing import Any

import zstandard as zstd

try:
    from Crypto.Cipher import AES as _PYCRYPTO_AES
except ImportError:
    _PYCRYPTO_AES = None

PAGE_SIZE = 4096
KEY_SIZE = 32
SALT_SIZE = 16
IV_SIZE = 16
HMAC_SIZE = 64
RESERVE_SIZE = IV_SIZE + HMAC_SIZE  # 16-byte IV + 64-byte HMAC-SHA512 (SQLCipher 4 default)
SQLITE_HEADER = b"SQLite format 3\x00"
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24
WAL_FRAME_SIZE = WAL_FRAME_HEADER_SIZE + PAGE_SIZE

_ZSTD_DCTX = zstd.ZstdDecompressor()

_LIBCRYPTO_CANDIDATES = (
    "/opt/homebrew/lib/libcrypto.3.dylib",
    "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
    "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
    "libcrypto.so.3",
)
_LIBCRYPTO = None

MSG_TYPE_NAMES = {
    1: "文本",
    3: "图片",
    34: "语音",
    42: "名片",
    43: "视频",
    47: "表情",
    48: "位置",
    49: "链接/文件",
    50: "通话",
    10000: "系统",
    10002: "撤回",
}


def _load_libcrypto():
    """Load OpenSSL 3 libcrypto via ctypes as a fallback AES-256-CBC backend."""
    global _LIBCRYPTO
    if _LIBCRYPTO is not None:
        return _LIBCRYPTO
    candidates: list[str] = list(_LIBCRYPTO_CANDIDATES)
    found = ctypes.util.find_library("crypto")
    if found and found not in candidates:
        candidates.append(found)
    last_err: Exception | None = None
    for path in candidates:
        if os.path.isabs(path) and not os.path.exists(path):
            continue
        try:
            lib = ctypes.CDLL(path)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_256_cbc.restype = ctypes.c_void_p
            lib.EVP_DecryptInit_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            lib.EVP_CIPHER_CTX_set_padding.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.EVP_DecryptUpdate.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_char_p,
                ctypes.c_int,
            ]
            lib.EVP_DecryptFinal_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_int),
            ]
            lib.EVP_EncryptInit_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            lib.EVP_EncryptUpdate.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_char_p,
                ctypes.c_int,
            ]
            lib.EVP_EncryptFinal_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_int),
            ]
            _LIBCRYPTO = lib
            return lib
        except (OSError, AttributeError) as exc:
            last_err = exc
    raise RuntimeError(
        "No AES-256-CBC backend available. Install `pycryptodome` "
        f"or OpenSSL 3 libcrypto (last error: {last_err})."
    )


def crypto_backend_name() -> str:
    """Return active AES-256-CBC backend name ('pycryptodome' or 'openssl-libcrypto')."""
    if _PYCRYPTO_AES is not None:
        return "pycryptodome"
    _load_libcrypto()
    return "openssl-libcrypto"


def aes_256_cbc_encrypt(enc_key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt a multiple-of-16-byte buffer with AES-256-CBC (no padding)."""
    if len(enc_key) != KEY_SIZE or len(iv) != IV_SIZE or len(plaintext) % 16 != 0:
        raise ValueError("Invalid AES-256-CBC parameters")
    if _PYCRYPTO_AES is not None:
        return _PYCRYPTO_AES.new(enc_key, _PYCRYPTO_AES.MODE_CBC, iv).encrypt(plaintext)
    lib = _load_libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        cipher = lib.EVP_aes_256_cbc()
        out_buf = ctypes.create_string_buffer(len(plaintext) + 32)
        fin_buf = ctypes.create_string_buffer(32)
        out_len = ctypes.c_int()
        fin_len = ctypes.c_int()
        if lib.EVP_EncryptInit_ex(ctx, cipher, None, enc_key, iv) != 1:
            raise RuntimeError("EVP_EncryptInit_ex failed")
        lib.EVP_CIPHER_CTX_set_padding(ctx, 0)
        if lib.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), plaintext, len(plaintext)) != 1:
            raise RuntimeError("EVP_EncryptUpdate failed")
        if lib.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) != 1:
            raise RuntimeError("EVP_EncryptFinal_ex failed")
        return out_buf.raw[: out_len.value] + fin_buf.raw[: fin_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _decrypt_page_openssl_ctx(
    lib, ctx, cipher, out_buf, fin_buf, enc_key: bytes, page_data: bytes, page_no: int
) -> bytes:
    if not any(page_data):
        return page_data
    data_start = SALT_SIZE if page_no == 1 else 0
    iv_start = PAGE_SIZE - RESERVE_SIZE
    ct = page_data[data_start:iv_start]
    iv = page_data[iv_start : iv_start + IV_SIZE]
    out_len = ctypes.c_int()
    fin_len = ctypes.c_int()
    if lib.EVP_DecryptInit_ex(ctx, cipher, None, enc_key, iv) != 1:
        raise RuntimeError("EVP_DecryptInit_ex failed")
    lib.EVP_CIPHER_CTX_set_padding(ctx, 0)
    if lib.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(out_len), ct, len(ct)) != 1:
        raise RuntimeError("EVP_DecryptUpdate failed")
    if lib.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) != 1:
        raise RuntimeError("EVP_DecryptFinal_ex failed")
    decrypted = out_buf.raw[: out_len.value] + fin_buf.raw[: fin_len.value]
    if page_no == 1:
        return SQLITE_HEADER + decrypted + (b"\x00" * RESERVE_SIZE)
    return decrypted + (b"\x00" * RESERVE_SIZE)


def _decrypt_page_openssl(enc_key: bytes, page_data: bytes, page_no: int) -> bytes:
    lib = _load_libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        cipher = lib.EVP_aes_256_cbc()
        out_buf = ctypes.create_string_buffer(PAGE_SIZE + 32)
        fin_buf = ctypes.create_string_buffer(32)
        return _decrypt_page_openssl_ctx(lib, ctx, cipher, out_buf, fin_buf, enc_key, page_data, page_no)
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _decrypt_page_pycryptodome(enc_key: bytes, page_data: bytes, page_no: int) -> bytes:
    if not any(page_data):
        return page_data
    iv_start = PAGE_SIZE - RESERVE_SIZE
    iv = page_data[iv_start : iv_start + IV_SIZE]
    cipher = _PYCRYPTO_AES.new(enc_key, _PYCRYPTO_AES.MODE_CBC, iv)
    if page_no == 1:
        decrypted = cipher.decrypt(page_data[SALT_SIZE:iv_start])
        return SQLITE_HEADER + decrypted + (b"\x00" * RESERVE_SIZE)
    decrypted = cipher.decrypt(page_data[:iv_start])
    return decrypted + (b"\x00" * RESERVE_SIZE)


def decrypt_page(enc_key: bytes, page_data: bytes, page_no: int) -> bytes:
    """Decrypt a single 4096-byte SQLCipher 4 page (AES-256-CBC)."""
    if len(enc_key) != KEY_SIZE:
        raise ValueError(f"Expected {KEY_SIZE}-byte AES key, got {len(enc_key)} bytes")
    if len(page_data) != PAGE_SIZE:
        raise ValueError(f"Expected {PAGE_SIZE}-byte page, got {len(page_data)} bytes")
    if _PYCRYPTO_AES is not None:
        return _decrypt_page_pycryptodome(enc_key, page_data, page_no)
    return _decrypt_page_openssl(enc_key, page_data, page_no)


def compute_page_hmac(enc_key: bytes, page_prefix: bytes, page_no: int, salt: bytes) -> bytes:
    """Compute SQLCipher 4 HMAC-SHA512 tag for a page (page_prefix is page[:4032])."""
    if len(enc_key) != KEY_SIZE or len(salt) != SALT_SIZE:
        raise ValueError("Invalid key or salt length for SQLCipher 4 HMAC")
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SIZE)
    data_start = SALT_SIZE if page_no == 1 else 0
    h = hmac.new(mac_key, page_prefix[data_start : PAGE_SIZE - HMAC_SIZE], hashlib.sha512)
    h.update(struct.pack("<I", page_no))
    return h.digest()


def verify_page_hmac(enc_key: bytes, page_data: bytes, page_no: int, salt: bytes) -> bool:
    """Verify SQLCipher 4 HMAC-SHA512 integrity tag on a 4096-byte encrypted page."""
    if len(enc_key) != KEY_SIZE or len(page_data) != PAGE_SIZE or len(salt) != SALT_SIZE:
        return False
    expected = compute_page_hmac(enc_key, page_data[: PAGE_SIZE - HMAC_SIZE], page_no, salt)
    return hmac.compare_digest(expected, page_data[PAGE_SIZE - HMAC_SIZE :])


def verify_page1_hmac(db_path: Path | str, enc_key: bytes) -> bool:
    """Verify a SQLCipher 4 key against page 1 HMAC-SHA512 without printing keys."""
    p = Path(db_path)
    with p.open("rb") as f:
        page1 = f.read(PAGE_SIZE)
    if len(page1) < PAGE_SIZE:
        return False
    return verify_page_hmac(enc_key, page1, 1, page1[:SALT_SIZE])


def verify_page1_key(db_path: Path | str, enc_key: bytes, *, check_hmac: bool = True) -> bool:
    """Verify an AES-256 key against page 1 of a SQLCipher 4 database without printing keys.

    Checks both decrypted SQLite header fields and (by default) SQLCipher 4 HMAC-SHA512.
    """
    p = Path(db_path)
    with p.open("rb") as f:
        page1 = f.read(PAGE_SIZE)
    if len(page1) < PAGE_SIZE:
        return False
    if check_hmac and not verify_page_hmac(enc_key, page1, 1, page1[:SALT_SIZE]):
        return False
    dec = decrypt_page(enc_key, page1, 1)
    page_size = struct.unpack(">H", dec[16:18])[0]
    return (
        page_size == PAGE_SIZE
        and dec[18] in (1, 2)
        and dec[19] in (1, 2)
        and dec[20] == RESERVE_SIZE
        and dec[21:24] == b"\x40\x20\x20"
    )


def full_decrypt(db_path: Path | str, out_path: Path | str, enc_key: bytes) -> int:
    """Decrypt all pages of a SQLCipher 4 database file to `out_path`."""
    if len(enc_key) != KEY_SIZE:
        raise ValueError(f"Expected {KEY_SIZE}-byte AES key, got {len(enc_key)} bytes")
    src = Path(db_path)
    dst = Path(out_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    file_size = src.stat().st_size
    total_pages = file_size // PAGE_SIZE
    if _PYCRYPTO_AES is not None:
        with src.open("rb") as fin, dst.open("wb") as fout:
            for page_no in range(1, total_pages + 1):
                page = fin.read(PAGE_SIZE)
                if not page:
                    break
                if len(page) < PAGE_SIZE:
                    page = page + b"\x00" * (PAGE_SIZE - len(page))
                fout.write(_decrypt_page_pycryptodome(enc_key, page, page_no))
        return total_pages

    lib = _load_libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        cipher = lib.EVP_aes_256_cbc()
        out_buf = ctypes.create_string_buffer(PAGE_SIZE + 32)
        fin_buf = ctypes.create_string_buffer(32)
        with src.open("rb") as fin, dst.open("wb") as fout:
            for page_no in range(1, total_pages + 1):
                page = fin.read(PAGE_SIZE)
                if not page:
                    break
                if len(page) < PAGE_SIZE:
                    page = page + b"\x00" * (PAGE_SIZE - len(page))
                fout.write(
                    _decrypt_page_openssl_ctx(lib, ctx, cipher, out_buf, fin_buf, enc_key, page, page_no)
                )
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)
    return total_pages


def parse_wal_committed(
    wal_bytes: bytes,
) -> tuple[str | None, list[tuple[int, bytes]], int, int]:
    """Parse SQLCipher WAL bytes and return committed frames only.

    Returns:
        (salt_hex, frames, committed_count, committed_db_pages)

    Frames after the last commit marker (`db_size > 0`) or with a mismatched
    WAL generation salt are ignored so uncommitted/stale transactions never
    corrupt the decrypted mirror.
    """
    if len(wal_bytes) < WAL_HEADER_SIZE:
        return None, [], 0, 0
    page_size = struct.unpack(">I", wal_bytes[8:12])[0]
    if page_size != PAGE_SIZE:
        raise RuntimeError(f"Unexpected WAL page size: {page_size}")

    salt = wal_bytes[16:24]
    frames: list[tuple[int, bytes]] = []
    committed = 0
    pages = 0
    limit = len(wal_bytes) - (WAL_FRAME_SIZE - 1)
    for off in range(WAL_HEADER_SIZE, limit, WAL_FRAME_SIZE):
        hdr = wal_bytes[off : off + WAL_FRAME_HEADER_SIZE]
        if hdr[8:16] != salt:
            break
        pg, db_size = struct.unpack(">II", hdr[:8])
        if not 0 < pg < 2_000_000:
            raise RuntimeError(f"Invalid WAL page number: {pg}")
        frames.append((pg, wal_bytes[off + WAL_FRAME_HEADER_SIZE : off + WAL_FRAME_SIZE]))
        if db_size:
            committed = len(frames)
            pages = db_size
    return salt.hex(), frames, committed, pages


def apply_wal_frames(
    live_db: Path | str,
    enc_key: bytes,
    frames: list[tuple[int, bytes]],
    start_idx: int,
    end_idx: int,
    db_pages: int = 0,
) -> int:
    """Patch decrypted WAL frames [start_idx:end_idx] into `live_db` in place."""
    if end_idx <= start_idx:
        return 0
    with Path(live_db).open("r+b") as f:
        for pg, enc_page in frames[start_idx:end_idx]:
            f.seek((pg - 1) * PAGE_SIZE)
            f.write(decrypt_page(enc_key, enc_page, pg))
        if db_pages > 0:
            f.truncate(db_pages * PAGE_SIZE)
    return end_idx - start_idx


def _is_safe_rel_path(rel_path: str) -> bool:
    normalized = rel_path.replace("\\", "/")
    return ".." not in posixpath.normpath(normalized).split("/")


def key_path_variants(rel_path: str) -> list[str]:
    """Generate POSIX/Windows path separator variants for key lookup."""
    normalized = rel_path.replace("\\", "/")
    variants: list[str] = []
    for cand in (
        rel_path,
        normalized,
        normalized.replace("/", "\\"),
        normalized.replace("/", os.sep),
    ):
        if cand not in variants:
            variants.append(cand)
    return variants


def get_key_info(keys: dict[str, Any], rel_path: str) -> dict[str, Any] | None:
    """Look up a database entry in `all_keys.json` across path separator styles."""
    if not _is_safe_rel_path(rel_path):
        return None
    for cand in key_path_variants(rel_path):
        if cand in keys and not cand.startswith("_"):
            val = keys[cand]
            if isinstance(val, dict) and val.get("enc_key"):
                return val
    return None


def split_msg_type(local_type: Any) -> tuple[int, int]:
    """Split WeChat 64-bit `local_type` into (base_type, sub_type)."""
    try:
        val = int(local_type)
    except (TypeError, ValueError):
        return 0, 0
    if val > 0xFFFFFFFF:
        return val & 0xFFFFFFFF, val >> 32
    return val, 0


def format_msg_type(local_type: Any) -> str:
    """Return a readable Chinese label for a WeChat message `local_type`."""
    base_type, _ = split_msg_type(local_type)
    return MSG_TYPE_NAMES.get(base_type, f"type={local_type}")


def decompress_content(content: Any, ct: Any) -> str | None:
    """Decompress WCDB message content (Zstd when `WCDB_CT_message_content == 4`)."""
    if ct == 4 and isinstance(content, (bytes, bytearray)):
        try:
            return _ZSTD_DCTX.decompress(bytes(content)).decode("utf-8", errors="replace")
        except Exception:
            return None
    if isinstance(content, (bytes, bytearray)):
        try:
            return bytes(content).decode("utf-8", errors="replace")
        except Exception:
            return None
    return content


def infer_own_username(wechat_account_dir: Path | str) -> str:
    """Infer account username from `<xwechat_files>/<username>_<4hex>` directory name."""
    name = Path(wechat_account_dir).name
    return re.sub(r"_[0-9a-fA-F]{4}$", "", name)


def load_wechat_cli_config() -> dict[str, Any]:
    """Load `~/.wechat-cli/config.json` if present (fallback for standalone tools)."""
    cfg_path = Path.home() / ".wechat-cli" / "config.json"
    if not cfg_path.is_file():
        return {}
    try:
        return json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def load_unnamed_group_names(
    con: sqlite3.Connection, contacts: dict[str, dict[str, Any]], own_user: str
) -> dict[str, str]:
    """Synthesize readable names for unnamed `@chatroom` groups from member lists."""
    tables = {
        r[0]
        for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if not {"chat_room", "chatroom_member", "name2id"}.issubset(tables):
        return {}
    try:
        id_to_u = dict(con.execute("SELECT rowid, username FROM name2id"))
        room_id_to_u = dict(con.execute("SELECT id, username FROM chat_room"))
        members_by_room: dict[str, list[str]] = {}
        for rid, mid in con.execute("SELECT room_id, member_id FROM chatroom_member"):
            ru = room_id_to_u.get(rid)
            mu = id_to_u.get(mid)
            if ru and mu and mu != own_user:
                members_by_room.setdefault(ru, []).append(mu)
        result: dict[str, str] = {}
        for ru, mus in members_by_room.items():
            names = []
            for mu in mus[:4]:
                c = contacts.get(mu, {})
                names.append(c.get("remark") or c.get("nick_name") or mu)
            if names:
                suffix = "等" if len(mus) > 4 else ""
                result[ru] = "、".join(names) + suffix
        return result
    except sqlite3.Error:
        return {}
