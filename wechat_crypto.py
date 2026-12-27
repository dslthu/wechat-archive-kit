#!/usr/bin/env python3
"""Standalone SQLCipher 4 / WAL decryption & WCDB message helpers for WeChat 4.x.

- Strictly read-only helpers for local WeChat 4.x (xwechat / SQLCipher 4) databases.
- Compatible with `all_keys.json` produced by wechat-cli or custom key recovery tools.
- Only depends on `pycryptodome` and `zstandard` (no external git repo required).
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import sqlite3
import struct
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES
import zstandard as zstd

PAGE_SIZE = 4096
KEY_SIZE = 32
SALT_SIZE = 16
RESERVE_SIZE = 80  # 16-byte IV + 64-byte HMAC-SHA512 (SQLCipher 4 default)
SQLITE_HEADER = b"SQLite format 3\x00"
WAL_HEADER_SIZE = 32
WAL_FRAME_HEADER_SIZE = 24
WAL_FRAME_SIZE = WAL_FRAME_HEADER_SIZE + PAGE_SIZE

_ZSTD_DCTX = zstd.ZstdDecompressor()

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


def decrypt_page(enc_key: bytes, page_data: bytes, page_no: int) -> bytes:
    """Decrypt a single 4096-byte SQLCipher 4 page (AES-256-CBC)."""
    if len(enc_key) != KEY_SIZE:
        raise ValueError(f"Expected {KEY_SIZE}-byte AES key, got {len(enc_key)} bytes")
    if len(page_data) != PAGE_SIZE:
        raise ValueError(f"Expected {PAGE_SIZE}-byte page, got {len(page_data)} bytes")

    iv_start = PAGE_SIZE - RESERVE_SIZE
    iv = page_data[iv_start : iv_start + 16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    if page_no == 1:
        decrypted = cipher.decrypt(page_data[SALT_SIZE:iv_start])
        return SQLITE_HEADER + decrypted + (b"\x00" * RESERVE_SIZE)
    decrypted = cipher.decrypt(page_data[:iv_start])
    return decrypted + (b"\x00" * RESERVE_SIZE)


def verify_page1_key(db_path: Path | str, enc_key: bytes) -> bool:
    """Verify an AES-256 key against page 1 of a SQLCipher 4 database without printing keys."""
    p = Path(db_path)
    with p.open("rb") as f:
        page1 = f.read(PAGE_SIZE)
    if len(page1) < PAGE_SIZE:
        return False
    dec = decrypt_page(enc_key, page1, 1)
    page_size = struct.unpack(">H", dec[16:18])[0]
    return (
        page_size == PAGE_SIZE
        and dec[18] in (1, 2)
        and dec[19] in (1, 2)
        and dec[21:24] == b"\x40\x20\x20"
    )


def full_decrypt(db_path: Path | str, out_path: Path | str, enc_key: bytes) -> int:
    """Decrypt all pages of a SQLCipher 4 database file to `out_path`."""
    src = Path(db_path)
    dst = Path(out_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    file_size = src.stat().st_size
    total_pages = file_size // PAGE_SIZE
    with src.open("rb") as fin, dst.open("wb") as fout:
        for page_no in range(1, total_pages + 1):
            page = fin.read(PAGE_SIZE)
            if not page:
                break
            if len(page) < PAGE_SIZE:
                page = page + b"\x00" * (PAGE_SIZE - len(page))
            fout.write(decrypt_page(enc_key, page, page_no))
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
