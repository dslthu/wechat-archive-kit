#!/usr/bin/env python3
"""Local read-only WeChat chat incremental sync engine & real-time listener.

- Strictly read-only against WeChat's `db_storage` (stable snapshot + incremental WAL decrypt).
- Never modifies WeChat.app or original databases; never accesses remote CDN URLs.
- Captures all direct chats plus configured whitelist groups (or all groups) into
  local SQLite + daily JSONL feed + single-line readable log + Agent read cursor.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from zoneinfo import ZoneInfo

try:
    import fcntl
except ImportError:  # Windows fallback
    fcntl = None

from wechat_crypto import (
    apply_wal_frames,
    decompress_content,
    format_msg_type,
    full_decrypt,
    get_key_info,
    infer_own_username,
    load_unnamed_group_names,
    parse_wal_committed,
)
import moments_sync

ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = Path(os.environ.get("WECHAT_ARCHIVE_CONFIG") or (ROOT / "config.json"))

_XML_UNSAFE_RE = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)
_GROUP_PREFIX_RE = re.compile(r"^([A-Za-z0-9_@.-]{3,64}):\n", re.DOTALL)
_STOP_REQUESTED = False


def _handle_signal(_signum, _frame):
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


@contextmanager
def file_lock(lock_path: Path, blocking: bool = True):
    """Cross-platform advisory file lock (POSIX flock, no-op fallback on Windows)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lf = lock_path.open("a+", encoding="utf-8")
    try:
        if fcntl is not None:
            flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
            fcntl.flock(lf.fileno(), flags)
        yield lf
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        lf.close()


class RuntimePaths:
    """Resolved workspace directories for cache, SQLite store, feeds, and logs."""

    def __init__(self, cfg: dict, config_path: Path):
        base = config_path.resolve().parent
        data_dir = Path(cfg["data_dir"]).expanduser() if cfg.get("data_dir") else (base / "data")
        cache_dir = Path(cfg["cache_dir"]).expanduser() if cfg.get("cache_dir") else (base / ".cache")
        self.config_path = config_path.resolve()
        self.data_dir = data_dir.resolve()
        self.cache_dir = cache_dir.resolve()
        self.feed_dir = self.data_dir / "feed"
        self.inbox_db = self.data_dir / "inbox.sqlite"
        self.latest_log = self.data_dir / "latest.log"
        self.status_json = self.data_dir / "status.json"
        self.daemon_pid = self.data_dir / "daemon.pid"
        self.sync_lock = self.cache_dir / "sync.lock"
        self.daemon_lock = self.cache_dir / "daemon.lock"
        self.state_lock = self.cache_dir / "state.lock"
        self.dec_state_json = self.cache_dir / "decryption_state.json"
        self.moments = moments_sync.MomentsPaths(self.data_dir, self.cache_dir)

    def ensure_dirs(self):
        try:
            os.umask(0o077)
        except Exception:
            pass
        for d in (self.cache_dir, self.data_dir, self.feed_dir):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> dict:
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(
            f"Config file not found: {p}\n"
            f"Copy config.example.json to config.json and fill in wechat_account_dir and keys_file."
        )
    cfg = json.loads(p.read_text(encoding="utf-8"))
    if not cfg.get("own_username") and cfg.get("wechat_account_dir"):
        cfg["own_username"] = infer_own_username(Path(cfg["wechat_account_dir"]).expanduser())
    cfg.setdefault("timezone", "Asia/Shanghai")
    cfg["_mtime_ns"] = p.stat().st_mtime_ns
    return cfg


def file_stamp(p: Path):
    if not p.exists():
        return None
    st = p.stat()
    return [st.st_size, st.st_mtime_ns, st.st_ino]


def atomic_write_text(path: Path, text: str):
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def parse_xml(s: str):
    if not s or len(s) > 200_000 or _XML_UNSAFE_RE.search(s):
        return None
    try:
        return ET.fromstring(s)
    except ET.ParseError:
        return None


def inner_text(s: str) -> str:
    root = parse_xml(s)
    return "".join(root.itertext()).strip() if root is not None else s


def forwarded_text(s: str) -> str:
    root = parse_xml(s)
    if root is None:
        return s
    result = []
    for item in root.findall(".//dataitem"):
        sender = item.findtext(".//sourcename") or item.findtext(".//realchatname") or ""
        t = item.findtext(".//sourcetime") or ""
        title = item.findtext("datatitle") or ""
        desc = item.findtext("datadesc") or ""
        body = "\n".join(dict.fromkeys(x for x in (title, desc) if x))
        if not body:
            body = "[转发中的非文本消息；原始内容保存在 JSON 中]"
        header = " ".join(x for x in (t, sender) if x)
        result.append((header + "\n" + body) if header else body)
    return "\n\n".join(result) if result else "\n".join(t.strip() for t in root.itertext() if t.strip())


def format_readable(local_type: int, content: str | None, is_group: bool) -> tuple[str, str]:
    """Split optional group sender prefix and return (sender_from_content, readable_text)."""
    if content is None:
        return "", "[内容无法解压；原始数据保存在 JSON 中]"
    if isinstance(content, bytes):
        return "", "[二进制内容]"

    sender_from_content = ""
    body = content
    if is_group:
        m = _GROUP_PREFIX_RE.match(content)
        if m:
            sender_from_content = m.group(1)
            body = content[m.end() :]

    base_type = int(local_type) & 0xFFFFFFFF
    if base_type == 1:
        return sender_from_content, body

    root = parse_xml(body)
    if base_type == 3:
        return sender_from_content, "[图片]"
    if base_type == 47:
        emoji = root.find(".//emoji") if root is not None else None
        desc = (emoji.get("desc") or emoji.get("attachedtext") or "") if emoji is not None else ""
        if len(desc) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", desc):
            desc = ""
        return sender_from_content, "[表情" + (f"：{desc}" if desc else "") + "]"
    if base_type == 34:
        voice = root.find(".//voicemsg") if root is not None else None
        length = voice.get("voicelength", "") if voice is not None else ""
        seconds = f" {int(length) / 1000:g}秒" if length.isdigit() else ""
        return sender_from_content, f"[语音{seconds}]"
    if base_type == 43:
        video = root.find(".//videomsg") if root is not None else None
        length = video.get("playlength", "") if video is not None else ""
        return sender_from_content, f"[视频{' ' + length + '秒' if length else ''}]"
    if base_type == 42 and root is not None:
        nick = root.get("nickname") or ""
        return sender_from_content, f"[名片] {nick}".strip()
    if base_type == 48 and root is not None:
        loc = root.find(".//location")
        if loc is not None:
            label = loc.get("label") or loc.get("poiname") or ""
            return sender_from_content, f"[位置] {label}".strip()
    if base_type in (10000, 10002):
        tag = "撤回" if base_type == 10002 else "系统"
        if root is not None:
            txt = (
                root.findtext(".//revokemsg/content")
                or root.findtext(".//revokemsg/replacemsg")
                or root.findtext(".//replacemsg")
                or "".join(root.itertext()).strip()
            )
            return sender_from_content, f"[{tag}] {txt}".strip()
        return sender_from_content, f"[{tag}] {body}".strip()
    if base_type == 50:
        raw_voip = (root.findtext(".//msg") or "".join(root.itertext()).strip()) if root is not None else body
        raw_voip = re.sub(r"\s+", " ", raw_voip).strip()
        status_map = {
            "Canceled": "已取消",
            "Line busy": "对方忙线",
            "Call not answered": "未接听",
            "Call wasn't answered": "未接听",
        }
        if raw_voip.startswith("Duration:"):
            dur = raw_voip.split(":", 1)[1].strip()
            return sender_from_content, f"[通话] 时长 {dur}"
        return sender_from_content, f"[通话] {status_map.get(raw_voip, raw_voip)}".strip()
    if base_type == 49 and root is not None:
        app = root.find(".//appmsg")
        if app is not None:
            title = (app.findtext("title") or "").strip()
            sub = (app.findtext("type") or "").strip()
            if sub == "57":
                ref = app.find(".//refermsg")
                if ref is None:
                    return sender_from_content, title or "[引用消息]"
                ref_name = (ref.findtext("displayname") or "").strip()
                ref_body = inner_text(ref.findtext("content") or "")
                if len(ref_body) > 200:
                    ref_body = ref_body[:200] + "..."
                prefix = f"引用 {ref_name}：" if ref_name else "引用："
                return sender_from_content, f"{title}\n  ↳ {prefix}{ref_body}".strip()
            labels = {
                "4": "分享视频",
                "5": "链接",
                "6": "文件",
                "8": "表情",
                "17": "位置",
                "19": "合并转发",
                "24": "笔记",
                "33": "小程序",
                "36": "小程序",
                "51": "视频号",
                "62": "视频号",
                "68": "分享内容",
                "115": "分享内容",
                "2000": "转账",
                "2001": "红包",
            }
            parts = [f"[{labels.get(sub, '分享内容')}] {title}".strip()]
            des = (app.findtext("des") or "").strip()
            if des and des != title:
                parts.append(des)
            if sub in ("19", "24"):
                embedded = app.findtext("recorditem")
                if embedded:
                    parts.append(forwarded_text(embedded))
            if sub in ("5", "4", "33", "36"):
                url = (app.findtext("url") or "").strip()
                if url:
                    parts.append(url)
            if sub in ("2000", "2001"):
                for tag, lbl in (("feedesc", "金额"), ("pay_memo", "备注")):
                    val = (app.findtext(".//" + tag) or "").strip()
                    if val:
                        parts.append(f"{lbl}：{val}")
            return sender_from_content, "\n".join(parts)

    type_label = format_msg_type(local_type)
    short_body = body if len(body) <= 500 else body[:500] + "..."
    return sender_from_content, f"[{type_label}] {short_body}".strip()


class DecryptedMirror:
    """Manages fast incremental WAL-patched decrypted mirrors of WeChat databases."""

    def __init__(self, cfg: dict, paths: RuntimePaths):
        self.cfg = cfg
        self.paths = paths
        self.db_root = Path(cfg["wechat_account_dir"]).expanduser() / "db_storage"
        self.keys = json.loads(Path(cfg["keys_file"]).expanduser().read_text(encoding="utf-8"))
        self.state = self._load_state()

    def _load_state(self) -> dict:
        if self.paths.dec_state_json.is_file():
            try:
                return json.loads(self.paths.dec_state_json.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save_state(self, rel: str | None = None):
        with file_lock(self.paths.state_lock):
            disk = self._load_state()
            if rel is not None and rel in self.state:
                disk[rel] = self.state[rel]
            else:
                disk.update(self.state)
            self.state = disk
            atomic_write_text(
                self.paths.dec_state_json,
                json.dumps(disk, ensure_ascii=False, indent=2),
            )

    def _key_bytes(self, rel: str) -> bytes:
        info = get_key_info(self.keys, rel)
        if not info:
            raise RuntimeError(f"No local key available for {rel}")
        return bytes.fromhex(info["enc_key"])

    def _paths_for(self, rel: str) -> tuple[Path, Path]:
        safe = rel.replace("/", "__")
        return (
            self.paths.cache_dir / f"{safe}.base.db",
            self.paths.cache_dir / f"{safe}.live.db",
        )

    def has_source_changed(self, rel: str) -> bool:
        self.state = self._load_state()
        src = self.db_root / rel
        wal = Path(str(src) + "-wal")
        st = self.state.get(rel, {})
        base_db, live_db = self._paths_for(rel)
        if not base_db.is_file() or not live_db.is_file():
            return True
        return file_stamp(src) != st.get("db_stamp") or file_stamp(wal) != st.get("wal_stamp")

    def _stable_copy(self, src: Path, copy_db: bool, work_dir: Path):
        wal = Path(str(src) + "-wal")
        enc_db = work_dir / "src.db"
        enc_wal = work_dir / "src.db-wal"
        for _ in range(12):
            before = (file_stamp(src), file_stamp(wal))
            if copy_db:
                shutil.copyfile(src, enc_db)
            if wal.exists():
                shutil.copyfile(wal, enc_wal)
            elif enc_wal.exists():
                enc_wal.unlink()
            after = (file_stamp(src), file_stamp(wal))
            if before == after:
                return (
                    before[0],
                    before[1],
                    (enc_db if copy_db else None),
                    (enc_wal if wal.exists() else None),
                )
            time.sleep(0.05)
        raise RuntimeError(f"Could not obtain stable snapshot for {src.name}")

    def sync_db(self, rel: str, force_full: bool = False) -> tuple[Path, str]:
        """Ensure live decrypted mirror is up-to-date.

        Returns:
            (live_path, mode) where mode in {'noop', 'wal_fast', 'base_replay', 'full'}.
        """
        self.state = self._load_state()
        src = self.db_root / rel
        base_db, live_db = self._paths_for(rel)
        prev = self.state.get(rel, {})
        key = self._key_bytes(rel)
        tz = ZoneInfo(self.cfg.get("timezone", "Asia/Shanghai"))

        cur_db_stamp = file_stamp(src)
        cur_wal_stamp = file_stamp(Path(str(src) + "-wal"))
        if (
            not force_full
            and base_db.is_file()
            and live_db.is_file()
            and cur_db_stamp == prev.get("db_stamp")
            and cur_wal_stamp == prev.get("wal_stamp")
        ):
            return live_db, "noop"

        with tempfile.TemporaryDirectory(prefix="wx-snap-", dir=str(self.paths.cache_dir)) as tmp:
            work = Path(tmp)
            can_try_fast = (
                not force_full
                and base_db.is_file()
                and live_db.is_file()
                and cur_db_stamp == prev.get("db_stamp")
            )
            if can_try_fast:
                db_st, wal_st, _, enc_wal = self._stable_copy(src, copy_db=False, work_dir=work)
                if db_st == prev.get("db_stamp"):
                    if enc_wal is None:
                        shutil.copyfile(base_db, live_db)
                        self.state[rel] = {
                            "db_stamp": db_st,
                            "wal_stamp": wal_st,
                            "wal_salt": None,
                            "applied_frames": 0,
                            "updated_at": datetime.now(tz).isoformat(),
                        }
                        self._save_state(rel)
                        return live_db, "base_replay"
                    wal_salt, frames, committed, pages = parse_wal_committed(enc_wal.read_bytes())
                    prev_salt = prev.get("wal_salt")
                    prev_applied = prev.get("applied_frames", 0)
                    if wal_salt is not None and (
                        (wal_salt == prev_salt and committed >= prev_applied)
                        or (prev_salt is None and prev_applied == 0)
                    ):
                        if committed > prev_applied:
                            apply_wal_frames(live_db, key, frames, prev_applied, committed, pages)
                        self.state[rel] = {
                            "db_stamp": db_st,
                            "wal_stamp": wal_st,
                            "wal_salt": wal_salt,
                            "applied_frames": committed,
                            "updated_at": datetime.now(tz).isoformat(),
                        }
                        self._save_state(rel)
                        return live_db, "wal_fast"

            # Full refresh path
            db_st, wal_st, enc_db, enc_wal = self._stable_copy(src, copy_db=True, work_dir=work)
            base_tmp = base_db.with_name(base_db.name + f".tmp.{os.getpid()}")
            live_tmp = live_db.with_name(live_db.name + f".tmp.{os.getpid()}")
            full_decrypt(enc_db, base_tmp, key)
            os.replace(base_tmp, base_db)
            shutil.copyfile(base_db, live_tmp)
            wal_salt, committed = None, 0
            if enc_wal is not None:
                wal_salt, frames, committed, pages = parse_wal_committed(enc_wal.read_bytes())
                if committed > 0:
                    apply_wal_frames(live_tmp, key, frames, 0, committed, pages)
            os.replace(live_tmp, live_db)
            self.state[rel] = {
                "db_stamp": db_st,
                "wal_stamp": wal_st,
                "wal_salt": wal_salt,
                "applied_frames": committed,
                "updated_at": datetime.now(tz).isoformat(),
            }
            self._save_state(rel)
            return live_db, "full"


class InboxStore:
    """Durable SQLite + JSONL + readable log storage for synced WeChat messages."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path), timeout=15.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=15000")
        self._init_schema()

    def close(self):
        self.conn.close()

    def _init_schema(self):
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS chats (
                username TEXT PRIMARY KEY,
                table_name TEXT NOT NULL,
                chat_kind TEXT NOT NULL,
                display_name TEXT NOT NULL,
                nick_name TEXT DEFAULT '',
                remark TEXT DEFAULT '',
                is_group INTEGER NOT NULL DEFAULT 0,
                last_local_id INTEGER NOT NULL DEFAULT 0,
                last_timestamp INTEGER NOT NULL DEFAULT 0,
                synced_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                source_db TEXT NOT NULL,
                table_name TEXT NOT NULL,
                local_id INTEGER NOT NULL,
                server_id TEXT,
                chat_username TEXT NOT NULL,
                chat_name TEXT NOT NULL,
                chat_kind TEXT NOT NULL,
                is_group INTEGER NOT NULL DEFAULT 0,
                sender_id TEXT NOT NULL,
                sender_name TEXT NOT NULL,
                is_self INTEGER NOT NULL DEFAULT 0,
                timestamp INTEGER NOT NULL,
                time_iso TEXT NOT NULL,
                sort_seq INTEGER NOT NULL DEFAULT 0,
                local_type INTEGER NOT NULL,
                type_name TEXT NOT NULL,
                text_readable TEXT NOT NULL,
                content_raw TEXT,
                raw_json TEXT,
                ingested_kind TEXT NOT NULL DEFAULT 'live',
                synced_at TEXT NOT NULL,
                UNIQUE(source_db, table_name, local_id)
            );

            CREATE INDEX IF NOT EXISTS idx_messages_time ON messages(timestamp, sort_seq, local_id);
            CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_username, timestamp);
            CREATE INDEX IF NOT EXISTS idx_messages_kind ON messages(ingested_kind, seq);

            CREATE TABLE IF NOT EXISTS watermarks (
                source_db TEXT NOT NULL,
                table_name TEXT NOT NULL,
                chat_username TEXT NOT NULL,
                last_local_id INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (source_db, table_name)
            );

            CREATE TABLE IF NOT EXISTS agent_cursors (
                name TEXT PRIMARY KEY,
                last_seq INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def get_watermark(self, source_db: str, table_name: str):
        row = self.conn.execute(
            "SELECT last_local_id FROM watermarks WHERE source_db=? AND table_name=?",
            (source_db, table_name),
        ).fetchone()
        return row["last_local_id"] if row else None

    def set_watermark(
        self, source_db: str, table_name: str, chat_username: str, last_local_id: int, now_iso: str
    ):
        self.conn.execute(
            """
            INSERT INTO watermarks(source_db, table_name, chat_username, last_local_id, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(source_db, table_name) DO UPDATE SET
                chat_username=excluded.chat_username,
                last_local_id=MAX(watermarks.last_local_id, excluded.last_local_id),
                updated_at=excluded.updated_at
            """,
            (source_db, table_name, chat_username, last_local_id, now_iso),
        )

    def upsert_chat(
        self,
        username: str,
        table_name: str,
        chat_kind: str,
        display_name: str,
        nick_name: str,
        remark: str,
        is_group: bool,
        last_local_id: int,
        last_timestamp: int,
        added_count: int,
        now_iso: str,
    ):
        self.conn.execute(
            """
            INSERT INTO chats(username, table_name, chat_kind, display_name, nick_name, remark,
                              is_group, last_local_id, last_timestamp, synced_count, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                table_name=excluded.table_name,
                chat_kind=excluded.chat_kind,
                display_name=excluded.display_name,
                nick_name=excluded.nick_name,
                remark=excluded.remark,
                is_group=excluded.is_group,
                last_local_id=MAX(chats.last_local_id, excluded.last_local_id),
                last_timestamp=MAX(chats.last_timestamp, excluded.last_timestamp),
                synced_count=chats.synced_count + excluded.synced_count,
                updated_at=excluded.updated_at
            """,
            (
                username,
                table_name,
                chat_kind,
                display_name,
                nick_name,
                remark,
                1 if is_group else 0,
                last_local_id,
                last_timestamp,
                added_count,
                now_iso,
            ),
        )

    def insert_messages(self, records: list) -> list:
        """Insert messages (deduplicated). Returns list of newly inserted dicts with assigned seq."""
        inserted = []
        cur = self.conn.cursor()
        for rec in records:
            cur.execute(
                """
                INSERT OR IGNORE INTO messages(
                    source_db, table_name, local_id, server_id,
                    chat_username, chat_name, chat_kind, is_group,
                    sender_id, sender_name, is_self,
                    timestamp, time_iso, sort_seq,
                    local_type, type_name, text_readable, content_raw,
                    raw_json, ingested_kind, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["source_db"],
                    rec["table_name"],
                    rec["local_id"],
                    None if rec["server_id"] is None else str(rec["server_id"]),
                    rec["chat_username"],
                    rec["chat_name"],
                    rec["chat_kind"],
                    1 if rec["is_group"] else 0,
                    rec["sender_id"],
                    rec["sender_name"],
                    1 if rec["is_self"] else 0,
                    rec["timestamp"],
                    rec["time_iso"],
                    rec["sort_seq"],
                    rec["local_type"],
                    rec["type_name"],
                    rec["text_readable"],
                    rec["content_raw"],
                    rec["raw_json"],
                    rec["ingested_kind"],
                    rec["synced_at"],
                ),
            )
            if cur.rowcount == 1:
                rec = dict(rec)
                rec["seq"] = cur.lastrowid
                inserted.append(rec)
        return inserted

    def unread_live_count(self, cursor_name: str = "agent") -> int:
        c = self.get_cursor(cursor_name)
        row = self.conn.execute(
            "SELECT COUNT(*) FROM messages WHERE ingested_kind='live' AND seq > ?",
            (c,),
        ).fetchone()
        return int(row[0])

    def recompute_chat_stats(self, now_iso: str):
        self.conn.execute(
            """
            UPDATE chats
            SET synced_count = COALESCE((
                    SELECT COUNT(*) FROM messages m WHERE m.chat_username = chats.username
                ), 0),
                last_timestamp = MAX(
                    chats.last_timestamp,
                    COALESCE((SELECT MAX(m.timestamp) FROM messages m WHERE m.chat_username = chats.username), 0)
                ),
                updated_at = ?
            """,
            (now_iso,),
        )
        self.conn.commit()

    def max_seq(self) -> int:
        row = self.conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM messages").fetchone()
        return int(row["m"])

    def get_cursor(self, name: str = "agent") -> int:
        row = self.conn.execute("SELECT last_seq FROM agent_cursors WHERE name=?", (name,)).fetchone()
        return int(row["last_seq"]) if row else 0

    def set_cursor(self, seq: int, name: str = "agent", now_iso: str | None = None):
        now_iso = now_iso or datetime.now().isoformat()
        self.conn.execute(
            """
            INSERT INTO agent_cursors(name, last_seq, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET last_seq=excluded.last_seq, updated_at=excluded.updated_at
            """,
            (name, int(seq), now_iso),
        )
        self.conn.commit()


class WeChatSyncEngine:
    def __init__(self, cfg: dict, store: InboxStore, paths: RuntimePaths):
        self.cfg = cfg
        self.store = store
        self.paths = paths
        self.tz = ZoneInfo(cfg.get("timezone", "Asia/Shanghai"))
        self.own_username = cfg.get("own_username") or infer_own_username(cfg["wechat_account_dir"])
        self.mirror = DecryptedMirror(cfg, paths)
        self.contacts: dict[str, dict] = {}
        self.unnamed_groups: dict[str, str] = {}
        self.md5_to_username: dict[str, str] = {}
        self._apply_scope_config(cfg)

    def _apply_scope_config(self, cfg: dict):
        self._include_all_groups = bool(cfg.get("include_all_groups", False))
        self._group_whitelist = {
            g["username"]: g.get("label", "") for g in cfg.get("include_groups", [])
        }
        self._exclude_usernames = set(cfg.get("exclude_usernames", []))
        self._exclude_prefixes = tuple(cfg.get("exclude_prefixes", []))

    def reload_config_if_changed(self) -> bool:
        st = self.paths.config_path.stat().st_mtime_ns
        if st != self.cfg.get("_mtime_ns"):
            self.cfg = load_config(self.paths.config_path)
            self.tz = ZoneInfo(self.cfg.get("timezone", "Asia/Shanghai"))
            self.own_username = self.cfg.get("own_username") or infer_own_username(
                self.cfg["wechat_account_dir"]
            )
            self._apply_scope_config(self.cfg)
            self.mirror = DecryptedMirror(self.cfg, self.paths)
            return True
        return False

    def refresh_contacts(self, force: bool = False) -> bool:
        c_path, mode = self.mirror.sync_db("contact/contact.db", force_full=force)
        if not force and mode == "noop" and self.contacts:
            return False
        for attempt in range(2):
            try:
                if attempt == 1:
                    c_path, _ = self.mirror.sync_db("contact/contact.db", force_full=True)
                with sqlite3.connect(c_path.as_uri() + "?mode=ro&immutable=1", uri=True) as con:
                    rows = con.execute(
                        "SELECT username, local_type, verify_flag, nick_name, remark FROM contact"
                    ).fetchall()
                    contacts = {}
                    md5_map = {}
                    for u, lt, vf, nick, rem in rows:
                        if not u:
                            continue
                        contacts[u] = {
                            "local_type": lt,
                            "verify_flag": vf,
                            "nick_name": nick or "",
                            "remark": rem or "",
                        }
                        md5_map["Msg_" + hashlib.md5(u.encode()).hexdigest()] = u
                    self.unnamed_groups = load_unnamed_group_names(con, contacts, self.own_username)
                self.contacts = contacts
                self.md5_to_username = md5_map
                return True
            except sqlite3.DatabaseError:
                if attempt == 1:
                    raise
        return False

    def classify_chat(self, username: str) -> tuple[bool, str, str, bool]:
        """Return (included, chat_kind, display_name, is_group)."""
        if not username:
            return False, "unknown", "", False
        if username.endswith("@chatroom"):
            if not self._include_all_groups and username not in self._group_whitelist:
                return False, "group_excluded", "", True
            label = self._group_whitelist.get(username, "")
            info = self.contacts.get(username, {})
            disp = (
                label
                or info.get("remark")
                or info.get("nick_name")
                or self.unnamed_groups.get(username)
                or username
            )
            return True, "group", disp, True

        if username in self._exclude_usernames or username.startswith(self._exclude_prefixes):
            return False, "service_excluded", username, False

        info = self.contacts.get(username, {})
        disp = info.get("remark") or info.get("nick_name") or username

        if username == "filehelper":
            return (
                bool(self.cfg.get("include_filehelper", True)),
                "filehelper",
                info.get("nick_name") or "文件传输助手",
                False,
            )
        if username.endswith("@kefu.openim"):
            return bool(self.cfg.get("include_kefu", True)), "kefu", disp, False
        if username.endswith("@openim"):
            return bool(self.cfg.get("include_openim", True)), "openim", disp, False
        return bool(self.cfg.get("include_all_direct_chats", True)), "direct", disp, False

    def display_for_sender(
        self, sender_id: str, chat_username: str, chat_name: str, is_group: bool, base_type: int
    ) -> str:
        if base_type in (10000, 10002) and (not sender_id or (is_group and sender_id == chat_username)):
            return "系统"
        if sender_id == self.own_username:
            return "我"
        if not is_group and sender_id == chat_username:
            return chat_name
        if sender_id in self.contacts:
            c = self.contacts[sender_id]
            return c.get("remark") or c.get("nick_name") or sender_id
        return sender_id or "系统"

    def _row_to_record(
        self,
        row: sqlite3.Row,
        source_db: str,
        table_name: str,
        chat_username: str,
        chat_name: str,
        chat_kind: str,
        is_group: bool,
        name2id: dict,
        ingested_kind: str,
        now_iso: str,
    ) -> dict:
        r = dict(row)
        raw_content = decompress_content(r.get("message_content"), r.get("WCDB_CT_message_content"))
        sender_from_content, readable = format_readable(r["local_type"], raw_content, is_group)
        rsid = r.get("real_sender_id")
        sender_id = name2id.get(rsid, "")
        if is_group and (not sender_id or sender_id == chat_username) and sender_from_content:
            sender_id = sender_from_content
        base_type = int(r["local_type"]) & 0xFFFFFFFF
        sender_name = self.display_for_sender(sender_id, chat_username, chat_name, is_group, base_type)
        is_self = sender_id == self.own_username
        ts = int(r["create_time"])
        time_iso = datetime.fromtimestamp(ts, self.tz).isoformat()
        raw_json = None
        if self.cfg.get("store_raw_json", True):
            raw_obj = {
                k: ({"base64": base64.b64encode(v).decode()} if isinstance(v, bytes) else v)
                for k, v in r.items()
            }
            raw_json = json.dumps(raw_obj, ensure_ascii=False, separators=(",", ":"))
        return {
            "source_db": source_db,
            "table_name": table_name,
            "local_id": int(r["local_id"]),
            "server_id": r.get("server_id"),
            "chat_username": chat_username,
            "chat_name": chat_name,
            "chat_kind": chat_kind,
            "is_group": is_group,
            "sender_id": sender_id,
            "sender_name": sender_name,
            "is_self": is_self,
            "timestamp": ts,
            "time_iso": time_iso,
            "sort_seq": int(r.get("sort_seq") or 0),
            "local_type": int(r["local_type"]),
            "type_name": format_msg_type(r["local_type"]),
            "text_readable": readable,
            "content_raw": raw_content,
            "raw_json": raw_json,
            "ingested_kind": ingested_kind,
            "synced_at": now_iso,
        }

    def backfill_streaming(
        self, source_dbs: list[str], since_ts: int = 0, emit_files: bool = False
    ) -> dict:
        """Memory-efficient streaming backfill across live + historical message DBs."""
        with file_lock(self.paths.sync_lock):
            t0 = time.perf_counter()
            self.reload_config_if_changed()
            self.refresh_contacts(force=True)
            now_iso = datetime.now(self.tz).isoformat()
            db_checks = []
            total_scanned = 0
            total_inserted = 0
            decode_failures = []
            unmapped_tables = []

            with tempfile.TemporaryDirectory(prefix="wx-backfill-", dir=str(self.paths.cache_dir)) as tmp:
                work = Path(tmp)
                for rel in source_dbs:
                    if rel == "message/message_0.db":
                        m_path, mode = self.mirror.sync_db(rel, force_full=False)
                        st = self.mirror.state.get(rel, {})
                        snap_size = (st.get("db_stamp") or [0])[0]
                        wal_frames = st.get("applied_frames", 0)
                    else:
                        src = self.mirror.db_root / rel
                        enc_db = work / (rel.replace("/", "__") + ".enc")
                        enc_wal = Path(str(enc_db) + "-wal")
                        src_wal = Path(str(src) + "-wal")
                        for _ in range(10):
                            before = (file_stamp(src), file_stamp(src_wal))
                            shutil.copyfile(src, enc_db)
                            if src_wal.exists():
                                shutil.copyfile(src_wal, enc_wal)
                            elif enc_wal.exists():
                                enc_wal.unlink()
                            if before == (file_stamp(src), file_stamp(src_wal)):
                                break
                            time.sleep(0.05)
                        key = self.mirror._key_bytes(rel)
                        m_path = work / (rel.replace("/", "__") + ".dec")
                        full_decrypt(enc_db, m_path, key)
                        wal_frames = 0
                        if enc_wal.exists():
                            _, frames, committed, pages = parse_wal_committed(enc_wal.read_bytes())
                            if committed > 0:
                                apply_wal_frames(m_path, key, frames, 0, committed, pages)
                                wal_frames = committed
                        snap_size = enc_db.stat().st_size
                        mode = "temp_full"

                    db_matched_rows = 0
                    db_inserted_rows = 0
                    db_watched_tables = 0
                    with sqlite3.connect(m_path.as_uri() + "?mode=ro&immutable=1", uri=True) as mcon:
                        qcheck = mcon.execute("PRAGMA quick_check").fetchall()
                        integrity = "ok" if qcheck == [("ok",)] else str(qcheck)
                        if integrity != "ok":
                            raise RuntimeError(f"quick_check failed for {rel}: {integrity}")
                        mcon.row_factory = sqlite3.Row
                        tbls = [
                            r[0]
                            for r in mcon.execute(
                                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                            ).fetchall()
                        ]
                        name2id = dict(mcon.execute("SELECT rowid, user_name FROM Name2Id").fetchall())
                        local_md5 = dict(self.md5_to_username)
                        for uname in name2id.values():
                            if uname:
                                local_md5.setdefault("Msg_" + hashlib.md5(uname.encode()).hexdigest(), uname)

                        for tbl in tbls:
                            uname = local_md5.get(tbl)
                            if not uname:
                                unmapped_tables.append(f"{rel}:{tbl}")
                                continue
                            included, chat_kind, disp, is_group = self.classify_chat(uname)
                            if not included:
                                continue
                            db_watched_tables += 1
                            mx_row = mcon.execute(
                                f"SELECT MAX(local_id), MAX(create_time) FROM [{tbl}]"
                            ).fetchone()
                            max_lid = int(mx_row[0] or 0)
                            max_ts = int(mx_row[1] or 0)
                            c_info = self.contacts.get(uname, {})

                            cur = mcon.execute(
                                f"SELECT * FROM [{tbl}] WHERE create_time >= ? ORDER BY local_id ASC",
                                (int(since_ts),),
                            )
                            while True:
                                batch = cur.fetchmany(5000)
                                if not batch:
                                    break
                                recs = []
                                for row in batch:
                                    rec = self._row_to_record(
                                        row,
                                        rel,
                                        tbl,
                                        uname,
                                        disp,
                                        chat_kind,
                                        is_group,
                                        name2id,
                                        "backfill",
                                        now_iso,
                                    )
                                    if rec["content_raw"] is None:
                                        decode_failures.append(
                                            {"source_db": rel, "table_name": tbl, "local_id": rec["local_id"]}
                                        )
                                    recs.append(rec)
                                inserted = self.store.insert_messages(recs)
                                self.store.conn.commit()
                                if emit_files and inserted:
                                    self._emit_feed_and_log(inserted)
                                db_matched_rows += len(batch)
                                db_inserted_rows += len(inserted)
                                total_scanned += len(batch)
                                total_inserted += len(inserted)

                            self.store.set_watermark(rel, tbl, uname, max_lid, now_iso)
                            self.store.upsert_chat(
                                uname,
                                tbl,
                                chat_kind,
                                disp,
                                c_info.get("nick_name", ""),
                                c_info.get("remark", ""),
                                is_group,
                                max_lid,
                                max_ts,
                                0,
                                now_iso,
                            )
                            self.store.conn.commit()

                    db_checks.append(
                        {
                            "database": rel,
                            "mode": mode,
                            "snapshot_size": snap_size,
                            "committed_wal_frames": wal_frames,
                            "integrity": integrity,
                            "watched_tables": db_watched_tables,
                            "matched_rows": db_matched_rows,
                            "inserted_rows": db_inserted_rows,
                        }
                    )

            self.store.recompute_chat_stats(now_iso)
            elapsed_s = round(time.perf_counter() - t0, 2)
            return {
                "backfilled_at": now_iso,
                "elapsed_seconds": elapsed_s,
                "since_ts": since_ts,
                "total_scanned": total_scanned,
                "total_inserted": total_inserted,
                "total_stored": self.store.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                "decode_failures": decode_failures,
                "unmapped_tables": unmapped_tables,
                "database_checks": db_checks,
            }

    def _emit_feed_and_log(self, inserted: list):
        if not inserted:
            return
        by_date: dict[str, list[str]] = {}
        log_lines: list[str] = []
        for rec in inserted:
            day = rec["time_iso"][:10]
            feed_item = {
                "seq": rec["seq"],
                "time": rec["time_iso"],
                "timestamp": rec["timestamp"],
                "chat_username": rec["chat_username"],
                "chat_name": rec["chat_name"],
                "chat_kind": rec["chat_kind"],
                "is_group": rec["is_group"],
                "sender_id": rec["sender_id"],
                "sender_name": rec["sender_name"],
                "is_self": rec["is_self"],
                "type": rec["local_type"],
                "type_name": rec["type_name"],
                "text": rec["text_readable"],
                "source_db": rec["source_db"],
                "local_id": rec["local_id"],
                "server_id": rec["server_id"],
                "ingested_kind": rec["ingested_kind"],
                "synced_at": rec["synced_at"],
            }
            by_date.setdefault(day, []).append(json.dumps(feed_item, ensure_ascii=False))
            t_short = rec["time_iso"][:19].replace("T", " ")
            one_line = rec["text_readable"].replace("\n", " ⏎ ")
            if len(one_line) > 300:
                one_line = one_line[:300] + "..."
            scope_tag = "群" if rec["is_group"] else "私"
            log_lines.append(
                f"#{rec['seq']} [{t_short}] [{scope_tag}:{rec['chat_name']}] {rec['sender_name']}: {one_line}"
            )
        for day, lines in by_date.items():
            with (self.paths.feed_dir / f"{day}.jsonl").open("a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        with self.paths.latest_log.open("a", encoding="utf-8") as f:
            f.write("\n".join(log_lines) + "\n")

    def sync_once(
        self,
        source_dbs=None,
        seed_since_ts=None,
        baseline_only: bool = False,
        ingested_kind: str = "live",
        force_full: bool = False,
        emit_files: bool = True,
        rescan_tables: bool = False,
    ) -> dict:
        """Run one atomic incremental sync pass under exclusive lock."""
        with file_lock(self.paths.sync_lock):
            return self._sync_once_locked(
                source_dbs=source_dbs,
                seed_since_ts=seed_since_ts,
                baseline_only=baseline_only,
                ingested_kind=ingested_kind,
                force_full=force_full,
                emit_files=emit_files,
                rescan_tables=rescan_tables,
            )

    def _sync_once_locked(
        self,
        source_dbs,
        seed_since_ts,
        baseline_only,
        ingested_kind,
        force_full,
        emit_files,
        rescan_tables,
    ) -> dict:
        t0 = time.perf_counter()
        self.reload_config_if_changed()
        self.refresh_contacts(force=force_full)

        if source_dbs is None:
            source_dbs = ["message/message_0.db"]

        now_iso = datetime.now(self.tz).isoformat()
        all_new_records = []
        db_modes = {}
        watched_direct = 0
        watched_groups = 0
        unmapped_tables = []

        for rel in source_dbs:
            for attempt in range(2):
                do_full = force_full or (attempt == 1)
                m_path, mode = self.mirror.sync_db(rel, force_full=do_full)
                db_modes[rel] = mode
                if (
                    attempt == 0
                    and mode == "noop"
                    and seed_since_ts is None
                    and not baseline_only
                    and not force_full
                    and not rescan_tables
                    and self.store.conn.execute(
                        "SELECT COUNT(*) FROM watermarks WHERE source_db=?", (rel,)
                    ).fetchone()[0]
                    > 0
                ):
                    break

                try:
                    with sqlite3.connect(m_path.as_uri() + "?mode=ro&immutable=1", uri=True) as mcon:
                        mcon.row_factory = sqlite3.Row
                        tbls = [
                            r[0]
                            for r in mcon.execute(
                                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                            ).fetchall()
                        ]
                        name2id = dict(mcon.execute("SELECT rowid, user_name FROM Name2Id").fetchall())
                        local_md5 = dict(self.md5_to_username)
                        for uname in name2id.values():
                            if uname:
                                local_md5.setdefault("Msg_" + hashlib.md5(uname.encode()).hexdigest(), uname)

                        if any(t not in local_md5 for t in tbls):
                            self.refresh_contacts(force=True)
                            for k, v in self.md5_to_username.items():
                                local_md5.setdefault(k, v)

                        for tbl in tbls:
                            uname = local_md5.get(tbl)
                            if not uname:
                                unmapped_tables.append(f"{rel}:{tbl}")
                                continue
                            included, chat_kind, disp, is_group = self.classify_chat(uname)
                            if not included:
                                continue
                            if rel == "message/message_0.db":
                                if is_group:
                                    watched_groups += 1
                                else:
                                    watched_direct += 1

                            mx_row = mcon.execute(
                                f"SELECT MAX(local_id), MAX(create_time) FROM [{tbl}]"
                            ).fetchone()
                            max_lid = int(mx_row[0] or 0)
                            max_ts = int(mx_row[1] or 0)
                            c_info = self.contacts.get(uname, {})
                            wm = self.store.get_watermark(rel, tbl)

                            if baseline_only:
                                self.store.set_watermark(rel, tbl, uname, max_lid, now_iso)
                                self.store.upsert_chat(
                                    uname,
                                    tbl,
                                    chat_kind,
                                    disp,
                                    c_info.get("nick_name", ""),
                                    c_info.get("remark", ""),
                                    is_group,
                                    max_lid,
                                    max_ts,
                                    0,
                                    now_iso,
                                )
                                continue

                            if seed_since_ts is not None:
                                rows = mcon.execute(
                                    f"SELECT * FROM [{tbl}] WHERE create_time >= ? ORDER BY local_id ASC",
                                    (int(seed_since_ts),),
                                ).fetchall()
                                recs = [
                                    self._row_to_record(
                                        row,
                                        rel,
                                        tbl,
                                        uname,
                                        disp,
                                        chat_kind,
                                        is_group,
                                        name2id,
                                        ingested_kind,
                                        now_iso,
                                    )
                                    for row in rows
                                ]
                                all_new_records.extend(recs)
                                self.store.set_watermark(rel, tbl, uname, max_lid, now_iso)
                                self.store.upsert_chat(
                                    uname,
                                    tbl,
                                    chat_kind,
                                    disp,
                                    c_info.get("nick_name", ""),
                                    c_info.get("remark", ""),
                                    is_group,
                                    max_lid,
                                    max_ts,
                                    0,
                                    now_iso,
                                )
                                continue

                            if wm is None:
                                wm = 0
                            if max_lid <= wm:
                                continue

                            rows = mcon.execute(
                                f"SELECT * FROM [{tbl}] WHERE local_id > ? ORDER BY local_id ASC",
                                (wm,),
                            ).fetchall()
                            recs = [
                                self._row_to_record(
                                    row,
                                    rel,
                                    tbl,
                                    uname,
                                    disp,
                                    chat_kind,
                                    is_group,
                                    name2id,
                                    ingested_kind,
                                    now_iso,
                                )
                                for row in rows
                            ]
                            all_new_records.extend(recs)
                            self.store.set_watermark(rel, tbl, uname, max_lid, now_iso)
                            self.store.upsert_chat(
                                uname,
                                tbl,
                                chat_kind,
                                disp,
                                c_info.get("nick_name", ""),
                                c_info.get("remark", ""),
                                is_group,
                                max_lid,
                                max_ts,
                                0,
                                now_iso,
                            )
                    break
                except sqlite3.DatabaseError:
                    if attempt == 1:
                        raise

        all_new_records.sort(key=lambda r: (r["timestamp"], r["sort_seq"], r["local_id"]))
        inserted = self.store.insert_messages(all_new_records)
        counts_by_chat: dict[str, int] = {}
        last_ts_by_chat: dict[str, int] = {}
        for rec in inserted:
            u = rec["chat_username"]
            counts_by_chat[u] = counts_by_chat.get(u, 0) + 1
            if rec["timestamp"] > last_ts_by_chat.get(u, 0):
                last_ts_by_chat[u] = rec["timestamp"]
        for u, cnt in counts_by_chat.items():
            self.store.conn.execute(
                "UPDATE chats SET synced_count = synced_count + ?, "
                "last_timestamp = MAX(last_timestamp, ?), updated_at = ? WHERE username = ?",
                (cnt, last_ts_by_chat[u], now_iso, u),
            )
        self.store.conn.commit()

        if emit_files and inserted:
            self._emit_feed_and_log(inserted)

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "synced_at": now_iso,
            "elapsed_ms": elapsed_ms,
            "db_modes": db_modes,
            "new_messages": len(inserted),
            "messages": inserted,
            "watched_direct": watched_direct,
            "watched_groups": watched_groups,
            "unmapped_tables": unmapped_tables,
        }


def parse_since_arg(since: str, tz: ZoneInfo) -> int:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(since.strip(), fmt).replace(tzinfo=tz)
            return int(dt.timestamp())
        except ValueError:
            continue
    raise ValueError(f"Invalid --since format: {since} (use YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")


def print_messages(rows, as_json: bool = False):
    if as_json:
        out = []
        for r in rows:
            d = dict(r)
            d.pop("raw_json", None)
            out.append(d)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return
    if not rows:
        print("(没有消息)")
        return
    for r in rows:
        t = r["time_iso"][:19].replace("T", " ")
        tag = "群" if r["is_group"] else "私"
        body = r["text_readable"].replace("\n", "\n    ")
        print(f"#{r['seq']} [{t}] [{tag}:{r['chat_name']}] {r['sender_name']}: {body}")


def daemon_alive(paths: RuntimePaths) -> int:
    if not paths.daemon_pid.is_file():
        return 0
    try:
        pid = int(paths.daemon_pid.read_text(encoding="utf-8").strip())
        os.kill(pid, 0)
        return pid
    except Exception:
        return 0


def cmd_init(args, cfg, store, paths):
    tz = ZoneInfo(cfg.get("timezone", "Asia/Shanghai"))
    engine = WeChatSyncEngine(cfg, store, paths)
    if args.now:
        res = engine.sync_once(baseline_only=True, force_full=True, emit_files=False)
    else:
        since_str = args.since or datetime.now(tz).strftime("%Y-%m-%d")
        since_ts = parse_since_arg(since_str, tz)
        res = engine.sync_once(seed_since_ts=since_ts, ingested_kind="seed", force_full=True, emit_files=True)
    if not args.keep_unread:
        store.set_cursor(store.max_seq(), name="agent", now_iso=res["synced_at"])
    res_out = {k: v for k, v in res.items() if k != "messages"}
    res_out["total_stored"] = store.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    res_out["agent_cursor"] = store.get_cursor("agent")
    print(json.dumps(res_out, ensure_ascii=False, indent=2))


def cmd_sync(args, cfg, store, paths):
    engine = WeChatSyncEngine(cfg, store, paths)
    res = engine.sync_once(ingested_kind="live", force_full=args.full, emit_files=True)
    if args.show and res["messages"]:
        print_messages(res["messages"], as_json=False)
    out = {k: v for k, v in res.items() if k != "messages"}
    out["unread_for_agent"] = store.unread_live_count("agent")
    print(json.dumps(out, ensure_ascii=False, indent=2))


def cmd_watch(args, cfg, store, paths):
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        lock_cm = file_lock(paths.daemon_lock, blocking=False)
        lock_cm.__enter__()
    except BlockingIOError:
        existing = daemon_alive(paths)
        print(f"Another watch daemon is already running (pid={existing}).", file=sys.stderr)
        sys.exit(1)

    tz = ZoneInfo(cfg.get("timezone", "Asia/Shanghai"))
    interval = float(args.interval or cfg.get("poll_interval_seconds", 2.0))
    started_at = datetime.now(tz).isoformat()
    pid = os.getpid()
    paths.daemon_pid.write_text(str(pid), encoding="utf-8")

    engine = WeChatSyncEngine(cfg, store, paths)
    sns_store = None
    sns_engine = None

    def _sns_available() -> bool:
        return (
            bool(engine.cfg.get("sync_moments", True))
            and (engine.mirror.db_root / "sns/sns.db").is_file()
            and get_key_info(engine.mirror.keys, "sns/sns.db") is not None
        )

    def _ensure_sns_engine():
        nonlocal sns_store, sns_engine
        if sns_store is None:
            paths.moments.ensure_dirs()
            sns_store = moments_sync.MomentsStore(paths.moments.moments_db)
            sns_engine = moments_sync.MomentsSyncEngine(engine.cfg, engine.mirror, sns_store, paths.moments)
        else:
            sns_engine.cfg = engine.cfg
            sns_engine.mirror = engine.mirror
        return sns_engine

    has_wm = store.conn.execute("SELECT COUNT(*) FROM watermarks").fetchone()[0] > 0
    if not has_wm:
        today_ts = parse_since_arg(datetime.now(tz).strftime("%Y-%m-%d"), tz)
        init_res = engine.sync_once(seed_since_ts=today_ts, ingested_kind="seed", force_full=True, emit_files=True)
        store.set_cursor(store.max_seq(), name="agent", now_iso=init_res["synced_at"])

    stats = {
        "pid": pid,
        "started_at": started_at,
        "poll_interval_seconds": interval,
        "last_poll_at": started_at,
        "last_sync_at": None,
        "last_mode": None,
        "sync_cycles": 0,
        "fast_wal_syncs": 0,
        "full_refresh_syncs": 0,
        "live_messages_ingested": 0,
        "last_message_time": None,
        "last_message_chat": None,
        "sns_sync_cycles": 0,
        "sns_last_sync_at": None,
        "sns_live_posts_ingested": 0,
        "last_error": None,
    }

    def write_status():
        total_msgs = store.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        unread = store.unread_live_count("agent")
        chats_direct = store.conn.execute("SELECT COUNT(*) FROM chats WHERE is_group=0").fetchone()[0]
        chats_group = store.conn.execute("SELECT COUNT(*) FROM chats WHERE is_group=1").fetchone()[0]
        payload = dict(stats)
        payload.update(
            {
                "total_messages_stored": total_msgs,
                "unread_for_agent": unread,
                "watched_direct_chats": chats_direct,
                "watched_group_chats": chats_group,
                "include_all_groups": bool(engine.cfg.get("include_all_groups", False)),
                "target_groups": [g.get("label") or g["username"] for g in engine.cfg.get("include_groups", [])],
            }
        )
        if sns_store is not None:
            payload.update(
                {
                    "sns_total_posts": sns_store.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0],
                    "sns_total_authors": sns_store.conn.execute("SELECT COUNT(*) FROM sns_authors").fetchone()[0],
                    "sns_unread_for_agent": sns_store.unread_live_count("agent"),
                }
            )
        atomic_write_text(paths.status_json, json.dumps(payload, ensure_ascii=False, indent=2))

    print(f"[{started_at}] wechat_sync watch started (pid={pid}, interval={interval}s)", flush=True)
    last_access_log_at = 0.0

    def check_source_access(ts_iso: str) -> bool:
        nonlocal last_access_log_at
        try:
            with (engine.mirror.db_root / "message/message_0.db").open("rb") as _f:
                _b = _f.read(16)
            print(f"[{ts_iso}] source read check OK ({len(_b)} bytes)", flush=True)
            stats["last_error"] = None
            return True
        except Exception as e:
            stats["last_error"] = f"{ts_iso} SOURCE_ACCESS_ERROR {type(e).__name__}: {e}"
            now_mono = time.monotonic()
            if last_access_log_at == 0.0 or (now_mono - last_access_log_at) >= 3600.0:
                last_access_log_at = now_mono
                print(f"[ERR] {stats['last_error']}", file=sys.stderr, flush=True)
            return False

    source_access_ok = check_source_access(started_at)
    write_status()

    try:
        last_access_retry = time.monotonic()
        while not _STOP_REQUESTED:
            now_iso = datetime.now(tz).isoformat()
            stats["last_poll_at"] = now_iso
            try:
                if not source_access_ok:
                    if time.monotonic() - last_access_retry >= 10.0:
                        last_access_retry = time.monotonic()
                        source_access_ok = check_source_access(now_iso)
                        write_status()
                    if not source_access_ok:
                        slept = 0.0
                        while slept < interval and not _STOP_REQUESTED:
                            time.sleep(min(0.25, interval - slept))
                            slept += 0.25
                        continue

                cfg_reloaded = engine.reload_config_if_changed()
                changed = cfg_reloaded or engine.mirror.has_source_changed("message/message_0.db")
                if changed:
                    res = engine.sync_once(
                        ingested_kind="live", emit_files=True, rescan_tables=cfg_reloaded
                    )
                    mode = res["db_modes"].get("message/message_0.db", "noop")
                    stats["sync_cycles"] += 1
                    stats["last_sync_at"] = res["synced_at"]
                    stats["last_mode"] = mode
                    stats["last_error"] = None
                    if mode == "wal_fast":
                        stats["fast_wal_syncs"] += 1
                    elif mode == "full":
                        stats["full_refresh_syncs"] += 1
                    if res["new_messages"] > 0:
                        stats["live_messages_ingested"] += res["new_messages"]
                        last_m = res["messages"][-1]
                        stats["last_message_time"] = last_m["time_iso"]
                        stats["last_message_chat"] = last_m["chat_name"]
                        for m in res["messages"]:
                            t = m["time_iso"][:19].replace("T", " ")
                            tag = "群" if m["is_group"] else "私"
                            one = m["text_readable"].replace("\n", " ⏎ ")
                            print(
                                f"[NEW] #{m['seq']} [{t}] [{tag}:{m['chat_name']}] {m['sender_name']}: {one}",
                                flush=True,
                            )
                    write_status()
                elif stats["sync_cycles"] == 0:
                    write_status()

                if _sns_available() and (
                    cfg_reloaded or engine.mirror.has_source_changed("sns/sns.db")
                ):
                    se = _ensure_sns_engine()
                    sns_res = se.sync_once(ingested_kind="live", export_files=True)
                    if sns_res["mode"] != "noop":
                        stats["sns_sync_cycles"] += 1
                        stats["sns_last_sync_at"] = sns_res["synced_at"]
                        stats["sns_live_posts_ingested"] += sns_res["new_posts"]
                        if sns_res["new_posts"] > 0 or sns_res["updated_posts"] > 0:
                            print(
                                f"[SNS] +{sns_res['new_posts']} new, ~{sns_res['updated_posts']} updated "
                                f"(mode={sns_res['mode']}, total={sns_res['total_posts']})",
                                flush=True,
                            )
                        write_status()
            except Exception as e:
                stats["last_error"] = f"{now_iso} {type(e).__name__}: {e}"
                print(f"[ERR] {stats['last_error']}", file=sys.stderr, flush=True)
                write_status()

            slept = 0.0
            while slept < interval and not _STOP_REQUESTED:
                step = min(0.25, interval - slept)
                time.sleep(step)
                slept += step
    finally:
        stats["stopped_at"] = datetime.now(tz).isoformat()
        write_status()
        if sns_store is not None:
            sns_store.close()
        try:
            if paths.daemon_pid.is_file() and paths.daemon_pid.read_text(encoding="utf-8").strip() == str(pid):
                paths.daemon_pid.unlink()
        except OSError:
            pass
        lock_cm.__exit__(None, None, None)
        print(f"[{stats['stopped_at']}] wechat_sync watch stopped.", flush=True)


def cmd_inbox(args, cfg, store, paths):
    if args.sync:
        WeChatSyncEngine(cfg, store, paths).sync_once(ingested_kind="live", emit_files=True)
    cursor_val = store.get_cursor(args.cursor)
    clauses = ["ingested_kind = 'live'", "seq > ?"]
    params: list = [cursor_val]
    if args.chat:
        clauses.append("(chat_name LIKE ? OR chat_username = ?)")
        params.extend([f"%{args.chat}%", args.chat])
    if args.group_only:
        clauses.append("is_group = 1")
    elif args.direct_only:
        clauses.append("is_group = 0")
    sql = f"SELECT * FROM messages WHERE {' AND '.join(clauses)} ORDER BY seq ASC LIMIT ?"
    rows = store.conn.execute(sql, (*params, args.limit)).fetchall()
    print_messages(rows, as_json=args.json)
    if args.ack and rows:
        new_cursor = max(int(r["seq"]) for r in rows)
        store.set_cursor(
            new_cursor,
            name=args.cursor,
            now_iso=datetime.now(ZoneInfo(cfg["timezone"])).isoformat(),
        )
        if not args.json:
            print(f"\n[已确认读到 seq=#{new_cursor}，共 {len(rows)} 条]")


def cmd_recent(args, cfg, store, paths):
    if args.sync:
        WeChatSyncEngine(cfg, store, paths).sync_once(ingested_kind="live", emit_files=True)
    tz = ZoneInfo(cfg["timezone"])
    clauses, params = [], []
    if args.chat:
        clauses.append("(chat_name LIKE ? OR chat_username = ?)")
        params.extend([f"%{args.chat}%", args.chat])
    if args.since:
        clauses.append("timestamp >= ?")
        params.append(parse_since_arg(args.since, tz))
    if args.group_only:
        clauses.append("is_group = 1")
    elif args.direct_only:
        clauses.append("is_group = 0")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = store.conn.execute(
        f"SELECT * FROM messages {where} ORDER BY timestamp DESC, sort_seq DESC, seq DESC LIMIT ?",
        (*params, args.limit),
    ).fetchall()
    rows = list(reversed(rows))
    print_messages(rows, as_json=args.json)


def cmd_today(args, cfg, store, paths):
    tz = ZoneInfo(cfg["timezone"])
    args.since = datetime.now(tz).strftime("%Y-%m-%d")
    cmd_recent(args, cfg, store, paths)


def cmd_search(args, cfg, store, _paths):
    q_like = f"%{args.query}%"
    clauses = ["(text_readable LIKE ? OR chat_name LIKE ? OR sender_name LIKE ?)"]
    params: list = [q_like, q_like, q_like]
    if args.chat:
        clauses.append("(chat_name LIKE ? OR chat_username = ?)")
        params.extend([f"%{args.chat}%", args.chat])
    sql = f"""
        SELECT *
        FROM messages
        WHERE {' AND '.join(clauses)}
        ORDER BY timestamp DESC, seq DESC
        LIMIT ?
    """
    rows = store.conn.execute(sql, (*params, args.limit)).fetchall()
    print_messages(list(reversed(rows)), as_json=args.json)


def cmd_backfill(args, cfg, store, paths):
    tz = ZoneInfo(cfg["timezone"])
    engine = WeChatSyncEngine(cfg, store, paths)
    since_ts = 0 if args.all else parse_since_arg(args.since, tz)
    dbs = ["message/message_0.db"]
    if args.include_archive_dbs:
        db_dir = Path(cfg["wechat_account_dir"]).expanduser() / "db_storage/message"
        dbs = sorted(
            f"message/{p.name}"
            for p in db_dir.glob("message_*.db")
            if re.fullmatch(r"message_\d+\.db", p.name)
        )
    res = engine.backfill_streaming(
        source_dbs=dbs,
        since_ts=since_ts,
        emit_files=args.emit_files,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))


def _safe_filename(name: str, fallback: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t\x00-\x1f]+', "_", (name or "").strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" ._")
    return cleaned[:60] if cleaned else fallback


def cmd_export_archive(args, cfg, _store, paths):
    tz = ZoneInfo(cfg["timezone"])
    out_dir = Path(args.output_dir).expanduser().resolve()
    if out_dir.exists() and not args.overwrite:
        raise RuntimeError(f"Output directory already exists: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass

    t0 = time.perf_counter()
    exported_at = datetime.now(tz).isoformat()
    date_tag = datetime.now(tz).strftime("%Y%m%d")
    zip_name = f"wechat_history_full_{date_tag}.zip"
    zip_path = out_dir / zip_name

    # Dedicated read-only WAL snapshot transaction so concurrent `watch` daemon writes
    # never cause count mismatches between initial COUNT(*) and per-chat queries.
    snap_conn = sqlite3.connect(
        paths.inbox_db.as_uri() + "?mode=ro", uri=True, isolation_level=None, timeout=30.0
    )
    snap_conn.row_factory = sqlite3.Row
    snap_conn.execute("BEGIN")
    try:
        chats = snap_conn.execute(
            "SELECT * FROM chats ORDER BY is_group DESC, last_timestamp DESC, username ASC"
        ).fetchall()
        total_db_msgs = snap_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        by_source = dict(
            snap_conn.execute(
                "SELECT source_db, COUNT(*) FROM messages GROUP BY source_db ORDER BY source_db"
            ).fetchall()
        )
        by_type = dict(
            snap_conn.execute(
                "SELECT type_name, COUNT(*) FROM messages GROUP BY type_name ORDER BY COUNT(*) DESC"
            ).fetchall()
        )

        chat_entries = []
        exported_msgs = 0
        global_first = None
        global_last = None
        direct_count = 0
        group_count = 0

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for c in chats:
                uname = c["username"]
                is_group = bool(c["is_group"])
                if is_group:
                    group_count += 1
                else:
                    direct_count += 1
                subdir = "groups" if is_group else "direct"
                safe_disp = _safe_filename(c["display_name"], uname)
                safe_u = _safe_filename(uname, "chat")
                arc_member = f"{subdir}/{safe_disp}__{safe_u}.jsonl"

                cur = snap_conn.execute(
                    """
                    SELECT source_db, local_id, server_id, timestamp, time_iso, sort_seq,
                           local_type, type_name, chat_username, chat_name, chat_kind,
                           is_group, sender_id, sender_name, is_self, text_readable,
                           content_raw, raw_json
                    FROM messages
                    WHERE chat_username = ?
                    ORDER BY timestamp ASC, sort_seq ASC, local_id ASC
                    """,
                    (uname,),
                )

                cnt = 0
                first_t = None
                last_t = None
                sha = hashlib.sha256()
                with zf.open(arc_member, "w", force_zip64=True) as member_f:
                    while True:
                        batch = cur.fetchmany(4000)
                        if not batch:
                            break
                        lines = []
                        for r in batch:
                            cnt += 1
                            if first_t is None:
                                first_t = r["time_iso"]
                            last_t = r["time_iso"]
                            sid = r["server_id"]
                            if sid is not None and re.fullmatch(r"-?\d+", sid):
                                sid = int(sid)
                            obj = {
                                "source": r["source_db"],
                                "local_id": r["local_id"],
                                "server_id": sid,
                                "timestamp": r["timestamp"],
                                "time": r["time_iso"],
                                "sort_seq": r["sort_seq"],
                                "type": r["local_type"],
                                "type_name": r["type_name"],
                                "chat_username": r["chat_username"],
                                "chat_name": r["chat_name"],
                                "chat_kind": r["chat_kind"],
                                "is_group": bool(r["is_group"]),
                                "sender_id": r["sender_id"],
                                "sender_name": r["sender_name"],
                                "is_self": bool(r["is_self"]),
                                "text": r["text_readable"],
                                "content": r["content_raw"],
                                "raw": json.loads(r["raw_json"]) if r["raw_json"] else None,
                            }
                            lines.append(
                                json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
                                .replace("\u2028", "\\u2028")
                                .replace("\u2029", "\\u2029")
                                .replace("\u0085", "\\u0085")
                            )
                        chunk = ("\n".join(lines) + "\n").encode("utf-8")
                        sha.update(chunk)
                        member_f.write(chunk)

                exported_msgs += cnt
                if first_t and (global_first is None or first_t < global_first):
                    global_first = first_t
                if last_t and (global_last is None or last_t > global_last):
                    global_last = last_t

                chat_entries.append(
                    {
                        "username": uname,
                        "display_name": c["display_name"],
                        "nick_name": c["nick_name"],
                        "remark": c["remark"],
                        "chat_kind": c["chat_kind"],
                        "is_group": is_group,
                        "count": cnt,
                        "first": first_t,
                        "last": last_t,
                        "archive_path": arc_member,
                        "jsonl_sha256": sha.hexdigest(),
                    }
                )

            assert exported_msgs == total_db_msgs, f"Mismatch: exported={exported_msgs}, db={total_db_msgs}"

            index_bytes = json.dumps(chat_entries, ensure_ascii=False, indent=2).encode("utf-8")
            zf.writestr("chats_index.json", index_bytes)

            manifest = {
                "exported_at": exported_at,
                "timezone": cfg.get("timezone", "Asia/Shanghai"),
                "complete": True,
                "unreadable_databases": [],
                "decode_failures": [],
                "local_only": True,
                "media_policy": "仅本地导出。图片、表情、语音、视频及附件保留占位和原始数据库元数据，未请求远程链接，未导出独立媒体文件。",
                "scope": {
                    "direct_chats": direct_count,
                    "group_chats": group_count,
                    "total_chats": len(chat_entries),
                    "include_all_groups": bool(cfg.get("include_all_groups", False)),
                    "target_groups": cfg.get("include_groups", []),
                    "excluded_usernames": cfg.get("exclude_usernames", []),
                    "excluded_prefixes": cfg.get("exclude_prefixes", []),
                },
                "summary": {
                    "total_chats": len(chat_entries),
                    "direct_chats": direct_count,
                    "group_chats": group_count,
                    "total_messages": exported_msgs,
                    "first": global_first,
                    "last": global_last,
                    "by_source_db": by_source,
                    "by_type": by_type,
                },
                "archive_file": zip_name,
            }
            manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
            zf.writestr("manifest.json", manifest_bytes)
    finally:
        try:
            snap_conn.execute("COMMIT")
        except Exception:
            pass
        snap_conn.close()

    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"ZIP CRC failed on member: {bad}")
        member_count = len(zf.namelist())

    h = hashlib.sha256()
    with zip_path.open("rb") as f:
        for block in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(block)
    zip_sha = h.hexdigest()

    manifest["verification"] = {
        "archive_size_bytes": zip_path.stat().st_size,
        "archive_sha256": zip_sha,
        "archive_crc": "passed",
        "archive_members": member_count,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
    }
    (out_dir / "chats_index.json").write_bytes(index_bytes)
    (out_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


def cmd_chats(args, cfg, store, _paths):
    tz = ZoneInfo(cfg["timezone"])
    clauses, params = [], []
    if args.query:
        clauses.append("(display_name LIKE ? OR nick_name LIKE ? OR remark LIKE ? OR username LIKE ?)")
        q = f"%{args.query}%"
        params.extend([q, q, q, q])
    if args.group_only:
        clauses.append("is_group = 1")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = store.conn.execute(
        f"SELECT * FROM chats {where} ORDER BY last_timestamp DESC LIMIT ?",
        (*params, args.limit),
    ).fetchall()
    for r in rows:
        t = (
            datetime.fromtimestamp(r["last_timestamp"], tz).strftime("%Y-%m-%d %H:%M:%S")
            if r["last_timestamp"]
            else "-"
        )
        tag = "群" if r["is_group"] else r["chat_kind"]
        print(f"[{tag:10s}] {r['display_name']} ({r['username']}) | synced={r['synced_count']} | last={t}")


def cmd_groups(args, cfg, store, paths):
    engine = WeChatSyncEngine(cfg, store, paths)
    engine.refresh_contacts(force=False)
    whitelisted = {g["username"] for g in cfg.get("include_groups", [])}
    include_all = bool(cfg.get("include_all_groups", False))
    q = (args.query or "").lower()
    matches = []
    for u, info in engine.contacts.items():
        if not u.endswith("@chatroom"):
            continue
        name = info["remark"] or info["nick_name"] or engine.unnamed_groups.get(u) or "(未命名群)"
        if q and q not in name.lower() and q not in u.lower():
            continue
        matches.append((include_all or (u in whitelisted), name, u))
    matches.sort(key=lambda x: (not x[0], x[1]))
    for is_wl, name, u in matches[: args.limit]:
        mark = "[已监听]" if is_wl else "[未监听]"
        print(f"{mark} {name}  ({u})")


def cmd_status(_args, cfg, store, paths):
    pid = daemon_alive(paths)
    st = {}
    if paths.status_json.is_file():
        try:
            st = json.loads(paths.status_json.read_text(encoding="utf-8"))
        except Exception:
            pass
    total_msgs = store.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    live_msgs = store.conn.execute("SELECT COUNT(*) FROM messages WHERE ingested_kind='live'").fetchone()[0]
    cursor_val = store.get_cursor("agent")
    unread = store.unread_live_count("agent")
    chats_direct = store.conn.execute("SELECT COUNT(*) FROM chats WHERE is_group=0").fetchone()[0]
    chats_group = store.conn.execute("SELECT COUNT(*) FROM chats WHERE is_group=1").fetchone()[0]
    latest = store.conn.execute(
        "SELECT seq, time_iso, chat_name, sender_name, type_name "
        "FROM messages ORDER BY timestamp DESC, seq DESC LIMIT 1"
    ).fetchone()
    out = {
        "daemon_running": bool(pid),
        "daemon_pid": pid or None,
        "watched_direct_chats": chats_direct,
        "watched_group_chats": chats_group,
        "include_all_groups": bool(cfg.get("include_all_groups", False)),
        "target_groups": cfg.get("include_groups", []),
        "total_messages_stored": total_msgs,
        "live_messages_ingested": live_msgs,
        "agent_cursor_seq": cursor_val,
        "unread_for_agent": unread,
        "latest_message": dict(latest) if latest else None,
        "moments": None,
        "daemon_stats": {
            k: st.get(k)
            for k in (
                "started_at",
                "last_poll_at",
                "last_sync_at",
                "last_mode",
                "sync_cycles",
                "fast_wal_syncs",
                "full_refresh_syncs",
                "sns_sync_cycles",
                "sns_last_sync_at",
                "sns_live_posts_ingested",
                "last_error",
            )
        }
        if st
        else None,
    }
    if paths.moments.moments_db.is_file():
        ms = moments_sync.MomentsStore(paths.moments.moments_db)
        try:
            m_latest = ms.conn.execute(
                "SELECT seq, time_iso, author_name, post_type_name FROM sns_posts ORDER BY create_time DESC, seq DESC LIMIT 1"
            ).fetchone()
            out["moments"] = {
                "enabled": bool(cfg.get("sync_moments", True)),
                "total_posts": ms.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0],
                "total_authors": ms.conn.execute("SELECT COUNT(*) FROM sns_authors").fetchone()[0],
                "unread_for_agent": ms.unread_live_count("agent"),
                "latest_post": dict(m_latest) if m_latest else None,
            }
        finally:
            ms.close()
    print(json.dumps(out, ensure_ascii=False, indent=2))


def cmd_sns(args, cfg, _store, paths):
    tz = ZoneInfo(cfg.get("timezone", "Asia/Shanghai"))
    paths.moments.ensure_dirs()
    ms = moments_sync.MomentsStore(paths.moments.moments_db)
    try:
        sub = args.sns_cmd
        if sub == "sync":
            mirror = DecryptedMirror(cfg, paths)
            eng = moments_sync.MomentsSyncEngine(cfg, mirror, ms, paths.moments)
            kind = "seed" if args.init else "live"
            res = eng.sync_once(
                ingested_kind=kind,
                force_full=args.full,
                export_files=True,
                mark_cursor=args.init,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return

        if sub == "status":
            total_posts = ms.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0]
            total_authors = ms.conn.execute("SELECT COUNT(*) FROM sns_authors").fetchone()[0]
            by_kind = dict(
                ms.conn.execute("SELECT ingested_kind, COUNT(*) FROM sns_posts GROUP BY ingested_kind").fetchall()
            )
            by_type = dict(
                ms.conn.execute(
                    "SELECT post_type_name, COUNT(*) FROM sns_posts GROUP BY post_type_name ORDER BY COUNT(*) DESC"
                ).fetchall()
            )
            first_t = ms.conn.execute("SELECT MIN(time_iso) FROM sns_posts WHERE create_time > 0").fetchone()[0]
            latest = ms.conn.execute(
                "SELECT seq, time_iso, author_name, post_type_name FROM sns_posts ORDER BY create_time DESC, seq DESC LIMIT 1"
            ).fetchone()
            print(
                json.dumps(
                    {
                        "total_posts": total_posts,
                        "total_authors": total_authors,
                        "first_time": first_t,
                        "last_time": latest["time_iso"] if latest else None,
                        "latest_post": dict(latest) if latest else None,
                        "by_ingested_kind": by_kind,
                        "by_post_type": by_type,
                        "agent_cursor_seq": ms.get_cursor("agent"),
                        "unread_for_agent": ms.unread_live_count("agent"),
                        "by_person_dir": str(paths.moments.by_person_dir),
                        "people_index": str(paths.moments.moments_index),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return

        if sub == "people":
            clauses, params = [], []
            if args.query:
                q = f"%{args.query}%"
                clauses.append("(display_name LIKE ? OR remark LIKE ? OR nick_name LIKE ? OR username LIKE ?)")
                params.extend([q, q, q, q])
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = ms.conn.execute(
                f"SELECT * FROM sns_authors {where} ORDER BY post_count DESC, last_time DESC LIMIT ?",
                (*params, args.limit),
            ).fetchall()
            for i, r in enumerate(rows, 1):
                ft = (r["first_time"] or "")[:10]
                lt = (r["last_time"] or "")[:10]
                print(f"{i:3d}. {r['display_name']} ({r['username']}) | {r['post_count']:4d} 条 | {ft}..{lt}")
            return

        if sub == "person":
            q = f"%{args.name}%"
            authors = ms.conn.execute(
                "SELECT * FROM sns_authors WHERE display_name LIKE ? OR remark LIKE ? OR nick_name LIKE ? OR username = ? ORDER BY post_count DESC",
                (q, q, q, args.name),
            ).fetchall()
            if not authors:
                print(f"(未找到匹配 '{args.name}' 的朋友圈作者)")
                return
            unames = [a["username"] for a in authors]
            ph = ",".join("?" for _ in unames)
            rows = ms.conn.execute(
                f"SELECT * FROM sns_posts WHERE author_username IN ({ph}) ORDER BY create_time DESC, seq DESC LIMIT ?",
                (*unames, args.limit),
            ).fetchall()
            rows = list(reversed(rows))
            if args.json:
                print(json.dumps([moments_sync.row_to_compact_dict(r) for r in rows], ensure_ascii=False, indent=2))
            else:
                if len(authors) > 1:
                    print("匹配到多位作者：" + ", ".join(f"{a['display_name']}({a['post_count']}条)" for a in authors))
                for r in rows:
                    print(moments_sync.format_post_line(r, verbose=not args.brief))
            return

        if sub == "recent":
            clauses, params = [], []
            if args.author:
                q = f"%{args.author}%"
                clauses.append("(author_name LIKE ? OR author_username = ?)")
                params.extend([q, args.author])
            if args.since:
                clauses.append("create_time >= ?")
                params.append(parse_since_arg(args.since, tz))
            if args.type:
                clauses.append("post_type_name LIKE ?")
                params.append(f"%{args.type}%")
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = ms.conn.execute(
                f"SELECT * FROM sns_posts {where} ORDER BY create_time DESC, seq DESC LIMIT ?",
                (*params, args.limit),
            ).fetchall()
            rows = list(reversed(rows))
            if args.json:
                print(json.dumps([moments_sync.row_to_compact_dict(r) for r in rows], ensure_ascii=False, indent=2))
            else:
                for r in rows:
                    print(moments_sync.format_post_line(r, verbose=not args.brief))
            return

        if sub == "search":
            q = f"%{args.query}%"
            clauses = [
                "(text_content LIKE ? OR share_title LIKE ? OR share_desc LIKE ? "
                "OR author_name LIKE ? OR location_poi LIKE ? OR comments_json LIKE ?)"
            ]
            params = [q, q, q, q, q, q]
            if args.author:
                clauses.append("(author_name LIKE ? OR author_username = ?)")
                params.extend([f"%{args.author}%", args.author])
            rows = ms.conn.execute(
                f"SELECT * FROM sns_posts WHERE {' AND '.join(clauses)} ORDER BY create_time DESC, seq DESC LIMIT ?",
                (*params, args.limit),
            ).fetchall()
            rows = list(reversed(rows))
            if args.json:
                print(json.dumps([moments_sync.row_to_compact_dict(r) for r in rows], ensure_ascii=False, indent=2))
            else:
                if not rows:
                    print("(没有匹配的朋友圈)")
                for r in rows:
                    print(moments_sync.format_post_line(r, verbose=not args.brief))
            return

        if sub == "inbox":
            if args.sync:
                mirror = DecryptedMirror(cfg, paths)
                moments_sync.MomentsSyncEngine(cfg, mirror, ms, paths.moments).sync_once(
                    ingested_kind="live", export_files=True
                )
            cval = ms.get_cursor(args.cursor)
            rows = ms.conn.execute(
                "SELECT * FROM sns_posts WHERE ingested_kind='live' AND seq > ? ORDER BY seq ASC LIMIT ?",
                (cval, args.limit),
            ).fetchall()
            if args.json:
                print(json.dumps([moments_sync.row_to_compact_dict(r) for r in rows], ensure_ascii=False, indent=2))
            else:
                if not rows:
                    print("(没有新的朋友圈)")
                for r in rows:
                    print(moments_sync.format_post_line(r, verbose=not args.brief))
            if args.ack and rows:
                new_c = max(int(r["seq"]) for r in rows)
                ms.set_cursor(new_c, name=args.cursor, now_iso=datetime.now(tz).isoformat())
                if not args.json:
                    print(f"\n[朋友圈已确认读到 seq=#{new_c}，共 {len(rows)} 条]")
            return

        if sub == "purge":
            mirror = DecryptedMirror(cfg, paths)
            eng = moments_sync.MomentsSyncEngine(cfg, mirror, ms, paths.moments)
            res = eng.purge_author(args.username)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return
    finally:
        ms.close()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Local WeChat real-time incremental sync & inbox CLI")
    p.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="Path to config.json (default: ./config.json or $WECHAT_ARCHIVE_CONFIG)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("init", help="Initialize watermarks and optional seed window")
    sp.add_argument("--since", help="Seed messages since date/time (default: today 00:00:00)")
    sp.add_argument("--now", action="store_true", help="Only set watermarks to current latest without seeding")
    sp.add_argument("--keep-unread", action="store_true", help="Do not advance agent cursor past seed messages")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("sync", help="Run one incremental sync pass immediately")
    sp.add_argument("--full", action="store_true", help="Force full DB re-decrypt")
    sp.add_argument("--show", action="store_true", help="Print newly synced messages")
    sp.set_defaults(func=cmd_sync)

    sp = sub.add_parser("watch", help="Continuously watch WeChat DB/WAL for new messages")
    sp.add_argument("--interval", type=float, help="Poll interval in seconds (default from config.json)")
    sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("inbox", help="Show new unread messages since agent cursor")
    sp.add_argument("--cursor", default="agent", help="Cursor name (default: agent)")
    sp.add_argument("--ack", action="store_true", help="Advance cursor to last displayed message")
    sp.add_argument("--sync", action="store_true", help="Run an incremental sync before reading")
    sp.add_argument("--limit", type=int, default=100)
    sp.add_argument("--chat", help="Filter by chat name or username")
    sp.add_argument("--group-only", action="store_true")
    sp.add_argument("--direct-only", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_inbox)

    sp = sub.add_parser("recent", help="Show recent synced messages")
    sp.add_argument("--limit", type=int, default=30)
    sp.add_argument("--chat", help="Filter by chat name or username")
    sp.add_argument("--since", help="Filter messages since YYYY-MM-DD[ HH:MM:SS]")
    sp.add_argument("--sync", action="store_true")
    sp.add_argument("--group-only", action="store_true")
    sp.add_argument("--direct-only", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_recent)

    sp = sub.add_parser("today", help="Show today's messages")
    sp.add_argument("--limit", type=int, default=200)
    sp.add_argument("--chat", help="Filter by chat name or username")
    sp.add_argument("--sync", action="store_true")
    sp.add_argument("--group-only", action="store_true")
    sp.add_argument("--direct-only", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_today)

    sp = sub.add_parser("search", help="Search synced messages by keyword (text, chat name, or sender)")
    sp.add_argument("query", help="Keyword to search")
    sp.add_argument("--chat", help="Filter by chat name or username")
    sp.add_argument("--limit", type=int, default=30)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_search)

    sp = sub.add_parser("backfill", help="Backfill older history into inbox.sqlite")
    g = sp.add_mutually_exclusive_group(required=True)
    g.add_argument("--since", help="Backfill since YYYY-MM-DD[ HH:MM:SS]")
    g.add_argument("--all", action="store_true", help="Backfill all messages in DB")
    sp.add_argument("--include-archive-dbs", action="store_true", help="Also scan message_1..N.db")
    sp.add_argument("--emit-files", action="store_true", help="Also append backfilled messages to daily JSONL/log")
    sp.set_defaults(func=cmd_backfill)

    sp = sub.add_parser("export-archive", help="Export lossless per-chat JSONL archive ZIP from inbox.sqlite")
    sp.add_argument("output_dir", help="Target directory for the immutable archive snapshot")
    sp.add_argument("--overwrite", action="store_true")
    sp.set_defaults(func=cmd_export_archive)

    sp = sub.add_parser("chats", help="List tracked chats")
    sp.add_argument("--query", help="Filter by name/username")
    sp.add_argument("--group-only", action="store_true")
    sp.add_argument("--limit", type=int, default=50)
    sp.set_defaults(func=cmd_chats)

    sp = sub.add_parser("groups", help="Search all WeChat group chats in contact.db")
    sp.add_argument("--query", help="Search keyword")
    sp.add_argument("--limit", type=int, default=50)
    sp.set_defaults(func=cmd_groups)

    sp = sub.add_parser("status", help="Show sync engine and daemon status")
    sp.set_defaults(func=cmd_status)

    sp_sns = sub.add_parser("sns", help="Moments (朋友圈) read-only sync and query commands")
    sns_sub = sp_sns.add_subparsers(dest="sns_cmd", required=True)
    sp_sns.set_defaults(func=cmd_sns)

    s1 = sns_sub.add_parser("sync", help="Sync sns/sns.db into moments.sqlite and by_person/")
    s1.add_argument("--init", action="store_true", help="Mark synced posts as seed and advance agent cursor")
    s1.add_argument("--full", action="store_true", help="Force full sns.db re-decrypt")

    sns_sub.add_parser("status", help="Show Moments archive statistics")

    s3 = sns_sub.add_parser("people", help="List all Moments authors ranked by post count")
    s3.add_argument("--query", help="Filter author by name/remark/username")
    s3.add_argument("--limit", type=int, default=50)

    s4 = sns_sub.add_parser("person", help="Show Moments posted by a specific person")
    s4.add_argument("name", help="Author remark, nickname, or username")
    s4.add_argument("--limit", type=int, default=50)
    s4.add_argument("--brief", action="store_true")
    s4.add_argument("--json", action="store_true")

    s5 = sns_sub.add_parser("recent", help="Show recent Moments across everyone")
    s5.add_argument("--limit", type=int, default=30)
    s5.add_argument("--author", help="Filter by author name/username")
    s5.add_argument("--since", help="Filter since YYYY-MM-DD[ HH:MM:SS]")
    s5.add_argument("--type", help="Filter by post type name")
    s5.add_argument("--brief", action="store_true")
    s5.add_argument("--json", action="store_true")

    s6 = sns_sub.add_parser("search", help="Search across all Moments text, titles, locations, comments")
    s6.add_argument("query", help="Search keyword")
    s6.add_argument("--author", help="Filter by author")
    s6.add_argument("--limit", type=int, default=30)
    s6.add_argument("--brief", action="store_true")
    s6.add_argument("--json", action="store_true")

    s7 = sns_sub.add_parser("inbox", help="Show newly synced live Moments since agent cursor")
    s7.add_argument("--cursor", default="agent")
    s7.add_argument("--ack", action="store_true")
    s7.add_argument("--sync", action="store_true")
    s7.add_argument("--limit", type=int, default=100)
    s7.add_argument("--brief", action="store_true")
    s7.add_argument("--json", action="store_true")

    s8 = sns_sub.add_parser("purge", help="Remove one author's Moments from local SQLite and JSONL files")
    s8.add_argument("username", help="Author wxid/username to purge")

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    paths = RuntimePaths(cfg, args.config)
    paths.ensure_dirs()
    store = InboxStore(paths.inbox_db)
    try:
        args.func(args, cfg, store, paths)
    finally:
        store.close()


if __name__ == "__main__":
    main()
