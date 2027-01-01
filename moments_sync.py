#!/usr/bin/env python3
"""Local read-only WeChat Moments (朋友圈 / sns.db) incremental sync & per-person archive.

- Strictly read-only against WeChat's `sns/sns.db` (+ WAL) via incremental DecryptedMirror.
- Records structured metadata for every Moment post (author, time, type, caption, media
  count/duration, shared link/article/Channels/music/live metadata, location, likes,
  comments with reply chains, @mentions).
- Deliberately excludes raw image/video binaries and CDN download tokens to stay 100%
  local-only and compact.
- Persists to `data/moments.sqlite` + per-person JSONL under `data/moments/by_person/`
  + `data/moments/people_index.json` + `data/moments/latest.log`.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo

try:
    import fcntl
except ImportError:  # Windows fallback
    fcntl = None

_BAD_XML_REF_RE = re.compile(
    r"&#0*(?:[0-8]|1[12]|1[4-9]|2\d|3[01]);"
    r"|&#x0*(?:[0-8bBcCeEfF]|1[0-9a-fA-F]);"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f]"
)
_XML_UNSAFE_RE = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE)

POST_TYPE_NAMES = {
    1: "图文",
    2: "纯文字",
    3: "链接/文章",
    4: "音频/音乐",
    5: "分享视频",
    7: "单图/封面",
    15: "小视频",
    26: "笔记",
    28: "视频号",
    30: "小程序/卡片",
    34: "视频号直播",
    42: "音乐",
    47: "听一听/音乐",
    54: "实况/多图",
}

_PLACEHOLDER_TITLES = {
    "当前微信版本不支持展示该内容，请升级至最新版本。",
    "微信小视频",
}
_PLACEHOLDER_URLS = {
    "https://support.weixin.qq.com/update/",
    "https://support.weixin.qq.com/cgi-bin/mmsupport-bin/readtemplate?t=page/common_page__upgrade&v=1",
}


@contextmanager
def _file_lock(lock_path: Path):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lf = lock_path.open("a+", encoding="utf-8")
    try:
        if fcntl is not None:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        yield lf
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        lf.close()


class MomentsPaths:
    """Resolved paths for Moments SQLite DB, per-person JSONL files, and status."""

    def __init__(self, data_dir: Path, cache_dir: Path):
        self.data_dir = Path(data_dir).resolve()
        self.cache_dir = Path(cache_dir).resolve()
        self.moments_dir = self.data_dir / "moments"
        self.by_person_dir = self.moments_dir / "by_person"
        self.moments_db = self.data_dir / "moments.sqlite"
        self.moments_log = self.moments_dir / "latest.log"
        self.moments_index = self.moments_dir / "people_index.json"
        self.moments_status = self.moments_dir / "status.json"
        self.sns_lock = self.cache_dir / "sns.lock"

    def ensure_dirs(self):
        try:
            os.umask(0o077)
        except Exception:
            pass
        for d in (self.cache_dir, self.data_dir, self.moments_dir, self.by_person_dir):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass


def _atomic_write_text(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _safe_filename(name: str, fallback: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t\x00-\x1f]+', "_", (name or "").strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" ._")
    return cleaned[:60] if cleaned else fallback


def _resolve_display(username: str, fallback_nick: str, contacts: dict, own_username: str) -> str:
    if username == own_username:
        return "我"
    info = contacts.get(username)
    if info:
        return info.get("remark") or info.get("nick_name") or fallback_nick or username
    return fallback_nick or username


def parse_sns_item(
    tid_signed: int,
    row_username: str,
    xml_str: str,
    contacts: dict,
    own_username: str,
    tz: ZoneInfo,
) -> dict:
    """Parse one `SnsTimeLine` row into a compact, metadata-only structured dict."""
    if not xml_str or _XML_UNSAFE_RE.search(xml_str):
        raise ValueError(f"Empty or unsafe XML for tid={tid_signed}")
    clean = _BAD_XML_REF_RE.sub("", xml_str)
    root = ET.fromstring(clean)
    tl = root.find("TimelineObject")
    if tl is None:
        tl = root
    le = root.find("LocalExtraInfo")
    co = tl.find("ContentObject")

    tid_str = (
        tl.findtext("id") or (le.findtext("tid") if le is not None else "") or str(tid_signed)
    ).strip()
    author_username = (tl.findtext("username") or row_username or "").strip()
    xml_nick = (le.findtext("nickname") if le is not None else "") or ""
    author_name = _resolve_display(author_username, xml_nick, contacts, own_username)

    ct_s = (tl.findtext("createTime") or "0").strip()
    create_time = int(ct_s) if ct_s.isdigit() else 0
    time_iso = datetime.fromtimestamp(create_time, tz).isoformat() if create_time > 0 else ""

    text_content = (tl.findtext("contentDesc") or "").strip()
    is_private = 1 if (tl.findtext("private") or "0").strip() == "1" else 0

    raw_type_s = (co.findtext("type") if co is not None else "0") or "0"
    post_type = int(raw_type_s) if raw_type_s.strip().isdigit() else 0
    post_type_name = POST_TYPE_NAMES.get(post_type, f"类型{post_type}")

    share_title = ""
    share_desc = ""
    share_url = ""
    source_name = (
        tl.findtext("sourceNickName") or tl.findtext("publicPhotoAccountNickName") or ""
    ).strip()
    app_info = tl.find("appInfo")
    if not source_name and app_info is not None:
        source_name = (app_info.findtext("appName") or "").strip()

    media_count = 0
    media_parts: list[str] = []

    if co is not None:
        t_val = (co.findtext("title") or "").strip()
        d_val = (co.findtext("description") or "").strip()
        u_val = (co.findtext("contentUrl") or "").strip()
        if t_val not in _PLACEHOLDER_TITLES:
            share_title = t_val
        share_desc = d_val
        if u_val not in _PLACEHOLDER_URLS:
            share_url = u_val

        # Media summary (counts & video durations ONLY; no raw binary or CDN tokens)
        ml = co.find("mediaList")
        if ml is not None:
            medias = ml.findall("media")
            media_count = len(medias)
            img_n = 0
            vid_durs: list[float] = []
            other_n = 0
            for m in medias:
                mt = (m.findtext("type") or "").strip()
                dur_s = (m.findtext("videoDuration") or "").strip()
                try:
                    dur_f = float(dur_s) if dur_s else 0.0
                except ValueError:
                    dur_f = 0.0
                if mt == "6" or dur_f > 0:
                    vid_durs.append(dur_f)
                elif mt == "2":
                    img_n += 1
                else:
                    other_n += 1
            if img_n:
                lbl = "张实况/图片" if post_type == 54 else "张图片"
                media_parts.append(f"{img_n}{lbl}")
            if vid_durs:
                dur_txt = ",".join(f"{d:g}s" for d in vid_durs if d > 0)
                media_parts.append(f"{len(vid_durs)}个视频" + (f"({dur_txt})" if dur_txt else ""))
            if other_n and post_type not in (3, 4, 5, 30, 42, 47):
                media_parts.append(f"{other_n}个媒体")

        # Channels (视频号)
        ff = co.find("finderFeed")
        if ff is not None:
            fnick = (ff.findtext("nickname") or "").strip()
            fdesc = (ff.findtext("desc") or "").strip()
            fmc = (ff.findtext("mediaCount") or "").strip()
            if fnick:
                source_name = f"视频号:{fnick}"
            if fdesc and not share_title:
                share_title = fdesc[:200]
                if len(fdesc) > 200:
                    share_desc = fdesc
            elif fdesc and not share_desc:
                share_desc = fdesc
            if fmc.isdigit() and int(fmc) > 0 and not media_parts:
                media_count = max(media_count, int(fmc))
                media_parts.append(f"视频号({fmc}段)")

        # Channels Live (视频号直播)
        fl = co.find("finderLive")
        if fl is not None:
            lnick = (fl.findtext("nickname") or "").strip()
            ldesc = (fl.findtext("desc") or "").strip()
            if lnick:
                source_name = f"视频号直播:{lnick}"
            if ldesc:
                share_title = ldesc

        # Music metadata
        ms = co.find("musicShareItem")
        if ms is not None:
            singer = (ms.findtext("mvSingerName") or "").strip()
            album = (ms.findtext("mvAlbumName") or "").strip()
            if singer and not share_desc:
                share_desc = singer + (f" · {album}" if album and album != share_title else "")
            elif singer and album and album not in share_desc and album != share_title:
                share_desc = f"{share_desc} · {album}"

    media_summary = " + ".join(media_parts)

    location_city = ""
    location_poi = ""
    loc = tl.find("location")
    if loc is not None:
        location_city = (loc.get("city") or "").strip()
        poi = (loc.get("poiName") or "").strip()
        addr = (loc.get("poiAddress") or "").strip()
        location_poi = poi or addr

    likes: list[dict] = []
    comments: list[dict] = []
    with_users: list[dict] = []
    if le is not None:
        for uc in le.findall("like_user_list/user_comment"):
            if (uc.findtext("b_deleted") or "0").strip() == "1":
                continue
            lu = (uc.findtext("username") or "").strip()
            ln = (uc.findtext("nickname") or "").strip()
            if lu or ln:
                likes.append(
                    {
                        "username": lu,
                        "name": _resolve_display(lu, ln, contacts, own_username),
                    }
                )

        for uc in le.findall("comment_user_list/user_comment"):
            if (uc.findtext("b_deleted") or "0").strip() == "1":
                continue
            cu = (uc.findtext("username") or "").strip()
            cn = (uc.findtext("nickname") or "").strip()
            ctext = (uc.findtext("content") or "").strip()
            if not ctext:
                if (uc.findtext("comment_emojiinfo_count") or "0").strip() not in ("", "0"):
                    ctext = "[表情]"
                elif (uc.findtext("comment_imageinfo_count") or "0").strip() not in ("", "0"):
                    ctext = "[图片]"
            ref_u = (uc.findtext("ref_username") or "").strip()
            c_ts_s = (uc.findtext("create_time") or "0").strip()
            c_ts = int(c_ts_s) if c_ts_s.isdigit() else 0
            entry = {
                "username": cu,
                "name": _resolve_display(cu, cn, contacts, own_username),
                "content": ctext,
                "time": datetime.fromtimestamp(c_ts, tz).isoformat() if c_ts > 0 else "",
            }
            if ref_u:
                entry["reply_to_username"] = ref_u
                entry["reply_to_name"] = _resolve_display(ref_u, "", contacts, own_username)
            comments.append(entry)

        for uc in le.findall("with_user_list/user_comment"):
            if (uc.findtext("b_deleted") or "0").strip() == "1":
                continue
            wu = (uc.findtext("username") or "").strip()
            wn = (uc.findtext("nickname") or "").strip()
            if wu or wn:
                with_users.append(
                    {
                        "username": wu,
                        "name": _resolve_display(wu, wn, contacts, own_username),
                    }
                )

    key_payload = {
        "tid": tid_str,
        "author_username": author_username,
        "author_name": author_name,
        "create_time": create_time,
        "post_type": post_type,
        "text_content": text_content,
        "share_title": share_title,
        "share_desc": share_desc,
        "share_url": share_url,
        "source_name": source_name,
        "location_city": location_city,
        "location_poi": location_poi,
        "media_count": media_count,
        "media_summary": media_summary,
        "likes": likes,
        "comments": comments,
        "with_users": with_users,
        "is_private": is_private,
    }
    content_hash = hashlib.sha256(
        json.dumps(key_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "tid": tid_str,
        "tid_signed": int(tid_signed),
        "author_username": author_username,
        "author_name": author_name,
        "xml_nick": xml_nick,
        "create_time": create_time,
        "time_iso": time_iso,
        "post_type": post_type,
        "post_type_name": post_type_name,
        "text_content": text_content,
        "share_title": share_title,
        "share_desc": share_desc,
        "share_url": share_url,
        "source_name": source_name,
        "location_city": location_city,
        "location_poi": location_poi,
        "media_count": media_count,
        "media_summary": media_summary,
        "likes_count": len(likes),
        "likes_json": json.dumps(likes, ensure_ascii=False, separators=(",", ":")),
        "comments_count": len(comments),
        "comments_json": json.dumps(comments, ensure_ascii=False, separators=(",", ":")),
        "with_users_json": json.dumps(with_users, ensure_ascii=False, separators=(",", ":")),
        "is_private": is_private,
        "content_hash": content_hash,
    }


class MomentsStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), timeout=15.0)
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
            CREATE TABLE IF NOT EXISTS sns_authors (
                username TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                nick_name TEXT DEFAULT '',
                remark TEXT DEFAULT '',
                post_count INTEGER NOT NULL DEFAULT 0,
                first_time TEXT DEFAULT '',
                last_time TEXT DEFAULT '',
                file_name TEXT DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sns_posts (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                tid TEXT UNIQUE NOT NULL,
                tid_signed INTEGER NOT NULL,
                author_username TEXT NOT NULL,
                author_name TEXT NOT NULL,
                create_time INTEGER NOT NULL,
                time_iso TEXT NOT NULL,
                post_type INTEGER NOT NULL,
                post_type_name TEXT NOT NULL,
                text_content TEXT NOT NULL DEFAULT '',
                share_title TEXT NOT NULL DEFAULT '',
                share_desc TEXT NOT NULL DEFAULT '',
                share_url TEXT NOT NULL DEFAULT '',
                source_name TEXT NOT NULL DEFAULT '',
                location_city TEXT NOT NULL DEFAULT '',
                location_poi TEXT NOT NULL DEFAULT '',
                media_count INTEGER NOT NULL DEFAULT 0,
                media_summary TEXT NOT NULL DEFAULT '',
                likes_count INTEGER NOT NULL DEFAULT 0,
                likes_json TEXT NOT NULL DEFAULT '[]',
                comments_count INTEGER NOT NULL DEFAULT 0,
                comments_json TEXT NOT NULL DEFAULT '[]',
                with_users_json TEXT NOT NULL DEFAULT '[]',
                is_private INTEGER NOT NULL DEFAULT 0,
                content_hash TEXT NOT NULL,
                ingested_kind TEXT NOT NULL DEFAULT 'live',
                first_synced_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sns_author_time ON sns_posts(author_username, create_time DESC, tid);
            CREATE INDEX IF NOT EXISTS idx_sns_time ON sns_posts(create_time DESC, seq DESC);
            CREATE INDEX IF NOT EXISTS idx_sns_kind_seq ON sns_posts(ingested_kind, seq);

            CREATE TABLE IF NOT EXISTS sns_cursors (
                name TEXT PRIMARY KEY,
                last_seq INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def get_cursor(self, name: str = "agent") -> int:
        row = self.conn.execute("SELECT last_seq FROM sns_cursors WHERE name=?", (name,)).fetchone()
        return int(row["last_seq"]) if row else 0

    def set_cursor(self, seq: int, name: str = "agent", now_iso: str | None = None):
        now_iso = now_iso or datetime.now().isoformat()
        self.conn.execute(
            """
            INSERT INTO sns_cursors(name, last_seq, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET last_seq=excluded.last_seq, updated_at=excluded.updated_at
            """,
            (name, int(seq), now_iso),
        )
        self.conn.commit()

    def max_seq(self) -> int:
        row = self.conn.execute("SELECT COALESCE(MAX(seq), 0) FROM sns_posts").fetchone()
        return int(row[0])

    def unread_live_count(self, name: str = "agent") -> int:
        c = self.get_cursor(name)
        row = self.conn.execute(
            "SELECT COUNT(*) FROM sns_posts WHERE ingested_kind='live' AND seq > ?",
            (c,),
        ).fetchone()
        return int(row[0])


def row_to_compact_dict(r: sqlite3.Row) -> dict:
    """Compact metadata-only JSON object for per-person JSONL archive."""
    d: dict = {
        "seq": r["seq"],
        "tid": r["tid"],
        "time": r["time_iso"],
        "timestamp": r["create_time"],
        "author_username": r["author_username"],
        "author_name": r["author_name"],
        "type": r["post_type"],
        "type_name": r["post_type_name"],
        "text": r["text_content"],
    }
    if r["media_summary"]:
        d["media"] = r["media_summary"]
        d["media_count"] = r["media_count"]
    if r["share_title"]:
        d["share_title"] = r["share_title"]
    if r["share_desc"]:
        d["share_desc"] = r["share_desc"]
    if r["share_url"]:
        d["share_url"] = r["share_url"]
    if r["source_name"]:
        d["source"] = r["source_name"]
    if r["location_poi"] or r["location_city"]:
        d["location"] = r["location_poi"] or r["location_city"]
        if r["location_city"] and r["location_city"] not in d["location"]:
            d["location"] = f"{r['location_city']} · {d['location']}"
    if r["likes_count"]:
        likes = json.loads(r["likes_json"])
        d["likes_count"] = r["likes_count"]
        d["likes"] = [x["name"] for x in likes]
    if r["comments_count"]:
        d["comments_count"] = r["comments_count"]
        d["comments"] = json.loads(r["comments_json"])
    with_u = json.loads(r["with_users_json"]) if r["with_users_json"] else []
    if with_u:
        d["with_users"] = [x["name"] for x in with_u]
    if r["is_private"]:
        d["is_private"] = True
    return d


def format_post_line(r: sqlite3.Row, verbose: bool = True) -> str:
    t = (r["time_iso"] or "")[:19].replace("T", " ")
    parts = [f"#{r['seq']} [{t}] [{r['author_name']}] ({r['post_type_name']})"]
    if r["media_summary"]:
        parts.append(f"[{r['media_summary']}]")
    if r["location_poi"] or r["location_city"]:
        loc = r["location_poi"] or r["location_city"]
        parts.append(f"@{loc}")
    header = " ".join(parts)

    lines = [header]
    if r["text_content"]:
        txt = r["text_content"].replace("\n", "\n    ")
        lines.append(f"    {txt}")
    if r["share_title"] or r["source_name"]:
        src = f"({r['source_name']}) " if r["source_name"] else ""
        title_line = f"    📎 {src}{r['share_title']}".strip()
        if r["share_desc"] and r["share_desc"] != r["share_title"]:
            desc_short = r["share_desc"].replace("\n", " ")[:120]
            title_line += f" — {desc_short}"
        lines.append("    " + title_line)
        if r["share_url"] and verbose:
            lines.append(f"    🔗 {r['share_url']}")
    if verbose and r["likes_count"]:
        likes = json.loads(r["likes_json"])
        names = ", ".join(x["name"] for x in likes[:12])
        if len(likes) > 12:
            names += f" 等{len(likes)}人"
        lines.append(f"    ❤️ ({r['likes_count']}): {names}")
    if verbose and r["comments_count"]:
        comments = json.loads(r["comments_json"])
        for c in comments:
            if c.get("reply_to_name"):
                lines.append(f"    💬 {c['name']} 回复 {c['reply_to_name']}: {c['content']}")
            else:
                lines.append(f"    💬 {c['name']}: {c['content']}")
    return "\n".join(lines)


def _jsonl_dumps(obj: dict) -> str:
    return (
        json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
        .replace("\u0085", "\\u0085")
    )


class MomentsSyncEngine:
    def __init__(self, cfg: dict, mirror, store: MomentsStore, paths: MomentsPaths):
        self.cfg = cfg
        self.mirror = mirror
        self.store = store
        self.paths = paths
        self.tz = ZoneInfo(cfg.get("timezone", "Asia/Shanghai"))
        self.own_username = cfg.get("own_username", "")
        self.contacts: dict[str, dict] = {}

    def load_contacts(self, force: bool = False):
        c_path, mode = self.mirror.sync_db("contact/contact.db", force_full=force)
        if not force and mode == "noop" and self.contacts:
            return
        try:
            with sqlite3.connect(c_path.as_uri() + "?mode=ro&immutable=1", uri=True) as con:
                rows = con.execute("SELECT username, nick_name, remark FROM contact").fetchall()
        except sqlite3.DatabaseError:
            c_path, _ = self.mirror.sync_db("contact/contact.db", force_full=True)
            with sqlite3.connect(c_path.as_uri() + "?mode=ro&immutable=1", uri=True) as con:
                rows = con.execute("SELECT username, nick_name, remark FROM contact").fetchall()
        self.contacts = {
            u: {"nick_name": n or "", "remark": r or ""}
            for u, n, r in rows
            if u
        }

    def _write_people_index(self, now_iso: str):
        all_authors = self.store.conn.execute(
            "SELECT * FROM sns_authors ORDER BY post_count DESC, last_time DESC, username ASC"
        ).fetchall()
        idx_list = [
            {
                "username": r["username"],
                "display_name": r["display_name"],
                "remark": r["remark"],
                "nick_name": r["nick_name"],
                "post_count": r["post_count"],
                "first_time": r["first_time"],
                "last_time": r["last_time"],
                "file": f"by_person/{r['file_name']}",
            }
            for r in all_authors
        ]
        _atomic_write_text(
            self.paths.moments_index,
            json.dumps(
                {
                    "updated_at": now_iso,
                    "total_authors": len(idx_list),
                    "total_posts": sum(x["post_count"] for x in idx_list),
                    "authors": idx_list,
                },
                ensure_ascii=False,
                indent=2,
            ),
        )

    def export_author_files(self, author_usernames: set[str], now_iso: str):
        """Rewrite compact per-person JSONL files ONLY for touched authors + refresh people_index.json."""
        if not author_usernames:
            return
        self.paths.ensure_dirs()
        for uname in sorted(author_usernames):
            arow = self.store.conn.execute(
                "SELECT * FROM sns_authors WHERE username=?", (uname,)
            ).fetchone()
            if not arow:
                continue
            fname = (
                arow["file_name"]
                or f"{_safe_filename(arow['display_name'], uname)}__{_safe_filename(uname, 'user')}.jsonl"
            )
            rows = self.store.conn.execute(
                "SELECT * FROM sns_posts WHERE author_username=? ORDER BY create_time ASC, seq ASC",
                (uname,),
            ).fetchall()
            lines = [_jsonl_dumps(row_to_compact_dict(r)) for r in rows]
            _atomic_write_text(
                self.paths.by_person_dir / fname, ("\n".join(lines) + "\n") if lines else ""
            )
        self._write_people_index(now_iso)

    def purge_author(self, username: str) -> dict:
        """Delete one author's Moments from moments.sqlite, by_person/, people_index.json, and latest.log."""
        self.paths.ensure_dirs()
        with _file_lock(self.paths.sns_lock):
            now_iso = datetime.now(self.tz).isoformat()
            arow = self.store.conn.execute(
                "SELECT * FROM sns_authors WHERE username=?", (username,)
            ).fetchone()
            disp_name = arow["display_name"] if arow else ""
            file_name = arow["file_name"] if arow else ""

            del_posts = self.store.conn.execute(
                "DELETE FROM sns_posts WHERE author_username=?", (username,)
            ).rowcount
            del_authors = self.store.conn.execute(
                "DELETE FROM sns_authors WHERE username=?", (username,)
            ).rowcount
            self.store.conn.commit()

            removed_files: list[str] = []
            if file_name and (self.paths.by_person_dir / file_name).is_file():
                (self.paths.by_person_dir / file_name).unlink()
                removed_files.append(file_name)
            for p in self.paths.by_person_dir.glob(f"*__{_safe_filename(username, 'user')}.jsonl"):
                p.unlink()
                removed_files.append(p.name)

            removed_log_lines = 0
            if disp_name and self.paths.moments_log.is_file():
                tag = f"[{disp_name}]"
                old_lines = self.paths.moments_log.read_text(encoding="utf-8").splitlines()
                kept = [ln for ln in old_lines if tag not in ln]
                removed_log_lines = len(old_lines) - len(kept)
                _atomic_write_text(self.paths.moments_log, ("\n".join(kept) + "\n") if kept else "")

            self._write_people_index(now_iso)
            return {
                "purged_username": username,
                "display_name": disp_name,
                "deleted_posts": del_posts,
                "deleted_authors": del_authors,
                "removed_files": removed_files,
                "removed_log_lines": removed_log_lines,
                "remaining_posts": self.store.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0],
                "remaining_authors": self.store.conn.execute("SELECT COUNT(*) FROM sns_authors").fetchone()[0],
            }

    def _append_log(self, new_seqs: list[int]):
        if not new_seqs:
            return
        placeholders = ",".join("?" for _ in new_seqs)
        rows = self.store.conn.execute(
            f"SELECT * FROM sns_posts WHERE seq IN ({placeholders}) ORDER BY create_time ASC, seq ASC",
            new_seqs,
        ).fetchall()
        lines = []
        for r in rows:
            t = (r["time_iso"] or "")[:19].replace("T", " ")
            body = (r["text_content"] or r["share_title"] or r["media_summary"] or "").replace("\n", " ⏎ ")
            if len(body) > 200:
                body = body[:200] + "..."
            med = f" [{r['media_summary']}]" if r["media_summary"] else ""
            lines.append(f"#{r['seq']} [{t}] [{r['author_name']}] ({r['post_type_name']}){med}: {body}")
        with self.paths.moments_log.open("a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def sync_once(
        self,
        ingested_kind: str = "live",
        force_full: bool = False,
        export_files: bool = True,
        mark_cursor: bool = False,
    ) -> dict:
        self.paths.ensure_dirs()
        with _file_lock(self.paths.sns_lock):
            return self._sync_once_locked(
                ingested_kind=ingested_kind,
                force_full=force_full,
                export_files=export_files,
                mark_cursor=mark_cursor,
            )

    def _sync_once_locked(
        self,
        ingested_kind: str,
        force_full: bool,
        export_files: bool,
        mark_cursor: bool,
    ) -> dict:
        t0 = time.perf_counter()
        self.load_contacts(force=force_full)
        now_iso = datetime.now(self.tz).isoformat()

        mode = "noop"
        raw_rows = None
        quick_check = "ok"
        for attempt in range(2):
            do_full = force_full or (attempt == 1)
            s_path, mode = self.mirror.sync_db("sns/sns.db", force_full=do_full)
            if (
                attempt == 0
                and mode == "noop"
                and not force_full
                and self.store.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0] > 0
            ):
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                return {
                    "synced_at": now_iso,
                    "elapsed_ms": elapsed_ms,
                    "mode": "noop",
                    "new_posts": 0,
                    "updated_posts": 0,
                    "parse_errors": 0,
                    "total_posts": self.store.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0],
                    "total_authors": self.store.conn.execute("SELECT COUNT(*) FROM sns_authors").fetchone()[0],
                    "unread_for_agent": self.store.unread_live_count("agent"),
                }
            try:
                with sqlite3.connect(s_path.as_uri() + "?mode=ro&immutable=1", uri=True) as scon:
                    scon.text_factory = lambda b: b.decode("utf-8", errors="replace")
                    if do_full or self.store.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0] == 0:
                        qc = scon.execute("PRAGMA quick_check").fetchall()
                        quick_check = "ok" if qc == [("ok",)] else str(qc)
                    raw_rows = scon.execute("SELECT tid, user_name, content FROM SnsTimeLine").fetchall()
                break
            except sqlite3.DatabaseError:
                if attempt == 1:
                    raise

        existing = dict(self.store.conn.execute("SELECT tid, content_hash FROM sns_posts").fetchall())
        new_seqs: list[int] = []
        updated_count = 0
        parse_errors: list[dict] = []
        touched_authors: set[str] = set()
        author_meta: dict[str, tuple[str, str, str]] = {}

        cur = self.store.conn.cursor()
        excluded = set(self.cfg.get("moments_exclude_usernames", []))
        parsed_items: list[dict] = []
        for tid_signed, row_u, xml_s in raw_rows or []:
            if row_u in excluded:
                continue
            try:
                item = parse_sns_item(tid_signed, row_u, xml_s, self.contacts, self.own_username, self.tz)
                if item["author_username"] in excluded:
                    continue
                parsed_items.append(item)
            except Exception as e:
                parse_errors.append({"tid": tid_signed, "user": row_u, "error": f"{type(e).__name__}: {e}"})

        parsed_items.sort(key=lambda x: (x["create_time"], x["tid"]))

        for item in parsed_items:
            tid = item["tid"]
            old_hash = existing.get(tid)
            u = item["author_username"]
            c_info = self.contacts.get(u, {})
            author_meta[u] = (
                item["author_name"],
                c_info.get("nick_name") or item["xml_nick"],
                c_info.get("remark", ""),
            )
            if old_hash is None:
                cur.execute(
                    """
                    INSERT OR IGNORE INTO sns_posts(
                        tid, tid_signed, author_username, author_name,
                        create_time, time_iso, post_type, post_type_name,
                        text_content, share_title, share_desc, share_url, source_name,
                        location_city, location_poi, media_count, media_summary,
                        likes_count, likes_json, comments_count, comments_json,
                        with_users_json, is_private, content_hash, ingested_kind,
                        first_synced_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tid,
                        item["tid_signed"],
                        u,
                        item["author_name"],
                        item["create_time"],
                        item["time_iso"],
                        item["post_type"],
                        item["post_type_name"],
                        item["text_content"],
                        item["share_title"],
                        item["share_desc"],
                        item["share_url"],
                        item["source_name"],
                        item["location_city"],
                        item["location_poi"],
                        item["media_count"],
                        item["media_summary"],
                        item["likes_count"],
                        item["likes_json"],
                        item["comments_count"],
                        item["comments_json"],
                        item["with_users_json"],
                        item["is_private"],
                        item["content_hash"],
                        ingested_kind,
                        now_iso,
                        now_iso,
                    ),
                )
                if cur.rowcount == 1:
                    new_seqs.append(cur.lastrowid)
                    existing[tid] = item["content_hash"]
                    touched_authors.add(u)
            elif old_hash != item["content_hash"]:
                cur.execute(
                    """
                    UPDATE sns_posts SET
                        author_name=?, text_content=?, share_title=?, share_desc=?,
                        share_url=?, source_name=?, location_city=?, location_poi=?,
                        media_count=?, media_summary=?, likes_count=?, likes_json=?,
                        comments_count=?, comments_json=?, with_users_json=?,
                        is_private=?, content_hash=?, updated_at=?
                    WHERE tid=?
                    """,
                    (
                        item["author_name"],
                        item["text_content"],
                        item["share_title"],
                        item["share_desc"],
                        item["share_url"],
                        item["source_name"],
                        item["location_city"],
                        item["location_poi"],
                        item["media_count"],
                        item["media_summary"],
                        item["likes_count"],
                        item["likes_json"],
                        item["comments_count"],
                        item["comments_json"],
                        item["with_users_json"],
                        item["is_private"],
                        item["content_hash"],
                        now_iso,
                        tid,
                    ),
                )
                updated_count += 1
                existing[tid] = item["content_hash"]
                touched_authors.add(u)

        if touched_authors:
            existing_files = dict(
                self.store.conn.execute("SELECT username, file_name FROM sns_authors").fetchall()
            )
            for u in touched_authors:
                disp, nick, rem = author_meta.get(u, (u, "", ""))
                agg = self.store.conn.execute(
                    "SELECT COUNT(*), MIN(time_iso), MAX(time_iso) FROM sns_posts WHERE author_username=?",
                    (u,),
                ).fetchone()
                fname = (
                    existing_files.get(u)
                    or f"{_safe_filename(disp, u)}__{_safe_filename(u, 'user')}.jsonl"
                )
                cur.execute(
                    """
                    INSERT INTO sns_authors(
                        username, display_name, nick_name, remark,
                        post_count, first_time, last_time, file_name, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        display_name=excluded.display_name,
                        nick_name=excluded.nick_name,
                        remark=excluded.remark,
                        post_count=excluded.post_count,
                        first_time=excluded.first_time,
                        last_time=excluded.last_time,
                        file_name=COALESCE(NULLIF(sns_authors.file_name, ''), excluded.file_name),
                        updated_at=excluded.updated_at
                    """,
                    (u, disp, nick, rem, int(agg[0] or 0), agg[1] or "", agg[2] or "", fname, now_iso),
                )

        self.store.conn.commit()

        if mark_cursor:
            self.store.set_cursor(self.store.max_seq(), name="agent", now_iso=now_iso)

        if export_files and touched_authors:
            self.export_author_files(touched_authors, now_iso)
        if export_files and new_seqs:
            self._append_log(new_seqs)

        total_posts = self.store.conn.execute("SELECT COUNT(*) FROM sns_posts").fetchone()[0]
        total_authors = self.store.conn.execute("SELECT COUNT(*) FROM sns_authors").fetchone()[0]
        latest = self.store.conn.execute(
            "SELECT seq, time_iso, author_name, post_type_name FROM sns_posts ORDER BY create_time DESC, seq DESC LIMIT 1"
        ).fetchone()
        earliest = self.store.conn.execute(
            "SELECT MIN(time_iso) FROM sns_posts WHERE create_time > 0"
        ).fetchone()[0]
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

        summary = {
            "synced_at": now_iso,
            "elapsed_ms": elapsed_ms,
            "mode": mode,
            "quick_check": quick_check,
            "source_rows": len(raw_rows or []),
            "new_posts": len(new_seqs),
            "updated_posts": updated_count,
            "touched_authors": len(touched_authors),
            "parse_errors": len(parse_errors),
            "parse_error_samples": parse_errors[:5],
            "total_posts": total_posts,
            "total_authors": total_authors,
            "first_time": earliest,
            "last_time": latest["time_iso"] if latest else None,
            "latest_post": dict(latest) if latest else None,
            "unread_for_agent": self.store.unread_live_count("agent"),
        }
        _atomic_write_text(self.paths.moments_status, json.dumps(summary, ensure_ascii=False, indent=2))
        return summary
