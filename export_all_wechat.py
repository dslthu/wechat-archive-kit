#!/usr/bin/env python3
"""One-shot full lossless export of all local WeChat 4.x chats into per-chat JSONL ZIP.

- 100% local read-only snapshot + committed WAL replay; never writes to WeChat db_storage.
- Preserves readable text, decompressed raw content, and every original SQLite column (`raw`).
- Streams through a temporary staging SQLite DB so multi-million-row histories stay low-RAM.
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import time
import zipfile
from zoneinfo import ZoneInfo

from wechat_crypto import (
    apply_wal_frames,
    decompress_content,
    format_msg_type,
    full_decrypt,
    get_key_info,
    infer_own_username,
    load_unnamed_group_names,
    load_wechat_cli_config,
    parse_wal_committed,
)
from wechat_sync import format_readable


def file_stamp(p: Path):
    if not p.exists():
        return None
    st = p.stat()
    return (st.st_size, st.st_mtime_ns)


def snapshot_decrypt(db_dir: Path, rel: str, work: Path, keys: dict):
    src = db_dir / rel
    enc = work / "enc" / rel
    enc.parent.mkdir(parents=True, exist_ok=True)
    wal, copywal = Path(str(src) + "-wal"), Path(str(enc) + "-wal")

    for _ in range(12):
        before = (file_stamp(src), file_stamp(wal))
        shutil.copyfile(src, enc)
        if wal.exists():
            shutil.copyfile(wal, copywal)
        elif copywal.exists():
            copywal.unlink()
        if before == (file_stamp(src), file_stamp(wal)):
            break
        time.sleep(0.05)
    else:
        raise RuntimeError(f"Could not obtain stable snapshot (WeChat actively writing): {rel}")

    info = get_key_info(keys, rel)
    if not info:
        return None, {"database": rel, "integrity": "no_key", "count": None}

    key = bytes.fromhex(info["enc_key"])
    dec = work / "dec" / rel
    full_decrypt(enc, dec, key)

    applied = 0
    if copywal.exists():
        _, frames, committed, pages = parse_wal_committed(copywal.read_bytes())
        if committed > 0:
            apply_wal_frames(dec, key, frames, 0, committed, pages)
            applied = committed

    return dec, {
        "database": rel,
        "snapshot_size": enc.stat().st_size,
        "committed_wal_frames": applied,
    }


def safe_name(s: str, fallback: str) -> str:
    s = re.sub(r'[\\/:*?"<>|\r\n\t\x00-\x1f]+', "_", (s or "").strip())
    s = re.sub(r"\s+", " ", s).strip(" ._")
    return s[:60] if s else fallback


def resolve_inputs(args) -> tuple[Path, Path, str, ZoneInfo]:
    cfg: dict = {}
    if args.config and Path(args.config).expanduser().is_file():
        cfg = json.loads(Path(args.config).expanduser().read_text(encoding="utf-8"))
    elif (Path(__file__).resolve().parent / "config.json").is_file() and (
        not args.db_dir or not args.keys_file
    ):
        cfg = json.loads((Path(__file__).resolve().parent / "config.json").read_text(encoding="utf-8"))
    elif not args.db_dir or not args.keys_file:
        cfg = load_wechat_cli_config()

    db_dir = args.db_dir
    if db_dir is None:
        if cfg.get("db_dir"):
            db_dir = Path(cfg["db_dir"]).expanduser()
        elif cfg.get("wechat_account_dir"):
            db_dir = Path(cfg["wechat_account_dir"]).expanduser() / "db_storage"
    keys_file = args.keys_file or (Path(cfg["keys_file"]).expanduser() if cfg.get("keys_file") else None)

    if not db_dir or not keys_file:
        raise RuntimeError(
            "Missing db_dir or keys_file. Pass --db-dir and --keys-file, or provide config.json / ~/.wechat-cli/config.json."
        )
    db_dir = Path(db_dir).expanduser().resolve()
    keys_file = Path(keys_file).expanduser().resolve()
    own_user = args.own_username or cfg.get("own_username") or infer_own_username(db_dir.parent)
    tz = ZoneInfo(args.timezone or cfg.get("timezone", "Asia/Shanghai"))
    return db_dir, keys_file, own_user, tz


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output_dir", type=Path, help="Output directory (must not exist yet)")
    p.add_argument("--config", type=Path, help="Optional config.json path")
    p.add_argument("--db-dir", type=Path, help="Optional WeChat db_storage directory")
    p.add_argument("--keys-file", type=Path, help="Optional all_keys.json path")
    p.add_argument("--own-username", help="Optional own WeChat username (auto-inferred by default)")
    p.add_argument("--timezone", default=None, help="IANA timezone (default: Asia/Shanghai)")
    p.add_argument("--no-groups", action="store_true", help="Export direct chats only; skip @chatroom groups")
    p.add_argument("--exclude-service", action="store_true", help="Skip weixin and gh_* service accounts")
    p.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="Skip databases missing keys and mark complete=false in manifest.json",
    )
    args = p.parse_args(argv)

    try:
        os.umask(0o077)
    except Exception:
        pass

    out_dir = args.output_dir.expanduser().resolve()
    if out_dir.exists():
        raise RuntimeError(f"Output directory already exists; choose a new directory: {out_dir}")

    db_dir, keys_file, own_user, tz = resolve_inputs(args)
    keys = json.loads(keys_file.read_text(encoding="utf-8"))
    exported_at = datetime.now(tz).isoformat()

    msg_dbs = sorted(
        f"message/{f.name}"
        for f in (db_dir / "message").glob("message_*.db")
        if re.fullmatch(r"message_\d+\.db", f.name)
    )
    if not msg_dbs:
        raise RuntimeError(f"No message_*.db found under {db_dir / 'message'}")

    with tempfile.TemporaryDirectory(prefix="wechat-full-archive-") as tmp:
        work = Path(tmp)

        cdec, _ = snapshot_decrypt(db_dir, "contact/contact.db", work, keys)
        if cdec is None:
            raise RuntimeError("Missing key for contact/contact.db; cannot resolve contacts")
        with sqlite3.connect(cdec.as_uri() + "?mode=ro&immutable=1", uri=True) as con:
            if con.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise RuntimeError("PRAGMA quick_check failed for contact/contact.db")
            contacts = {
                u: {"nick_name": n or "", "remark": r or ""}
                for u, n, r in con.execute("SELECT username, nick_name, remark FROM contact")
                if u
            }
            unnamed_groups = load_unnamed_group_names(con, contacts, own_user)
        md5_map = {"Msg_" + hashlib.md5(u.encode()).hexdigest(): u for u in contacts}

        stage = sqlite3.connect(str(work / "stage.sqlite"))
        stage.execute("PRAGMA synchronous=OFF")
        stage.execute("PRAGMA journal_mode=OFF")
        stage.execute(
            """CREATE TABLE msgs(
                chat_username TEXT, source TEXT, local_id INTEGER,
                timestamp INTEGER, sort_seq INTEGER, type_name TEXT,
                time_iso TEXT, payload TEXT,
                UNIQUE(source, chat_username, local_id)
            )"""
        )

        db_checks, unreadable, failures = [], [], []
        type_counter: Counter = Counter()

        for rel in msg_dbs:
            dec, chk = snapshot_decrypt(db_dir, rel, work, keys)
            if dec is None:
                if not args.allow_incomplete:
                    raise RuntimeError(
                        f"Missing key for {rel} (pass --allow-incomplete to export readable DBs only)"
                    )
                unreadable.append(rel)
                db_checks.append(chk)
                continue

            with sqlite3.connect(dec.as_uri() + "?mode=ro&immutable=1", uri=True) as mcon:
                if mcon.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise RuntimeError(f"PRAGMA quick_check failed for {rel}")
                chk["integrity"] = "ok"
                n2i = dict(mcon.execute("SELECT rowid, user_name FROM Name2Id"))
                for u in n2i.values():
                    if u:
                        md5_map.setdefault("Msg_" + hashlib.md5(u.encode()).hexdigest(), u)

                tbls = [
                    r[0]
                    for r in mcon.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                    )
                ]
                mcon.row_factory = sqlite3.Row
                db_cnt = 0

                for tbl in tbls:
                    uname = md5_map.get(tbl, tbl)
                    is_group = uname.endswith("@chatroom")
                    if args.no_groups and is_group:
                        continue
                    if args.exclude_service and (uname == "weixin" or uname.startswith("gh_")):
                        continue

                    cinfo = contacts.get(uname, {})
                    chat_name = (
                        cinfo.get("remark")
                        or cinfo.get("nick_name")
                        or (unnamed_groups.get(uname) if is_group else None)
                        or uname
                    )
                    cur = mcon.execute(f"SELECT * FROM [{tbl}] ORDER BY local_id ASC")
                    while True:
                        batch = cur.fetchmany(5000)
                        if not batch:
                            break
                        rows_to_insert = []
                        for row in batch:
                            r = dict(row)
                            content = decompress_content(
                                r.get("message_content"), r.get("WCDB_CT_message_content")
                            )
                            if content is None:
                                failures.append(
                                    {"source": rel, "chat": uname, "local_id": r["local_id"]}
                                )
                                readable = "[内容无法解压；原始字节已保存在 raw 中]"
                                content_out = readable
                                sender_from_content = ""
                            else:
                                content_out = content
                                sender_from_content, readable = format_readable(
                                    r["local_type"], content, is_group
                                )
                            sid = n2i.get(r.get("real_sender_id"), "")
                            if is_group and (not sid or sid == uname) and sender_from_content:
                                sid = sender_from_content
                            if sid == own_user:
                                sender = "我"
                            elif sid in contacts:
                                sender = contacts[sid]["remark"] or contacts[sid]["nick_name"] or sid
                            else:
                                sender = sid or "系统"
                            t_iso = datetime.fromtimestamp(r["create_time"], tz).isoformat()
                            t_name = format_msg_type(r["local_type"])
                            type_counter[t_name] += 1
                            raw = {
                                k: (
                                    {"base64": base64.b64encode(v).decode()}
                                    if isinstance(v, bytes)
                                    else v
                                )
                                for k, v in r.items()
                            }
                            rec = {
                                "source": rel,
                                "local_id": r["local_id"],
                                "server_id": r.get("server_id"),
                                "timestamp": r["create_time"],
                                "time": t_iso,
                                "sort_seq": r.get("sort_seq") or 0,
                                "type": r["local_type"],
                                "type_name": t_name,
                                "chat_username": uname,
                                "chat_name": chat_name,
                                "is_group": is_group,
                                "sender_id": sid,
                                "sender": sender,
                                "text": readable,
                                "content": content_out,
                                "raw": raw,
                            }
                            rows_to_insert.append(
                                (
                                    uname,
                                    rel,
                                    r["local_id"],
                                    r["create_time"],
                                    rec["sort_seq"],
                                    t_name,
                                    t_iso,
                                    json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
                                    .replace("\u2028", "\\u2028")
                                    .replace("\u2029", "\\u2029")
                                    .replace("\u0085", "\\u0085"),
                                )
                            )
                        stage.executemany(
                            "INSERT OR IGNORE INTO msgs VALUES (?,?,?,?,?,?,?,?)",
                            rows_to_insert,
                        )
                        db_cnt += len(rows_to_insert)

                stage.commit()
                chk["count"] = db_cnt
                db_checks.append(chk)

        stage.execute(
            "CREATE INDEX idx_chat_time ON msgs(chat_username, timestamp, sort_seq, local_id)"
        )

        out_dir.mkdir(parents=True, exist_ok=False)
        try:
            os.chmod(out_dir, 0o700)
        except OSError:
            pass
        date_tag = datetime.now(tz).strftime("%Y%m%d")
        zip_name = f"wechat_full_archive_{date_tag}.zip"
        zip_path = out_dir / zip_name

        chat_rows = stage.execute(
            "SELECT chat_username, COUNT(*), MIN(time_iso), MAX(time_iso) "
            "FROM msgs GROUP BY chat_username ORDER BY COUNT(*) DESC"
        ).fetchall()

        chats_index = []
        total_msgs = 0
        direct_chats = 0
        group_chats = 0
        g_first = g_last = None

        with zipfile.ZipFile(
            zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
        ) as zf:
            for uname, cnt, first_t, last_t in chat_rows:
                is_group = uname.endswith("@chatroom")
                if is_group:
                    group_chats += 1
                else:
                    direct_chats += 1
                cinfo = contacts.get(uname, {})
                disp = (
                    cinfo.get("remark")
                    or cinfo.get("nick_name")
                    or (unnamed_groups.get(uname) if is_group else None)
                    or uname
                )
                subdir = "groups" if is_group else "direct"
                arc_path = f"{subdir}/{safe_name(disp, uname)}__{safe_name(uname, 'chat')}.jsonl"

                sha = hashlib.sha256()
                written = 0
                with zf.open(arc_path, "w", force_zip64=True) as mf:
                    cur = stage.execute(
                        "SELECT payload FROM msgs WHERE chat_username=? "
                        "ORDER BY timestamp ASC, sort_seq ASC, local_id ASC",
                        (uname,),
                    )
                    while True:
                        batch = cur.fetchmany(4000)
                        if not batch:
                            break
                        chunk = ("\n".join(x[0] for x in batch) + "\n").encode("utf-8")
                        sha.update(chunk)
                        mf.write(chunk)
                        written += len(batch)

                assert written == cnt
                total_msgs += written
                if first_t and (g_first is None or first_t < g_first):
                    g_first = first_t
                if last_t and (g_last is None or last_t > g_last):
                    g_last = last_t

                chats_index.append(
                    {
                        "username": uname,
                        "display_name": disp,
                        "nick_name": cinfo.get("nick_name", ""),
                        "remark": cinfo.get("remark", ""),
                        "is_group": is_group,
                        "count": written,
                        "first": first_t,
                        "last": last_t,
                        "archive_path": arc_path,
                        "jsonl_sha256": sha.hexdigest(),
                    }
                )

            index_bytes = json.dumps(chats_index, ensure_ascii=False, indent=2).encode("utf-8")
            zf.writestr("chats_index.json", index_bytes)

            manifest = {
                "exported_at": exported_at,
                "timezone": tz.key,
                "complete": not unreadable,
                "unreadable_databases": unreadable,
                "decode_failures": failures,
                "local_only": True,
                "media_policy": "仅本地导出；图片、表情、语音、视频及附件保留占位与原始数据库元数据，未请求远程链接，未导出独立媒体文件。",
                "summary": {
                    "total_chats": len(chats_index),
                    "direct_chats": direct_chats,
                    "group_chats": group_chats,
                    "total_messages": total_msgs,
                    "first": g_first,
                    "last": g_last,
                    "types": dict(type_counter.most_common()),
                    "database_checks": db_checks,
                },
                "archive_file": zip_name,
            }
            zf.writestr(
                "manifest.json",
                json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"),
            )

        with zipfile.ZipFile(zip_path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise RuntimeError(f"ZIP CRC verification failed on: {bad}")
            members = len(zf.namelist())

        h = hashlib.sha256()
        with zip_path.open("rb") as f:
            for blk in iter(lambda: f.read(8 * 1024 * 1024), b""):
                h.update(blk)

        manifest["verification"] = {
            "archive_size_bytes": zip_path.stat().st_size,
            "archive_sha256": h.hexdigest(),
            "archive_crc": "passed",
            "archive_members": members,
        }
        (out_dir / "chats_index.json").write_bytes(index_bytes)
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        stage.close()
        print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
