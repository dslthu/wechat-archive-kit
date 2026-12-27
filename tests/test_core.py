#!/usr/bin/env python3
"""End-to-end synthetic tests for wechat-archive-kit (zero real user data).

Creates synthetic SQLCipher 4 encrypted SQLite databases and encrypted WAL files
in a temporary directory to verify:
  - SQLCipher 4 page decryption and key verification (valid / mismatch / missing)
  - Committed WAL replay vs. ignored uncommitted trailing WAL frames
  - Real-time incremental sync (`init`, `sync` via wal_fast, `inbox --ack`, `search`,
    `backfill --all --include-archive-dbs`, `export-archive`)
  - One-shot full lossless export (`export_all_wechat.py`, `--allow-incomplete`, filters)
  - Independent deep integrity verification (`verify_archive.py --deep`)
  - Readable message formatting across WeChat message types
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

from Crypto.Cipher import AES
import zstandard as zstd

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import export_all_wechat
from key_recovery import verify_keys
import verify_archive
import wechat_crypto
import wechat_sync


def _encrypt_page(plain_page: bytes, key: bytes, salt: bytes, page_no: int, iv: bytes) -> bytes:
    """Encrypt one 4096-byte SQLite page in SQLCipher 4 layout (reserve=80)."""
    assert len(plain_page) == 4096
    assert len(key) == 32 and len(salt) == 16 and len(iv) == 16
    iv_start = 4096 - 80
    cipher = AES.new(key, AES.MODE_CBC, iv)
    hmac_placeholder = b"\xAA" * 64
    if page_no == 1:
        enc_body = cipher.encrypt(plain_page[16:iv_start])
        return salt + enc_body + iv + hmac_placeholder
    enc_body = cipher.encrypt(plain_page[:iv_start])
    return enc_body + iv + hmac_placeholder


def _init_reserved_sqlite(path: Path) -> sqlite3.Connection:
    """Create a 4096-byte-page SQLite DB with 80 reserved bytes per page (SQLCipher 4 layout)."""
    con = sqlite3.connect(str(path))
    con.execute("PRAGMA page_size=4096")
    con.execute("CREATE TABLE _init(x INTEGER)")
    con.execute("DROP TABLE _init")
    con.execute("VACUUM")
    con.close()

    raw = bytearray(path.read_bytes())
    assert len(raw) == 4096
    raw[20] = 80  # reserved bytes per page (IV 16 + HMAC-SHA512 64)
    # Page 1 B-tree header starts at offset 100; bytes 105..107 store cell content area start
    struct.pack_into(">H", raw, 105, 4096 - 80)
    path.write_bytes(raw)
    return sqlite3.connect(str(path))


def _encrypt_sqlite_db(plain_db: Path, enc_db: Path, key: bytes, salt: bytes) -> list[bytes]:
    """Convert a reserve=80 4096-byte-page SQLite DB into SQLCipher 4 encrypted format."""
    raw = plain_db.read_bytes()
    assert len(raw) % 4096 == 0 and len(raw) >= 4096
    assert raw[20] == 80, "Plain SQLite DB must be initialized with reserve=80"
    pages = [raw[i : i + 4096] for i in range(0, len(raw), 4096)]
    enc_db.parent.mkdir(parents=True, exist_ok=True)
    with enc_db.open("wb") as f:
        for idx, pg in enumerate(pages, 1):
            iv = hashlib.sha256(salt + struct.pack(">I", idx)).digest()[:16]
            f.write(_encrypt_page(pg, key, salt, idx, iv))
    return pages


def _build_wal_bytes(
    base_pages: list[bytes],
    updated_pages: list[bytes],
    key: bytes,
    db_salt: bytes,
    wal_salt: bytes,
    append_uncommitted_garbage: bool = False,
) -> bytes:
    """Build a synthetic SQLCipher 4 WAL file containing changed pages + optional uncommitted frame."""
    assert len(wal_salt) == 8
    header = struct.pack(">IIII", 0x377F0682, 3007000, 4096, 1) + wal_salt + b"\x00" * 8
    changed = []
    for idx, pg in enumerate(updated_pages, 1):
        if idx > len(base_pages) or base_pages[idx - 1] != pg:
            changed.append((idx, pg))
    assert changed, "Expected at least one changed page for synthetic WAL"

    parts = [header]
    total_pages = len(updated_pages)
    for pos, (pgno, pg_bytes) in enumerate(changed):
        db_size = total_pages if pos == len(changed) - 1 else 0
        frame_hdr = struct.pack(">II", pgno, db_size) + wal_salt + b"\x00" * 8
        iv = hashlib.sha256(b"wal" + wal_salt + struct.pack(">I", pgno)).digest()[:16]
        enc_pg = _encrypt_page(pg_bytes, key, db_salt, pgno, iv)
        parts.append(frame_hdr + enc_pg)

    if append_uncommitted_garbage:
        # Uncommitted frame (db_size=0) overwriting page 1 with invalid bytes:
        # MUST be ignored by parse_wal_committed!
        bad_hdr = struct.pack(">II", 1, 0) + wal_salt + b"\x00" * 8
        parts.append(bad_hdr + (b"\xFF" * 4096))

    return b"".join(parts)


def _create_plain_contact_db(path: Path):
    con = _init_reserved_sqlite(path)
    con.executescript(
        """
        CREATE TABLE contact (
            username TEXT PRIMARY KEY,
            local_type INTEGER,
            verify_flag INTEGER,
            nick_name TEXT,
            remark TEXT
        );
        CREATE TABLE chat_room (id INTEGER PRIMARY KEY, username TEXT);
        CREATE TABLE name2id (rowid INTEGER PRIMARY KEY, username TEXT);
        CREATE TABLE chatroom_member (room_id INTEGER, member_id INTEGER);
        """
    )
    con.executemany(
        "INSERT INTO contact VALUES (?,?,?,?,?)",
        [
            ("wxid_alice001", 1, 0, "AliceNick", "Alice"),
            ("wxid_bob002", 1, 0, "Bob", ""),
            ("10000001@chatroom", 2, 0, "Dev Team", ""),
            ("10000002@chatroom", 2, 0, "", ""),  # unnamed group
            ("gh_official01", 3, 8, "OfficialNews", ""),
            ("weixin", 3, 8, "微信团队", ""),
            ("filehelper", 1, 0, "文件传输助手", ""),
        ],
    )
    con.execute("INSERT INTO chat_room VALUES (1, '10000002@chatroom')")
    con.executemany(
        "INSERT INTO name2id(rowid, username) VALUES (?,?)",
        [(1, "wxid_owner000"), (2, "wxid_alice001"), (3, "wxid_bob002")],
    )
    con.executemany(
        "INSERT INTO chatroom_member VALUES (?,?)",
        [(1, 1), (1, 2), (1, 3)],
    )
    con.commit()
    con.close()


def _create_plain_msg_db(path: Path, rows_by_chat: dict[str, list[tuple]]):
    con = _init_reserved_sqlite(path)
    con.execute("CREATE TABLE Name2Id (user_name TEXT)")
    users = ["wxid_owner000", "wxid_alice001", "wxid_bob002", "10000001@chatroom", "gh_official01"]
    con.executemany("INSERT INTO Name2Id(user_name) VALUES (?)", [(u,) for u in users])
    for chat_u, rows in rows_by_chat.items():
        tbl = "Msg_" + hashlib.md5(chat_u.encode()).hexdigest()
        con.execute(
            f"""
            CREATE TABLE [{tbl}] (
                local_id INTEGER PRIMARY KEY,
                server_id INTEGER,
                local_type INTEGER,
                sort_seq INTEGER,
                real_sender_id INTEGER,
                create_time INTEGER,
                WCDB_CT_message_content INTEGER,
                message_content BLOB
            )
            """
        )
        con.executemany(
            f"INSERT INTO [{tbl}] VALUES (?,?,?,?,?,?,?,?)",
            rows,
        )
    con.commit()
    con.close()


class TestWeChatArchiveKit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wx-kit-test-")
        self.root = Path(self.tmp.name)
        self.account_dir = self.root / "wxid_owner000_ab12"
        self.db_storage = self.account_dir / "db_storage"
        self.zstd_cctx = zstd.ZstdCompressor()

        self.keys = {
            "contact/contact.db": {"enc_key": hashlib.sha256(b"k-contact").hexdigest()},
            "message/message_0.db": {"enc_key": hashlib.sha256(b"k-msg0").hexdigest()},
            "message/message_1.db": {"enc_key": hashlib.sha256(b"k-msg1").hexdigest()},
        }
        self.keys_file = self.root / "all_keys.json"
        self.keys_file.write_text(json.dumps(self.keys), encoding="utf-8")

        # 1. Build contact.db
        plain_contact = self.root / "plain_contact.db"
        _create_plain_contact_db(plain_contact)
        _encrypt_sqlite_db(
            plain_contact,
            self.db_storage / "contact" / "contact.db",
            bytes.fromhex(self.keys["contact/contact.db"]["enc_key"]),
            b"SALT_CONTACT_001",
        )

        # 2. Build message_1.db (older history)
        self.large_server_id = 9007199254740993123  # > 2^53 - 1
        plain_msg1 = self.root / "plain_msg1.db"
        _create_plain_msg_db(
            plain_msg1,
            {
                "wxid_alice001": [
                    (
                        1,
                        self.large_server_id,
                        1,
                        10,
                        2,
                        1704067200,  # 2024-01-01 08:00 +08
                        4,
                        self.zstd_cctx.compress("2024新年快乐！".encode("utf-8")),
                    ),
                ],
                "gh_official01": [
                    (1, 55555, 1, 10, 5, 1704070800, 0, "公众号推送"),
                ],
            },
        )
        _encrypt_sqlite_db(
            plain_msg1,
            self.db_storage / "message" / "message_1.db",
            bytes.fromhex(self.keys["message/message_1.db"]["enc_key"]),
            b"SALT_MESSAGE_001",
        )

        # 3. Build message_0.db (recent live shard)
        self.plain_msg0 = self.root / "plain_msg0.db"
        quote_xml = (
            "<msg><appmsg><title>收到，马上看</title><type>57</type>"
            "<refermsg><displayname>Alice</displayname><content>下午三点开会</content></refermsg>"
            "</appmsg></msg>"
        )
        _create_plain_msg_db(
            self.plain_msg0,
            {
                "wxid_alice001": [
                    (10, 700001, 1, 100, 2, 1767225600, 0, "下午三点开会"),
                    (11, 700002, 49, 101, 1, 1767225660, 4, self.zstd_cctx.compress(quote_xml.encode("utf-8"))),
                ],
                "10000001@chatroom": [
                    (20, 800001, 1, 200, 4, 1767226000, 0, "wxid_bob002:\n大家好，发版准备好了"),
                ],
                "10000002@chatroom": [
                    (30, 900001, 1, 300, 2, 1767226100, 0, "wxid_alice001:\n未监听群聊测试消息"),
                ],
            },
        )
        self.msg0_key = bytes.fromhex(self.keys["message/message_0.db"]["enc_key"])
        self.msg0_salt = b"SALT_MESSAGE_000"
        self.msg0_base_pages = _encrypt_sqlite_db(
            self.plain_msg0,
            self.db_storage / "message" / "message_0.db",
            self.msg0_key,
            self.msg0_salt,
        )

        self.config_path = self.root / "config.json"
        self.config_path.write_text(
            json.dumps(
                {
                    "wechat_account_dir": str(self.account_dir),
                    "keys_file": str(self.keys_file),
                    "own_username": "",
                    "timezone": "Asia/Shanghai",
                    "poll_interval_seconds": 1.0,
                    "include_all_direct_chats": True,
                    "include_openim": True,
                    "include_kefu": True,
                    "include_filehelper": True,
                    "include_all_groups": False,
                    "exclude_usernames": ["weixin"],
                    "exclude_prefixes": ["gh_"],
                    "include_groups": [{"username": "10000001@chatroom", "label": "Dev Team"}],
                    "local_only": True,
                    "store_raw_json": True,
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_verify_keys_valid_and_invalid(self):
        all_ok, results = verify_keys.verify_all_keys(self.db_storage, self.keys_file)
        self.assertTrue(all_ok)
        self.assertEqual([r["status"] for r in results], ["VALID", "VALID", "VALID"])

        # Corrupt one key and drop another -> must report accurately without leaking key hex
        bad_keys = {
            "contact/contact.db": self.keys["contact/contact.db"],
            "message/message_0.db": {"enc_key": "00" * 32},
        }
        bad_file = self.root / "bad_keys.json"
        bad_file.write_text(json.dumps(bad_keys), encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = verify_keys.main(["--db-dir", str(self.db_storage), "--keys-file", str(bad_file)])
        self.assertEqual(rc, 1)
        out = buf.getvalue()
        self.assertIn("KEY_MISMATCH", out)
        self.assertIn("MISSING_KEY", out)
        self.assertNotIn(self.keys["contact/contact.db"]["enc_key"], out)

    def test_sync_wal_fast_inbox_backfill_and_archive(self):
        # 1. Init with seed since 2026-01-01
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "init", "--since", "2026-01-01"])
        init_res = json.loads(buf.getvalue())
        self.assertEqual(init_res["total_stored"], 3)  # 2 Alice + 1 Dev Team (unnamed group excluded)
        self.assertEqual(init_res["agent_cursor"], 3)

        # 2. Mutate plain_msg0 to add a new live message, emit encrypted WAL with committed + uncommitted garbage
        tbl_alice = "Msg_" + hashlib.md5(b"wxid_alice001").hexdigest()
        con = sqlite3.connect(str(self.plain_msg0))
        con.execute(
            f"INSERT INTO [{tbl_alice}] VALUES (?,?,?,?,?,?,?,?)",
            (12, 700003, 1, 102, 2, 1767226800, 0, "WAL增量实时新消息测试"),
        )
        con.commit()
        con.close()

        updated_raw = self.plain_msg0.read_bytes()
        assert updated_raw[20] == 80
        updated_pages = [updated_raw[i : i + 4096] for i in range(0, len(updated_raw), 4096)]
        wal_bytes = _build_wal_bytes(
            self.msg0_base_pages,
            updated_pages,
            self.msg0_key,
            self.msg0_salt,
            wal_salt=b"\x11\x22\x33\x44\x55\x66\x77\x88",
            append_uncommitted_garbage=True,
        )
        wal_path = self.db_storage / "message" / "message_0.db-wal"
        wal_path.write_bytes(wal_bytes)

        # 3. Sync must use wal_fast, ignore uncommitted garbage, and ingest the 1 new message
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "sync"])
        sync_res = json.loads(buf.getvalue())
        self.assertEqual(sync_res["db_modes"]["message/message_0.db"], "wal_fast")
        self.assertEqual(sync_res["new_messages"], 1)
        self.assertEqual(sync_res["unread_for_agent"], 1)

        # 4. Read inbox --json --ack
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "inbox", "--json", "--ack"])
        inbox_rows = json.loads(buf.getvalue())
        self.assertEqual(len(inbox_rows), 1)
        self.assertEqual(inbox_rows[0]["text_readable"], "WAL增量实时新消息测试")

        # Subsequent inbox must be empty
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "inbox", "--json"])
        self.assertEqual(json.loads(buf.getvalue()), [])

        # 5. Backfill across archive DBs (message_1.db)
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(
                ["--config", str(self.config_path), "backfill", "--all", "--include-archive-dbs"]
            )
        bf = json.loads(buf.getvalue())
        self.assertEqual(bf["total_inserted"], 1)  # 2024 message from Alice (gh_ excluded)
        self.assertEqual(bf["total_stored"], 5)

        # 6. Search test
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "search", "新年快乐", "--json"])
        hits = json.loads(buf.getvalue())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["server_id"], str(self.large_server_id))

        # 7. Export archive from inbox.sqlite and deep-verify it
        arch_dir = self.root / "sync_archive"
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "export-archive", str(arch_dir)])
        v = verify_archive.verify_archive(arch_dir, deep=True)
        self.assertEqual(v["status"], "PASSED")
        self.assertEqual(v["total_messages"], 5)
        self.assertEqual(v["deep_stats"]["large_64bit_server_ids"], 1)

    def test_one_shot_export_and_allow_incomplete(self):
        # Full export of all chats (including unnamed group resolved as Alice、Bob)
        out_dir = self.root / "full_export"
        buf = io.StringIO()
        with redirect_stdout(buf):
            export_all_wechat.main(
                [
                    str(out_dir),
                    "--db-dir",
                    str(self.db_storage),
                    "--keys-file",
                    str(self.keys_file),
                    "--exclude-service",
                ]
            )
        manifest = json.loads(buf.getvalue())
        self.assertTrue(manifest["complete"])
        self.assertEqual(manifest["summary"]["total_messages"], 5)  # 2 msg0 Alice + 2 groups + 1 msg1 Alice

        idx = json.loads((out_dir / "chats_index.json").read_text(encoding="utf-8"))
        unnamed = [c for c in idx if c["username"] == "10000002@chatroom"][0]
        self.assertEqual(unnamed["display_name"], "Alice、Bob")

        v = verify_archive.verify_archive(out_dir, deep=True)
        self.assertEqual(v["status"], "PASSED")
        self.assertEqual(v["deep_stats"]["checked_rows"], 5)
        self.assertEqual(v["deep_stats"]["large_64bit_server_ids"], 1)

        # Partial export when message_1.db key is missing
        partial_keys = {k: v for k, v in self.keys.items() if k != "message/message_1.db"}
        partial_keys_file = self.root / "partial_keys.json"
        partial_keys_file.write_text(json.dumps(partial_keys), encoding="utf-8")

        with self.assertRaises(RuntimeError):
            export_all_wechat.main(
                [
                    str(self.root / "should_fail"),
                    "--db-dir",
                    str(self.db_storage),
                    "--keys-file",
                    str(partial_keys_file),
                ]
            )

        out_partial = self.root / "partial_export"
        buf = io.StringIO()
        with redirect_stdout(buf):
            export_all_wechat.main(
                [
                    str(out_partial),
                    "--db-dir",
                    str(self.db_storage),
                    "--keys-file",
                    str(partial_keys_file),
                    "--allow-incomplete",
                ]
            )
        p_manifest = json.loads(buf.getvalue())
        self.assertFalse(p_manifest["complete"])
        self.assertEqual(p_manifest["unreadable_databases"], ["message/message_1.db"])
        pv = verify_archive.verify_archive(out_partial, deep=True)
        self.assertEqual(pv["status"], "PASSED")
        self.assertFalse(pv["complete"])

    def test_format_readable_types(self):
        _, txt = wechat_sync.format_readable(34, '<msg><voicemsg voicelength="3500"/></msg>', False)
        self.assertEqual(txt, "[语音 3.5秒]")

        _, txt = wechat_sync.format_readable(50, "<msg>Duration: 02:15</msg>", False)
        self.assertEqual(txt, "[通话] 时长 02:15")

        sender, txt = wechat_sync.format_readable(
            1, "wxid_bob002:\n你好群聊", True
        )
        self.assertEqual(sender, "wxid_bob002")
        self.assertEqual(txt, "你好群聊")

        fwd_xml = (
            "<msg><appmsg><title>聊天记录</title><type>19</type>"
            "<recorditem>&lt;recordinfo&gt;&lt;datalist&gt;"
            "&lt;dataitem&gt;&lt;sourcename&gt;Alice&lt;/sourcename&gt;"
            "&lt;sourcetime&gt;12:00&lt;/sourcetime&gt;"
            "&lt;datadesc&gt;合并内容测试&lt;/datadesc&gt;&lt;/dataitem&gt;"
            "&lt;/datalist&gt;&lt;/recordinfo&gt;</recorditem></appmsg></msg>"
        )
        _, txt = wechat_sync.format_readable(49, fwd_xml, False)
        self.assertIn("[合并转发] 聊天记录", txt)
        self.assertIn("合并内容测试", txt)


if __name__ == "__main__":
    unittest.main()
