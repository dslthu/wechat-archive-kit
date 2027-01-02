#!/usr/bin/env python3
"""End-to-end synthetic tests for wechat-archive-kit (zero real user data).

Creates synthetic SQLCipher 4 encrypted SQLite databases (with real SQLCipher 4
HMAC-SHA512 tags) and encrypted WAL files in a temporary directory to verify:
  - SQLCipher 4 page decryption, real HMAC-SHA512 verification, and tamper detection
  - OpenSSL 3 libcrypto fallback parity (when available)
  - Committed WAL replay vs. ignored uncommitted trailing WAL frames
  - Real-time incremental sync (`init`, `sync` via wal_fast, `inbox --ack`, `search`,
    `backfill --all --include-archive-dbs`, concurrent WAL snapshot `export-archive`)
  - Moments (`sns/sns.db`) read-only sync, WAL update, query, exclude filter, and purge
  - One-shot full lossless export (`export_all_wechat.py`, `--allow-incomplete`, filters)
  - Independent deep integrity verification (`verify_archive.py --deep`)
  - macOS C `keyscan_core.c` compilation and ARM64 AES-256 round-key reversal
"""

from __future__ import annotations

from contextlib import redirect_stdout
import ctypes
import hashlib
import io
import json
from pathlib import Path
import platform
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest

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
    """Encrypt one 4096-byte SQLite page in real SQLCipher 4 layout (IV + HMAC-SHA512)."""
    assert len(plain_page) == 4096
    assert len(key) == 32 and len(salt) == 16 and len(iv) == 16
    iv_start = 4096 - 80
    if page_no == 1:
        enc_body = wechat_crypto.aes_256_cbc_encrypt(key, iv, plain_page[16:iv_start])
        prefix = salt + enc_body + iv
    else:
        enc_body = wechat_crypto.aes_256_cbc_encrypt(key, iv, plain_page[:iv_start])
        prefix = enc_body + iv
    mac = wechat_crypto.compute_page_hmac(key, prefix, page_no, salt)
    return prefix + mac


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
            ("wxid_muted003", 1, 0, "MutedUser", ""),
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
        con.executemany(f"INSERT INTO [{tbl}] VALUES (?,?,?,?,?,?,?,?)", rows)
    con.commit()
    con.close()


def _make_sns_xml(
    tid: str,
    username: str,
    nick: str,
    create_time: int,
    text: str,
    post_type: int = 1,
    likes: list[tuple[str, str]] | None = None,
    comments: list[tuple[str, str, str]] | None = None,
) -> str:
    like_xml = "".join(
        f"<user_comment><username>{u}</username><nickname>{n}</nickname><b_deleted>0</b_deleted></user_comment>"
        for u, n in (likes or [])
    )
    comm_xml = "".join(
        f"<user_comment><username>{u}</username><nickname>{n}</nickname>"
        f"<content>{c}</content><create_time>{create_time + 60}</create_time><b_deleted>0</b_deleted></user_comment>"
        for u, n, c in (comments or [])
    )
    media_xml = "<mediaList><media><type>2</type></media><media><type>2</type></media></mediaList>" if post_type == 1 else ""
    return (
        "<SnsData>"
        "<TimelineObject>"
        f"<id>{tid}</id>"
        f"<username>{username}</username>"
        f"<createTime>{create_time}</createTime>"
        f"<contentDesc>{text}</contentDesc>"
        f"<location city=\"Shanghai\" poiName=\"Century Park\"/>"
        f"<ContentObject><type>{post_type}</type>{media_xml}</ContentObject>"
        "</TimelineObject>"
        "<LocalExtraInfo>"
        f"<tid>{tid}</tid><nickname>{nick}</nickname>"
        f"<like_user_list>{like_xml}</like_user_list>"
        f"<comment_user_list>{comm_xml}</comment_user_list>"
        "</LocalExtraInfo>"
        "</SnsData>"
    )


def _create_plain_sns_db(path: Path, rows: list[tuple[int, str, str]]):
    con = _init_reserved_sqlite(path)
    con.execute("CREATE TABLE SnsTimeLine (tid INTEGER PRIMARY KEY, user_name TEXT, content TEXT)")
    con.executemany("INSERT INTO SnsTimeLine VALUES (?,?,?)", rows)
    con.commit()
    con.close()


def _aes256_expand_last_two_rounds(key: bytes) -> bytes:
    """Standard FIPS-197 AES-256 key expansion returning the last 32 bytes (rounds 13 & 14)."""
    def gf_mul(a: int, b: int) -> int:
        out = 0
        while b:
            if b & 1:
                out ^= a
            a = ((a << 1) ^ (0x1B if (a & 0x80) else 0)) & 0xFF
            b >>= 1
        return out

    def rotb(b: int, n: int) -> int:
        return ((b << n) | (b >> (8 - n))) & 0xFF

    sbox = [0] * 256
    for i in range(256):
        inv = 1 if i else 0
        if i:
            for _ in range(254):
                inv = gf_mul(inv, i)
        sbox[i] = inv ^ rotb(inv, 1) ^ rotb(inv, 2) ^ rotb(inv, 3) ^ rotb(inv, 4) ^ 0x63

    def sub_word(w: int) -> int:
        return (
            (sbox[(w >> 24) & 0xFF] << 24)
            | (sbox[(w >> 16) & 0xFF] << 16)
            | (sbox[(w >> 8) & 0xFF] << 8)
            | sbox[w & 0xFF]
        )

    w = list(struct.unpack(">8I", key))
    rcon = 1
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            temp = sub_word(((temp << 8) | (temp >> 24)) & 0xFFFFFFFF) ^ (rcon << 24)
            rcon = gf_mul(rcon, 2)
        elif i % 8 == 4:
            temp = sub_word(temp)
        w.append(w[i - 8] ^ temp)
    return struct.pack(">8I", *w[52:60])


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
            "sns/sns.db": {"enc_key": hashlib.sha256(b"k-sns").hexdigest()},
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

        # 4. Build sns/sns.db (Moments)
        self.plain_sns = self.root / "plain_sns.db"
        _create_plain_sns_db(
            self.plain_sns,
            [
                (
                    1001,
                    "wxid_alice001",
                    _make_sns_xml(
                        "1400000000000000001",
                        "wxid_alice001",
                        "AliceNick",
                        1767225600,
                        "周末去世纪公园跑步",
                        likes=[("wxid_owner000", "Owner")],
                    ),
                ),
                (
                    1002,
                    "wxid_muted003",
                    _make_sns_xml(
                        "1400000000000000002",
                        "wxid_muted003",
                        "MutedUser",
                        1767225700,
                        "应该被排除的广告动态",
                    ),
                ),
            ],
        )
        self.sns_key = bytes.fromhex(self.keys["sns/sns.db"]["enc_key"])
        self.sns_salt = b"SALT_SNS_0000001"
        self.sns_base_pages = _encrypt_sqlite_db(
            self.plain_sns,
            self.db_storage / "sns" / "sns.db",
            self.sns_key,
            self.sns_salt,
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
                    "sync_moments": True,
                    "moments_exclude_usernames": ["wxid_muted003"],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_verify_keys_hmac_valid_tampered_and_invalid(self):
        all_ok, results = verify_keys.verify_all_keys(self.db_storage, self.keys_file)
        self.assertTrue(all_ok)
        self.assertEqual([r["status"] for r in results], ["VALID", "VALID", "VALID", "VALID"])
        self.assertIn("sns/sns.db", [r["database"] for r in results])

        # 1-byte HMAC tamper MUST fail full HMAC check
        tampered = self.root / "tampered.db"
        raw = bytearray((self.db_storage / "message" / "message_0.db").read_bytes())
        raw[4095] ^= 0x01
        tampered.write_bytes(raw)
        self.assertFalse(wechat_crypto.verify_page1_hmac(tampered, self.msg0_key))
        self.assertFalse(wechat_crypto.verify_page1_key(tampered, self.msg0_key, check_hmac=True))
        self.assertTrue(wechat_crypto.verify_page1_key(tampered, self.msg0_key, check_hmac=False))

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

    def test_sync_wal_fast_inbox_backfill_and_concurrent_archive(self):
        # 1. Init with seed since 2026-01-01
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "init", "--since", "2026-01-01"])
        init_res = json.loads(buf.getvalue())
        self.assertEqual(init_res["total_stored"], 3)
        self.assertEqual(init_res["agent_cursor"], 3)

        # 2. Mutate plain_msg0, emit encrypted WAL with committed + uncommitted garbage
        tbl_alice = "Msg_" + hashlib.md5(b"wxid_alice001").hexdigest()
        con = sqlite3.connect(str(self.plain_msg0))
        con.execute(
            f"INSERT INTO [{tbl_alice}] VALUES (?,?,?,?,?,?,?,?)",
            (12, 700003, 1, 102, 2, 1767226800, 0, "WAL增量实时新消息测试\u2028含行分隔符"),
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
        (self.db_storage / "message" / "message_0.db-wal").write_bytes(wal_bytes)

        # 3. Sync must use wal_fast, ignore uncommitted garbage, and ingest 1 new message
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
        self.assertEqual(inbox_rows[0]["text_readable"], "WAL增量实时新消息测试\u2028含行分隔符")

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
        self.assertEqual(bf["total_inserted"], 1)
        self.assertEqual(bf["total_stored"], 5)

        # 6. Search test
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "search", "新年快乐", "--json"])
        hits = json.loads(buf.getvalue())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["server_id"], str(self.large_server_id))

        # 7. Export archive from inbox.sqlite (using read-only WAL snapshot) and deep-verify it
        arch_dir = self.root / "sync_archive"
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "export-archive", str(arch_dir)])
        v = verify_archive.verify_archive(arch_dir, deep=True)
        self.assertEqual(v["status"], "PASSED")
        self.assertEqual(v["total_messages"], 5)
        self.assertEqual(v["deep_stats"]["large_64bit_server_ids"], 1)

    def test_moments_sync_wal_search_inbox_and_purge(self):
        # 1. Initial seed sync of sns/sns.db (muted user must be excluded)
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "sns", "sync", "--init"])
        res = json.loads(buf.getvalue())
        self.assertEqual(res["total_posts"], 1)
        self.assertEqual(res["total_authors"], 1)
        self.assertEqual(res["parse_errors"], 0)
        self.assertEqual(res["unread_for_agent"], 0)

        # 2. Mutate plain_sns: add a live post from Bob and add a comment to Alice's post via WAL
        con = sqlite3.connect(str(self.plain_sns))
        con.execute(
            "UPDATE SnsTimeLine SET content=? WHERE tid=1001",
            (
                _make_sns_xml(
                    "1400000000000000001",
                    "wxid_alice001",
                    "AliceNick",
                    1767225600,
                    "周末去世纪公园跑步",
                    likes=[("wxid_owner000", "Owner"), ("wxid_bob002", "Bob")],
                    comments=[("wxid_bob002", "Bob", "跑了多少公里？")],
                ),
            ),
        )
        con.execute(
            "INSERT INTO SnsTimeLine VALUES (?,?,?)",
            (
                1003,
                "wxid_bob002",
                _make_sns_xml(
                    "1400000000000000003",
                    "wxid_bob002",
                    "Bob",
                    1767229000,
                    "上线成功，收工吃面",
                    post_type=2,
                ),
            ),
        )
        con.commit()
        con.close()

        updated_raw = self.plain_sns.read_bytes()
        updated_pages = [updated_raw[i : i + 4096] for i in range(0, len(updated_raw), 4096)]
        wal_bytes = _build_wal_bytes(
            self.sns_base_pages,
            updated_pages,
            self.sns_key,
            self.sns_salt,
            wal_salt=b"\xAA\xBB\xCC\xDD\x11\x22\x33\x44",
            append_uncommitted_garbage=True,
        )
        (self.db_storage / "sns" / "sns.db-wal").write_bytes(wal_bytes)

        # 3. Incremental WAL sync of Moments
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "sns", "sync"])
        res2 = json.loads(buf.getvalue())
        self.assertEqual(res2["mode"], "wal_fast")
        self.assertEqual(res2["new_posts"], 1)
        self.assertEqual(res2["updated_posts"], 1)
        self.assertEqual(res2["total_posts"], 2)
        self.assertEqual(res2["unread_for_agent"], 1)

        # 4. Search comment text & check inbox --ack
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "sns", "search", "多少公里", "--json"])
        hits = json.loads(buf.getvalue())
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["author_username"], "wxid_alice001")
        self.assertEqual(hits[0]["likes_count"], 2)

        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "sns", "inbox", "--json", "--ack"])
        inbox_posts = json.loads(buf.getvalue())
        self.assertEqual(len(inbox_posts), 1)
        self.assertEqual(inbox_posts[0]["author_username"], "wxid_bob002")

        # 5. Purge Bob and verify files + index updated
        buf = io.StringIO()
        with redirect_stdout(buf):
            wechat_sync.main(["--config", str(self.config_path), "sns", "purge", "wxid_bob002"])
        purged = json.loads(buf.getvalue())
        self.assertEqual(purged["deleted_posts"], 1)
        self.assertEqual(purged["remaining_posts"], 1)

    def test_one_shot_export_and_allow_incomplete(self):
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
        self.assertEqual(manifest["summary"]["total_messages"], 5)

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

        sender, txt = wechat_sync.format_readable(1, "wxid_bob002:\n你好群聊", True)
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

    @unittest.skipUnless(
        platform.system() == "Darwin" and shutil.which("clang"),
        "macOS clang required for keyscan_core.c test",
    )
    def test_keyscan_core_compile_and_round_key_reversal(self):
        dylib_path = self.root / "keyscan_core.dylib"
        subprocess.run(
            [
                "clang",
                "-shared",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-o",
                str(dylib_path),
                str(ROOT / "key_recovery" / "keyscan_core.c"),
            ],
            check=True,
        )
        lib = ctypes.CDLL(str(dylib_path))
        lib.ks_reset()
        lib.ks_add_target.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.ks_add_target.restype = ctypes.c_int
        lib.ks_test_candidate32.argtypes = [ctypes.c_char_p]
        lib.ks_test_candidate32.restype = ctypes.c_int
        lib.ks_scan_raw_hex.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.ks_scan_raw_hex.restype = ctypes.c_int
        lib.ks_is_found.argtypes = [ctypes.c_int]
        lib.ks_is_found.restype = ctypes.c_int
        lib.ks_get_key.argtypes = [ctypes.c_int, ctypes.c_char_p]
        lib.ks_get_key.restype = ctypes.c_int

        # Read real synthetic page 1 of message_0.db
        p1 = (self.db_storage / "message" / "message_0.db").read_bytes()[:4096]
        idx = lib.ks_add_target(p1[:16], p1[16:32], p1[4016:4032])
        self.assertEqual(idx, 0)

        # Feed ONLY the expanded last-two-round key (rounds 13 & 14) -> must recover original 32-byte key!
        last_two = _aes256_expand_last_two_rounds(self.msg0_key)
        self.assertNotEqual(last_two, self.msg0_key)
        self.assertEqual(lib.ks_test_candidate32(last_two), 1)
        self.assertEqual(lib.ks_is_found(0), 1)
        out_buf = ctypes.create_string_buffer(32)
        self.assertEqual(lib.ks_get_key(0, out_buf), 1)
        self.assertEqual(out_buf.raw[:32], self.msg0_key)

        # Also test x'<key><salt>' raw hex scanner
        lib.ks_reset()
        idx2 = lib.ks_add_target(p1[:16], p1[16:32], p1[4016:4032])
        self.assertEqual(idx2, 0)
        blob = b"prefix x'" + self.msg0_key.hex().encode() + p1[:16].hex().encode() + b"' suffix"
        self.assertEqual(lib.ks_scan_raw_hex(blob, len(blob)), 1)
        self.assertEqual(lib.ks_get_key(0, out_buf), 1)
        self.assertEqual(out_buf.raw[:32], self.msg0_key)


if __name__ == "__main__":
    unittest.main()
