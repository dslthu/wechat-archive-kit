#!/usr/bin/env python3
"""Independent read-only integrity verifier for WeChat chat archive bundles.

Validates archives created by either `export_all_wechat.py` or `wechat_sync.py export-archive`.
Use `--deep` to additionally verify every per-chat JSONL SHA-256, chronological ordering,
unique (source, local_id) keys, 64-bit integer preservation, and Zstd content round-trips.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import zipfile

from wechat_crypto import decompress_content


def verify_archive(archive_dir: Path, deep: bool = False) -> dict:
    d = archive_dir.expanduser().resolve()
    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    index = json.loads((d / "chats_index.json").read_text(encoding="utf-8"))
    zp = d / manifest["archive_file"]

    summary = manifest["summary"]
    assert sum(c["count"] for c in index) == summary["total_messages"], "chats_index sum != total_messages"
    if "database_checks" in summary:
        ok_db_sum = sum(x.get("count") or 0 for x in summary["database_checks"])
        assert ok_db_sum == summary["total_messages"], "database_checks sum != total_messages"

    h = hashlib.sha256()
    with zp.open("rb") as f:
        for blk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(blk)
    actual_sha = h.hexdigest()
    assert actual_sha == manifest["verification"]["archive_sha256"], "ZIP SHA-256 mismatch"

    deep_stats = None
    with zipfile.ZipFile(zp, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"ZIP CRC failed on member: {bad}"
        assert len(zf.namelist()) == len(index) + 2, "Unexpected member count inside ZIP"
        assert zf.read("chats_index.json") == (d / "chats_index.json").read_bytes(), (
            "Embedded chats_index.json differs from external copy"
        )

        if deep:
            checked_rows = 0
            checked_roundtrips = 0
            large_ints = 0
            for entry in index:
                arc_path = entry["archive_path"]
                raw_bytes = zf.read(arc_path)
                assert hashlib.sha256(raw_bytes).hexdigest() == entry["jsonl_sha256"], (
                    f"Per-chat JSONL SHA-256 mismatch: {arc_path}"
                )
                lines = [ln for ln in raw_bytes.decode("utf-8").splitlines() if ln]
                assert len(lines) == entry["count"], f"Line count mismatch: {arc_path}"

                seen_ids = set()
                prev_order = None
                for ln in lines:
                    rec = json.loads(ln)
                    checked_rows += 1
                    key = (rec["source"], rec["local_id"])
                    assert key not in seen_ids, f"Duplicate (source, local_id) in {arc_path}: {key}"
                    seen_ids.add(key)

                    order = (rec["timestamp"], rec["sort_seq"], rec["local_id"])
                    if prev_order is not None:
                        assert order >= prev_order, f"Out-of-order message in {arc_path}: {order} < {prev_order}"
                    prev_order = order

                    sid = rec.get("server_id")
                    if isinstance(sid, int) and abs(sid) > (2**53 - 1):
                        large_ints += 1

                    raw = rec.get("raw")
                    if isinstance(raw, dict):
                        mc = raw.get("message_content")
                        if isinstance(mc, dict) and set(mc) == {"base64"}:
                            mc = base64.b64decode(mc["base64"], validate=True)
                        ct = raw.get("WCDB_CT_message_content")
                        re_dec = decompress_content(mc, ct)
                        if re_dec is not None:
                            assert re_dec == rec["content"], f"Content roundtrip mismatch in {arc_path}"
                            checked_roundtrips += 1

            deep_stats = {
                "checked_rows": checked_rows,
                "checked_roundtrips": checked_roundtrips,
                "large_64bit_server_ids": large_ints,
            }

    result = {
        "status": "PASSED",
        "deep_verified": deep,
        "complete": manifest.get("complete", True),
        "unreadable_databases": manifest.get("unreadable_databases", []),
        "decode_failures": len(manifest.get("decode_failures", [])),
        "total_chats": summary.get("total_chats", len(index)),
        "direct_chats": summary.get("direct_chats"),
        "group_chats": summary.get("group_chats"),
        "total_messages": summary["total_messages"],
        "first": summary.get("first"),
        "last": summary.get("last"),
        "archive_MB": round(zp.stat().st_size / 1048576, 2),
        "archive_sha256": actual_sha,
    }
    if deep_stats is not None:
        result["deep_stats"] = deep_stats
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive_dir", type=Path, help="Directory containing manifest.json, chats_index.json, and .zip")
    p.add_argument("--deep", action="store_true", help="Verify every per-chat JSONL hash, order, and Zstd roundtrip")
    args = p.parse_args(argv)
    res = verify_archive(args.archive_dir, deep=args.deep)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
