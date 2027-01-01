#!/usr/bin/env python3
"""Zero-leak read-only verification of local WeChat 4.x SQLCipher 4 database keys.

Verifies `contact/contact.db`, every `message/message_*.db`, and `sns/sns.db` (when present)
using SQLCipher 4 HMAC-SHA512 + page-1 SQLite header checks in memory.
Never prints any raw key material.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wechat_crypto import get_key_info, load_wechat_cli_config, verify_page1_key


def resolve_paths(args) -> tuple[Path, Path]:
    cfg: dict = {}
    if args.config and Path(args.config).expanduser().is_file():
        cfg = json.loads(Path(args.config).expanduser().read_text(encoding="utf-8"))
    elif (ROOT / "config.json").is_file() and (not args.db_dir or not args.keys_file):
        cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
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
            "Missing --db-dir / --keys-file (and no config.json or ~/.wechat-cli/config.json found)."
        )
    return Path(db_dir).expanduser().resolve(), Path(keys_file).expanduser().resolve()


def verify_all_keys(
    db_dir: Path,
    keys_file: Path,
    *,
    all_dbs: bool = False,
    check_hmac: bool = True,
) -> tuple[bool, list[dict]]:
    keys = json.loads(keys_file.read_text(encoding="utf-8"))
    if all_dbs:
        targets = sorted(
            p.relative_to(db_dir).as_posix()
            for p in db_dir.rglob("*.db")
            if p.is_file()
        )
    else:
        targets = ["contact/contact.db"] + sorted(
            f"message/{p.name}"
            for p in (db_dir / "message").glob("message_*.db")
            if re.fullmatch(r"message_\d+\.db", p.name)
        )
        if (db_dir / "sns" / "sns.db").is_file():
            targets.append("sns/sns.db")

    all_ok = True
    results = []
    for rel in targets:
        p = db_dir / rel
        if not p.is_file():
            results.append({"database": rel, "status": "MISSING_FILE", "size_mib": 0.0})
            all_ok = False
            continue
        size_mib = round(p.stat().st_size / 1048576, 1)
        info = get_key_info(keys, rel)
        if not info:
            results.append({"database": rel, "status": "MISSING_KEY", "size_mib": size_mib})
            all_ok = False
            continue
        ok = verify_page1_key(p, bytes.fromhex(info["enc_key"]), check_hmac=check_hmac)
        results.append(
            {"database": rel, "status": "VALID" if ok else "KEY_MISMATCH", "size_mib": size_mib}
        )
        if not ok:
            all_ok = False
    return all_ok, results


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, help="Optional config.json path")
    p.add_argument("--db-dir", type=Path, help="Optional WeChat db_storage directory")
    p.add_argument("--keys-file", type=Path, help="Optional all_keys.json path")
    p.add_argument("--all-dbs", action="store_true", help="Verify every .db file under db_storage")
    p.add_argument(
        "--header-only",
        action="store_true",
        help="Check SQLite page-1 header bytes only (skip SQLCipher 4 HMAC-SHA512 check)",
    )
    p.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = p.parse_args(argv)

    db_dir, keys_file = resolve_paths(args)
    all_ok, results = verify_all_keys(
        db_dir,
        keys_file,
        all_dbs=args.all_dbs,
        check_hmac=not args.header_only,
    )
    if args.json:
        print(json.dumps({"all_valid": all_ok, "results": results}, ensure_ascii=False, indent=2))
    else:
        for item in results:
            print(f"{item['status']:12s}: {item['database']} ({item['size_mib']:.1f} MiB)")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
