"""Embedded-lldb Python scanner for macOS ARM64 WeChat 4.x (zero sudo required).

Apple-signed `/usr/bin/lldb` holds `com.apple.security.cs.debugger`, allowing same-UID
read-only memory inspection of any `get-task-allow` process without `sudo`.

Configuration via environment variables:
  WX_DB_DIR        Path to `<wechat_account_dir>/db_storage` (required unless WX_CONFIG set)
  WX_OUT_KEYS      Output JSON path (written atomically with mode 0600)
  WX_EXISTING_KEYS Optional colon-separated existing key JSON file(s) to pre-verify & merge
  WX_CORE_DYLIB    Optional path to compiled `keyscan_core.dylib` (default: next to this file)
  WX_CONFIG        Optional path to `config.json` (used as fallback for WX_DB_DIR / WX_OUT_KEYS)

Usage (typically invoked via `key_recovery/extract_keys_lldb.sh`):
  WX_DB_DIR=... WX_OUT_KEYS=... /usr/bin/lldb -b -p <PID> \
    -o "command script import key_recovery/lldb_scan_keys.py" \
    -o "detach" -o "quit"

Privacy guarantee: never prints any raw hex key material.
"""

from __future__ import annotations

import ctypes
import glob
import hashlib
import hmac
import json
import os
import re
import struct

import lldb

CHUNK = 2 * 1024 * 1024
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def verify_hmac(db_path: str, kb: bytes) -> bool:
    """Verify a 32-byte key against SQLCipher 4 page 1 HMAC-SHA512."""
    with open(db_path, "rb") as f:
        p1 = f.read(4096)
    if len(p1) < 4096:
        return False
    salt = p1[:16]
    ms = bytes(b ^ 0x3A for b in salt)
    mk = hashlib.pbkdf2_hmac("sha512", kb, ms, 2, dklen=32)
    h = hmac.new(mk, p1[16:4032], hashlib.sha512)
    h.update(struct.pack("<I", 1))
    return hmac.compare_digest(h.digest(), p1[4032:4096])


def load_json_safe(p: str) -> dict:
    if not p or not os.path.exists(p):
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def resolve_settings() -> tuple[str, str, list[str], str]:
    cfg_path = os.environ.get("WX_CONFIG", "").strip()
    cfg = load_json_safe(os.path.expanduser(cfg_path)) if cfg_path else {}

    db_dir = os.environ.get("WX_DB_DIR", "").strip()
    if not db_dir:
        if cfg.get("db_dir"):
            db_dir = cfg["db_dir"]
        elif cfg.get("wechat_account_dir"):
            db_dir = os.path.join(cfg["wechat_account_dir"], "db_storage")
    db_dir = os.path.abspath(os.path.expanduser(db_dir)) if db_dir else ""

    out_keys = os.environ.get("WX_OUT_KEYS", "").strip() or cfg.get("keys_file", "")
    out_keys = os.path.abspath(os.path.expanduser(out_keys)) if out_keys else ""

    existing_raw = os.environ.get("WX_EXISTING_KEYS", "").strip()
    existing_paths = [
        os.path.abspath(os.path.expanduser(p))
        for p in existing_raw.split(":")
        if p.strip()
    ]
    if out_keys and out_keys not in existing_paths:
        existing_paths.append(out_keys)

    dylib = os.environ.get("WX_CORE_DYLIB", "").strip() or os.path.join(SCRIPT_DIR, "keyscan_core.dylib")
    dylib = os.path.abspath(os.path.expanduser(dylib))
    return db_dir, out_keys, existing_paths, dylib


def run_scan(debugger):
    target = debugger.GetSelectedTarget()
    proc = target.GetProcess()
    if not proc or not proc.IsValid():
        print("ERR: No valid attached process")
        return

    db_root, out_keys_path, existing_paths, dylib_path = resolve_settings()
    if not db_root or not os.path.isdir(db_root):
        print(f"ERR: Invalid WX_DB_DIR: {db_root!r}")
        return
    if not out_keys_path:
        print("ERR: Missing WX_OUT_KEYS")
        return
    if not os.path.isfile(dylib_path):
        print(f"ERR: Missing keyscan_core.dylib at {dylib_path}")
        return

    lib = ctypes.CDLL(dylib_path)
    lib.ks_reset()
    lib.ks_add_target.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.ks_add_target.restype = ctypes.c_int
    lib.ks_find_salts.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    lib.ks_find_salts.restype = ctypes.c_int
    lib.ks_find_ptr_refs.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_int,
    ]
    lib.ks_find_ptr_refs.restype = ctypes.c_int
    lib.ks_scan_block_candidates.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t]
    lib.ks_scan_block_candidates.restype = ctypes.c_int
    lib.ks_scan_raw_hex.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.ks_scan_raw_hex.restype = ctypes.c_int
    lib.ks_is_found.argtypes = [ctypes.c_int]
    lib.ks_is_found.restype = ctypes.c_int
    lib.ks_get_key.argtypes = [ctypes.c_int, ctypes.c_char_p]
    lib.ks_get_key.restype = ctypes.c_int

    all_rels = sorted(
        os.path.relpath(os.path.join(r, fn), db_root).replace("\\", "/")
        for r, _, files in os.walk(db_root)
        for fn in files
        if fn.endswith(".db")
    )

    # Pre-verify existing keys via full SQLCipher 4 HMAC-SHA512
    candidates: list[tuple[str, str]] = []
    for p in existing_paths:
        for k, v in load_json_safe(p).items():
            if isinstance(v, dict) and isinstance(v.get("enc_key"), str) and len(v["enc_key"]) == 64:
                candidates.append((k.replace("\\", "/"), v["enc_key"].lower()))
    uniq_hex = list(dict.fromkeys(h for _, h in candidates))
    direct_map: dict[str, list[str]] = {}
    for k, h in candidates:
        direct_map.setdefault(k, []).append(h)

    merged: dict[str, dict[str, str]] = {}
    missing: list[str] = []
    for rel in all_rels:
        p = os.path.join(db_root, rel)
        found = None
        for h in dict.fromkeys(direct_map.get(rel, [])):
            if verify_hmac(p, bytes.fromhex(h)):
                found = h
                break
        if not found:
            for h in uniq_hex:
                if verify_hmac(p, bytes.fromhex(h)):
                    found = h
                    break
        if found:
            merged[rel] = {"enc_key": found}
        else:
            missing.append(rel)

    print(f"Pre-verified: {len(merged)}/{len(all_rels)} DBs; missing={len(missing)}: {missing}")
    if not missing:
        print("ALL_KEYS_ALREADY_VALID")
        return

    rel_to_idx: dict[str, int] = {}
    idx_to_rel: dict[int, str] = {}
    for rel in missing:
        p = os.path.join(db_root, rel)
        with open(p, "rb") as f:
            p1 = f.read(4096)
        if len(p1) != 4096 or p1.startswith(b"SQLite format 3"):
            continue
        idx = lib.ks_add_target(p1[:16], p1[16:32], p1[4016:4032])
        if idx >= 0:
            rel_to_idx[rel] = idx
            idx_to_rel[idx] = rel

    if not rel_to_idx:
        print("No encrypted missing targets")
        return

    rlist = proc.GetMemoryRegions()
    rinfo = lldb.SBMemoryRegionInfo()
    regions: list[tuple[int, int]] = []
    total_mb = 0.0
    for i in range(rlist.GetSize()):
        if not rlist.GetMemoryRegionAtIndex(i, rinfo):
            continue
        if not rinfo.IsReadable():
            continue
        base = rinfo.GetRegionBase()
        end = rinfo.GetRegionEnd()
        sz = end - base
        if sz <= 0:
            continue
        if rinfo.IsWritable() or (not rinfo.IsExecutable() and sz <= 16 * 1024 * 1024):
            regions.append((base, sz))
            total_mb += sz / 1048576.0

    def in_region(ptr: int, n: int = 512) -> bool:
        for b, s in regions:
            if b <= ptr and ptr + n <= b + s:
                return True
        return False

    print(f"Scanning {len(regions)} regions ({total_mb:.1f} MiB) in PID={proc.GetProcessID()} ...")
    err = lldb.SBError()
    max_s = 1024
    s_addrs = (ctypes.c_uint64 * max_s)()
    s_tgts = (ctypes.c_int * max_s)()
    salts: list[tuple[int, int]] = []
    seen_salt: set[tuple[int, int]] = set()

    # Pass 1: find salts & raw x'<hex><salt>' strings
    for base, sz in regions:
        off = 0
        while off < sz:
            n = min(CHUNK + 128, sz - off)
            data = proc.ReadMemory(base + off, n, err)
            if err.Success() and data:
                dlen = len(data)
                lib.ks_scan_raw_hex(data, dlen)
                cnt = lib.ks_find_salts(data, dlen, base + off, s_addrs, s_tgts, max_s)
                for j in range(cnt):
                    key = (int(s_addrs[j]), int(s_tgts[j]))
                    if key not in seen_salt:
                        seen_salt.add(key)
                        salts.append(key)
            off += CHUNK

    salt_counts: dict[str, int] = {}
    for _, t in salts:
        salt_counts[idx_to_rel[t]] = salt_counts.get(idx_to_rel[t], 0) + 1
    print(f"Pass 1 complete: salts={len(salts)} per_db={salt_counts}")

    def inspect_ref(ref_addr: int):
        base = ref_addr - 1024 if ref_addr >= 1024 else ref_addr
        blk = proc.ReadMemory(base, 2048, err)
        if not err.Success() or not blk or len(blk) < 32:
            return
        lib.ks_scan_block_candidates(blk, len(blk), 8)
        for o in range(0, len(blk) - 7, 8):
            ptr = struct.unpack_from("<Q", blk, o)[0] & 0x0000FFFFFFFFFFFF
            if ptr and in_region(ptr, 512):
                val = proc.ReadMemory(ptr, 512, err)
                if err.Success() and val and len(val) >= 32:
                    lib.ks_scan_block_candidates(val, len(val), 8)

    for addr, _ in salts:
        inspect_ref(addr)

    # Pass 2: find pointers to salt buffers (SQLCipher cipher contexts)
    if salts and any(not lib.ks_is_found(i) for i in idx_to_rel):
        u_salts = sorted(set(a for a, _ in salts))
        ns = len(u_salts)
        c_salts = (ctypes.c_uint64 * ns)(*u_salts)
        max_r = 2048
        r_buf = (ctypes.c_uint64 * max_r)()
        ref_addrs: set[int] = set()
        for base, sz in regions:
            off = 0
            while off < sz:
                n = min(CHUNK, sz - off)
                data = proc.ReadMemory(base + off, n, err)
                if err.Success() and data:
                    rcnt = lib.ks_find_ptr_refs(data, len(data), base + off, c_salts, ns, r_buf, max_r)
                    for j in range(rcnt):
                        ref_addrs.add(int(r_buf[j]))
                off += CHUNK
        print(f"Pass 2 pointer refs: {len(ref_addrs)}")
        for ra in sorted(ref_addrs):
            inspect_ref(ra)

    # Extract & independently HMAC-SHA512 verify every newly recovered key (never printed!)
    kbuf = ctypes.create_string_buffer(32)
    newly_verified: list[str] = []
    for idx, rel in sorted(idx_to_rel.items()):
        if lib.ks_is_found(idx) and lib.ks_get_key(idx, kbuf):
            kb = kbuf.raw[:32]
            if verify_hmac(os.path.join(db_root, rel), kb):
                merged[rel] = {"enc_key": kb.hex()}
                newly_verified.append(rel)

    print(f"Newly HMAC-verified keys ({len(newly_verified)}): {newly_verified}")

    out_dir = os.path.dirname(out_keys_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    tmp_out = out_keys_path + f".tmp.{os.getpid()}"
    with open(tmp_out, "w", encoding="utf-8") as f:
        json.dump(merged, f, ensure_ascii=False, indent=2)
    os.chmod(tmp_out, 0o600)
    os.replace(tmp_out, out_keys_path)

    required = ["contact/contact.db"] + sorted(
        f"message/{os.path.basename(p)}"
        for p in glob.glob(os.path.join(db_root, "message/message_*.db"))
        if re.fullmatch(r"message_\d+\.db", os.path.basename(p))
    )
    if os.path.isfile(os.path.join(db_root, "sns/sns.db")):
        required.append("sns/sns.db")

    missing_req = [r for r in required if r not in merged]
    print("--- Summary ---")
    for rel in all_rels:
        st = "VALID  " if rel in merged else "MISSING"
        tag = " (required)" if rel in required else ""
        sz = os.path.getsize(os.path.join(db_root, rel)) / 1048576.0
        print(f"  {st}: {rel:35s} ({sz:6.1f} MiB){tag}")

    if not missing_req:
        print("SUCCESS_ALL_REQUIRED_VERIFIED")
    else:
        print(f"STILL_MISSING_REQUIRED: {missing_req}")


def __lldb_init_module(debugger, _internal_dict):
    run_scan(debugger)
