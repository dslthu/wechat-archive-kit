/* In-process C helper library called from lldb's embedded Python via ctypes.
 *
 * Performs fast raw x'<key><salt>' scanning, exact 16-byte salt search, pointer
 * reference scanning, and ARM64 CommonCrypto / SQLCipher AES-256 round-key
 * reversal without requiring sudo or dumping process memory to disk.
 * Never prints any key material.
 *
 * Build (macOS):
 *   clang -shared -O2 -Wall -Wextra -Werror \
 *     -o key_recovery/keyscan_core.dylib key_recovery/keyscan_core.c
 */
#include <CommonCrypto/CommonCryptor.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TARGETS 128

typedef struct {
    unsigned char salt[16];
    unsigned char cipher[16];
    unsigned char iv[16];
    unsigned char key[32];
    int present;
    int found;
} target_t;

static target_t g_targets[MAX_TARGETS];
static int g_ntargets = 0;
static unsigned char g_sbox[256];
static int g_sbox_init = 0;

static unsigned char gf_mul(unsigned char a, unsigned char b) {
    unsigned char out = 0;
    while (b) {
        if (b & 1) out ^= a;
        a = (unsigned char)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
        b >>= 1;
    }
    return out;
}

static unsigned char rotb(unsigned char b, int n) {
    return (unsigned char)((b << n) | (b >> (8 - n)));
}

static void init_sbox(void) {
    if (g_sbox_init) return;
    for (int i = 0; i < 256; i++) {
        unsigned char inv = i ? 1 : 0;
        if (i) {
            for (int j = 0; j < 254; j++) inv = gf_mul(inv, (unsigned char)i);
        }
        g_sbox[i] = (unsigned char)(inv ^ rotb(inv, 1) ^ rotb(inv, 2) ^ rotb(inv, 3) ^ rotb(inv, 4) ^ 0x63);
    }
    g_sbox_init = 1;
}

static uint32_t sub_word(uint32_t w) {
    return ((uint32_t)g_sbox[w >> 24] << 24) |
           ((uint32_t)g_sbox[(w >> 16) & 255] << 16) |
           ((uint32_t)g_sbox[(w >> 8) & 255] << 8) |
           g_sbox[w & 255];
}

static uint32_t xform(uint32_t v, int idx) {
    if (idx % 8 == 0) {
        unsigned char rc = 1;
        for (int j = 1; j < idx / 8; j++) rc = gf_mul(rc, 2);
        return sub_word((v << 8) | (v >> 24)) ^ ((uint32_t)rc << 24);
    }
    return idx % 8 == 4 ? sub_word(v) : v;
}

static uint32_t lbe(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void sbe(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static void rev_sched(const unsigned char *last, unsigned char *key) {
    uint32_t w[60] = {0};
    for (int i = 0; i < 8; i++) w[52 + i] = lbe(last + 4 * i);
    for (int i = 59; i >= 8; i--) w[i - 8] = w[i] ^ xform(w[i - 1], i);
    for (int i = 0; i < 8; i++) sbe(key + 4 * i, w[i]);
}

static void mix_cols(const unsigned char *in, unsigned char *out) {
    for (int c = 0; c < 4; c++) {
        const unsigned char *p = in + c * 4;
        unsigned char *q = out + c * 4;
        q[0] = (unsigned char)(gf_mul(p[0], 2) ^ gf_mul(p[1], 3) ^ p[2] ^ p[3]);
        q[1] = (unsigned char)(p[0] ^ gf_mul(p[1], 2) ^ gf_mul(p[2], 3) ^ p[3]);
        q[2] = (unsigned char)(p[0] ^ p[1] ^ gf_mul(p[2], 2) ^ gf_mul(p[3], 3));
        q[3] = (unsigned char)(gf_mul(p[0], 3) ^ p[1] ^ p[2] ^ gf_mul(p[3], 2));
    }
}

void ks_reset(void) {
    init_sbox();
    memset(g_targets, 0, sizeof(g_targets));
    g_ntargets = 0;
}

int ks_add_target(const unsigned char *salt, const unsigned char *cipher, const unsigned char *iv) {
    if (g_ntargets >= MAX_TARGETS) return -1;
    int idx = g_ntargets++;
    memcpy(g_targets[idx].salt, salt, 16);
    memcpy(g_targets[idx].cipher, cipher, 16);
    memcpy(g_targets[idx].iv, iv, 16);
    g_targets[idx].present = 1;
    g_targets[idx].found = 0;
    return idx;
}

static int check_key_idx(int t, const unsigned char *key) {
    unsigned char dec[16];
    size_t n = 0;
    if (CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 32, NULL,
                g_targets[t].cipher, 16, dec, 16, &n) != kCCSuccess || n != 16) {
        return 0;
    }
    for (int i = 0; i < 16; i++) dec[i] ^= g_targets[t].iv[i];
    return dec[0] == 0x10 && dec[1] == 0 &&
           (dec[2] == 1 || dec[2] == 2) && (dec[3] == 1 || dec[3] == 2) &&
           dec[4] == 80 && dec[5] == 64 && dec[6] == 32 && dec[7] == 32;
}

static int try_direct(const unsigned char *key) {
    int zeros = 0;
    for (int i = 0; i < 32; i++) zeros += (key[i] == 0);
    if (zeros > 4) return 0;
    int newly = 0;
    for (int t = 0; t < g_ntargets; t++) {
        if (!g_targets[t].present || g_targets[t].found) continue;
        if (check_key_idx(t, key)) {
            memcpy(g_targets[t].key, key, 32);
            g_targets[t].found = 1;
            newly++;
        }
    }
    return newly;
}

int ks_test_candidate32(const unsigned char *input) {
    int zeros = 0;
    for (int i = 0; i < 32; i++) zeros += (input[i] == 0);
    if (zeros > 4) return 0;
    int newly = try_direct(input);
    for (int endian = 0; endian < 2; endian++) {
        unsigned char value[32], last[32], key[32];
        for (int i = 0; i < 32; i++) value[i] = input[endian ? (i / 4 * 4 + 3 - i % 4) : i];
        rev_sched(value, key);
        newly += try_direct(key);
        memcpy(last, value + 16, 16);
        memcpy(last + 16, value, 16);
        rev_sched(last, key);
        newly += try_direct(key);
        mix_cols(value + 16, last);
        memcpy(last + 16, value, 16);
        rev_sched(last, key);
        newly += try_direct(key);
        memcpy(key, value + 16, 16);
        mix_cols(value, key + 16);
        newly += try_direct(key);
    }
    return newly;
}

int ks_scan_block_candidates(const unsigned char *buf, size_t len, size_t stride) {
    int newly = 0;
    if (stride == 0) stride = 8;
    for (size_t i = 0; i + 32 <= len; i += stride) {
        newly += ks_test_candidate32(buf + i);
    }
    return newly;
}

int ks_find_salts(const unsigned char *buf, size_t len, uint64_t base_addr,
                  uint64_t *out_addrs, int *out_targets, int max_out) {
    int count = 0;
    for (int t = 0; t < g_ntargets; t++) {
        if (!g_targets[t].present || g_targets[t].found) continue;
        const unsigned char *at = buf;
        while (at + 16 <= buf + len) {
            at = memchr(at, g_targets[t].salt[0], (size_t)(buf + len - at - 15));
            if (!at) break;
            if (!memcmp(at, g_targets[t].salt, 16)) {
                if (count < max_out) {
                    out_addrs[count] = base_addr + (uint64_t)(at - buf);
                    out_targets[count] = t;
                    count++;
                }
            }
            at++;
        }
    }
    return count;
}

int ks_find_ptr_refs(const unsigned char *buf, size_t len, uint64_t base_addr,
                     const uint64_t *salts, int nsalts,
                     uint64_t *out_refs, int max_out) {
    int count = 0;
    for (size_t off = 0; off + 8 <= len; off += 8) {
        uint64_t v;
        memcpy(&v, buf + off, 8);
        v &= 0x0000ffffffffffffULL;
        if (v < 4096) continue;
        for (int s = 0; s < nsalts; s++) {
            if (v >= salts[s] - 128 && v <= salts[s] + 16) {
                if (count < max_out) out_refs[count++] = base_addr + off;
                break;
            }
        }
    }
    return count;
}

static int hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Scan for raw x'<64 hex key><32 hex salt>' patterns */
int ks_scan_raw_hex(const unsigned char *buf, size_t len) {
    int newly = 0;
    const unsigned char *at = buf;
    while (at + 99 <= buf + len) {
        at = memchr(at, 'x', (size_t)(buf + len - at - 98));
        if (!at) break;
        if (at[1] == '\'' && at[98] == '\'') {
            int ok = 1;
            unsigned char bytes[48];
            for (int i = 0; i < 48; i++) {
                int hi = hexval(at[2 + i * 2]);
                int lo = hexval(at[3 + i * 2]);
                if (hi < 0 || lo < 0) {
                    ok = 0;
                    break;
                }
                bytes[i] = (unsigned char)((hi << 4) | lo);
            }
            if (ok) {
                for (int t = 0; t < g_ntargets; t++) {
                    if (!g_targets[t].present || g_targets[t].found) continue;
                    if (!memcmp(bytes + 32, g_targets[t].salt, 16) && check_key_idx(t, bytes)) {
                        memcpy(g_targets[t].key, bytes, 32);
                        g_targets[t].found = 1;
                        newly++;
                    }
                }
            }
        }
        at++;
    }
    return newly;
}

int ks_is_found(int idx) {
    return (idx >= 0 && idx < g_ntargets) ? g_targets[idx].found : 0;
}

int ks_get_key(int idx, unsigned char *out32) {
    if (idx < 0 || idx >= g_ntargets || !g_targets[idx].found) return 0;
    memcpy(out32, g_targets[idx].key, 32);
    return 1;
}
