/* Read-only SQLCipher 4 key recovery from an explicitly authorized local macOS process.
 *
 * Strategy:
 *   1. Read page 1 (salt, first ciphertext block, IV) of each target SQLCipher 4 DB.
 *   2. Pass 1: Scan readable process memory for exact 16-byte DB salt buffers.
 *   3. Inspect cipher-context neighborhoods around each salt hit AND (Pass 2) around
 *      pointers referencing those salt buffers.
 *   4. Test both raw 32-byte keys and ARM64 CommonCrypto expanded/reversed AES-256
 *      round keys (with/without inverse MixColumns and endianness swap) against page 1.
 *
 * Privacy/safety:
 *   - Strictly read-only against process memory and database files.
 *   - Never prints any hex key material to stdout/stderr.
 *   - Writes output JSON with mode 0600 (umask 077).
 *
 * Build (macOS):
 *   clang -O2 -Wall -Wextra -Werror -o find_wechat_database_keys find_wechat_database_keys.c
 *
 * Usage:
 *   sudo ./find_wechat_database_keys <pid> <db_storage_dir> <output_json> [rel_db ...]
 *
 * If no [rel_db ...] are supplied, automatically targets:
 *   contact/contact.db and all existing message/message_0.db .. message/message_31.db
 */
#include <CommonCrypto/CommonCryptor.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern kern_return_t task_read_for_pid(mach_port_name_t, pid_t, mach_port_name_t *);

#define CHUNK (2 * 1024 * 1024)
#define MAX_REGIONS 16000
#define MAX_SALTS 1024
#define MAX_TARGETS 64

typedef struct {
    uint64_t start;
    uint64_t size;
} region_t;

typedef struct {
    char rel[256];
    unsigned char salt[16];
    unsigned char cipher[16];
    unsigned char iv[16];
    unsigned char key[32];
    int found;
    int salt_hits;
} target_t;

typedef struct {
    uint64_t address;
    int target;
} salt_t;

static region_t regions[MAX_REGIONS];
static target_t targets[MAX_TARGETS];
static salt_t salts[MAX_SALTS];
static int ntargets = 0;
static int nregions = 0;
static int nsalts = 0;
static int refs = 0;
static mach_port_t task = MACH_PORT_NULL;
static unsigned char sbox[256];

static unsigned char gf_mul(unsigned char a, unsigned char b) {
    unsigned char out = 0;
    while (b) {
        if (b & 1) out ^= a;
        a = (unsigned char)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
        b >>= 1;
    }
    return out;
}

static unsigned char rotate_byte(unsigned char b, int n) {
    return (unsigned char)((b << n) | (b >> (8 - n)));
}

static void init_sbox(void) {
    for (int i = 0; i < 256; i++) {
        unsigned char inv = i ? 1 : 0;
        if (i) {
            for (int j = 0; j < 254; j++) inv = gf_mul(inv, (unsigned char)i);
        }
        sbox[i] = (unsigned char)(
            inv ^ rotate_byte(inv, 1) ^ rotate_byte(inv, 2) ^
            rotate_byte(inv, 3) ^ rotate_byte(inv, 4) ^ 0x63
        );
    }
}

static uint32_t sub_word(uint32_t w) {
    return ((uint32_t)sbox[w >> 24] << 24) |
           ((uint32_t)sbox[(w >> 16) & 255] << 16) |
           ((uint32_t)sbox[(w >> 8) & 255] << 8) |
           (uint32_t)sbox[w & 255];
}

static uint32_t transform(uint32_t value, int index) {
    if (index % 8 == 0) {
        unsigned char rcon = 1;
        for (int j = 1; j < index / 8; j++) rcon = gf_mul(rcon, 2);
        return sub_word((value << 8) | (value >> 24)) ^ ((uint32_t)rcon << 24);
    }
    return (index % 8 == 4) ? sub_word(value) : value;
}

static uint32_t load_be(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static void reverse_schedule(const unsigned char *last_two_rounds, unsigned char *key) {
    uint32_t words[60] = {0};
    for (int i = 0; i < 8; i++) words[52 + i] = load_be(last_two_rounds + 4 * i);
    for (int i = 59; i >= 8; i--) words[i - 8] = words[i] ^ transform(words[i - 1], i);
    for (int i = 0; i < 8; i++) store_be(key + 4 * i, words[i]);
}

static void mix_columns(const unsigned char *in, unsigned char *out) {
    for (int col = 0; col < 4; col++) {
        const unsigned char *p = in + col * 4;
        unsigned char *q = out + col * 4;
        q[0] = gf_mul(p[0], 2) ^ gf_mul(p[1], 3) ^ p[2] ^ p[3];
        q[1] = p[0] ^ gf_mul(p[1], 2) ^ gf_mul(p[2], 3) ^ p[3];
        q[2] = p[0] ^ p[1] ^ gf_mul(p[2], 2) ^ gf_mul(p[3], 3);
        q[3] = gf_mul(p[0], 3) ^ p[1] ^ p[2] ^ gf_mul(p[3], 2);
    }
}

static int verify_reverse_schedule_selftest(void) {
    unsigned char test_key[32];
    for (int i = 0; i < 32; i++) test_key[i] = (unsigned char)(i * 7 + 3);
    uint32_t expanded[60];
    unsigned char last_words[32], reversed[32];
    for (int i = 0; i < 8; i++) expanded[i] = load_be(test_key + 4 * i);
    for (int i = 8; i < 60; i++) expanded[i] = expanded[i - 8] ^ transform(expanded[i - 1], i);
    for (int i = 0; i < 8; i++) store_be(last_words + 4 * i, expanded[52 + i]);
    reverse_schedule(last_words, reversed);
    return memcmp(reversed, test_key, 32) == 0;
}

static int check_key(int t, const unsigned char *key) {
    unsigned char dec[16];
    size_t n = 0;
    CCCryptorStatus status = CCCrypt(
        kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode,
        key, 32, NULL,
        targets[t].cipher, 16,
        dec, 16, &n
    );
    if (status != kCCSuccess || n != 16) return 0;
    for (int i = 0; i < 16; i++) dec[i] ^= targets[t].iv[i];
    return dec[0] == 0x10 && dec[1] == 0x00 &&
           (dec[2] == 1 || dec[2] == 2) && (dec[3] == 1 || dec[3] == 2) &&
           dec[4] == 80 && dec[5] == 64 && dec[6] == 32 && dec[7] == 32;
}

static void direct_candidate(const unsigned char *key) {
    int zeros = 0;
    for (int i = 0; i < 32; i++) zeros += (key[i] == 0);
    if (zeros > 4) return;
    for (int t = 0; t < ntargets; t++) {
        if (targets[t].found) continue;
        if (check_key(t, key)) {
            memcpy(targets[t].key, key, 32);
            targets[t].found = 1;
            printf("Validated candidate for %s\n", targets[t].rel);
            fflush(stdout);
        }
    }
}

static void test_candidate(const unsigned char *input) {
    int zeros = 0;
    for (int i = 0; i < 32; i++) zeros += (input[i] == 0);
    if (zeros > 4) return;

    direct_candidate(input);
    for (int endian = 0; endian < 2; endian++) {
        unsigned char value[32], last[32], key[32];
        for (int i = 0; i < 32; i++) {
            value[i] = input[endian ? (i / 4 * 4 + 3 - i % 4) : i];
        }
        reverse_schedule(value, key);
        direct_candidate(key);

        /* ARM64 CommonCrypto / SQLCipher providers may store reversed AES-256 round
         * keys, with or without InvMixColumns applied to intermediate rounds. */
        memcpy(last, value + 16, 16);
        memcpy(last + 16, value, 16);
        reverse_schedule(last, key);
        direct_candidate(key);

        mix_columns(value + 16, last);
        memcpy(last + 16, value, 16);
        reverse_schedule(last, key);
        direct_candidate(key);

        memcpy(key, value + 16, 16);
        mix_columns(value, key + 16);
        direct_candidate(key);
    }
}

static int in_region(uint64_t p, size_t n) {
    for (int i = 0; i < nregions; i++) {
        if (p >= regions[i].start && p + n <= regions[i].start + regions[i].size) return 1;
    }
    return 0;
}

static int read_bytes(uint64_t p, void *out, size_t n) {
    mach_vm_size_t got = 0;
    return mach_vm_read_overwrite(task, p, n, (mach_vm_address_t)out, &got) == KERN_SUCCESS &&
           got == n;
}

static void inspect_reference(uint64_t reference) {
    unsigned char block[2048];
    uint64_t base = reference >= 1024 ? reference - 1024 : reference;
    if (!read_bytes(base, block, sizeof(block))) return;
    refs++;
    for (size_t i = 0; i + 32 <= sizeof(block); i += 8) {
        test_candidate(block + i);
    }
    for (size_t i = 0; i + 8 <= sizeof(block); i += 8) {
        uint64_t pointer;
        memcpy(&pointer, block + i, 8);
        pointer &= 0x0000ffffffffffffULL;
        if (!pointer || !in_region(pointer, 512)) continue;
        unsigned char value[512];
        if (!read_bytes(pointer, value, sizeof(value))) continue;
        for (size_t off = 0; off + 32 <= sizeof(value); off += 8) {
            test_candidate(value + off);
        }
    }
}

static void add_salt(uint64_t address, int t) {
    for (int i = 0; i < nsalts; i++) {
        if (salts[i].address == address && salts[i].target == t) return;
    }
    if (nsalts < MAX_SALTS) {
        salts[nsalts++] = (salt_t){address, t};
        targets[t].salt_hits++;
    }
}

static int load_target(const char *db_storage_dir, const char *rel) {
    if (ntargets >= MAX_TARGETS) return 0;
    char full_path[2048];
    int n = snprintf(full_path, sizeof(full_path), "%s/%s", db_storage_dir, rel);
    if (n <= 0 || (size_t)n >= sizeof(full_path)) return 0;

    FILE *f = fopen(full_path, "rb");
    if (!f) return 0;
    unsigned char page[4096];
    size_t count = fread(page, 1, sizeof(page), f);
    fclose(f);
    if (count != sizeof(page)) return 0;

    target_t *dst = &targets[ntargets++];
    memset(dst, 0, sizeof(*dst));
    snprintf(dst->rel, sizeof(dst->rel), "%s", rel);
    memcpy(dst->salt, page, 16);
    memcpy(dst->cipher, page + 16, 16);
    memcpy(dst->iv, page + 4016, 16);
    return 1;
}

static void scan(int pass) {
    unsigned char *buffer = malloc(CHUNK + 128);
    if (!buffer) return;
    for (int r = 0; r < nregions; r++) {
        for (uint64_t offset = 0; offset < regions[r].size; offset += CHUNK) {
            size_t n = (size_t)(regions[r].size - offset);
            if (n > CHUNK + 128) n = CHUNK + 128;
            uint64_t address = regions[r].start + offset;
            if (!read_bytes(address, buffer, n)) continue;

            if (pass == 1) {
                for (int t = 0; t < ntargets; t++) {
                    unsigned char *at = buffer;
                    while (at + 16 <= buffer + n) {
                        at = memchr(at, targets[t].salt[0], (size_t)(buffer + n - at - 15));
                        if (!at) break;
                        if (memcmp(at, targets[t].salt, 16) == 0) {
                            add_salt(address + (uint64_t)(at - buffer), t);
                        }
                        at++;
                    }
                }
            } else {
                for (size_t off = 0; off + 8 <= n && off < CHUNK; off += 8) {
                    uint64_t value;
                    memcpy(&value, buffer + off, 8);
                    value &= 0x0000ffffffffffffULL;
                    if (value < 4096) continue;
                    for (int s = 0; s < nsalts; s++) {
                        if (value >= salts[s].address - 128 && value <= salts[s].address + 16) {
                            inspect_reference(address + off);
                            break;
                        }
                    }
                }
            }
        }
    }
    free(buffer);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(
            stderr,
            "Usage: %s <pid> <db_storage_dir> <output_json> [rel_db ...]\n"
            "Example: sudo %s $(pgrep -x WeChat) \"<account>/db_storage\" ./recovered_keys.json\n",
            argv[0], argv[0]
        );
        return 2;
    }

    umask(077);
    init_sbox();
    if (!verify_reverse_schedule_selftest()) {
        fprintf(stderr, "AES-256 reverse key schedule self-test failed\n");
        return 2;
    }

    const char *db_storage = argv[2];
    const char *out_path = argv[3];

    if (argc > 4) {
        for (int i = 4; i < argc; i++) {
            if (!load_target(db_storage, argv[i])) {
                fprintf(stderr, "Warning: could not read page 1 of %s\n", argv[i]);
            }
        }
    } else {
        load_target(db_storage, "contact/contact.db");
        for (int idx = 0; idx < 32; idx++) {
            char rel[64];
            snprintf(rel, sizeof(rel), "message/message_%d.db", idx);
            load_target(db_storage, rel);
        }
    }

    if (ntargets == 0) {
        fprintf(stderr, "No readable SQLCipher database targets found under %s\n", db_storage);
        return 2;
    }

    pid_t pid = (pid_t)atoi(argv[1]);
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) kr = task_read_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        fprintf(
            stderr,
            "Read-only process access denied (kr=%d). Ensure sudo and temporary get-task-allow signing.\n",
            kr
        );
        return 3;
    }

    mach_vm_address_t address = 0;
    uint64_t total = 0;
    while (nregions < MAX_REGIONS) {
        mach_vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object;
        kr = mach_vm_region(
            task, &address, &size, VM_REGION_BASIC_INFO_64,
            (vm_region_info_t)&info, &count, &object
        );
        if (kr != KERN_SUCCESS || !size) break;
        int writable = (info.protection & VM_PROT_WRITE) != 0;
        int small_readonly = !(info.protection & VM_PROT_EXECUTE) && size <= 16ULL * 1024 * 1024;
        if ((info.protection & VM_PROT_READ) && (writable || small_readonly)) {
            regions[nregions++] = (region_t){address, size};
            total += size;
        }
        address += size;
    }

    printf("Loaded %d target DB(s); scanning %d regions (%llu MB)\n",
           ntargets, nregions, (unsigned long long)(total / 1024 / 1024));
    fflush(stdout);

    scan(1);
    for (int t = 0; t < ntargets; t++) {
        printf("  %s: %d salt hit(s)\n", targets[t].rel, targets[t].salt_hits);
    }
    fflush(stdout);

    for (int i = 0; i < nsalts; i++) {
        inspect_reference(salts[i].address);
    }
    if (nsalts > 0) {
        scan(2);
    }

    FILE *out = fopen(out_path, "w");
    if (!out) {
        perror("fopen output_json");
        return 2;
    }
    fputs("{\n", out);
    int saved = 0;
    for (int t = 0; t < ntargets; t++) {
        if (!targets[t].found) continue;
        fprintf(out, "%s  \"%s\": {\"enc_key\": \"", saved ? ",\n" : "", targets[t].rel);
        for (int i = 0; i < 32; i++) fprintf(out, "%02x", targets[t].key[i]);
        fputs("\"}", out);
        saved++;
    }
    fputs("\n}\n", out);
    fclose(out);
    chmod(out_path, 0600);

    printf("Inspected contexts: %d; validated database keys: %d / %d\n", refs, saved, ntargets);
    return (saved == ntargets) ? 0 : 1;
}
