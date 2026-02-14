// aesxts_bench.c
// Benchmark AES-256-XTS, 16KiB blocks, OpenSSL EVP or wolfSSL wolfCrypt.
//
// Build (OpenSSL):
//   cc -O3 -march=native -fno-lto -DUSE_OPENSSL aesxts_bench.c -o bench_openssl \
//      $(pkg-config --cflags --libs openssl)
//
// Build (wolfSSL):
//   cc -O3 -march=native -fno-lto -DUSE_WOLFSSL aesxts_bench.c -o bench_wolfssl \
//      $(pkg-config --cflags --libs wolfssl)
//
// Run:
//   ./bench_openssl 200000
//   ./bench_wolfssl 200000
//
// Arg: iterations (number of 16KiB blocks to encrypt)

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(USE_OPENSSL)
  #include <openssl/evp.h>
  #include <openssl/crypto.h>
#elif defined(USE_WOLFSSL)
  #include <wolfssl/options.h>
  #include <wolfssl/wolfcrypt/aes.h>
  #include <wolfssl/wolfcrypt/wc_port.h>
  #include <wolfssl/wolfcrypt/error-crypt.h>
  #include <wolfssl/wolfcrypt/logging.h>
  #include <wolfssl/wolfcrypt/cryptocb.h>
  #include <wolfssl/wolfcrypt/types.h>
  #include <wolfssl/wolfcrypt/random.h>
#else
  #error "Define exactly one of USE_OPENSSL or USE_WOLFSSL"
#endif

#ifndef BLOCK_SIZE
  #define BLOCK_SIZE (16u * 1024u) // 16KiB
#endif

// ---- tiny PRNG (fast, deterministic, no syscalls) ----
static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void fill_pseudorand(uint8_t* p, size_t n, uint64_t seed) {
    uint64_t x = seed;
    for (size_t i = 0; i < n; i += 8) {
        uint64_t v = splitmix64(&x);
        size_t rem = n - i;
        if (rem >= 8) {
            memcpy(p + i, &v, 8);
        } else {
            memcpy(p + i, &v, rem);
        }
    }
}

// Serialize 64-bit "sector" into a 16-byte tweak (little-endian like typical disk XTS usage).
static inline void make_tweak16(uint8_t tweak[16], uint64_t sector) {
    memset(tweak, 0, 16);
    // little-endian 64-bit in first 8 bytes
    for (int i = 0; i < 8; i++) tweak[i] = (uint8_t)((sector >> (8*i)) & 0xFFu);
}

// Prevent the compiler from proving that memory is unused.
static inline void clobber_memory(const void* p, size_t n) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p), "m"(*(const char(*)[1])p) : "memory");
#else
    (void)p; (void)n;
#endif
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void* xaligned_alloc(size_t alignment, size_t size) {
#if defined(_ISOC11_SOURCE)
    return aligned_alloc(alignment, (size + alignment - 1) / alignment * alignment);
#elif defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200112L
    void* p = NULL;
    if (posix_memalign(&p, alignment, size) != 0) return NULL;
    return p;
#else
    // fallback: over-allocate
    void* raw = malloc(size + alignment);
    if (!raw) return NULL;
    uintptr_t r = (uintptr_t)raw;
    uintptr_t a = (r + alignment - 1) & ~(uintptr_t)(alignment - 1);
    ((void**)a)[-1] = raw;
    return (void*)a;
#endif
}

static void xaligned_free(void* p) {
#if defined(_ISOC11_SOURCE) || (defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200112L)
    free(p);
#else
    if (p) free(((void**)p)[-1]);
#endif
}

// Simple sink: forces a data dependency on produced ciphertext.
static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

int main(int argc, char** argv) {
    uint64_t iters = 200000; // default
    if (argc >= 2) {
        iters = strtoull(argv[1], NULL, 10);
        if (iters == 0) {
            fprintf(stderr, "Usage: %s <iterations>\n", argv[0]);
            return 2;
        }
    }

    const size_t len = (size_t)BLOCK_SIZE;
    // 64-byte alignment is generally enough for SIMD-friendly loads.
    uint8_t* in  = (uint8_t*)xaligned_alloc(64, len);
    uint8_t* out = (uint8_t*)xaligned_alloc(64, len);
    if (!in || !out) {
        fprintf(stderr, "alloc failed\n");
        return 2;
    }

    // Seed: monotonic-ish + address noise (no syscalls beyond clock_gettime already used).
    uint64_t seed = (uint64_t)time(NULL) ^ (uintptr_t)&seed ^ 0xA5A5A5A5A5A5A5A5ULL;

    fill_pseudorand(in, len, seed);
    memset(out, 0, len);

    // 512-bit XTS key = 2 * 256-bit keys
    uint8_t key[64];
    fill_pseudorand(key, sizeof(key), seed ^ 0x0123456789ABCDEFULL);

    // "disk-like" base sector; tweak changes per block
    uint64_t sector0 = splitmix64(&seed);

    // Warm-up (no timing) — tiny to avoid skew, but primes code paths/caches a bit.
    // Not mandatory; keep very small.
    {
        uint8_t tweak[16];
        make_tweak16(tweak, sector0);
#if defined(USE_OPENSSL)
        OPENSSL_init_crypto(0, NULL);
        EVP_CIPHER_CTX* warm = EVP_CIPHER_CTX_new();
        if (!warm) { fprintf(stderr, "EVP_CIPHER_CTX_new failed\n"); return 2; }
        if (EVP_EncryptInit_ex(warm, EVP_aes_256_xts(), NULL, key, tweak) != 1) {
            fprintf(stderr, "EVP_EncryptInit_ex failed\n");
            return 2;
        }
        int outl = 0;
        if (EVP_EncryptUpdate(warm, out, &outl, in, (int)len) != 1) {
            fprintf(stderr, "EVP_EncryptUpdate failed\n");
            return 2;
        }
        int finl = 0;
        if (EVP_EncryptFinal_ex(warm, out + outl, &finl) != 1) {
            fprintf(stderr, "EVP_EncryptFinal_ex failed\n");
            return 2;
        }
        EVP_CIPHER_CTX_free(warm);
#elif defined(USE_WOLFSSL)
        if (wolfCrypt_Init() != 0) {
            fprintf(stderr, "wolfCrypt_Init failed\n");
            return 2;
        }
        XtsAes warm;
        memset(&warm, 0, sizeof(warm));
        if (wc_AesXtsSetKey(&warm, key, (word32)sizeof(key), AES_ENCRYPTION, NULL, 0) != 0) {
            fprintf(stderr, "wc_AesXtsSetKey failed\n");
            return 2;
        }
        if (wc_AesXtsEncryptSector(&warm, out, in, (word32)len, (word64)sector0) != 0) {
            fprintf(stderr, "wc_AesXtsEncryptSector failed\n");
            return 2;
        }
        wc_AesXtsFree(&warm);
#endif
    }

    // ---- Init once (disk-like): expand key/context once, then loop encrypt only ----
#if defined(USE_OPENSSL)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { fprintf(stderr, "EVP_CIPHER_CTX_new failed\n"); return 2; }

    // We'll set key once, then re-set IV (tweak) per block with EVP_EncryptInit_ex(ctx, NULL,..., NULL, iv)
    uint8_t tweak0[16];
    make_tweak16(tweak0, sector0);
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_xts(), NULL, key, tweak0) != 1) {
        fprintf(stderr, "EVP_EncryptInit_ex failed\n");
        return 2;
    }
    // XTS doesn't use padding, but make sure.
    EVP_CIPHER_CTX_set_padding(ctx, 0);

#elif defined(USE_WOLFSSL)
    if (wolfCrypt_Init() != 0) {
        fprintf(stderr, "wolfCrypt_Init failed\n");
        return 2;
    }
    XtsAes xts;
    memset(&xts, 0, sizeof(xts));
    if (wc_AesXtsSetKey(&xts, key, (word32)sizeof(key), AES_ENCRYPTION, NULL, 0) != 0) {
        fprintf(stderr, "wc_AesXtsSetKey failed\n");
        return 2;
    }
#endif

    // Force that compiler can't assume in/out unused.
    clobber_memory(in, len);
    clobber_memory(out, len);

    volatile uint64_t sink = 0;

    const double t0 = now_sec();

    for (uint64_t i = 0; i < iters; i++) {
        const uint64_t sector = sector0 + i;

#if defined(USE_OPENSSL)
        uint8_t tweak[16];
        make_tweak16(tweak, sector);

        // Reset IV/tweak for this data unit, keep cipher+key the same.
        // (EVP_EncryptInit_ex with cipher=NULL,key=NULL just updates IV and keeps existing setup.)
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, tweak) != 1) {
            fprintf(stderr, "EVP_EncryptInit_ex(IV) failed at i=%llu\n", (unsigned long long)i);
            return 2;
        }

        int outl = 0;
        if (EVP_EncryptUpdate(ctx, out, &outl, in, (int)len) != 1) {
            fprintf(stderr, "EVP_EncryptUpdate failed at i=%llu\n", (unsigned long long)i);
            return 2;
        }
        int finl = 0;
        if (EVP_EncryptFinal_ex(ctx, out + outl, &finl) != 1) {
            fprintf(stderr, "EVP_EncryptFinal_ex failed at i=%llu\n", (unsigned long long)i);
            return 2;
        }

#elif defined(USE_WOLFSSL)
        // Sector-based tweak is exactly disk-like; wolfCrypt provides helper API. :contentReference[oaicite:5]{index=5}
        if (wc_AesXtsEncryptSector(&xts, out, in, (word32)len, (word64)sector) != 0) {
            fprintf(stderr, "wc_AesXtsEncryptSector failed at i=%llu\n", (unsigned long long)i);
            return 2;
        }
#endif

        // Consume a little of the output to keep a hard dependency and defeat DCE.
        // Read 8 bytes; mix; write to volatile sink.
        uint64_t v;
        memcpy(&v, out + (i & 0x3FFu), sizeof(v)); // tiny varying offset (<= 1023) to avoid constant-fold patterns
        sink ^= mix64(v + i);

        // Very small mutation of input each iter to avoid pathological "same input, same output" assumptions.
        // (Not required cryptographically, only for optimizer robustness.)
        in[(size_t)(i & (len - 1))] ^= (uint8_t)(sink & 0xFFu);
    }

    const double t1 = now_sec();
    const double dt = t1 - t0;

    const double total_bytes = (double)iters * (double)len;
    const double gib = total_bytes / (1024.0 * 1024.0 * 1024.0);
    const double gb  = total_bytes / 1e9;

#if defined(USE_OPENSSL)
    const char* libname = "OpenSSL EVP AES-256-XTS";
#elif defined(USE_WOLFSSL)
    const char* libname = "wolfSSL wolfCrypt AES-256-XTS";
#endif

    printf("%s\n", libname);
    printf("block: %u bytes, iterations: %llu\n", (unsigned)len, (unsigned long long)iters);
    printf("time: %.6f s\n", dt);
    printf("throughput: %.3f GiB/s (%.3f GB/s)\n", gib / dt, gb / dt);
    printf("sink: 0x%016llx\n", (unsigned long long)sink);

    // cleanup
#if defined(USE_OPENSSL)
    EVP_CIPHER_CTX_free(ctx);
#elif defined(USE_WOLFSSL)
    wc_AesXtsFree(&xts);
    wolfCrypt_Cleanup();
#endif

    xaligned_free(in);
    xaligned_free(out);
    return 0;
}
