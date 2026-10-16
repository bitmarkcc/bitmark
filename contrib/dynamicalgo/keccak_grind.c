// Native nonce grinder for the keccak dynamic algo (Bitmark). Finds a nonce with
//
//     Keccak256(anchor_hash || payout || nonce)  <=  target(nbits)
//
// which is exactly what keccak_algo.c's verify() tests, and it tests it by CALLING THAT
// verify() -- this file #includes keccak_algo.c rather than reimplementing the hash, the
// target decode or the comparison. A nonce this program accepts is therefore accepted by
// the on-chain module by construction, with no second implementation to keep in sync.
// If the algo's preimage layout ever changes, this grinder changes with it or stops
// compiling; it cannot silently disagree.
//
// Build:   make keccak_grind          (or: clang -O2 -Wno-unknown-attributes -o keccak_grind keccak_grind.c)
// Usage:   ./keccak_grind <anchor_hex> <payout_hex> <nbits_hex> [tries] [start]
//
//   anchor_hex  64 hex chars: the 32 bytes of AlgoSeedAnchor(prev, slot)'s block hash,
//               in the byte order the node passes to verify() (INTERNAL order, i.e. the
//               reverse of the getblockhash display hex -- mine_solution.py handles this)
//   payout_hex  the payout scriptPubKey, which is also solution chunk seq=0
//   nbits_hex   8 hex chars, the nBits of the block the solution will land in
//   tries       iterations before giving up (default 1<<32)
//   start       first nonce to try (default 0), for splitting work across processes
//
// On success prints "nonce <hex>" plus the hash count and exits 0; on exhaustion exits 1.
// The nonce is 8 bytes, little-endian, which keeps the preimage at 32 + |payout| + 8 and
// well inside keccak_algo.c's PREIMAGE_MAX.

#include "keccak_algo.c" // keccak256(), target_from_nbits(), verify()

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_PAYOUT 512
#define NONCE_LEN 8

static int unhex(const char *s, u8 *out, size_t cap, size_t *n_out)
{
    size_t n = strlen(s);
    if (n % 2 || n / 2 > cap) return 0;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (u8)v;
    }
    *n_out = n / 2;
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <anchor_hex:64> <payout_hex> <nbits_hex:8> [tries] [start]\n",
                argv[0]);
        return 2;
    }

    u8 anchor[32], payout[MAX_PAYOUT];
    size_t anchor_len = 0, payout_len = 0;
    if (!unhex(argv[1], anchor, sizeof(anchor), &anchor_len) || anchor_len != 32) {
        fprintf(stderr, "anchor must be 64 hex chars (32 bytes)\n");
        return 2;
    }
    if (!unhex(argv[2], payout, sizeof(payout), &payout_len) || payout_len == 0) {
        fprintf(stderr, "payout must be non-empty hex, at most %d bytes\n", MAX_PAYOUT);
        return 2;
    }
    u32 nbits = (u32)strtoul(argv[3], NULL, 16);
    u64 tries = (argc > 4) ? strtoull(argv[4], NULL, 0) : (u64)1 << 32;
    u64 nonce = (argc > 5) ? strtoull(argv[5], NULL, 0) : 0;

    // Report the expected work so an operator can tell a 0.3-second job from a hopeless
    // one before waiting on it. target/2^256 is the per-hash success probability; the
    // target's leading bytes are enough for a usable estimate.
    u8 target[32];
    target_from_nbits(nbits, target);
    // Horner from the LEAST significant byte up: p = sum target[i] / 256^(i+1). Running
    // this loop upward instead would weight target[31] as the leading byte and report
    // garbage.
    double p = 0.0;
    for (int i = 31; i >= 0; i--) p = (p + (double)target[i]) / 256.0;
    fprintf(stderr, "nbits %08x  payout %zu bytes  p(hash) ~ %.3e  expected ~%.3g hashes\n",
            nbits, payout_len, p, p > 0 ? 1.0 / p : 0.0);

    u8 ab[8];
    u8 nonce_buf[NONCE_LEN];
    const clock_t t0 = clock();
    for (u64 i = 0; i < tries; i++, nonce++) {
        for (int k = 0; k < NONCE_LEN; k++) nonce_buf[k] = (u8)(nonce >> (8 * k)); // LE
        if (verify(anchor, payout, (u32)payout_len, nbits, nonce_buf, NONCE_LEN, ab) == 0) {
            const double secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
            printf("nonce ");
            for (int k = 0; k < NONCE_LEN; k++) printf("%02x", nonce_buf[k]);
            printf("\n");
            // alpha/beta are reported so a caller can see what the module will tell the
            // node; with the reference algos they are 0.5/0.5 regardless (see put_ab).
            fprintf(stderr, "found after %llu hashes in %.2fs (%.3g H/s)  alpha=0x%02x%02x%02x%02x\n",
                    (unsigned long long)(i + 1), secs,
                    secs > 0 ? (double)(i + 1) / secs : 0.0,
                    ab[3], ab[2], ab[1], ab[0]);
            return 0;
        }
    }
    fprintf(stderr, "no nonce in %llu tries from %llu\n",
            (unsigned long long)tries, (unsigned long long)(nonce - tries));
    return 1;
}
