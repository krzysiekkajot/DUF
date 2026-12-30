/* Written from RFC 8439 (ChaCha20, Poly1305) and draft-irtf-cfrg-xchacha. */
#include "aead.h"

#include <string.h>

static uint32_t load32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t rotl(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static void quarter(uint32_t s[16], size_t a, size_t b, size_t c, size_t d)
{
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 7);
}

static void rounds(uint32_t s[16])
{
    for (int i = 0; i < 10; i++) {
        quarter(s, 0, 4, 8, 12);
        quarter(s, 1, 5, 9, 13);
        quarter(s, 2, 6, 10, 14);
        quarter(s, 3, 7, 11, 15);
        quarter(s, 0, 5, 10, 15);
        quarter(s, 1, 6, 11, 12);
        quarter(s, 2, 7, 8, 13);
        quarter(s, 3, 4, 9, 14);
    }
}

/* The last 16 bytes of input are counter and nonce, or all nonce. */
static void setup(uint32_t s[16], const uint8_t key[32], const uint8_t last[16])
{
    s[0] = 0x61707865u; s[1] = 0x3320646Eu;
    s[2] = 0x79622D32u; s[3] = 0x6B206574u;
    for (size_t i = 0; i < 8; i++)
        s[4 + i] = load32(key + 4 * i);
    for (size_t i = 0; i < 4; i++)
        s[12 + i] = load32(last + 4 * i);
}

static void hchacha20(uint8_t out[32], const uint8_t key[32],
                      const uint8_t nonce[16])
{
    uint32_t s[16];

    setup(s, key, nonce);
    rounds(s);
    for (size_t i = 0; i < 4; i++) {
        store32(out + 4 * i, s[i]);
        store32(out + 16 + 4 * i, s[12 + i]);
    }
}

static void chacha20_block(uint8_t out[64], const uint8_t key[32],
                           uint32_t counter, const uint8_t nonce[12])
{
    uint8_t last[16];
    uint32_t start[16], s[16];

    store32(last, counter);
    memcpy(last + 4, nonce, 12);
    setup(start, key, last);
    memcpy(s, start, sizeof s);
    rounds(s);
    for (size_t i = 0; i < 16; i++)
        store32(out + 4 * i, s[i] + start[i]);
}

/* Poly1305 with five 26-bit limbs. All input is padded to full blocks,
 * as the AEAD construction requires. */
struct poly {
    uint32_t r[5], h[5];
    uint8_t s[16];
};

#define LIMB 0x3FFFFFFu

static void to_limbs(uint32_t l[5], const uint8_t b[16])
{
    l[0] = load32(b) & LIMB;
    l[1] = (load32(b + 3) >> 2) & LIMB;
    l[2] = (load32(b + 6) >> 4) & LIMB;
    l[3] = (load32(b + 9) >> 6) & LIMB;
    l[4] = load32(b + 12) >> 8;
}

static void poly_init(struct poly *p, const uint8_t key[32])
{
    uint8_t r[16];

    memcpy(r, key, 16);
    r[3] &= 15; r[7] &= 15; r[11] &= 15; r[15] &= 15;
    r[4] &= 252; r[8] &= 252; r[12] &= 252;
    to_limbs(p->r, r);
    memset(p->h, 0, sizeof p->h);
    memcpy(p->s, key + 16, 16);
}

static void poly_block(struct poly *p, const uint8_t block[16])
{
    uint32_t m[5];
    uint64_t d[5], carry = 0;

    to_limbs(m, block);
    m[4] |= 1u << 24;
    for (size_t i = 0; i < 5; i++)
        p->h[i] += m[i];
    for (size_t i = 0; i < 5; i++) {
        d[i] = 0;
        for (size_t j = 0; j < 5; j++) { /* 2^130 = 5 (mod p) */
            uint64_t r = j <= i ? p->r[i - j] : 5u * p->r[5 + i - j];
            d[i] += (uint64_t)p->h[j] * r;
        }
    }
    for (size_t i = 0; i < 5; i++) {
        d[i] += carry;
        p->h[i] = (uint32_t)(d[i] & LIMB);
        carry = d[i] >> 26;
    }
    carry = p->h[0] + carry * 5;
    p->h[0] = (uint32_t)(carry & LIMB);
    p->h[1] += (uint32_t)(carry >> 26);
}

static void poly_update(struct poly *p, const uint8_t *in, size_t len)
{
    uint8_t block[16];

    while (len >= 16) {
        poly_block(p, in);
        in += 16;
        len -= 16;
    }
    if (len > 0) {
        memset(block, 0, sizeof block);
        memcpy(block, in, len);
        poly_block(p, block);
    }
}

static void poly_finish(struct poly *p, uint8_t tag[16])
{
    uint32_t g[5], w[4], carry = 0, use_g;
    uint64_t sum = 0;

    for (int pass = 0; pass < 2; pass++) { /* full carry */
        for (size_t i = 0; i < 5; i++) {
            p->h[i] += carry;
            carry = p->h[i] >> 26;
            p->h[i] &= LIMB;
        }
        carry *= 5;
    }
    p->h[0] += carry;

    /* g = h - (2^130 - 5); use it if it is not negative. */
    carry = 5;
    for (size_t i = 0; i < 5; i++) {
        g[i] = p->h[i] + carry;
        carry = g[i] >> 26;
        g[i] &= LIMB;
    }
    use_g = 0u - carry; /* all ones if h >= p */
    for (size_t i = 0; i < 5; i++)
        p->h[i] = (p->h[i] & ~use_g) | (g[i] & use_g);

    w[0] = p->h[0] | (p->h[1] << 26);
    w[1] = (p->h[1] >> 6) | (p->h[2] << 20);
    w[2] = (p->h[2] >> 12) | (p->h[3] << 14);
    w[3] = (p->h[3] >> 18) | (p->h[4] << 8);
    for (size_t i = 0; i < 4; i++) {
        sum += (uint64_t)w[i] + load32(p->s + 4 * i);
        store32(tag + 4 * i, (uint32_t)(sum & 0xFFFFFFFFu));
        sum >>= 32;
    }
}

void aead_seal(uint8_t *out, const uint8_t key[AEAD_KEY_LEN],
               const uint8_t nonce[AEAD_NONCE_LEN], const uint8_t *aad,
               size_t aad_len, const uint8_t *in, size_t len)
{
    uint8_t subkey[32], short_nonce[12] = {0}, block[64], lengths[16];
    struct poly p;
    uint32_t counter = 1;

    hchacha20(subkey, key, nonce);
    memcpy(short_nonce + 4, nonce + 16, 8);
    chacha20_block(block, subkey, 0, short_nonce);
    poly_init(&p, block);

    for (size_t at = 0; at < len; at += 64) {
        size_t n = len - at < 64 ? len - at : 64;
        chacha20_block(block, subkey, counter++, short_nonce);
        for (size_t i = 0; i < n; i++)
            out[at + i] = in[at + i] ^ block[i];
    }

    for (size_t i = 0; i < 8; i++) {
        lengths[i] = (uint8_t)((uint64_t)aad_len >> (8 * i));
        lengths[8 + i] = (uint8_t)((uint64_t)len >> (8 * i));
    }
    poly_update(&p, aad, aad_len);
    poly_update(&p, out, len);
    poly_update(&p, lengths, sizeof lengths);
    poly_finish(&p, out + len);
}
