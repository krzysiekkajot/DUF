/* BLAKE2s (RFC 7693), one-shot, optional key, no memory allocation. */
#ifndef DUF_BLAKE2S_H
#define DUF_BLAKE2S_H

#include <stddef.h>
#include <stdint.h>

#define BLAKE2S_BLOCK 64
#define BLAKE2S_MAX_OUT 32
#define BLAKE2S_MAX_KEY 32

/* outlen must be 1-32 and keylen 0-32. Returns 0, or -1 for a bad length. */
int blake2s(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
            const uint8_t *in, size_t inlen);

#endif
