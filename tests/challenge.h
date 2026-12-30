/* Answers a DUF challenge the way WireGuard does. */
#ifndef TEST_CHALLENGE_H
#define TEST_CHALLENGE_H

#include "aead.h"
#include "blake2s.h"
#include "core.h"

#include <string.h>

/* start is the 148-byte handshake that was challenged. Its mac2 is filled in.
 * Returns false if the challenge is not valid. */
static bool answer_challenge(uint8_t *start, const uint8_t *challenge,
                             const uint8_t dummy_key[32])
{
    uint8_t in[40], key[32], cookie[32], check[32];

    memcpy(in, "cookie--", 8);
    memcpy(in + 8, dummy_key, 32);
    (void)blake2s(key, 32, NULL, 0, in, sizeof in);
    /* Encrypting twice gives the plain text; then compare the tag. */
    aead_seal(cookie, key, challenge + 8, start + 116, 16, challenge + 32, 16);
    aead_seal(check, key, challenge + 8, start + 116, 16, cookie, 16);
    if (challenge[0] != 3 || memcmp(challenge + 4, start + 4, 4) != 0 ||
        memcmp(check, challenge + 32, 32) != 0)
        return false;
    (void)blake2s(start + 132, 16, cookie, 16, start, 132);
    return true;
}

#endif
