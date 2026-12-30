/* XChaCha20-Poly1305 encryption, needed for WireGuard cookie replies. */
#ifndef DUF_AEAD_H
#define DUF_AEAD_H

#include <stddef.h>
#include <stdint.h>

#define AEAD_KEY_LEN 32
#define AEAD_NONCE_LEN 24
#define AEAD_TAG_LEN 16

/* Writes len encrypted bytes and a 16-byte tag to out.
 * out must not overlap the inputs. */
void aead_seal(uint8_t *out, const uint8_t key[AEAD_KEY_LEN],
               const uint8_t nonce[AEAD_NONCE_LEN], const uint8_t *aad,
               size_t aad_len, const uint8_t *in, size_t len);

#endif
