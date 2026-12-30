/* Saved state (spec section 6). */
#ifndef DUF_STATE_H
#define DUF_STATE_H

#include "core.h"

#define STATE_HEADER_LEN 16
#define STATE_SERVER_LEN 16
#define STATE_ENTRY_LEN 20
#define STATE_SUM_LEN 16
#define STATE_BUF_SIZE \
    (STATE_HEADER_LEN + STATE_SERVER_LEN * MAX_SERVERS + \
     STATE_ENTRY_LEN * MAX_SESSIONS + STATE_SUM_LEN)

enum state_load { STATE_LOADED, STATE_MISSING, STATE_UNREADABLE, STATE_INVALID };

/* now_ms is the monotonic clock, wall_s is Unix time. */
size_t state_encode(const struct duf_core *c, uint8_t buf[STATE_BUF_SIZE],
                    int64_t now_ms, int64_t wall_s);

/* Replaces the sessions and home addresses in c. The servers must be added
 * first; saved servers that c does not have are skipped. On false, c is
 * unchanged. */
bool state_decode(struct duf_core *c, const uint8_t *buf, size_t len,
                  int64_t now_ms, int64_t wall_s);

/* Writes path + ".tmp", then renames it. On false, errno is set. */
bool state_save(const struct duf_core *c, const char *path, int64_t now_ms,
                int64_t wall_s);
enum state_load state_load(struct duf_core *c, const char *path,
                           int64_t now_ms, int64_t wall_s);

#endif
