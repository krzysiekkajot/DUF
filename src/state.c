#include "state.h"

#include "blake2s.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STATE_VERSION 2
#define MAX_WALL_S INT64_C(253402300799) /* end of year 9999 */

static uint8_t file_buf[STATE_BUF_SIZE + 1]; /* +1 detects larger files */

static bool all_zero(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (p[i] != 0)
            return false;
    return true;
}

static void put_u16(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static size_t get_u16(const uint8_t *p)
{
    return (size_t)p[0] | ((size_t)p[1] << 8);
}

static void put_u64(uint8_t *p, uint64_t v)
{
    for (size_t i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_u64(const uint8_t *p)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

size_t state_encode(const struct duf_core *c, uint8_t buf[STATE_BUF_SIZE],
                    int64_t now_ms, int64_t wall_s)
{
    size_t count = 0, len;
    uint8_t *entries = buf + STATE_HEADER_LEN +
                       STATE_SERVER_LEN * c->server_count;

    memset(buf, 0, STATE_HEADER_LEN);
    for (size_t i = 0; i < c->server_count; i++) {
        const struct duf_server *s = &c->servers[i];
        uint8_t *r = buf + STATE_HEADER_LEN + STATE_SERVER_LEN * i;

        memset(r, 0, STATE_SERVER_LEN);
        memcpy(r, s->fingerprint, DUF_FINGERPRINT_LEN);
        if (s->home_known) {
            memcpy(r + 8, s->home.ip, 4);
            memcpy(r + 12, s->home.port, 2);
            r[14] = 1;
        }
    }
    for (size_t i = 0; i < MAX_SESSIONS; i++) {
        const struct duf_session *s = &c->sessions[i];
        uint8_t *e = entries + STATE_ENTRY_LEN * count;
        int64_t t;

        if (!duf_session_alive(c, s, now_ms))
            continue;
        t = wall_s - (now_ms - s->handshake_ms) / 1000;
        if (t < 0)
            t = 0;
        memcpy(e, s->id, 4);
        memcpy(e + 4, s->addr.ip, 4);
        memcpy(e + 8, s->addr.port, 2);
        e[10] = s->side;
        e[11] = s->server;
        put_u64(e + 12, (uint64_t)t);
        count++;
    }

    memcpy(buf, "DUFS", 4);
    put_u16(buf + 4, STATE_VERSION);
    put_u16(buf + 6, count);
    buf[8] = (uint8_t)c->server_count;

    len = (size_t)(entries - buf) + STATE_ENTRY_LEN * count;
    (void)blake2s(buf + len, STATE_SUM_LEN, NULL, 0, buf, len);
    return len + STATE_SUM_LEN;
}

static bool server_valid(const uint8_t *r)
{
    if (r[14] > 1 || r[15] != 0)
        return false;
    return r[14] == 1 ? !all_zero(r + 12, 2) : all_zero(r + 8, 6);
}

static bool entry_valid(const uint8_t *e, size_t servers)
{
    if (e[11] >= servers || get_u64(e + 12) > (uint64_t)MAX_WALL_S)
        return false;
    if (e[10] == SIDE_CLIENT)
        return !all_zero(e + 8, 2);
    return e[10] == SIDE_HOME && all_zero(e + 4, 6);
}

/* Checks the whole file, so that a bad one changes nothing. */
static bool file_valid(const uint8_t *buf, size_t len)
{
    uint8_t sum[STATE_SUM_LEN];
    size_t count, servers, body;
    const uint8_t *records = buf + STATE_HEADER_LEN, *entries;

    if (len < STATE_HEADER_LEN + STATE_SUM_LEN ||
        memcmp(buf, "DUFS", 4) != 0 || get_u16(buf + 4) != STATE_VERSION)
        return false;
    count = get_u16(buf + 6);
    servers = buf[8];
    body = STATE_HEADER_LEN + STATE_SERVER_LEN * servers +
           STATE_ENTRY_LEN * count;
    if (count > MAX_SESSIONS || servers > MAX_SERVERS ||
        !all_zero(buf + 9, 7) || len != body + STATE_SUM_LEN)
        return false;
    (void)blake2s(sum, sizeof sum, NULL, 0, buf, body);
    if (memcmp(sum, buf + body, sizeof sum) != 0)
        return false;

    for (size_t i = 0; i < servers; i++) {
        const uint8_t *r = records + STATE_SERVER_LEN * i;
        if (!server_valid(r))
            return false;
        for (size_t j = 0; j < i; j++) {
            const uint8_t *q = records + STATE_SERVER_LEN * j;
            if (memcmp(r, q, DUF_FINGERPRINT_LEN) == 0 ||
                (r[14] == 1 && memcmp(r + 8, q + 8, 6) == 0))
                return false;
        }
    }
    entries = records + STATE_SERVER_LEN * servers;
    for (size_t i = 0; i < count; i++) {
        if (!entry_valid(entries + STATE_ENTRY_LEN * i, servers))
            return false;
        for (size_t j = 0; j < i; j++)
            if (memcmp(entries + STATE_ENTRY_LEN * i,
                       entries + STATE_ENTRY_LEN * j, 4) == 0)
                return false;
    }
    return true;
}

bool state_decode(struct duf_core *c, const uint8_t *buf, size_t len,
                  int64_t now_ms, int64_t wall_s)
{
    const uint8_t *records = buf + STATE_HEADER_LEN, *entries;
    size_t map[MAX_SERVERS]; /* index in the file -> index in c */
    size_t used = 0;

    if (!file_valid(buf, len))
        return false;

    memset(c->sessions, 0, sizeof c->sessions);
    for (size_t k = 0; k < c->server_count; k++) {
        memset(&c->servers[k].home, 0, sizeof c->servers[k].home);
        c->servers[k].home_known = false;
    }
    for (size_t i = 0; i < buf[8]; i++) {
        const uint8_t *r = records + STATE_SERVER_LEN * i;

        map[i] = MAX_SERVERS; /* not configured any more */
        for (size_t k = 0; k < c->server_count; k++) {
            struct duf_server *s = &c->servers[k];
            if (memcmp(s->fingerprint, r, DUF_FINGERPRINT_LEN) != 0)
                continue;
            map[i] = k;
            s->home_known = r[14] == 1;
            memcpy(s->home.ip, r + 8, 4);
            memcpy(s->home.port, r + 12, 2);
            break;
        }
    }

    entries = records + STATE_SERVER_LEN * (size_t)buf[8];
    for (size_t i = 0; i < get_u16(buf + 6); i++) {
        const uint8_t *e = entries + STATE_ENTRY_LEN * i;
        int64_t age_s = wall_s - (int64_t)get_u64(e + 12);
        struct duf_session *s = &c->sessions[used];

        if (age_s < 0)
            age_s = 0;
        if (age_s >= c->ttl_ms / 1000 || map[e[11]] == MAX_SERVERS)
            continue;
        memcpy(s->id, e, 4);
        memcpy(s->addr.ip, e + 4, 4);
        memcpy(s->addr.port, e + 8, 2);
        s->side = e[10];
        s->server = (uint8_t)map[e[11]];
        s->handshake_ms = now_ms - age_s * 1000;
        used++;
    }
    return true;
}

static bool write_all(int fd, const uint8_t *p, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        p += n;
        len -= (size_t)n;
    }
    return true;
}

bool state_save(const struct duf_core *c, const char *path, int64_t now_ms,
                int64_t wall_s)
{
    static char tmp[512];
    size_t len = state_encode(c, file_buf, now_ms, wall_s);
    int n = snprintf(tmp, sizeof tmp, "%s.tmp", path);
    int fd, err;
    bool ok;

    if (n < 0 || (size_t)n >= sizeof tmp) {
        errno = ENAMETOOLONG;
        return false;
    }
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    ok = fchmod(fd, 0600) == 0 && write_all(fd, file_buf, len);
    err = errno;
    if (close(fd) != 0 && ok) {
        ok = false;
        err = errno;
    }
    if (ok && rename(tmp, path) == 0)
        return true;
    if (ok)
        err = errno;
    (void)unlink(tmp);
    errno = err;
    return false;
}

enum state_load state_load(struct duf_core *c, const char *path,
                           int64_t now_ms, int64_t wall_s)
{
    size_t len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);

    if (fd < 0)
        return errno == ENOENT ? STATE_MISSING : STATE_UNREADABLE;
    while (len < sizeof file_buf) {
        ssize_t n = read(fd, file_buf + len, sizeof file_buf - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            int err = errno;
            (void)close(fd);
            errno = err;
            return STATE_UNREADABLE;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    (void)close(fd);
    return state_decode(c, file_buf, len, now_ms, wall_s) ? STATE_LOADED
                                                          : STATE_INVALID;
}
