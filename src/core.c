#include "core.h"

#include "aead.h"
#include "blake2s.h"

#include <string.h>

enum { MSG_START = 1, MSG_REPLY = 2, MSG_COOKIE = 3, MSG_DATA = 4 };
enum { LEN_START = 148, LEN_REPLY = 92, LEN_COOKIE = 64, LEN_DATA_MIN = 32 };
enum { MAC_LEN = 16, COOKIE_LEN = 16 };
enum { COOKIE_PERIOD_MS = 120000 }; /* WireGuard keeps a cookie 2 minutes */

bool duf_addr_equal(const struct duf_addr *a, const struct duf_addr *b)
{
    return memcmp(a->ip, b->ip, sizeof a->ip) == 0 &&
           memcmp(a->port, b->port, sizeof a->port) == 0;
}

bool duf_session_alive(const struct duf_core *c, const struct duf_session *s,
                       int64_t now_ms)
{
    return s->side != SIDE_NONE && now_ms - s->handshake_ms < c->ttl_ms;
}

const char *duf_result_name(enum duf_result r)
{
    switch (r) {
    case DUF_FORWARDED:       return "forwarded";
    case DUF_HEARTBEAT:       return "heartbeat";
    case DUF_CHALLENGE:       return "challenge";
    case DUF_DROP_MALFORMED:  return "malformed";
    case DUF_DROP_BAD_MAC:    return "bad-mac";
    case DUF_DROP_UNKNOWN_ID: return "unknown-id";
    case DUF_DROP_ID_IN_USE:  return "id-in-use";
    case DUF_DROP_NO_HOME:    return "no-home";
    case DUF_DROP_NO_CLIENTS: return "no-clients";
    case DUF_RESULT_COUNT:    break;
    }
    return "?";
}

/* WireGuard's labels are 8 characters long. */
static void derive_key(uint8_t out[32], const char *label,
                       const uint8_t key[DUF_KEY_LEN])
{
    uint8_t buf[8 + DUF_KEY_LEN];

    memcpy(buf, label, 8);
    memcpy(buf + 8, key, DUF_KEY_LEN);
    (void)blake2s(out, 32, NULL, 0, buf, sizeof buf);
}

void duf_core_init(struct duf_core *c, const uint8_t secret[DUF_SECRET_LEN],
                   int64_t ttl_ms)
{
    memset(c, 0, sizeof *c);
    memcpy(c->secret, secret, DUF_SECRET_LEN);
    c->ttl_ms = ttl_ms;
}

bool duf_core_add_server(struct duf_core *c,
                         const uint8_t server_key[DUF_KEY_LEN],
                         const uint8_t dummy_key[DUF_KEY_LEN])
{
    uint8_t both[2 * DUF_KEY_LEN];
    struct duf_server *s;

    if (c->server_count >= MAX_SERVERS)
        return false;
    s = &c->servers[c->server_count++];
    memset(s, 0, sizeof *s);
    derive_key(s->server_mac_key, "mac1----", server_key);
    derive_key(s->dummy_mac_key, "mac1----", dummy_key);
    derive_key(s->dummy_cookie_key, "cookie--", dummy_key);
    memcpy(both, server_key, DUF_KEY_LEN);
    memcpy(both + DUF_KEY_LEN, dummy_key, DUF_KEY_LEN);
    (void)blake2s(s->fingerprint, sizeof s->fingerprint, NULL, 0, both,
                  sizeof both);
    return true;
}

/* pkt must be a complete handshake start (LEN_START bytes). */
static bool start_is_for(const uint8_t *pkt, const uint8_t mac_key[32])
{
    const size_t mac_at = LEN_START - 2 * MAC_LEN;
    uint8_t mac[MAC_LEN];

    (void)blake2s(mac, sizeof mac, mac_key, 32, pkt, mac_at);
    return memcmp(mac, pkt + mac_at, sizeof mac) == 0;
}

static void put_u64(uint8_t p[8], uint64_t v)
{
    for (size_t i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/* The cookie an address must return to become this server's address. It
 * changes every period and can be recalculated, so nothing is stored for an
 * unproven address. */
static void make_cookie(const struct duf_core *c, const struct duf_server *s,
                        uint8_t cookie[COOKIE_LEN],
                        const struct duf_addr *addr, int64_t period)
{
    uint8_t in[1 + DUF_FINGERPRINT_LEN + 4 + 2 + 8];

    in[0] = 'c';
    memcpy(in + 1, s->fingerprint, DUF_FINGERPRINT_LEN);
    memcpy(in + 9, addr->ip, 4);
    memcpy(in + 13, addr->port, 2);
    put_u64(in + 15, (uint64_t)period);
    (void)blake2s(cookie, COOKIE_LEN, c->secret, DUF_SECRET_LEN, in, sizeof in);
}

/* True if the handshake start carries a mac2 made with our cookie, which
 * proves that the sender receives packets at this address. */
static bool address_proven(const struct duf_core *c,
                           const struct duf_server *s, const uint8_t *pkt,
                           const struct duf_addr *src, int64_t now_ms)
{
    const size_t mac_at = LEN_START - MAC_LEN;
    const int64_t period = now_ms / COOKIE_PERIOD_MS;
    bool proven = false;

    for (int64_t back = 0; back <= 1; back++) { /* this period or the last */
        uint8_t cookie[COOKIE_LEN], mac[MAC_LEN], diff = 0;

        make_cookie(c, s, cookie, src, period - back);
        (void)blake2s(mac, sizeof mac, cookie, sizeof cookie, pkt, mac_at);
        for (size_t i = 0; i < sizeof mac; i++)
            diff |= mac[i] ^ pkt[mac_at + i];
        proven |= diff == 0;
    }
    return proven;
}

/* Builds a WireGuard cookie reply for this handshake start. */
static void make_challenge(struct duf_core *c, const struct duf_server *s,
                           const uint8_t *pkt, const struct duf_addr *src,
                           int64_t now_ms)
{
    uint8_t cookie[COOKIE_LEN], in[1 + 8];
    uint8_t *reply = c->challenge, *nonce = reply + 8;

    memset(reply, 0, DUF_CHALLENGE_LEN);
    reply[0] = MSG_COOKIE;
    memcpy(reply + 4, pkt + 4, 4); /* to the ID the sender picked */

    /* Never repeats: the secret is new at every start. */
    in[0] = 'n';
    put_u64(in + 1, c->challenge_count++);
    (void)blake2s(nonce, AEAD_NONCE_LEN, c->secret, DUF_SECRET_LEN, in,
                  sizeof in);

    make_cookie(c, s, cookie, src, now_ms / COOKIE_PERIOD_MS);
    aead_seal(nonce + AEAD_NONCE_LEN, s->dummy_cookie_key, nonce,
              pkt + LEN_START - 2 * MAC_LEN, MAC_LEN, cookie, sizeof cookie);
}

static struct duf_session *find(struct duf_core *c, const uint8_t id[4],
                                int64_t now_ms)
{
    for (size_t i = 0; i < MAX_SESSIONS; i++) {
        struct duf_session *s = &c->sessions[i];
        if (memcmp(s->id, id, 4) == 0 && duf_session_alive(c, s, now_ms))
            return s;
    }
    return NULL;
}

/* Remembers who picked this ID. addr is NULL for home.
 * Returns false if the ID already belongs to someone else. */
static bool remember(struct duf_core *c, const uint8_t id[4], size_t server,
                     enum duf_side side, const struct duf_addr *addr,
                     int64_t now_ms)
{
    struct duf_session *slot = find(c, id, now_ms);

    if (slot != NULL)
        return slot->side == side && slot->server == server &&
               (addr == NULL || duf_addr_equal(&slot->addr, addr));

    /* A free or expired slot, otherwise the oldest handshake. */
    slot = &c->sessions[0];
    for (size_t i = 0; i < MAX_SESSIONS; i++) {
        struct duf_session *s = &c->sessions[i];
        if (!duf_session_alive(c, s, now_ms)) {
            slot = s;
            break;
        }
        if (s->handshake_ms < slot->handshake_ms)
            slot = s;
    }

    memset(slot, 0, sizeof *slot);
    memcpy(slot->id, id, 4);
    if (addr != NULL)
        slot->addr = *addr;
    slot->side = (uint8_t)side;
    slot->server = (uint8_t)server; /* below MAX_SERVERS, so at most 254 */
    slot->handshake_ms = now_ms;
    c->dirty = true;
    return true;
}

static enum duf_result send_to(struct duf_core *c, const struct duf_addr *addr)
{
    c->out[0] = *addr;
    c->out_count = 1;
    return DUF_FORWARDED;
}

static enum duf_result send_home(struct duf_core *c, size_t server)
{
    const struct duf_server *s = &c->servers[server];

    return s->home_known ? send_to(c, &s->home) : DUF_DROP_NO_HOME;
}

static enum duf_result send_all_clients(struct duf_core *c, size_t server,
                                        int64_t now_ms)
{
    for (size_t i = 0; i < MAX_SESSIONS; i++) {
        const struct duf_session *s = &c->sessions[i];
        bool seen = false;

        if (s->side != SIDE_CLIENT || s->server != server ||
            !duf_session_alive(c, s, now_ms))
            continue;
        for (size_t j = 0; j < c->out_count && !seen; j++)
            seen = duf_addr_equal(&c->out[j], &s->addr);
        if (!seen)
            c->out[c->out_count++] = s->addr; /* at most one per slot */
    }
    return c->out_count > 0 ? DUF_FORWARDED : DUF_DROP_NO_CLIENTS;
}

/* A proven address belongs to one server only. If another server had it, NAT
 * has reassigned it and the old entry is out of date. */
static void set_home(struct duf_core *c, size_t server,
                     const struct duf_addr *addr)
{
    for (size_t i = 0; i < c->server_count; i++)
        if (c->servers[i].home_known &&
            duf_addr_equal(&c->servers[i].home, addr))
            c->servers[i].home_known = false;
    c->servers[server].home = *addr;
    c->servers[server].home_known = true;
    c->home_changed = true;
    c->changed_server = server;
    c->dirty = true;
}

static enum duf_result handle_heartbeat(struct duf_core *c, size_t server,
                                        const uint8_t *pkt,
                                        const struct duf_addr *src,
                                        int64_t now_ms)
{
    const struct duf_server *s = &c->servers[server];

    if (s->home_known && duf_addr_equal(&s->home, src))
        return DUF_HEARTBEAT;
    /* It may be a recorded packet, so a new address must be proven. */
    if (!address_proven(c, s, pkt, src, now_ms)) {
        make_challenge(c, s, pkt, src, now_ms);
        return DUF_CHALLENGE;
    }
    set_home(c, server, src);
    return DUF_HEARTBEAT;
}

static enum duf_result handle_start(struct duf_core *c, const uint8_t *pkt,
                                    const struct duf_addr *src, int64_t now_ms)
{
    const uint8_t *sender = pkt + 4;

    for (size_t i = 0; i < c->server_count; i++) {
        if (start_is_for(pkt, c->servers[i].server_mac_key)) {
            if (!remember(c, sender, i, SIDE_CLIENT, src, now_ms))
                return DUF_DROP_ID_IN_USE;
            return send_home(c, i);
        }
        if (start_is_for(pkt, c->servers[i].dummy_mac_key))
            return handle_heartbeat(c, i, pkt, src, now_ms);
    }
    for (size_t i = 0; i < c->server_count; i++) {
        const struct duf_server *s = &c->servers[i];
        if (s->home_known && duf_addr_equal(&s->home, src)) {
            if (!remember(c, sender, i, SIDE_HOME, NULL, now_ms))
                return DUF_DROP_ID_IN_USE;
            return send_all_clients(c, i, now_ms);
        }
    }
    return DUF_DROP_BAD_MAC;
}

static enum duf_result handle_reply(struct duf_core *c, const uint8_t *pkt,
                                    const struct duf_addr *src, int64_t now_ms)
{
    const uint8_t *sender = pkt + 4;
    const struct duf_session *receiver = find(c, pkt + 8, now_ms);
    struct duf_addr dest;
    size_t server;

    if (receiver == NULL)
        return DUF_DROP_UNKNOWN_ID;
    server = receiver->server;

    if (receiver->side == SIDE_CLIENT) {
        dest = receiver->addr; /* remember() may reuse the receiver's slot */
        if (!remember(c, sender, server, SIDE_HOME, NULL, now_ms))
            return DUF_DROP_ID_IN_USE;
        return send_to(c, &dest);
    }
    if (!remember(c, sender, server, SIDE_CLIENT, src, now_ms))
        return DUF_DROP_ID_IN_USE;
    return send_home(c, server);
}

static enum duf_result handle_other(struct duf_core *c, const uint8_t *pkt,
                                    int64_t now_ms)
{
    const struct duf_session *receiver = find(c, pkt + 4, now_ms);

    if (receiver == NULL)
        return DUF_DROP_UNKNOWN_ID;
    if (receiver->side == SIDE_CLIENT)
        return send_to(c, &receiver->addr);
    return send_home(c, receiver->server);
}

enum duf_result duf_core_handle(struct duf_core *c, const uint8_t *pkt,
                                size_t len, const struct duf_addr *src,
                                int64_t now_ms)
{
    c->out_count = 0;
    c->home_changed = false;

    if (len < LEN_DATA_MIN || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0)
        return DUF_DROP_MALFORMED;
    if (src->port[0] == 0 && src->port[1] == 0) /* cannot be answered */
        return DUF_DROP_MALFORMED;

    switch (pkt[0]) {
    case MSG_START:
        return len == LEN_START ? handle_start(c, pkt, src, now_ms)
                                : DUF_DROP_MALFORMED;
    case MSG_REPLY:
        return len == LEN_REPLY ? handle_reply(c, pkt, src, now_ms)
                                : DUF_DROP_MALFORMED;
    case MSG_COOKIE:
        return len == LEN_COOKIE ? handle_other(c, pkt, now_ms)
                                 : DUF_DROP_MALFORMED;
    case MSG_DATA:
        return handle_other(c, pkt, now_ms);
    default:
        return DUF_DROP_MALFORMED;
    }
}
