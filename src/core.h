/* Session table and packet handling (spec sections 3-5).
 * No sockets, files or clock calls, so it can be tested on its own. */
#ifndef DUF_CORE_H
#define DUF_CORE_H

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef MAX_SESSIONS
#define MAX_SESSIONS 1024
#endif
_Static_assert(MAX_SESSIONS >= 16 && MAX_SESSIONS <= 65535,
               "MAX_SESSIONS must be 16-65535");

#ifndef MAX_SERVERS
#define MAX_SERVERS 8
#endif
_Static_assert(MAX_SERVERS >= 1 && MAX_SERVERS <= 255,
               "MAX_SERVERS must be 1-255");

#define DUF_KEY_LEN 32
#define DUF_FINGERPRINT_LEN 8
#define DUF_SECRET_LEN 32
#define DUF_CHALLENGE_LEN 64

/* IPv4 address and port, both in network byte order. */
struct duf_addr {
    uint8_t ip[4];
    uint8_t port[2];
};

enum duf_side { SIDE_NONE = 0, SIDE_CLIENT = 1, SIDE_HOME = 2 };

struct duf_session {
    uint8_t id[4];
    struct duf_addr addr; /* all zero for SIDE_HOME */
    uint8_t side;         /* enum duf_side; SIDE_NONE = free slot */
    uint8_t server;       /* index in duf_core.servers */
    int64_t handshake_ms; /* monotonic clock */
};

/* One WireGuard server behind NAT. */
struct duf_server {
    uint8_t server_mac_key[32];
    uint8_t dummy_mac_key[32];
    uint8_t dummy_cookie_key[32];
    uint8_t fingerprint[DUF_FINGERPRINT_LEN]; /* of both public keys */
    struct duf_addr home;
    bool home_known;
};

enum duf_result {
    DUF_FORWARDED = 0,
    DUF_HEARTBEAT,       /* dummy handshake from home */
    DUF_CHALLENGE,       /* dummy handshake from a new, unproven address */
    DUF_DROP_MALFORMED,  /* wrong type, length or reserved bytes */
    DUF_DROP_BAD_MAC,    /* handshake start for no known server */
    DUF_DROP_UNKNOWN_ID, /* receiver ID not in the table */
    DUF_DROP_ID_IN_USE,  /* sender ID already belongs to someone else */
    DUF_DROP_NO_HOME,    /* the server's address not known yet */
    DUF_DROP_NO_CLIENTS, /* server's handshake, but no known clients */
    DUF_RESULT_COUNT
};

struct duf_core {
    uint8_t secret[DUF_SECRET_LEN]; /* random, new at every start */
    uint64_t challenge_count;
    int64_t ttl_ms;

    struct duf_server servers[MAX_SERVERS];
    size_t server_count;
    struct duf_session sessions[MAX_SESSIONS];

    bool dirty;        /* state changed since the last save */
    bool home_changed; /* set by the last packet, for logging */
    size_t changed_server;

    /* Destinations for the last packet. */
    struct duf_addr out[MAX_SESSIONS];
    size_t out_count;

    /* On DUF_CHALLENGE: the cookie reply to send to the packet's source. */
    uint8_t challenge[DUF_CHALLENGE_LEN];
};

void duf_core_init(struct duf_core *c, const uint8_t secret[DUF_SECRET_LEN],
                   int64_t ttl_ms);

/* Returns false if there are already MAX_SERVERS. All keys must differ. */
bool duf_core_add_server(struct duf_core *c,
                         const uint8_t server_key[DUF_KEY_LEN],
                         const uint8_t dummy_key[DUF_KEY_LEN]);

/* Handles one packet. On DUF_FORWARDED, send it unchanged to c->out[]. */
enum duf_result duf_core_handle(struct duf_core *c, const uint8_t *pkt,
                                size_t len, const struct duf_addr *src,
                                int64_t now_ms);

bool duf_addr_equal(const struct duf_addr *a, const struct duf_addr *b);
bool duf_session_alive(const struct duf_core *c, const struct duf_session *s,
                       int64_t now_ms);
const char *duf_result_name(enum duf_result r);

#endif
