/* Unit tests for the parts that need no network. */
#include "aead.h"
#include "blake2s.h"
#include "challenge.h"
#include "config.h"
#include "core.h"
#include "state.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x)                                                        \
    do {                                                                \
        if (!(x)) {                                                     \
            printf("%s:%d: failed: %s\n", __FILE__, __LINE__, #x);      \
            exit(1);                                                    \
        }                                                               \
    } while (0)

#define TTL 300000

static struct duf_core c, c2;
static uint8_t server_key[32], dummy_key[32], other_key[32];
static uint8_t server_key2[32], dummy_key2[32];
static uint8_t secret[32];
static uint8_t pkt[2000];
static uint8_t buf[STATE_BUF_SIZE];

static const struct duf_addr HOME = {{9, 9, 9, 9}, {0xF2, 0x30}};
static const struct duf_addr HOME2 = {{9, 9, 9, 10}, {0x11, 0x22}};
static const struct duf_addr PHONE = {{5, 5, 5, 5}, {0x9C, 0x41}};
static const struct duf_addr LAPTOP = {{5, 5, 5, 5}, {0x9C, 0x42}};
static const struct duf_addr STRANGER = {{6, 6, 6, 6}, {1, 1}};

static void set_id(size_t at, uint32_t id)
{
    pkt[at] = (uint8_t)(id >> 24);
    pkt[at + 1] = (uint8_t)(id >> 16);
    pkt[at + 2] = (uint8_t)(id >> 8);
    pkt[at + 3] = (uint8_t)id;
}

static void add_mac(size_t len, const uint8_t key[32])
{
    uint8_t in[40], k[32];

    memcpy(in, "mac1----", 8);
    memcpy(in + 8, key, 32);
    CHECK(blake2s(k, 32, NULL, 0, in, 40) == 0);
    CHECK(blake2s(pkt + len - 32, 16, k, 32, pkt, len - 32) == 0);
}

static enum duf_result start(uint32_t id, const uint8_t key[32],
                             const struct duf_addr *src, int64_t now)
{
    memset(pkt, 0, sizeof pkt);
    pkt[0] = 1;
    set_id(4, id);
    add_mac(148, key);
    return duf_core_handle(&c, pkt, 148, src, now);
}

/* A dummy handshake; proves its address if DUF asks for it. */
static enum duf_result heartbeat_of(const uint8_t dummy[32],
                                    const struct duf_addr *src, int64_t now)
{
    enum duf_result r = start(0xDD, dummy, src, now);

    if (r != DUF_CHALLENGE)
        return r;
    CHECK(c.out_count == 0 && !c.home_changed);
    CHECK(answer_challenge(pkt, c.challenge, dummy));
    return duf_core_handle(&c, pkt, 148, src, now);
}

static enum duf_result heartbeat(const struct duf_addr *src, int64_t now)
{
    return heartbeat_of(dummy_key, src, now);
}

static enum duf_result reply(uint32_t id, uint32_t to,
                             const struct duf_addr *src, int64_t now)
{
    memset(pkt, 0, sizeof pkt);
    pkt[0] = 2;
    set_id(4, id);
    set_id(8, to);
    return duf_core_handle(&c, pkt, 92, src, now);
}

static enum duf_result data(uint32_t to, const struct duf_addr *src,
                            int64_t now)
{
    memset(pkt, 0, sizeof pkt);
    pkt[0] = 4;
    set_id(4, to);
    return duf_core_handle(&c, pkt, 32, src, now);
}

static bool sent_only_to(const struct duf_addr *a)
{
    return c.out_count == 1 && duf_addr_equal(&c.out[0], a);
}

static size_t count_sessions(int64_t now)
{
    size_t n = 0;
    for (size_t i = 0; i < MAX_SESSIONS; i++)
        n += duf_session_alive(&c, &c.sessions[i], now);
    return n;
}

static void reset(void)
{
    duf_core_init(&c, secret, TTL);
    CHECK(duf_core_add_server(&c, server_key, dummy_key));
    CHECK(duf_core_add_server(&c, server_key2, dummy_key2));
}

static void test_blake2s(void)
{
    static const uint8_t abc[32] = {
        0x50, 0x8C, 0x5E, 0x8C, 0x32, 0x7C, 0x14, 0xE2, 0xE1, 0xA7, 0x2B,
        0xA3, 0x4E, 0xEB, 0x45, 0x2F, 0x37, 0x45, 0x8B, 0x20, 0x9E, 0xD6,
        0x3A, 0x29, 0x4D, 0x99, 0x9B, 0x4C, 0x86, 0x67, 0x59, 0x82};
    uint8_t out[32];

    CHECK(blake2s(out, 32, NULL, 0, (const uint8_t *)"abc", 3) == 0);
    CHECK(memcmp(out, abc, 32) == 0);
    CHECK(blake2s(out, 0, NULL, 0, abc, 3) == -1);
    CHECK(blake2s(out, 33, NULL, 0, abc, 3) == -1);
    CHECK(blake2s(out, 32, abc, 33, abc, 3) == -1);
}

/* Test vector from draft-irtf-cfrg-xchacha, appendix A.3.1. */
static void test_aead(void)
{
    static const char text[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you only "
        "one tip for the future, sunscreen would be it.";
    static const uint8_t aad[12] = {0x50, 0x51, 0x52, 0x53, 0xC0, 0xC1,
                                    0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7};
    static const uint8_t first[16] = {0xBD, 0x6D, 0x17, 0x9D, 0x3E, 0x83,
                                      0xD4, 0x3B, 0x95, 0x76, 0x57, 0x94,
                                      0x93, 0xC0, 0xE9, 0x39};
    static const uint8_t tag[16] = {0xC0, 0x87, 0x59, 0x24, 0xC1, 0xC7,
                                    0x98, 0x79, 0x47, 0xDE, 0xAF, 0xD8,
                                    0x78, 0x0A, 0xCF, 0x49};
    uint8_t key[32], nonce[24], out[114 + 16];

    for (size_t i = 0; i < 32; i++)
        key[i] = (uint8_t)(0x80 + i);
    for (size_t i = 0; i < 24; i++)
        nonce[i] = (uint8_t)(0x40 + i);
    CHECK(sizeof text - 1 == 114);
    aead_seal(out, key, nonce, aad, sizeof aad, (const uint8_t *)text, 114);
    CHECK(memcmp(out, first, 16) == 0);
    CHECK(memcmp(out + 114, tag, 16) == 0);
}

static void test_replay(void)
{
    uint8_t recorded[148], proven[148], old_challenge[64];

    reset();
    CHECK(start(0xD1, dummy_key, &HOME, 0) == DUF_CHALLENGE);
    CHECK(!c.servers[0].home_known && !c.dirty);
    memcpy(old_challenge, c.challenge, 64);
    CHECK(start(0xD1, dummy_key, &HOME, 0) == DUF_CHALLENGE);
    CHECK(memcmp(old_challenge + 8, c.challenge + 8, 24) != 0); /* nonce */
    memcpy(recorded, pkt, 148);
    CHECK(answer_challenge(pkt, c.challenge, dummy_key));
    memcpy(proven, pkt, 148);
    CHECK(duf_core_handle(&c, pkt, 148, &HOME, 5000) == DUF_HEARTBEAT);
    CHECK(c.home_changed && duf_addr_equal(&c.servers[0].home, &HOME));

    /* Recorded packets from another address or port change nothing. */
    CHECK(duf_core_handle(&c, recorded, 148, &STRANGER, 6000) == DUF_CHALLENGE);
    CHECK(duf_core_handle(&c, proven, 148, &STRANGER, 6000) == DUF_CHALLENGE);
    CHECK(duf_core_handle(&c, proven, 148, &HOME2, 6000) == DUF_CHALLENGE);
    CHECK(duf_addr_equal(&c.servers[0].home, &HOME) && !c.home_changed);
    /* Known address: no proof needed. */
    CHECK(duf_core_handle(&c, recorded, 148, &HOME, 6000) == DUF_HEARTBEAT);

    /* A proof works in the next period, then expires. */
    reset();
    CHECK(start(0xD2, dummy_key, &HOME, 119000) == DUF_CHALLENGE);
    CHECK(answer_challenge(pkt, c.challenge, dummy_key));
    memcpy(proven, pkt, 148);
    CHECK(duf_core_handle(&c, proven, 148, &HOME, 240000) == DUF_CHALLENGE);
    CHECK(duf_core_handle(&c, proven, 148, &HOME, 239999) == DUF_HEARTBEAT);

    /* A proof is worthless after DUF restarts with a new secret. */
    secret[0] ^= 1;
    reset();
    CHECK(duf_core_handle(&c, proven, 148, &HOME, 120000) == DUF_CHALLENGE);
    secret[0] ^= 1;
}

static void test_connect(void)
{
    reset();
    /* Client first: remembered but dropped, then a retry works. */
    CHECK(start(0xA1, server_key, &PHONE, 0) == DUF_DROP_NO_HOME);
    CHECK(c.out_count == 0);
    CHECK(heartbeat(&HOME, 1) == DUF_HEARTBEAT);
    CHECK(c.home_changed && c.out_count == 0);
    CHECK(heartbeat(&HOME, 2) == DUF_HEARTBEAT);
    CHECK(!c.home_changed);
    CHECK(start(0xA2, server_key, &PHONE, 5000) == DUF_FORWARDED);
    CHECK(sent_only_to(&HOME));
    CHECK(reply(0x77, 0xA2, &HOME, 5001) == DUF_FORWARDED);
    CHECK(sent_only_to(&PHONE));
    CHECK(data(0x77, &PHONE, 5002) == DUF_FORWARDED && sent_only_to(&HOME));
    CHECK(data(0xA2, &HOME, 5003) == DUF_FORWARDED && sent_only_to(&PHONE));

    /* Cookie reply. */
    pkt[0] = 3;
    CHECK(duf_core_handle(&c, pkt, 64, &HOME, 5004) == DUF_FORWARDED);
    CHECK(sent_only_to(&PHONE));

    /* The home address changes; data follows it. */
    CHECK(heartbeat(&HOME2, 6000) == DUF_HEARTBEAT);
    CHECK(c.home_changed);
    CHECK(data(0x77, &PHONE, 6001) == DUF_FORWARDED && sent_only_to(&HOME2));
}

static void test_home_starts(void)
{
    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT);
    CHECK(start(0x70, other_key, &HOME, 0) == DUF_DROP_NO_CLIENTS);
    CHECK(start(0xA1, server_key, &PHONE, 1) == DUF_FORWARDED);
    CHECK(start(0xA2, server_key, &PHONE, 2) == DUF_FORWARDED);
    CHECK(start(0xB1, server_key, &LAPTOP, 3) == DUF_FORWARDED);
    CHECK(start(0x71, other_key, &HOME, 4) == DUF_FORWARDED);
    CHECK(c.out_count == 2); /* the phone only once */
    CHECK(duf_addr_equal(&c.out[0], &PHONE));
    CHECK(duf_addr_equal(&c.out[1], &LAPTOP));
    CHECK(reply(0xB2, 0x71, &LAPTOP, 5) == DUF_FORWARDED);
    CHECK(sent_only_to(&HOME));
    CHECK(data(0xB2, &HOME, 6) == DUF_FORWARDED && sent_only_to(&LAPTOP));
}

static void test_two_servers(void)
{
    static uint8_t recorded[148];
    size_t len;

    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT && c.changed_server == 0);
    /* The first server does not make the second one known. */
    CHECK(start(0xB1, server_key2, &LAPTOP, 0) == DUF_DROP_NO_HOME);
    CHECK(heartbeat_of(dummy_key2, &HOME2, 0) == DUF_HEARTBEAT);
    CHECK(c.changed_server == 1 && c.home_changed);
    CHECK(duf_addr_equal(&c.servers[0].home, &HOME));

    /* Each client reaches its own server, and answers come back. */
    CHECK(start(0xA1, server_key, &PHONE, 1) == DUF_FORWARDED);
    CHECK(sent_only_to(&HOME));
    CHECK(start(0xB2, server_key2, &LAPTOP, 1) == DUF_FORWARDED);
    CHECK(sent_only_to(&HOME2));
    CHECK(reply(0x71, 0xA1, &HOME, 2) == DUF_FORWARDED && sent_only_to(&PHONE));
    CHECK(reply(0x72, 0xB2, &HOME2, 2) == DUF_FORWARDED);
    CHECK(sent_only_to(&LAPTOP));
    CHECK(data(0x71, &PHONE, 3) == DUF_FORWARDED && sent_only_to(&HOME));
    CHECK(data(0x72, &LAPTOP, 3) == DUF_FORWARDED && sent_only_to(&HOME2));

    /* A handshake from a server goes only to its own clients. */
    CHECK(start(0x73, other_key, &HOME2, 4) == DUF_FORWARDED);
    CHECK(sent_only_to(&LAPTOP));
    CHECK(reply(0xB3, 0x73, &LAPTOP, 5) == DUF_FORWARDED);
    CHECK(sent_only_to(&HOME2));
    /* An ID used with one server cannot be taken by the other. */
    CHECK(start(0x71, other_key, &HOME2, 5) == DUF_DROP_ID_IN_USE);
    /* One device may use both servers. */
    CHECK(start(0xA2, server_key2, &PHONE, 5) == DUF_FORWARDED);
    CHECK(sent_only_to(&HOME2));

    /* A cookie given to one server is no proof for the other. */
    CHECK(start(0xD1, dummy_key2, &STRANGER, 6) == DUF_CHALLENGE);
    {
        uint8_t in[40], key[32], cookie[32];
        memcpy(in, "cookie--", 8);
        memcpy(in + 8, dummy_key2, 32);
        CHECK(blake2s(key, 32, NULL, 0, in, 40) == 0);
        aead_seal(cookie, key, c.challenge + 8, pkt + 116, 16,
                  c.challenge + 32, 16);
        CHECK(start(0xD2, dummy_key, &STRANGER, 6) == DUF_CHALLENGE);
        memcpy(recorded, pkt, 148);
        CHECK(blake2s(recorded + 132, 16, cookie, 16, recorded, 132) == 0);
        CHECK(duf_core_handle(&c, recorded, 148, &STRANGER, 6) ==
              DUF_CHALLENGE);
        CHECK(duf_addr_equal(&c.servers[0].home, &HOME));
    }

    /* Saved and loaded with the servers in the other order. */
    len = state_encode(&c, buf, 10, 5000);
    duf_core_init(&c, secret, TTL);
    CHECK(duf_core_add_server(&c, server_key2, dummy_key2));
    CHECK(duf_core_add_server(&c, server_key, dummy_key));
    CHECK(state_decode(&c, buf, len, 10, 5000));
    CHECK(data(0x71, &PHONE, 11) == DUF_FORWARDED && sent_only_to(&HOME));
    CHECK(data(0x72, &LAPTOP, 11) == DUF_FORWARDED && sent_only_to(&HOME2));
    CHECK(data(0xA1, &HOME, 11) == DUF_FORWARDED && sent_only_to(&PHONE));

    /* Loaded after one server was removed from the configuration. */
    duf_core_init(&c, secret, TTL);
    CHECK(duf_core_add_server(&c, server_key2, dummy_key2));
    CHECK(state_decode(&c, buf, len, 10, 5000));
    CHECK(data(0x71, &PHONE, 11) == DUF_DROP_UNKNOWN_ID);
    CHECK(data(0x72, &LAPTOP, 11) == DUF_FORWARDED && sent_only_to(&HOME2));

    /* NAT gives the first server's old address to the second one. */
    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT);
    CHECK(heartbeat_of(dummy_key2, &HOME, 0) == DUF_HEARTBEAT);
    CHECK(!c.servers[0].home_known && c.servers[1].home_known);

    /* The limit. */
    for (size_t i = 2; i < MAX_SERVERS; i++)
        CHECK(duf_core_add_server(&c, other_key, other_key));
    CHECK(!duf_core_add_server(&c, other_key, other_key));
}

static void test_rejects(void)
{
    struct duf_addr no_port = PHONE;

    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT);
    CHECK(start(0x66, other_key, &STRANGER, 0) == DUF_DROP_BAD_MAC);
    CHECK(duf_addr_equal(&c.servers[0].home, &HOME) && count_sessions(0) == 0);
    CHECK(data(0x12345678, &STRANGER, 0) == DUF_DROP_UNKNOWN_ID);
    CHECK(data(0, &STRANGER, 0) == DUF_DROP_UNKNOWN_ID); /* free slots */
    CHECK(reply(1, 2, &STRANGER, 0) == DUF_DROP_UNKNOWN_ID);

    CHECK(start(0xA1, server_key, &PHONE, 0) == DUF_FORWARDED);
    CHECK(start(0xA1, server_key, &LAPTOP, 0) == DUF_DROP_ID_IN_USE);
    CHECK(start(0xA1, other_key, &HOME, 0) == DUF_DROP_ID_IN_USE);
    CHECK(data(0xA1, &HOME, 0) == DUF_FORWARDED && sent_only_to(&PHONE));

    no_port.port[0] = no_port.port[1] = 0;
    CHECK(start(0xA9, server_key, &no_port, 0) == DUF_DROP_MALFORMED);

    /* Every type with every length. */
    for (unsigned type = 0; type < 256; type++) {
        for (size_t len = 0; len < 200; len++) {
            bool ok = (type == 1 && len == 148) || (type == 2 && len == 92) ||
                      (type == 3 && len == 64) || (type == 4 && len >= 32);
            memset(pkt, 0, sizeof pkt);
            pkt[0] = (uint8_t)type;
            CHECK((duf_core_handle(&c, pkt, len, &PHONE, 0) !=
                   DUF_DROP_MALFORMED) == ok);
        }
    }
    for (size_t i = 1; i < 4; i++) {
        memset(pkt, 0, sizeof pkt);
        pkt[0] = 4;
        pkt[i] = 1;
        CHECK(duf_core_handle(&c, pkt, 32, &PHONE, 0) == DUF_DROP_MALFORMED);
    }
}

static void test_expiry_and_limit(void)
{
    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT);
    CHECK(start(0xA1, server_key, &PHONE, 0) == DUF_FORWARDED);
    CHECK(data(0xA1, &HOME, TTL - 1) == DUF_FORWARDED);
    CHECK(data(0xA1, &HOME, TTL) == DUF_DROP_UNKNOWN_ID);
    /* An expired ID may be used by someone else. */
    CHECK(start(0xA1, server_key, &LAPTOP, TTL) == DUF_FORWARDED);

    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT);
    for (uint32_t i = 0; i < MAX_SESSIONS; i++)
        CHECK(start(1000 + i, server_key, &PHONE, i) == DUF_FORWARDED);
    CHECK(count_sessions(MAX_SESSIONS) == MAX_SESSIONS);
    CHECK(start(999999, server_key, &PHONE, MAX_SESSIONS) == DUF_FORWARDED);
    CHECK(count_sessions(MAX_SESSIONS) == MAX_SESSIONS);
    CHECK(data(1000, &HOME, MAX_SESSIONS) == DUF_DROP_UNKNOWN_ID);
    CHECK(data(1001, &HOME, MAX_SESSIONS) == DUF_FORWARDED);
    /* A reply that evicts its own receiver still reaches it. */
    CHECK(reply(0x55, 1001, &HOME, MAX_SESSIONS) == DUF_FORWARDED);
    CHECK(sent_only_to(&PHONE));
}

static void make_state(void)
{
    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT);
    CHECK(start(0xA1, server_key, &PHONE, 0) == DUF_FORWARDED);
    CHECK(reply(0x77, 0xA1, &HOME, 100000) == DUF_FORWARDED);
}

static void test_state(void)
{
    size_t len;

    make_state();
    len = state_encode(&c, buf, 200000, 5000);
    CHECK(len == 16 + 2 * 16 + 2 * 20 + 16);

    /* Another monotonic clock, 50 seconds later. */
    reset();
    CHECK(state_decode(&c, buf, len, 7000000, 5050));
    CHECK(data(0xA1, &HOME, 7000000) == DUF_FORWARDED && sent_only_to(&PHONE));
    CHECK(data(0x77, &PHONE, 7000000) == DUF_FORWARDED && sent_only_to(&HOME));
    CHECK(data(0xA1, &HOME, 7050000) == DUF_DROP_UNKNOWN_ID); /* 300 s old */
    CHECK(data(0x77, &PHONE, 7050000) == DUF_FORWARDED);

    /* Expired on load; the home address is kept. */
    reset();
    CHECK(state_decode(&c, buf, len, 0, 9000));
    CHECK(c.servers[0].home_known && count_sessions(0) == 0);
    /* The clock went backwards. */
    reset();
    CHECK(state_decode(&c, buf, len, 0, 10));
    CHECK(count_sessions(0) == 2);

    /* Every shortened file and every changed byte is rejected. */
    reset();
    c2 = c;
    for (size_t i = 0; i < len; i++) {
        CHECK(!state_decode(&c, buf, i, 0, 5000));
        buf[i] ^= 0x40;
        CHECK(!state_decode(&c, buf, len, 0, 5000));
        buf[i] ^= 0x40;
    }
    CHECK(memcmp(&c, &c2, sizeof c) == 0);

    /* A full table fits. */
    reset();
    CHECK(heartbeat(&HOME, 0) == DUF_HEARTBEAT);
    for (uint32_t i = 0; i < MAX_SESSIONS; i++)
        CHECK(start(1000 + i, server_key, &PHONE, 0) == DUF_FORWARDED);
    len = state_encode(&c, buf, 0, 5000);
    CHECK(len == STATE_BUF_SIZE - 16 * (MAX_SERVERS - 2));
    CHECK(state_decode(&c, buf, len, 0, 5000));
    CHECK(count_sessions(0) == MAX_SESSIONS);
}

static void test_state_file(void)
{
    const char *path = "build/test-state.bin";
    struct stat st;

    (void)unlink(path);
    make_state();
    CHECK(state_load(&c, path, 0, 0) == STATE_MISSING);
    CHECK(state_save(&c, path, 200000, 5000));
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
    CHECK(access("build/test-state.bin.tmp", F_OK) != 0);
    reset();
    CHECK(state_load(&c, path, 200000, 5000) == STATE_LOADED);
    CHECK(count_sessions(200000) == 2);
    CHECK(truncate(path, STATE_BUF_SIZE + 100) == 0);
    CHECK(state_load(&c, path, 200000, 5000) == STATE_INVALID);
    CHECK(truncate(path, 0) == 0);
    CHECK(state_load(&c, path, 200000, 5000) == STATE_INVALID);
    CHECK(!state_save(&c, "build/no-such-dir/state.bin", 0, 0));
    CHECK(unlink(path) == 0);
}

#define K1 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
#define K2 "/////////////////////////////////////////+8="
#define K3 "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
#define K4 "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
#define DUF_PART "[duf]\nlisten = 1.2.3.4:51820\n"
#define PAIR(a, b) "server_key = " a "\ndummy_key=" b "\n"
#define SRV "[server home]\n" PAIR(K1, K2)
#define SRV2 "[server office]\n" PAIR(K3, K4)

static bool parse(const char *s)
{
    static struct duf_config cfg;
    char err[CONFIG_ERR_SIZE];
    return config_parse(&cfg, s, strlen(s), err);
}

static void test_config(void)
{
    static struct duf_config cfg;
    static char many[CONFIG_BUF_SIZE];
    char err[CONFIG_ERR_SIZE];
    const char *good = "# comment\n\n" DUF_PART
                       "state_file = /tmp/x\r\nsession_ttl = 600\n"
                       "log_level = debug\n" SRV SRV2;

    CHECK(config_parse(&cfg, good, strlen(good), err));
    CHECK(memcmp(cfg.listen.ip, "\1\2\3\4", 4) == 0);
    CHECK(cfg.listen.port[0] == 0xCA && cfg.listen.port[1] == 0x6C);
    CHECK(cfg.server_count == 2);
    CHECK(strcmp(cfg.servers[0].name, "home") == 0);
    CHECK(strcmp(cfg.servers[1].name, "office") == 0);
    CHECK(cfg.servers[0].server_key[0] == 0);
    CHECK(cfg.servers[0].dummy_key[0] == 0xFF);
    CHECK(cfg.servers[0].dummy_key[30] == 0xFF);
    CHECK(cfg.servers[0].dummy_key[31] == 0xEF);
    CHECK(cfg.servers[1].server_key[0] == 4);
    CHECK(strcmp(cfg.state_file, "/tmp/x") == 0);
    CHECK(cfg.ttl_s == 600 && cfg.log_level == LOG_DEBUG);

    CHECK(parse(DUF_PART SRV));
    CHECK(parse(SRV DUF_PART "session_ttl = 180\n"));
    CHECK(!parse(""));
    CHECK(!parse(DUF_PART));
    CHECK(!parse(SRV));
    CHECK(!parse(DUF_PART "unknown = 1\n" SRV));
    CHECK(!parse(DUF_PART "listen = 1.2.3.4:5\n" SRV)); /* twice */
    CHECK(!parse(DUF_PART "server_key = " K1 "\n" SRV2)); /* wrong section */
    CHECK(!parse(DUF_PART SRV "session_ttl = 300\n"));    /* wrong section */
    CHECK(!parse(DUF_PART SRV "[other]\n"));
    CHECK(!parse(DUF_PART "[server ]\n" PAIR(K1, K2)));
    CHECK(!parse(DUF_PART "[server]\n" PAIR(K1, K2)));
    CHECK(!parse(DUF_PART "[server a b]\n" PAIR(K1, K2)));
    CHECK(!parse(DUF_PART "[server home\n" PAIR(K1, K2)));
    CHECK(!parse(DUF_PART SRV "[server home]\n" PAIR(K3, K4)));
    CHECK(!parse(DUF_PART "[server a]\nserver_key = " K1 "\n" SRV2));
    CHECK(!parse(DUF_PART SRV2 "[server a]\nserver_key = " K1 "\n"));
    CHECK(!parse(DUF_PART SRV "server_key = " K1 "\n"));
    CHECK(!parse(DUF_PART "[server a]\n" PAIR(K1, K1)));
    CHECK(!parse(DUF_PART SRV "[server a]\n" PAIR(K3, K2)));
    CHECK(!parse(DUF_PART SRV "[server a]\n" PAIR(K2, K3)));
    CHECK(!parse(DUF_PART "session_ttl = 10\n" SRV));
    CHECK(!parse(DUF_PART "session_ttl = 99999999999999999999\n" SRV));
    CHECK(!parse(DUF_PART "log_level = loud\n" SRV));
    CHECK(!parse(DUF_PART "state_file =\n" SRV));
    CHECK(!parse("listen = host:1\n" SRV));
    CHECK(!parse("listen = 1.2.3.4\n" SRV));
    CHECK(!parse("listen = 1.2.3.4:0\n" SRV));
    CHECK(!parse("listen = 1.2.3.4:70000\n" SRV));
    CHECK(!parse(DUF_PART "[server a]\n" PAIR("AAAA", K2)));
    /* The last key character has 2 unused bits, which must be zero. */
    CHECK(!parse(DUF_PART "[server a]\n" PAIR(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=", K2)));

    /* The largest number of servers, then one more. */
    for (int extra = 0; extra <= 1; extra++) {
        size_t len = (size_t)snprintf(many, sizeof many, "%s", DUF_PART);
        for (int i = 0; i < MAX_SERVERS + extra; i++)
            len += (size_t)snprintf(
                many + len, sizeof many - len,
                "[server s%d]\nserver_key = %c%s\ndummy_key = %c%s\n", i,
                'A' + 2 * i, &K1[1], 'B' + 2 * i, &K1[1]);
        CHECK(len < sizeof many);
        CHECK(parse(many) == (extra == 0));
    }
}

int main(void)
{
    memset(server_key, 0x11, 32);
    memset(dummy_key, 0x22, 32);
    memset(other_key, 0x33, 32);
    memset(secret, 0x44, 32);
    memset(server_key2, 0x55, 32);
    memset(dummy_key2, 0x66, 32);
    test_blake2s();
    test_aead();
    test_replay();
    test_connect();
    test_home_starts();
    test_two_servers();
    test_rejects();
    test_expiry_and_limit();
    test_state();
    test_state_file();
    test_config();
    printf("unit tests ok\n");
    return 0;
}
