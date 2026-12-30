/* Random testing without libFuzzer: fuzz packet|state|config SECONDS [SEED].
 * Mostly valid inputs with random changes, so that deep code is reached. */
#include "blake2s.h"
#include "challenge.h"
#include "config.h"
#include "core.h"
#include "state.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MUST(x)                                                    \
    do {                                                           \
        if (!(x)) {                                                \
            printf("%s:%d: failed: %s\n", __FILE__, __LINE__, #x); \
            abort();                                               \
        }                                                          \
    } while (0)

static uint64_t rng;
static struct duf_core c, c2;
static uint8_t keys[5][32];

static uint32_t rnd(uint32_t n)
{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)((rng >> 32) % n);
}

static void change(uint8_t *p, size_t len)
{
    for (uint32_t n = rnd(4); n > 0 && len > 0; n--)
        p[rnd((uint32_t)len)] = (uint8_t)rnd(256);
}

static struct duf_addr random_addr(void)
{
    struct duf_addr a = {{10, 0, 0, (uint8_t)rnd(24)}, {0, (uint8_t)rnd(3)}};
    return a;
}

/* Two servers; keys[4] belongs to nobody. */
static void setup(struct duf_core *d)
{
    duf_core_init(d, keys[4], 300000);
    MUST(duf_core_add_server(d, keys[0], keys[1]));
    MUST(duf_core_add_server(d, keys[2], keys[3]));
}

/* Runs one packet from an exact-size heap copy, so any overread is caught. */
static void one_packet(int64_t now)
{
    static const size_t lens[] = {0, 148, 92, 64, 32};
    uint32_t who = rnd(5);
    uint32_t type = rnd(8) == 0 ? rnd(256) : 1 + rnd(4);
    size_t len = type < 5 ? lens[type] : rnd(200);
    struct duf_addr src = random_addr();
    uint8_t *p;

    if (type == 4 || rnd(16) == 0)
        len += rnd(100);
    if (rnd(16) == 0)
        len = rnd(200);
    p = malloc(len > 0 ? len : 1);
    MUST(p != NULL);
    memset(p, 0, len);
    if (len > 0)
        p[0] = (uint8_t)type;
    if (len >= 12) {
        p[4] = (uint8_t)rnd(40);
        p[8] = (uint8_t)rnd(40);
    }
    if (len == 148) {
        uint8_t in[40], k[32];
        memcpy(in, "mac1----", 8);
        memcpy(in + 8, keys[who], 32);
        (void)blake2s(k, 32, NULL, 0, in, 40);
        (void)blake2s(p + 116, 16, k, 32, p, 116);
    }
    if (rnd(8) == 0)
        change(p, len);

    enum duf_result r = duf_core_handle(&c, p, len, &src, now);
    MUST(r < DUF_RESULT_COUNT);
    MUST(c.out_count <= MAX_SESSIONS);
    MUST((r == DUF_FORWARDED) == (c.out_count > 0));
    if (r == DUF_CHALLENGE && rnd(2) == 0) {
        MUST(who == 1 || who == 3);
        MUST(answer_challenge(p, c.challenge, keys[who]));
        if (rnd(4) == 0)
            change(p, len);
        else
            MUST(duf_core_handle(&c, p, len, &src, now) == DUF_HEARTBEAT);
        (void)duf_core_handle(&c, p, len, &src, now);
    }
    free(p);
}

static void check_table(int64_t now)
{
    MUST(!c.servers[0].home_known || !c.servers[1].home_known ||
         !duf_addr_equal(&c.servers[0].home, &c.servers[1].home));
    for (size_t i = 0; i < MAX_SESSIONS; i++) {
        const struct duf_session *a = &c.sessions[i];
        if (!duf_session_alive(&c, a, now))
            continue;
        MUST(a->side == SIDE_CLIENT || a->side == SIDE_HOME);
        MUST(a->server < c.server_count);
        for (size_t j = 0; j < i; j++)
            MUST(!duf_session_alive(&c, &c.sessions[j], now) ||
                 memcmp(a->id, c.sessions[j].id, 4) != 0);
    }
}

static void fuzz_packet(void)
{
    static uint8_t buf[STATE_BUF_SIZE];
    int64_t now = 0;

    setup(&c);
    for (int i = 0; i < 500; i++) {
        now += rnd(20000);
        one_packet(now);
    }
    check_table(now);
    /* Whatever happened, the state must survive saving and loading. */
    size_t len = state_encode(&c, buf, now, 1000000);
    setup(&c2);
    MUST(state_decode(&c2, buf, len, now, 1000000));
    for (size_t i = 0; i < 2; i++)
        MUST(c2.servers[i].home_known == c.servers[i].home_known);
}

static void fuzz_state(void)
{
    static uint8_t buf[STATE_BUF_SIZE];
    int64_t now = 0;
    size_t len;
    uint8_t *p;

    setup(&c);
    for (uint32_t i = rnd(60); i > 0; i--)
        one_packet(now += rnd(20000));
    len = state_encode(&c, buf, now, 1000000);
    change(buf, len);
    if (rnd(4) == 0)
        len = rnd((uint32_t)len + 1);
    if (len >= 32 && rnd(4) != 0) /* correct checksum: reach the checks */
        (void)blake2s(buf + len - 16, 16, NULL, 0, buf, len - 16);
    p = malloc(len > 0 ? len : 1);
    MUST(p != NULL);
    memcpy(p, buf, len);
    if (state_decode(&c, p, len, now, (int64_t)rnd(2000000))) {
        check_table(now);
        one_packet(now);
    }
    free(p);
}

static void fuzz_config(void)
{
    static const char good[] =
        "[duf]\nlisten = 0.0.0.0:51820\n"
        "# comment\nstate_file = /run/duf/state.bin\n"
        "session_ttl = 300\nlog_level = info\n[server home]\n"
        "server_key = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "dummy_key = /////////////////////////////////////////+8=\n"
        "[server office]\n"
        "server_key = BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "dummy_key = CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
    struct duf_config cfg;
    char err[CONFIG_ERR_SIZE];
    size_t len = sizeof good - 1;
    size_t cut = rnd((uint32_t)len), size = rnd((uint32_t)(len - cut));
    char *p = malloc(len);

    MUST(p != NULL);
    memcpy(p, good, len);
    if (rnd(2) == 0) { /* remove a piece */
        memmove(p + cut, p + cut + size, len - cut - size);
        len -= size;
    }
    if (rnd(8) != 0)
        change((uint8_t *)p, len);
    char *exact = malloc(len > 0 ? len : 1);
    MUST(exact != NULL);
    memcpy(exact, p, len);
    if (config_parse(&cfg, exact, len, err)) {
        MUST(cfg.server_count >= 1 && cfg.server_count <= MAX_SERVERS);
        MUST(cfg.ttl_s >= 180 && cfg.ttl_s <= 3600);
        MUST(memchr(cfg.state_file, 0, sizeof cfg.state_file) != NULL);
    } else {
        MUST(memchr(err, 0, sizeof err) != NULL);
    }
    free(exact);
    free(p);
}

int main(int argc, char **argv)
{
    void (*target)(void) = NULL;
    unsigned long long runs = 0;
    time_t end;

    if (argc >= 3 && strcmp(argv[1], "packet") == 0) target = fuzz_packet;
    if (argc >= 3 && strcmp(argv[1], "state") == 0) target = fuzz_state;
    if (argc >= 3 && strcmp(argv[1], "config") == 0) target = fuzz_config;
    if (target == NULL) {
        printf("usage: fuzz packet|state|config SECONDS [SEED]\n");
        return 2;
    }
    rng = argc > 3 ? strtoull(argv[3], NULL, 10) : (uint64_t)time(NULL);
    rng = rng * 2 + 1; /* never zero */
    printf("%s: seed %llu\n", argv[1], (unsigned long long)(rng / 2));
    (void)fflush(stdout);
    for (size_t i = 0; i < 5; i++)
        memset(keys[i], (int)i + 1, 32);

    end = time(NULL) + strtol(argv[2], NULL, 10);
    while (time(NULL) < end)
        for (int i = 0; i < 100; i++, runs++)
            target();
    printf("%s: ok, %llu runs\n", argv[1], runs);
    return 0;
}
