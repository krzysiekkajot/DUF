#include "config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum { TTL_MIN = 180, TTL_MAX = 3600 }; /* a WireGuard session lives 180 s */
enum { SEEN_LISTEN = 1, SEEN_STATE = 2, SEEN_TTL = 4, SEEN_LOG = 8 };
enum { SEEN_SERVER = 1, SEEN_DUMMY = 2 };

struct parser {
    struct duf_config *cfg;
    unsigned seen;        /* settings in [duf] */
    unsigned server_seen; /* settings in the current server section */
    bool in_server;
};

struct text {
    const char *p;
    size_t len;
};

static bool is_space(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r';
}

static struct text trim(struct text t)
{
    while (t.len > 0 && is_space(t.p[0])) {
        t.p++;
        t.len--;
    }
    while (t.len > 0 && is_space(t.p[t.len - 1]))
        t.len--;
    return t;
}

static bool is(struct text t, const char *s)
{
    return t.len == strlen(s) && memcmp(t.p, s, t.len) == 0;
}

static bool parse_number(struct text t, long min, long max, long *out)
{
    long v = 0;

    if (t.len == 0 || t.len > 6)
        return false;
    for (size_t i = 0; i < t.len; i++) {
        if (t.p[i] < '0' || t.p[i] > '9')
            return false;
        v = v * 10 + (t.p[i] - '0');
    }
    *out = v;
    return v >= min && v <= max;
}

static bool parse_listen(struct text t, struct duf_addr *out)
{
    char ip[INET_ADDRSTRLEN];
    struct in_addr in;
    struct text port;
    size_t colon = 0;
    long v;

    while (colon < t.len && t.p[colon] != ':')
        colon++;
    if (colon == t.len || colon >= sizeof ip)
        return false;
    memcpy(ip, t.p, colon);
    ip[colon] = '\0';
    port.p = t.p + colon + 1;
    port.len = t.len - colon - 1;
    if (inet_pton(AF_INET, ip, &in) != 1 || !parse_number(port, 1, 65535, &v))
        return false;
    memcpy(out->ip, &in.s_addr, 4);
    out->port[0] = (uint8_t)(v >> 8);
    out->port[1] = (uint8_t)(v & 0xFF);
    return true;
}

static int base64_value(char ch)
{
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}

/* A WireGuard key: 43 base64 characters and one '='. */
static bool parse_key(struct text t, uint8_t out[DUF_KEY_LEN])
{
    uint32_t bits = 0;
    unsigned nbits = 0;
    size_t n = 0;

    if (t.len != 44 || t.p[43] != '=')
        return false;
    for (size_t i = 0; i < 43; i++) {
        int v = base64_value(t.p[i]);
        if (v < 0)
            return false;
        bits = (bits << 6) | (uint32_t)v;
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (n >= DUF_KEY_LEN)
                return false;
            out[n++] = (uint8_t)((bits >> nbits) & 0xFF);
        }
    }
    return n == DUF_KEY_LEN && (bits & 3u) == 0; /* 2 spare bits */
}

static const char *mark(unsigned *seen, unsigned flag)
{
    if (*seen & flag)
        return "setting given twice";
    *seen |= flag;
    return NULL;
}

static const char *set_server_value(struct parser *ps, struct text key,
                                    struct text value)
{
    struct duf_config_server *s = &ps->cfg->servers[ps->cfg->server_count - 1];

    if (is(key, "server_key")) {
        if (!parse_key(value, s->server_key))
            return "server_key is not a WireGuard key";
        return mark(&ps->server_seen, SEEN_SERVER);
    }
    if (is(key, "dummy_key")) {
        if (!parse_key(value, s->dummy_key))
            return "dummy_key is not a WireGuard key";
        return mark(&ps->server_seen, SEEN_DUMMY);
    }
    return "unknown setting in a server section";
}

static const char *set_value(struct parser *ps, struct text key,
                             struct text value)
{
    struct duf_config *cfg = ps->cfg;
    unsigned flag;
    long v;

    if (is(key, "listen")) {
        flag = SEEN_LISTEN;
        if (!parse_listen(value, &cfg->listen))
            return "listen must be an IPv4 address and port, "
                   "like 0.0.0.0:51820";
    } else if (is(key, "state_file")) {
        flag = SEEN_STATE;
        if (value.len == 0 || value.len >= sizeof cfg->state_file)
            return "state_file is empty or too long";
        memcpy(cfg->state_file, value.p, value.len);
        cfg->state_file[value.len] = '\0';
    } else if (is(key, "session_ttl")) {
        flag = SEEN_TTL;
        if (!parse_number(value, TTL_MIN, TTL_MAX, &v))
            return "session_ttl must be 180-3600 seconds";
        cfg->ttl_s = v;
    } else if (is(key, "log_level")) {
        flag = SEEN_LOG;
        if (is(value, "warning"))
            cfg->log_level = LOG_WARNING;
        else if (is(value, "info"))
            cfg->log_level = LOG_INFO;
        else if (is(value, "debug"))
            cfg->log_level = LOG_DEBUG;
        else
            return "log_level must be warning, info or debug";
    } else {
        return "unknown setting in [duf]";
    }
    return mark(&ps->seen, flag);
}

/* Called at the end of every section. */
static const char *check_section(const struct parser *ps)
{
    if (ps->in_server && ps->server_seen != (SEEN_SERVER | SEEN_DUMMY))
        return "the server section before this needs server_key and dummy_key";
    return NULL;
}

/* line is "[...]". */
static const char *start_section(struct parser *ps, struct text line)
{
    struct duf_config *cfg = ps->cfg;
    const char *msg = check_section(ps);
    struct text name;
    struct duf_config_server *s;

    if (msg != NULL)
        return msg;
    if (is(line, "[duf]")) {
        ps->in_server = false;
        return NULL;
    }
    if (line.len < 9 || memcmp(line.p, "[server ", 8) != 0 ||
        line.p[line.len - 1] != ']')
        return "section must be [duf] or [server NAME]";
    name.p = line.p + 8;
    name.len = line.len - 9;
    name = trim(name);
    if (name.len == 0 || name.len >= CONFIG_NAME_SIZE)
        return "server name must have 1-31 characters";
    for (size_t i = 0; i < name.len; i++) {
        char ch = name.p[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'))
            return "server name may use only letters, digits, - and _";
    }
    for (size_t i = 0; i < cfg->server_count; i++)
        if (is(name, cfg->servers[i].name))
            return "server name used twice";
    if (cfg->server_count >= MAX_SERVERS)
        return "too many servers for this build (MAX_SERVERS)";

    s = &cfg->servers[cfg->server_count++];
    memcpy(s->name, name.p, name.len);
    s->name[name.len] = '\0';
    ps->in_server = true;
    ps->server_seen = 0;
    return NULL;
}

static const char *parse_line(struct parser *ps, struct text line)
{
    struct text key, value;
    size_t eq = 0;

    line = trim(line);
    if (line.len == 0 || line.p[0] == '#')
        return NULL;
    if (line.p[0] == '[')
        return start_section(ps, line);
    while (eq < line.len && line.p[eq] != '=')
        eq++;
    if (eq == line.len)
        return "expected key = value";
    key.p = line.p;
    key.len = eq;
    value.p = line.p + eq + 1;
    value.len = line.len - eq - 1;
    key = trim(key);
    value = trim(value);
    return ps->in_server ? set_server_value(ps, key, value)
                         : set_value(ps, key, value);
}

/* No key may be used twice, in any role. */
static bool keys_differ(const struct duf_config *cfg)
{
    for (size_t i = 0; i < 2 * cfg->server_count; i++) {
        const struct duf_config_server *a = &cfg->servers[i / 2];
        const uint8_t *ka = i % 2 ? a->dummy_key : a->server_key;
        for (size_t j = 0; j < i; j++) {
            const struct duf_config_server *b = &cfg->servers[j / 2];
            const uint8_t *kb = j % 2 ? b->dummy_key : b->server_key;
            if (memcmp(ka, kb, DUF_KEY_LEN) == 0)
                return false;
        }
    }
    return true;
}

static bool fail(char err[CONFIG_ERR_SIZE], const char *msg)
{
    (void)snprintf(err, CONFIG_ERR_SIZE, "%s", msg);
    return false;
}

bool config_parse(struct duf_config *cfg, const char *buf, size_t len,
                  char err[CONFIG_ERR_SIZE])
{
    struct parser ps = {cfg, 0, 0, false};
    unsigned line_no = 0;
    size_t start = 0;

    memset(cfg, 0, sizeof *cfg);
    memcpy(cfg->state_file, "/run/duf/state.bin", sizeof "/run/duf/state.bin");
    cfg->ttl_s = 300;
    cfg->log_level = LOG_INFO;

    for (size_t i = 0; i < len; i++)
        if (buf[i] == '\0')
            return fail(err, "file contains a zero byte");

    while (start < len) {
        struct text line = {buf + start, 0};
        const char *msg;

        while (start + line.len < len && line.p[line.len] != '\n')
            line.len++;
        line_no++;
        msg = parse_line(&ps, line);
        if (msg != NULL) {
            (void)snprintf(err, CONFIG_ERR_SIZE, "line %u: %s", line_no, msg);
            return false;
        }
        start += line.len + 1;
    }

    if (check_section(&ps) != NULL)
        return fail(err, "the last server section needs server_key and "
                         "dummy_key");
    if (!(ps.seen & SEEN_LISTEN))
        return fail(err, "listen is missing");
    if (cfg->server_count == 0)
        return fail(err, "no [server NAME] section");
    if (!keys_differ(cfg))
        return fail(err, "the same key is used twice");
    return true;
}

bool config_load(struct duf_config *cfg, const char *path,
                 char err[CONFIG_ERR_SIZE])
{
    static char buf[CONFIG_BUF_SIZE + 1]; /* +1 detects larger files */
    size_t len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0) {
        (void)snprintf(err, CONFIG_ERR_SIZE, "cannot open file (error %d)",
                       errno);
        return false;
    }
    while (len < sizeof buf) {
        ssize_t n = read(fd, buf + len, sizeof buf - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            (void)snprintf(err, CONFIG_ERR_SIZE, "cannot read file (error %d)",
                           errno);
            (void)close(fd);
            return false;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    (void)close(fd);
    if (len > CONFIG_BUF_SIZE)
        return fail(err, "file is larger than 4096 bytes");
    return config_parse(cfg, buf, len, err);
}
