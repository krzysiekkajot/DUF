/* DUF: forwards WireGuard packets between clients and servers behind NAT. */
#include "config.h"
#include "core.h"
#include "state.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PACKET_BUF_SIZE 65536
#define PACKETS_PER_ROUND 64
#define SAVE_INTERVAL_MS 1000
#define REPORT_INTERVAL_MS (5 * 60 * 1000)

static struct duf_config cfg;
static struct duf_core core;
static uint8_t packet[PACKET_BUF_SIZE];
static uint64_t drops[DUF_RESULT_COUNT];
static uint64_t socket_errors;
static volatile sig_atomic_t stop_requested;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

__attribute__((format(printf, 2, 3)))
static void log_line(enum log_level level, const char *fmt, ...)
{
    static const char *const names[] = {"warning: ", "", "debug: "};
    static char line[512];
    size_t len = strlen(names[level]);
    va_list ap;
    int n;

    if (level > cfg.log_level)
        return;
    memcpy(line, names[level], len);
    va_start(ap, fmt);
    n = vsnprintf(line + len, sizeof line - len - 1, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    len += (size_t)n;
    if (len > sizeof line - 2)
        len = sizeof line - 2;
    line[len++] = '\n';
    if (write(STDOUT_FILENO, line, len) < 0)
        return; /* nowhere to report it */
}

static int64_t clock_ms(clockid_t id)
{
    struct timespec ts;

    if (clock_gettime(id, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int64_t now_ms(void) { return clock_ms(CLOCK_MONOTONIC); }
static int64_t wall_s(void) { return clock_ms(CLOCK_REALTIME) / 1000; }

static struct sockaddr_in to_sockaddr(const struct duf_addr *a)
{
    struct sockaddr_in sa;

    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    memcpy(&sa.sin_addr.s_addr, a->ip, 4);
    memcpy(&sa.sin_port, a->port, 2);
    return sa;
}

static struct duf_addr from_sockaddr(const struct sockaddr_in *sa)
{
    struct duf_addr a;

    memcpy(a.ip, &sa->sin_addr.s_addr, 4);
    memcpy(a.port, &sa->sin_port, 2);
    return a;
}

static unsigned port_of(const struct duf_addr *a)
{
    return ((unsigned)a->port[0] << 8) | a->port[1];
}

#define ADDR_FMT "%u.%u.%u.%u:%u"
#define ADDR_ARG(a) (a)->ip[0], (a)->ip[1], (a)->ip[2], (a)->ip[3], port_of(a)

static int open_socket(void)
{
    struct sockaddr_in sa = to_sockaddr(&cfg.listen);
    int size = 1024 * 1024;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int flags;

    if (fd < 0)
        return -1;
    /* Larger buffers help with bursts; the default also works. */
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
#ifdef __linux__
    /* Let routers fragment large packets, as WireGuard itself does. */
    int pmtu = IP_PMTUDISC_DONT;
    (void)setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof pmtu);
#endif
    flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
        bind(fd, (const struct sockaddr *)&sa, sizeof sa) < 0) {
        int err = errno;
        (void)close(fd);
        errno = err;
        return -1;
    }
    return fd;
}

static void log_home(size_t server)
{
    log_line(LOG_INFO, "server %s: address " ADDR_FMT,
             cfg.servers[server].name, ADDR_ARG(&core.servers[server].home));
}

static void load_state(void)
{
    switch (state_load(&core, cfg.state_file, now_ms(), wall_s())) {
    case STATE_LOADED:
        log_line(LOG_INFO, "state loaded");
        for (size_t i = 0; i < core.server_count; i++)
            if (core.servers[i].home_known)
                log_home(i);
        break;
    case STATE_MISSING:
        log_line(LOG_INFO, "no state file, starting empty");
        break;
    case STATE_UNREADABLE:
        log_line(LOG_WARNING, "cannot read state file (error %d), "
                 "starting empty", errno);
        break;
    case STATE_INVALID:
        log_line(LOG_WARNING, "state file is damaged, starting empty");
        break;
    }
}

static void save_state(void)
{
    static bool failing;

    if (state_save(&core, cfg.state_file, now_ms(), wall_s())) {
        core.dirty = false;
        if (failing)
            log_line(LOG_INFO, "state file can be written again");
        failing = false;
    } else if (!failing) { /* one line, not one per second */
        log_line(LOG_WARNING, "cannot write state file (error %d)", errno);
        failing = true;
    }
}

static void report_drops(void)
{
    static char line[400];
    size_t len = 0;

    for (size_t i = DUF_DROP_MALFORMED; i < DUF_RESULT_COUNT; i++) {
        int n;
        if (drops[i] == 0)
            continue;
        n = snprintf(line + len, sizeof line - len, " %s=%llu",
                     duf_result_name((enum duf_result)i),
                     (unsigned long long)drops[i]);
        if (n < 0 || (size_t)n >= sizeof line - len)
            break;
        len += (size_t)n;
        drops[i] = 0;
    }
    if (socket_errors > 0 && len < sizeof line) {
        int n = snprintf(line + len, sizeof line - len, " socket-errors=%llu",
                         (unsigned long long)socket_errors);
        if (n > 0 && (size_t)n < sizeof line - len)
            len += (size_t)n;
        socket_errors = 0;
    }
    if (len > 0)
        log_line(LOG_INFO, "dropped:%.*s", (int)len, line);
}

static void send_packet(int fd, const uint8_t *data, size_t len,
                        const struct duf_addr *addr)
{
    struct sockaddr_in to = to_sockaddr(addr);

    if (sendto(fd, data, len, 0, (const struct sockaddr *)&to, sizeof to) < 0)
        socket_errors++;
}

/* Handles one waiting packet. Returns false when there is none. */
static bool handle_packet(int fd)
{
    struct sockaddr_in sa;
    socklen_t sa_len = sizeof sa;
    struct duf_addr src;
    enum duf_result r;
    ssize_t n = recvfrom(fd, packet, sizeof packet, 0, (struct sockaddr *)&sa,
                         &sa_len);

    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return false;
        if (errno != EINTR)
            socket_errors++;
        return true;
    }
    if (sa_len != sizeof sa || sa.sin_family != AF_INET)
        return true;

    src = from_sockaddr(&sa);
    r = duf_core_handle(&core, packet, (size_t)n, &src, now_ms());
    if (core.home_changed)
        log_home(core.changed_server);
    if (r >= DUF_DROP_MALFORMED) {
        drops[r]++;
        log_line(LOG_DEBUG, "dropped (%s) from " ADDR_FMT, duf_result_name(r),
                 ADDR_ARG(&src));
    } else if (n >= 1 && packet[0] <= 2) {
        log_line(LOG_DEBUG, "handshake (%s) from " ADDR_FMT,
                 duf_result_name(r), ADDR_ARG(&src));
    }

    if (r == DUF_CHALLENGE)
        send_packet(fd, core.challenge, sizeof core.challenge, &src);
    for (size_t i = 0; i < core.out_count; i++)
        send_packet(fd, packet, (size_t)n, &core.out[i]);
    return true;
}

static void run(int fd)
{
    int64_t last_save = now_ms() - SAVE_INTERVAL_MS;
    int64_t last_report = now_ms();

    while (!stop_requested) {
        struct pollfd pfd = {fd, POLLIN, 0};
        int64_t now = now_ms();
        int timeout = SAVE_INTERVAL_MS;

        if (core.dirty) {
            int64_t left = last_save + SAVE_INTERVAL_MS - now;
            timeout = left > 0 ? (int)left : 0;
        }
        if (poll(&pfd, 1, timeout) > 0)
            for (int i = 0; i < PACKETS_PER_ROUND && handle_packet(fd); i++)
                ;

        now = now_ms();
        if (core.dirty && now - last_save >= SAVE_INTERVAL_MS) {
            save_state();
            last_save = now;
        }
        if (now - last_report >= REPORT_INTERVAL_MS) {
            report_drops();
            last_report = now;
        }
    }
}

int main(int argc, char **argv)
{
    static char err[CONFIG_ERR_SIZE];
    static uint8_t secret[DUF_SECRET_LEN];
    struct sigaction sa;
    int fd;

    cfg.log_level = LOG_INFO;
    if (argc != 3 || strcmp(argv[1], "--config") != 0) {
        log_line(LOG_WARNING, "usage: duf --config FILE");
        return 2;
    }
    if (!config_load(&cfg, argv[2], err)) {
        cfg.log_level = LOG_INFO;
        log_line(LOG_WARNING, "configuration: %s", err);
        return 2;
    }

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    (void)sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0)
        return 1;
    sa.sa_handler = SIG_IGN; /* a closed log must not stop forwarding */
    (void)sigaction(SIGPIPE, &sa, NULL);

    if (getentropy(secret, sizeof secret) != 0) {
        log_line(LOG_WARNING, "no random numbers (error %d)", errno);
        return 1;
    }
    fd = open_socket();
    if (fd < 0) {
        log_line(LOG_WARNING, "cannot open " ADDR_FMT " (error %d)",
                 ADDR_ARG(&cfg.listen), errno);
        return 1;
    }

    duf_core_init(&core, secret, cfg.ttl_s * 1000);
    for (size_t i = 0; i < cfg.server_count; i++)
        (void)duf_core_add_server(&core, cfg.servers[i].server_key,
                                  cfg.servers[i].dummy_key);
    load_state();
    log_line(LOG_INFO, "started on " ADDR_FMT ", servers: %u, sessions max: %d",
             ADDR_ARG(&cfg.listen), (unsigned)cfg.server_count, MAX_SESSIONS);
    run(fd);

    if (core.dirty)
        save_state();
    report_drops();
    log_line(LOG_INFO, "stopped");
    (void)close(fd);
    return 0;
}
