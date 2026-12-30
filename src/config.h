/* Configuration file (spec section 7). */
#ifndef DUF_CONFIG_H
#define DUF_CONFIG_H

#include "core.h"

#define CONFIG_BUF_SIZE 4096
#define CONFIG_ERR_SIZE 160
#define CONFIG_PATH_SIZE 256
#define CONFIG_NAME_SIZE 32

enum log_level { LOG_WARNING = 0, LOG_INFO = 1, LOG_DEBUG = 2 };

struct duf_config_server {
    char name[CONFIG_NAME_SIZE]; /* for the log */
    uint8_t server_key[DUF_KEY_LEN];
    uint8_t dummy_key[DUF_KEY_LEN];
};

struct duf_config {
    struct duf_addr listen;
    struct duf_config_server servers[MAX_SERVERS];
    size_t server_count;
    char state_file[CONFIG_PATH_SIZE];
    int64_t ttl_s;
    enum log_level log_level;
};

/* On false, err holds a message for the user. */
bool config_parse(struct duf_config *cfg, const char *buf, size_t len,
                  char err[CONFIG_ERR_SIZE]);
bool config_load(struct duf_config *cfg, const char *path,
                 char err[CONFIG_ERR_SIZE]);

#endif
