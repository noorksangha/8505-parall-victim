#ifndef RAW_SEND_H
#define RAW_SEND_H

#include <stdint.h>
#include <stddef.h>

#define DEFAULT_RAW_SRC_PORT 54321
#define DEFAULT_RAW_TTL      64

typedef struct {
    const char *dst_ip;
    const char *src_ip;
    uint16_t dst_port;
    uint16_t src_port;
    uint8_t ttl;
} raw_send_config_t;

int raw_send_one_ipid(const raw_send_config_t *cfg, uint16_t ipid);
int raw_send_message(const raw_send_config_t *cfg, const char *msg);
int raw_send_bytes(const raw_send_config_t *cfg, const unsigned char *data, size_t len);
int raw_send_file(const raw_send_config_t *cfg, const char *filename);

#endif