#ifndef PCAP_H
#define PCAP_H

#include <stddef.h>

typedef void (*message_callback_t)(const char *msg);
typedef void (*bytes_callback_t)(const unsigned char *data, size_t len);

int pcap_receive_messages(
    const char *interface_name,
    const char *udp_dst_port,
    const char *expected_src_ip,      // NEW: Pass commander's IP here (or NULL)
    message_callback_t callback
);

int pcap_receive_bytes(
    const char *interface_name,
    const char *udp_dst_port,
    const char *expected_src_ip,      // NEW
    bytes_callback_t callback
);

#endif