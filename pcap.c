#include <arpa/inet.h>
#include <netinet/in.h>
#include <pcap.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pcap.h"

#define SNAPLEN 65535
#define PROMISC 1
#define TIMEOUT_MS 1000
#define IPV4_MIN_HEADER_LEN 20
#define UDP_HEADER_LEN 8
#define IPPROTO_UDP_VALUE 17
#define MAX_MESSAGE_SIZE 65535

static volatile sig_atomic_t stop_requested = 0;
static int datalink_type = -1;
static unsigned long packet_count = 0;

static message_callback_t user_message_callback = NULL;
static bytes_callback_t user_bytes_callback = NULL;

static int expecting_length = 1;
static uint16_t expected_len = 0;
static uint16_t received_len = 0;
static unsigned char message_buf[MAX_MESSAGE_SIZE + 1];

typedef struct __attribute__((packed)) {
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_len;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;
} ipv4_header_t;

typedef struct __attribute__((packed)) {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} udp_header_t;

static void handle_signal(int signo) {
    (void)signo;
    stop_requested = 1;
}

static int link_header_length(int dlt) {
    switch (dlt) {
        case DLT_EN10MB: return 14;
#ifdef DLT_LINUX_SLL
        case DLT_LINUX_SLL: return 16;
#endif
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2: return 20;
#endif
#ifdef DLT_NULL
        case DLT_NULL: return 4;
#endif
#ifdef DLT_RAW
        case DLT_RAW: return 0;
#endif
        default: return -1;
    }
}

static void reset_message_state(void) {
    expecting_length = 1;
    expected_len = 0;
    received_len = 0;
    memset(message_buf, 0, sizeof(message_buf));
}

static void process_ipid_chunk(uint16_t ipid) {
    if (expecting_length) {
        expected_len = ipid;
        received_len = 0;
        memset(message_buf, 0, sizeof(message_buf));

        if (expected_len == 0) {
            printf("Invalid message length: %u\n", expected_len);
            reset_message_state();
            return;
        }
        expecting_length = 0;
        printf("Data length received: %u bytes\n", expected_len);
        return;
    }

    unsigned char first = (unsigned char)((ipid >> 8) & 0xff);
    unsigned char second = (unsigned char)(ipid & 0xff);

    if (received_len < expected_len) message_buf[received_len++] = first;
    if (received_len < expected_len) message_buf[received_len++] = second;

    printf("Chunk IPID 0x%04x -> bytes 0x%02x 0x%02x (%u/%u bytes)\n",
           ipid, first, second, received_len, expected_len);

    if (received_len >= expected_len) {
        message_buf[expected_len] = '\0';
        printf("Full data received: %u bytes\n", expected_len);

        if (user_bytes_callback != NULL)
            user_bytes_callback(message_buf, expected_len);
        if (user_message_callback != NULL)
            user_message_callback((const char *)message_buf);

        reset_message_state();
    }
}

static void packet_handler(
    unsigned char *args,
    const struct pcap_pkthdr *header,
    const unsigned char *packet
) {
    (void)args;

    int l2_len = link_header_length(datalink_type);
    if (l2_len < 0) return;

    if (header->caplen < (unsigned int)(l2_len + IPV4_MIN_HEADER_LEN)) return;

    const unsigned char *ip_start = packet + l2_len;
    const ipv4_header_t *ip = (const ipv4_header_t *)ip_start;

    if ((ip->version_ihl >> 4) != 4) return;

    uint8_t ip_header_len = (ip->version_ihl & 0x0F) * 4;
    if (ip_header_len < IPV4_MIN_HEADER_LEN) return;
    if (header->caplen < (unsigned int)(l2_len + ip_header_len + UDP_HEADER_LEN)) return;
    if (ip->protocol != IPPROTO_UDP_VALUE) return;

    const udp_header_t *udp = (const udp_header_t *)(ip_start + ip_header_len);

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    struct in_addr src_addr = { .s_addr = ip->src_addr };
    struct in_addr dst_addr = { .s_addr = ip->dst_addr };

    inet_ntop(AF_INET, &src_addr, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &dst_addr, dst_ip, sizeof(dst_ip));

    uint16_t ipid = ntohs(ip->identification);
    packet_count++;

        printf("\nPacket #%lu\n", packet_count);
    printf(" %s:%u -> %s:%u\n", src_ip, ntohs(udp->src_port), dst_ip, ntohs(udp->dst_port));
    printf(" IPv4 IPID: 0x%04x (%u)\n", ipid, ipid);

    // === Ignore DNS Responses (only process queries) ===
    const unsigned char *dns_header = (const unsigned char *)(udp + 1);
    if (dns_header[2] & 0x80) {          // QR bit = 1 → this is a response
        printf("  [Ignored DNS Response]\n");
    } else {
        process_ipid_chunk(ipid);
    }

    fflush(stdout);
}

static int install_filter(pcap_t *handle, const char *filter_expr) {
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter_expr, 1, PCAP_NETMASK_UNKNOWN) == PCAP_ERROR) {
        fprintf(stderr, "Could not compile filter '%s': %s\n", filter_expr, pcap_geterr(handle));
        return -1;
    }
    if (pcap_setfilter(handle, &fp) == PCAP_ERROR) {
        fprintf(stderr, "Could not set filter '%s': %s\n", filter_expr, pcap_geterr(handle));
        pcap_freecode(&fp);
        return -1;
    }
    pcap_freecode(&fp);
    return 0;
}

static int pcap_receive_common(
    const char *interface_name,
    const char *udp_dst_port,
    const char *expected_src_ip
) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    char filter_expr[256];

    if (!interface_name || !udp_dst_port) return -1;

    reset_message_state();

    if (expected_src_ip) {
        snprintf(filter_expr, sizeof(filter_expr),
                 "udp and dst port %s and src host %s",
                 udp_dst_port, expected_src_ip);
    } else {
        snprintf(filter_expr, sizeof(filter_expr),
                 "udp and dst port %s", udp_dst_port);
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    handle = pcap_open_live(interface_name, SNAPLEN, PROMISC, TIMEOUT_MS, errbuf);
    if (!handle) {
        fprintf(stderr, "Could not open interface '%s': %s\n", interface_name, errbuf);
        return -1;
    }

    datalink_type = pcap_datalink(handle);

    printf("PCAP receiver started\n");
    printf("  Interface: %s\n", interface_name);
    printf("  Filter: %s\n\n", filter_expr);

    if (install_filter(handle, filter_expr) != 0) {
        pcap_close(handle);
        return -1;
    }

    while (!stop_requested) {
        int result = pcap_dispatch(handle, -1, packet_handler, NULL);
        if (result == PCAP_ERROR) {
            fprintf(stderr, "Capture error: %s\n", pcap_geterr(handle));
            pcap_close(handle);
            return -1;
        }
    }

    printf("\nPCAP receiver stopped\n");
    printf("  Packets processed: %lu\n", packet_count);

    pcap_close(handle);
    return 0;
}

int pcap_receive_messages(
    const char *interface_name,
    const char *udp_dst_port,
    const char *expected_src_ip,
    message_callback_t callback
) {
    if (!callback) return -1;
    user_message_callback = callback;
    user_bytes_callback = NULL;
    return pcap_receive_common(interface_name, udp_dst_port, expected_src_ip);
}

int pcap_receive_bytes(
    const char *interface_name,
    const char *udp_dst_port,
    const char *expected_src_ip,
    bytes_callback_t callback
) {
    if (!callback) return -1;
    user_bytes_callback = callback;
    user_message_callback = NULL;
    return pcap_receive_common(interface_name, udp_dst_port, expected_src_ip);
}