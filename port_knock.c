#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "port_knock.h"

#define KNOCK_DELAY_US 200000

/* ==================== Commander Side (Send Knock) ==================== */

int send_port_knock_sequence(
    const char *dst_ip,
    const int *ports,
    int port_count
) {
    int sock;
    const char knock_byte = 'K';

    if (dst_ip == NULL || ports == NULL || port_count <= 0) {
        return -1;
    }

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return -1;
    }

    for (int i = 0; i < port_count; i++) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons((uint16_t)ports[i]);

        if (inet_pton(AF_INET, dst_ip, &dst.sin_addr) != 1) {
            fprintf(stderr, "Invalid knock destination IP: %s\n", dst_ip);
            close(sock);
            return -1;
        }

        if (sendto(sock, &knock_byte, 1, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
            perror("sendto knock");
            close(sock);
            return -1;
        }

        printf("Sent knock to %s:%d\n", dst_ip, ports[i]);
        usleep(KNOCK_DELAY_US);
    }

    close(sock);
    return 0;
}

/* ==================== Victim Side (Stealthy pcap-based) ==================== */

int wait_for_port_knock_sequence(
    const char *interface,
    const char *expected_src_ip,
    const int *ports,
    int port_count
) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct bpf_program fp;
    char filter[512] = {0};
    int matched = 0;
    struct in_addr expected_addr;

    if (!interface || !expected_src_ip || !ports || port_count <= 0) return -1;

    if (inet_pton(AF_INET, expected_src_ip, &expected_addr) != 1) {
        fprintf(stderr, "Invalid expected source IP: %s\n", expected_src_ip);
        return -1;
    }

    // Build filter
    for (int i = 0; i < port_count; i++) {
        char part[64];
        snprintf(part, sizeof(part), "udp dst port %d", ports[i]);
        strcat(filter, part);
        if (i < port_count - 1) strcat(filter, " or ");
    }

    handle = pcap_open_live(interface, 65535, 0, 1000, errbuf);
    if (!handle) {
        fprintf(stderr, "pcap_open_live failed: %s\n", errbuf);
        return -1;
    }

    if (pcap_compile(handle, &fp, filter, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "Bad filter: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return -1;
    }
    pcap_setfilter(handle, &fp);
    pcap_freecode(&fp);

    printf("Waiting for stealth port knock from %s on %s...\n", expected_src_ip, interface);

    while (matched < port_count) {
        struct pcap_pkthdr *header;
        const unsigned char *packet;

        int res = pcap_next_ex(handle, &header, &packet);
        if (res <= 0) continue;

        if (header->caplen < 34) continue;

        const unsigned char *ip_header = packet + 14;
        uint32_t src_ip = *(uint32_t *)(ip_header + 12);

        if (src_ip != expected_addr.s_addr) {
            continue; // Not from commander
        }

        printf("Valid knock from commander on port %d\n", ports[matched]);
        matched++;

        if (matched == port_count) {
            printf("Port knock sequence complete. Session unlocked.\n");
            pcap_close(handle);
            return 0;
        }
    }

    pcap_close(handle);
    return -1;
}