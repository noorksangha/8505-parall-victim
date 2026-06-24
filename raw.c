
// raw_portable.c
// Portable-ish raw TCP packet sender for Linux, macOS, and FreeBSD.
//
// Build:
//   gcc -O2 -Wall -Wextra raw_portable.c -o raw_portable
//
// Examples:
//   sudo ./raw_portable 192.168.1.10 80 --syn --src-ip 192.168.1.100
//   sudo ./raw_portable 192.168.1.10 80 --fin --psh --src-ip 192.168.1.100
//
// Notes:
//   - Requires root/admin privileges.
//   - Raw socket behavior differs slightly by OS/firewall policy.
//   - Use only on networks/hosts you own or are authorized to test.

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>

#include "raw.h"

#define IPV4_HEADER_LEN 20
#define UDP_HEADER_LEN  8
#define DNS_QUERY_LEN 29

#ifndef IP_HDRINCL
#define IP_HDRINCL 2
#endif

static const uint8_t dns_query[DNS_QUERY_LEN] = {
    0x00, 0x01,             // Transaction ID
    0x01, 0x00,             // Flags: standard query + RD
    0x00, 0x01,             // Questions: 1
    0x00, 0x00,             // Answer RRs: 0
    0x00, 0x00,             // Authority RRs: 0
    0x00, 0x00,             // Additional RRs: 0
    // QNAME: example.com
    0x07, 'e','x','a','m','p','l','e',
    0x03, 'c','o','m',
    0x00,
    0x00, 0x01,             // QTYPE = A
    0x00, 0x01              // QCLASS = IN
};

typedef struct {
    const char *dst_ip;
    const char *src_ip;
    uint16_t dst_port;
    uint16_t src_port;
    uint8_t ttl;
    uint16_t ipid;
} config_t;

/* Wire-format IPv4 header. Do not use OS-specific struct iphdr/struct ip. */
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

/* Wire-format UDP header. Do not use OS-specific struct tcphdr fields. */
typedef struct __attribute__((packed)) {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} udp_header_t;


/* Prototypes */
static int create_raw_socket(void);
static uint16_t checksum(const void *data, size_t len);
static void build_udp_header(const config_t *cfg, udp_header_t *udp);
static int build_packet(const config_t *cfg, uint8_t *packet, size_t packet_cap, size_t *packet_len);
static int build_ipv4_header(const config_t *cfg, ipv4_header_t *ip, uint16_t total_len);
static int send_packet(int sock, const config_t *cfg, const uint8_t *packet, size_t packet_len);



// int main(int argc, char **argv) {
//     config_t cfg;

//     int sock;

//     memset(&cfg, 0, sizeof(cfg));
//     cfg.src_port = DEFAULT_SRC_PORT;
//     cfg.ttl = DEFAULT_TTL;
//     cfg.ipid = DEFAULT_IPID;

//     if (parse_args(argc, argv, &cfg) != 0) {
//         usage(argv[0]);
//         return EXIT_FAILURE;
//     }

    


//     sock = create_raw_socket();
//     if (sock < 0)
//         return EXIT_FAILURE;

//     if (cfg.has_msg) {
//         if (send_message_ipid(sock, &cfg, cfg.msg) != 0) {
//             close(sock);
//             return EXIT_FAILURE;
//         }
//     } else {
//         if (send_one_ipid(sock, &cfg, cfg.ipid) != 0) {
//             close(sock);
//             return EXIT_FAILURE;
//     }
// }

//     close(sock);
//     return EXIT_SUCCESS;
// }

// static int parse_args(int argc, char **argv, config_t *cfg) {
//     enum {
//     OPT_SRC_IP = 1000,
//     OPT_SRC_PORT,
//     OPT_TTL,
//     OPT_IPID,
//     OPT_MSG
// };

//     static struct option long_options[] = {
//     {"src-ip",   required_argument, NULL, OPT_SRC_IP},
//     {"src-port", required_argument, NULL, OPT_SRC_PORT},
//     {"ttl",      required_argument, NULL, OPT_TTL},
//     {"ipid", required_argument, NULL, OPT_IPID},
//     {"msg", required_argument, NULL, OPT_MSG},
//     {0, 0, 0, 0}
//     };

//     int opt;
//     int option_index = 0;

//     while ((opt = getopt_long(argc, argv, "", long_options, &option_index)) != -1) {
//         switch (opt) {
//             case OPT_SRC_IP:
//                 cfg->src_ip = optarg;
//                 break;
//             case OPT_SRC_PORT:
//                 if (parse_u16(optarg, &cfg->src_port, 1, 65535) != 0) {
//                     fprintf(stderr, "Invalid --src-port\n");
//                     return -1;
//                 }
//                 break;
            
       
//                 break;
//             case OPT_TTL: {
//                 uint16_t ttl;
//                 if (parse_u16(optarg, &ttl, 1, 255) != 0) {
//                     fprintf(stderr, "Invalid --ttl\n");
//                     return -1;
//                 }
//                 cfg->ttl = (uint8_t)ttl;
//                 break;
//             }



//             case OPT_IPID:
//                 if (parse_u16(optarg, &cfg->ipid, 0, 65535) != 0) {
//                     fprintf(stderr, "Invalid --ipid\n");
//                     return -1;
//                 }
//                 break;

//             case OPT_MSG:
//                  cfg->msg = optarg;
//                 cfg->has_msg = 1;
//                 break;

            
            
           
               
//             default:
//                 return -1;
//         }
//     }

//     if ((argc - optind) != 2)
//         return -1;

//     cfg->dst_ip = argv[optind];

//     if (parse_u16(argv[optind + 1], &cfg->dst_port, 1, 65535) != 0) {
//         fprintf(stderr, "Invalid destination port\n");
//         return -1;
//     }

//     if (cfg->src_ip == NULL) {
//         fprintf(stderr, "Missing required --src-ip <local_ipv4>\n");
//         return -1;
//     }


//     return 0;
// }

// static void usage(const char *prog) {
//     printf(
//         "Usage:\n"
//         "  sudo %s <target_ip> <port> --src-ip <local_ip> [options]\n\n"
//         "Options:\n"
//         "  --src-ip <ip>       Required local/source IPv4 address\n"
//         "  --src-port <port>   Default: %u\n"
//         "  --ttl <num>         Default: %u\n"
//         "  --ipid <value>      IPv4 Identification field, decimal or hex. Default: %u\n"
//         "  --msg <text>        Store 1 or 2 ASCII characters into IPID\n",
//         prog,
//         (unsigned)DEFAULT_SRC_PORT,
//         (unsigned)DEFAULT_TTL,
//         (unsigned)DEFAULT_IPID
//     );
// }

static int create_raw_socket(void) {
    int sock;
    int one = 1;

#if defined(__linux__)
    sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
#else
    sock = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
#endif

    if (sock < 0) {
        perror("socket");
        return -1;
    }

    if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        perror("setsockopt IP_HDRINCL");
        close(sock);
        return -1;
    }

    return sock;
}

static uint16_t checksum(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t sum = 0;

    while (len > 1) {
        uint16_t word = ((uint16_t)bytes[0] << 8) | bytes[1];
        sum += word;
        bytes += 2;
        len -= 2;
    }

    if (len == 1)
        sum += (uint16_t)bytes[0] << 8;

    while (sum >> 16)
        sum = (sum & 0xffffU) + (sum >> 16);

    return (uint16_t)(~sum & 0xffffU);
}

static int build_packet(const config_t *cfg, uint8_t *packet, size_t packet_cap, size_t *packet_len) {
    ipv4_header_t *ip;
    udp_header_t *udp;
    uint16_t total_len;

    if (packet_cap < IPV4_HEADER_LEN + UDP_HEADER_LEN + DNS_QUERY_LEN) {
        fprintf(stderr, "Packet buffer too small for DNS query\n");
        return -1;
    }

    memset(packet, 0, packet_cap);

    ip = (ipv4_header_t *)packet;
    udp = (udp_header_t *)(packet + IPV4_HEADER_LEN);

    total_len = IPV4_HEADER_LEN + UDP_HEADER_LEN + DNS_QUERY_LEN;

    if (build_ipv4_header(cfg, ip, total_len) != 0)
        return -1;

    build_udp_header(cfg, udp);

    /* Append the DNS query payload */
    memcpy(packet + IPV4_HEADER_LEN + UDP_HEADER_LEN, dns_query, DNS_QUERY_LEN);

    ip->checksum = 0;
    ip->checksum = checksum(ip, IPV4_HEADER_LEN);

    /* UDP checksum left at 0 (valid for IPv4) */

    *packet_len = total_len;
    return 0;
}

static int build_ipv4_header(const config_t *cfg, ipv4_header_t *ip, uint16_t total_len) {
    memset(ip, 0, sizeof(*ip));

    ip->version_ihl = (uint8_t)((4U << 4) | 5U);
    ip->tos = 0;
    ip->total_len = htons(total_len);
    ip->identification = htons(cfg->ipid);
    ip->flags_fragment = htons(0);
    ip->ttl = cfg->ttl;
    ip->protocol = IPPROTO_UDP;
    ip->checksum = 0;

    if (inet_pton(AF_INET, cfg->src_ip, &ip->src_addr) != 1) {
        fprintf(stderr, "Invalid source IP: %s\n", cfg->src_ip);
        return -1;
    }

    if (inet_pton(AF_INET, cfg->dst_ip, &ip->dst_addr) != 1) {
        fprintf(stderr, "Invalid destination IP: %s\n", cfg->dst_ip);
        return -1;
    }

    return 0;
}

static void build_udp_header(const config_t *cfg, udp_header_t *udp) {
    memset(udp, 0, sizeof(*udp));

    udp->src_port = htons(cfg->src_port);
    udp->dst_port = htons(cfg->dst_port);
    udp->length = htons(UDP_HEADER_LEN + DNS_QUERY_LEN);  /* include DNS payload */
    udp->checksum = 0;   // UDP checksum can be zero for IPv4
}



static int send_packet(int sock, const config_t *cfg, const uint8_t *packet, size_t packet_len) {
    struct sockaddr_in dst;

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(cfg->dst_port);

    if (inet_pton(AF_INET, cfg->dst_ip, &dst.sin_addr) != 1) {
        fprintf(stderr, "Invalid destination IP: %s\n", cfg->dst_ip);
        return -1;
    }

    if (sendto(sock, packet, packet_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto");
        return -1;
    }
    return 0;
}



int raw_send_one_ipid(const raw_send_config_t *user_cfg, uint16_t ipid) {
    config_t cfg;
    uint8_t packet[512];
    size_t packet_len = 0;
    int sock;

    if (user_cfg == NULL) {
        return -1;
    }

    memset(&cfg, 0, sizeof(cfg));

    cfg.dst_ip = user_cfg->dst_ip;
    cfg.src_ip = user_cfg->src_ip;
    cfg.dst_port = user_cfg->dst_port;
    cfg.src_port = user_cfg->src_port;
    cfg.ttl = user_cfg->ttl;
    cfg.ipid = ipid;

    sock = create_raw_socket();
    if (sock < 0) {
        return -1;
    }

    if (build_packet(&cfg, packet, sizeof(packet), &packet_len) != 0) {
        close(sock);
        return -1;
    }

    if (send_packet(sock, &cfg, packet, packet_len) != 0) {
        close(sock);
        return -1;
    }

    close(sock);

    printf("Sent IPID 0x%04x (%u)\n", ipid, ipid);

    return 0;
}

int raw_send_message(const raw_send_config_t *user_cfg, const char *msg) {
    if (msg == NULL) {
        return -1;
    }

    return raw_send_bytes(
        user_cfg,
        (const unsigned char *)msg,
        strlen(msg)
    );
}


int raw_send_bytes(const raw_send_config_t *user_cfg, const unsigned char *data, size_t len) {
    config_t cfg;
    int sock;

    if (user_cfg == NULL || data == NULL) {
        return -1;
    }

    if (len == 0 || len > 65535) {
        fprintf(stderr, "Data must be 1 to 65535 bytes\n");
        return -1;
    }

    memset(&cfg, 0, sizeof(cfg));

    cfg.dst_ip = user_cfg->dst_ip;
    cfg.src_ip = user_cfg->src_ip;
    cfg.dst_port = user_cfg->dst_port;
    cfg.src_port = user_cfg->src_port;
    cfg.ttl = user_cfg->ttl;

    sock = create_raw_socket();
    if (sock < 0) {
        return -1;
    }

    /*
     * First packet carries byte length.
     */
    cfg.ipid = (uint16_t)len;

    {
        uint8_t packet[512];
        size_t packet_len = 0;

        if (build_packet(&cfg, packet, sizeof(packet), &packet_len) != 0) {
            close(sock);
            return -1;
        }

        if (send_packet(sock, &cfg, packet, packet_len) != 0) {
            close(sock);
            return -1;
        }

        printf("Sent byte length IPID 0x%04x (%zu bytes)\n", cfg.ipid, len);
    }

    usleep(50000);

    /*
     * Remaining packets carry 2 raw bytes each.
     */
    for (size_t i = 0; i < len; i += 2) {
        unsigned char first = data[i];
        unsigned char second = 0x00;

        if (i + 1 < len) {
            second = data[i + 1];
        }

        cfg.ipid = ((uint16_t)first << 8) | (uint16_t)second;

        {
            uint8_t packet[512];
            size_t packet_len = 0;

            if (build_packet(&cfg, packet, sizeof(packet), &packet_len) != 0) {
                close(sock);
                return -1;
            }

            if (send_packet(sock, &cfg, packet, packet_len) != 0) {
                close(sock);
                return -1;
            }
        }

        printf("Sent data IPID 0x%04x\n", cfg.ipid);

        usleep(50000);
    }

    close(sock);

    printf("Sent %zu raw bytes\n", len);

    return 0;
}

int raw_send_file(const raw_send_config_t *cfg, const char *filename) {
    FILE *fp;
    unsigned char *buffer;
    long file_size;
    size_t bytes_read;
    int result;

    if (cfg == NULL || filename == NULL) {
        return -1;
    }

    fp = fopen(filename, "rb");
    if (fp == NULL) {
        perror("fopen");
        return -1;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(fp);
        return -1;
    }

    file_size = ftell(fp);
    if (file_size < 0) {
        perror("ftell");
        fclose(fp);
        return -1;
    }

    rewind(fp);

    if (file_size == 0 || file_size > 65535) {
        fprintf(stderr, "For now, file must be 1 to 65535 bytes\n");
        fclose(fp);
        return -1;
    }

    buffer = malloc((size_t)file_size);
    if (buffer == NULL) {
        fprintf(stderr, "malloc failed\n");
        fclose(fp);
        return -1;
    }

    bytes_read = fread(buffer, 1, (size_t)file_size, fp);
    fclose(fp);

    if (bytes_read != (size_t)file_size) {
        fprintf(stderr, "Could not read whole file\n");
        free(buffer);
        return -1;
    }

    printf("Sending file \"%s\" (%ld bytes)\n", filename, file_size);

    result = raw_send_bytes(cfg, buffer, (size_t)file_size);

    free(buffer);

    return result;
}
// static int parse_u16(const char *s, uint16_t *out, uint16_t min, uint16_t max) {
//     char *end = NULL;
//     unsigned long value;

//     errno = 0;
//     value = strtoul(s, &end, 0);

//     if (errno != 0 || end == s || *end != '\0' || value < min || value > max)
//         return -1;

//     *out = (uint16_t)value;
//     return 0;
// }
