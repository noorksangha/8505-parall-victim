#ifndef PORT_KNOCK_H
#define PORT_KNOCK_H

int send_port_knock_sequence(
    const char *dst_ip,
    const int *ports,
    int port_count
);

/**
 * Stealthy port knocking using pcap (no open ports).
 * 
 * @param interface       Network interface to listen on (e.g. "lo" or "eth0")
 * @param expected_src_ip IP address of the commander (only knocks from this IP are accepted)
 * @param ports           Array of knock ports (e.g. {7001, 7002, 7003})
 * @param port_count      Number of ports in the array
 */
int wait_for_port_knock_sequence(
    const char *interface,
    const char *expected_src_ip,
    const int *ports,
    int port_count
);

#endif