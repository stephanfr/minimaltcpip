#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <statistics_table>

#include "enum_set.h"

namespace minimaltcpip
{
    enum class stack_counters : uint32_t
    {
        FRAMES_RECEIVED = 0,
        FRAMES_NOT_FOR_US,
        UNKNOWN_ETHERTYPES,
        ARP_RECEIVED,
        ARP_MALFORMED,
        ARP_REQUESTS_SENT,
        ARP_REPLIES_SENT,
        ARP_PROBES_SENT,
        ARP_ANNOUNCEMENTS_SENT,
        ARP_FAILURES,
        ND_SOLICITATIONS_SENT,
        ND_ADVERTISEMENTS_SENT,
        ND_FAILURES,
        ROUTER_ADVERTISEMENTS,
        IPV6_ADDRESS_CONFLICTS,
        IPV6_ADDRESS_DISPUTES,
        ADDRESS_CONFLICTS,
        ADDRESS_RECHECKS,
        IP_RECEIVED,
        IP_MALFORMED,
        IP_FRAGMENTS_DROPPED,
        IP_REASSEMBLED,
        IP_REASSEMBLY_TIMEOUTS,
        IP_REASSEMBLY_EVICTIONS,
        IP_NOT_FOR_US,
        IP_UNKNOWN_PROTOCOLS,
        IP_SENT,
        IP_NO_ROUTE,
        IP_OVER_MTU,
        TRANSMIT_FAILURES,
        HELD_FRAMES_DROPPED,
        ICMP_RECEIVED,
        ICMP_MALFORMED,
        ICMP_ECHOES_ANSWERED,
        ICMP_ECHO_REPLIES,
        ICMP_ERRORS_RECEIVED,
        ICMP_ERRORS_SENT,
        ICMP_ERRORS_SUPPRESSED,
        ICMP_REDIRECTS_ACCEPTED,
        ICMP_REDIRECTS_IGNORED,
        UDP_RECEIVED,
        UDP_MALFORMED,
        UDP_NO_PORT,
        UDP_QUEUE_DROPS,
        UDP_SENT,
        TCP_RECEIVED,
        TCP_MALFORMED,
        TCP_SENT,
        TCP_RETRANSMITTED,
        TCP_FAST_RETRANSMITS,
        TCP_RESETS_SENT,
        TCP_RESETS_RECEIVED,
        TCP_CHALLENGE_ACKS,
        TCP_OUT_OF_ORDER,
        TCP_TIMEOUTS,
        TCP_CONNECTS,
        TCP_ACCEPTS,
        TCP_CONNECT_FAILURES,
        TCP_SYNS_DROPPED,
        TCP_ICMP_IGNORED,
        DHCP_MALFORMED,
        DHCP_LEASES,
        DHCP_RENEWALS,
        DHCP_LEASES_LOST,
        DHCPV6_MALFORMED,
        DHCPV6_LEASES,
        DHCPV6_RENEWALS,
        DHCPV6_LEASES_LOST,
        DNS_QUERIES_SENT,
        DNS_RESPONSES,
        DNS_RESPONSES_IGNORED,
        DNS_CACHE_HITS,
        COUNT
    };
} // namespace minimaltcpip

template <>
struct minstd::statistics_traits<minimaltcpip::stack_counters>
{
    using stack_counters = minimaltcpip::stack_counters;

    static constexpr array<minstd::statistic_descriptor<stack_counters>, static_cast<size_t>(stack_counters::COUNT)> DESCRIPTORS = {{
        {stack_counters::FRAMES_RECEIVED,         "frames_received",         "Frames the interfaces passed to the stack"},
        {stack_counters::FRAMES_NOT_FOR_US,       "frames_not_for_us",       "Frames that did not parse, or addressed to another host"},
        {stack_counters::UNKNOWN_ETHERTYPES,      "unknown_ethertypes",      "Frames of neither ARP nor an IP the interface has"},
        {stack_counters::ARP_RECEIVED,            "arp_received",            "ARP packets received"},
        {stack_counters::ARP_MALFORMED,           "arp_malformed",           "ARP packets that did not parse"},
        {stack_counters::ARP_REQUESTS_SENT,       "arp_requests_sent",       "ARP requests sent, retries included"},
        {stack_counters::ARP_REPLIES_SENT,        "arp_replies_sent",        "ARP replies sent for our addresses"},
        {stack_counters::ARP_PROBES_SENT,         "arp_probes_sent",         "Probes checking an address before it is used; only those the interface took"},
        {stack_counters::ARP_ANNOUNCEMENTS_SENT,  "arp_announcements_sent",  "Announcements claiming or defending an address"},
        {stack_counters::ARP_FAILURES,            "arp_failures",            "Addresses that never answered ARP"},
        {stack_counters::ND_SOLICITATIONS_SENT,   "nd_solicitations_sent",   "IPv6 neighbours asked for, retries and checks of our own addresses included"},
        {stack_counters::ND_ADVERTISEMENTS_SENT,  "nd_advertisements_sent",  "Answers to who has an IPv6 address of ours"},
        {stack_counters::ND_FAILURES,             "nd_failures",             "IPv6 neighbours that never answered, or stopped answering"},
        {stack_counters::ROUTER_ADVERTISEMENTS,   "router_advertisements",   "IPv6 routers' advertisements received"},
        {stack_counters::IPV6_ADDRESS_CONFLICTS,  "ipv6_address_conflicts",  "Another host had an IPv6 address we were checking"},
        {stack_counters::IPV6_ADDRESS_DISPUTES,   "ipv6_address_disputes",   "Claims by another host to an IPv6 address in use here, which was kept"},
        {stack_counters::ADDRESS_CONFLICTS,       "address_conflicts",       "Another host had a static IPv4 address, or took it"},
        {stack_counters::ADDRESS_RECHECKS,        "address_rechecks",        "Addresses in use, taken out of use to be checked again when the link came up"},
        {stack_counters::IP_RECEIVED,             "ip_received",             "IP datagrams received by the stack"},
        {stack_counters::IP_MALFORMED,            "ip_malformed",            "IP datagrams that did not parse, or from an invalid source"},
        {stack_counters::IP_FRAGMENTS_DROPPED,    "ip_fragments_dropped",    "Fragments malformed, contradicting those held, or of a datagram too long"},
        {stack_counters::IP_REASSEMBLED,          "ip_reassembled",          "Datagrams rebuilt from fragments"},
        {stack_counters::IP_REASSEMBLY_TIMEOUTS,  "ip_reassembly_timeouts",  "Datagrams whose fragments never all came"},
        {stack_counters::IP_REASSEMBLY_EVICTIONS, "ip_reassembly_evictions", "Datagrams discarded to make room for another"},
        {stack_counters::IP_NOT_FOR_US,           "ip_not_for_us",           "IP datagrams for an address that isn't ours"},
        {stack_counters::IP_UNKNOWN_PROTOCOLS,    "ip_unknown_protocols",    "IP datagrams of neither ICMP, UDP nor TCP"},
        {stack_counters::IP_SENT,                 "ip_sent",                 "IP datagrams the stack handed to an interface"},
        {stack_counters::IP_NO_ROUTE,             "ip_no_route",             "Datagrams that couldn't be sent: a bad destination, no link up, or no gateway for it"},
        {stack_counters::IP_OVER_MTU,             "ip_over_mtu",             "Datagrams larger than the interface carries, never fragmented"},
        {stack_counters::TRANSMIT_FAILURES,       "transmit_failures",       "Frames the interface refused: link down, ring full or driver failed"},
        {stack_counters::HELD_FRAMES_DROPPED,     "held_frames_dropped",     "Frames waiting for the next hop's hardware address: a newer one needed the room, it never answered, or the link changed"},
        {stack_counters::ICMP_RECEIVED,           "icmp_received",           "ICMP messages received"},
        {stack_counters::ICMP_MALFORMED,          "icmp_malformed",          "ICMP messages that did not parse"},
        {stack_counters::ICMP_ECHOES_ANSWERED,    "icmp_echoes_answered",    "ICMP echo requests the stack answered"},
        {stack_counters::ICMP_ECHO_REPLIES,       "icmp_echo_replies",       "ICMP echo replies that matched an echo of ours"},
        {stack_counters::ICMP_ERRORS_RECEIVED,    "icmp_errors_received",    "ICMP destination unreachable, time exceeded and parameter problem messages received"},
        {stack_counters::ICMP_ERRORS_SENT,        "icmp_errors_sent",        "ICMP errors the stack sent"},
        {stack_counters::ICMP_ERRORS_SUPPRESSED,  "icmp_errors_suppressed",  "ICMP errors rate-limited, or to a next hop whose hardware address isn't known"},
        {stack_counters::ICMP_REDIRECTS_ACCEPTED, "icmp_redirects_accepted", "ICMP redirects applied to the route cache"},
        {stack_counters::ICMP_REDIRECTS_IGNORED,  "icmp_redirects_ignored",  "ICMP redirects not from the current first hop, or naming no usable gateway"},
        {stack_counters::UDP_RECEIVED,            "udp_received",            "UDP datagrams received for the stack, malformed ones included"},
        {stack_counters::UDP_MALFORMED,           "udp_malformed",           "UDP datagrams that did not parse"},
        {stack_counters::UDP_NO_PORT,             "udp_no_port",             "UDP datagrams for a port nothing owns"},
        {stack_counters::UDP_QUEUE_DROPS,         "udp_queue_drops",         "UDP datagrams for a socket whose queue was full"},
        {stack_counters::UDP_SENT,                "udp_sent",                "UDP datagrams the stack sent: DHCP, DNS and sockets"},
        {stack_counters::TCP_RECEIVED,            "tcp_received",            "TCP segments received for the stack, malformed ones included"},
        {stack_counters::TCP_MALFORMED,           "tcp_malformed",           "TCP segments that did not parse"},
        {stack_counters::TCP_SENT,                "tcp_sent",                "TCP segments the stack sent, retransmissions and resets included"},
        {stack_counters::TCP_RETRANSMITTED,       "tcp_retransmitted",       "TCP segments sent again after the retransmission timer ran out"},
        {stack_counters::TCP_FAST_RETRANSMITS,    "tcp_fast_retransmits",    "TCP segments sent again on duplicate or partial ACKs (RFC 5681, RFC 6582)"},
        {stack_counters::TCP_RESETS_SENT,         "tcp_resets_sent",         "TCP resets the stack sent"},
        {stack_counters::TCP_RESETS_RECEIVED,     "tcp_resets_received",     "TCP resets that ended a connection"},
        {stack_counters::TCP_CHALLENGE_ACKS,      "tcp_challenge_acks",      "ACKs sent to check a RST, SYN or ACK that might be forged (RFC 5961)"},
        {stack_counters::TCP_OUT_OF_ORDER,        "tcp_out_of_order",        "TCP segments that arrived past a gap"},
        {stack_counters::TCP_TIMEOUTS,            "tcp_timeouts",            "TCP connections that gave up retransmitting"},
        {stack_counters::TCP_CONNECTS,            "tcp_connects",            "TCP connections this end opened that the peer accepted"},
        {stack_counters::TCP_ACCEPTS,             "tcp_accepts",             "TCP connections whose handshake with a listener finished"},
        {stack_counters::TCP_CONNECT_FAILURES,    "tcp_connect_failures",    "TCP connections that ended before their handshake finished"},
        {stack_counters::TCP_SYNS_DROPPED,        "tcp_syns_dropped",        "SYNs to a listener, or half-open connections, dropped for want of a slot"},
        {stack_counters::TCP_ICMP_IGNORED,        "tcp_icmp_ignored",        "ICMP errors quoting a TCP segment its connection does not have in flight (RFC 5927)"},
        {stack_counters::DHCP_MALFORMED,          "dhcp_malformed",          "DHCP messages that did not parse"},
        {stack_counters::DHCP_LEASES,             "dhcp_leases",             "DHCP leases acquired, renewals that moved the address included"},
        {stack_counters::DHCP_RENEWALS,           "dhcp_renewals",           "DHCP leases renewed"},
        {stack_counters::DHCP_LEASES_LOST,        "dhcp_leases_lost",        "DHCP leases lost"},
        {stack_counters::DHCPV6_MALFORMED,        "dhcpv6_malformed",        "DHCPv6 messages that did not parse"},
        {stack_counters::DHCPV6_LEASES,           "dhcpv6_leases",           "DHCPv6 leases acquired, moved, or confirmed when the link came up"},
        {stack_counters::DHCPV6_RENEWALS,         "dhcpv6_renewals",         "DHCPv6 leases renewed"},
        {stack_counters::DHCPV6_LEASES_LOST,      "dhcpv6_leases_lost",      "DHCPv6 leases lost, declined ones included"},
        {stack_counters::DNS_QUERIES_SENT,        "dns_queries_sent",        "DNS queries sent, retries included"},
        {stack_counters::DNS_RESPONSES,           "dns_responses",           "DNS responses that answered a lookup of ours"},
        {stack_counters::DNS_RESPONSES_IGNORED,   "dns_responses_ignored",   "DNS responses malformed, or for no lookup of ours"},
        {stack_counters::DNS_CACHE_HITS,          "dns_cache_hits",          "Lookups answered from the cache"},
    }};
};

namespace minimaltcpip
{
    using stack_statistics = minstd::statistics_table<stack_counters>;

    //  Counters one packet or one step bumps, each by one.

    using counter_set = enum_set<stack_counters, uint64_t, 2>;

    static_assert(static_cast<uint32_t>(stack_counters::COUNT) <= counter_set::CAPACITY);
} // namespace minimaltcpip
