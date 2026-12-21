// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <chrono>

//  Every value in the stack meant to be tuned, in one place.  Each component keeps its own name for it
//      (arp_cache::ENTRIES, network_stack::MAX_ECHOES), defined from network_stack_limits.
//
//  To change one, put a minimaltcpip_config.h on the include path that derives minimaltcpip::configured_limits from
//      default_limits and declares again only what changes.  The library and everything that includes its headers must
//      be built with the same one: network_stack::create() refuses a stack whose caller saw other limits.
//
//      namespace minimaltcpip
//      {
//          struct configured_limits : default_limits
//          {
//              static constexpr uint32_t MAX_TCP_CONNECTIONS = 2;
//              static constexpr size_t   TCP_SEND_BUFFER = 4096;
//          };
//      }
//
//  This header includes nothing from the stack, so any header can include it.

namespace minimaltcpip
{
    struct default_limits
    {
        using milliseconds = minstd::chrono::milliseconds;
        using seconds = minstd::chrono::seconds;

        //  Interfaces, each with one IPv4 address

        static constexpr uint32_t MAX_NETWORK_INTERFACES = 4;
        static constexpr uint32_t IPV6_ADDRESSES = 4;                   //  of each interface, the link-local one included

        //  Pings, lookups and sockets

        static constexpr uint32_t MAX_ECHOES = 8;                       //  a power of two
        static constexpr milliseconds MAX_ECHO_TIMEOUT{60000};          //  the longest an echo waits for its reply
        static constexpr uint32_t MAX_LOOKUPS = 4;
        static constexpr uint32_t MAX_UDP_SOCKETS = 4;
        static constexpr uint32_t UDP_QUEUE_DEPTH = 4;                  //  datagrams waiting on each socket
        static constexpr uint16_t FIRST_EPHEMERAL_PORT = 49152;         //  through 65535

        //  ARP, per interface

        static constexpr uint32_t ARP_CACHE_ENTRIES = 16;
        static constexpr uint32_t ARP_OTHERS_ENTRIES = 4;               //  of those, the most other hosts can take from ours
        static constexpr milliseconds ARP_RETRY_INTERVAL{1000};
        static constexpr uint32_t ARP_MAX_REQUESTS = 3;
        static constexpr milliseconds ARP_LIFETIME{300000};
        static constexpr uint32_t MAX_HELD_FRAMES = 4;                  //  waiting for ARP, across every interface, besides one reply

        //  Neighbour Discovery, per interface

        static constexpr uint32_t IPV6_NEIGHBOURS = 16;
        static constexpr uint32_t IPV6_OTHERS_NEIGHBOURS = 4;           //  of those, the most other hosts can take from ours
        static constexpr uint32_t IPV6_ROUTERS = 2;                     //  that advertise themselves
        static constexpr uint32_t IPV6_PREFIXES = 4;                    //  on the link
        static constexpr uint32_t IPV6_DNS_SERVERS = 2;                 //  that routers advertise

        //  IPv4 and ICMP

        static constexpr uint8_t  IPV4_DEFAULT_TTL = 64;
        static constexpr uint32_t IPV4_REASSEMBLY_DATAGRAMS = 4;        //  reassembled at once, of either family
        static constexpr milliseconds IPV4_REASSEMBLY_TIMEOUT{60000};
        static constexpr uint32_t ROUTE_CACHE_ENTRIES = 8;              //  routes learned from ICMP redirects
        static constexpr milliseconds ROUTE_LIFETIME{600000};
        static constexpr uint32_t PATH_MTU_CACHE_ENTRIES = 8;           //  path MTUs learned from ICMP "fragmentation needed"
        static constexpr milliseconds PATH_MTU_LIFETIME{600000};        //  then the path may have grown again (RFC 1191 6.3)
        static constexpr milliseconds ICMP_ERROR_INTERVAL{100};         //  the least time between two errors the stack sends

        //  TCP

        static constexpr uint32_t MAX_TCP_CONNECTIONS = 8;              //  accepted, connected and half-open together
        static constexpr uint32_t MAX_TCP_LISTENERS = 4;
        static constexpr size_t   MAX_TCP_READ = 2048;                  //  the most one receive() returns
        static constexpr size_t   TCP_SEND_BUFFER = 16384;              //  each connection's, unless create() is given other sizes
        static constexpr size_t   TCP_RECEIVE_BUFFER = 16384;           //  the same: the most window it offers, if the peer scales
                                                                        //      windows, else 64 KB
        static constexpr milliseconds TCP_CHALLENGE_ACK_INTERVAL{100};  //  the least time between a connection's challenge ACKs, and
                                                                        //      between its answers to empty segments it refuses
        static constexpr milliseconds TCP_TIME_WAIT{120000};            //  2 MSL, with an MSL of 60 s
        static constexpr uint32_t TCP_TIME_WAIT_ENTRIES = 32;           //  connections in TIME-WAIT, which hold no buffers
        static constexpr milliseconds TCP_FIN_WAIT_2_TIMEOUT{60000};    //  a closed connection's wait for the peer's FIN
        static constexpr milliseconds TCP_MIN_RTO{1000};                //  RFC 6298 2.4
        static constexpr milliseconds TCP_MAX_RTO{60000};               //  RFC 6298 2.5
        static constexpr uint32_t TCP_R1 = 3;                           //  retransmissions of a segment before the application hears
        static constexpr milliseconds TCP_R2{100000};                   //  a connection's default for giving up (RFC 9293 3.8.3)
        static constexpr milliseconds TCP_SYN_R2{180000};               //  the least for a SYN: RFC 9293 MUST-23
        static constexpr milliseconds TCP_DELAYED_ACK{200};             //  the longest an ACK waits: RFC 9293 MUST-40 allows 0.5 s
        static constexpr milliseconds TCP_SWS_OVERRIDE{200};            //  the longest a small window's worth waits (RFC 9293 3.8.6.2.1)
        static constexpr size_t   TCP_OUT_OF_ORDER_RANGES = 4;          //  of text past a gap that a connection keeps
        static constexpr size_t   TCP_SACK_RANGES = 16;                 //  that a connection remembers its peer holds past a gap

        //  DNS

        static constexpr uint32_t DNS_CACHE_ENTRIES = 16;
        static constexpr seconds DNS_MAX_TTL{86400};                    //  longer TTLs are cut to this
        static constexpr seconds DNS_MAX_NEGATIVE_TTL{300};             //  that a name has no address is kept no longer (RFC 2308 5)
        static constexpr milliseconds DNS_RETRY_INTERVAL{2000};
        static constexpr milliseconds DNS_RESOLUTION_DELAY{50};         //  the wait for one family's answer once the other's came (RFC 8305 3)
        static constexpr uint32_t DNS_ATTEMPTS = 3;

        //  DHCP

        static constexpr uint32_t DHCP_MAX_REQUESTS = 4;                //  REQUESTs after an offer before starting over
        static constexpr uint32_t DHCP_MAX_REBOOT_REQUESTS = 2;         //  REQUESTs for the previous address before discovering

        //  Diagnostics

        static constexpr size_t   FRAME_TRACE_BYTES = 96;               //  of each frame `net trace` records
    };
} // namespace minimaltcpip

#if __has_include(<minimaltcpip_config.h>)
#include <minimaltcpip_config.h>
#else
namespace minimaltcpip
{
    struct configured_limits : default_limits
    {
    };
} // namespace minimaltcpip
#endif

namespace minimaltcpip::network_stack_limits
{
    using minstd::chrono::milliseconds;
    using minstd::chrono::seconds;

    using limits = configured_limits;

    inline constexpr uint32_t MAX_NETWORK_INTERFACES = limits::MAX_NETWORK_INTERFACES;
    inline constexpr uint32_t MAX_NETWORK_INTERFACE_BINDINGS = MAX_NETWORK_INTERFACES;
    inline constexpr uint32_t IPV6_ADDRESSES = limits::IPV6_ADDRESSES;

    inline constexpr uint32_t MAX_ECHOES = limits::MAX_ECHOES;
    inline constexpr milliseconds MAX_ECHO_TIMEOUT = limits::MAX_ECHO_TIMEOUT;
    inline constexpr uint32_t MAX_LOOKUPS = limits::MAX_LOOKUPS;
    inline constexpr uint32_t MAX_UDP_SOCKETS = limits::MAX_UDP_SOCKETS;
    inline constexpr uint32_t UDP_QUEUE_DEPTH = limits::UDP_QUEUE_DEPTH;
    inline constexpr uint16_t FIRST_EPHEMERAL_PORT = limits::FIRST_EPHEMERAL_PORT;

    inline constexpr uint32_t ARP_CACHE_ENTRIES = limits::ARP_CACHE_ENTRIES;
    inline constexpr uint32_t ARP_OTHERS_ENTRIES = limits::ARP_OTHERS_ENTRIES;
    inline constexpr milliseconds ARP_RETRY_INTERVAL = limits::ARP_RETRY_INTERVAL;
    inline constexpr uint32_t ARP_MAX_REQUESTS = limits::ARP_MAX_REQUESTS;
    inline constexpr milliseconds ARP_LIFETIME = limits::ARP_LIFETIME;
    inline constexpr uint32_t MAX_HELD_FRAMES = limits::MAX_HELD_FRAMES;

    inline constexpr uint32_t IPV6_NEIGHBOURS = limits::IPV6_NEIGHBOURS;
    inline constexpr uint32_t IPV6_OTHERS_NEIGHBOURS = limits::IPV6_OTHERS_NEIGHBOURS;
    inline constexpr uint32_t IPV6_ROUTERS = limits::IPV6_ROUTERS;
    inline constexpr uint32_t IPV6_PREFIXES = limits::IPV6_PREFIXES;
    inline constexpr uint32_t IPV6_DNS_SERVERS = limits::IPV6_DNS_SERVERS;

    inline constexpr uint8_t  IPV4_DEFAULT_TTL = limits::IPV4_DEFAULT_TTL;
    inline constexpr uint32_t IPV4_REASSEMBLY_DATAGRAMS = limits::IPV4_REASSEMBLY_DATAGRAMS;
    inline constexpr milliseconds IPV4_REASSEMBLY_TIMEOUT = limits::IPV4_REASSEMBLY_TIMEOUT;
    inline constexpr uint32_t ROUTE_CACHE_ENTRIES = limits::ROUTE_CACHE_ENTRIES;
    inline constexpr milliseconds ROUTE_LIFETIME = limits::ROUTE_LIFETIME;
    inline constexpr uint32_t PATH_MTU_CACHE_ENTRIES = limits::PATH_MTU_CACHE_ENTRIES;
    inline constexpr milliseconds PATH_MTU_LIFETIME = limits::PATH_MTU_LIFETIME;
    inline constexpr milliseconds ICMP_ERROR_INTERVAL = limits::ICMP_ERROR_INTERVAL;

    inline constexpr uint32_t MAX_TCP_CONNECTIONS = limits::MAX_TCP_CONNECTIONS;
    inline constexpr uint32_t MAX_TCP_LISTENERS = limits::MAX_TCP_LISTENERS;
    inline constexpr size_t   MAX_TCP_READ = limits::MAX_TCP_READ;
    inline constexpr size_t   TCP_SEND_BUFFER = limits::TCP_SEND_BUFFER;
    inline constexpr size_t   TCP_RECEIVE_BUFFER = limits::TCP_RECEIVE_BUFFER;
    inline constexpr milliseconds TCP_CHALLENGE_ACK_INTERVAL = limits::TCP_CHALLENGE_ACK_INTERVAL;
    inline constexpr milliseconds TCP_TIME_WAIT = limits::TCP_TIME_WAIT;
    inline constexpr uint32_t TCP_TIME_WAIT_ENTRIES = limits::TCP_TIME_WAIT_ENTRIES;
    inline constexpr milliseconds TCP_FIN_WAIT_2_TIMEOUT = limits::TCP_FIN_WAIT_2_TIMEOUT;
    inline constexpr milliseconds TCP_MIN_RTO = limits::TCP_MIN_RTO;
    inline constexpr milliseconds TCP_MAX_RTO = limits::TCP_MAX_RTO;
    inline constexpr uint32_t TCP_R1 = limits::TCP_R1;
    inline constexpr milliseconds TCP_R2 = limits::TCP_R2;
    inline constexpr milliseconds TCP_SYN_R2 = limits::TCP_SYN_R2;
    inline constexpr milliseconds TCP_DELAYED_ACK = limits::TCP_DELAYED_ACK;
    inline constexpr milliseconds TCP_SWS_OVERRIDE = limits::TCP_SWS_OVERRIDE;
    inline constexpr size_t   TCP_OUT_OF_ORDER_RANGES = limits::TCP_OUT_OF_ORDER_RANGES;
    inline constexpr size_t   TCP_SACK_RANGES = limits::TCP_SACK_RANGES;

    inline constexpr uint32_t DNS_CACHE_ENTRIES = limits::DNS_CACHE_ENTRIES;
    inline constexpr seconds DNS_MAX_TTL = limits::DNS_MAX_TTL;
    inline constexpr seconds DNS_MAX_NEGATIVE_TTL = limits::DNS_MAX_NEGATIVE_TTL;
    inline constexpr milliseconds DNS_RETRY_INTERVAL = limits::DNS_RETRY_INTERVAL;
    inline constexpr milliseconds DNS_RESOLUTION_DELAY = limits::DNS_RESOLUTION_DELAY;
    inline constexpr uint32_t DNS_ATTEMPTS = limits::DNS_ATTEMPTS;

    inline constexpr uint32_t DHCP_MAX_REQUESTS = limits::DHCP_MAX_REQUESTS;
    inline constexpr uint32_t DHCP_MAX_REBOOT_REQUESTS = limits::DHCP_MAX_REBOOT_REQUESTS;

    inline constexpr size_t   FRAME_TRACE_BYTES = limits::FRAME_TRACE_BYTES;

    inline constexpr uint32_t MAX_CONTROL_BLOCKS =
        MAX_ECHOES + MAX_LOOKUPS + MAX_UDP_SOCKETS + MAX_NETWORK_INTERFACE_BINDINGS + MAX_TCP_CONNECTIONS + MAX_TCP_LISTENERS;

    //  FNV-1a over every value, in order.  Two builds that differ in any value differ here, but for a hash collision.

    template <typename... Values>
    constexpr uint32_t signature_of( Values... values ) noexcept
    {
        const uint64_t all[] = {static_cast<uint64_t>(values)...};
        uint32_t hash = 2166136261U;

        for (const uint64_t value : all)
        {
            for (uint32_t shift = 0; shift < 64; shift += 8)
            {
                hash = (hash ^ static_cast<uint8_t>(value >> shift)) * 16777619U;
            }
        }

        return hash;
    }

    inline constexpr uint32_t SIGNATURE = signature_of(
        MAX_NETWORK_INTERFACES, IPV6_ADDRESSES, MAX_ECHOES, MAX_ECHO_TIMEOUT.count(), MAX_LOOKUPS, MAX_UDP_SOCKETS, UDP_QUEUE_DEPTH, FIRST_EPHEMERAL_PORT,
        ARP_CACHE_ENTRIES, ARP_OTHERS_ENTRIES, ARP_RETRY_INTERVAL.count(), ARP_MAX_REQUESTS, ARP_LIFETIME.count(), MAX_HELD_FRAMES,
        IPV6_NEIGHBOURS, IPV6_OTHERS_NEIGHBOURS, IPV6_ROUTERS, IPV6_PREFIXES, IPV6_DNS_SERVERS,
        IPV4_DEFAULT_TTL, IPV4_REASSEMBLY_DATAGRAMS, IPV4_REASSEMBLY_TIMEOUT.count(), ROUTE_CACHE_ENTRIES, ROUTE_LIFETIME.count(),
        PATH_MTU_CACHE_ENTRIES, PATH_MTU_LIFETIME.count(), ICMP_ERROR_INTERVAL.count(), MAX_TCP_CONNECTIONS, MAX_TCP_LISTENERS, MAX_TCP_READ,
        TCP_SEND_BUFFER, TCP_RECEIVE_BUFFER, TCP_CHALLENGE_ACK_INTERVAL.count(), TCP_TIME_WAIT.count(), TCP_TIME_WAIT_ENTRIES,
        TCP_FIN_WAIT_2_TIMEOUT.count(), TCP_MIN_RTO.count(), TCP_MAX_RTO.count(), TCP_R1, TCP_R2.count(), TCP_SYN_R2.count(),
        TCP_DELAYED_ACK.count(), TCP_SWS_OVERRIDE.count(), TCP_OUT_OF_ORDER_RANGES, TCP_SACK_RANGES, DNS_CACHE_ENTRIES, DNS_MAX_TTL.count(),
        DNS_MAX_NEGATIVE_TTL.count(), DNS_RETRY_INTERVAL.count(), DNS_RESOLUTION_DELAY.count(), DNS_ATTEMPTS, DHCP_MAX_REQUESTS,
        DHCP_MAX_REBOOT_REQUESTS, FRAME_TRACE_BYTES);

    static_assert(MAX_NETWORK_INTERFACES >= 1);
    static_assert(IPV6_ADDRESSES >= 2, "a link-local address, and one to reach past the link");
    static_assert((MAX_ECHOES >= 1) && ((MAX_ECHOES & (MAX_ECHOES - 1)) == 0), "an echo's slot must survive its identifier wrapping");
    static_assert((MAX_LOOKUPS >= 1) && (MAX_UDP_SOCKETS >= 1) && (UDP_QUEUE_DEPTH >= 1));
    static_assert(FIRST_EPHEMERAL_PORT >= 1024, "below 1024 are the well-known ports");
    static_assert((ARP_OTHERS_ENTRIES >= 1) && (ARP_OTHERS_ENTRIES < ARP_CACHE_ENTRIES));
    static_assert((IPV6_OTHERS_NEIGHBOURS >= 1) && (IPV6_OTHERS_NEIGHBOURS < IPV6_NEIGHBOURS));
    static_assert((IPV6_ROUTERS >= 1) && (IPV6_PREFIXES >= 1) && (IPV6_DNS_SERVERS >= 1));
    static_assert((ARP_MAX_REQUESTS >= 1) && (DNS_ATTEMPTS >= 1) && (DHCP_MAX_REQUESTS >= 1));
    static_assert(DNS_RESOLUTION_DELAY < DNS_RETRY_INTERVAL, "an address found is used before its query would be sent again");
    static_assert(ARP_LIFETIME > ARP_MAX_REQUESTS * ARP_RETRY_INTERVAL, "a host in use is asked again before its entry expires");
    static_assert((IPV4_REASSEMBLY_TIMEOUT >= seconds(60)) && (IPV4_REASSEMBLY_TIMEOUT <= seconds(120)), "RFC 1122 3.3.2: 60 to 120 s");
    static_assert((MAX_TCP_CONNECTIONS >= 1) && (MAX_TCP_CONNECTIONS <= 32), "the network task keeps a bit per connection");
    static_assert((MAX_TCP_READ >= 1) && (2 * MAX_TCP_READ <= TCP_RECEIVE_BUFFER), "what is being read must not close the window");
    static_assert((TCP_SEND_BUFFER >= 1) && (TCP_RECEIVE_BUFFER >= 1));
    static_assert((TCP_OUT_OF_ORDER_RANGES >= 1) && (TCP_SACK_RANGES >= 1));
    static_assert(TCP_MIN_RTO <= TCP_MAX_RTO);
    static_assert((TCP_TIME_WAIT > TCP_MAX_RTO) && (TCP_TIME_WAIT > TCP_R2), "a FIN sent again before R2 finds its peer still in TIME-WAIT");
    static_assert(TCP_SYN_R2 >= milliseconds(180000), "RFC 9293 MUST-23");
} // namespace minimaltcpip::network_stack_limits

namespace minimaltcpip
{
    //  The size of each TCP connection's send and receive buffers, which network_stack::create() takes.

    struct tcp_buffer_sizes
    {
        size_t              send_ = network_stack_limits::TCP_SEND_BUFFER;
        size_t              receive_ = network_stack_limits::TCP_RECEIVE_BUFFER;
    };
} // namespace minimaltcpip
