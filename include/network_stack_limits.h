// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <chrono>

//  Every value in the stack meant to be tuned, in one place.  Change a value here and nowhere else: each component
//      keeps its own name for it (arp_cache::ENTRIES, network_stack::MAX_ECHOES), defined from this header.
//
//  This header includes nothing from the stack, so any header can include it.

namespace minimaltcpip::network_stack_limits
{
    using minstd::chrono::milliseconds;
    using minstd::chrono::seconds;

    //  Interfaces

    inline constexpr uint32_t MAX_NETWORK_INTERFACES = 4;
    inline constexpr uint32_t MAX_NETWORK_INTERFACE_BINDINGS = MAX_NETWORK_INTERFACES;     //  one per interface

    //  Pings, lookups and sockets

    inline constexpr uint32_t MAX_ECHOES = 8;
    inline constexpr milliseconds MAX_ECHO_TIMEOUT{60000};       //  the longest an echo waits for its reply
    inline constexpr uint32_t MAX_LOOKUPS = 4;
    inline constexpr uint32_t MAX_UDP_SOCKETS = 4;
    inline constexpr uint32_t UDP_QUEUE_DEPTH = 4;               //  datagrams waiting on each socket
    inline constexpr uint16_t FIRST_EPHEMERAL_PORT = 49152;      //  through 65535

    //  ARP, per interface

    inline constexpr uint32_t ARP_CACHE_ENTRIES = 16;
    inline constexpr uint32_t ARP_OTHERS_ENTRIES = 4;            //  of those, the most other hosts can take from ours
    inline constexpr milliseconds ARP_RETRY_INTERVAL{1000};
    inline constexpr uint32_t ARP_MAX_REQUESTS = 3;
    inline constexpr milliseconds ARP_LIFETIME{300000};
    inline constexpr uint32_t MAX_HELD_FRAMES = 4;               //  waiting for ARP, across every interface, besides one reply

    //  IPv4 and ICMP

    inline constexpr uint8_t  IPV4_DEFAULT_TTL = 64;
    inline constexpr uint32_t IPV4_REASSEMBLY_DATAGRAMS = 4;     //  reassembled at once
    inline constexpr milliseconds IPV4_REASSEMBLY_TIMEOUT{60000};
    inline constexpr uint32_t ROUTE_CACHE_ENTRIES = 8;           //  routes learned from ICMP redirects
    inline constexpr milliseconds ROUTE_LIFETIME{600000};
    inline constexpr uint32_t PATH_MTU_CACHE_ENTRIES = 8;        //  path MTUs learned from ICMP "fragmentation needed"
    inline constexpr milliseconds PATH_MTU_LIFETIME{600000};     //  then the path may have grown again (RFC 1191 6.3)
    inline constexpr milliseconds ICMP_ERROR_INTERVAL{100};      //  the least time between two errors the stack sends

    //  TCP

    inline constexpr uint32_t MAX_TCP_CONNECTIONS = 8;           //  accepted, connected and half-open together
    inline constexpr uint32_t MAX_TCP_LISTENERS = 4;
    inline constexpr size_t   MAX_TCP_READ = 2048;               //  the most one receive() returns
    inline constexpr size_t   TCP_SEND_BUFFER = 16384;           //  each connection's
    inline constexpr size_t   TCP_RECEIVE_BUFFER = 16384;        //  each connection's: the most window it offers
    inline constexpr milliseconds TCP_CHALLENGE_ACK_INTERVAL{100};   //  the least time between a connection's challenge ACKs
    inline constexpr milliseconds TCP_TIME_WAIT{60000};          //  2 MSL, with an MSL of 30 s
    inline constexpr uint32_t TCP_TIME_WAIT_ENTRIES = 32;        //  connections in TIME-WAIT, which hold no buffers
    inline constexpr milliseconds TCP_FIN_WAIT_2_TIMEOUT{60000}; //  a closed connection's wait for the peer's FIN
    inline constexpr milliseconds TCP_MIN_RTO{1000};             //  RFC 6298 2.4
    inline constexpr milliseconds TCP_MAX_RTO{60000};            //  RFC 6298 2.5
    inline constexpr uint32_t TCP_R1 = 3;                        //  retransmissions of a segment before the application hears
    inline constexpr milliseconds TCP_R2{100000};                //  a connection's default for giving up (RFC 9293 3.8.3)
    inline constexpr milliseconds TCP_SYN_R2{180000};            //  the least for a SYN: RFC 9293 MUST-23
    inline constexpr milliseconds TCP_DELAYED_ACK{200};          //  the longest an ACK waits: RFC 9293 MUST-40 allows 0.5 s
    inline constexpr milliseconds TCP_SWS_OVERRIDE{200};         //  the longest a small window's worth waits (RFC 9293 3.8.6.2.1)
    inline constexpr size_t   TCP_OUT_OF_ORDER_RANGES = 4;       //  of text past a gap that a connection keeps

    //  DNS

    inline constexpr uint32_t DNS_CACHE_ENTRIES = 16;
    inline constexpr seconds DNS_MAX_TTL{86400};                 //  longer TTLs are cut to this
    inline constexpr milliseconds DNS_RETRY_INTERVAL{2000};
    inline constexpr uint32_t DNS_ATTEMPTS = 3;

    //  DHCP

    inline constexpr uint32_t DHCP_MAX_REQUESTS = 4;             //  REQUESTs after an offer before starting over
    inline constexpr uint32_t DHCP_MAX_REBOOT_REQUESTS = 2;      //  REQUESTs for the previous address before discovering

    //  Diagnostics

    inline constexpr size_t   FRAME_TRACE_BYTES = 96;            //  of each frame `net trace` records

    //  Derived from the values above, not tuned directly.

    inline constexpr uint32_t MAX_CONTROL_BLOCKS =
        MAX_ECHOES + MAX_LOOKUPS + MAX_UDP_SOCKETS + MAX_NETWORK_INTERFACE_BINDINGS + MAX_TCP_CONNECTIONS + MAX_TCP_LISTENERS;
    inline constexpr uint32_t COMPLETION_CAPACITY = 2 * MAX_CONTROL_BLOCKS;

    static_assert(MAX_NETWORK_INTERFACE_BINDINGS >= 1);
    static_assert(FIRST_EPHEMERAL_PORT >= 1024, "below 1024 are the well-known ports");
    static_assert((IPV4_REASSEMBLY_TIMEOUT >= seconds(60)) && (IPV4_REASSEMBLY_TIMEOUT <= seconds(120)), "RFC 1122 3.3.2: 60 to 120 s");
    static_assert((ARP_OTHERS_ENTRIES >= 1) && (ARP_OTHERS_ENTRIES < ARP_CACHE_ENTRIES));
    static_assert((ARP_MAX_REQUESTS >= 1) && (DNS_ATTEMPTS >= 1) && (DHCP_MAX_REQUESTS >= 1));
} // namespace minimaltcpip::network_stack_limits
