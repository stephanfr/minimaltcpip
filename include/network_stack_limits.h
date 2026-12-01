// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

//  Every value in the stack meant to be tuned, in one place.  Change a value here and nowhere else: each component
//      keeps its own name for it (arp_cache::ENTRIES, network_stack::MAX_ECHOES), defined from this header.
//
//  This header includes nothing from the stack, so any header can include it.

namespace minimaltcpip::network_stack_limits
{
    //  Interfaces

    inline constexpr uint32_t MAX_NETWORK_INTERFACES = 4;
    inline constexpr uint32_t MAX_NETWORK_INTERFACE_BINDINGS = MAX_NETWORK_INTERFACES;     //  one per interface

    //  Pings, lookups and sockets

    inline constexpr uint32_t MAX_ECHOES = 8;
    inline constexpr uint32_t MAX_LOOKUPS = 4;
    inline constexpr uint32_t MAX_UDP_SOCKETS = 4;
    inline constexpr uint32_t UDP_QUEUE_DEPTH = 4;               //  datagrams waiting on each socket
    inline constexpr uint16_t FIRST_EPHEMERAL_PORT = 49152;      //  through 65535

    //  ARP, per interface

    inline constexpr uint32_t ARP_CACHE_ENTRIES = 16;
    inline constexpr uint32_t ARP_OTHERS_ENTRIES = 4;            //  of those, the most other hosts can take from ours
    inline constexpr uint64_t ARP_RETRY_MS = 1000;
    inline constexpr uint32_t ARP_MAX_REQUESTS = 3;
    inline constexpr uint64_t ARP_LIFETIME_MS = 300000;
    inline constexpr uint32_t MAX_HELD_FRAMES = 4;               //  waiting for ARP, across every interface, besides one reply

    //  IPv4 and ICMP

    inline constexpr uint8_t  IPV4_DEFAULT_TTL = 64;
    inline constexpr uint32_t IPV4_REASSEMBLY_DATAGRAMS = 4;     //  reassembled at once
    inline constexpr uint64_t IPV4_REASSEMBLY_TIMEOUT_MS = 60000;
    inline constexpr uint32_t ROUTE_CACHE_ENTRIES = 8;           //  routes learned from ICMP redirects
    inline constexpr uint64_t ROUTE_LIFETIME_MS = 600000;
    inline constexpr uint64_t ICMP_ERROR_INTERVAL_MS = 100;      //  the least time between two errors the stack sends

    //  DNS

    inline constexpr uint32_t DNS_CACHE_ENTRIES = 16;
    inline constexpr uint32_t DNS_MAX_TTL_SECONDS = 86400;       //  longer TTLs are cut to this
    inline constexpr uint64_t DNS_RETRY_MS = 2000;
    inline constexpr uint32_t DNS_ATTEMPTS = 3;

    //  DHCP

    inline constexpr uint32_t DHCP_MAX_REQUESTS = 4;             //  REQUESTs after an offer before starting over
    inline constexpr uint32_t DHCP_MAX_REBOOT_REQUESTS = 2;      //  REQUESTs for the previous address before discovering

    //  Diagnostics

    inline constexpr size_t   FRAME_TRACE_BYTES = 96;            //  of each frame `net trace` records

    //  Derived from the values above, not tuned directly.

    inline constexpr uint32_t MAX_CONTROL_BLOCKS = MAX_ECHOES + MAX_LOOKUPS + MAX_UDP_SOCKETS + MAX_NETWORK_INTERFACE_BINDINGS;
    inline constexpr uint32_t COMPLETION_CAPACITY = 2 * MAX_CONTROL_BLOCKS;

    static_assert(MAX_NETWORK_INTERFACE_BINDINGS >= 1);
    static_assert(FIRST_EPHEMERAL_PORT >= 1024, "below 1024 are the well-known ports");
    static_assert((IPV4_REASSEMBLY_TIMEOUT_MS >= 60000) && (IPV4_REASSEMBLY_TIMEOUT_MS <= 120000), "RFC 1122 3.3.2: 60 to 120 s");
    static_assert((ARP_OTHERS_ENTRIES >= 1) && (ARP_OTHERS_ENTRIES < ARP_CACHE_ENTRIES));
    static_assert((ARP_MAX_REQUESTS >= 1) && (DNS_ATTEMPTS >= 1) && (DHCP_MAX_REQUESTS >= 1));
} // namespace minimaltcpip::network_stack_limits
