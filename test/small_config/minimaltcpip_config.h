// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

//  The limits of a small board: what `make test` builds the stack with a second time, to show a config takes effect.

namespace minimaltcpip
{
    struct configured_limits : default_limits
    {
        static constexpr uint32_t MAX_NETWORK_INTERFACES = 1;
        static constexpr uint32_t IPV6_ADDRESSES = 2;
        static constexpr uint32_t MAX_ECHOES = 2;
        static constexpr uint32_t MAX_LOOKUPS = 1;
        static constexpr uint32_t MAX_UDP_SOCKETS = 2;
        static constexpr uint32_t UDP_QUEUE_DEPTH = 2;
        static constexpr uint32_t ARP_CACHE_ENTRIES = 4;
        static constexpr uint32_t ARP_OTHERS_ENTRIES = 1;
        static constexpr uint32_t MAX_HELD_FRAMES = 2;
        static constexpr uint32_t IPV6_NEIGHBOURS = 4;
        static constexpr uint32_t IPV6_OTHERS_NEIGHBOURS = 1;
        static constexpr uint32_t IPV6_ROUTERS = 1;
        static constexpr uint32_t IPV6_PREFIXES = 2;
        static constexpr uint32_t IPV6_DNS_SERVERS = 1;
        static constexpr uint32_t IPV4_REASSEMBLY_DATAGRAMS = 1;
        static constexpr uint32_t ROUTE_CACHE_ENTRIES = 2;
        static constexpr uint32_t PATH_MTU_CACHE_ENTRIES = 2;
        static constexpr uint32_t MAX_TCP_CONNECTIONS = 2;
        static constexpr uint32_t MAX_TCP_LISTENERS = 1;
        static constexpr size_t   MAX_TCP_READ = 1024;
        static constexpr size_t   TCP_SEND_BUFFER = 4096;
        static constexpr size_t   TCP_RECEIVE_BUFFER = 4096;
        static constexpr uint32_t TCP_TIME_WAIT_ENTRIES = 4;
        static constexpr milliseconds TCP_TIME_WAIT{110000};
        static constexpr uint32_t DNS_CACHE_ENTRIES = 4;
    };
} // namespace minimaltcpip
