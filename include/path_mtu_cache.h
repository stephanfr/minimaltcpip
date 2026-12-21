// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <result>

#include "expiring_entries.h"
#include "ip_address.h"
#include "network_stack_limits.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  Path MTUs learned from ICMP "fragmentation needed" (RFC 1191) and ICMPv6 "packet too big" (RFC 8201), one per
    //      destination host on each link.  An entry only goes down until it expires, when the path may have grown again
    //      (RFC 1191 6.3, RFC 8201 4).  When full, a new destination
    //      takes the place of the entry that expires first.  Single-threaded.  An entry past its time is used until the
    //      next poll().

    class path_mtu_cache
    {
    private:
        //  Aligned because GCC 13 zero-fills an array of these with 16-byte stores, which fault under strict alignment at
        //      an address that is only 8-byte aligned.

        struct alignas(16) entry
        {
            uint32_t link_ = 0;
            ip_address destination_;
            uint32_t mtu_ = 0;
            stack_time expires_;

            bool is_for(uint32_t link, ip_address destination) const noexcept
            {
                return (link_ == link) && (destination_ == destination);
            }
        };

    public:
        static constexpr uint32_t ENTRIES = network_stack_limits::PATH_MTU_CACHE_ENTRIES;
        static constexpr milliseconds LIFETIME = network_stack_limits::PATH_MTU_LIFETIME;

        //  The least it believes for IPv4, as Linux does.  RFC 791 allows 68, but real paths carry more, and a forged report of
        //      one would leave segments with little more than their headers.

        static constexpr uint32_t MIN_MTU = 552;

        //  What a router said: its next hop's MTU, 0 from a router older than RFC 1191, and the length of the datagram it
        //      refused.  Name the fields, as they share a type.

        struct report
        {
            uint32_t next_hop_mtu_;
            uint32_t refused_length_;
        };

        using mtu_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;

        mtu_result mtu_for(uint32_t link, ip_address destination) const noexcept;

        //  Lowers the destination's path MTU to the router's next hop MTU, or, when the router gives none or one no smaller
        //      than the datagram it refused, to the plateau below that datagram (RFC 1191 7); never below MIN_MTU.  A report
        //      that would raise it changes nothing.
        //
        //  For IPv6 the router's MTU is the only one there is.  One below what every link carries, or no smaller than the
        //      datagram refused, can't be right and changes nothing.

        void learn(uint32_t link, ip_address destination, const report &reported, stack_time now) noexcept;

        //  The link's, of this family.

        void forget(uint32_t link, ip_family family) noexcept;

        void poll(stack_time now) noexcept;
        stack_time next_deadline() const noexcept;

    private:
        expiring_entries<entry, ENTRIES> entries_;
    };
} // namespace minimaltcpip
