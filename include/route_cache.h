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
    //  First hops learned from ICMP Redirects, one gateway per destination host on each link (RFC 1122 3.3.1.2).  When full,
    //      a new destination takes the place of the entry that expires first.  Single-threaded.  An entry past its time
    //      is used until the next poll().

    class route_cache
    {
    private:
        //  Aligned because GCC 13 zero-fills an array of these with 16-byte stores, which fault under strict alignment at
        //      an address that is only 8-byte aligned.

        struct alignas(16) entry
        {
            uint32_t link_ = 0;
            ip_address destination_;
            ip_address gateway_ip_address_;
            stack_time expires_;

            bool is_for(uint32_t link, ip_address destination) const noexcept
            {
                return (link_ == link) && (destination_ == destination);
            }
        };

    public:
        static constexpr uint32_t ENTRIES = network_stack_limits::ROUTE_CACHE_ENTRIES;
        static constexpr milliseconds LIFETIME = network_stack_limits::ROUTE_LIFETIME;

        using gateway_result = minstd::value_result<minstd::simple_success_or_failure, ip_address>;

        gateway_result gateway_for(uint32_t link, ip_address destination) const noexcept;

        //  Replaces any gateway held for the destination, and starts its lifetime again.

        void learn(uint32_t link, ip_address destination, ip_address gateway, stack_time now) noexcept;

        //  The link's, of this family.

        void forget(uint32_t link, ip_family family) noexcept;

        void forget_gateway(uint32_t link, ip_address gateway) noexcept;
        void forget_destination(uint32_t link, ip_address destination) noexcept;

        void poll(stack_time now) noexcept;
        stack_time next_deadline() const noexcept;

    private:
        expiring_entries<entry, ENTRIES> entries_;
    };
} // namespace minimaltcpip
