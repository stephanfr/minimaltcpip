// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <result>

#include "ipv4_address.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  First hops learned from ICMP Redirects, one gateway per destination host on each link (RFC 1122 3.3.1.2).  When full,
    //      a new destination takes the place of the entry that expires first.  Single-threaded, with the time in
    //      milliseconds on a monotonic clock.  An entry past its time is used until the next poll().

    class route_cache
    {
    private:
        //  Aligned because GCC 13 zero-fills an array of these with 16-byte stores, which fault under strict alignment at
        //      an address that is only 8-byte aligned.

        struct alignas(16) entry
        {
            bool used_ = false;
            uint32_t link_ = 0;
            ipv4_address destination_;
            ipv4_address gateway_ip_address_;
            uint64_t expires_ms_ = 0;
        };

    public:
        static constexpr uint32_t ENTRIES = network_stack_limits::ROUTE_CACHE_ENTRIES;
        static constexpr uint64_t LIFETIME_MS = network_stack_limits::ROUTE_LIFETIME_MS;
        static constexpr uint64_t NO_DEADLINE = ~0ULL;

        using gateway_result = minstd::value_result<minstd::simple_success_or_failure, ipv4_address>;

        gateway_result gateway_for(uint32_t link, ipv4_address destination) const noexcept;

        //  Replaces any gateway held for the destination, and starts its lifetime again.

        void learn(uint32_t link, ipv4_address destination, ipv4_address gateway, uint64_t now_ms) noexcept;

        void forget(uint32_t link) noexcept;
        void forget_gateway(uint32_t link, ipv4_address gateway) noexcept;

        void poll(uint64_t now_ms) noexcept;
        uint64_t next_deadline() const noexcept;

    private:
        minstd::array<entry, ENTRIES> entries_;
    };
} // namespace minimaltcpip
