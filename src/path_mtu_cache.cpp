// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "path_mtu_cache.h"

#include <algorithm>
#include <array>

#include "ipv6.h"

namespace minimaltcpip
{
    namespace
    {
        //  RFC 1191 7's that are above MIN_MTU, highest first.

        constexpr minstd::array<uint32_t, 8> PLATEAUS = {65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006};

        uint32_t plateau_below(uint32_t length) noexcept
        {
            for (const uint32_t plateau : PLATEAUS)
            {
                if (plateau < length)
                {
                    return plateau;
                }
            }

            return path_mtu_cache::MIN_MTU;
        }
    } // namespace

    path_mtu_cache::mtu_result path_mtu_cache::mtu_for(uint32_t link, ip_address destination) const noexcept
    {
        const auto path = entries_.find([&](const entry &held)
                                        { return held.is_for(link, destination); });

        if (!path)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return path->mtu_;
    }

    void path_mtu_cache::learn(uint32_t link, ip_address destination, const report &reported, stack_time now) noexcept
    {
        const uint32_t least = destination.is_ipv4() ? 1 : ipv6_header::MINIMUM_MTU;
        const bool believable = (reported.next_hop_mtu_ >= least) && (reported.next_hop_mtu_ < reported.refused_length_);

        if (!believable && destination.is_ipv6())
        {
            return;
        }

        const uint32_t proposed = believable ? reported.next_hop_mtu_ : plateau_below(reported.refused_length_);
        const uint32_t mtu = minstd::max(proposed, MIN_MTU);

        const mtu_result known = mtu_for(link, destination);

        if (known && (*known <= mtu))
        {
            return;
        }

        entries_.replace([&](const entry &held)
                         { return held.is_for(link, destination); },
                         {.link_ = link, .destination_ = destination, .mtu_ = mtu, .expires_ = now + LIFETIME});
    }

    void path_mtu_cache::forget(uint32_t link, ip_family family) noexcept
    {
        entries_.forget([&](const entry &held)
                        { return (held.link_ == link) && (held.destination_.family() == family); });
    }

    void path_mtu_cache::poll(stack_time now) noexcept
    {
        entries_.poll(now);
    }

    stack_time path_mtu_cache::next_deadline() const noexcept
    {
        return entries_.next_deadline();
    }
} // namespace minimaltcpip
