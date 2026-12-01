// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "route_cache.h"

namespace minimaltcpip
{
    route_cache::gateway_result route_cache::gateway_for(uint32_t link, ipv4_address destination) const noexcept
    {
        for (const entry &route : entries_)
        {
            if (route.used_ && (route.link_ == link) && (route.destination_ == destination))
            {
                return route.gateway_ip_address_;
            }
        }

        return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
    }

    void route_cache::learn(uint32_t link, ipv4_address destination, ipv4_address gateway, uint64_t now_ms) noexcept
    {
        uint32_t chosen = 0;

        for (uint32_t i = 0; i < ENTRIES; i++)
        {
            const entry &candidate = entries_[i];
            const entry &current = entries_[chosen];

            if (candidate.used_ && (candidate.link_ == link) && (candidate.destination_ == destination))
            {
                chosen = i;
                break;
            }

            if (current.used_ && (!candidate.used_ || (candidate.expires_ms_ < current.expires_ms_)))
            {
                chosen = i;
            }
        }

        entries_[chosen] = {.used_ = true, .link_ = link, .destination_ = destination, .gateway_ip_address_ = gateway, .expires_ms_ = now_ms + LIFETIME_MS};
    }

    void route_cache::forget(uint32_t link) noexcept
    {
        for (entry &route : entries_)
        {
            if (route.link_ == link)
            {
                route.used_ = false;
            }
        }
    }

    void route_cache::forget_gateway(uint32_t link, ipv4_address gateway) noexcept
    {
        for (entry &route : entries_)
        {
            if ((route.link_ == link) && (route.gateway_ip_address_ == gateway))
            {
                route.used_ = false;
            }
        }
    }

    void route_cache::poll(uint64_t now_ms) noexcept
    {
        for (entry &route : entries_)
        {
            if (route.used_ && (now_ms >= route.expires_ms_))
            {
                route.used_ = false;
            }
        }
    }

    uint64_t route_cache::next_deadline() const noexcept
    {
        uint64_t next = NO_DEADLINE;

        for (const entry &route : entries_)
        {
            if (route.used_ && (route.expires_ms_ < next))
            {
                next = route.expires_ms_;
            }
        }

        return next;
    }
} // namespace minimaltcpip
