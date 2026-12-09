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

    void route_cache::learn(uint32_t link, ipv4_address destination, ipv4_address gateway, stack_time now) noexcept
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

            if (current.used_ && (!candidate.used_ || (candidate.expires_ < current.expires_)))
            {
                chosen = i;
            }
        }

        entries_[chosen] = {.used_ = true, .link_ = link, .destination_ = destination, .gateway_ip_address_ = gateway, .expires_ = now + LIFETIME};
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

    void route_cache::forget_destination(uint32_t link, ipv4_address destination) noexcept
    {
        for (entry &route : entries_)
        {
            if ((route.link_ == link) && (route.destination_ == destination))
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

    void route_cache::poll(stack_time now) noexcept
    {
        for (entry &route : entries_)
        {
            if (route.used_ && (now >= route.expires_))
            {
                route.used_ = false;
            }
        }
    }

    stack_time route_cache::next_deadline() const noexcept
    {
        stack_time next = NO_DEADLINE;

        for (const entry &route : entries_)
        {
            if (route.used_ && (route.expires_ < next))
            {
                next = route.expires_;
            }
        }

        return next;
    }
} // namespace minimaltcpip
