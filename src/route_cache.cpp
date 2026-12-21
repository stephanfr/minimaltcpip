// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "route_cache.h"

namespace minimaltcpip
{
    route_cache::gateway_result route_cache::gateway_for(uint32_t link, ip_address destination) const noexcept
    {
        const auto route = entries_.find([&](const entry &held)
                                         { return held.is_for(link, destination); });

        if (!route)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return route->gateway_ip_address_;
    }

    void route_cache::learn(uint32_t link, ip_address destination, ip_address gateway, stack_time now) noexcept
    {
        entries_.replace([&](const entry &held)
                         { return held.is_for(link, destination); },
                         {.link_ = link, .destination_ = destination, .gateway_ip_address_ = gateway, .expires_ = now + LIFETIME});
    }

    void route_cache::forget(uint32_t link, ip_family family) noexcept
    {
        entries_.forget([&](const entry &held)
                        { return (held.link_ == link) && (held.destination_.family() == family); });
    }

    void route_cache::forget_destination(uint32_t link, ip_address destination) noexcept
    {
        entries_.forget([&](const entry &held)
                        { return held.is_for(link, destination); });
    }

    void route_cache::forget_gateway(uint32_t link, ip_address gateway) noexcept
    {
        entries_.forget([&](const entry &held)
                        { return (held.link_ == link) && (held.gateway_ip_address_ == gateway); });
    }

    void route_cache::poll(stack_time now) noexcept
    {
        entries_.poll(now);
    }

    stack_time route_cache::next_deadline() const noexcept
    {
        return entries_.next_deadline();
    }
} // namespace minimaltcpip
