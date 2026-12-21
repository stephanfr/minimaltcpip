// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ip_output.h"

#include <algorithm>
#include <optional>

namespace minimaltcpip
{
    ip_output::ip_output(const ipv4_links &ipv4, ipv6_links &ipv6, stack_statistics &statistics, send_failure_listener &listener) noexcept
        : shared_(statistics, listener),
          ipv4_(ipv4, shared_),
          ipv6_(ipv6, shared_)
    {
    }

    ip_route_result ip_output::route(const ip_address &destination, ip_destinations allowed, const ip_route_candidates &candidates) const noexcept
    {
        const minstd::optional<ipv4_address> ipv4 = destination.as_ipv4();

        return ipv4 ? ipv4_.route(*ipv4, allowed, candidates) : ipv6_.route(*destination.as_ipv6(), candidates);
    }

    ip_route_result ip_output::route_from(uint32_t link, const ip_address &destination) const noexcept
    {
        const minstd::optional<ipv4_address> ipv4 = destination.as_ipv4();

        return ipv4 ? ipv4_.route_from(link, *ipv4) : ipv6_.route_from(link, *destination.as_ipv6());
    }

    ip_address ip_output::source_for(const ip_route &way, const ip_address &destination) const noexcept
    {
        const minstd::optional<ipv6_address> ipv6 = destination.as_ipv6();

        return ipv6 ? ip_address(ipv6_.source_for(way, *ipv6)) : ip_address(ipv4_.source_for(way));
    }

    bool ip_output::over_mtu(const ip_route &way, const ip_address &destination, size_t datagram_length) const noexcept
    {
        return way.next_hop().is_ipv4() ? ipv4_.over_mtu(way, destination, datagram_length) : ipv6_.over_mtu(way, destination, datagram_length);
    }

    uint32_t ip_output::path_mtu(const ip_route &way, const ip_address &destination) const noexcept
    {
        return way.next_hop().is_ipv4() ? ipv4_.path_mtu(way, destination) : ipv6_.path_mtu(way, destination);
    }

    bool ip_output::hop_is_known(const ip_route &way, stack_time now) noexcept
    {
        return way.next_hop().is_ipv4() ? ipv4_.hop_is_known(way, now) : ipv6_.hop_is_known(way, now);
    }

    void ip_output::doubt_route(uint32_t link, const ip_address &destination) noexcept
    {
        if (const minstd::optional<ipv4_address> ipv4 = destination.as_ipv4())
        {
            ipv4_.doubt_route(link, *ipv4);
        }
        else
        {
            ipv6_.doubt_route(link, *destination.as_ipv6());
        }
    }

    ip_output::mtu_result ip_output::learn_path_mtu(uint32_t link, const ip_address &destination, const path_mtu_cache::report &reported,
                                                    stack_time now) noexcept
    {
        return destination.is_ipv4() ? ipv4_.learn_path_mtu(link, destination, reported, now) : ipv6_.learn_path_mtu(link, destination, reported, now);
    }

    void ip_output::poll_neighbours(uint32_t link, stack_time now)
    {
        ipv4_.poll_neighbours(link, now);
        ipv6_.poll_neighbours(link, now);
    }

    void ip_output::poll(stack_time now)
    {
        shared_.poll(now);
    }

    stack_time ip_output::next_deadline() const noexcept
    {
        return minstd::min(shared_.next_deadline(), minstd::min(ipv4_.next_deadline(), ipv6_.next_deadline()));
    }
} // namespace minimaltcpip
