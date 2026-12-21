// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <array>
#include <optional>
#include <result>

#include "control_block_sender.h"
#include "ip_address.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  A way out, for use at once: a change to the links or the learned routes can make it wrong.  No datagram is sent
    //      without one, and getting one, from the output of its family, checks the destination.

    class ip_route
    {
    public:
        uint32_t link() const noexcept
        {
            return link_;
        }

        const ip_address &next_hop() const noexcept
        {
            return next_hop_;
        }

        //  The address the candidate was pinned to: what goes this way comes from it.

        const minstd::optional<ip_address> &pinned_source() const noexcept
        {
            return pinned_source_;
        }

        //  Whatever each comes from.

        bool same_hop_as(const ip_route &other) const noexcept
        {
            return (link_ == other.link_) && (next_hop_ == other.next_hop_);
        }

        bool operator==(const ip_route &) const noexcept = default;

    private:
        friend class ipv4_output;
        friend class ipv6_output;
#ifdef INCLUDE_TEST_HELPERS
        friend class ip_route_test_access;
#endif

        uint32_t link_;
        ip_address next_hop_;
        minstd::optional<ip_address> pinned_source_;

        ip_route(uint32_t link, const ip_address &next_hop, const minstd::optional<ip_address> &pinned_source = minstd::nullopt) noexcept
            : link_(link),
              next_hop_(next_hop),
              pinned_source_(pinned_source)
        {
        }
    };

    using ip_route_result = minstd::value_result<control_block_sender::send_result_code, ip_route>;

    //  Where a datagram may go: to one host, or also to an IPv4 broadcast, limited or a subnet's.  Never to a group, an
    //      address no host can have, a subnet's own, or one of ours, as there is no loopback here.

    enum class ip_destinations : uint32_t
    {
        HOSTS = 0,
        HOSTS_AND_BROADCASTS,
    };

    //  A link a route may leave by, and the one address it may come from, if it is pinned: an address in use there.

    struct ip_route_candidate
    {
        uint32_t link_ = 0;
        minstd::optional<ip_address> pinned_source_;
    };

    //  The first is preferred.

    struct ip_route_candidates
    {
        minstd::array<ip_route_candidate, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS> candidates_ = {};
        uint32_t count_ = 0;

        static ip_route_candidates every() noexcept
        {
            ip_route_candidates all;

            for (uint32_t link = 0; link < all.candidates_.size(); link++)
            {
                all.add({.link_ = link});
            }

            return all;
        }

        void add(const ip_route_candidate &candidate) noexcept
        {
            if (count_ < candidates_.size())
            {
                candidates_[count_++] = candidate;
            }
        }
    };
} // namespace minimaltcpip
