// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <concepts>
#include <result>

#include "control_block.h"
#include "control_block_sender.h"
#include "held_datagrams.h"
#include "ip_address.h"
#include "ip_datagram.h"
#include "ip_route.h"
#include "ipv4_link.h"
#include "ipv4_output.h"
#include "ipv6_link.h"
#include "ipv6_output.h"
#include "path_mtu_cache.h"
#include "shared_output.h"
#include "stack_counters.h"
#include "stack_time.h"

namespace minimaltcpip
{
#ifdef INCLUDE_TEST_HELPERS
    class network_stack_test_access;
#endif

    //  Sends datagrams of either family: each call goes to the output of the family its address or route is of, which
    //      describes it.  What only one family has is asked of that one.  It keeps references to all it is made with, so
    //      each must outlive it.
    //
    //      if (const ip_route_result way = output.route(destination, ip_destinations::HOSTS))
    //      {
    //          output.send(*way, [&]() { return udp_datagram_for(endpoints, output.next_identification(), ports, payload); }, now, owner);
    //      }

    class ip_output
    {
    public:
        static constexpr control_block_id    NO_OWNER = held_datagrams::NO_OWNER;

        using send_result = control_block_sender::send_result;
        using mtu_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;

        ip_output( const ipv4_links         &ipv4,
                   ipv6_links               &ipv6,
                   stack_statistics         &statistics,
                   send_failure_listener    &listener ) noexcept;

        ip_output( const ip_output & ) = delete;

        ip_output &operator=( const ip_output & ) = delete;

        //  Neighbours, redirects, and the links that come and go.

        ipv4_output &ipv4() noexcept
        {
            return ipv4_;
        }

        const ipv4_output &ipv4() const noexcept
        {
            return ipv4_;
        }

        ipv6_output &ipv6() noexcept
        {
            return ipv6_;
        }

        const ipv6_output &ipv6() const noexcept
        {
            return ipv6_;
        }

        //  IPv6 has no broadcasts to allow.

        ip_route_result          route( const ip_address            &destination,
                                        ip_destinations             allowed,
                                        const ip_route_candidates   &candidates = ip_route_candidates::every() ) const noexcept;

        ip_route_result          route_from( uint32_t link, const ip_address &destination ) const noexcept;

        //  'destination' is one the way was found for.

        ip_address               source_for( const ip_route &way, const ip_address &destination ) const noexcept;

        bool                     over_mtu( const ip_route &way, const ip_address &destination, size_t datagram_length ) const noexcept;

        uint32_t                 path_mtu( const ip_route &way, const ip_address &destination ) const noexcept;

        bool                     hop_is_known( const ip_route &way, stack_time now ) noexcept;

        //  For an IPv4 header.  IPv6's has none.

        uint16_t                 next_identification() noexcept
        {
            return ipv4_.next_identification();
        }

        template <typename F>
            requires requires(F make) { { make() } -> minstd::same_as<ip_datagram>; }
        send_result              send( const ip_route &way, F &&make, stack_time now, control_block_id owner )
        {
            return way.next_hop().is_ipv4() ? ipv4_.send(way, make, now, owner) : ipv6_.send(way, make, now, owner);
        }

        void                     doubt_route( uint32_t link, const ip_address &destination ) noexcept;

        mtu_result               learn_path_mtu( uint32_t link, const ip_address &destination, const path_mtu_cache::report &reported,
                                                 stack_time now ) noexcept;

        //  Of either family on one link.

        void                     poll_neighbours( uint32_t link, stack_time now );

        //  All that isn't a neighbour's, for every link.

        void                     poll( stack_time now );

        //  Covers both polls, for every link in use.

        stack_time               next_deadline() const noexcept;

    private:
#ifdef INCLUDE_TEST_HELPERS
        friend class network_stack_test_access;
#endif

        shared_output            shared_;                   //  before the two that use it
        ipv4_output              ipv4_;
        ipv6_output              ipv6_;
    };
} // namespace minimaltcpip
