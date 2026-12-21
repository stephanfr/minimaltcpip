// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <concepts>
#include <optional>
#include <result>

#include "control_block.h"
#include "control_block_sender.h"
#include "held_datagrams.h"
#include "ip_datagram.h"
#include "ip_route.h"
#include "ipv6_address.h"
#include "ipv6_link.h"
#include "mac_address.h"
#include "neighbour_cache.h"
#include "neighbour_messages.h"
#include "network_stack_limits.h"
#include "path_mtu_cache.h"
#include "shared_output.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  Sends IPv6 datagrams and Neighbour Discovery's messages: chooses the route and the source, and holds a datagram
    //      while its next hop's hardware address is asked for.
    //
    //      Of the links it changes only their router lists, with what it learns of each router.  It keeps references to
    //      both things it is made with, so each must outlive it.  Call start_link() once a link is on, and forget_link()
    //      before it goes off or its addresses are checked again.  For a link number past the table, or a link that is
    //      off, nothing is sent or learned.
    //
    //      if (const ip_route_result way = output.route(destination))
    //      {
    //          output.send(*way, udp_datagram_for({.source_ = output.source_for(*way, destination), ...}, ...), now, owner);
    //      }

    class ipv6_output
    {
    private:
        static constexpr uint32_t            MAX_LINKS = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS;

    public:
        //  Of a reply, whose next hop's entry counts as other hosts'.

        static constexpr control_block_id    NO_OWNER = held_datagrams::NO_OWNER;

        using send_result = control_block_sender::send_result;
        using send_result_code = control_block_sender::send_result_code;
        using neighbours_result = minstd::reference_result<minstd::simple_success_or_failure, const neighbour_cache>;
        using mtu_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;

        ipv6_output( ipv6_links &links, shared_output &shared ) noexcept;

        ipv6_output( const ipv6_output & ) = delete;

        ipv6_output &operator=( const ipv6_output & ) = delete;

        //  To one host, only by a candidate that is up and has a usable address: the first that the destination is on the
        //      link of, else the first with a router for it, and an address that a router passes on: the one it is pinned
        //      to, if it is.  A link-local destination is on every link.  Fails with BAD_DESTINATION or NO_ROUTE.

        ip_route_result          route( const ipv6_address          &destination,
                                        const ip_route_candidates   &candidates = ip_route_candidates::every() ) const noexcept;

        //  The way out of this link alone, for what belongs to it.

        ip_route_result          route_from( uint32_t link, const ipv6_address &destination ) const noexcept;

        //  The address the way is pinned to, if it is.  Unspecified if its link has had no usable address since.

        ipv6_address             source_for( const ip_route &way, const ipv6_address &destination ) const noexcept;

        //  Past the way's link MTU, or the path MTU learned for the destination.

        bool                     over_mtu( const ip_route &way, const ip_address &destination, size_t datagram_length ) const noexcept;

        //  The largest datagram the way sends the destination: the link's MTU, or a smaller path MTU learned for it.

        uint32_t                 path_mtu( const ip_route &way, const ip_address &destination ) const noexcept;

        bool                     hop_is_known( const ip_route &way, stack_time now ) noexcept;

        //  As ipv4_output's send().

        template <typename F>
            requires requires(F make) { { make() } -> minstd::same_as<ip_datagram>; }
        send_result              send( const ip_route &way, F &&make, stack_time now, control_block_id owner )
        {
            return send_outgoing(way, shared_.outgoing_.build(make), now, owner);
        }

        send_result              send( const ip_route &way, const ip_datagram &datagram, stack_time now, control_block_id owner )
        {
            return send(way, [&datagram]() { return ip_datagram(datagram); }, now, owner);
        }

        //  To the group it is addressed to, on this link.

        template <typename F>
            requires requires(F make) { { make() } -> minstd::same_as<ip_datagram>; }
        minstd::simple_result    send_to_group( uint32_t link, F &&make )
        {
            return send_outgoing_to_group(link, shared_.outgoing_.build(make));
        }

        minstd::simple_result    send_to_group( uint32_t link, const ip_datagram &datagram )
        {
            return send_to_group(link, [&datagram]() { return ip_datagram(datagram); });
        }

        //  To the target's solicited-node group.

        minstd::simple_result    send_neighbour_solicitation( uint32_t link, const neighbour_solicitation &solicitation );

        //  To a group or to one host, and held like any reply if that one's hardware address has to be asked for.

        void                     send_neighbour_advertisement( uint32_t                         link,
                                                               const neighbour_advertisement    &advertisement,
                                                               const ipv6_address               &destination,
                                                               stack_time                       now );

        minstd::simple_result    send_router_solicitation( uint32_t link );

        //  As neighbour_cache::update() does.  Sends what was held for a neighbour this resolves.

        void                     learn_neighbour( uint32_t link, const ipv6_address &address, const mac_address &hardware, stack_time now,
                                                  bool create );

        //  A router that now says it is none is no longer used as one.

        void                     learn_neighbour( uint32_t link, const neighbour_advertisement &advertisement, stack_time now );

        //  All of it but the addresses its prefixes give, which are for ipv6_addresses.

        void                     learn_router( uint32_t link, const router_advertisement &advertisement, stack_time now );

        //  Taken only from the first hop in use for that destination (RFC 4861 8.1), and counted either way.

        void                     learn_route( uint32_t link, const ipv6_redirect &redirect, stack_time now );

        //  What we send there seems not to arrive: forgets any redirect for it, and has the first hop asked whether it is
        //      still there.

        void                     doubt_route( uint32_t link, const ipv6_address &destination ) noexcept;

        //  As ipv4_output's learn_path_mtu().

        mtu_result               learn_path_mtu( uint32_t link, const ip_address &destination, const path_mtu_cache::report &reported,
                                                 stack_time now ) noexcept;

        //  With no neighbours.  'seed' is neighbour_cache::start()'s.

        void                     start_link( uint32_t link, uint64_t seed ) noexcept;

        //  Drops what the link holds, and forgets its neighbours, redirects and path MTUs.

        void                     forget_link( uint32_t link );

        neighbours_result        neighbours( uint32_t link ) const noexcept;

        //  Asks neighbours again, and gives up on those that don't answer.

        void                     poll_neighbours( uint32_t link, stack_time now );

        //  Covers poll_neighbours() for every link that is on.

        stack_time               next_deadline() const noexcept;

    private:
        //  Data members

        ipv6_links                                       &links_;
        shared_output                                    &shared_;

        minstd::array<neighbour_cache, MAX_LINKS>        neighbours_;

        //  Methods

        send_result              send_outgoing( const ip_route &way, ip_datagram &datagram, stack_time now, control_block_id owner );

        minstd::simple_result    send_outgoing_to_group( uint32_t link, ip_datagram &datagram );

        using link_result = minstd::reference_result<minstd::simple_success_or_failure, ipv6_link>;

        link_result              link_on( uint32_t link ) const noexcept;

        //  The way's, if its next hop is IPv6's.

        link_result              link_on( const ip_route &way ) const noexcept;

        static ipv6_address      hop_of( const ip_route &way ) noexcept;

        //  Or being checked to be.

        bool                     is_ours( uint32_t link, const ipv6_address &address ) const noexcept;

        //  Never one of ours on any link, but a link-local one can be another host's on another link.

        bool                     is_sendable( const ipv6_address &destination ) const noexcept;

        //  The destination itself, the first hop a redirect named, or a router.  None without a source.

        minstd::optional<ipv6_address> first_hop( uint32_t                                link,
                                                  const ipv6_address                      &destination,
                                                  const minstd::optional<ipv6_address>    &source ) const noexcept;

        //  'hardware' is the destination's.

        minstd::simple_result    send_solicitation( const ipv6_link                 &link,
                                                    const neighbour_solicitation    &solicitation,
                                                    const ipv6_address              &destination,
                                                    const mac_address               &hardware );

        //  Asks for the neighbour's hardware address, or the neighbour itself whether it still has 'known'.

        void                     solicit( uint32_t link, const ipv6_address &target, const minstd::optional<mac_address> &known = minstd::nullopt );

        void                     release( const ip_route &way, stack_time now );
    };
} // namespace minimaltcpip
