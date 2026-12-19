// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <concepts>
#include <inplace_vector>
#include <new>
#include <result>
#include <type_traits>

#include "arp.h"
#include "control_block.h"
#include "control_block_sender.h"
#include "ethernet.h"
#include "ipv4.h"
#include "ipv4_address.h"
#include "ipv4_link.h"
#include "mac_address.h"
#include "network_stack_limits.h"
#include "path_mtu_cache.h"
#include "route_cache.h"
#include "stack_counters.h"
#include "stack_time.h"

namespace minimaltcpip
{
#ifdef INCLUDE_TEST_HELPERS
    class network_stack_test_access;
#endif

    //  Told that a datagram held for ARP was dropped, once the datagrams still held are settled: it may send, even from
    //      within a send, and what it sends is held or dropped like any other.  Never for the owner that is sending.

    class send_failure_listener
    {
    public:
        virtual void on_send_failed( control_block_id owner, send_failure failure ) = 0;

    protected:
        ~send_failure_listener() = default;
    };

    //  Sends IPv4 datagrams and ARP packets: chooses the route, and holds a datagram while ARP resolves its next hop.
    //
    //      It reads the links but never changes them, and keeps references to all three things it is made with, so each
    //      must outlive it.  Call forget_link() before changing a link's interface, or the address it uses.  A link number
    //      past the table, or a link with no interface, is refused: nothing is sent or learned for it.
    //
    //      if (const ipv4_output::route_result way = output.route(destination, ipv4_output::destinations::HOSTS))
    //      {
    //          output.send(*way, [&]() { return udp_datagram_for(endpoints, output.next_identification(), ports, payload); }, now, owner);
    //      }

    class ipv4_output
    {
    private:
        static constexpr uint32_t            MAX_LINKS = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS;
        static constexpr uint32_t            REPLY_PLACE = network_stack_limits::MAX_HELD_FRAMES;        //  after our own
        static constexpr uint32_t            HELD_PLACES = REPLY_PLACE + 1;

        //  Waiting for ARP to resolve its next hop.

        struct held_datagram
        {
            bool                     used_ = false;
            uint64_t                 sequence_ = 0;        //  lower has waited longer
            uint32_t                 link_ = 0;
            ipv4_address             next_hop_;
            stack_time               expires_;
            control_block_id         owner_;
            ipv4_datagram            datagram_;
        };

        //  Where each frame sent is built, one at a time, so that none is ever on a task's stack.

        class outgoing_frame
        {
        public:
            //  Constructs what 'make' returns in place, over the last one.

            template <typename F>
            auto &build( F &&make )
            {
                using built_type = decltype(make());

                static_assert((sizeof(built_type) <= sizeof(storage_)) && (alignof(built_type) <= alignof(ipv4_datagram)));
                static_assert(minstd::is_trivially_destructible_v<built_type>);

                return *new (storage_) built_type(make());
            }

        private:
            alignas(ipv4_datagram) uint8_t storage_[sizeof(ipv4_datagram)];
        };

    public:
        static constexpr uint32_t            MAX_HELD_FRAMES = network_stack_limits::MAX_HELD_FRAMES;
        static constexpr milliseconds            HOLD_TIME = arp_cache::RETRY_INTERVAL * (arp_cache::MAX_REQUESTS + 1);

        //  Of a reply, which nobody here waits on.  Other hosts decide how many we send, so only the latest is held, in a
        //      place of its own, and its next hop's ARP entry counts as theirs.

        static constexpr control_block_id    NO_OWNER{};

        //  Where a datagram may go: to one host, or also to a broadcast, limited or a subnet's.  Never to an address no
        //      host can have, a subnet's own, or one of ours, as there is no loopback here.

        enum class destinations : uint32_t
        {
            HOSTS = 0,
            HOSTS_AND_BROADCASTS,
        };

        //  A way out, for use at once: a change to the links or the learned routes can make it wrong.  No datagram is sent
        //      without one, and getting one checks the destination.

        class route_entry
        {
        public:
            uint32_t link() const noexcept
            {
                return link_;
            }

            ipv4_address next_hop() const noexcept
            {
                return next_hop_;
            }

            bool operator==( const route_entry & ) const noexcept = default;

        private:
            friend class ipv4_output;

            uint32_t            link_;
            ipv4_address        next_hop_;

            route_entry( uint32_t link, ipv4_address next_hop ) noexcept
                : link_(link),
                  next_hop_(next_hop)
            {
            }
        };

        //  Where a redirect sends one host's datagrams.

        struct redirected_host
        {
            ipv4_address        destination_;
            ipv4_address        gateway_;
        };

        using send_result = control_block_sender::send_result;
        using send_result_code = control_block_sender::send_result_code;
        using route_result = minstd::value_result<send_result_code, route_entry>;
        using neighbours_result = minstd::reference_result<minstd::simple_success_or_failure, const arp_cache>;
        using mtu_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;

        //  The links a route may leave by, the first preferred.

        struct route_candidates
        {
            minstd::array<uint32_t, network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS>      links_ = {};
            uint32_t                                                                           count_ = 0;

            static route_candidates every() noexcept
            {
                route_candidates all;

                while (all.count_ < all.links_.size())
                {
                    all.links_[all.count_] = all.count_;
                    all.count_++;
                }

                return all;
            }

            bool contains( uint32_t link ) const noexcept
            {
                for (uint32_t i = 0; i < count_; i++)
                {
                    if (links_[i] == link)
                    {
                        return true;
                    }
                }

                return false;
            }

            void add( uint32_t link ) noexcept
            {
                if ((count_ < links_.size()) && !contains(link))
                {
                    links_[count_++] = link;
                }
            }
        };

        ipv4_output( const ipv4_links &links, stack_statistics &statistics, send_failure_listener &listener ) noexcept;

        ipv4_output( const ipv4_output & ) = delete;

        ipv4_output &operator=( const ipv4_output & ) = delete;

        //  Only by a candidate that is up now: the one on the most specific subnet the destination is on, the first of
        //      those equally specific, else the first with a gateway.  The limited broadcast leaves by the first candidate
        //      with an address.  Fails with BAD_DESTINATION or NO_ROUTE.

        route_result             route( ipv4_address             destination,
                                        destinations             allowed,
                                        const route_candidates   &candidates = route_candidates::every() ) const noexcept;

        //  The way to one host out of this link alone, for what belongs to it: a reply, or its DHCP client's unicasts.

        route_result             route_from( uint32_t link, ipv4_address destination ) const noexcept;

        //  The limited broadcast out of this link, which needs no address: a DHCP client has none yet.

        route_result             broadcast_from( uint32_t link ) const noexcept;

        ipv4_address             source_for( const route_entry &way ) const noexcept;

        //  Past the way's link MTU, or the path MTU learned for the destination.

        bool                     over_mtu( const route_entry &way, ipv4_address destination, size_t datagram_length ) const noexcept;

        //  The largest datagram the way sends the destination: the link's MTU, or a smaller path MTU learned for it.

        uint32_t                 path_mtu( const route_entry &way, ipv4_address destination ) const noexcept;

        bool                     hop_is_known( const route_entry &way, stack_time now ) noexcept;

        //  Starts ARP for the next hop of something of our own, unless it has already started.

        void                     resolve_hop( const route_entry &way, stack_time now );

        //  For the header of the next datagram built.

        uint16_t                 next_identification() noexcept
        {
            return next_identification_++;
        }

        //  At once if the next hop's hardware address is known, else held while ARP resolves it, which can drop an older
        //      one to make room.  Only a held datagram's owner is told that it was dropped, unless it is the one sending
        //      now.  A failure at once is only returned: NO_ROUTE if the way's link has lost its interface since, BUSY if
        //      the interface is full for now.
        //
        //      'make' returns the ipv4_datagram, which is built in the stack's own memory.

        template <typename F>
            requires requires(F make) { { make() } -> minstd::same_as<ipv4_datagram>; }
        send_result              send( const route_entry &way, F &&make, stack_time now, control_block_id owner )
        {
            return send_outgoing(way, outgoing_.build(make), now, owner);
        }

        send_result              send( const route_entry &way, const ipv4_datagram &datagram, stack_time now, control_block_id owner )
        {
            return send(way, [&datagram]() { return ipv4_datagram(datagram); }, now, owner);
        }

        void                     send_arp_reply( uint32_t link, const mac_address &target_hardware, ipv4_address target );

        //  Counted only if the interface took it.

        minstd::simple_result    send_arp_probe( uint32_t link, ipv4_address address );

        void                     send_arp_announcement( uint32_t link, ipv4_address address );

        //  RFC 826's merge, as for arp_cache::update().  Sends what was held for a neighbour this resolves.

        void                     learn_neighbour( uint32_t link, ipv4_address address, const mac_address &hardware, stack_time now,
                                                  bool create );

        void                     learn_route( uint32_t link, const redirected_host &host, stack_time now ) noexcept;

        void                     forget_routes( uint32_t link ) noexcept;

        //  Negative advice (RFC 1122 3.3.1.4): forgets the gateway a redirect named for 'destination', and the first hop's
        //      hardware address, so the next datagram there asks ARP for it again.

        void                     doubt_route( uint32_t link, ipv4_address destination ) noexcept;

        //  Lowers the destination's path MTU as a router reported, and returns what the link now sends it: no more than the
        //      link's MTU.  Fails for a link with no interface.

        mtu_result               learn_path_mtu( uint32_t link, ipv4_address destination, const path_mtu_cache::report &reported,
                                                 stack_time now ) noexcept;

        //  Drops what the link holds, and forgets its neighbours, learned routes and path MTUs.

        void                     forget_link( uint32_t link );

        neighbours_result        neighbours( uint32_t link ) const noexcept;

        //  ARP's retries and expiry on one bound link.

        void                     poll_neighbours( uint32_t link, stack_time now );

        //  Everything else that expires: learned routes and path MTUs, then held datagrams.

        void                     poll( stack_time now );

        //  Covers poll_neighbours() for every bound link, and poll().

        stack_time               next_deadline() const noexcept;

    private:
#ifdef INCLUDE_TEST_HELPERS
        friend class network_stack_test_access;
#endif

        //  Data members

        const ipv4_links                                 &links_;
        stack_statistics                                 &statistics_;
        send_failure_listener                            &listener_;

        minstd::array<arp_cache, MAX_LINKS>              neighbours_;
        minstd::array<held_datagram, HELD_PLACES>        held_;
        uint64_t                                         next_sequence_ = 0;
        route_cache                                      routes_;
        path_mtu_cache                                   paths_;
        uint16_t                                         next_identification_ = 1;
        outgoing_frame                                   outgoing_;

        //  Methods

        //  'datagram' is in outgoing_, so nothing else can be sent until it has gone or been held.

        send_result              send_outgoing( const route_entry &way, ipv4_datagram &datagram, stack_time now, control_block_id owner );

        using link_result = minstd::reference_result<minstd::simple_success_or_failure, const ipv4_link>;

        link_result              bound_link( uint32_t link ) const noexcept;

        //  For a bound link.

        uint32_t                 mtu_to( uint32_t link, ipv4_address destination ) const noexcept;

        //  The limited broadcast, or the broadcast of any link's subnet.

        bool                     is_broadcast_address( ipv4_address destination ) const noexcept;

        bool                     is_sendable( ipv4_address destination, destinations allowed ) const noexcept;

        //  The gateway for an off-link destination: the one a redirect named, else the configured one.

        ipv4_address             gateway_for( uint32_t link, ipv4_address destination ) const noexcept;

        bool                     is_broadcast_hop( const route_entry &way ) const noexcept;

        //  NOT_SENT, or BUSY while the interface is full.

        send_result              send_frame( uint32_t link, const ethernet_frame &frame );

        //  Counted if it fails.

        send_result              send_arp( uint32_t link, const arp_packet &packet );

        //  To the host itself if 'target_hardware' isn't zero, else to everyone.

        void                     send_arp_request( uint32_t link, ipv4_address target, const mac_address &target_hardware );

        void                     start_arp( const route_entry &way, stack_time now, arp_cache::entry_use use );

        using held_result = minstd::reference_result<minstd::simple_success_or_failure, held_datagram>;

        //  The owners of the datagrams an operation dropped, told only once it has finished with the held places.

        class failed_sends
        {
        public:
            void add( control_block_id owner, send_failure failure ) noexcept
            {
                failed_.push_back({.owner_ = owner, .failure_ = failure});
            }

            void report( send_failure_listener &listener ) const
            {
                for (const failed_send &failed : failed_)
                {
                    listener.on_send_failed(failed.owner_, failed.failure_);
                }
            }

        private:
            struct failed_send
            {
                control_block_id        owner_;
                send_failure            failure_ = send_failure::NOT_SENT;
            };

            minstd::inplace_vector<failed_send, HELD_PLACES>        failed_;         //  each place drops at most once
        };

        static bool              waits_for( const held_datagram &held, const route_entry &way ) noexcept;

        held_result              oldest_for( const route_entry &way ) noexcept;

        //  A free place for one of our own datagrams, or else the one to take over.

        held_datagram            &place_for( const route_entry &way ) noexcept;

        void                     hold( const route_entry &way, const ipv4_datagram &datagram, stack_time now, control_block_id owner );

        void                     release( const route_entry &way, stack_time now );

        void                     drop( held_datagram &held, send_failure failure, failed_sends &failed );

        void                     drop_held( const route_entry &way, send_failure failure, failed_sends &failed );
    };
} // namespace minimaltcpip
