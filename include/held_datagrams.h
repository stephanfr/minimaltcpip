// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <algorithm>
#include <array>
#include <inplace_vector>
#include <optional>
#include <result>

#include "arp.h"
#include "control_block.h"
#include "ip_address.h"
#include "ip_datagram.h"
#include "ip_route.h"
#include "neighbour_cache.h"
#include "network_stack_limits.h"
#include "stack_counters.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  Told that a held datagram was dropped, once the datagrams still held are settled: it may send, even from within a
    //      send, and what it sends is held or dropped like any other.  Never for the owner that is sending.

    class send_failure_listener
    {
    public:
        virtual void on_send_failed( control_block_id owner, send_failure failure ) = 0;

    protected:
        ~send_failure_listener() = default;
    };

    //  Datagrams of either family that wait for their next hop's hardware address.  Keeps references to both things it is
    //      made with.  Single-threaded.

    class held_datagrams
    {
    public:
        static constexpr uint32_t            MAX_HELD = network_stack_limits::MAX_HELD_FRAMES;

        //  Past the last question to a hop that doesn't answer.

        static constexpr milliseconds        HOLD_TIME = minstd::max(arp_cache::RETRY_INTERVAL * (arp_cache::MAX_REQUESTS + 1),
                                                                     neighbour_cache::RETRANSMIT_INTERVAL * (neighbour_cache::MAX_SOLICITATIONS + 1));

        //  Of a reply, which nobody here waits on.  Other hosts decide how many we send, so only the latest is held, in a
        //      place of its own.

        static constexpr control_block_id    NO_OWNER{};

    private:
        static constexpr uint32_t            REPLY_PLACE = MAX_HELD;                //  after our own
        static constexpr uint32_t            PLACES = REPLY_PLACE + 1;

        struct place
        {
            minstd::optional<ip_route>      way_;                   //  none: the place is free
            uint64_t                        sequence_ = 0;          //  lower has waited longer
            stack_time                      expires_;
            control_block_id                owner_;
            ip_datagram                     datagram_;
        };

    public:
        //  The owners of the datagrams an operation dropped, told only once it has finished with what is held.

        class failed_sends
        {
        private:
            friend class held_datagrams;

            struct failed_send
            {
                control_block_id        owner_;
                send_failure            failure_ = send_failure::NOT_SENT;
            };

            minstd::inplace_vector<failed_send, PLACES>        failed_;             //  each place drops at most once

            void add( control_block_id owner, send_failure failure ) noexcept
            {
                failed_.push_back({.owner_ = owner, .failure_ = failure});
            }
        };

        held_datagrams( stack_statistics &statistics, send_failure_listener &listener ) noexcept;

        held_datagrams( const held_datagrams & ) = delete;

        held_datagrams &operator=( const held_datagrams & ) = delete;

        //  This can drop an older one to make room.

        void            hold( const ip_route        &way,
                              const ip_datagram     &datagram,
                              stack_time            now,
                              control_block_id      owner );

        //  send(datagram, owner) for each that waits for this hop, oldest first.  One that isn't sent is gone too.

        template <typename Send>
        void            release( const ip_route &way, Send &&send )
        {
            failed_sends failed;

            for (size_t sent = 0; sent < places_.size(); sent++)
            {
                const place_result oldest = oldest_for(way);

                if (!oldest)
                {
                    break;
                }

                const control_block_id owner = oldest->owner_;

                oldest->way_.reset();

                if (!send(oldest->datagram_, owner))
                {
                    failed.add(owner, send_failure::NOT_SENT);
                }
            }

            report(failed);
        }

        //  Those that wait for this hop.  Call report() once the caller is done with whatever a listener that sends changes.

        void            drop( const ip_route        &way,
                              send_failure          failure,
                              failed_sends          &failed ) noexcept;

        void            report( const failed_sends &failed ) const;

        //  Those of this family that wait on the link.

        void            drop_link( uint32_t link, ip_family family );

        //  Drops each that has waited too long: its hop's resolution was forgotten, rather than failed.

        void            poll( stack_time now );

        stack_time      next_deadline() const noexcept;

        bool            is_empty() const noexcept;

    private:
        stack_statistics                      &statistics_;
        send_failure_listener                 &listener_;
        minstd::array<place, PLACES>          places_;
        uint64_t                              next_sequence_ = 0;

        using place_result = minstd::reference_result<minstd::simple_success_or_failure, place>;

        static bool     waits_for( const place &held, const ip_route &way ) noexcept;

        place_result    oldest_for( const ip_route &way ) noexcept;

        //  A free place for one of our own datagrams, or else the one to take over.

        place           &place_for( const ip_route &way ) noexcept;

        void            drop( place &held, send_failure failure, failed_sends &failed ) noexcept;
    };
} // namespace minimaltcpip
