// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <new>
#include <type_traits>

#include "control_block_sender.h"
#include "ethernet.h"
#include "held_datagrams.h"
#include "ip_address.h"
#include "ip_datagram.h"
#include "ip_route.h"
#include "link_device.h"
#include "path_mtu_cache.h"
#include "route_cache.h"
#include "stack_counters.h"
#include "stack_time.h"

namespace minimaltcpip
{
    //  What the outputs of both families send with, so that its memory isn't needed twice.  It outlives them both, and
    //      keeps references to the two things it is made with.  Single-threaded.

    class shared_output
    {
    private:
        //  Where each frame sent is built, one at a time, so that none is ever on a task's stack.

        class outgoing_frame
        {
        public:
            //  Constructs what 'make' returns in place, over the last one.

            template <typename F>
            auto &build( F &&make )
            {
                using built_type = decltype(make());

                static_assert((sizeof(built_type) <= sizeof(storage_)) && (alignof(built_type) <= alignof(ip_datagram)));
                static_assert(minstd::is_trivially_destructible_v<built_type>);

                return *new (storage_) built_type(make());
            }

        private:
            alignas(ip_datagram) uint8_t storage_[sizeof(ip_datagram)];
        };

    public:
        using send_result = control_block_sender::send_result;

        shared_output( stack_statistics &statistics, send_failure_listener &listener ) noexcept;

        shared_output( const shared_output & ) = delete;

        shared_output &operator=( const shared_output & ) = delete;

        //  What a device takes, counted as sent if it is a datagram.  NOT_SENT, or BUSY while the device is full.

        send_result          transmit( link_device &device, const ethernet_frame &frame );

        //  The largest datagram the way sends the destination: the link's MTU, or a smaller path MTU learned for it.

        uint32_t             path_mtu( uint32_t link, const ip_address &destination, uint32_t link_mtu ) const noexcept;

        //  Drops what the link holds of this family, and forgets its learned routes and path MTUs.

        void                 forget_link( uint32_t link, ip_family family );

        //  Everything here that expires: learned routes and path MTUs, then held datagrams.

        void                 poll( stack_time now );

        stack_time           next_deadline() const noexcept;

        stack_statistics        &statistics_;
        held_datagrams          held_;
        route_cache             routes_;
        path_mtu_cache          paths_;
        outgoing_frame          outgoing_;              //  what is here must go, or be held, before the next is built
    };
} // namespace minimaltcpip
