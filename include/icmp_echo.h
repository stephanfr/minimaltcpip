// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "control_block.h"
#include "control_block_sender.h"
#include "ipv4_address.h"

namespace minimaltcpip
{
    enum class echo_state : uint32_t
    {
        FREE = 0,
        WAITING,
        REPLIED,
        UNREACHABLE,                //  an ICMP error answered it
        NO_ROUTE,
        UNRESOLVED,                 //  the next hop never answered ARP
        NOT_SENT,                   //  the interface refused it or its MTU is too small, or no datagram could be held for ARP
        BAD_DESTINATION,            //  unspecified, multicast, loopback, a broadcast, or one of our addresses or networks
    };

    struct echo_status
    {
        echo_state          state_ = echo_state::FREE;
        ipv4_address        destination_;
        ipv4_address        responder_;                       //  of the reply or the error
        uint8_t             error_type_ = 0;
        uint8_t             error_code_ = 0;
        uint64_t            sent_ms_ = 0;
        uint64_t            answered_ms_ = 0;
    };

    //  One echo request and what came of it.  It never times out: its owner gives up on it.

    class icmp_echo
    {
    public:
        using input_type = echo_input;

        static constexpr uint64_t        NO_DEADLINE = ~0ULL;

        //  WAITING, and nothing sent until start().
        icmp_echo( ipv4_address destination, const icmp_echo_fields &request, size_t payload_length, uint64_t now_ms ) noexcept;

        step                             start( control_block_sender &sender );

        //  Instead of start(), for a destination that can't be sent to.
        step                             reject_destination();

        step                             on_input( const echo_input &input, control_block_sender &sender );
        step                             on_icmp_error( const icmp_report &report );
        step                             on_deadline( uint64_t now_ms, control_block_sender &sender );
        step                             on_send_failed( send_failure failure );

        uint64_t                         next_deadline() const noexcept
        {
            return NO_DEADLINE;
        }

        const echo_status                &status() const noexcept
        {
            return status_;
        }

        uint16_t                         identifier() const noexcept
        {
            return request_.identifier_;
        }

    private:
        icmp_echo_fields                 request_;
        size_t                           payload_length_;
        echo_status                      status_;

        //  Nothing once it has settled.
        step                             settle( echo_state state );
    };

    static_assert(control_block<icmp_echo>);
} // namespace minimaltcpip
