// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "control_block.h"
#include "control_block_sender.h"
#include "icmp_error_kind.h"
#include "ip_address.h"
#include "stack_time.h"

namespace minimaltcpip
{
    enum class echo_state : uint32_t
    {
        CLOSED = 0,                 //  its owner was closed, or moved from
        WAITING,
        REPLIED,
        UNREACHABLE,                //  an ICMP error answered it
        UNRESOLVED,                 //  the next hop never said what its hardware address is
        NOT_SENT,                   //  while the next hop was looked for, a newer datagram needed the room, the MTU shrank, or
                                    //      the address or link went away
        TIMED_OUT,
    };

    struct echo_status
    {
        echo_state          state_ = echo_state::CLOSED;
        ip_address          destination_;
        ip_address          responder_;                       //  of the reply or the error
        icmp_error_kind     error_kind_ = icmp_error_kind::NONE;
        uint8_t             error_type_ = 0;                  //  this and the code as received, to show
        uint8_t             error_code_ = 0;
        stack_time          sent_;
        stack_time          answered_;
    };

    //  One echo request and what came of it: TIMED_OUT if nothing has come by its deadline.

    class icmp_echo
    {
    public:
        using input_type = echo_input;


        //  WAITING, and nothing sent until start().
        icmp_echo( const ip_address    &destination,
                   const icmp_echo_fields &request,
                   size_t               payload_length,
                   milliseconds         timeout,
                   stack_time           now ) noexcept;

        //  Anything but SUCCESS means the request never went out, and the echo should be released unstarted.
        control_block_sender::send_result start( control_block_sender &sender );

        step                             on_input( const echo_input &input, control_block_sender &sender );
        step                             on_icmp_error( const icmp_report &report );
        step                             on_deadline( stack_time now, control_block_sender &sender );
        step                             on_send_failed( send_failure failure );

        stack_time                       next_deadline() const noexcept
        {
            return (status_.state_ == echo_state::WAITING) ? deadline_ : NO_DEADLINE;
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
        stack_time                       deadline_;
        echo_status                      status_;

        //  Nothing once it has settled.
        step                             settle( echo_state state );
    };

    static_assert(control_block<icmp_echo>);
} // namespace minimaltcpip
