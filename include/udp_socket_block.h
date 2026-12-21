// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include <atomic>
#include <optional>
#include <result>

#include "control_block.h"
#include "control_block_sender.h"
#include "icmp_error_kind.h"
#include "ip_address.h"
#include "latest_value.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "ring_queue.h"
#include "stack_time.h"
#include "udp.h"
#include "wake_flag.h"

namespace minimaltcpip
{
    //  A datagram, with the address it was sent to and the binding it came in on (RFC 1122 4.1.3.5): udp_socket::reply()
    //      answers it from the one, out of the other.

    struct received_datagram
    {
        udp_endpoint                                source_;
        ip_address                                  destination_;   //  ours, a broadcast or a group
        control_block_id                            binding_;
        byte_buffer<udp_datagram::MAX_PAYLOAD>      payload_;
    };

    //  An ICMP error about a datagram a socket sent (RFC 1122 4.1.3.3).

    struct udp_error
    {
        udp_endpoint        destination_;                     //  of the datagram it is about
        ip_address          reporter_;
        icmp_error_kind     kind_ = icmp_error_kind::NONE;
        uint8_t             type_ = 0;                        //  this and the code as received, to show
        uint8_t             code_ = 0;
        minstd::optional<uint32_t> path_mtu_;                 //  for PACKET_TOO_BIG: the largest datagram the stack
                                                              //      now sends to destination_
    };

    enum class receive_udp_result_code : uint32_t
    {
        SUCCESS = 0,
        CLOSED,
        EMPTY,
    };

    //  An open port's queue of datagrams, and the latest error about what was sent from it.  The stack adds to them,
    //      and the socket's owner takes from them with receive() and take_error(), without the stack's lock: one
    //      receiving task, besides the stack.

    class udp_socket_block
    {
    public:

        using input_type = udp_input;

        static constexpr uint32_t        QUEUE_DEPTH = network_stack_limits::UDP_QUEUE_DEPTH;

        using receive_result = minstd::reference_result<receive_udp_result_code, const received_datagram>;
        using error_result = minstd::value_result<receive_udp_result_code, udp_error>;

        explicit udp_socket_block( udp_port port ) noexcept
            : port_(port)
        {
        }

        //  RECEIVED once a receive() has found or left the queue empty.

        step                             on_input( const udp_input              &input,
                                                   control_block_sender         &sender );

        step                             on_icmp_error( const icmp_report       &report );
        step                             on_deadline( stack_time                now,
                                                      control_block_sender      &sender );

        //  Nothing: UDP promises no more.

        step                             on_send_failed( send_failure failure );

        stack_time                       next_deadline() const noexcept
        {
            return NO_DEADLINE;
        }

        udp_port                         port() const noexcept
        {
            return port_;
        }

        //  The oldest datagram, or EMPTY.  It is the caller's to read until the next receive(), which lets it go.

        receive_result                   receive() noexcept;

        //  The latest error, once, or EMPTY.

        error_result                     take_error() noexcept;

    private:

        udp_port                                              port_;
        latest_value<udp_error>                               error_;
        ring_queue<received_datagram, QUEUE_DEPTH + 1>        queue_;                    //  one more for what is being read
        minstd::atomic<uint32_t>                              reading_{0};              //  the receiver's: it has the front
        wake_flag                                             receiver_waiting_{true};
    };

    static_assert(control_block<udp_socket_block>);
} // namespace minimaltcpip
