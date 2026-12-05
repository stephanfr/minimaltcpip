// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <result>

#include "control_block.h"
#include "control_block_sender.h"
#include "ipv4_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"
#include "ring_queue.h"
#include "stack_time.h"
#include "udp.h"

namespace minimaltcpip
{
    //  A datagram, with the address it was sent to and the binding it came in on (RFC 1122 4.1.3.5): udp_socket::reply()
    //      answers it from the one, out of the other.

    struct received_datagram
    {
        udp_endpoint                                source_;
        ipv4_address                                destination_;   //  ours, or a broadcast
        control_block_id                            binding_;
        byte_buffer<udp_datagram::MAX_PAYLOAD>      payload_;
    };

    //  An ICMP error about a datagram a socket sent (RFC 1122 4.1.3.3).

    struct udp_error
    {
        udp_endpoint        destination_;                     //  of the datagram it is about
        ipv4_address        reporter_;
        uint8_t             type_ = 0;
        uint8_t             code_ = 0;
        minstd::optional<uint32_t> path_mtu_;                 //  for fragmentation needed: the largest datagram the stack
                                                              //      now sends to destination_
    };

    enum class receive_udp_result_code : uint32_t
    {
        SUCCESS = 0,
        CLOSED,
        EMPTY,
    };

    //  An open port's queue of datagrams, and the latest error about what was sent from it.

    class udp_socket_block
    {
    public:

        using input_type = udp_input;

        static constexpr uint32_t        QUEUE_DEPTH = network_stack_limits::UDP_QUEUE_DEPTH;

        using receive_result = minstd::value_result<receive_udp_result_code, received_datagram>;
        using error_result = minstd::value_result<receive_udp_result_code, udp_error>;

        explicit udp_socket_block( udp_port port ) noexcept
            : port_(port)
        {
        }

        //  RECEIVED only when the queue was empty; the stack reports it again after a read that leaves some.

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

        //  The oldest datagram, or EMPTY.

        receive_result                   receive();

        bool                             has_datagrams() const noexcept
        {
            return !queue_.empty();
        }

        //  The latest error, once, or EMPTY.

        error_result                     take_error();

    private:

        udp_port                                              port_;
        minstd::optional<udp_error>                           error_;
        ring_queue<received_datagram, QUEUE_DEPTH>            queue_;
    };

    static_assert(control_block<udp_socket_block>);
} // namespace minimaltcpip
