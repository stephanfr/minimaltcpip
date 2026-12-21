// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>
#include <string_view>

#include "icmp.h"
#include "ip_address.h"
#include "ip_endpoints.h"
#include "net_bytes.h"
#include "tcp.h"
#include "udp.h"

namespace minimaltcpip
{
    //  What a control block sends with.  A failure at once is only returned, never also reported to on_send_failed().

    class control_block_sender
    {
    public:
        enum class send_result_code : uint32_t
        {
            SUCCESS = 0,            //  handed to the interface, or held while the next hop is looked for
            BAD_DESTINATION,        //  not a host that can be sent to, nor a broadcast its sender may use
            NO_ROUTE,
            AMBIGUOUS_LINK,         //  a link-local address, which says nothing of its link, and the sender has several
            TOO_LONG,
            NOT_SENT,               //  the interface refused it
            BUSY,                   //  the interface is full for now; only a TCP segment's sender is told it apart
        };

        using send_result = minstd::status_result<send_result_code>;

        static minstd::string_view to_string( send_result_code code ) noexcept
        {
            switch (code)
            {
            case send_result_code::SUCCESS:
                return "success";
            case send_result_code::BAD_DESTINATION:
                return "bad destination";
            case send_result_code::NO_ROUTE:
                return "no route";
            case send_result_code::AMBIGUOUS_LINK:
                return "ambiguous link";
            case send_result_code::TOO_LONG:
                return "too long";
            case send_result_code::NOT_SENT:
                return "not sent";
            case send_result_code::BUSY:
                return "busy";
            }

            return "unknown";
        }

        virtual send_result send_udp( udp_port source_port, const udp_endpoint &destination, byte_view payload ) = 0;

        virtual send_result send_echo_request( const ip_address &destination, const icmp_echo_fields &fields, size_t payload_length ) = 0;

        //  From 'addresses.source_', which must be one of the stack's: a connection's segments always come from its address.

        virtual send_result send_tcp( const ip_endpoints &addresses, const tcp_segment_fields &fields, const byte_pieces &payload ) = 0;

    protected:
        ~control_block_sender() = default;
    };
} // namespace minimaltcpip
