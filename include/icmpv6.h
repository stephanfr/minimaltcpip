// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "icmp.h"
#include "icmp_error_kind.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ipv4.h"
#include "ipv6.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    //  ICMPv6's numbers (RFC 4443).  icmp_message and icmp_quote read its messages.

    struct icmpv6
    {
        static constexpr uint8_t DESTINATION_UNREACHABLE = 1;
        static constexpr uint8_t PACKET_TOO_BIG = 2;
        static constexpr uint8_t TIME_EXCEEDED = 3;
        static constexpr uint8_t PARAMETER_PROBLEM = 4;
        static constexpr uint8_t ECHO_REQUEST = 128;
        static constexpr uint8_t ECHO_REPLY = 129;

        //  Multicast Listener Discovery's (RFC 2710 and RFC 3810).

        static constexpr uint8_t LISTENER_QUERY = 130;
        static constexpr uint8_t LISTENER_REPORT = 131;
        static constexpr uint8_t LISTENER_DONE = 132;
        static constexpr uint8_t LISTENER_REPORT_2 = 143;           //  version 2's

        //  Neighbour Discovery's (RFC 4861), which neighbour_message reads.

        static constexpr uint8_t ROUTER_SOLICITATION = 133;
        static constexpr uint8_t ROUTER_ADVERTISEMENT = 134;
        static constexpr uint8_t NEIGHBOUR_SOLICITATION = 135;
        static constexpr uint8_t NEIGHBOUR_ADVERTISEMENT = 136;
        static constexpr uint8_t REDIRECT = 137;

        static constexpr uint8_t CODE_PORT_UNREACHABLE = 4;
        static constexpr uint8_t CODE_REASSEMBLY_TIME_EXCEEDED = 1;

        static constexpr size_t MAX_ECHO_DATA = ip_datagram::max_contents(ip_family::IPV6) - icmp_message::HEADER_SIZE;

        //  An error must fit in every link's MTU (RFC 4443 2.4 (c)).

        static constexpr size_t MAX_QUOTE = ipv6_header::MINIMUM_MTU - ipv6_header::SIZE - icmp_message::HEADER_SIZE;

        static constexpr bool is_error(uint8_t type) noexcept
        {
            return type < ECHO_REQUEST;
        }

        static icmp_error_kind error_kind(uint8_t type, uint8_t code) noexcept;

        //  Whether a packet may be answered with this error (RFC 4443 2.4 (e)): not one that carries an error or a
        //      redirect, nor one from an address no single host has, nor, but for two errors, one sent to a group.

        static bool may_answer(const ipv6_header &offending, const icmp_error_fields &error) noexcept;
    };

    struct icmpv6_fields
    {
        uint8_t type_;
        uint8_t code_ = 0;
        uint32_t rest_ = 0;                                     //  the header's last 4 bytes
        uint8_t hop_limit_ = ipv4_header::DEFAULT_TTL;
    };

    //  A message of any type.  A body that doesn't fit in the datagram makes its checksum wrong.

    ip_datagram icmpv6_datagram_for(const ipv6_endpoints &endpoints, const icmpv6_fields &fields, byte_view body) noexcept;

    //  An echo request or reply in an IPv6 datagram.  Data past icmpv6::MAX_ECHO_DATA is cut off.

    ip_datagram icmpv6_echo_datagram_for(const ipv6_endpoints &endpoints, const icmp_echo_fields &echo, byte_view data) noexcept;

    //  An error message quoting 'offending', the whole packet it is about.  What is past icmpv6::MAX_QUOTE is cut off.

    ip_datagram icmpv6_error_datagram_for(const ipv6_endpoints &endpoints, const icmp_error_fields &error, byte_view offending) noexcept;
} // namespace minimaltcpip
