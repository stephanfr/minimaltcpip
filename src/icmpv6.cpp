// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "icmpv6.h"

#include <optional>

namespace minimaltcpip
{
    //  A next header its host doesn't have is PARAMETER_PROBLEM and not PROTOCOL_UNREACHABLE: TCP may not give up a
    //      connection for a parameter problem (RFC 9293 3.9.2.2).

    icmp_error_kind icmpv6::error_kind(uint8_t type, uint8_t code) noexcept
    {
        switch (type)
        {
        case DESTINATION_UNREACHABLE:
            return (code == CODE_PORT_UNREACHABLE) ? icmp_error_kind::PORT_UNREACHABLE : icmp_error_kind::OTHER_UNREACHABLE;

        case PACKET_TOO_BIG:
            return icmp_error_kind::PACKET_TOO_BIG;

        case TIME_EXCEEDED:
            return icmp_error_kind::TIME_EXCEEDED;

        case PARAMETER_PROBLEM:
            return icmp_error_kind::PARAMETER_PROBLEM;

        default:
            return icmp_error_kind::NONE;
        }
    }

    bool icmpv6::may_answer(const ipv6_header &offending, const icmp_error_fields &error) noexcept
    {
        const bool about_an_option = (error.type_ == PARAMETER_PROBLEM) && (error.code_ == static_cast<uint8_t>(ipv6_problem_code::OPTION));

        if (offending.destination().is_multicast() && (error.type_ != PACKET_TOO_BIG) && !about_an_option)
        {
            return false;
        }

        if (!offending.source().is_assignable_host())
        {
            return false;
        }

        const minstd::optional<ipv6_upper_layer> carried = offending.upper_layer();

        return !carried || (carried->protocol_ != ipv6_header::PROTOCOL_ICMPV6) ||
               (!is_error(carried->bytes_[0]) && (carried->bytes_[0] != REDIRECT));
    }

    ip_datagram icmpv6_datagram_for(const ipv6_endpoints &endpoints, const icmpv6_fields &fields, byte_view body) noexcept
    {
        constexpr uint16_t NO_IDENTIFICATION = 0;       //  IPv6 has one only in a Fragment header

        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(fields.type_);
        header.append(fields.code_);
        header.append_be16(0);
        header.append_be32(fields.rest_);
        header.put_be16(2, ip_transport_checksum(endpoints, ipv6_header::PROTOCOL_ICMPV6, header.view(), body));

        return ip_datagram(ipv6_header::PROTOCOL_ICMPV6, endpoints, NO_IDENTIFICATION, {.header_ = header.view(), .data_ = body}, fields.hop_limit_);
    }

    ip_datagram icmpv6_echo_datagram_for(const ipv6_endpoints &endpoints, const icmp_echo_fields &echo, byte_view data) noexcept
    {
        return icmpv6_datagram_for(endpoints, {.type_ = echo.type_, .rest_ = (static_cast<uint32_t>(echo.identifier_) << 16) | echo.sequence_},
                                   data.first(icmpv6::MAX_ECHO_DATA));
    }

    ip_datagram icmpv6_error_datagram_for(const ipv6_endpoints &endpoints, const icmp_error_fields &error, byte_view offending) noexcept
    {
        return icmpv6_datagram_for(endpoints, {.type_ = error.type_, .code_ = error.code_, .rest_ = error.parameter_}, offending.first(icmpv6::MAX_QUOTE));
    }
} // namespace minimaltcpip
