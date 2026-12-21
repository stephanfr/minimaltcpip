// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "icmp.h"

#include "icmpv6.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    icmp_message::parse_result icmp_message::parse(const ip_packet &packet) noexcept
    {
        const byte_view data = packet.payload();
        const ip_family family = packet.endpoints().family();
        const uint8_t expected = (family == ip_family::IPV4) ? ipv4_header::PROTOCOL_ICMP : ipv6_header::PROTOCOL_ICMPV6;

        if (packet.protocol() != expected)
        {
            return minstd::unexpected(parse_result_code::NOT_ICMP);
        }

        if (data.length() < HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        //  ICMPv6's covers the packet's addresses too.

        const uint16_t checksum = (family == ip_family::IPV4) ? internet_checksum(data)
                                                             : ip_transport_checksum(packet.endpoints(), ipv6_header::PROTOCOL_ICMPV6, data);

        if (checksum != 0)
        {
            return minstd::unexpected(parse_result_code::BAD_CHECKSUM);
        }

        icmp_message message;

        message.family_ = family;
        message.type_ = data[0];
        message.code_ = data[1];
        message.identifier_ = data.be16(4);
        message.sequence_ = data.be16(6);
        message.payload_ = data.subview(HEADER_SIZE);

        return message;
    }

    //  Source quench is ignored (RFC 6633), and a redirect isn't about what was sent but about the way it went.

    icmp_error_kind icmp_message::error_kind(uint8_t type, uint8_t code) noexcept
    {
        switch (type)
        {
        case DESTINATION_UNREACHABLE:
            switch (code)
            {
            case CODE_PROTOCOL_UNREACHABLE:
                return icmp_error_kind::PROTOCOL_UNREACHABLE;

            case CODE_PORT_UNREACHABLE:
                return icmp_error_kind::PORT_UNREACHABLE;

            case CODE_FRAGMENTATION_NEEDED:
                return icmp_error_kind::PACKET_TOO_BIG;

            default:
                return icmp_error_kind::OTHER_UNREACHABLE;
            }

        case TIME_EXCEEDED:
            return icmp_error_kind::TIME_EXCEEDED;

        case PARAMETER_PROBLEM:
            return icmp_error_kind::PARAMETER_PROBLEM;

        default:
            return icmp_error_kind::NONE;
        }
    }

    icmp_error_kind icmp_message::error_kind() const noexcept
    {
        return (family_ == ip_family::IPV4) ? error_kind(type_, code_) : icmpv6::error_kind(type_, code_);
    }

    minstd::string_view icmp_message::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::NOT_ICMP:
            return "not ICMP";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::BAD_CHECKSUM:
            return "bad checksum";
        }

        return "unknown";
    }

    ip_datagram icmp_echo_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const icmp_echo_fields &echo,
                                       byte_view data) noexcept
    {
        data = data.first(icmp_message::MAX_ECHO_DATA);

        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(echo.type_);
        header.append(0);
        header.append_be16(0);
        header.append_be16(echo.identifier_);
        header.append_be16(echo.sequence_);

        //  The header is of even length, so the data's sum carries on from it.

        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), data)));

        return ip_datagram(ipv4_header::PROTOCOL_ICMP, endpoints, identification, {.header_ = header.view(), .data_ = data});
    }

    ip_datagram icmp_error_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const icmp_error_fields &error,
                                        byte_view quote) noexcept
    {
        quote = quote.first(icmp_message::MAX_ECHO_DATA);

        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(error.type_);
        header.append(error.code_);
        header.append_be16(0);
        header.append_be32(error.parameter_);

        //  The header is of even length, so the quote's sum carries on from it.

        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), quote)));

        return ip_datagram(ipv4_header::PROTOCOL_ICMP, endpoints, identification, {.header_ = header.view(), .data_ = quote});
    }

    //  The quoted header isn't checked as a received one is: a router may have changed it on the way, and only its
    //      fields are wanted.

    icmp_quote::parse_result icmp_quote::parse(const icmp_message &message) noexcept
    {
        const bool ipv6 = (message.family() == ip_family::IPV6);
        const byte_view data = message.payload();

        if (data.length() < ipv4_header::SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if ((data[0] >> 4) != (ipv6 ? 6 : 4))
        {
            return minstd::unexpected(parse_result_code::WRONG_VERSION);
        }

        const size_t header_length = ipv6 ? ipv6_header::SIZE : (data[0] & 0x0F) * 4U;

        if (!ipv6 && (header_length < ipv4_header::SIZE))
        {
            return minstd::unexpected(parse_result_code::BAD_HEADER_LENGTH);
        }

        if (data.length() < header_length + icmp_message::HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        const byte_view carried = data.subview(header_length);
        icmp_quote quote;

        if (ipv6)
        {
            quote.protocol_ = data[ipv6_header::NEXT_HEADER_OFFSET];
            quote.total_length_ = static_cast<uint32_t>(ipv6_header::SIZE) + data.be16(ipv6_header::PAYLOAD_LENGTH_OFFSET);
            quote.source_ = ipv6_address(data.subview(ipv6_header::SOURCE_OFFSET));
            quote.destination_ = ipv6_address(data.subview(ipv6_header::DESTINATION_OFFSET));
            quote.read_carried(carried, ipv6_header::PROTOCOL_ICMPV6, icmpv6::ECHO_REQUEST);
        }
        else
        {
            quote.protocol_ = data[9];
            quote.total_length_ = data.be16(2);
            quote.source_ = ipv4_address(data.be32(12));
            quote.destination_ = ipv4_address(data.be32(16));
            quote.read_carried(carried, ipv4_header::PROTOCOL_ICMP, icmp_message::ECHO_REQUEST);
        }

        return quote;
    }

    //  The 8 bytes a quote must carry hold TCP's ports and sequence number, but not its acknowledgment number.

    void icmp_quote::read_carried(byte_view carried, uint8_t icmp_protocol, uint8_t echo_request_type) noexcept
    {
        if ((protocol_ == icmp_protocol) && (carried[0] == echo_request_type))
        {
            echo_request_ = true;
            identifier_ = carried.be16(4);
            sequence_ = carried.be16(6);
        }
        else if (protocol_ == ipv4_header::PROTOCOL_UDP)
        {
            source_port_ = udp_port(carried.be16(0));
            destination_port_ = udp_port(carried.be16(2));
        }
        else if (protocol_ == ipv4_header::PROTOCOL_TCP)
        {
            tcp_source_port_ = tcp_port(carried.be16(0));
            tcp_destination_port_ = tcp_port(carried.be16(2));
            tcp_sequence_number_ = tcp_sequence(carried.be32(4));
        }
    }

    minstd::string_view icmp_quote::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::WRONG_VERSION:
            return "wrong IP version";
        case parse_result_code::BAD_HEADER_LENGTH:
            return "bad header length";
        }

        return "unknown";
    }
} // namespace minimaltcpip
