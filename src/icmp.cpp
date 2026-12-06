// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "icmp.h"

#include "net_bytes.h"

namespace minimaltcpip
{
    icmp_message::parse_result icmp_message::parse(const ipv4_header &packet) noexcept
    {
        const byte_view data = packet.payload();

        if (packet.protocol() != ipv4_header::PROTOCOL_ICMP)
        {
            return minstd::unexpected(parse_result_code::NOT_ICMP);
        }

        if (data.length() < HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if (internet_checksum(data) != 0)
        {
            return minstd::unexpected(parse_result_code::BAD_CHECKSUM);
        }

        icmp_message message;

        message.type_ = data[0];
        message.code_ = data[1];
        message.identifier_ = data.be16(4);
        message.sequence_ = data.be16(6);
        message.payload_ = data.subview(HEADER_SIZE);

        return message;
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

    ipv4_datagram icmp_echo_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const icmp_echo_fields &echo,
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

        return ipv4_datagram(ipv4_header::PROTOCOL_ICMP, endpoints, identification, {.header_ = header.view(), .data_ = data});
    }

    ipv4_datagram icmp_error_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const icmp_error_fields &error,
                                          byte_view quote) noexcept
    {
        quote = quote.first(icmp_message::MAX_ECHO_DATA);

        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(error.type_);
        header.append(error.code_);
        header.append_be16(0);
        header.append_be32(0);

        //  The header is of even length, so the quote's sum carries on from it.

        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), quote)));

        return ipv4_datagram(ipv4_header::PROTOCOL_ICMP, endpoints, identification, {.header_ = header.view(), .data_ = quote});
    }

    //  The quoted header isn't checked as a received one is: a router may have changed it on the way, and only its
    //      fields are wanted.

    icmp_quote::parse_result icmp_quote::parse(const icmp_message &message) noexcept
    {
        const byte_view data = message.payload();

        if (data.length() < ipv4_header::SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if ((data[0] >> 4) != 4)
        {
            return minstd::unexpected(parse_result_code::NOT_IPV4);
        }

        const size_t header_length = (data[0] & 0x0F) * 4U;

        if (header_length < ipv4_header::SIZE)
        {
            return minstd::unexpected(parse_result_code::BAD_HEADER_LENGTH);
        }

        if (data.length() < header_length + icmp_message::HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        const byte_view carried = data.subview(header_length);
        icmp_quote quote;

        quote.protocol_ = data[9];
        quote.total_length_ = data.be16(2);
        quote.source_ = ipv4_address(data.be32(12));
        quote.destination_ = ipv4_address(data.be32(16));
        quote.echo_request_ = (quote.protocol_ == ipv4_header::PROTOCOL_ICMP) && (carried[0] == icmp_message::ECHO_REQUEST);
        quote.identifier_ = quote.echo_request_ ? carried.be16(4) : 0;
        quote.sequence_ = quote.echo_request_ ? carried.be16(6) : 0;
        quote.source_port_ = (quote.protocol_ == ipv4_header::PROTOCOL_UDP) ? udp_port(carried.be16(0)) : udp_port();
        quote.destination_port_ = (quote.protocol_ == ipv4_header::PROTOCOL_UDP) ? udp_port(carried.be16(2)) : udp_port();

        //  The 8 bytes a quote must carry hold TCP's ports and sequence number, but not its acknowledgment number.

        if (quote.protocol_ == ipv4_header::PROTOCOL_TCP)
        {
            quote.tcp_source_port_ = tcp_port(carried.be16(0));
            quote.tcp_destination_port_ = tcp_port(carried.be16(2));
            quote.tcp_sequence_number_ = tcp_sequence(carried.be32(4));
        }

        return quote;
    }

    minstd::string_view icmp_quote::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::NOT_IPV4:
            return "not IPv4";
        case parse_result_code::BAD_HEADER_LENGTH:
            return "bad header length";
        }

        return "unknown";
    }
} // namespace minimaltcpip
