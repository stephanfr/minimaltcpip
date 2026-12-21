// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4.h"

#include "net_bytes.h"

namespace minimaltcpip
{
    ipv4_header::parse_result ipv4_header::parse(const ethernet_frame &frame) noexcept
    {
        if (frame.length() < ethernet_header::SIZE + SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if (frame.ethertype() != ethernet_header::ETHERTYPE_IPV4)
        {
            return minstd::unexpected(parse_result_code::NOT_IPV4);
        }

        return parse(frame.payload());
    }

    ipv4_header::parse_result ipv4_header::parse(byte_view packet) noexcept
    {
        if (packet.length() < SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if ((packet[0] >> 4) != 4)
        {
            return minstd::unexpected(parse_result_code::BAD_VERSION);
        }

        const uint32_t header_length = (packet[0] & 0x0F) * 4U;

        if ((header_length < SIZE) || (header_length > packet.length()))
        {
            return minstd::unexpected(parse_result_code::BAD_HEADER_LENGTH);
        }

        const uint32_t total_length = packet.be16(2);

        if ((total_length < header_length) || (total_length > packet.length()))
        {
            return minstd::unexpected(parse_result_code::BAD_TOTAL_LENGTH);
        }

        if (internet_checksum(packet.first(header_length)) != 0)
        {
            return minstd::unexpected(parse_result_code::BAD_CHECKSUM);
        }

        ipv4_header header;

        header.header_length_ = header_length;
        header.total_length_ = total_length;
        header.identification_ = packet.be16(4);
        header.fragment_ = packet.be16(6);
        header.ttl_ = packet[8];
        header.protocol_ = packet[9];
        header.source_ = ipv4_address(packet.be32(12));
        header.destination_ = ipv4_address(packet.be32(16));
        header.packet_ = packet.first(total_length);
        header.payload_ = packet.subview(header_length, total_length - header_length);

        return header;
    }

    minstd::string_view ipv4_header::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::NOT_IPV4:
            return "not IPv4";
        case parse_result_code::BAD_VERSION:
            return "bad version";
        case parse_result_code::BAD_HEADER_LENGTH:
            return "bad header length";
        case parse_result_code::BAD_TOTAL_LENGTH:
            return "bad total length";
        case parse_result_code::BAD_CHECKSUM:
            return "bad checksum";
        }

        return "unknown";
    }
} // namespace minimaltcpip
