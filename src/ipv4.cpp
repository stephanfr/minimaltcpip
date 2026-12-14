// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv4.h"

#include "net_bytes.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr uint16_t DONT_FRAGMENT = 0x4000;
    } // namespace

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

    ipv4_datagram::ipv4_datagram(uint8_t protocol, const ipv4_endpoints &endpoints, uint16_t identification,
                                 const ipv4_contents &contents) noexcept
        : frame_(ethernet_frame::unaddressed(ethernet_header::ETHERTYPE_IPV4))
    {
        const byte_view contents_header = contents.header_.first(MAX_CONTENTS);
        const byte_pieces data = contents.data_.cut(MAX_CONTENTS - contents_header.length());
        byte_buffer<ipv4_header::SIZE> header;

        header.append(0x45);
        header.append(0);
        header.append_be16(static_cast<uint16_t>(ipv4_header::SIZE + contents_header.length() + data.length()));
        header.append_be16(identification);
        header.append_be16(DONT_FRAGMENT);
        header.append(ipv4_header::DEFAULT_TTL);
        header.append(protocol);
        header.append_be16(0);
        header.append_be32(endpoints.source_.value());
        header.append_be32(endpoints.destination_.value());
        header.put_be16(10, internet_checksum(header.view()));

        frame_.append(header.view());
        frame_.append(contents_header);
        frame_.append(data);
    }

    uint32_t ipv4_pseudo_header_sum(const ipv4_endpoints &endpoints, uint8_t protocol, size_t length) noexcept
    {
        byte_buffer<12> pseudo;

        pseudo.append_be32(endpoints.source_.value());
        pseudo.append_be32(endpoints.destination_.value());
        pseudo.append(0);
        pseudo.append(protocol);
        pseudo.append_be16(static_cast<uint16_t>(length));

        return checksum_add(0, pseudo.view());
    }

    uint16_t ipv4_transport_checksum(const ipv4_endpoints &endpoints, uint8_t protocol, byte_view segment) noexcept
    {
        return ipv4_transport_checksum(endpoints, protocol, segment, byte_pieces());
    }

    uint16_t ipv4_transport_checksum(const ipv4_endpoints &endpoints, uint8_t protocol, byte_view header, const byte_pieces &data) noexcept
    {
        const uint32_t pseudo = ipv4_pseudo_header_sum(endpoints, protocol, header.length() + data.length());

        return checksum_finish(checksum_add(checksum_add(pseudo, header), data));
    }

    const ethernet_frame &ipv4_datagram::addressed(const link_addresses &link) noexcept
    {
        frame_.address(link);

        return frame_;
    }

    ethernet_frame ipv4_datagram::to_frame(const link_addresses &link) const noexcept
    {
        return ethernet_frame(link, ethernet_header::ETHERTYPE_IPV4, bytes());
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
