// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "udp.h"

#include "net_bytes.h"

namespace minimaltcpip
{
    namespace
    {
        //  The sum of the pseudo-header: addresses, protocol and UDP length.

        uint32_t pseudo_header_sum(ipv4_address source, ipv4_address destination, size_t udp_length)
        {
            byte_buffer<12> pseudo;

            pseudo.append_be32(source.value());
            pseudo.append_be32(destination.value());
            pseudo.append(0);
            pseudo.append(ipv4_header::PROTOCOL_UDP);
            pseudo.append_be16(static_cast<uint16_t>(udp_length));

            return checksum_add(0, pseudo.view());
        }
    } // namespace

    udp_datagram::parse_result udp_datagram::parse(const ipv4_header &packet) noexcept
    {
        const byte_view data = packet.payload();

        if (packet.protocol() != ipv4_header::PROTOCOL_UDP)
        {
            return minstd::unexpected(parse_result_code::NOT_UDP);
        }

        if (data.length() < HEADER_SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        const size_t udp_length = data.be16(4);

        if ((udp_length < HEADER_SIZE) || (udp_length > data.length()))
        {
            return minstd::unexpected(parse_result_code::BAD_LENGTH);
        }

        //  A zero checksum means the sender computed none.

        if ((data.be16(6) != 0) &&
            (checksum_finish(checksum_add(pseudo_header_sum(packet.source(), packet.destination(), udp_length), data.first(udp_length))) != 0))
        {
            return minstd::unexpected(parse_result_code::BAD_CHECKSUM);
        }

        udp_datagram datagram;

        datagram.source_port_ = udp_port(data.be16(0));
        datagram.destination_port_ = udp_port(data.be16(2));
        datagram.payload_ = data.subview(HEADER_SIZE, udp_length - HEADER_SIZE);

        return datagram;
    }

    minstd::string_view udp_datagram::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::NOT_UDP:
            return "not UDP";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::BAD_LENGTH:
            return "bad length";
        case parse_result_code::BAD_CHECKSUM:
            return "bad checksum";
        }

        return "unknown";
    }

    ipv4_datagram udp_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const udp_ports &ports, byte_view payload) noexcept
    {
        payload = payload.first(udp_datagram::MAX_PAYLOAD);

        const size_t udp_length = udp_datagram::HEADER_SIZE + payload.length();
        byte_buffer<udp_datagram::HEADER_SIZE> header;

        header.append_be16(ports.source_.value());
        header.append_be16(ports.destination_.value());
        header.append_be16(static_cast<uint16_t>(udp_length));
        header.append_be16(0);

        //  The header is of even length, so the payload's sum carries on from it.

        const uint32_t sum = checksum_add(checksum_add(pseudo_header_sum(endpoints.source_, endpoints.destination_, udp_length), header.view()), payload);
        const uint16_t checksum = checksum_finish(sum);

        //  A computed 0 goes out as all ones: 0 would say there is no checksum.

        header.put_be16(6, (checksum == 0) ? 0xFFFF : checksum);

        return ipv4_datagram(ipv4_header::PROTOCOL_UDP, endpoints, identification, {.header_ = header.view(), .data_ = payload});
    }
} // namespace minimaltcpip
