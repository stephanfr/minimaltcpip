// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ip_datagram.h"

#include <optional>

namespace minimaltcpip
{
    namespace
    {
        constexpr uint16_t DONT_FRAGMENT = 0x4000;

        constexpr size_t IPV4_TOTAL_LENGTH = 2;
        constexpr size_t IPV4_CHECKSUM = 10;
        constexpr size_t IPV4_DESTINATION = 16;

        constexpr uint32_t IPV6_VERSION = 6U << 28;         //  with no traffic class or flow label
        constexpr size_t IPV6_DESTINATION = 24;

        constexpr uint16_t ethertype_of(ip_family family) noexcept
        {
            return (family == ip_family::IPV4) ? ethernet_header::ETHERTYPE_IPV4 : ethernet_header::ETHERTYPE_IPV6;
        }

        uint8_t version_of(byte_view packet) noexcept
        {
            return packet[0] >> 4;
        }
    } // namespace

    ip_datagram::ip_datagram(uint8_t protocol, const ip_endpoints &endpoints, uint16_t identification, const ip_contents &contents,
                             uint8_t hop_limit) noexcept
        : frame_(ethernet_frame::unaddressed(ethertype_of(endpoints.family())))
    {
        const size_t most = max_contents(endpoints.family());
        const byte_view contents_header = contents.header_.first(most);
        const byte_pieces data = contents.data_.cut(most - contents_header.length());
        const size_t length = contents_header.length() + data.length();
        const minstd::optional<ipv6_address> source = endpoints.source_.as_ipv6();
        const minstd::optional<ipv6_address> destination = endpoints.destination_.as_ipv6();

        if (const minstd::optional<ipv4_endpoints> ipv4 = endpoints.as_ipv4())
        {
            byte_buffer<ipv4_header::SIZE> header;

            header.append(0x45);
            header.append(0);
            header.append_be16(static_cast<uint16_t>(ipv4_header::SIZE + length));
            header.append_be16(identification);
            header.append_be16(DONT_FRAGMENT);
            header.append(hop_limit);
            header.append(protocol);
            header.append_be16(0);
            header.append_be32(ipv4->source_.value());
            header.append_be32(ipv4->destination_.value());
            header.put_be16(IPV4_CHECKSUM, internet_checksum(header.view()));

            frame_.append(header.view());
        }
        else if (source && destination)
        {
            byte_buffer<ipv6_header::SIZE> header;

            header.append_be32(IPV6_VERSION);
            header.append_be16(static_cast<uint16_t>(length));
            header.append(protocol);
            header.append(hop_limit);
            header.append(source->bytes());
            header.append(destination->bytes());

            frame_.append(header.view());
        }
        else
        {
            return;
        }

        frame_.append(contents_header);
        frame_.append(data);
    }

    const ethernet_frame &ip_datagram::addressed(const link_addresses &link) noexcept
    {
        frame_.address(link);

        return frame_;
    }

    ethernet_frame ip_datagram::to_frame(const link_addresses &link) const noexcept
    {
        return ethernet_frame(link, frame_.ethertype(), bytes());
    }

    //  A short one's frame is padded, so its length is the header's.

    byte_view ip_datagram::bytes() const & noexcept
    {
        const byte_view packet = frame_.payload();

        switch (version_of(packet))
        {
            case 4:
                return packet.first(packet.be16(IPV4_TOTAL_LENGTH));

            case 6:
                return packet.first(ipv6_header::SIZE + packet.be16(ipv6_header::PAYLOAD_LENGTH_OFFSET));
        }

        return byte_view();
    }

    ip_address ip_datagram::destination() const noexcept
    {
        const byte_view packet = bytes();

        if (version_of(packet) == 6)
        {
            return ipv6_address(packet.subview(IPV6_DESTINATION));
        }

        return ipv4_address(packet.be32(IPV4_DESTINATION));
    }
} // namespace minimaltcpip
