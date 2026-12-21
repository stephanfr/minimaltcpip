// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ip_endpoints.h"

namespace minimaltcpip
{
    namespace
    {
        uint32_t address_sum(const ip_address &address) noexcept
        {
            if (const minstd::optional<ipv6_address> ipv6 = address.as_ipv6())
            {
                return checksum_add(0, ipv6->bytes());
            }

            const uint32_t ipv4 = address.as_ipv4()->value();

            return (ipv4 >> 16) + (ipv4 & 0xFFFF);
        }
    } // namespace

    minstd::optional<ipv4_endpoints> ip_endpoints::as_ipv4() const noexcept
    {
        const minstd::optional<ipv4_address> source = source_.as_ipv4();
        const minstd::optional<ipv4_address> destination = destination_.as_ipv4();

        if (!source || !destination)
        {
            return minstd::nullopt;
        }

        return ipv4_endpoints{.source_ = *source, .destination_ = *destination};
    }

    minstd::optional<ipv6_endpoints> ip_endpoints::as_ipv6() const noexcept
    {
        const minstd::optional<ipv6_address> source = source_.as_ipv6();
        const minstd::optional<ipv6_address> destination = destination_.as_ipv6();

        if (!source || !destination)
        {
            return minstd::nullopt;
        }

        return ipv6_endpoints{.source_ = *source, .destination_ = *destination};
    }

    //  The families lay out the protocol and the length differently, but add up to the same.

    uint32_t ip_pseudo_header_sum(const ip_endpoints &endpoints, uint8_t protocol, size_t length) noexcept
    {
        return address_sum(endpoints.source_) + address_sum(endpoints.destination_) + protocol + static_cast<uint32_t>(length);
    }

    uint16_t ip_transport_checksum(const ip_endpoints &endpoints, uint8_t protocol, byte_view segment) noexcept
    {
        return ip_transport_checksum(endpoints, protocol, segment, byte_pieces());
    }

    uint16_t ip_transport_checksum(const ip_endpoints &endpoints, uint8_t protocol, byte_view header, const byte_pieces &data) noexcept
    {
        const uint32_t pseudo = ip_pseudo_header_sum(endpoints, protocol, header.length() + data.length());

        return checksum_finish(checksum_add(checksum_add(pseudo, header), data));
    }
} // namespace minimaltcpip
