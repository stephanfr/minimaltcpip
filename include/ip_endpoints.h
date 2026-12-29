// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <optional>

#include "ip_address.h"
#include "ipv4_address.h"
#include "ipv6_address.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    struct ipv4_endpoints;
    struct ipv6_endpoints;

    //  Who a datagram is from and to, both of one family.  Build it with designated initializers so each address is named
    //      where it is chosen:
    //
    //      {.source_ = our_address, .destination_ = server}

    struct ip_endpoints
    {
        ip_address source_;
        ip_address destination_;

        constexpr ip_family family() const noexcept
        {
            return destination_.family();
        }

        //  Empty unless both are IPv4.

        minstd::optional<ipv4_endpoints> as_ipv4() const noexcept;

        //  Empty unless both are IPv6.

        minstd::optional<ipv6_endpoints> as_ipv6() const noexcept;

        bool operator==(const ip_endpoints &) const noexcept = default;

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.source_, self.destination_);
            archive.require(self.source_.family() == self.destination_.family());
        }
    };

    //  The same for what only IPv4 has: ICMP for IPv4, and DHCP.

    struct ipv4_endpoints
    {
        ipv4_address source_;
        ipv4_address destination_;

        operator ip_endpoints() const noexcept
        {
            return {.source_ = source_, .destination_ = destination_};
        }
    };

    //  And for what only IPv6 has: ICMPv6.

    struct ipv6_endpoints
    {
        ipv6_address source_;
        ipv6_address destination_;

        operator ip_endpoints() const noexcept
        {
            return {.source_ = source_, .destination_ = destination_};
        }
    };

    //  The checksum sum of the pseudo-header UDP and TCP checksums cover: the addresses, the protocol, and the length of
    //      what the protocol carries, its header included (RFC 9293 3.1, RFC 8200 8.1).

    uint32_t ip_pseudo_header_sum(const ip_endpoints &endpoints, uint8_t protocol, size_t length) noexcept;

    //  The checksum of a UDP datagram or TCP segment.  Over one that holds its own correct checksum, this is 0.

    uint16_t ip_transport_checksum(const ip_endpoints &endpoints, uint8_t protocol, byte_view segment) noexcept;

    //  The same for a header built apart from its data.  The header must be of even length, so the data's sum carries on
    //      from its.

    uint16_t ip_transport_checksum(const ip_endpoints &endpoints, uint8_t protocol, byte_view header, const byte_pieces &data) noexcept;
} // namespace minimaltcpip
