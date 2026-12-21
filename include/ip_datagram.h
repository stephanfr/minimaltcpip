// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "ethernet.h"
#include "ip_address.h"
#include "ip_endpoints.h"
#include "ipv4.h"
#include "ipv6.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    //  What a datagram carries after its IP header: a transport header built apart from its data, then the data.  Either
    //      may be empty.

    struct ip_contents
    {
        byte_view header_;
        byte_pieces data_;
    };

    //  An IP datagram to send: built whole in its frame, which is addressed once the next hop's hardware address is known.
    //
    //      transmit(datagram.addressed({.source_ = our_mac, .destination_ = next_hop_mac}));

    class ip_datagram
    {
    public:
        static constexpr size_t CAPACITY = ETHERNET_MAX_PAYLOAD;
        static constexpr size_t MAX_CONTENTS = CAPACITY - ipv4_header::SIZE;        //  of either family

        static constexpr size_t header_size(ip_family family) noexcept
        {
            return (family == ip_family::IPV4) ? ipv4_header::SIZE : ipv6_header::SIZE;
        }

        static constexpr size_t max_contents(ip_family family) noexcept
        {
            return CAPACITY - header_size(family);
        }

        ip_datagram() noexcept = default;

        //  The header of the endpoints' family, then the contents.  Contents past max_contents() are cut off.  IPv4's is
        //      SIZE long with don't-fragment set, and only it has the identification.  Endpoints of two families make an
        //      empty datagram.

        ip_datagram(uint8_t protocol, const ip_endpoints &endpoints, uint16_t identification, const ip_contents &contents,
                    uint8_t hop_limit = ipv4_header::DEFAULT_TTL) noexcept;

        //  The frame it is in, valid while the datagram is, or a copy of it.

        const ethernet_frame &addressed(const link_addresses &link) noexcept;
        ethernet_frame to_frame(const link_addresses &link) const noexcept;

        byte_view bytes() const & noexcept;

        byte_view bytes() const && = delete;

        size_t length() const noexcept
        {
            return bytes().length();
        }

        ip_address destination() const noexcept;

    private:
        ethernet_frame frame_;
    };
} // namespace minimaltcpip
