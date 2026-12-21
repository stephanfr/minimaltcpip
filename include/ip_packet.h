// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "ip_address.h"
#include "ip_endpoints.h"
#include "ipv4.h"
#include "ipv6.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    //  A received datagram once its IP header has been checked: what the transports need of either family's.  Valid while
    //      the frame it came in is.

    class ip_packet
    {
    public:
        ip_packet(const ipv4_header &header) noexcept
            : endpoints_{.source_ = header.source(), .destination_ = header.destination()},
              protocol_(header.protocol()),
              bytes_(header.bytes()),
              payload_(header.payload())
        {
        }

        ip_packet(const ipv6_packet &packet) noexcept
            : endpoints_{.source_ = packet.header().source(), .destination_ = packet.header().destination()},
              protocol_(packet.protocol()),
              bytes_(packet.header().bytes()),
              payload_(packet.payload())
        {
        }

        const ip_endpoints &endpoints() const noexcept
        {
            return endpoints_;
        }

        const ip_address &source() const noexcept
        {
            return endpoints_.source_;
        }

        const ip_address &destination() const noexcept
        {
            return endpoints_.destination_;
        }

        //  Of the payload.

        uint8_t protocol() const noexcept
        {
            return protocol_;
        }

        //  The whole packet, headers included.

        byte_view bytes() const noexcept
        {
            return bytes_;
        }

        byte_view payload() const noexcept
        {
            return payload_;
        }

        //  IPv6's extension headers included.

        size_t header_length() const noexcept
        {
            return bytes_.length() - payload_.length();
        }

    private:
        ip_endpoints endpoints_;
        uint8_t protocol_;
        byte_view bytes_;
        byte_view payload_;
    };
} // namespace minimaltcpip
