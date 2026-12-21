// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "ip_endpoints.h"
#include "ipv4.h"
#include "ipv6.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    //  A received fragment of either family, as reassembly needs it.  Valid while the packet it was read from is.

    class ip_fragment
    {
    public:
        //  Of one that is a fragment, as is_fragment() or fragment() says.

        ip_fragment(const ipv4_header &header) noexcept
            : endpoints_{.source_ = header.source(), .destination_ = header.destination()},
              identification_(header.identification()),
              protocol_(header.protocol()),
              offset_(header.fragment_offset()),
              more_(header.more_fragments()),
              header_(header.bytes().first(header.header_length())),
              data_(header.payload())
        {
        }

        ip_fragment(const ipv6_packet &packet) noexcept
            : endpoints_{.source_ = packet.header().source(), .destination_ = packet.header().destination()},
              protocol_(packet.protocol()),
              header_(packet.header().bytes().first(packet.header().bytes().length() - packet.payload().length())),
              data_(packet.payload()),
              next_header_offset_(packet.next_header_offset())
        {
            if (packet.fragment())
            {
                identification_ = packet.fragment()->identification_;
                offset_ = packet.fragment()->offset_;
                more_ = packet.fragment()->more_;
            }
        }

        const ip_endpoints &endpoints() const noexcept
        {
            return endpoints_;
        }

        uint32_t identification() const noexcept
        {
            return identification_;
        }

        uint8_t protocol() const noexcept
        {
            return protocol_;
        }

        //  In bytes.

        size_t offset() const noexcept
        {
            return offset_;
        }

        bool more() const noexcept
        {
            return more_;
        }

        //  All before the data, IPv6's Fragment header at its end.

        byte_view header() const noexcept
        {
            return header_;
        }

        byte_view data() const noexcept
        {
            return data_;
        }

        //  IPv6's only: the byte in header() that says a Fragment header is next.

        size_t next_header_offset() const noexcept
        {
            return next_header_offset_;
        }

    private:
        ip_endpoints endpoints_;
        uint32_t identification_ = 0;
        uint8_t protocol_ = 0;
        size_t offset_ = 0;
        bool more_ = false;
        byte_view header_;
        byte_view data_;
        size_t next_header_offset_ = 0;
    };
} // namespace minimaltcpip
