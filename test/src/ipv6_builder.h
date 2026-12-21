// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "frame_editor.h"
#include "ipv6.h"
#include "ipv6_address.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    //  An IPv6 packet built header by header, right or wrong.  Each header added becomes what the one before says is
    //      next, and the payload length follows.  Edit what it gives for anything else.
    //
    //      const ipv6_builder packet = ipv6_builder(PEER, HOST).options(ipv6_builder::HOP_BY_HOP).payload(UDP, data);

    class ipv6_builder : public byte_editor<2048>
    {
    public:
        static constexpr uint8_t HOP_BY_HOP = 0;
        static constexpr uint8_t ROUTING = 43;
        static constexpr uint8_t FRAGMENT = 44;
        static constexpr uint8_t NO_NEXT_HEADER = 59;
        static constexpr uint8_t DESTINATION_OPTIONS = 60;

        ipv6_builder(const ipv6_address &source, const ipv6_address &destination) noexcept
        {
            set(0, 0x60);
            set(ipv6_header::NEXT_HEADER_OFFSET, NO_NEXT_HEADER);
            set(7, 64);
            set_bytes(8, source.bytes());
            set_bytes(24, destination.bytes());
            set_length(ipv6_header::SIZE);
        }

        //  An extension header of these options, filled up to a multiple of 8 bytes with one-byte padding.

        ipv6_builder &options(uint8_t protocol, byte_view options = {}) noexcept
        {
            const size_t length = (2 + options.length() + 7) / 8 * 8;

            begin(protocol, length);
            set(named_at_ + 1, static_cast<uint8_t>((length / 8) - 1));
            set_bytes(named_at_ + 2, options);

            return *this;
        }

        ipv6_builder &routing(uint8_t type, uint8_t segments_left) noexcept
        {
            begin(ROUTING, 8);
            set(named_at_ + 2, type);
            set(named_at_ + 3, segments_left);

            return *this;
        }

        ipv6_builder &fragment(size_t offset, bool more, uint32_t identification = 1) noexcept
        {
            begin(FRAGMENT, 8);
            set_be16(named_at_ + 2, static_cast<uint16_t>(offset | (more ? 1 : 0)));
            set_be32(named_at_ + 4, identification);

            return *this;
        }

        ipv6_builder &payload(uint8_t protocol, byte_view data) noexcept
        {
            set(named_at_, protocol);
            append(data);

            return *this;
        }

        ipv6_builder &append(byte_view data) noexcept
        {
            const size_t end = length();

            set_bytes(end, data);
            cut(end + data.length());

            return *this;
        }

        //  To this length, with the payload length right for it.

        ipv6_builder &cut(size_t length) noexcept
        {
            set_length(length);
            set_be16(ipv6_header::PAYLOAD_LENGTH_OFFSET, static_cast<uint16_t>(length - ipv6_header::SIZE));

            return *this;
        }

        //  Where the last header added starts, which is also the byte that says what comes after it.

        size_t last_header() const noexcept
        {
            return named_at_;
        }

    private:
        size_t named_at_ = ipv6_header::NEXT_HEADER_OFFSET;

        void begin(uint8_t protocol, size_t length) noexcept
        {
            const size_t start = byte_editor::length();

            set(named_at_, protocol);
            cut(start + length);
            named_at_ = start;
            set(named_at_, NO_NEXT_HEADER);
        }
    };
} // namespace minimaltcpip
