// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>

#include "ethernet.h"
#include "ipv4_address.h"
#include "net_bytes.h"
#include "network_stack_limits.h"

namespace minimaltcpip
{
    //  A received IPv4 header (RFC 791).  Options are accepted and skipped.  It also says where its payload lies in the
    //      frame, and is valid while that frame is: the protocols above parse from it.

    class ipv4_header
    {
    public:
        static constexpr size_t SIZE = 20;
        static constexpr size_t MAX_SIZE = 60;

        static constexpr uint8_t PROTOCOL_ICMP = 1;
        static constexpr uint8_t PROTOCOL_TCP = 6;
        static constexpr uint8_t PROTOCOL_UDP = 17;

        static constexpr uint8_t DEFAULT_TTL = network_stack_limits::IPV4_DEFAULT_TTL;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TOO_SHORT,
            NOT_IPV4,         //  the frame's EtherType isn't IPv4's
            BAD_VERSION,
            BAD_HEADER_LENGTH,
            BAD_TOTAL_LENGTH, //  shorter than the header, or longer than the frame
            BAD_CHECKSUM,
        };

        using parse_result = minstd::value_result<parse_result_code, ipv4_header>;

        //  The packet a frame carries.  Anything past total_length() is link padding.

        static parse_result parse(const ethernet_frame &frame) noexcept;

        static parse_result parse(const ethernet_frame &&frame) = delete;

        //  A packet outside a frame, such as a reassembled one.

        static parse_result parse(byte_view packet) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        uint32_t header_length() const noexcept
        {
            return header_length_;
        }

        uint32_t total_length() const noexcept
        {
            return total_length_;
        }

        uint16_t identification() const noexcept
        {
            return identification_;
        }

        //  The flags and offset, as on the wire.

        uint16_t fragment() const noexcept
        {
            return fragment_;
        }

        //  More fragments follow, or this one has an offset.

        bool is_fragment() const noexcept
        {
            return (fragment_ & 0x3FFF) != 0;
        }

        bool more_fragments() const noexcept
        {
            return (fragment_ & 0x2000) != 0;
        }

        //  In bytes.

        size_t fragment_offset() const noexcept
        {
            return static_cast<size_t>(fragment_ & 0x1FFF) * 8;
        }

        uint8_t ttl() const noexcept
        {
            return ttl_;
        }

        uint8_t protocol() const noexcept
        {
            return protocol_;
        }

        ipv4_address source() const noexcept
        {
            return source_;
        }

        ipv4_address destination() const noexcept
        {
            return destination_;
        }

        //  The whole packet, header included, where it was parsed from.

        byte_view bytes() const noexcept
        {
            return packet_;
        }

        //  In the received frame, without its link padding.

        byte_view payload() const noexcept
        {
            return payload_;
        }

    private:
        ipv4_header() noexcept = default;

        uint32_t header_length_ = 0;
        uint32_t total_length_ = 0;
        uint16_t identification_ = 0;
        uint16_t fragment_ = 0;
        uint8_t ttl_ = 0;
        uint8_t protocol_ = 0;
        ipv4_address source_;
        ipv4_address destination_;
        byte_view packet_;
        byte_view payload_;
    };
} // namespace minimaltcpip
