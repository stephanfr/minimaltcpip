// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <result>
#include <string_view>

#include "ethernet.h"
#include "ipv6_address.h"
#include "net_bytes.h"

namespace minimaltcpip
{
    //  What a chain of extension headers leads to.

    struct ipv6_upper_layer
    {
        uint8_t protocol_;
        byte_view bytes_;
        bool fragmented_;           //  the chain held a Fragment header
    };

    //  A received IPv6 header (RFC 8200 3), and where what follows it lies.  Valid while the packet it was parsed
    //      from is.

    class ipv6_header
    {
    public:
        static constexpr size_t SIZE = 40;
        static constexpr size_t PAYLOAD_LENGTH_OFFSET = 4;
        static constexpr size_t NEXT_HEADER_OFFSET = 6;
        static constexpr size_t SOURCE_OFFSET = 8;
        static constexpr size_t DESTINATION_OFFSET = 24;

        static constexpr size_t MINIMUM_MTU = 1280;         //  what every link must carry

        static constexpr uint8_t PROTOCOL_ICMPV6 = 58;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TOO_SHORT,
            NOT_IPV6,           //  the frame's EtherType isn't IPv6's
            BAD_VERSION,
            BAD_PAYLOAD_LENGTH, //  longer than the frame
        };

        using parse_result = minstd::value_result<parse_result_code, ipv6_header>;

        //  The packet a frame carries.  Anything past its payload length is link padding.

        static parse_result parse(const ethernet_frame &frame) noexcept;

        static parse_result parse(const ethernet_frame &&frame) = delete;

        //  A packet outside a frame, such as a reassembled one.

        static parse_result parse(byte_view packet) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        //  Of the first extension header, or of the payload if there is none.

        uint8_t next_header() const noexcept
        {
            return next_header_;
        }

        uint8_t hop_limit() const noexcept
        {
            return hop_limit_;
        }

        const ipv6_address &source() const noexcept
        {
            return source_;
        }

        const ipv6_address &destination() const noexcept
        {
            return destination_;
        }

        //  The whole packet, without its link padding.

        byte_view bytes() const noexcept
        {
            return bytes_;
        }

        //  What its extension headers lead to, by their lengths alone: they may still be wrong.  Empty if they run past
        //      the packet, or it is a fragment after the first.

        minstd::optional<ipv6_upper_layer> upper_layer() const noexcept;

    private:
        ipv6_header() noexcept = default;

        uint8_t next_header_ = 0;
        uint8_t hop_limit_ = 0;
        ipv6_address source_;
        ipv6_address destination_;
        byte_view bytes_;
    };

    //  Why a packet's sender is told of a problem with it, as an ICMPv6 Parameter Problem's code (RFC 4443 3.4,
    //      RFC 7112).

    enum class ipv6_problem_code : uint8_t
    {
        HEADER_FIELD = 0,
        NEXT_HEADER = 1,
        OPTION = 2,
        INCOMPLETE_HEADER_CHAIN = 3,
    };

    struct ipv6_parameter_problem
    {
        ipv6_problem_code code_;
        uint32_t pointer_;          //  to the byte at fault, from the start of the packet
    };

    struct ipv6_fragment_fields
    {
        uint32_t identification_;
        size_t offset_;             //  in bytes
        bool more_;
    };

    //  A received IPv6 packet whose extension headers have been read (RFC 8200 4): a datagram of a protocol we have, or
    //      a fragment of one.  Headers may come in any order, and only the packet's length limits their number.
    //
    //      const ipv6_packet::parse_result packet = ipv6_packet::parse(header);
    //
    //      if (packet && packet->fragment()) { ... }

    class ipv6_packet
    {
    public:
        static constexpr size_t FRAGMENT_HEADER_SIZE = 8;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TRUNCATED,                  //  a header runs past the packet, or an option past its header
            NOTHING_CARRIED,            //  the last header says nothing follows it, which is no error
            REFUSED_BY_OPTION,          //  an option we don't know asks for the packet to be dropped, and no more
            FRAGMENTED_TWICE,           //  a fragment of a fragment, which nobody sends and reassembly would recurse on
            PARAMETER_PROBLEM,          //  error_info() says what to report
        };

        using parse_result = minstd::value_result_with_error_info<parse_result_code, ipv6_packet, ipv6_parameter_problem>;

        static parse_result parse(const ipv6_header &header) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        const ipv6_header &header() const noexcept
        {
            return header_;
        }

        //  Empty for a whole datagram, and for a fragment that is one by itself (RFC 6946).

        const minstd::optional<ipv6_fragment_fields> &fragment() const noexcept
        {
            return fragment_;
        }

        //  ICMPv6, TCP or UDP.  For a fragment, whatever its Fragment header says follows.

        uint8_t protocol() const noexcept
        {
            return protocol_;
        }

        //  To the end of the packet.

        byte_view payload() const noexcept
        {
            return payload_;
        }

        //  A fragment's only: the byte that says a Fragment header is next.

        size_t next_header_offset() const noexcept
        {
            return next_header_offset_;
        }

    private:
        ipv6_header header_;
        minstd::optional<ipv6_fragment_fields> fragment_;
        uint8_t protocol_ = 0;
        byte_view payload_;
        size_t next_header_offset_ = 0;

        explicit ipv6_packet(const ipv6_header &header) noexcept
            : header_(header)
        {
        }

        static parse_result checked_fragment(const ipv6_packet &packet, size_t fragment_header) noexcept;
    };
} // namespace minimaltcpip
