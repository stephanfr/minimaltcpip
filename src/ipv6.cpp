// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "ipv6.h"

#include "icmp.h"
#include "ipv4.h"
#include "tcp.h"
#include "udp.h"

namespace minimaltcpip
{
    namespace
    {
        constexpr uint8_t HOP_BY_HOP_OPTIONS = 0;
        constexpr uint8_t ROUTING = 43;
        constexpr uint8_t FRAGMENT = 44;
        constexpr uint8_t NO_NEXT_HEADER = 59;
        constexpr uint8_t DESTINATION_OPTIONS = 60;

        constexpr uint8_t PAD_1 = 0;

        constexpr size_t OPTIONS_OFFSET = 2;
        constexpr size_t ROUTING_TYPE_OFFSET = 2;
        constexpr size_t SEGMENTS_LEFT_OFFSET = 3;
        constexpr size_t FRAGMENT_OFFSET_OFFSET = 2;
        constexpr size_t IDENTIFICATION_OFFSET = 4;

        constexpr size_t MAX_PAYLOAD_LENGTH = 65535;

        using parse_result = ipv6_packet::parse_result;
        using parse_code = ipv6_packet::parse_result_code;

        bool is_extension_header(uint8_t protocol) noexcept
        {
            return (protocol == HOP_BY_HOP_OPTIONS) || (protocol == ROUTING) || (protocol == FRAGMENT) || (protocol == DESTINATION_OPTIONS);
        }

        //  Past the end of 'bytes' if it doesn't fit, as one always takes 8 bytes or more.

        size_t length_of(uint8_t protocol, byte_view bytes) noexcept
        {
            return (protocol == FRAGMENT) ? ipv6_packet::FRAGMENT_HEADER_SIZE : (bytes[1] + 1U) * 8;
        }

        ipv6_fragment_fields fragment_fields_of(byte_view header) noexcept
        {
            const uint16_t offset_and_more = header.be16(FRAGMENT_OFFSET_OFFSET);

            return {.identification_ = header.be32(IDENTIFICATION_OFFSET),
                    .offset_ = offset_and_more & 0xFFF8U,       //  in units of 8, with three bits below it
                    .more_ = (offset_and_more & 1) != 0};
        }

        minstd::optional<ipv6_upper_layer> upper_layer_of(uint8_t protocol, byte_view bytes) noexcept
        {
            bool fragmented = false;

            while (is_extension_header(protocol))
            {
                const size_t length = length_of(protocol, bytes);

                if ((length > bytes.length()) || ((protocol == FRAGMENT) && (fragment_fields_of(bytes).offset_ != 0)))
                {
                    return minstd::nullopt;
                }

                fragmented = fragmented || (protocol == FRAGMENT);
                protocol = bytes[0];
                bytes = bytes.subview(length);
            }

            return ipv6_upper_layer{.protocol_ = protocol, .bytes_ = bytes, .fragmented_ = fragmented};
        }

        //  The least of its header that a first fragment must hold.

        size_t minimum_header_of(uint8_t protocol) noexcept
        {
            switch (protocol)
            {
            case ipv4_header::PROTOCOL_TCP:
                return tcp_segment::HEADER_SIZE;

            case ipv4_header::PROTOCOL_UDP:
                return udp_datagram::HEADER_SIZE;

            case ipv6_header::PROTOCOL_ICMPV6:
                return icmp_message::HEADER_SIZE;

            default:
                return 0;
            }
        }

        parse_result problem(ipv6_problem_code code, size_t pointer) noexcept
        {
            return {minstd::unexpected(parse_code::PARAMETER_PROBLEM), ipv6_parameter_problem{.code_ = code, .pointer_ = static_cast<uint32_t>(pointer)}};
        }

        //  What is wrong with the options in an extension header, if anything.  One we don't know says in its type's
        //      first two bits what to do with the packet (RFC 8200 4.2).

        minstd::optional<parse_result> refuse_options(const ipv6_header &packet, size_t start, size_t end) noexcept
        {
            const byte_view bytes = packet.bytes();
            size_t at = start + OPTIONS_OFFSET;

            while (at < end)
            {
                const uint8_t type = bytes[at];

                if (type == PAD_1)
                {
                    at++;
                    continue;
                }

                const size_t next = at + 2 + bytes[at + 1];

                if (next > end)
                {
                    return parse_result(minstd::unexpected(parse_code::TRUNCATED));
                }

                const uint32_t asks = type >> 6;

                if ((asks == 2) || ((asks == 3) && !packet.destination().is_multicast()))
                {
                    return problem(ipv6_problem_code::OPTION, at);
                }

                if (asks != 0)
                {
                    return parse_result(minstd::unexpected(parse_code::REFUSED_BY_OPTION));
                }

                at = next;
            }

            return minstd::nullopt;
        }
    } // namespace

    ipv6_header::parse_result ipv6_header::parse(const ethernet_frame &frame) noexcept
    {
        if (frame.ethertype() != ethernet_header::ETHERTYPE_IPV6)
        {
            return minstd::unexpected(parse_result_code::NOT_IPV6);
        }

        return parse(frame.payload());
    }

    ipv6_header::parse_result ipv6_header::parse(byte_view packet) noexcept
    {
        if (packet.length() < SIZE)
        {
            return minstd::unexpected(parse_result_code::TOO_SHORT);
        }

        if ((packet[0] >> 4) != 6)
        {
            return minstd::unexpected(parse_result_code::BAD_VERSION);
        }

        const size_t length = SIZE + packet.be16(PAYLOAD_LENGTH_OFFSET);

        if (length > packet.length())
        {
            return minstd::unexpected(parse_result_code::BAD_PAYLOAD_LENGTH);
        }

        ipv6_header header;

        header.next_header_ = packet[NEXT_HEADER_OFFSET];
        header.hop_limit_ = packet[7];
        header.source_ = ipv6_address(packet.subview(SOURCE_OFFSET));
        header.destination_ = ipv6_address(packet.subview(DESTINATION_OFFSET));
        header.bytes_ = packet.first(length);

        return header;
    }

    minstd::string_view ipv6_header::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::TOO_SHORT:
            return "too short";
        case parse_result_code::NOT_IPV6:
            return "not IPv6";
        case parse_result_code::BAD_VERSION:
            return "bad version";
        case parse_result_code::BAD_PAYLOAD_LENGTH:
            return "bad payload length";
        }

        return "unknown";
    }

    minstd::optional<ipv6_upper_layer> ipv6_header::upper_layer() const noexcept
    {
        return upper_layer_of(next_header_, bytes_.subview(SIZE));
    }

    ipv6_packet::parse_result ipv6_packet::parse(const ipv6_header &header) noexcept
    {
        const byte_view bytes = header.bytes();
        ipv6_packet packet(header);
        size_t named_at = ipv6_header::NEXT_HEADER_OFFSET;         //  the byte that says what 'start' holds
        size_t start = ipv6_header::SIZE;
        bool fragment_header_seen = false;

        while (true)
        {
            const uint8_t protocol = bytes[named_at];
            const byte_view rest = bytes.subview(start);

            switch (protocol)
            {
            case ipv6_header::PROTOCOL_ICMPV6:
            case ipv4_header::PROTOCOL_TCP:
            case ipv4_header::PROTOCOL_UDP:
                packet.protocol_ = protocol;
                packet.payload_ = rest;

                return packet;

            case NO_NEXT_HEADER:
                return minstd::unexpected(parse_result_code::NOTHING_CARRIED);

            case HOP_BY_HOP_OPTIONS:
                if (named_at != ipv6_header::NEXT_HEADER_OFFSET)
                {
                    return problem(ipv6_problem_code::NEXT_HEADER, named_at);       //  it may only come first (RFC 8200 4)
                }
                break;

            case DESTINATION_OPTIONS:
            case ROUTING:
            case FRAGMENT:
                break;

            default:
                return problem(ipv6_problem_code::NEXT_HEADER, named_at);
            }

            const size_t length = length_of(protocol, rest);

            if (length > rest.length())
            {
                return minstd::unexpected(parse_result_code::TRUNCATED);
            }

            if ((protocol == HOP_BY_HOP_OPTIONS) || (protocol == DESTINATION_OPTIONS))
            {
                if (const minstd::optional<parse_result> refused = refuse_options(header, start, start + length))
                {
                    return *refused;
                }
            }

            //  No type is known, which matters only to a packet with hosts left to visit (RFC 8200 4.4, RFC 5095).

            if ((protocol == ROUTING) && (rest[SEGMENTS_LEFT_OFFSET] != 0))
            {
                return problem(ipv6_problem_code::HEADER_FIELD, start + ROUTING_TYPE_OFFSET);
            }

            if (protocol == FRAGMENT)
            {
                const ipv6_fragment_fields fields = fragment_fields_of(rest);

                if (fragment_header_seen)
                {
                    return minstd::unexpected(parse_result_code::FRAGMENTED_TWICE);
                }

                fragment_header_seen = true;

                if (fields.more_ || (fields.offset_ != 0))
                {
                    packet.fragment_ = fields;
                    packet.protocol_ = rest[0];
                    packet.payload_ = rest.subview(length);
                    packet.next_header_offset_ = named_at;

                    return checked_fragment(packet, start);
                }
            }

            named_at = start;
            start += length;
        }
    }

    //  What RFC 8200 4.5 has a host check in each fragment.  The first must hold every header, so what is reassembled
    //      holds no other Fragment header.

    ipv6_packet::parse_result ipv6_packet::checked_fragment(const ipv6_packet &packet, size_t fragment_header) noexcept
    {
        const ipv6_fragment_fields &fields = *packet.fragment_;
        const size_t length = packet.payload_.length();

        if (fields.more_ && ((length % 8) != 0))
        {
            return problem(ipv6_problem_code::HEADER_FIELD, ipv6_header::PAYLOAD_LENGTH_OFFSET);
        }

        if ((fragment_header - ipv6_header::SIZE) + fields.offset_ + length > MAX_PAYLOAD_LENGTH)
        {
            return problem(ipv6_problem_code::HEADER_FIELD, fragment_header + FRAGMENT_OFFSET_OFFSET);
        }

        if (fields.offset_ == 0)
        {
            const minstd::optional<ipv6_upper_layer> carried = upper_layer_of(packet.protocol_, packet.payload_);

            if (!carried || (carried->bytes_.length() < minimum_header_of(carried->protocol_)))
            {
                return problem(ipv6_problem_code::INCOMPLETE_HEADER_CHAIN, 0);
            }

            if (carried->fragmented_)
            {
                return minstd::unexpected(parse_result_code::FRAGMENTED_TWICE);
            }
        }

        return packet;
    }

    minstd::string_view ipv6_packet::to_string(parse_result_code code) noexcept
    {
        switch (code)
        {
        case parse_result_code::SUCCESS:
            return "success";
        case parse_result_code::TRUNCATED:
            return "truncated";
        case parse_result_code::NOTHING_CARRIED:
            return "nothing carried";
        case parse_result_code::REFUSED_BY_OPTION:
            return "refused by an option";
        case parse_result_code::FRAGMENTED_TWICE:
            return "fragmented twice";
        case parse_result_code::PARAMETER_PROBLEM:
            return "parameter problem";
        }

        return "unknown";
    }
} // namespace minimaltcpip
