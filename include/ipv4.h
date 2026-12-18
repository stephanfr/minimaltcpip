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

    //  Who a datagram is from and to.  Build it with designated initializers so each address is named where it is chosen:
    //
    //      {.source_ = our_address, .destination_ = server}

    struct ipv4_endpoints
    {
        ipv4_address source_;
        ipv4_address destination_;
    };

    //  The checksum sum of the pseudo-header UDP and TCP checksums cover: the addresses, the protocol, and the length of
    //      what the protocol carries, its header included.

    uint32_t ipv4_pseudo_header_sum(const ipv4_endpoints &endpoints, uint8_t protocol, size_t length) noexcept;

    //  The checksum of a UDP datagram or TCP segment.  Over one that holds its own correct checksum, this is 0.

    uint16_t ipv4_transport_checksum(const ipv4_endpoints &endpoints, uint8_t protocol, byte_view segment) noexcept;

    //  The same for a header built apart from its data.  The header must be of even length, so the data's sum carries on
    //      from its.

    uint16_t ipv4_transport_checksum(const ipv4_endpoints &endpoints, uint8_t protocol, byte_view header, const byte_pieces &data) noexcept;

    //  What a datagram carries after its IPv4 header: a transport header built apart from its data, then the data.
    //      Either may be empty.

    struct ipv4_contents
    {
        byte_view header_;
        byte_pieces data_;
    };

    //  An IPv4 datagram to send: built whole in its frame, which is addressed once the next hop's hardware address is
    //      known.
    //
    //      transmit(datagram.addressed({.source_ = our_mac, .destination_ = next_hop_mac}));

    class ipv4_datagram
    {
    public:
        static constexpr size_t CAPACITY = ETHERNET_MAX_PAYLOAD;
        static constexpr size_t MAX_CONTENTS = CAPACITY - ipv4_header::SIZE;

        ipv4_datagram() noexcept = default;

        //  A SIZE header with don't-fragment set, DEFAULT_TTL and its checksum, then the contents.  Contents past
        //      MAX_CONTENTS are cut off.

        ipv4_datagram(uint8_t protocol, const ipv4_endpoints &endpoints, uint16_t identification, const ipv4_contents &contents) noexcept;

        //  The frame it is in, valid while the datagram is, or a copy of it.

        const ethernet_frame &addressed(const link_addresses &link) noexcept;
        ethernet_frame to_frame(const link_addresses &link) const noexcept;

        byte_view bytes() const & noexcept
        {
            return frame_.payload().first(frame_.payload().be16(LENGTH_OFFSET));      //  a short one's frame is padded
        }

        byte_view bytes() const && = delete;

        size_t length() const noexcept
        {
            return bytes().length();
        }

        ipv4_address destination() const noexcept
        {
            return ipv4_address(bytes().be32(DESTINATION_OFFSET));
        }

    private:
        static constexpr size_t LENGTH_OFFSET = 2;
        static constexpr size_t DESTINATION_OFFSET = 16;

        ethernet_frame frame_;
    };
} // namespace minimaltcpip
