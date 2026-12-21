// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>

#include "icmp_error_kind.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv4_address.h"
#include "ipv6.h"
#include "net_bytes.h"
#include "port_number.h"
#include "tcp.h"

namespace minimaltcpip
{
    //  ICMP for IPv4 (RFC 792): echo, and the errors that answer one.  Messages of ICMPv6 are read here too, as they
    //      share the layout; icmpv6.h has their numbers and builds them.

    //  A received message of either family: its header's fields, and the bytes after the header where they lie in the
    //      received frame.  Valid while that frame is.  The types and codes named here are IPv4's.

    class icmp_message
    {
    public:
        static constexpr size_t HEADER_SIZE = 8;
        static constexpr size_t MAX_ECHO_DATA = ip_datagram::MAX_CONTENTS - HEADER_SIZE;

        static constexpr uint8_t ECHO_REPLY = 0;
        static constexpr uint8_t DESTINATION_UNREACHABLE = 3;
        static constexpr uint8_t SOURCE_QUENCH = 4;
        static constexpr uint8_t REDIRECT = 5;
        static constexpr uint8_t ECHO_REQUEST = 8;
        static constexpr uint8_t TIME_EXCEEDED = 11;
        static constexpr uint8_t PARAMETER_PROBLEM = 12;

        static constexpr uint8_t CODE_PROTOCOL_UNREACHABLE = 2;
        static constexpr uint8_t CODE_PORT_UNREACHABLE = 3;
        static constexpr uint8_t CODE_FRAGMENTATION_NEEDED = 4;
        static constexpr uint8_t CODE_REASSEMBLY_TIME_EXCEEDED = 1;
        static constexpr uint8_t MAX_REDIRECT_CODE = 3;     //  network, host, and each with a type of service

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            NOT_ICMP,          //  the packet's protocol isn't its family's ICMP
            TOO_SHORT,
            BAD_CHECKSUM,
        };

        using parse_result = minstd::value_result<parse_result_code, icmp_message>;

        static parse_result parse(const ip_packet &packet) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        static constexpr bool is_error(uint8_t type) noexcept
        {
            return (type == DESTINATION_UNREACHABLE) || (type == SOURCE_QUENCH) || (type == REDIRECT) || (type == TIME_EXCEEDED) ||
                   (type == PARAMETER_PROBLEM);
        }

        static icmp_error_kind error_kind(uint8_t type, uint8_t code) noexcept;

        //  By the numbers of its own family.

        icmp_error_kind error_kind() const noexcept;

        ip_family family() const noexcept
        {
            return family_;
        }

        uint8_t type() const noexcept
        {
            return type_;
        }

        uint8_t code() const noexcept
        {
            return code_;
        }

        //  Meaningful for echoes only.

        uint16_t identifier() const noexcept
        {
            return identifier_;
        }

        uint16_t sequence() const noexcept
        {
            return sequence_;
        }

        //  Meaningful for IPv4's redirect only.

        ipv4_address redirect_gateway() const noexcept
        {
            return ipv4_address((static_cast<uint32_t>(identifier_) << 16) | sequence_);
        }

        //  Meaningful for a PACKET_TOO_BIG only.  IPv4's is 0 from a router older than RFC 1191.

        uint32_t next_hop_mtu() const noexcept
        {
            return (family_ == ip_family::IPV4) ? sequence_ : (static_cast<uint32_t>(identifier_) << 16) | sequence_;
        }

        //  What follows the header: an echo's data, or the quote in an error.

        byte_view payload() const noexcept
        {
            return payload_;
        }

    private:
        icmp_message() noexcept = default;

        ip_family family_ = ip_family::IPV4;
        uint8_t type_ = 0;
        uint8_t code_ = 0;
        uint16_t identifier_ = 0;
        uint16_t sequence_ = 0;
        byte_view payload_;
    };

    //  An echo request or reply's header fields; build it with designated initializers, as the two counters share a type.

    struct icmp_echo_fields
    {
        uint8_t type_;
        uint16_t identifier_;
        uint16_t sequence_;
    };

    //  An echo request or reply in an IPv4 datagram.  Data past icmp_message::MAX_ECHO_DATA is cut off.
    //
    //      const ip_datagram datagram = icmp_echo_datagram_for({.source_ = our_address, .destination_ = peer}, identification,
    //                                                           {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = id, .sequence_ = 1}, data);

    ip_datagram icmp_echo_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const icmp_echo_fields &echo,
                                       byte_view data) noexcept;

    struct icmp_error_fields
    {
        uint8_t type_;
        uint8_t code_;
        uint32_t parameter_ = 0;        //  the header's last 4 bytes: an MTU or a pointer
    };

    //  An error message quoting 'quote': the offending datagram's header and at least the first 8 bytes of its data.

    ip_datagram icmp_error_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const icmp_error_fields &error,
                                        byte_view quote) noexcept;

    //  What an error message of either family quotes: the original datagram's addresses and, for an echo, its
    //      identifier and sequence, for UDP, its ports, or for TCP, its ports and sequence number.

    class icmp_quote
    {
    public:
        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            TOO_SHORT,         //  less than an IP header and the 8 bytes it carried
            WRONG_VERSION,     //  not of the family of the message that quotes it
            BAD_HEADER_LENGTH,
        };

        using parse_result = minstd::value_result<parse_result_code, icmp_quote>;

        //  The quote in an error message's data: the original IP header and at least 8 bytes of what it carried.  No
        //      owner sends IPv6 extension headers, so one in a quote isn't looked past.

        static parse_result parse(const icmp_message &message) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        const ip_address &source() const noexcept
        {
            return source_;
        }

        const ip_address &destination() const noexcept
        {
            return destination_;
        }

        uint8_t protocol() const noexcept
        {
            return protocol_;
        }

        //  The original datagram's, from its header.

        uint32_t total_length() const noexcept
        {
            return total_length_;
        }

        bool echo_request() const noexcept
        {
            return echo_request_;
        }

        //  Port 0 unless the datagram was UDP.

        udp_port source_port() const noexcept
        {
            return source_port_;
        }

        udp_port destination_port() const noexcept
        {
            return destination_port_;
        }

        //  Port 0 and sequence 0 unless the datagram was TCP.

        tcp_port tcp_source_port() const noexcept
        {
            return tcp_source_port_;
        }

        tcp_port tcp_destination_port() const noexcept
        {
            return tcp_destination_port_;
        }

        tcp_sequence tcp_sequence_number() const noexcept
        {
            return tcp_sequence_number_;
        }

        uint16_t identifier() const noexcept
        {
            return identifier_;
        }

        uint16_t sequence() const noexcept
        {
            return sequence_;
        }

    private:
        icmp_quote() noexcept = default;

        ip_address source_;
        ip_address destination_;
        uint8_t protocol_ = 0;
        uint32_t total_length_ = 0;
        bool echo_request_ = false;
        uint16_t identifier_ = 0;
        uint16_t sequence_ = 0;
        udp_port source_port_;
        udp_port destination_port_;
        tcp_port tcp_source_port_;
        tcp_port tcp_destination_port_;
        tcp_sequence tcp_sequence_number_;

        void read_carried(byte_view carried, uint8_t icmp_protocol, uint8_t echo_request_type) noexcept;
    };
} // namespace minimaltcpip
