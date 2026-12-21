// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>

#include "ip_address.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv4_address.h"
#include "net_bytes.h"
#include "port_number.h"

namespace minimaltcpip
{
    //  UDP (RFC 768) over either IP.

    //  A received datagram: its ports, and its payload where it lies in the received frame.  Valid while that frame is.

    class udp_datagram
    {
    public:
        static constexpr size_t HEADER_SIZE = 8;
        static constexpr size_t MAX_PAYLOAD = ip_datagram::MAX_CONTENTS - HEADER_SIZE;         //  over either

        static constexpr size_t max_payload(ip_family family) noexcept
        {
            return ip_datagram::max_contents(family) - HEADER_SIZE;
        }

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            NOT_UDP,      //  the packet's protocol isn't UDP
            TOO_SHORT,
            BAD_LENGTH,   //  the length field is shorter than the header or runs past the packet
            BAD_CHECKSUM, //  wrong, or missing over IPv6
        };

        using parse_result = minstd::value_result<parse_result_code, udp_datagram>;

        //  The datagram a packet carries; its checksum covers the packet's addresses.  Bytes past the length field
        //      are ignored.

        static parse_result parse(const ip_packet &packet) noexcept;

        static minstd::string_view to_string(parse_result_code code) noexcept;

        udp_port source_port() const noexcept
        {
            return source_port_;
        }

        udp_port destination_port() const noexcept
        {
            return destination_port_;
        }

        byte_view payload() const noexcept
        {
            return payload_;
        }

    private:
        udp_datagram() noexcept = default;

        udp_port source_port_;
        udp_port destination_port_;
        byte_view payload_;
    };

    struct udp_endpoint
    {
        ip_address ip_address_;
        udp_port port_;
    };

    struct udp_ports
    {
        udp_port source_;
        udp_port destination_;
    };

    //  A UDP datagram in an IP datagram, its checksum computed over 'endpoints'.  A payload past
    //      udp_datagram::max_payload() is cut off.
    //
    //      const ip_datagram datagram = udp_datagram_for({.source_ = our_address, .destination_ = server}, identification,
    //                                                    {.source_ = udp_port(49152), .destination_ = DNS_SERVER_PORT}, query);

    ip_datagram udp_datagram_for(const ip_endpoints &endpoints, uint16_t identification, const udp_ports &ports, byte_view payload) noexcept;
} // namespace minimaltcpip
