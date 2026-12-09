// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <result>

#include "ipv4.h"
#include "ipv4_address.h"
#include "net_bytes.h"
#include "port_number.h"

namespace minimaltcpip
{
    //  UDP (RFC 768) over IPv4.

    //  A received datagram: its ports, and its payload where it lies in the received frame.  Valid while that frame is.

    class udp_datagram
    {
    public:
        static constexpr size_t HEADER_SIZE = 8;
        static constexpr size_t MAX_PAYLOAD = ipv4_datagram::MAX_CONTENTS - HEADER_SIZE;

        enum class parse_result_code : uint32_t
        {
            SUCCESS = 0,
            NOT_UDP,      //  the packet's protocol isn't UDP
            TOO_SHORT,
            BAD_LENGTH,   //  the length field is shorter than the header or runs past the packet
            BAD_CHECKSUM, //  present and wrong
        };

        using parse_result = minstd::value_result<parse_result_code, udp_datagram>;

        //  The datagram an IPv4 packet carries; its checksum covers the packet's addresses.  Bytes past the length field
        //      are ignored.

        static parse_result parse(const ipv4_header &packet) noexcept;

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
        ipv4_address ip_address_;
        udp_port port_;
    };

    struct udp_ports
    {
        udp_port source_;
        udp_port destination_;
    };

    //  A UDP datagram in an IPv4 datagram, its checksum computed over 'endpoints'.  A payload past
    //      udp_datagram::MAX_PAYLOAD is cut off.
    //
    //      const ipv4_datagram datagram = udp_datagram_for({.source_ = our_address, .destination_ = server}, identification,
    //                                                      {.source_ = udp_port(49152), .destination_ = DNS_SERVER_PORT}, query);

    ipv4_datagram udp_datagram_for(const ipv4_endpoints &endpoints, uint16_t identification, const udp_ports &ports, byte_view payload) noexcept;
} // namespace minimaltcpip
