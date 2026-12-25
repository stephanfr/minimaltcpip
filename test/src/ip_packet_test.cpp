// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ip_packet.h"

#include <stdint.h>

#include <concepts>

#include "ethernet.h"
#include "ipv4.h"
#include "net_bytes.h"
#include "udp.h"

namespace
{
    using namespace minimaltcpip;

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);

    constexpr size_t OPTIONS = 4;

    //  UDP from PEER to HOST: a header with four bytes of options, an empty datagram, then four bytes of link padding.

    byte_buffer<64> PaddedPacketWithOptions()
    {
        byte_buffer<64> packet;

        packet.append(0x46);
        packet.append(0);
        packet.append_be16(ipv4_header::SIZE + OPTIONS + udp_datagram::HEADER_SIZE);
        packet.append_zeros(4);
        packet.append(64);
        packet.append(ipv4_header::PROTOCOL_UDP);
        packet.append_be16(0);
        packet.append_be32(PEER.value());
        packet.append_be32(HOST.value());
        packet.append_be32(0x01010100);             //  no-ops, then the end of the options
        packet.put_be16(10, internet_checksum(packet.view()));

        packet.append_be16(6000);
        packet.append_be16(5000);
        packet.append_be16(udp_datagram::HEADER_SIZE);
        packet.append_be16(0);
        packet.append_zeros(4);

        return packet;
    }

    static_assert(minstd::convertible_to<ipv4_header, ip_packet>);

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(IpPacketTests)
    {};
#pragma GCC diagnostic pop

    TEST(IpPacketTests, AnIpv4HeadersIsItsPacketWithoutThePadding)
    {
        const byte_buffer<64> bytes = PaddedPacketWithOptions();
        const ipv4_header::parse_result header = ipv4_header::parse(bytes.view());

        CHECK_TRUE(header.has_value());

        const ip_packet packet = *header;

        CHECK_TRUE(packet.source() == PEER);
        CHECK_TRUE(packet.destination() == HOST);
        CHECK_TRUE((packet.endpoints() == ip_endpoints{.source_ = PEER, .destination_ = HOST}));
        CHECK_EQUAL(ipv4_header::PROTOCOL_UDP, packet.protocol());
        CHECK_EQUAL(ipv4_header::SIZE + OPTIONS, packet.header_length());
        CHECK_TRUE(equal_bytes(packet.bytes(), bytes.view().first(bytes.view().length() - 4)));
        CHECK_TRUE(equal_bytes(packet.payload(), bytes.view().subview(ipv4_header::SIZE + OPTIONS, udp_datagram::HEADER_SIZE)));
    }

    TEST(IpPacketTests, ATransportIsReadFromItsPayload)
    {
        const byte_buffer<64> bytes = PaddedPacketWithOptions();
        const udp_datagram::parse_result datagram = udp_datagram::parse(ipv4_header::parse(bytes.view()).value());

        CHECK_TRUE(datagram.has_value());
        CHECK_EQUAL(udp_port(6000), datagram->source_port());
        CHECK_EQUAL(udp_port(5000), datagram->destination_port());
        CHECK_TRUE(datagram->payload().empty());
    }
} // namespace
