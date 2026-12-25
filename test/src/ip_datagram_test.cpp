// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ip_datagram.h"

#include <stdint.h>

#include <array>
#include <concepts>

#include "ethernet.h"
#include "ip_address.h"
#include "ip_endpoints.h"
#include "ipv4.h"
#include "mac_address.h"
#include "net_bytes.h"
#include "tcp.h"
#include "udp.h"

namespace
{
    using namespace minimaltcpip;

    const ipv4_endpoints IPV4 = {.source_ = ipv4_address(10, 0, 2, 15), .destination_ = ipv4_address(10, 0, 2, 2)};
    const ip_endpoints IPV6 = {.source_ = ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15), .destination_ = ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, 2)};

    //  IPV6's sum + UDP + 13, worked out by hand.

    constexpr uint16_t IPV6_UDP_13_SUM = 0x5BA8;

    const link_addresses LINK = {.source_ = mac_address(0x02, 0, 0, 0, 0, 1), .destination_ = mac_address(0x02, 0, 0, 0, 0, 2)};

    constexpr minstd::array<uint8_t, 5> HELLO = {'h', 'e', 'l', 'l', 'o'};

    //  HELLO from IPV6, as another implementation builds it: the header's first 8 bytes, the addresses, the transport
    //      header, the data.

    constexpr minstd::array<uint8_t, 53> UDP_HELLO = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x11, 0x40,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0xC0, 0x00, 0x00, 0x35, 0x00, 0x0D, 0xA0, 0x42,
        0x68, 0x65, 0x6C, 0x6C, 0x6F};

    constexpr minstd::array<uint8_t, 65> TCP_HELLO = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x19, 0x06, 0x40,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x15,
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0xC0, 0x00, 0x01, 0xBB, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0x00, 0x00, 0xB1, 0x28, 0x00, 0x00,
        0x68, 0x65, 0x6C, 0x6C, 0x6F};

    static_assert(minstd::convertible_to<ipv4_endpoints, ip_endpoints> && !minstd::convertible_to<ip_endpoints, ipv4_endpoints>);

    static_assert(ip_datagram::max_contents(ip_family::IPV4) == 1480);
    static_assert(ip_datagram::max_contents(ip_family::IPV6) == 1460);

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(IpEndpointsTests)
    {};

    TEST_GROUP(IpDatagramTests)
    {};
#pragma GCC diagnostic pop

    TEST(IpEndpointsTests, GiveIpv6EndpointsOnlyWhenBothAreIpv6)
    {
        const ip_endpoints ipv4 = IPV4;

        CHECK_TRUE(IPV6.as_ipv6().has_value());
        CHECK_TRUE(IPV6.as_ipv6()->source_ == *IPV6.source_.as_ipv6());
        CHECK_TRUE(IPV6.as_ipv6()->destination_ == *IPV6.destination_.as_ipv6());
        CHECK_FALSE(ipv4.as_ipv6().has_value());
        CHECK_FALSE((ip_endpoints{.source_ = IPV4.source_, .destination_ = IPV6.destination_}.as_ipv6().has_value()));
        CHECK_FALSE((ip_endpoints{.source_ = IPV6.source_, .destination_ = IPV4.destination_}.as_ipv6().has_value()));
    }

    TEST(IpEndpointsTests, GiveIpv4EndpointsOnlyWhenBothAreIpv4)
    {
        const ip_endpoints ipv4 = IPV4;

        CHECK_TRUE(ipv4.family() == ip_family::IPV4);
        CHECK_TRUE(ipv4.as_ipv4().has_value());
        CHECK_TRUE(ipv4.as_ipv4()->source_ == IPV4.source_);
        CHECK_TRUE(ipv4.as_ipv4()->destination_ == IPV4.destination_);

        CHECK_TRUE(IPV6.family() == ip_family::IPV6);
        CHECK_FALSE(IPV6.as_ipv4().has_value());
        CHECK_FALSE((ip_endpoints{.source_ = IPV4.source_, .destination_ = IPV6.destination_}.as_ipv4().has_value()));
        CHECK_FALSE((ip_endpoints{.source_ = IPV6.source_, .destination_ = IPV4.destination_}.as_ipv4().has_value()));
    }

    TEST(IpEndpointsTests, EqualOnlyWithBothAddressesEqual)
    {
        CHECK_TRUE(IPV6 == IPV6);
        CHECK_FALSE((IPV6 == ip_endpoints{.source_ = IPV6.destination_, .destination_ = IPV6.source_}));
        CHECK_FALSE((IPV6 == ip_endpoints{.source_ = IPV6.source_, .destination_ = IPV6.source_}));
        CHECK_FALSE((IPV6 == ip_endpoints{.source_ = IPV6.destination_, .destination_ = IPV6.destination_}));
    }

    TEST(IpEndpointsTests, ThePseudoHeaderSumCoversEveryField)
    {
        const auto folded = [](uint32_t sum)
        { return static_cast<uint16_t>(~checksum_finish(sum)); };

        CHECK_EQUAL(IPV6_UDP_13_SUM, folded(ip_pseudo_header_sum(IPV6, ipv4_header::PROTOCOL_UDP, 13)));
        CHECK_EQUAL(0x0A00 + 0x020F + 0x0A00 + 0x0202 + 17 + 13, folded(ip_pseudo_header_sum(IPV4, ipv4_header::PROTOCOL_UDP, 13)));
    }

    TEST(IpDatagramTests, AnIpv6HeaderGoesBeforeUdpAndTcp)
    {
        const ip_datagram udp = udp_datagram_for(IPV6, 1, {.source_ = udp_port(49152), .destination_ = udp_port(53)}, byte_view(HELLO));
        const ip_datagram tcp = tcp_segment_for(IPV6, 1, {.ports_ = {.source_ = tcp_port(49152), .destination_ = tcp_port(443)},
                                                          .sequence_ = tcp_sequence(0xDEADBEEF),
                                                          .control_ = {.syn_ = true}},
                                                byte_view(HELLO));

        CHECK_TRUE(equal_bytes(udp.bytes(), byte_view(UDP_HELLO)));
        CHECK_TRUE(equal_bytes(tcp.bytes(), byte_view(TCP_HELLO)));
        CHECK_TRUE(udp.destination() == IPV6.destination_);
        CHECK_EQUAL(0, ip_transport_checksum(IPV6, ipv4_header::PROTOCOL_TCP, tcp.bytes().subview(40)));
    }

    TEST(IpDatagramTests, AUdpChecksumOfZeroIsSentAsAllOnes)
    {
        const minstd::array<uint8_t, 2> data = {0xE4, 0x1A};
        const ip_datagram datagram = udp_datagram_for(IPV6, 1, {.source_ = udp_port(49152), .destination_ = udp_port(53)}, byte_view(data));

        CHECK_EQUAL(0xFFFF, datagram.bytes().be16(40 + 6));
    }

    TEST(IpDatagramTests, ItsFrameHasItsFamilysEthertypeAndPaddingItDoesNotCount)
    {
        ip_datagram ipv4(ipv4_header::PROTOCOL_UDP, IPV4, 1, {});
        ip_datagram ipv6(ipv4_header::PROTOCOL_UDP, IPV6, 1, {});

        CHECK_EQUAL(ethernet_header::ETHERTYPE_IPV4, ipv4.to_frame(LINK).ethertype());
        CHECK_EQUAL(ethernet_header::ETHERTYPE_IPV4, ipv4.addressed(LINK).ethertype());
        CHECK_EQUAL(ethernet_header::ETHERTYPE_IPV6, ipv6.to_frame(LINK).ethertype());
        CHECK_EQUAL(ethernet_header::ETHERTYPE_IPV6, ipv6.addressed(LINK).ethertype());
        CHECK_EQUAL(0x86DD, ipv6.addressed(LINK).bytes().be16(12));

        CHECK_EQUAL(ETHERNET_MIN_FRAME, ipv6.addressed(LINK).length());
        CHECK_EQUAL(20U, ipv4.length());
        CHECK_EQUAL(40U, ipv6.length());
        CHECK_TRUE(ipv4.destination() == IPV4.destination_);
        CHECK_TRUE(ipv6.destination() == IPV6.destination_);
    }

    TEST(IpDatagramTests, ItsHopLimitIsTheOneGivenOrTheDefault)
    {
        for (const ip_endpoints &endpoints : {ip_endpoints(IPV4), ip_endpoints(IPV6)})
        {
            const size_t hop_limit = (endpoints.family() == ip_family::IPV4) ? 8 : 7;

            const ip_datagram by_default(ipv4_header::PROTOCOL_UDP, endpoints, 1, {});
            const ip_datagram given(ipv4_header::PROTOCOL_UDP, endpoints, 1, {}, 255);

            CHECK_EQUAL(64, by_default.bytes()[hop_limit]);
            CHECK_EQUAL(255, given.bytes()[hop_limit]);
        }
    }

    TEST(IpDatagramTests, WhatDoesNotFitItsFamilyIsCutOff)
    {
        static minstd::array<uint8_t, ip_datagram::CAPACITY> data;

        const ip_datagram whole(ipv4_header::PROTOCOL_UDP, IPV6, 1, {.header_ = byte_view(HELLO), .data_ = byte_view(data)});
        const ip_datagram header_alone(ipv4_header::PROTOCOL_UDP, IPV6, 1, {.header_ = byte_view(data), .data_ = byte_view(HELLO)});
        const ip_datagram udp = udp_datagram_for(IPV6, 1, {.source_ = udp_port(1), .destination_ = udp_port(2)}, byte_view(data));
        const ip_datagram tcp = tcp_segment_for(IPV6, 1, {.control_ = {.ack_ = true}}, byte_view(data));

        CHECK_EQUAL(ip_datagram::CAPACITY, whole.length());
        CHECK_EQUAL(1460, whole.bytes().be16(4));
        CHECK_TRUE(equal_bytes(whole.bytes().subview(40, 5), byte_view(HELLO)));
        CHECK_EQUAL(ip_datagram::CAPACITY, header_alone.length());
        CHECK_EQUAL(1460, header_alone.bytes().be16(4));

        //  Cut before the length and the checksum were worked out, so both are right.

        CHECK_EQUAL(ip_datagram::CAPACITY, udp.length());
        CHECK_EQUAL(1460, udp.bytes().be16(40 + 4));
        CHECK_EQUAL(0, ip_transport_checksum(IPV6, ipv4_header::PROTOCOL_UDP, udp.bytes().subview(40)));
        CHECK_EQUAL(ip_datagram::CAPACITY, tcp.length());
        CHECK_EQUAL(0, ip_transport_checksum(IPV6, ipv4_header::PROTOCOL_TCP, tcp.bytes().subview(40)));
    }

    TEST(IpDatagramTests, EndpointsOfTwoFamiliesMakeAnEmptyDatagram)
    {
        ip_datagram to_ipv6(ipv4_header::PROTOCOL_UDP, {.source_ = IPV4.source_, .destination_ = IPV6.destination_}, 1, {.data_ = byte_view(HELLO)});
        ip_datagram to_ipv4(ipv4_header::PROTOCOL_UDP, {.source_ = IPV6.source_, .destination_ = IPV4.destination_}, 1, {.data_ = byte_view(HELLO)});

        CHECK_EQUAL(0U, ip_datagram().length());
        CHECK_TRUE(ip_datagram().destination() == ipv4_address());
        CHECK_EQUAL(0U, to_ipv6.length());
        CHECK_EQUAL(0U, to_ipv4.length());

        (void)to_ipv6.addressed(LINK);
        (void)to_ipv4.addressed(LINK);

        CHECK_EQUAL(0U, to_ipv6.length());
        CHECK_EQUAL(0U, to_ipv4.length());
    }
} // namespace
