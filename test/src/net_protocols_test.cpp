// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "frame_editor.h"
#include "arp_test_access.h"
#include "arp.h"
#include "dns.h"
#include "ethernet.h"
#include "icmp.h"
#include "ipv4.h"
#include "ipv4_address.h"
#include "net_bytes.h"
#include "tcp.h"
#include "udp.h"

#include <array>
#include <string.h>

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(IPv4AddressTests)
    {};

    TEST_GROUP(InternetChecksumTests)
    {};

    TEST_GROUP(ByteViewTests)
    {};

    TEST_GROUP(ByteBufferTests)
    {};

    TEST_GROUP(ByteRegionTests)
    {};

    TEST_GROUP(EthernetFrameTests)
    {};

    TEST_GROUP(ArpPacketTests)
    {};

    TEST_GROUP(ArpCacheTests)
    {};

    TEST_GROUP(IPv4HeaderTests)
    {};

    TEST_GROUP(IcmpTests)
    {};
#pragma GCC diagnostic pop

    const ipv4_address HOST(10, 0, 2, 15);
    const ipv4_address PEER(10, 0, 2, 2);
    const mac_address HOST_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x01);
    const mac_address PEER_MAC(0x02, 0x54, 0x4E, 0x00, 0x00, 0x02);

    TEST(IPv4AddressTests, ParsesDottedDecimal)
    {
        CHECK_EQUAL(0x0A00020FU, ipv4_address::from_string("10.0.2.15").value().value());
        CHECK_TRUE(ipv4_address::from_string("255.255.255.255").value().is_broadcast());
        CHECK_TRUE(ipv4_address::from_string("0.0.0.0").value().is_unspecified());
        CHECK_EQUAL(static_cast<int>(minstd::simple_success_or_failure::SUCCESS),
                    static_cast<int>(ipv4_address::from_string("10.0.2.15").result_code()));
    }

    TEST(IPv4AddressTests, RejectsMalformedText)
    {
        const char *nothing = nullptr;
        const minstd::array<char, 9> unterminated = {'1', '0', '.', '0', '.', '2', '.', '1', '5'};

        CHECK_FALSE(ipv4_address::from_string(minstd::string_view(nothing)));
        CHECK_FALSE(ipv4_address::from_string(""));
        CHECK_TRUE(ipv4_address::from_string(minstd::string_view(unterminated.data(), unterminated.size())).value() == HOST); //  read to the array's end, no further
        CHECK_TRUE(ipv4_address::from_string(minstd::string_view(unterminated.data(), unterminated.size()).substr(0, 8)).value() == ipv4_address(10, 0, 2, 1));
        CHECK_FALSE(ipv4_address::from_string("10.0.2"));
        CHECK_FALSE(ipv4_address::from_string("10.0.2.15.1"));
        CHECK_FALSE(ipv4_address::from_string("10.0.2.256"));
        CHECK_FALSE(ipv4_address::from_string("10.0.2.1000"));
        CHECK_FALSE(ipv4_address::from_string("10..2.15"));
        CHECK_FALSE(ipv4_address::from_string("10.0.2.15 "));
        CHECK_FALSE(ipv4_address::from_string("-1.0.2.15"));
        CHECK_FALSE(ipv4_address::from_string("a.b.c.d"));

        //  A leading zero: some parsers read what follows as octal.

        CHECK_FALSE(ipv4_address::from_string("010.0.2.15"));
        CHECK_FALSE(ipv4_address::from_string("10.0.2.015"));
        CHECK_FALSE(ipv4_address::from_string("10.00.2.15"));
        CHECK_EQUAL(static_cast<int>(minstd::simple_success_or_failure::FAILURE),
                    static_cast<int>(ipv4_address::from_string("a.b.c.d").result_code()));
    }

    TEST(IPv4AddressTests, ParsesPrefixNotation)
    {
        const ipv4_address::prefix_parse_result host = ipv4_address::from_prefix_string("10.0.2.15/24");
        const ipv4_address::prefix_parse_result any = ipv4_address::from_prefix_string("0.0.0.0/0");

        CHECK_TRUE(host.has_value());
        CHECK_EQUAL(HOST.value(), host->ip_address_.value());
        CHECK_EQUAL(24U, host->length_);
        CHECK_TRUE(any.has_value());
        CHECK_EQUAL(0U, any->length_);
        CHECK_FALSE(ipv4_address::from_prefix_string("10.0.2.15"));
        CHECK_FALSE(ipv4_address::from_prefix_string("10.0.2.15/"));
        CHECK_FALSE(ipv4_address::from_prefix_string("10.0.2.15/33"));
        CHECK_FALSE(ipv4_address::from_prefix_string("10.0.2.15/24x"));
        CHECK_FALSE(ipv4_address::from_prefix_string("10.0.2.15/024"));
    }

    TEST(IPv4AddressTests, FormatsAsDottedDecimal)
    {
        STRCMP_EQUAL("10.0.2.15", HOST.to_string().c_str());
        STRCMP_EQUAL("0.0.0.0", ipv4_address().to_string().c_str());
        STRCMP_EQUAL("255.255.255.255", ipv4_address::broadcast().to_string().c_str());
        STRCMP_EQUAL("192.168.100.9", ipv4_address(192, 168, 100, 9).to_string().c_str());
        CHECK_EQUAL(ipv4_address::STRING_LENGTH, ipv4_address::broadcast().to_string().length());
    }

    TEST(IPv4AddressTests, SubnetArithmetic)
    {
        CHECK_EQUAL(0xFFFFFF00U, ipv4_address::netmask(24).value());
        CHECK_EQUAL(0U, ipv4_address::netmask(0).value());
        CHECK_EQUAL(0xFFFFFFFFU, ipv4_address::netmask(32).value());
        CHECK_EQUAL(0xFFFFFFFCU, ipv4_address::netmask(30).value());

        CHECK_TRUE(PEER.in_subnet(HOST, 24));
        CHECK_FALSE(ipv4_address(10, 0, 3, 2).in_subnet(HOST, 24));
        CHECK_TRUE(ipv4_address(10, 0, 3, 2).in_subnet(HOST, 16));
        CHECK_EQUAL(ipv4_address(10, 0, 2, 255).value(), HOST.subnet_broadcast(24).value());
        CHECK_EQUAL(ipv4_address(10, 0, 2, 0).value(), HOST.network(24).value());
        CHECK_EQUAL(ipv4_address(10, 0, 0, 0).value(), HOST.network(16).value());
        CHECK_TRUE(ipv4_address(224, 0, 0, 1).is_multicast());
        CHECK_FALSE(ipv4_address(223, 255, 255, 255).is_multicast());
    }

    TEST(IPv4AddressTests, OnlySubnetsUpToSlash30HaveANetworkAddressAndABroadcast)
    {
        const ipv4_address even(10, 0, 2, 14);
        const ipv4_address odd(10, 0, 2, 15);

        CHECK_TRUE(ipv4_address(10, 0, 2, 255).is_subnet_broadcast_of(HOST, 24));
        CHECK_TRUE(ipv4_address(10, 0, 2, 0).is_network_or_broadcast_of(HOST, 24));
        CHECK_FALSE(ipv4_address(10, 0, 2, 0).is_subnet_broadcast_of(HOST, 24));
        CHECK_FALSE(PEER.is_network_or_broadcast_of(HOST, 24));

        CHECK_TRUE(odd.is_subnet_broadcast_of(even, 30) == (odd == even.subnet_broadcast(30)));
        CHECK_TRUE(ipv4_address(10, 0, 2, 12).is_network_or_broadcast_of(even, 30));

        //  A /31's two addresses are both hosts (RFC 3021); a /32's one is.

        CHECK_FALSE(odd.is_subnet_broadcast_of(even, 31));
        CHECK_FALSE(odd.is_network_or_broadcast_of(even, 31));
        CHECK_FALSE(even.is_network_or_broadcast_of(odd, 31));
        CHECK_FALSE(HOST.is_network_or_broadcast_of(HOST, 32));
    }

    TEST(IPv4AddressTests, OnlyAnAddressASingleHostCanHaveIsAssignable)
    {
        for (const ipv4_address &address : {ipv4_address(1, 0, 0, 0), ipv4_address(126, 255, 255, 255), ipv4_address(128, 0, 0, 0), ipv4_address(223, 255, 255, 255)})
        {
            CHECK_TRUE(address.is_assignable_host());
        }

        for (const ipv4_address &address : {ipv4_address(), ipv4_address(0, 255, 255, 255), ipv4_address(127, 0, 0, 0), ipv4_address(127, 255, 255, 255),
                                            ipv4_address(224, 0, 0, 0), ipv4_address(240, 0, 0, 0), ipv4_address::broadcast()})
        {
            CHECK_FALSE(address.is_assignable_host());
            CHECK_FALSE(address.is_another_host_from(HOST, 24));
        }

        CHECK_TRUE(PEER.is_another_host_from(HOST, 24));
        CHECK_TRUE(ipv4_address(192, 0, 2, 1).is_another_host_from(HOST, 24));
        CHECK_FALSE(HOST.is_another_host_from(HOST, 24));
        CHECK_FALSE(ipv4_address(10, 0, 2, 255).is_another_host_from(HOST, 24));
    }

    TEST(IPv4AddressTests, AGatewayIsAnotherHostOnTheSubnetOrAnyOtherHostForASlash32)
    {
        CHECK_TRUE(PEER.is_gateway_for(HOST, 24));
        CHECK_FALSE(ipv4_address(10, 0, 3, 1).is_gateway_for(HOST, 24));
        CHECK_FALSE(HOST.is_gateway_for(HOST, 24));
        CHECK_FALSE(ipv4_address(10, 0, 2, 255).is_gateway_for(HOST, 24));
        CHECK_FALSE(ipv4_address(10, 0, 2, 0).is_gateway_for(HOST, 24));

        CHECK_TRUE(ipv4_address(10, 0, 2, 14).is_gateway_for(HOST, 31));
        CHECK_FALSE(PEER.is_gateway_for(HOST, 31));

        CHECK_TRUE(PEER.is_gateway_for(HOST, 32));
        CHECK_TRUE(ipv4_address(192, 0, 2, 1).is_gateway_for(HOST, 32));
        CHECK_FALSE(HOST.is_gateway_for(HOST, 32));
        CHECK_FALSE(ipv4_address(127, 0, 0, 1).is_gateway_for(HOST, 32));
    }

    TEST(InternetChecksumTests, MatchesRfc1071Example)
    {
        const minstd::array<uint8_t, 8> data = {0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7};

        CHECK_EQUAL(0x220D, internet_checksum(data));
    }

    TEST(InternetChecksumTests, OddLengthPadsWithZero)
    {
        const minstd::array<uint8_t, 3> odd = {0x12, 0x34, 0x56};
        const minstd::array<uint8_t, 4> even = {0x12, 0x34, 0x56, 0x00};

        CHECK_EQUAL(internet_checksum(even), internet_checksum(odd));
    }

    TEST(InternetChecksumTests, DataWithItsChecksumSumsToZero)
    {
        const minstd::array<uint8_t, 20> header = {0x45, 0x00, 0x00, 0x54, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 0, 2, 15, 10, 0, 2, 2};
        byte_buffer<sizeof(header)> data(header);

        data.put_be16(10, internet_checksum(data.view()));

        CHECK_EQUAL(0, internet_checksum(data.view()));
        CHECK_EQUAL(0, checksum_finish(checksum_add(checksum_add(0, data.view().first(8)), data.view().subview(8))));
    }

    TEST(InternetChecksumTests, TwoPiecesSumAsTheyWouldTogetherWhereverTheyAreSplit)
    {
        byte_buffer<32> data;

        for (size_t i = 0; i < 31; i++)
        {
            data.append(static_cast<uint8_t>(0xFF - 7 * i));
        }

        for (size_t length = 0; length <= data.length(); length++)
        {
            for (size_t split = 0; split <= length; split++)
            {
                const byte_pieces pieces(data.view().first(split), data.view().subview(split, length - split));

                CHECK_EQUAL(internet_checksum(data.view().first(length)), checksum_finish(checksum_add(0, pieces)));
            }
        }
    }

    TEST(ByteRegionTests, AWriteIsCutToTheRegionAndNothingOutsideItChanges)
    {
        minstd::array<uint8_t, 8> bytes{};
        const byte_region whole(bytes);
        const byte_region middle = whole.subregion(2, 4);
        const uint8_t written[] = {1, 2, 3, 4, 5, 6};

        CHECK_EQUAL(4U, middle.length());
        CHECK_EQUAL(3U, byte_region(middle).put(1, byte_view(written)));
        CHECK_EQUAL(0U, byte_region(middle).put(4, byte_view(written)));

        const uint8_t expected[] = {0, 0, 0, 1, 2, 3, 0, 0};

        CHECK_TRUE(whole.view() == byte_view(expected));
        CHECK_TRUE(middle.view() == byte_view(expected).subview(2, 4));
    }

    TEST(ByteRegionTests, ASubregionIsCutToTheRegionAndEmptyPastIt)
    {
        minstd::array<uint8_t, 8> bytes{};
        const byte_region whole(bytes);

        CHECK_EQUAL(3U, whole.subregion(5).length());
        CHECK_EQUAL(3U, whole.subregion(5, 100).length());
        CHECK_EQUAL(0U, whole.subregion(8).length());
        CHECK_EQUAL(0U, whole.subregion(SIZE_MAX, 1).length());
        CHECK_EQUAL(0U, byte_region().length());
        CHECK_EQUAL(0U, byte_region(nullptr, 5).length());
        CHECK_EQUAL(0U, byte_region(bytes.data(), 0).put(0, whole.view()));
    }

    TEST(EthernetFrameTests, AReceivedFrameIsCutOffAtCapacity)
    {
        static minstd::array<uint8_t, ethernet_frame::CAPACITY + 1> received;

        for (size_t i = 0; i < sizeof(received); i++)
        {
            received[i] = static_cast<uint8_t>(i);
        }

        CHECK_EQUAL(0U, ethernet_frame().length());
        CHECK_EQUAL(ETHERNET_MIN_FRAME, ethernet_frame(byte_view(received).first(ETHERNET_MIN_FRAME)).length());

        const ethernet_frame longest{byte_view(received)};

        CHECK_EQUAL(ethernet_frame::CAPACITY, longest.length());
        CHECK_TRUE(longest.bytes() == byte_view(received).first(ethernet_frame::CAPACITY));
    }

    //  A view of a temporary's bytes or text would dangle once the statement ends, so asking for one doesn't compile.  A
    //      view of a named object does, and so does one from a type that only views bytes it doesn't own.

    template <typename T>
    concept viewable = requires(T &&owner) { static_cast<T &&>(owner).view(); };

    template <typename T>
    concept has_bytes = requires(T &&owner) { static_cast<T &&>(owner).bytes(); };

    template <typename T>
    concept has_payload = requires(T &&owner) { static_cast<T &&>(owner).payload(); };

    template <typename T>
    concept has_text = requires(T &&owner) { static_cast<T &&>(owner).text(); };

    template <typename T>
    concept parsable_as_ipv4 = requires(T &&frame) { ipv4_header::parse(static_cast<T &&>(frame)); };

    static_assert(viewable<const byte_buffer<4> &> && !viewable<byte_buffer<4>>);
    static_assert(has_bytes<const ethernet_frame &> && !has_bytes<ethernet_frame>);
    static_assert(has_payload<const ethernet_frame &> && !has_payload<ethernet_frame>);
    static_assert(has_bytes<const ip_datagram &> && !has_bytes<ip_datagram>);
    static_assert(has_bytes<const mac_address &> && !has_bytes<mac_address>);
    static_assert(has_text<const dns_name &> && !has_text<dns_name>);
    static_assert(parsable_as_ipv4<const ethernet_frame &> && !parsable_as_ipv4<ethernet_frame>);
    static_assert(has_bytes<ipv4_header> && has_payload<ipv4_header> && has_payload<udp_datagram> && has_payload<icmp_message>);

    TEST(ByteViewTests, FirstNeverReachesPastTheView)
    {
        const minstd::array<uint8_t, 4> bytes = {1, 2, 3, 4};
        const byte_view view(bytes);

        POINTERS_EQUAL(bytes.data(), view.data());
        CHECK_EQUAL(4U, view.length());
        CHECK_EQUAL(2U, view.first(2).length());
        CHECK_EQUAL(4U, view.first(5).length());
        POINTERS_EQUAL(bytes.data(), view.first(2).data());
        CHECK_EQUAL(0U, byte_view().length());
        CHECK_EQUAL(0U, byte_view().first(3).length());
    }

    TEST(ByteViewTests, ReadsPastTheEndGiveZeros)
    {
        const minstd::array<uint8_t, 4> bytes = {0x12, 0x34, 0x56, 0x78};
        const byte_view view(bytes);

        CHECK_EQUAL(0x78, view[3]);
        CHECK_EQUAL(0, view[4]);
        CHECK_EQUAL(0, view[SIZE_MAX]);
        CHECK_EQUAL(0x1234, view.be16(0));
        CHECK_EQUAL(0x7800, view.be16(3));
        CHECK_EQUAL(0x12345678U, view.be32(0));
        CHECK_EQUAL(0x56780000U, view.be32(2));
        CHECK_EQUAL(0U, byte_view().be32(0));

        //  Nor does an offset so large that it wraps reach the start again.

        CHECK_EQUAL(0, view.be16(SIZE_MAX));

        for (size_t back = 0; back < 4; back++)
        {
            CHECK_EQUAL(0U, view.be32(SIZE_MAX - back));
        }
    }

    TEST(ByteViewTests, SubviewsNeverReachPastTheView)
    {
        const minstd::array<uint8_t, 4> bytes = {1, 2, 3, 4};
        const byte_view view(bytes);

        CHECK_EQUAL(2U, view.subview(2).length());
        CHECK_EQUAL(3, view.subview(2)[0]);
        CHECK_EQUAL(1U, view.subview(1, 1).length());
        CHECK_EQUAL(2U, view.subview(2, 100).length());
        CHECK_TRUE(view.subview(4).empty());
        CHECK_TRUE(view.subview(SIZE_MAX, SIZE_MAX).empty());
    }

    TEST(ByteViewTests, ANullPointerIsEmpty)
    {
        const uint8_t *nothing = nullptr;

        CHECK_TRUE(byte_view(nothing, 100).empty());
        CHECK_EQUAL(0, byte_view(nothing, 100)[0]);
    }

    TEST(ByteBufferTests, AppendsInOrderAndCutsOffWhatDoesNotFit)
    {
        const minstd::array<uint8_t, 4> tail = {0xC1, 0xC2, 0xC3, 0xC4};
        byte_buffer<8> buffer;

        CHECK_EQUAL(0U, buffer.length());
        CHECK_EQUAL(8U, buffer.remaining());

        buffer.append(0x01);
        buffer.append_be16(0x0203);
        buffer.append_be32(0x04050607);
        buffer.append(byte_view(tail));
        buffer.append_be32(0xFFFFFFFF);
        buffer.append_zeros(100);

        const minstd::array<uint8_t, 8> expected = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xC1};

        CHECK_EQUAL(8U, buffer.length());
        CHECK_EQUAL(0U, buffer.remaining());
        CHECK_TRUE(buffer.view() == byte_view(expected));
    }

    TEST(ByteBufferTests, PutRewritesOnlyWhatWasWritten)
    {
        byte_buffer<8> buffer;

        buffer.append_zeros(4);
        buffer.put_be16(2, 0xABCD);
        buffer.put_be16(3, 0x1111); //  would run past length()
        buffer.put_be16(100, 0x1111);

        const minstd::array<uint8_t, 4> expected = {0, 0, 0xAB, 0xCD};

        CHECK_EQUAL(4U, buffer.length());
        CHECK_TRUE(buffer.view() == byte_view(expected));
    }

    TEST(ByteBufferTests, PutCanMoveABuffersOwnBytes)
    {
        byte_buffer<32> buffer;

        for (uint8_t i = 0; i < 32; i++)
        {
            buffer.append(i);
        }

        buffer.put(1, buffer.view());

        CHECK_EQUAL(0, buffer.view()[0]);

        for (uint8_t i = 1; i < 32; i++)
        {
            CHECK_EQUAL(i - 1, buffer.view()[i]);
        }
    }

    TEST(ByteBufferTests, CopiesCarryTheBytesInUse)
    {
        const minstd::array<uint8_t, 3> bytes = {7, 8, 9};
        byte_buffer<16> original(bytes);
        byte_buffer<16> copy(original);
        byte_buffer<16> assigned;

        assigned.append(0xEE);
        assigned = original;
        original.clear();

        CHECK_TRUE(copy.view() == byte_view(bytes));
        CHECK_TRUE(assigned.view() == byte_view(bytes));
        CHECK_EQUAL(0U, original.length());
    }

    TEST(EthernetFrameTests, ConstructionWritesTheHeaderAndPadsToTheMinimum)
    {
        const minstd::array<uint8_t, 5> payload = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5};
        ethernet_frame frame({.source_ = HOST_MAC, .destination_ = PEER_MAC}, ethernet_header::ETHERTYPE_ARP, byte_view(payload));

        CHECK_EQUAL(ETHERNET_MIN_FRAME, frame.length());
        CHECK_EQUAL(ethernet_header::ETHERTYPE_ARP, frame.ethertype());
        CHECK_TRUE(frame.payload().first(sizeof(payload)) == byte_view(payload));

        for (size_t i = ethernet_header::SIZE + sizeof(payload); i < ETHERNET_MIN_FRAME; i++)
        {
            CHECK_EQUAL(0, frame.bytes()[i]);
        }

        const ethernet_header::parse_result header = ethernet_header::parse(frame);

        CHECK_TRUE(header.has_value());
        CHECK_TRUE(header->destination() == PEER_MAC);
        CHECK_TRUE(header->source() == HOST_MAC);
        CHECK_EQUAL(ethernet_header::ETHERTYPE_ARP, header->ethertype());

        CHECK_PARSE_ERROR(ethernet_header::parse_result_code::TOO_SHORT, ethernet_header::parse(frame.bytes().first(ethernet_header::SIZE - 1)));
    }

    TEST(EthernetFrameTests, LongPayloadsAreNotPaddedAndTheLongestIsCutOff)
    {
        static minstd::array<uint8_t, ETHERNET_MAX_PAYLOAD + 1> payload;

        for (size_t i = 0; i < sizeof(payload); i++)
        {
            payload[i] = static_cast<uint8_t>(i * 7);
        }

        const link_addresses link = {.source_ = HOST_MAC, .destination_ = PEER_MAC};

        CHECK_EQUAL(ethernet_header::SIZE + 100, ethernet_frame(link, ethernet_header::ETHERTYPE_IPV4, byte_view(payload).first(100)).length());

        const ethernet_frame longest(link, ethernet_header::ETHERTYPE_IPV4, byte_view(payload));

        CHECK_EQUAL(ETHERNET_MAX_FRAME, longest.length());
        CHECK_TRUE(longest.payload() == byte_view(payload).first(ETHERNET_MAX_PAYLOAD));
    }

    TEST(ArpPacketTests, RoundTrips)
    {
        const arp_packet sent = {arp_packet_test_access::REQUEST, {.sender_mac_address_ = HOST_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = mac_address(), .target_ip_address_ = PEER}};
        const ethernet_frame frame = sent.to_frame();

        CHECK_EQUAL(ETHERNET_MIN_FRAME, frame.length()); //  trailing padding is ignored
        CHECK_EQUAL(ethernet_header::ETHERTYPE_ARP, frame.ethertype());

        const arp_packet::parse_result received = arp_packet::parse(frame);

        CHECK_TRUE(received.has_value());
        CHECK_EQUAL(arp_packet_test_access::REQUEST, received->operation());
        CHECK_TRUE(received->sender_hardware() == HOST_MAC);
        CHECK_EQUAL(HOST.value(), received->sender_address().value());
        CHECK_TRUE(received->target_hardware() == mac_address());
        CHECK_EQUAL(PEER.value(), received->target_address().value());
    }

    TEST(ArpPacketTests, OnlyARequestForAnUnknownHostIsBroadcast)
    {
        const arp_addresses addresses = {.sender_mac_address_ = HOST_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = PEER_MAC, .target_ip_address_ = PEER};
        const arp_addresses unknown = {.sender_mac_address_ = HOST_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = mac_address(), .target_ip_address_ = PEER};
        const ethernet_header request = ethernet_header::parse(arp_packet{arp_packet_test_access::REQUEST, unknown}.to_frame()).value();
        const ethernet_header refresh = ethernet_header::parse(arp_packet{arp_packet_test_access::REQUEST, addresses}.to_frame()).value();
        const ethernet_header reply = ethernet_header::parse(arp_packet{arp_packet_test_access::REPLY, addresses}.to_frame()).value();

        CHECK_TRUE(request.destination() == ETHERNET_BROADCAST);
        CHECK_TRUE(request.source() == HOST_MAC);
        CHECK_TRUE(refresh.destination() == PEER_MAC);
        CHECK_TRUE(reply.destination() == PEER_MAC);
        CHECK_TRUE(reply.source() == HOST_MAC);
    }

    TEST(ArpPacketTests, NamesWhyAPacketIsRejected)
    {
        const arp_packet sent = {arp_packet_test_access::REPLY, {.sender_mac_address_ = HOST_MAC, .sender_ip_address_ = HOST, .target_mac_address_ = PEER_MAC, .target_ip_address_ = PEER}};
        const ethernet_frame frame = sent.to_frame();

        struct corruption
        {
            size_t field;
            arp_packet::parse_result_code error;
        };

        const minstd::array<corruption, 4> corruptions = {{
            {1, arp_packet::parse_result_code::NOT_ETHERNET},
            {3, arp_packet::parse_result_code::NOT_IPV4},
            {4, arp_packet::parse_result_code::BAD_ADDRESS_LENGTHS}, //  the hardware address length
            {5, arp_packet::parse_result_code::BAD_ADDRESS_LENGTHS}, //  the protocol address length
        }};

        CHECK_PARSE_ERROR(arp_packet::parse_result_code::TOO_SHORT,
                          arp_packet::parse(ethernet_frame(frame.bytes().first(ethernet_header::SIZE + arp_packet_test_access::SIZE - 1))));

        frame_editor not_arp(frame);

        not_arp.set_be16(ethernet_header::ETHERTYPE_OFFSET, ethernet_header::ETHERTYPE_IPV4);
        CHECK_PARSE_ERROR(arp_packet::parse_result_code::NOT_ARP, arp_packet::parse(not_arp.frame()));

        for (const auto &corruption : corruptions)
        {
            frame_editor corrupted(frame);

            corrupted.flip(ethernet_header::SIZE + corruption.field, 0x01);
            CHECK_PARSE_ERROR(corruption.error, arp_packet::parse(corrupted.frame()));
        }
    }

    using Use = arp_cache::entry_use;

    uint32_t InUse(const arp_cache &cache, Use use)
    {
        uint32_t count = 0;

        cache.for_each([&](const arp_cache::entry &entry) { count += (entry.use_ == use) ? 1 : 0; });

        return count;
    }

    TEST(ArpCacheTests, ResolvesAndLooksUp)
    {
        arp_cache cache;

        CHECK_FALSE(cache.lookup(PEER, At(0), Use::OURS).has_value());
        CHECK_TRUE(cache.resolve(PEER, At(0), Use::OURS));
        CHECK_FALSE(cache.resolve(PEER, At(10), Use::OURS));
        CHECK_FALSE(cache.lookup(PEER, At(10), Use::OURS).has_value());
        CHECK_TRUE(cache.update(PEER, PEER_MAC, At(20), false));
        CHECK_TRUE(cache.lookup(PEER, At(30), Use::OURS).has_value());
        CHECK_TRUE(cache.lookup(PEER, At(30), Use::OURS).value() == PEER_MAC);
        CHECK_TRUE(cache.update(PEER, PEER_MAC, At(40), false));
    }

    TEST(ArpCacheTests, ForEachVisitsOnlyTheEntriesInUse)
    {
        const ipv4_address resolving(10, 0, 2, 3);
        arp_cache cache;
        uint32_t visits = 0;

        cache.for_each([&](const arp_cache::entry &) { visits++; });
        CHECK_EQUAL(0U, visits);

        CHECK_TRUE(cache.update(PEER, PEER_MAC, At(0), true));
        CHECK_TRUE(cache.resolve(resolving, At(0), Use::OURS));

        cache.for_each([&](const arp_cache::entry &entry)
                       {
                           visits++;

                           if (entry.ip_address_ == PEER)
                           {
                               CHECK_EQUAL(static_cast<int>(arp_cache::entry_state::RESOLVED), static_cast<int>(entry.state_));
                               CHECK_TRUE(entry.mac_address_ == PEER_MAC);
                           }
                           else
                           {
                               CHECK_TRUE(entry.ip_address_ == resolving);
                               CHECK_EQUAL(static_cast<int>(arp_cache::entry_state::RESOLVING), static_cast<int>(entry.state_));
                           }
                       });

        CHECK_EQUAL(2U, visits);
    }

    //  Entries are reached only through for_each(), so no index can read past the end.

    template <typename Cache>
    concept indexable = requires(const Cache &cache) { cache.at(0U); };

    static_assert(!indexable<arp_cache>);

    TEST(ArpCacheTests, CreatesOnlyWhenAsked)
    {
        arp_cache cache;

        CHECK_FALSE(cache.update(PEER, PEER_MAC, At(0), false));
        CHECK_FALSE(cache.lookup(PEER, At(0), Use::OURS).has_value());
        CHECK_TRUE(cache.update(PEER, PEER_MAC, At(0), true));
        CHECK_TRUE(cache.lookup(PEER, At(0), Use::OURS).has_value());
    }

    TEST(ArpCacheTests, EntriesExpire)
    {
        arp_cache cache;

        cache.update(PEER, PEER_MAC, At(1000), true);

        CHECK_EQUAL(At(1000) + arp_cache_test_access::LIFETIME, cache.next_deadline());
        CHECK_TRUE(cache.lookup(PEER, At(1000) + arp_cache_test_access::LIFETIME - 1ms, Use::OURS).has_value());
        CHECK_FALSE(cache.lookup(PEER, At(1000) + arp_cache_test_access::LIFETIME, Use::OURS).has_value());

        //  Being ours ends with it.

        CHECK_EQUAL(1U, InUse(cache, Use::OURS));
        CHECK_TRUE(cache.resolve(PEER, At(1000) + arp_cache_test_access::LIFETIME, Use::OTHERS));
        CHECK_EQUAL(0U, InUse(cache, Use::OURS));
        CHECK_EQUAL(1U, InUse(cache, Use::OTHERS));
    }

    TEST(ArpCacheTests, RetriesThenFails)
    {
        arp_cache cache;
        uint32_t requests = 0;
        uint32_t failures = 0;
        stack_time now = At(0);

        cache.resolve(PEER, now, Use::OURS);

        for (; now <= At(0) + 10 * arp_cache_test_access::RETRY_INTERVAL; now += arp_cache_test_access::RETRY_INTERVAL / 4)
        {
            cache.poll(now, [&](ipv4_address address)
                       { requests++; CHECK_EQUAL(PEER.value(), address.value()); },
                       [](ipv4_address, const mac_address &)
                       { FAIL("only a resolved entry is refreshed"); },
                       [&](ipv4_address address)
                       { failures++; CHECK_EQUAL(PEER.value(), address.value()); });
        }

        CHECK_EQUAL(arp_cache_test_access::MAX_REQUESTS - 1, requests);
        CHECK_EQUAL(1U, failures);
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());
    }

    //  When 'cache', whose one entry is PEER's, asks PEER again before the entry expires.

    uint32_t RefreshesUntilExpiry(arp_cache &cache)
    {
        uint32_t refreshes = 0;

        for (stack_time now = cache.next_deadline(); now != NO_DEADLINE; now = cache.next_deadline())
        {
            cache.poll(now, [](ipv4_address)
                       { FAIL("the entry is still good"); },
                       [&](ipv4_address address, const mac_address &hardware)
                       {
                           refreshes++;
                           CHECK_EQUAL(PEER.value(), address.value());
                           CHECK_TRUE(hardware == PEER_MAC);
                           CHECK_TRUE(cache.lookup(PEER, now, Use::OTHERS).has_value()); },
                       [](ipv4_address)
                       { FAIL("the entry was resolved"); });
        }

        return refreshes;
    }

    TEST(ArpCacheTests, OnlyAnEntryOfOursInUseIsRefreshed)
    {
        arp_cache used;

        used.update(PEER, PEER_MAC, At(0), true);
        CHECK_TRUE(used.lookup(PEER, At(1), Use::OURS).has_value());
        CHECK_EQUAL(At(0) + arp_cache_test_access::LIFETIME - arp_cache::MAX_REQUESTS * arp_cache::RETRY_INTERVAL, used.next_deadline());
        CHECK_EQUAL(arp_cache::MAX_REQUESTS, RefreshesUntilExpiry(used));

        arp_cache others;

        others.update(PEER, PEER_MAC, At(0), true);
        CHECK_TRUE(others.lookup(PEER, At(1), Use::OTHERS).has_value());
        CHECK_EQUAL(0U, RefreshesUntilExpiry(others));

        //  Hearing from the host starts again, and it isn't used after that.

        arp_cache idle;

        idle.update(PEER, PEER_MAC, At(0), true);
        CHECK_TRUE(idle.lookup(PEER, At(1), Use::OURS).has_value());
        idle.update(PEER, PEER_MAC, At(2), false);
        CHECK_EQUAL(At(2) + arp_cache_test_access::LIFETIME, idle.next_deadline());
        CHECK_EQUAL(0U, RefreshesUntilExpiry(idle));
    }

    TEST(ArpCacheTests, EvictsTheLeastRecentlyUsedWhenFull)
    {
        arp_cache cache;

        for (uint32_t i = 0; i < arp_cache_test_access::ENTRIES; i++)
        {
            cache.update(ipv4_address(10, 0, 2, static_cast<uint8_t>(100 + i)), PEER_MAC, At(i), true);
        }

        CHECK_TRUE(cache.lookup(ipv4_address(10, 0, 2, 100), At(50), Use::OURS).has_value()); //  now the most recently used

        cache.update(ipv4_address(10, 0, 2, 200), PEER_MAC, At(60), true);

        CHECK_TRUE(cache.lookup(ipv4_address(10, 0, 2, 100), At(70), Use::OURS).has_value());
        CHECK_FALSE(cache.lookup(ipv4_address(10, 0, 2, 101), At(70), Use::OURS).has_value());
        CHECK_TRUE(cache.lookup(ipv4_address(10, 0, 2, 200), At(70), Use::OURS).has_value());

        //  Needing one that is still being resolved is a use too.

        arp_cache resolving;

        for (uint32_t i = 0; i < arp_cache_test_access::ENTRIES; i++)
        {
            CHECK_TRUE(resolving.resolve(ipv4_address(10, 0, 2, static_cast<uint8_t>(100 + i)), At(i), Use::OURS));
        }

        CHECK_FALSE(resolving.resolve(ipv4_address(10, 0, 2, 100), At(50), Use::OURS));
        CHECK_TRUE(resolving.resolve(ipv4_address(10, 0, 2, 200), At(60), Use::OURS));
        CHECK_FALSE(resolving.resolve(ipv4_address(10, 0, 2, 100), At(70), Use::OURS));
        CHECK_TRUE(resolving.resolve(ipv4_address(10, 0, 2, 101), At(80), Use::OURS));
    }

    TEST(ArpCacheTests, OthersTakeOnlyTheirShareOfTheEntriesWeUse)
    {
        arp_cache cache;
        stack_time now = At(0);

        const auto host = [](uint32_t index)
        { return ipv4_address(ipv4_address(10, 0, 2, 100).value() + index); };

        const auto kept = [&](Use use) { return InUse(cache, use); };

        //  Others can fill free places, and give them up to ours above their share.

        for (uint32_t i = 0; i < arp_cache::ENTRIES; i++)
        {
            cache.update(host(i), PEER_MAC, Tick(now), true);
        }

        CHECK_EQUAL(arp_cache::ENTRIES, kept(Use::OTHERS));

        for (uint32_t i = 0; i < arp_cache::ENTRIES; i++)
        {
            cache.resolve(host(50 + i), Tick(now), Use::OURS);
        }

        CHECK_EQUAL(arp_cache::OTHERS_ENTRIES, kept(Use::OTHERS));

        //  However many come, whichever way, they only take each other's.  The ones used longest ago go first.

        for (uint32_t i = 0; i < arp_cache::ENTRIES; i++)
        {
            cache.update(host(100 + i), PEER_MAC, Tick(now), true);
            cache.resolve(host(130 + i), Tick(now), Use::OTHERS);
        }

        CHECK_EQUAL(arp_cache::OTHERS_ENTRIES, kept(Use::OTHERS));
        CHECK_TRUE(cache.lookup(host(100 + arp_cache::ENTRIES - 1), now, Use::OTHERS).has_value());

        //  One we send to becomes ours, and gives its place among theirs to another.

        CHECK_TRUE(cache.lookup(host(100 + arp_cache::ENTRIES - 1), now, Use::OURS).has_value());
        CHECK_EQUAL(arp_cache::OTHERS_ENTRIES - 1, kept(Use::OTHERS));
        cache.update(PEER, PEER_MAC, Tick(now), true);
        CHECK_EQUAL(arp_cache::OTHERS_ENTRIES, kept(Use::OTHERS));
        CHECK_TRUE(cache.lookup(host(100 + arp_cache::ENTRIES - 1), now, Use::OURS).has_value());
    }

    const link_addresses HOST_TO_PEER = {.source_ = HOST_MAC, .destination_ = PEER_MAC};

    //  An IPv4 datagram from HOST to 'destination' carrying 'contents', in a frame.

    ethernet_frame IPv4Frame(uint8_t protocol, byte_view contents, ipv4_address destination = PEER)
    {
        return ip_datagram(protocol, {.source_ = HOST, .destination_ = destination}, 0x1234, {.data_ = contents}).to_frame(HOST_TO_PEER);
    }

    //  The same, carrying 'length' zeros.

    ethernet_frame IPv4Frame(uint8_t protocol, size_t length)
    {
        static const minstd::array<uint8_t, ip_datagram::MAX_CONTENTS> zeros = {};

        return IPv4Frame(protocol, byte_view(zeros).first(length));
    }

    constexpr size_t IP = frame_editor::IP;

    TEST(IPv4HeaderTests, RoundTrips)
    {
        const ethernet_frame frame = IPv4Frame(ipv4_header::PROTOCOL_ICMP, 8);

        CHECK_EQUAL(ETHERNET_MIN_FRAME, frame.length()); //  link padding past the datagram
        CHECK_EQUAL(ethernet_header::ETHERTYPE_IPV4, frame.ethertype());
        CHECK_EQUAL(0, internet_checksum(frame.payload().first(ipv4_header::SIZE)));

        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        CHECK_TRUE(header.has_value());
        CHECK_EQUAL(ipv4_header::SIZE, header->header_length());
        CHECK_EQUAL(ipv4_header::SIZE + 8, header->total_length());
        CHECK_EQUAL(0x1234, header->identification());
        CHECK_EQUAL(ipv4_header::PROTOCOL_ICMP, header->protocol());
        CHECK_EQUAL(ipv4_header::DEFAULT_TTL, header->ttl());
        CHECK_EQUAL(HOST.value(), header->source().value());
        CHECK_EQUAL(PEER.value(), header->destination().value());
        CHECK_FALSE(header->is_fragment());
        POINTERS_EQUAL(frame.payload().subview(ipv4_header::SIZE).data(), header->payload().data());
        CHECK_EQUAL(8U, header->payload().length());
    }

    TEST(IPv4HeaderTests, AnEmptyDatagramIsJustTheHeader)
    {
        const ip_datagram datagram(ipv4_header::PROTOCOL_UDP, {.source_ = HOST, .destination_ = PEER}, 1, {});

        CHECK_EQUAL(ipv4_header::SIZE, datagram.length());

        const ethernet_frame frame = datagram.to_frame(HOST_TO_PEER);
        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        CHECK_TRUE(header.has_value());
        CHECK_TRUE(header->payload().empty());
    }

    TEST(IPv4HeaderTests, ContentsFollowTheHeaderAndTheLongestAreCutOff)
    {
        static minstd::array<uint8_t, ip_datagram::MAX_CONTENTS> data;
        const minstd::array<uint8_t, 4> transport = {0xC1, 0xC2, 0xC3, 0xC4};

        for (size_t i = 0; i < data.size(); i++)
        {
            data[i] = static_cast<uint8_t>(i * 3);
        }

        const ip_datagram datagram(ipv4_header::PROTOCOL_UDP, {.source_ = HOST, .destination_ = PEER}, 1,
                                   {.header_ = byte_view(transport), .data_ = byte_view(data)});
        const byte_view carried = datagram.bytes().subview(ipv4_header::SIZE);

        CHECK_EQUAL(ip_datagram::CAPACITY, datagram.length());
        CHECK_TRUE(carried.first(sizeof(transport)) == byte_view(transport));
        CHECK_TRUE(carried.subview(sizeof(transport)) == byte_view(data).first(ip_datagram::MAX_CONTENTS - sizeof(transport)));

        const ethernet_frame frame = datagram.to_frame(HOST_TO_PEER);
        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        CHECK_TRUE(header.has_value());
        CHECK_EQUAL(ip_datagram::CAPACITY, header->total_length());
    }

    TEST(IPv4HeaderTests, RejectsEachMalformation)
    {
        frame_editor frame;
        ethernet_frame parsed;

        auto parse = [&](size_t length)
        {
            frame.set_length(ethernet_header::SIZE + length);
            parsed = frame.frame();
            return ipv4_header::parse(parsed);
        };

        auto fresh = [&]()
        { frame = frame_editor(IPv4Frame(ipv4_header::PROTOCOL_UDP, 20)); };

        fresh();
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::TOO_SHORT, parse(19));

        fresh();
        frame.set_be16(ethernet_header::ETHERTYPE_OFFSET, ethernet_header::ETHERTYPE_ARP);
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::NOT_IPV4, parse(40));

        fresh();
        frame.set(IP, 0x65);
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::BAD_VERSION, parse(40));

        fresh();
        frame.set(IP, 0x44);
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::BAD_HEADER_LENGTH, parse(40));

        fresh();
        frame.set(IP, 0x4F); //  60 bytes of header in 40
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::BAD_HEADER_LENGTH, parse(40));

        fresh();
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::BAD_TOTAL_LENGTH, parse(39));

        fresh();
        frame.set_be16(IP + 2, 19);
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::BAD_TOTAL_LENGTH, parse(40));

        fresh();
        frame.flip(IP + 15, 0x01);
        CHECK_PARSE_ERROR(ipv4_header::parse_result_code::BAD_CHECKSUM, parse(40));
    }

    TEST(IPv4HeaderTests, AcceptsOptionsAndPadding)
    {
        frame_editor edited;

        edited.set_be16(ethernet_header::ETHERTYPE_OFFSET, ethernet_header::ETHERTYPE_IPV4);
        edited.set_length(ethernet_header::SIZE + ipv4_header::SIZE + 4 + 8 + 10);
        edited.set(IP, 0x46); //  one word of options
        edited.set_be16(IP + 2, ipv4_header::SIZE + 4 + 8);
        edited.set(IP + 8, 64);
        edited.set(IP + 9, ipv4_header::PROTOCOL_ICMP);
        edited.set_be32(IP + 12, HOST.value());
        edited.set_be32(IP + 16, PEER.value());
        edited.set_be32(IP + 20, 0x01010101); //  no-op options
        edited.set(IP + 24, 0xEE);
        edited.reseal_ipv4(ipv4_header::SIZE + 4);

        const ethernet_frame frame = edited.frame();
        const ipv4_header::parse_result header = ipv4_header::parse(frame);

        CHECK_TRUE(header.has_value());
        CHECK_EQUAL(24U, header->header_length());
        CHECK_EQUAL(32U, header->total_length());
        CHECK_EQUAL(0xEE, header->payload()[0]);       //  past the options
        CHECK_EQUAL(8U, header->payload().length());  //  short of the padding
    }

    TEST(IPv4HeaderTests, FragmentsAreRecognised)
    {
        ethernet_frame parsed;

        auto with_fragment = [&](uint16_t fragment)
        {
            frame_editor frame(IPv4Frame(ipv4_header::PROTOCOL_UDP, 0));

            frame.set_be16(IP + 6, fragment);
            frame.reseal_ipv4();
            parsed = frame.frame();
            return ipv4_header::parse(parsed).value();
        };

        CHECK_TRUE(with_fragment(0x2000).is_fragment());  //  more fragments
        CHECK_TRUE(with_fragment(0x0010).is_fragment());  //  an offset
        CHECK_FALSE(with_fragment(0x4000).is_fragment()); //  don't fragment alone
        CHECK_EQUAL(0x4000, with_fragment(0x4000).fragment());
    }

    TEST(IcmpTests, EchoRoundTrips)
    {
        minstd::array<uint8_t, 16> payload{};

        for (uint32_t i = 0; i < payload.size(); i++)
        {
            payload[i] = static_cast<uint8_t>(0xA0 + i);
        }

        const ip_datagram datagram = icmp_echo_datagram_for({.source_ = HOST, .destination_ = PEER}, 1,
                                                            {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 0x5E01, .sequence_ = 7},
                                                            byte_view(payload));

        CHECK_EQUAL(ipv4_header::SIZE + icmp_message::HEADER_SIZE + sizeof(payload), datagram.length());

        const ethernet_frame frame = datagram.to_frame(HOST_TO_PEER);
        const icmp_message::parse_result message = icmp_message::parse(ipv4_header::parse(frame).value());

        CHECK_TRUE(message.has_value());
        CHECK_EQUAL(icmp_message::ECHO_REQUEST, message->type());
        CHECK_EQUAL(0x5E01, message->identifier());
        CHECK_EQUAL(7, message->sequence());
        CHECK_EQUAL(sizeof(payload), message->payload().length());
        CHECK_TRUE(message->payload() == byte_view(payload));
    }

    TEST(IcmpTests, RejectsShortCorruptOrOtherMessages)
    {
        const minstd::array<uint8_t, 4> data = {1, 2, 3, 4};
        const ip_datagram echo = icmp_echo_datagram_for({.source_ = HOST, .destination_ = PEER}, 1,
                                                        {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 1, .sequence_ = 2}, byte_view(data));
        const byte_view message = echo.bytes().subview(ipv4_header::SIZE);

        const ethernet_frame udp = IPv4Frame(ipv4_header::PROTOCOL_UDP, message);
        const ethernet_frame short_icmp = IPv4Frame(ipv4_header::PROTOCOL_ICMP, message.first(icmp_message::HEADER_SIZE - 1));

        CHECK_PARSE_ERROR(icmp_message::parse_result_code::NOT_ICMP, icmp_message::parse(ipv4_header::parse(udp).value()));
        CHECK_PARSE_ERROR(icmp_message::parse_result_code::TOO_SHORT, icmp_message::parse(ipv4_header::parse(short_icmp).value()));

        frame_editor frame(IPv4Frame(ipv4_header::PROTOCOL_ICMP, message));
        const ethernet_frame intact = frame.frame();

        CHECK_TRUE(icmp_message::parse(ipv4_header::parse(intact).value()).has_value());
        frame.flip(IP + ipv4_header::SIZE + icmp_message::HEADER_SIZE + 1, 0x40);

        const ethernet_frame corrupted = frame.frame();

        CHECK_PARSE_ERROR(icmp_message::parse_result_code::BAD_CHECKSUM, icmp_message::parse(ipv4_header::parse(corrupted).value()));
    }

    TEST(IcmpTests, EveryTypeAndCodeHasItsErrorKind)
    {
        const auto expected = [](uint32_t type, uint32_t code)
        {
            switch (type)
            {
            case 3:
                return (code == 2)   ? icmp_error_kind::PROTOCOL_UNREACHABLE
                       : (code == 3) ? icmp_error_kind::PORT_UNREACHABLE
                       : (code == 4) ? icmp_error_kind::PACKET_TOO_BIG
                                     : icmp_error_kind::OTHER_UNREACHABLE;
            case 11:
                return icmp_error_kind::TIME_EXCEEDED;
            case 12:
                return icmp_error_kind::PARAMETER_PROBLEM;
            default:
                return icmp_error_kind::NONE;
            }
        };

        for (uint32_t type = 0; type <= UINT8_MAX; type++)
        {
            for (uint32_t code = 0; code <= UINT8_MAX; code++)
            {
                CHECK_EQUAL(static_cast<int>(expected(type, code)),
                            static_cast<int>(icmp_message::error_kind(static_cast<uint8_t>(type), static_cast<uint8_t>(code))));
            }
        }
    }

    //  An error message from PEER quoting 'quoted', in 'frame', which it points into.

    icmp_message ErrorQuoting(ethernet_frame &frame, byte_view quoted)
    {
        byte_buffer<icmp_message::HEADER_SIZE> header;

        header.append(icmp_message::DESTINATION_UNREACHABLE);
        header.append_zeros(icmp_message::HEADER_SIZE - 1);
        header.put_be16(2, checksum_finish(checksum_add(checksum_add(0, header.view()), quoted)));

        frame = ip_datagram(ipv4_header::PROTOCOL_ICMP, {.source_ = PEER, .destination_ = HOST}, 2,
                            {.header_ = header.view(), .data_ = quoted})
                    .to_frame({.source_ = PEER_MAC, .destination_ = HOST_MAC});

        return icmp_message::parse(ipv4_header::parse(frame).value()).value();
    }

    TEST(IcmpTests, QuoteNamesTheEchoThatFailed)
    {
        ethernet_frame error;
        const ip_datagram original = icmp_echo_datagram_for({.source_ = HOST, .destination_ = ipv4_address(192, 0, 2, 1)}, 9,
                                                            {.type_ = icmp_message::ECHO_REQUEST, .identifier_ = 0x5E03, .sequence_ = 42}, {});

        minstd::array<uint8_t, ipv4_header::SIZE + icmp_message::HEADER_SIZE> quoted{};

        CHECK_EQUAL(sizeof(quoted), original.length());
        memcpy(quoted.data(), original.bytes().data(), quoted.size());

        const icmp_quote::parse_result quote = icmp_quote::parse(ErrorQuoting(error, byte_view(quoted)));

        CHECK_TRUE(quote.has_value());
        CHECK_TRUE(quote->echo_request());
        CHECK_TRUE(quote->source() == HOST);
        CHECK_TRUE(quote->destination() == ipv4_address(192, 0, 2, 1));
        CHECK_EQUAL(0x5E03, quote->identifier());
        CHECK_EQUAL(42, quote->sequence());
        CHECK_EQUAL(original.length(), quote->total_length());

        CHECK_PARSE_ERROR(icmp_quote::parse_result_code::TOO_SHORT, icmp_quote::parse(ErrorQuoting(error, byte_view(quoted).first(sizeof(quoted) - 1))));

        quoted[9] = ipv4_header::PROTOCOL_UDP;

        const icmp_quote::parse_result udp_quote = icmp_quote::parse(ErrorQuoting(error, byte_view(quoted)));

        CHECK_TRUE(udp_quote.has_value());
        CHECK_FALSE(udp_quote->echo_request());

        quoted[0] = 0x65;
        CHECK_PARSE_ERROR(icmp_quote::parse_result_code::WRONG_VERSION, icmp_quote::parse(ErrorQuoting(error, byte_view(quoted))));
        quoted[0] = 0x44;
        CHECK_PARSE_ERROR(icmp_quote::parse_result_code::BAD_HEADER_LENGTH, icmp_quote::parse(ErrorQuoting(error, byte_view(quoted))));
    }

    TEST(IcmpTests, QuoteNamesTheTcpSegmentThatFailed)
    {
        ethernet_frame error;
        const ip_datagram original = tcp_segment_for({.source_ = HOST, .destination_ = ipv4_address(192, 0, 2, 1)}, 9,
                                                     {.ports_ = {.source_ = tcp_port(49152), .destination_ = tcp_port(443)},
                                                      .sequence_ = tcp_sequence(0xDEADBEEF),
                                                      .control_ = {.syn_ = true}},
                                                     {});

        //  Only the 8 bytes a router must quote.

        const icmp_quote::parse_result quote = icmp_quote::parse(ErrorQuoting(error, original.bytes().first(ipv4_header::SIZE + 8)));

        CHECK_TRUE(quote.has_value());
        CHECK_EQUAL(ipv4_header::PROTOCOL_TCP, quote->protocol());
        CHECK_EQUAL(tcp_port(49152), quote->tcp_source_port());
        CHECK_EQUAL(tcp_port(443), quote->tcp_destination_port());
        CHECK_EQUAL(0xDEADBEEFU, quote->tcp_sequence_number().value());
        CHECK_EQUAL(udp_port(), quote->source_port());
        CHECK_EQUAL(udp_port(), quote->destination_port());
        CHECK_FALSE(quote->echo_request());

        //  And none of it for UDP.

        const ip_datagram datagram = udp_datagram_for({.source_ = HOST, .destination_ = ipv4_address(192, 0, 2, 1)}, 9,
                                                      {.source_ = udp_port(49152), .destination_ = udp_port(53)}, {});
        const icmp_quote::parse_result udp_quote = icmp_quote::parse(ErrorQuoting(error, datagram.bytes().first(ipv4_header::SIZE + 8)));

        CHECK_TRUE(udp_quote.has_value());
        CHECK_EQUAL(udp_port(49152), udp_quote->source_port());
        CHECK_EQUAL(tcp_port(), udp_quote->tcp_source_port());
        CHECK_EQUAL(tcp_port(), udp_quote->tcp_destination_port());
        CHECK_EQUAL(0U, udp_quote->tcp_sequence_number().value());
    }
} // namespace
