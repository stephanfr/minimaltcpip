// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "ipv6.h"

#include <stddef.h>
#include <stdint.h>

#include <array>

#include "ethernet.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv6_builder.h"
#include "net_bytes.h"

namespace
{
    using namespace minimaltcpip;

    using HeaderCode = ipv6_header::parse_result_code;
    using PacketCode = ipv6_packet::parse_result_code;
    using Problem = ipv6_problem_code;

    constexpr uint8_t HOP_BY_HOP = ipv6_builder::HOP_BY_HOP;
    constexpr uint8_t DESTINATION_OPTIONS = ipv6_builder::DESTINATION_OPTIONS;
    constexpr uint8_t ICMPV6 = ipv6_header::PROTOCOL_ICMPV6;
    constexpr uint8_t TCP = ipv4_header::PROTOCOL_TCP;
    constexpr uint8_t UDP = ipv4_header::PROTOCOL_UDP;

    constexpr size_t FIXED = ipv6_header::SIZE;
    constexpr size_t NEXT_HEADER = ipv6_header::NEXT_HEADER_OFFSET;

    const ipv6_address PEER(0x2001, 0xDB8, 0, 0, 0, 0, 0, 2);
    const ipv6_address HOST(0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x15);

    const link_addresses LINK = {.source_ = mac_address(0x02, 0, 0, 0, 0, 2), .destination_ = mac_address(0x02, 0, 0, 0, 0, 1)};

    constexpr minstd::array<uint8_t, 24> DATA = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24};

    byte_view Data(size_t length)
    {
        return byte_view(DATA).first(length);
    }

    ipv6_builder ToHost()
    {
        return ipv6_builder(PEER, HOST);
    }

    //  The result points into 'packet'.

    ipv6_packet::parse_result Parse(const ipv6_builder &packet)
    {
        const ipv6_header::parse_result header = ipv6_header::parse(packet.bytes());

        CHECK_TRUE(header.has_value());

        return ipv6_packet::parse(*header);
    }

    void CheckRefused(PacketCode expected, const ipv6_builder &packet)
    {
        const ipv6_packet::parse_result parsed = Parse(packet);

        CHECK_EQUAL(static_cast<int>(expected), static_cast<int>(parsed.result_code()));
        CHECK_FALSE(parsed.error_info().has_value());
    }

    void CheckProblem(Problem code, size_t pointer, const ipv6_builder &packet)
    {
        const ipv6_packet::parse_result parsed = Parse(packet);

        CHECK_EQUAL(static_cast<int>(PacketCode::PARAMETER_PROBLEM), static_cast<int>(parsed.result_code()));
        CHECK_TRUE(parsed.error_info().has_value());
        CHECK_EQUAL(static_cast<int>(code), static_cast<int>(parsed.error_info()->code_));
        CHECK_EQUAL(pointer, parsed.error_info()->pointer_);
    }

    void CheckCarries(uint8_t protocol, byte_view payload, const ipv6_builder &packet)
    {
        const ipv6_packet::parse_result parsed = Parse(packet);

        CHECK_TRUE(parsed.has_value());
        CHECK_FALSE(parsed->fragment().has_value());
        CHECK_EQUAL(protocol, parsed->protocol());
        CHECK_TRUE(equal_bytes(parsed->payload(), payload));
    }

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(Ipv6HeaderTests)
    {};

    TEST_GROUP(Ipv6PacketTests)
    {};

    TEST_GROUP(Ipv6FragmentHeaderTests)
    {};

    TEST_GROUP(Ipv6UpperLayerTests)
    {};
#pragma GCC diagnostic pop

    //  Traffic class 0xAB, flow label 0xCDEF0, 4 bytes of UDP from 2001:db8::2 to ff02::1, hop limit 255, then padding.

    TEST(Ipv6HeaderTests, EachFieldIsReadFromItsPlace)
    {
        constexpr minstd::array<uint8_t, 50> packet = {
            0x6A, 0xBC, 0xDE, 0xF0, 0x00, 0x04, 0x11, 0xFF,
            0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
            0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

        const ethernet_frame frame(LINK, ethernet_header::ETHERTYPE_IPV6, byte_view(packet));

        for (const ipv6_header::parse_result &header : {ipv6_header::parse(byte_view(packet)), ipv6_header::parse(frame)})
        {
            CHECK_TRUE(header.has_value());
            CHECK_EQUAL(UDP, header->next_header());
            CHECK_EQUAL(255, header->hop_limit());
            CHECK_TRUE(header->source() == PEER);
            CHECK_TRUE(header->destination() == ipv6_address::all_nodes());
            CHECK_TRUE(equal_bytes(header->bytes(), byte_view(packet).first(44)));
        }
    }

    TEST(Ipv6HeaderTests, WhatIsNotAWholeIpv6PacketIsRefused)
    {
        const ipv6_builder packet = ToHost().payload(UDP, Data(8));
        const auto parse = [](const ipv6_builder &bytes)
        { return ipv6_header::parse(bytes.bytes()); };

        CHECK_TRUE(parse(packet).has_value());

        ipv6_builder changed = packet;

        changed.set_length(FIXED - 1);
        CHECK_PARSE_ERROR(HeaderCode::TOO_SHORT, parse(changed));

        for (const uint8_t version : {0x00, 0x45, 0x50, 0x70})
        {
            changed = packet;
            changed.set(0, version);
            CHECK_PARSE_ERROR(HeaderCode::BAD_VERSION, parse(changed));
        }

        changed = packet;
        changed.set_length(packet.length() - 1);
        CHECK_PARSE_ERROR(HeaderCode::BAD_PAYLOAD_LENGTH, parse(changed));

        const ethernet_frame ipv4(LINK, ethernet_header::ETHERTYPE_IPV4, packet.bytes());
        const ethernet_frame whole(LINK, ethernet_header::ETHERTYPE_IPV6, packet.bytes());
        const ethernet_frame cut(whole.bytes().first(ethernet_header::SIZE + FIXED - 1));

        CHECK_PARSE_ERROR(HeaderCode::NOT_IPV6, ipv6_header::parse(ipv4));
        CHECK_PARSE_ERROR(HeaderCode::TOO_SHORT, ipv6_header::parse(cut));
    }

    TEST(Ipv6PacketTests, WithNoExtensionHeadersWhatFollowsIsThePayload)
    {
        for (const uint8_t protocol : {ICMPV6, TCP, UDP})
        {
            const ipv6_builder bytes = ToHost().payload(protocol, Data(9));

            CheckCarries(protocol, Data(9), bytes);

            const ip_packet packet = *Parse(bytes);

            CHECK_TRUE(packet.source() == PEER);
            CHECK_TRUE(packet.destination() == HOST);
            CHECK_EQUAL(protocol, packet.protocol());
            CHECK_EQUAL(FIXED, packet.header_length());
            CHECK_TRUE(equal_bytes(packet.bytes(), bytes.bytes()));
            CHECK_TRUE(equal_bytes(packet.payload(), Data(9)));
        }
    }

    TEST(Ipv6PacketTests, ExtensionHeadersAreReadInAnyOrderAndAnyNumber)
    {
        CheckCarries(UDP, Data(8), ToHost().options(HOP_BY_HOP).options(DESTINATION_OPTIONS).routing(0, 0).fragment(0, false).options(DESTINATION_OPTIONS).payload(UDP, Data(8)));
        CheckCarries(TCP, Data(20), ToHost().fragment(0, false).routing(4, 0).options(DESTINATION_OPTIONS, Data(0)).payload(TCP, Data(20)));

        ipv6_builder many = ToHost();

        for (uint32_t i = 0; i < 100; i++)
        {
            many.options(DESTINATION_OPTIONS);
        }

        many.payload(ICMPV6, Data(8));
        CheckCarries(ICMPV6, Data(8), many);
        CHECK_EQUAL(FIXED + 800, ip_packet(*Parse(many)).header_length());
    }

    TEST(Ipv6PacketTests, HopByHopOptionsMayOnlyComeFirst)
    {
        CheckCarries(UDP, Data(8), ToHost().options(HOP_BY_HOP).payload(UDP, Data(8)));
        CheckProblem(Problem::NEXT_HEADER, FIXED, ToHost().options(DESTINATION_OPTIONS).options(HOP_BY_HOP).payload(UDP, Data(8)));
        CheckProblem(Problem::NEXT_HEADER, FIXED, ToHost().options(HOP_BY_HOP).options(HOP_BY_HOP).payload(UDP, Data(8)));
    }

    TEST(Ipv6PacketTests, AProtocolWeDoNotHaveIsAProblemWhereItIsNamed)
    {
        constexpr minstd::array<uint8_t, 6> unknown = {ipv4_header::PROTOCOL_ICMP, 41, 50, 51, 135, 253};

        for (const uint8_t protocol : unknown)
        {
            CheckProblem(Problem::NEXT_HEADER, NEXT_HEADER, ToHost().payload(protocol, Data(8)));
            CheckProblem(Problem::NEXT_HEADER, FIXED + 8, ToHost().options(HOP_BY_HOP).routing(0, 0).payload(protocol, Data(8)));
        }
    }

    TEST(Ipv6PacketTests, APacketThatSaysNothingFollowsCarriesNothing)
    {
        CheckRefused(PacketCode::NOTHING_CARRIED, ToHost());
        CheckRefused(PacketCode::NOTHING_CARRIED, ToHost().options(DESTINATION_OPTIONS).append(Data(5)));
    }

    TEST(Ipv6PacketTests, AHeaderCutShortIsTruncated)
    {
        const minstd::array<uint8_t, 10> padding = {1, 8};
        const ipv6_builder packet = ToHost().options(HOP_BY_HOP, byte_view(padding)).routing(0, 0).fragment(0, false).options(DESTINATION_OPTIONS).payload(UDP, Data(8));
        const size_t headers = FIXED + 16 + 8 + 8 + 8;

        for (size_t length = FIXED; length < headers; length++)
        {
            CheckRefused(PacketCode::TRUNCATED, ipv6_builder(packet).cut(length));
        }

        CheckCarries(UDP, byte_view(), ipv6_builder(packet).cut(headers));
    }

    //  An option's first two bits: skip it, drop the packet, report it, or report it unless the packet went to a group.

    TEST(Ipv6PacketTests, AnOptionWeDoNotKnowSaysWhatToDo)
    {
        const ipv6_address group = ipv6_address::all_nodes();

        for (const uint8_t header : {HOP_BY_HOP, DESTINATION_OPTIONS})
        {
            const auto with = [header](const ipv6_address &destination, uint8_t type)
            {
                const minstd::array<uint8_t, 8> options = {0, 1, 1, 0xC2, type, 1, 0xFF, 0};       //  padding, the option, padding

                return ipv6_builder(PEER, destination).options(header, byte_view(options)).payload(UDP, Data(8));
            };
            const size_t option = FIXED + 2 + 4;

            for (const uint8_t low_bits : {0x05, 0x1E, 0x3F})
            {
                CheckCarries(UDP, Data(8), with(HOST, low_bits));
                CheckRefused(PacketCode::REFUSED_BY_OPTION, with(HOST, 0x40 | low_bits));
                CheckProblem(Problem::OPTION, option, with(HOST, 0x80 | low_bits));
                CheckProblem(Problem::OPTION, option, with(HOST, 0xC0 | low_bits));

                CheckCarries(UDP, Data(8), with(group, low_bits));
                CheckRefused(PacketCode::REFUSED_BY_OPTION, with(group, 0x40 | low_bits));
                CheckProblem(Problem::OPTION, option, with(group, 0x80 | low_bits));
                CheckRefused(PacketCode::REFUSED_BY_OPTION, with(group, 0xC0 | low_bits));
            }
        }
    }

    TEST(Ipv6PacketTests, AnOptionMustEndInItsHeader)
    {
        const auto with = [](const minstd::array<uint8_t, 6> &options)
        { return ToHost().options(DESTINATION_OPTIONS, byte_view(options)).payload(UDP, Data(8)); };

        CheckCarries(UDP, Data(8), with({1, 4, 0, 0, 0, 0}));
        CheckRefused(PacketCode::TRUNCATED, with({1, 5, 0, 0, 0, 0}));
        CheckRefused(PacketCode::TRUNCATED, with({0x85, 5, 0, 0, 0, 0}));
        CheckCarries(UDP, Data(8), with({1, 2, 0, 0, 1, 0}));
        CheckRefused(PacketCode::TRUNCATED, with({1, 3, 0, 0, 0, 1}));
    }

    TEST(Ipv6PacketTests, ARoutingHeaderIsSkippedOnceItHasNoSegmentsLeft)
    {
        for (const uint8_t type : {0, 2, 3, 4, 253})
        {
            CheckCarries(UDP, Data(8), ToHost().routing(type, 0).payload(UDP, Data(8)));
            CheckProblem(Problem::HEADER_FIELD, FIXED + 2, ToHost().routing(type, 1).payload(UDP, Data(8)));
            CheckProblem(Problem::HEADER_FIELD, FIXED + 8 + 2, ToHost().options(HOP_BY_HOP).routing(type, 255).payload(UDP, Data(8)));
        }
    }

    TEST(Ipv6FragmentHeaderTests, AFragmentSaysWhereItsDataGoes)
    {
        const ipv6_builder bytes = ToHost().options(HOP_BY_HOP).fragment(1448, true, 0xDEADBEEF).payload(UDP, Data(16));
        const ipv6_packet::parse_result middle = Parse(bytes);

        CHECK_TRUE(middle.has_value());
        CHECK_TRUE(middle->fragment().has_value());
        CHECK_EQUAL(0xDEADBEEFU, middle->fragment()->identification_);
        CHECK_EQUAL(1448, middle->fragment()->offset_);
        CHECK_TRUE(middle->fragment()->more_);
        CHECK_EQUAL(UDP, middle->protocol());
        CHECK_TRUE(equal_bytes(middle->payload(), Data(16)));
        CHECK_EQUAL(FIXED, middle->next_header_offset());

        //  The reserved byte, and the two reserved bits beside "more", are ignored, as RFC 8200 4.5 says.

        ipv6_builder last = ToHost().fragment(8, false).payload(UDP, Data(3));

        last.set(last.last_header() + 1, 0xFF);
        last.set_be16(last.last_header() + 2, 8 | 0x6);

        const ipv6_packet::parse_result parsed = Parse(last);

        CHECK_TRUE(parsed.has_value());
        CHECK_EQUAL(8, parsed->fragment()->offset_);
        CHECK_FALSE(parsed->fragment()->more_);
        CHECK_TRUE(equal_bytes(parsed->payload(), Data(3)));
        CHECK_EQUAL(NEXT_HEADER, parsed->next_header_offset());
    }

    TEST(Ipv6FragmentHeaderTests, AFragmentThatCannotFitTogetherIsAProblem)
    {
        CheckProblem(Problem::HEADER_FIELD, ipv6_header::PAYLOAD_LENGTH_OFFSET, ToHost().fragment(8, true).payload(UDP, Data(9)));
        CheckProblem(Problem::HEADER_FIELD, ipv6_header::PAYLOAD_LENGTH_OFFSET, ToHost().fragment(0, true).payload(UDP, Data(15)));

        //  65,535 bytes after the fixed header is the most: the extension headers before this one, the offset and the
        //      data.

        CHECK_TRUE(Parse(ToHost().fragment(65528, false).payload(UDP, Data(7))).has_value());
        CheckProblem(Problem::HEADER_FIELD, FIXED + 2, ToHost().fragment(65528, false).payload(UDP, Data(8)));
        CHECK_TRUE(Parse(ToHost().options(HOP_BY_HOP).fragment(65520, false).payload(UDP, Data(7))).has_value());
        CheckProblem(Problem::HEADER_FIELD, FIXED + 8 + 2, ToHost().options(HOP_BY_HOP).fragment(65520, false).payload(UDP, Data(8)));
    }

    TEST(Ipv6FragmentHeaderTests, TheFirstFragmentMustHoldEveryHeader)
    {
        struct Carried
        {
            uint8_t protocol_;
            size_t too_little_;
            size_t enough_;
        };

        for (const Carried &carried : {Carried{UDP, 0, 8}, Carried{ICMPV6, 0, 8}, Carried{TCP, 16, 24}})
        {
            CheckProblem(Problem::INCOMPLETE_HEADER_CHAIN, 0, ToHost().fragment(0, true).payload(carried.protocol_, Data(carried.too_little_)));
            CHECK_TRUE(Parse(ToHost().fragment(0, true).payload(carried.protocol_, Data(carried.enough_))).has_value());

            //  A later one holds whatever came next.

            CHECK_TRUE(Parse(ToHost().fragment(8, true).payload(carried.protocol_, Data(carried.too_little_))).has_value());
        }

        ipv6_builder options = ToHost().fragment(0, true).options(DESTINATION_OPTIONS, Data(0)).payload(UDP, Data(8));

        CHECK_TRUE(Parse(options).has_value());
        CheckProblem(Problem::INCOMPLETE_HEADER_CHAIN, 0, ipv6_builder(options).cut(options.length() - 8));
        options.set(options.last_header() + 1, 1);
        CheckProblem(Problem::INCOMPLETE_HEADER_CHAIN, 0, options);
    }

    TEST(Ipv6FragmentHeaderTests, AFragmentOfAFragmentIsRefused)
    {
        CheckRefused(PacketCode::FRAGMENTED_TWICE, ToHost().fragment(0, true).fragment(0, true).payload(UDP, Data(16)));
        CheckRefused(PacketCode::FRAGMENTED_TWICE, ToHost().fragment(0, true).options(DESTINATION_OPTIONS).fragment(0, false).payload(UDP, Data(16)));
        CheckRefused(PacketCode::FRAGMENTED_TWICE, ToHost().fragment(0, false).fragment(0, false).payload(UDP, Data(16)));
        CheckRefused(PacketCode::FRAGMENTED_TWICE, ToHost().fragment(0, false).routing(0, 0).fragment(8, true).payload(UDP, Data(16)));
    }

    TEST(Ipv6UpperLayerTests, IsFoundByTheHeadersLengthsAlone)
    {
        const minstd::array<uint8_t, 6> refused_option = {0xBE, 200, 1, 1, 1, 1};
        const ipv6_builder packet = ToHost().options(HOP_BY_HOP, byte_view(refused_option)).routing(0, 9).options(DESTINATION_OPTIONS, Data(13)).payload(ICMPV6, Data(8));
        const minstd::optional<ipv6_upper_layer> found = ipv6_header::parse(packet.bytes())->upper_layer();

        CHECK_TRUE(found.has_value());
        CHECK_EQUAL(ICMPV6, found->protocol_);
        CHECK_TRUE(equal_bytes(found->bytes_, Data(8)));
        CHECK_FALSE(found->fragmented_);

        const ipv6_builder first = ToHost().fragment(0, true).payload(253, Data(8));
        const minstd::optional<ipv6_upper_layer> in_first = ipv6_header::parse(first.bytes())->upper_layer();

        CHECK_TRUE(in_first.has_value());
        CHECK_EQUAL(253, in_first->protocol_);
        CHECK_TRUE(equal_bytes(in_first->bytes_, Data(8)));
        CHECK_TRUE(in_first->fragmented_);
    }

    TEST(Ipv6UpperLayerTests, IsUnknownInALaterFragmentOrPastTheEnd)
    {
        const ipv6_builder later = ToHost().fragment(8, false).payload(UDP, Data(8));
        const ipv6_builder cut = ToHost().options(DESTINATION_OPTIONS).payload(UDP, byte_view()).cut(FIXED + 7);

        CHECK_FALSE(ipv6_header::parse(later.bytes())->upper_layer().has_value());
        CHECK_FALSE(ipv6_header::parse(cut.bytes())->upper_layer().has_value());
    }
} // namespace
