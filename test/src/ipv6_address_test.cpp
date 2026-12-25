// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <stdint.h>

#include <array>
#include <concepts>

#include "ipv6_address.h"

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(IPv6AddressTests)
    {};

    TEST_GROUP(IPv6AddressTextTests)
    {};
#pragma GCC diagnostic pop

    const ipv6_address HOST(0x2001, 0xDB8, 0, 0, 0x211, 0x22FF, 0xFE33, 0x4455);

    //  An address comes from its groups, its bytes or its text, never from a number or text by accident.

    static_assert(!minstd::convertible_to<minstd::string_view, ipv6_address> && !minstd::constructible_from<ipv6_address, int>);
    static_assert(!minstd::convertible_to<byte_view, ipv6_address>);

    //  Constants are made when the program is compiled.

    static_assert(ipv6_address().is_unspecified() && ipv6_address::loopback().is_loopback());
    static_assert(ipv6_address::all_nodes() != ipv6_address::all_routers());

    //  Reading past the end gives 0, and reads nothing: the compiler would refuse to.

    static_assert((ipv6_address::loopback()[ipv6_address::LENGTH] == 0) && (ipv6_address::loopback().group(ipv6_address::GROUPS) == 0));

    struct classes
    {
        bool link_local_ = false;
        bool unique_local_ = false;
        bool multicast_ = false;
        bool mapped_ = false;
        bool assignable_ = false;
    };

    struct text_and_address
    {
        minstd::string_view text_;
        ipv6_address address_;
    };

    void CheckClasses(minstd::string_view text, const classes &expected)
    {
        const ipv6_address::parse_result address = ipv6_address::from_string(text);

        CHECK_TRUE_TEXT(address.has_value(), text.data());
        CHECK_EQUAL_TEXT(expected.link_local_, address->is_link_local(), text.data());
        CHECK_EQUAL_TEXT(expected.unique_local_, address->is_unique_local(), text.data());
        CHECK_EQUAL_TEXT(expected.multicast_, address->is_multicast(), text.data());
        CHECK_EQUAL_TEXT(expected.mapped_, address->is_ipv4_mapped(), text.data());
        CHECK_EQUAL_TEXT(expected.assignable_, address->is_assignable_host(), text.data());
    }

    TEST(IPv6AddressTests, DefaultIsUnspecified)
    {
        const ipv6_address address;

        for (size_t i = 0; i < ipv6_address::LENGTH; i++)
        {
            CHECK_EQUAL(0, address[i]);
        }

        CHECK_TRUE(address.is_unspecified());
        CHECK_FALSE(address.is_loopback());
        CHECK_FALSE(HOST.is_unspecified());
    }

    TEST(IPv6AddressTests, GroupsAndBytesAreInWireOrder)
    {
        const minstd::array<uint8_t, ipv6_address::LENGTH> wire = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55};
        const minstd::array<uint16_t, ipv6_address::GROUPS> groups = {0x2001, 0xDB8, 0, 0, 0x211, 0x22FF, 0xFE33, 0x4455};

        CHECK_TRUE(equal_bytes(HOST.bytes(), byte_view(wire)));
        CHECK_TRUE(ipv6_address(byte_view(wire)) == HOST);

        for (size_t i = 0; i < ipv6_address::LENGTH; i++)
        {
            CHECK_EQUAL(wire[i], HOST[i]);
        }

        for (size_t i = 0; i < ipv6_address::GROUPS; i++)
        {
            CHECK_EQUAL(groups[i], HOST.group(i));
        }

        CHECK_EQUAL(0, HOST[ipv6_address::LENGTH]);
        CHECK_EQUAL(0, HOST.group(ipv6_address::GROUPS));
    }

    TEST(IPv6AddressTests, BytesAreCutOrFilledToTheLength)
    {
        const minstd::array<uint8_t, 18> longer = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0xAA, 0xBB};

        CHECK_TRUE(ipv6_address(byte_view(longer)) == ipv6_address(0xFE80, 0, 0, 0, 0, 0, 0, 7));
        CHECK_TRUE(ipv6_address(byte_view(longer).first(2)) == ipv6_address(0xFE80, 0, 0, 0, 0, 0, 0, 0));
        CHECK_TRUE(ipv6_address(byte_view()) == ipv6_address());
    }

    TEST(IPv6AddressTests, EveryBitCountsInAComparison)
    {
        CHECK_TRUE(HOST == HOST);

        for (size_t bit = 0; bit < ipv6_address::BITS; bit++)
        {
            minstd::array<uint8_t, ipv6_address::LENGTH> changed{};

            for (size_t i = 0; i < ipv6_address::LENGTH; i++)
            {
                changed[i] = HOST[i];
            }

            changed[bit / 8] ^= static_cast<uint8_t>(0x80 >> (bit % 8));

            CHECK_FALSE(ipv6_address(byte_view(changed)) == HOST);
            CHECK_TRUE(HOST != ipv6_address(byte_view(changed)));
        }
    }

    TEST(IPv6AddressTests, ClassesEndWhereTheirPrefixesDo)
    {
        CheckClasses("::", {});
        CheckClasses("::1", {});
        CheckClasses("::192.0.2.1", {});                                          //  IPv4-compatible
        CheckClasses("::1:0:0", {.assignable_ = true});                           //  just past ::/96
        CheckClasses("::ffff:192.0.2.1", {.mapped_ = true});
        CheckClasses("::fffe:192.0.2.1", {.assignable_ = true});
        CheckClasses("::1:ffff:192.0.2.1", {.assignable_ = true});
        CheckClasses("2001:db8::1", {.assignable_ = true});
        CheckClasses("fbff::1", {.assignable_ = true});
        CheckClasses("fc00::1", {.unique_local_ = true, .assignable_ = true});
        CheckClasses("fdff::1", {.unique_local_ = true, .assignable_ = true});
        CheckClasses("fe00::1", {.assignable_ = true});
        CheckClasses("fe7f::1", {.assignable_ = true});
        CheckClasses("fe80::1", {.link_local_ = true, .assignable_ = true});
        CheckClasses("febf::1", {.link_local_ = true, .assignable_ = true});
        CheckClasses("fec0::1", {.assignable_ = true});
        CheckClasses("feff::1", {.assignable_ = true});
        CheckClasses("ff00::", {.multicast_ = true});
        CheckClasses("ff02::1", {.multicast_ = true});
    }

    TEST(IPv6AddressTests, PrefixCoversItsBitsAndNoMore)
    {
        const ipv6_address all(0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF);

        for (uint32_t length = 0; length <= ipv6_address::BITS; length++)
        {
            const ipv6_address network = all.network(length);

            for (uint32_t bit = 0; bit < ipv6_address::BITS; bit++)
            {
                CHECK_EQUAL(bit < length, (network[bit / 8] & (0x80 >> (bit % 8))) != 0);
            }

            CHECK_TRUE(all.in_prefix(network, length));
            CHECK_EQUAL(length == ipv6_address::BITS, all.in_prefix(network, length + 1));
        }

        CHECK_TRUE(HOST.in_prefix(ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1), 64));
        CHECK_FALSE(HOST.in_prefix(ipv6_address(0x2001, 0xDB8, 0, 1, 0, 0, 0, 1), 64));
        CHECK_TRUE(HOST.in_prefix(ipv6_address(0x2001, 0xDB8, 0, 1, 0, 0, 0, 1), 63));
    }

    TEST(IPv6AddressTests, SolicitedNodeTakesTheLastThreeBytes)
    {
        //  RFC 4291 2.7.1's example.

        const ipv6_address address(0x4037, 0, 0, 0, 1, 0x800, 0x200E, 0x8C6C);

        CHECK_TRUE(address.solicited_node() == ipv6_address(0xFF02, 0, 0, 0, 0, 1, 0xFF0E, 0x8C6C));
        CHECK_TRUE(HOST.solicited_node() == ipv6_address(0xFF02, 0, 0, 0, 0, 1, 0xFF33, 0x4455));
        CHECK_TRUE(HOST.solicited_node().is_multicast());
    }

    TEST(IPv6AddressTests, MulticastHardwareTakesTheLastFourBytes)
    {
        CHECK_TRUE(ipv6_address::all_nodes().multicast_hardware() == mac_address(0x33, 0x33, 0, 0, 0, 1));
        CHECK_TRUE(ipv6_address::all_routers().multicast_hardware() == mac_address(0x33, 0x33, 0, 0, 0, 2));
        CHECK_TRUE(HOST.solicited_node().multicast_hardware() == mac_address(0x33, 0x33, 0xFF, 0x33, 0x44, 0x55));
    }

    TEST(IPv6AddressTextTests, PrintsTheOneFormOfRfc5952)
    {
        const text_and_address cases[] = {
            {"::", ipv6_address()},
            {"::1", ipv6_address::loopback()},
            {"1::", ipv6_address(1, 0, 0, 0, 0, 0, 0, 0)},
            {"2001:db8::1", ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1)},
            {"2001:db8::2:1", ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 2, 1)},
            {"2001:db8:0:1:1:1:1:1", ipv6_address(0x2001, 0xDB8, 0, 1, 1, 1, 1, 1)},        //  not one zero group
            {"0:1:1:1:1:1:1:0", ipv6_address(0, 1, 1, 1, 1, 1, 1, 0)},
            {"2001:0:0:1::1", ipv6_address(0x2001, 0, 0, 1, 0, 0, 0, 1)},                   //  the longest run
            {"2001:db8::1:0:0:1", ipv6_address(0x2001, 0xDB8, 0, 0, 1, 0, 0, 1)},           //  the first of two as long
            {"::1:0:0:1:0:0", ipv6_address(0, 0, 1, 0, 0, 1, 0, 0)},
            {"1:0:0:2::", ipv6_address(1, 0, 0, 2, 0, 0, 0, 0)},
            {"::ffff:192.0.2.1", ipv6_address(0, 0, 0, 0, 0, 0xFFFF, 0xC000, 0x0201)},
            {"::c000:201", ipv6_address(0, 0, 0, 0, 0, 0, 0xC000, 0x0201)},                 //  only a mapped one is dotted
            {"1:20:300:4000:a:b0:c00:d000", ipv6_address(1, 0x20, 0x300, 0x4000, 0xA, 0xB0, 0xC00, 0xD000)},
            {"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ipv6_address(0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF)}};

        for (const text_and_address &expected : cases)
        {
            STRCMP_EQUAL(expected.text_.data(), expected.address_.to_string().c_str());
        }
    }

    TEST(IPv6AddressTextTests, ReadsEveryFormOfRfc4291)
    {
        const text_and_address cases[] = {
            {"ABCD:EF01:2345:6789:abcd:ef01:2345:6789", ipv6_address(0xABCD, 0xEF01, 0x2345, 0x6789, 0xABCD, 0xEF01, 0x2345, 0x6789)},
            {"2001:DB8:0:0:8:800:200C:417A", ipv6_address(0x2001, 0xDB8, 0, 0, 8, 0x800, 0x200C, 0x417A)},
            {"2001:0db8::0008:0800:200c:417a", ipv6_address(0x2001, 0xDB8, 0, 0, 8, 0x800, 0x200C, 0x417A)},
            {"FF01::101", ipv6_address(0xFF01, 0, 0, 0, 0, 0, 0, 0x101)},
            {"0:0:0:0:0:0:0:0", ipv6_address()},
            {"::2:3:4:5:6:7:8", ipv6_address(0, 2, 3, 4, 5, 6, 7, 8)},                      //  "::" for a single group
            {"1:2:3::5:6:7:8", ipv6_address(1, 2, 3, 0, 5, 6, 7, 8)},
            {"1:2:3:4:5:6:7::", ipv6_address(1, 2, 3, 4, 5, 6, 7, 0)},
            {"0:0:0:0:0:0:13.1.68.3", ipv6_address(0, 0, 0, 0, 0, 0, 0x0D01, 0x4403)},
            {"::13.1.68.3", ipv6_address(0, 0, 0, 0, 0, 0, 0x0D01, 0x4403)},
            {"::FFFF:129.144.52.38", ipv6_address(0, 0, 0, 0, 0, 0xFFFF, 0x8190, 0x3426)},
            {"64:ff9b::192.0.2.33", ipv6_address(0x64, 0xFF9B, 0, 0, 0, 0, 0xC000, 0x0221)},
            {"1:2:3:4:5::1.2.3.4", ipv6_address(1, 2, 3, 4, 5, 0, 0x0102, 0x0304)}};

        for (const text_and_address &expected : cases)
        {
            const ipv6_address::parse_result parsed = ipv6_address::from_string(expected.text_);

            CHECK_TRUE_TEXT(parsed.has_value(), expected.text_.data());
            CHECK_TRUE_TEXT(*parsed == expected.address_, expected.text_.data());
        }
    }

    TEST(IPv6AddressTextTests, RefusesWhatIsNotAnAddress)
    {
        const minstd::string_view cases[] = {
            "", ":", ":::", "1", "1:", ":1", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:", "1:2:3:4:5:6:7:8:", "1:2:3:4:5:6:7:8:9", ":1:2:3:4:5:6:7:8",
            "1::2::3", "::1::", "1:::2", "1:2:3:4::5:6:7:8", "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::",
            "12345::", "::00001", "g::1", "::1g", " ::1", "::1 ", "[::1]", "fe80::1%eth0", "::1/64",
            "1.2.3.4", "::1.2.3", "::1.2.3.4.5", "::1.2.3.256", "::1.2.3.04", "::1.2.3.4:5", "1.2.3.4::", "1:2:3:4:5:6:7:1.2.3.4",
            "1:2:3:4:5:1.2.3.4", "1:2:3:4:5:6::1.2.3.4", "::1.2.3.4a"};

        for (const minstd::string_view &text : cases)
        {
            CHECK_FALSE_TEXT(ipv6_address::from_string(text).has_value(), text.data());
        }

        const char *nothing = nullptr;
        const minstd::array<char, 4> with_nul = {':', ':', '1', '\0'};

        CHECK_FALSE(ipv6_address::from_string(minstd::string_view(nothing)).has_value());
        CHECK_FALSE(ipv6_address::from_string(minstd::string_view(with_nul.data(), with_nul.size())).has_value());
    }

    TEST(IPv6AddressTextTests, StopsAtTheEndOfAnUnterminatedArray)
    {
        const minstd::array<char, 5> text = {':', ':', '1', '2', '3'};

        for (size_t length = 2; length <= text.size(); length++)
        {
            const uint16_t expected[] = {0, 0x1, 0x12, 0x123};
            const ipv6_address::parse_result parsed = ipv6_address::from_string(minstd::string_view(text.data(), length));

            CHECK_TRUE(parsed.has_value());
            CHECK_EQUAL(expected[length - 2], parsed->group(7));
        }
    }

    TEST(IPv6AddressTextTests, WhatIsPrintedReadsBackTheSame)
    {
        //  Every pattern of zero groups, so "::" goes everywhere it can.

        for (uint32_t pattern = 0; pattern < 256; pattern++)
        {
            minstd::array<uint8_t, ipv6_address::LENGTH> bytes{};

            for (size_t i = 0; i < ipv6_address::GROUPS; i++)
            {
                bytes[2 * i + 1] = ((pattern >> i) & 1) ? static_cast<uint8_t>(0xA0 + i) : 0;
            }

            const ipv6_address address{byte_view(bytes)};
            const ipv6_address::parse_result parsed = ipv6_address::from_string(address.to_string());

            CHECK_TRUE(parsed.has_value());
            CHECK_TRUE(*parsed == address);
        }

        const ipv6_address mapped(0, 0, 0, 0, 0, 0xFFFF, 0xFFFF, 0xFFFF);

        CHECK_TRUE(*ipv6_address::from_string(mapped.to_string()) == mapped);
    }

    TEST(IPv6AddressTextTests, PrefixesHaveALengthOfUpTo128)
    {
        const ipv6_address::prefix_parse_result parsed = ipv6_address::from_prefix_string("2001:db8::211:22ff:fe33:4455/64");

        CHECK_TRUE(parsed.has_value());
        CHECK_TRUE(parsed->ip_address_ == HOST);
        CHECK_EQUAL(64, parsed->length_);

        CHECK_EQUAL(0, ipv6_address::from_prefix_string("::/0")->length_);
        CHECK_EQUAL(128, ipv6_address::from_prefix_string("::1/128")->length_);
        CHECK_EQUAL(96, ipv6_address::from_prefix_string("::ffff:0.0.0.0/96")->length_);

        for (const minstd::string_view &text : {minstd::string_view("::1"), minstd::string_view("::1/"), minstd::string_view("::1/129"), minstd::string_view("::1/064"),
                                                minstd::string_view("::1/64 "), minstd::string_view("::1//64"), minstd::string_view("::1/-1"), minstd::string_view("/64"),
                                                minstd::string_view("1:2/64")})
        {
            CHECK_FALSE_TEXT(ipv6_address::from_prefix_string(text).has_value(), text.data());
        }
    }
} // namespace
