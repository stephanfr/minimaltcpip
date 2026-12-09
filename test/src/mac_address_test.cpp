// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "mac_address.h"

#include <array>

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(MACAddressTests){};
#pragma GCC diagnostic pop

    TEST(MACAddressTests, DefaultConstructorIsAllZeroes)
    {
        mac_address addr;

        for (size_t i = 0; i < mac_address::LENGTH; i++)
        {
            CHECK_EQUAL(0, addr[i]);
        }
    }

    TEST(MACAddressTests, ByteArrayConstructor)
    {
        const minstd::array<uint8_t, 6> bytes = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB};
        mac_address addr(bytes);

        for (size_t i = 0; i < mac_address::LENGTH; i++)
        {
            CHECK_EQUAL(bytes[i], addr[i]);
        }
    }

    TEST(MACAddressTests, SixByteConstructor)
    {
        mac_address addr(0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C);

        CHECK_EQUAL(0x02, addr[0]);
        CHECK_EQUAL(0x04, addr[1]);
        CHECK_EQUAL(0x06, addr[2]);
        CHECK_EQUAL(0x08, addr[3]);
        CHECK_EQUAL(0x0A, addr[4]);
        CHECK_EQUAL(0x0C, addr[5]);
    }

    TEST(MACAddressTests, CopyConstructor)
    {
        mac_address original(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF);
        mac_address copy(original);

        CHECK_TRUE(original == copy);
    }

    TEST(MACAddressTests, EqualityOperator)
    {
        mac_address a(0x01, 0x02, 0x03, 0x04, 0x05, 0x06);
        mac_address b(0x01, 0x02, 0x03, 0x04, 0x05, 0x06);
        mac_address c(0xFF, 0x02, 0x03, 0x04, 0x05, 0x06);

        CHECK_TRUE(a == b);
        CHECK_FALSE(a == c);
    }

    TEST(MACAddressTests, InequalityOperator)
    {
        mac_address a(0x01, 0x02, 0x03, 0x04, 0x05, 0x06);
        mac_address b(0x01, 0x02, 0x03, 0x04, 0x05, 0x07);

        CHECK_TRUE(a != b);
    }

    TEST(MACAddressTests, NullAddressIsAllZeroes)
    {
        for (size_t i = 0; i < mac_address::LENGTH; i++)
        {
            CHECK_EQUAL(0, mac_address::NULL_ADDRESS[i]);
        }
    }

    TEST(MACAddressTests, ToStringFormatsCorrectly)
    {
        mac_address addr(0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23);

        STRCMP_EQUAL("de:ad:be:ef:01:23", addr.to_string().c_str());
        CHECK_EQUAL(mac_address::STRING_LENGTH, addr.to_string().length());
    }

    TEST(MACAddressTests, ToStringLeadingZeroPaddedOctets)
    {
        mac_address addr(0x00, 0x0F, 0x01, 0x00, 0x00, 0x00);

        STRCMP_EQUAL("00:0f:01:00:00:00", addr.to_string().c_str());
    }

    TEST(MACAddressTests, FromStringRoundTrip)
    {
        mac_address original(0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC);
        const mac_address::parse_result parsed = mac_address::from_string(original.to_string());
        CHECK_TRUE(parsed.has_value());
        CHECK_TRUE(original == *parsed);
    }

    TEST(MACAddressTests, FromStringLowercase)
    {
        const mac_address::parse_result parsed = mac_address::from_string("aa:bb:cc:dd:ee:ff");
        CHECK_TRUE(parsed.has_value());
        const mac_address addr = *parsed;

        CHECK_EQUAL(0xAA, addr[0]);
        CHECK_EQUAL(0xBB, addr[1]);
        CHECK_EQUAL(0xCC, addr[2]);
        CHECK_EQUAL(0xDD, addr[3]);
        CHECK_EQUAL(0xEE, addr[4]);
        CHECK_EQUAL(0xFF, addr[5]);
    }

    TEST(MACAddressTests, FromStringUppercase)
    {
        const mac_address::parse_result parsed = mac_address::from_string("AA:BB:CC:DD:EE:FF");
        CHECK_TRUE(parsed.has_value());
        const mac_address addr = *parsed;

        CHECK_EQUAL(0xAA, addr[0]);
        CHECK_EQUAL(0xBB, addr[1]);
        CHECK_EQUAL(0xCC, addr[2]);
        CHECK_EQUAL(0xDD, addr[3]);
        CHECK_EQUAL(0xEE, addr[4]);
        CHECK_EQUAL(0xFF, addr[5]);
    }

    TEST(MACAddressTests, FromStringEmptyOrNullCStringReturnsFalse)
    {
        const char *nothing = nullptr;

        CHECK_FALSE(mac_address::from_string("").has_value());
        CHECK_FALSE(mac_address::from_string(minstd::string_view(nothing)).has_value());
    }

    TEST(MACAddressTests, FromStringStopsAtTheEndOfAnUnterminatedArray)
    {
        const minstd::array<char, mac_address::STRING_LENGTH> unterminated = {'0', '1', ':', '0', '2', ':', '0', '3', ':', '0', '4', ':', '0', '5', ':', '0', '6'};
        const minstd::array<char, mac_address::STRING_LENGTH - 1> cut_short = {'0', '1', ':', '0', '2', ':', '0', '3', ':', '0', '4', ':', '0', '5', ':', '0'};

        CHECK_TRUE(mac_address::from_string(minstd::string_view(unterminated.data(), unterminated.size())).has_value());
        CHECK_FALSE(mac_address::from_string(minstd::string_view(cut_short.data(), cut_short.size())).has_value());
    }

    TEST(MACAddressTests, FromStringMissingColonReturnsFalse)
    {
        CHECK_FALSE(mac_address::from_string("01-02-03-04-05-06").has_value());
    }

    TEST(MACAddressTests, FromStringTooShortReturnsFalse)
    {
        CHECK_FALSE(mac_address::from_string("01:02:03:04:05").has_value());
    }

    TEST(MACAddressTests, FromStringTrailingDataReturnsFalse)
    {
        CHECK_FALSE(mac_address::from_string("01:02:03:04:05:06:07").has_value());
    }

    TEST(MACAddressTests, FromStringInvalidHexReturnsFalse)
    {
        CHECK_FALSE(mac_address::from_string("GG:02:03:04:05:06").has_value());
    }

    TEST(MACAddressTests, FromStringFailureReportsFailure)
    {
        const mac_address::parse_result parsed = mac_address::from_string("ZZ:02:03:04:05:06");

        CHECK_FALSE(parsed.has_value());
        CHECK_EQUAL(static_cast<int>(minstd::simple_success_or_failure::FAILURE), static_cast<int>(parsed.result_code()));
    }
}
