// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include <concepts>
#include <type_traits>

#include "ip_address.h"
#include "port_number.h"

namespace
{
    using namespace minimaltcpip;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(IPAddressTests)
    {};
#pragma GCC diagnostic pop

    const ipv4_address SERVER(10, 0, 2, 2);
    const ipv6_address SERVER6(0x2001, 0xDB8, 0, 0, 0, 0, 0, 2);
    const ipv6_address MAPPED_SERVER(0, 0, 0, 0, 0, 0xFFFF, 0x0A00, 0x0202);

    //  Each family becomes an ip_address by itself; getting one back, which can fail, takes a call.

    static_assert(minstd::convertible_to<ipv4_address, ip_address> && minstd::convertible_to<ipv6_address, ip_address>);
    static_assert(!minstd::constructible_from<ipv4_address, ip_address> && !minstd::constructible_from<ipv6_address, ip_address>);
    static_assert(!minstd::convertible_to<uint32_t, ip_address> && !minstd::convertible_to<minstd::string_view, ip_address>);
    static_assert(!minstd::convertible_to<ipv4_address, ipv6_address> && !minstd::convertible_to<ipv6_address, ipv4_address>);

    //  Lock-free queues and caches copy it.

    static_assert(minstd::is_trivially_copyable_v<ip_address> && minstd::is_trivially_destructible_v<ip_address>);

    static_assert(ip_address(ipv6_address::loopback()).is_ipv6() && ip_address().is_ipv4());

    TEST(IPAddressTests, DefaultIsUnspecifiedIpv4)
    {
        const ip_address address;

        CHECK_TRUE(address.is_ipv4());
        CHECK_TRUE(address.is_unspecified());
        CHECK_TRUE(address == ipv4_address());
        CHECK_FALSE(address == ipv6_address());
    }

    TEST(IPAddressTests, GivesBackOnlyTheFamilyItHolds)
    {
        const ip_address ipv4 = SERVER;
        const ip_address ipv6 = SERVER6;

        CHECK_TRUE(ipv4.is_ipv4() && !ipv4.is_ipv6() && (ipv4.family() == ip_family::IPV4));
        CHECK_TRUE(ipv4.as_ipv4().has_value() && (*ipv4.as_ipv4() == SERVER));
        CHECK_FALSE(ipv4.as_ipv6().has_value());

        CHECK_TRUE(ipv6.is_ipv6() && !ipv6.is_ipv4() && (ipv6.family() == ip_family::IPV6));
        CHECK_TRUE(ipv6.as_ipv6().has_value() && (*ipv6.as_ipv6() == SERVER6));
        CHECK_FALSE(ipv6.as_ipv4().has_value());
    }

    TEST(IPAddressTests, EqualOnlyToTheSameAddressOfTheSameFamily)
    {
        const ip_address ipv4 = SERVER;
        const ip_address ipv6 = SERVER6;

        CHECK_TRUE((ipv4 == SERVER) && (SERVER == ipv4));
        CHECK_TRUE((ipv6 == SERVER6) && (SERVER6 == ipv6));
        CHECK_TRUE(ipv4 != ipv4_address(10, 0, 2, 3));
        CHECK_TRUE(ipv6 != ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 0, 3));
        CHECK_TRUE((ipv4 != ipv6) && (ipv6 != ipv4));

        CHECK_FALSE(ipv4 == MAPPED_SERVER);

        //  The same first four bytes: 10.0.2.2 and a00:202::.

        CHECK_FALSE(ipv4 == ipv6_address(0x0A00, 0x0202, 0, 0, 0, 0, 0, 0));
    }

    TEST(IPAddressTests, AssignmentChangesTheFamily)
    {
        ip_address address = SERVER6;

        address = SERVER;
        CHECK_TRUE(address == SERVER);

        address = SERVER6;
        CHECK_TRUE(address == SERVER6);

        const ip_address copy(address);

        CHECK_TRUE(copy == SERVER6);
    }

    TEST(IPAddressTests, ClassesAreItsFamilys)
    {
        CHECK_TRUE(ip_address(ipv6_address()).is_unspecified());
        CHECK_FALSE(ip_address(SERVER).is_unspecified() || ip_address(SERVER6).is_unspecified());
        CHECK_FALSE(ip_address(ipv6_address::loopback()).is_unspecified());

        CHECK_TRUE(ip_address(ipv4_address(224, 0, 0, 1)).is_multicast() && ip_address(ipv6_address::all_nodes()).is_multicast());
        CHECK_FALSE(ip_address(SERVER).is_multicast() || ip_address(SERVER6).is_multicast());

        CHECK_TRUE(ip_address(SERVER).is_assignable_host() && ip_address(SERVER6).is_assignable_host());
        CHECK_TRUE(ip_address(ipv6_address(0xFE80, 0, 0, 0, 0, 0, 0, 1)).is_assignable_host());
        CHECK_FALSE(ip_address(ipv4_address::loopback()).is_assignable_host() || ip_address(ipv6_address::loopback()).is_assignable_host());
        CHECK_FALSE(ip_address(MAPPED_SERVER).is_assignable_host());
    }

    TEST(IPAddressTests, TextIsItsFamilys)
    {
        STRCMP_EQUAL("10.0.2.2", ip_address(SERVER).to_string().c_str());
        STRCMP_EQUAL("2001:db8::2", ip_address(SERVER6).to_string().c_str());

        CHECK_TRUE(*ip_address::from_string("10.0.2.2") == SERVER);
        CHECK_TRUE(*ip_address::from_string("2001:db8::2") == SERVER6);

        //  Mapped text stays IPv6.

        CHECK_TRUE(*ip_address::from_string("::ffff:10.0.2.2") == MAPPED_SERVER);

        for (const minstd::string_view &text : {minstd::string_view(""), minstd::string_view("10.0.2"), minstd::string_view("10.0.2.2:80"), minstd::string_view("2001:db8"),
                                                minstd::string_view("example.com"), minstd::string_view("fe80::1%eth0")})
        {
            CHECK_FALSE_TEXT(ip_address::from_string(text).has_value(), text.data());
        }
    }

    //  As an endpoint will hold one: today's initializers still compile, and take either family.

    struct endpoint
    {
        ip_address ip_address_;
        udp_port port_;

        bool operator==(const endpoint &) const noexcept = default;
    };

    TEST(IPAddressTests, AnEndpointTakesEitherFamily)
    {
        const endpoint ipv4 = {.ip_address_ = SERVER, .port_ = udp_port(7)};
        const endpoint ipv6 = {.ip_address_ = SERVER6, .port_ = udp_port(7)};

        CHECK_TRUE(ipv4 == (endpoint{.ip_address_ = ipv4_address(10, 0, 2, 2), .port_ = udp_port(7)}));
        CHECK_FALSE(ipv4 == ipv6);
    }
} // namespace
