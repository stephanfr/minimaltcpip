// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "path_mtu_cache.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    const ipv4_address REMOTE(198, 51, 100, 7);
    const ipv4_address OTHER_REMOTE(198, 51, 100, 8);
    const ip_address IPV6_REMOTE = *ip_address::from_string("2001:db8::7");

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(PathMtuCacheTests)
    {
        path_mtu_cache cache;

        //  0 for none.

        uint32_t Held(uint32_t link, const ip_address &destination) const
        {
            const path_mtu_cache::mtu_result held = cache.mtu_for(link, destination);

            return held ? *held : 0;
        }

        //  What one report teaches a cache that knew nothing.

        uint32_t LearnedFrom(const path_mtu_cache::report &reported)
        {
            path_mtu_cache fresh;

            fresh.learn(0, REMOTE, reported, At(0));

            const path_mtu_cache::mtu_result learned = fresh.mtu_for(0, REMOTE);

            return learned ? *learned : 0;
        }
    };
#pragma GCC diagnostic pop

    TEST(PathMtuCacheTests, EntriesAreKeptPerLinkAndDestination)
    {
        CHECK_FALSE(cache.mtu_for(0, REMOTE).has_value());
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());

        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(10));
        cache.learn(1, REMOTE, {.next_hop_mtu_ = 1300, .refused_length_ = 1500}, At(20));

        CHECK_EQUAL(1400U, Held(0, REMOTE));
        CHECK_EQUAL(1300U, Held(1, REMOTE));
        CHECK_FALSE(cache.mtu_for(0, OTHER_REMOTE).has_value());
        CHECK_FALSE(cache.mtu_for(2, REMOTE).has_value());
        CHECK_EQUAL(At(10) + path_mtu_cache::LIFETIME, cache.next_deadline());
    }

    TEST(PathMtuCacheTests, APathOfOneFamilyIsNotOneOfTheOther)
    {
        const ip_address mapped = *ip_address::from_string("::ffff:198.51.100.7");

        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(10));
        cache.learn(0, IPV6_REMOTE, {.next_hop_mtu_ = 1300, .refused_length_ = 1500}, At(10));

        CHECK_EQUAL(1400U, Held(0, REMOTE));
        CHECK_EQUAL(1300U, Held(0, IPV6_REMOTE));
        CHECK_FALSE(cache.mtu_for(0, mapped).has_value());
        CHECK_FALSE(cache.mtu_for(0, *ip_address::from_string("2001:db8::8")).has_value());
    }

    TEST(PathMtuCacheTests, AnEntryOnlyGoesDownAndOnlyThatRestartsItsLifetime)
    {
        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(10));
        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1450, .refused_length_ = 1500}, At(500));

        CHECK_EQUAL(1400U, Held(0, REMOTE));
        CHECK_EQUAL(At(10) + path_mtu_cache::LIFETIME, cache.next_deadline());

        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(600));
        CHECK_EQUAL(At(10) + path_mtu_cache::LIFETIME, cache.next_deadline());

        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1300, .refused_length_ = 1400}, At(900));

        CHECK_EQUAL(1300U, Held(0, REMOTE));
        CHECK_EQUAL(At(900) + path_mtu_cache::LIFETIME, cache.next_deadline());
    }

    TEST(PathMtuCacheTests, ARouterThatGivesNoMtuGetsThePlateauBelowTheDatagram)
    {
        //  RFC 1191 7's table.

        CHECK_EQUAL(1492U, LearnedFrom({.next_hop_mtu_ = 0, .refused_length_ = 1500}));
        CHECK_EQUAL(1006U, LearnedFrom({.next_hop_mtu_ = 0, .refused_length_ = 1492}));
        CHECK_EQUAL(1006U, LearnedFrom({.next_hop_mtu_ = 0, .refused_length_ = 1007}));
        CHECK_EQUAL(path_mtu_cache::MIN_MTU, LearnedFrom({.next_hop_mtu_ = 0, .refused_length_ = 1006}));
        CHECK_EQUAL(32000U, LearnedFrom({.next_hop_mtu_ = 0, .refused_length_ = 65535}));

        //  An MTU no smaller than the datagram it refused can't be right either.

        CHECK_EQUAL(1492U, LearnedFrom({.next_hop_mtu_ = 1500, .refused_length_ = 1500}));
        CHECK_EQUAL(1492U, LearnedFrom({.next_hop_mtu_ = 9000, .refused_length_ = 1500}));
        CHECK_EQUAL(1499U, LearnedFrom({.next_hop_mtu_ = 1499, .refused_length_ = 1500}));
    }

    TEST(PathMtuCacheTests, NeverBelowTheSmallestMtu)
    {
        CHECK_EQUAL(552U, LearnedFrom({.next_hop_mtu_ = 68, .refused_length_ = 1500}));
        CHECK_EQUAL(path_mtu_cache::MIN_MTU, LearnedFrom({.next_hop_mtu_ = 20, .refused_length_ = 1500}));
        CHECK_EQUAL(path_mtu_cache::MIN_MTU, LearnedFrom({.next_hop_mtu_ = path_mtu_cache::MIN_MTU - 1, .refused_length_ = 1500}));
        CHECK_EQUAL(path_mtu_cache::MIN_MTU, LearnedFrom({.next_hop_mtu_ = 0, .refused_length_ = 68}));
        CHECK_EQUAL(path_mtu_cache::MIN_MTU, LearnedFrom({.next_hop_mtu_ = 0, .refused_length_ = 0}));
        CHECK_EQUAL(path_mtu_cache::MIN_MTU + 1, LearnedFrom({.next_hop_mtu_ = path_mtu_cache::MIN_MTU + 1, .refused_length_ = 1500}));
    }

    TEST(PathMtuCacheTests, AnEntryExpiresAtTheEndOfItsLifetime)
    {
        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1400, .refused_length_ = 1500}, At(10));

        cache.poll(At(10) + path_mtu_cache::LIFETIME - 1ms);
        CHECK_TRUE(cache.mtu_for(0, REMOTE).has_value());

        cache.poll(At(10) + path_mtu_cache::LIFETIME);
        CHECK_FALSE(cache.mtu_for(0, REMOTE).has_value());
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());

        //  And can be learned again, higher.

        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1450, .refused_length_ = 1500}, At(10) + path_mtu_cache::LIFETIME);
        CHECK_EQUAL(1450U, Held(0, REMOTE));
    }

    TEST(PathMtuCacheTests, AFullCacheGivesUpTheEntryThatExpiresFirst)
    {
        for (uint32_t i = 0; i < path_mtu_cache::ENTRIES; i++)
        {
            cache.learn(0, ipv4_address(198, 51, 100, static_cast<uint8_t>(i + 1)), {.next_hop_mtu_ = 1000, .refused_length_ = 1500}, At(100 - i));
        }

        const ipv4_address oldest(198, 51, 100, path_mtu_cache::ENTRIES);

        cache.learn(0, ipv4_address(203, 0, 113, 1), {.next_hop_mtu_ = 1000, .refused_length_ = 1500}, At(200));

        CHECK_FALSE(cache.mtu_for(0, oldest).has_value());
        CHECK_TRUE(cache.mtu_for(0, ipv4_address(203, 0, 113, 1)).has_value());

        for (uint32_t i = 0; i + 1 < path_mtu_cache::ENTRIES; i++)
        {
            CHECK_TRUE(cache.mtu_for(0, ipv4_address(198, 51, 100, static_cast<uint8_t>(i + 1))).has_value());
        }
    }

    TEST(PathMtuCacheTests, AnIpv6PathTakesOnlyWhatItsRouterCanHaveMeant)
    {
        //  Too little for any link, none at all, and what the router could have forwarded.

        for (const uint32_t mtu : {0U, 68U, 1279U, 1500U, 9000U})
        {
            cache.learn(0, IPV6_REMOTE, {.next_hop_mtu_ = mtu, .refused_length_ = 1500}, At(0));
            CHECK_EQUAL(0U, Held(0, IPV6_REMOTE));
        }

        cache.learn(0, IPV6_REMOTE, {.next_hop_mtu_ = 1499, .refused_length_ = 1500}, At(0));
        CHECK_EQUAL(1499U, Held(0, IPV6_REMOTE));

        cache.learn(0, IPV6_REMOTE, {.next_hop_mtu_ = 1280, .refused_length_ = 1499}, At(0));
        CHECK_EQUAL(1280U, Held(0, IPV6_REMOTE));

        cache.learn(0, IPV6_REMOTE, {.next_hop_mtu_ = 1279, .refused_length_ = 1280}, At(0));
        CHECK_EQUAL(1280U, Held(0, IPV6_REMOTE));
    }

    TEST(PathMtuCacheTests, ForgettingALinkTakesOnlyItsPathsOfOneFamily)
    {
        cache.learn(0, REMOTE, {.next_hop_mtu_ = 1000, .refused_length_ = 1500}, At(0));
        cache.learn(0, OTHER_REMOTE, {.next_hop_mtu_ = 1000, .refused_length_ = 1500}, At(0));
        cache.learn(1, REMOTE, {.next_hop_mtu_ = 1000, .refused_length_ = 1500}, At(0));
        cache.learn(0, IPV6_REMOTE, {.next_hop_mtu_ = 1300, .refused_length_ = 1500}, At(0));
        cache.learn(1, IPV6_REMOTE, {.next_hop_mtu_ = 1300, .refused_length_ = 1500}, At(0));

        cache.forget(0, ip_family::IPV4);

        CHECK_FALSE(cache.mtu_for(0, REMOTE).has_value());
        CHECK_FALSE(cache.mtu_for(0, OTHER_REMOTE).has_value());
        CHECK_TRUE(cache.mtu_for(1, REMOTE).has_value());
        CHECK_EQUAL(1300U, Held(0, IPV6_REMOTE));

        cache.forget(0, ip_family::IPV6);

        CHECK_EQUAL(0U, Held(0, IPV6_REMOTE));
        CHECK_EQUAL(1300U, Held(1, IPV6_REMOTE));
        CHECK_TRUE(cache.mtu_for(1, REMOTE).has_value());
    }
} // namespace
