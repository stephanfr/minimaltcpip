// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "route_cache.h"

#include <stdint.h>

namespace
{
    using namespace minimaltcpip;

    const ip_address REMOTE = ipv4_address(198, 51, 100, 7);
    const ip_address ROUTER = ipv4_address(192, 0, 2, 1);
    const ip_address OTHER_ROUTER = ipv4_address(192, 0, 2, 2);

    const ip_address IPV6_REMOTE = *ip_address::from_string("2001:db8::7");
    const ip_address IPV6_ROUTER = *ip_address::from_string("fe80::1");

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(RouteCacheTests)
    {
        route_cache cache;

        bool GoesBy(uint32_t link, const ip_address &destination, const ip_address &gateway) const
        {
            const route_cache::gateway_result held = cache.gateway_for(link, destination);

            return held && (*held == gateway);
        }

        bool HasNone(uint32_t link, const ip_address &destination) const
        {
            return !cache.gateway_for(link, destination).has_value();
        }
    };
#pragma GCC diagnostic pop

    TEST(RouteCacheTests, RoutesAreKeptPerLinkAndDestinationOfEitherFamily)
    {
        CHECK_TRUE(HasNone(0, REMOTE));
        CHECK_EQUAL(NO_DEADLINE, cache.next_deadline());

        cache.learn(0, REMOTE, ROUTER, At(0));
        cache.learn(1, REMOTE, OTHER_ROUTER, At(0));
        cache.learn(0, IPV6_REMOTE, IPV6_ROUTER, At(0));

        CHECK_TRUE(GoesBy(0, REMOTE, ROUTER));
        CHECK_TRUE(GoesBy(1, REMOTE, OTHER_ROUTER));
        CHECK_TRUE(GoesBy(0, IPV6_REMOTE, IPV6_ROUTER));
        CHECK_TRUE(HasNone(1, IPV6_REMOTE));
        CHECK_TRUE(HasNone(0, *ip_address::from_string("::ffff:198.51.100.7")));
    }

    TEST(RouteCacheTests, LearningAgainReplacesTheGatewayAndRestartsItsLifetime)
    {
        cache.learn(0, REMOTE, ROUTER, At(10));
        cache.learn(0, REMOTE, OTHER_ROUTER, At(20));

        CHECK_TRUE(GoesBy(0, REMOTE, OTHER_ROUTER));
        CHECK_EQUAL(At(20) + route_cache::LIFETIME, cache.next_deadline());

        cache.poll(At(10) + route_cache::LIFETIME);
        CHECK_TRUE(GoesBy(0, REMOTE, OTHER_ROUTER));

        cache.poll(At(20) + route_cache::LIFETIME);
        CHECK_TRUE(HasNone(0, REMOTE));
    }

    TEST(RouteCacheTests, ForgettingTakesOnlyWhatItNames)
    {
        const ip_address other_remote = *ip_address::from_string("2001:db8::8");

        const auto learn_all = [&]
        {
            cache.learn(0, REMOTE, ROUTER, At(0));
            cache.learn(0, IPV6_REMOTE, IPV6_ROUTER, At(0));
            cache.learn(0, other_remote, IPV6_ROUTER, At(0));
            cache.learn(1, IPV6_REMOTE, IPV6_ROUTER, At(0));
        };

        learn_all();
        cache.forget_destination(0, IPV6_REMOTE);
        CHECK_TRUE(HasNone(0, IPV6_REMOTE));
        CHECK_TRUE(GoesBy(0, REMOTE, ROUTER));
        CHECK_TRUE(GoesBy(0, other_remote, IPV6_ROUTER));
        CHECK_TRUE(GoesBy(1, IPV6_REMOTE, IPV6_ROUTER));

        learn_all();
        cache.forget_gateway(0, IPV6_ROUTER);
        CHECK_TRUE(HasNone(0, IPV6_REMOTE));
        CHECK_TRUE(HasNone(0, other_remote));
        CHECK_TRUE(GoesBy(0, REMOTE, ROUTER));
        CHECK_TRUE(GoesBy(1, IPV6_REMOTE, IPV6_ROUTER));

        learn_all();
        cache.forget(0, ip_family::IPV4);
        CHECK_TRUE(HasNone(0, REMOTE));
        CHECK_TRUE(GoesBy(0, IPV6_REMOTE, IPV6_ROUTER));

        learn_all();
        cache.forget(0, ip_family::IPV6);
        CHECK_TRUE(HasNone(0, IPV6_REMOTE));
        CHECK_TRUE(HasNone(0, other_remote));
        CHECK_TRUE(GoesBy(0, REMOTE, ROUTER));
        CHECK_TRUE(GoesBy(1, IPV6_REMOTE, IPV6_ROUTER));
    }
} // namespace
