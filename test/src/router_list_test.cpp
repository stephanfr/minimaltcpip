// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "cpputest_support.h"

#include "router_list.h"

#include <stdint.h>

#include "neighbour_message_builder.h"
#include "neighbour_messages.h"

namespace
{
    using namespace minimaltcpip;

    using Advertisement = router_advertisement_builder;

    const ipv6_address REMOTE(0x2001, 0xDB8, 9, 0, 0, 0, 0, 9);

    ipv6_address Router(uint32_t number)
    {
        return ipv6_address(0xFE80, 0, 0, 0, 0, 0, 1, static_cast<uint16_t>(number));
    }

    ipv6_address Network(uint32_t number)
    {
        return ipv6_address(0x2001, 0xDB8, static_cast<uint16_t>(number), 0, 0, 0, 0, 0);
    }

    ipv6_address HostOn(uint32_t number)
    {
        return ipv6_address(0x2001, 0xDB8, static_cast<uint16_t>(number), 0, 0, 0, 0, 5);
    }

    ipv6_address Server(uint32_t number)
    {
        return ipv6_address(0x2001, 0xDB8, 0, 0, 0, 0, 0x53, static_cast<uint16_t>(number));
    }

    const ipv6_address ROUTER = Router(1);
    const ipv6_address OTHER_ROUTER = Router(2);

    class RecordingSender : public router_list_sender
    {
    public:
        bool refuses_ = false;
        uint32_t asked_ = 0;

        minstd::simple_result send_router_solicitation() override
        {
            asked_++;

            if (refuses_)
            {
                return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
            }

            return {};
        }
    };

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
    TEST_GROUP(RouterListTests)
    {
        router_list routers;
        RecordingSender sender;

        //  The default router when 'known' alone has answered.

        bool IsDefault(const ipv6_address &expected, const ipv6_address &known = ipv6_address()) const
        {
            const router_list::router_result found = routers.default_router([&](const ipv6_address &ip_address)
                                                                           { return ip_address == known; });

            return found && (*found == expected);
        }

        bool HasRouter() const
        {
            return routers
                .default_router([](const ipv6_address &)
                                { return false; })
                .has_value();
        }

        uint32_t Held() const
        {
            uint32_t held = 0;

            routers.for_each_router([&](const router_list::router &)
                                    { held++; });

            return held;
        }
    };
#pragma GCC diagnostic pop

    TEST(RouterListTests, HoldsWhatARouterAdvertisesUntilEachLifetimeEnds)
    {
        CHECK_FALSE(HasRouter());
        CHECK_EQUAL(NO_DEADLINE, routers.next_deadline());

        routers.input(Advertisement(ROUTER).lifetime(30s).mtu(1400).prefix({.ip_address_ = Network(1), .length_ = 64}, {.valid_ = 20s, .preferred_ = 5s}).dns_servers({Server(1)}, 10s).received(),
                      At(1000));

        CHECK_TRUE(IsDefault(ROUTER));
        CHECK_TRUE(routers.is_router(ROUTER));
        CHECK_FALSE(routers.is_router(OTHER_ROUTER));
        CHECK_TRUE(routers.is_on_link(HostOn(1)));
        CHECK_FALSE(routers.is_on_link(HostOn(2)));
        CHECK_TRUE(routers.first_dns_server().value() == Server(1));
        CHECK_TRUE(routers.mtu() == 1400U);

        CHECK_EQUAL(At(11000), routers.next_deadline());
        routers.poll(At(10999), sender);
        CHECK_TRUE(routers.first_dns_server().has_value());
        routers.poll(At(11000), sender);
        CHECK_FALSE(routers.first_dns_server().has_value());

        CHECK_EQUAL(At(21000), routers.next_deadline());
        routers.poll(At(20999), sender);
        CHECK_TRUE(routers.is_on_link(HostOn(1)));
        routers.poll(At(21000), sender);
        CHECK_FALSE(routers.is_on_link(HostOn(1)));

        CHECK_EQUAL(At(31000), routers.next_deadline());
        routers.poll(At(30999), sender);
        CHECK_TRUE(routers.is_router(ROUTER));
        routers.poll(At(31000), sender);
        CHECK_FALSE(routers.is_router(ROUTER));
        CHECK_FALSE(HasRouter());

        CHECK_EQUAL(NO_DEADLINE, routers.next_deadline());
        CHECK_EQUAL(0U, sender.asked_);
    }

    TEST(RouterListTests, EachAdvertisementRenewsOrEndsWhatItNames)
    {
        const auto said = [](seconds lifetime)
        {
            return Advertisement(ROUTER).lifetime(lifetime).prefix({.ip_address_ = Network(1), .length_ = 64}, {.valid_ = lifetime, .preferred_ = 0s}).dns_servers({Server(1)}, lifetime).datagram();
        };

        routers.input(received_router_advertisement(said(30s)), At(0));
        routers.input(received_router_advertisement(said(30s)), At(20000));
        CHECK_EQUAL(1U, Held());
        CHECK_EQUAL(At(50000), routers.next_deadline());
        routers.poll(At(49999), sender);
        CHECK_TRUE(IsDefault(ROUTER) && routers.is_on_link(HostOn(1)) && routers.first_dns_server());

        //  What it leaves out stays.

        routers.input(Advertisement(ROUTER).lifetime(30s).received(), At(21000));
        CHECK_TRUE(routers.is_on_link(HostOn(1)) && routers.first_dns_server());

        routers.input(received_router_advertisement(said(0s)), At(22000));
        CHECK_FALSE(HasRouter() || routers.is_on_link(HostOn(1)) || routers.first_dns_server());
        CHECK_EQUAL(NO_DEADLINE, routers.next_deadline());
    }

    TEST(RouterListTests, AnInfiniteLifetimeHasNoDeadline)
    {
        routers.input(Advertisement(ROUTER).lifetime(0s).prefix({.ip_address_ = Network(1), .length_ = 64}).dns_servers({Server(1)}).received(), At(0));

        CHECK_EQUAL(NO_DEADLINE, routers.next_deadline());
        routers.poll(At(1LL << 50), sender);
        CHECK_TRUE(routers.is_on_link(HostOn(1)));
        CHECK_TRUE(routers.first_dns_server().has_value());
        CHECK_FALSE(HasRouter());
    }

    //  So a flood of made-up ones can't push out those in use.

    TEST(RouterListTests, WhatIsNewIsIgnoredWhenThereIsNoRoom)
    {
        constexpr uint32_t MORE = 12;

        Advertisement builder(Router(0));

        for (uint32_t i = 0; i < MORE; i++)
        {
            builder.prefix({.ip_address_ = Network(i), .length_ = 64}, {.valid_ = 1000s, .preferred_ = 0s});
            builder.dns_servers({Server(i)}, 1000s);
        }

        routers.input(builder.received(), At(0));

        for (uint32_t i = 1; i < MORE; i++)
        {
            routers.input(Advertisement(Router(i)).received(), At(0));
        }

        CHECK_EQUAL(router_list::ROUTERS, Held());

        for (uint32_t i = 0; i < MORE; i++)
        {
            CHECK_EQUAL(i < router_list::ROUTERS, routers.is_router(Router(i)));
            CHECK_EQUAL(i < router_list::PREFIXES, routers.is_on_link(HostOn(i)));
        }

        for (uint32_t i = 0; i < router_list::DNS_SERVERS; i++)
        {
            CHECK_TRUE(routers.first_dns_server().value() == Server(i));
            routers.input(Advertisement(Router(0)).dns_servers({Server(i)}, 0s).received(), At(0));
        }

        CHECK_FALSE(routers.first_dns_server().has_value());

        //  Those held are renewed all the same, and a place that one leaves is taken.

        routers.input(Advertisement(Router(0)).prefix({.ip_address_ = Network(0), .length_ = 64}, {.valid_ = 0s, .preferred_ = 0s}).received(), At(0));
        routers.input(Advertisement(Router(0)).prefix({.ip_address_ = Network(MORE), .length_ = 64}, {.valid_ = 1000s, .preferred_ = 0s}).received(), At(0));
        CHECK_FALSE(routers.is_on_link(HostOn(0)));
        CHECK_TRUE(routers.is_on_link(HostOn(MORE)));
    }

    TEST(RouterListTests, TheSameNetworkOfAnotherLengthIsAnotherPrefix)
    {
        routers.input(Advertisement(ROUTER).prefix({.ip_address_ = Network(1), .length_ = 64}).prefix({.ip_address_ = Network(1), .length_ = 48}).received(), At(0));
        CHECK_TRUE(routers.is_on_link(ipv6_address(0x2001, 0xDB8, 1, 7, 0, 0, 0, 1)));

        routers.input(Advertisement(ROUTER).prefix({.ip_address_ = Network(1), .length_ = 48}, {.valid_ = 0s, .preferred_ = 0s}).received(), At(0));
        CHECK_FALSE(routers.is_on_link(ipv6_address(0x2001, 0xDB8, 1, 7, 0, 0, 0, 1)));
        CHECK_TRUE(routers.is_on_link(HostOn(1)));
    }

    TEST(RouterListTests, OnlyPrefixesSaidToBeOnTheLinkAre)
    {
        CHECK_TRUE(routers.is_on_link(ROUTER));
        CHECK_FALSE(routers.is_on_link(REMOTE));

        routers.input(Advertisement(ROUTER).lifetime(0s).prefix({.ip_address_ = Network(1), .length_ = 64}, {}, Advertisement::AUTONOMOUS).received(), At(0));
        CHECK_FALSE(routers.is_on_link(HostOn(1)));

        //  The link-local one is always on it, whatever a router says.

        routers.input(Advertisement(ROUTER).lifetime(0s).prefix({.ip_address_ = ipv6_address(0xFE80, 0, 0, 0, 0, 0, 0, 0), .length_ = 64}, {.valid_ = 5s, .preferred_ = 5s}).received(), At(0));
        CHECK_EQUAL(NO_DEADLINE, routers.next_deadline());
        CHECK_TRUE(routers.is_on_link(ROUTER));
    }

    TEST(RouterListTests, ADnsServerThatNoHostCanBeIsIgnored)
    {
        routers.input(Advertisement(ROUTER).dns_servers({ipv6_address(), ipv6_address::loopback(), ipv6_address::all_nodes(), Server(3)}).received(), At(0));

        CHECK_TRUE(routers.first_dns_server().value() == Server(3));
    }

    TEST(RouterListTests, AnMtuThatIpv6DoesNotAllowIsIgnored)
    {
        CHECK_FALSE(routers.mtu().has_value());

        for (const uint32_t mtu : {0U, 1279U})
        {
            routers.input(Advertisement(ROUTER).mtu(mtu).received(), At(0));
            CHECK_FALSE(routers.mtu().has_value());
        }

        for (const uint32_t mtu : {9000U, 1280U})
        {
            routers.input(Advertisement(ROUTER).mtu(mtu).received(), At(0));
            CHECK_TRUE(routers.mtu() == mtu);
        }

        routers.input(Advertisement(ROUTER).received(), At(0));
        CHECK_TRUE(routers.mtu() == 1280U);
    }

    TEST(RouterListTests, AFlagThatAnyDefaultRouterSetsIsSet)
    {
        CHECK_FALSE(routers.managed() || routers.other_configuration());

        routers.input(Advertisement(ROUTER).received(), At(0));
        CHECK_FALSE(routers.managed() || routers.other_configuration());

        routers.input(Advertisement(OTHER_ROUTER).flags(Advertisement::MANAGED).received(), At(0));
        CHECK_TRUE(routers.managed());
        CHECK_FALSE(routers.other_configuration());

        routers.input(Advertisement(ROUTER).flags(Advertisement::OTHER_CONFIGURATION).received(), At(0));
        CHECK_TRUE(routers.managed() && routers.other_configuration());

        //  Until that router says otherwise, or is no longer one.

        routers.input(Advertisement(ROUTER).received(), At(0));
        CHECK_TRUE(routers.managed());
        CHECK_FALSE(routers.other_configuration());
        routers.input(Advertisement(OTHER_ROUTER).lifetime(0s).flags(Advertisement::MANAGED).received(), At(0));
        CHECK_FALSE(routers.managed());
    }

    //  RFC 4861 6.3.6.

    TEST(RouterListTests, TheDefaultRouterIsOneThatAnswersElseTheOneThatFailedLongestAgo)
    {
        routers.input(Advertisement(ROUTER).received(), At(0));
        routers.input(Advertisement(OTHER_ROUTER).received(), At(0));

        CHECK_TRUE(IsDefault(ROUTER));
        CHECK_TRUE(IsDefault(OTHER_ROUTER, OTHER_ROUTER));
        CHECK_TRUE(IsDefault(ROUTER, ROUTER));

        //  Each that fails is tried after those that didn't, or did before it.

        routers.router_failed(ROUTER);
        CHECK_TRUE(IsDefault(OTHER_ROUTER));
        CHECK_TRUE(IsDefault(ROUTER, ROUTER));
        routers.router_failed(OTHER_ROUTER);
        CHECK_TRUE(IsDefault(ROUTER));
        routers.router_failed(ROUTER);
        CHECK_TRUE(IsDefault(OTHER_ROUTER));

        //  That it still advertises itself doesn't show that it can be reached.

        routers.input(Advertisement(ROUTER).received(), At(0));
        CHECK_TRUE(IsDefault(OTHER_ROUTER));

        routers.router_failed(Router(99));
        CHECK_TRUE(routers.forget_router(OTHER_ROUTER));
        CHECK_FALSE(routers.forget_router(OTHER_ROUTER));
        CHECK_FALSE(routers.is_router(OTHER_ROUTER));
        CHECK_TRUE(IsDefault(ROUTER));
    }

    TEST(RouterListTests, WhatIsAddedByHandStays)
    {
        routers.add_router(ROUTER);
        routers.add_prefix({.ip_address_ = HostOn(1), .length_ = 64});

        CHECK_EQUAL(NO_DEADLINE, routers.next_deadline());
        routers.poll(At(1LL << 50), sender);
        CHECK_FALSE(routers.forget_router(ROUTER));
        CHECK_TRUE(IsDefault(ROUTER));
        CHECK_TRUE(routers.is_on_link(Network(1)));
        CHECK_FALSE(routers.managed() || routers.other_configuration());

        //  Any address in a prefix names it.

        for (uint32_t i = 0; i < router_list::PREFIXES; i++)
        {
            routers.add_prefix({.ip_address_ = ipv6_address(0x2001, 0xDB8, 1, 0, 0, 0, 0, static_cast<uint16_t>(i)), .length_ = 64});
        }

        routers.add_prefix({.ip_address_ = HostOn(2), .length_ = 64});
        CHECK_TRUE(routers.is_on_link(Network(2)));

        routers.clear();
        CHECK_FALSE(HasRouter() || routers.is_on_link(HostOn(1)));
    }

    //  RFC 7559, at 4 s, 8 s and so on up to an hour, each within a tenth.

    TEST(RouterListTests, RoutersAreAskedForEverLessOftenUntilOneAnswers)
    {
        routers.start_soliciting(1, At(500));
        CHECK_EQUAL(At(500), routers.next_deadline());
        routers.poll(At(499), sender);
        CHECK_EQUAL(0U, sender.asked_);

        stack_time now = At(500);
        int64_t interval = 4000;

        for (uint32_t asked = 1; asked <= 14; asked++)
        {
            routers.poll(now, sender);
            CHECK_EQUAL(asked, sender.asked_);

            const int64_t waits = (routers.next_deadline() - now).count();

            CHECK_TRUE((waits >= interval - (interval / 10)) && (waits <= interval + (interval / 10)));
            routers.poll(routers.next_deadline() - milliseconds(1), sender);
            CHECK_EQUAL(asked, sender.asked_);

            now = routers.next_deadline();
            interval = minstd::min<int64_t>(2 * interval, 3600000);
        }

        //  One that isn't a default router doesn't end it.

        routers.input(Advertisement(ROUTER).lifetime(0s).received(), now);
        CHECK_EQUAL(now, routers.next_deadline());
        routers.input(Advertisement(ROUTER).lifetime(9000s).received(), now);
        CHECK_EQUAL(now + 9000s, routers.next_deadline());

        //  Asked for again, it is as often as at first.

        routers.start_soliciting(2, now);
        routers.poll(now, sender);
        CHECK_TRUE(routers.next_deadline() <= now + milliseconds(4400));
        routers.stop_soliciting();
        CHECK_EQUAL(now + 9000s, routers.next_deadline());
    }

    TEST(RouterListTests, ASolicitationTheInterfaceRefusesIsNotSlowedDown)
    {
        sender.refuses_ = true;
        routers.start_soliciting(1, At(0));

        for (uint32_t i = 0; i < 5; i++)
        {
            const stack_time now = routers.next_deadline();

            routers.poll(now, sender);
            CHECK_TRUE(routers.next_deadline() >= now + milliseconds(3600));
            CHECK_TRUE(routers.next_deadline() <= now + milliseconds(4400));
        }
    }

    TEST(RouterListTests, HostsStartedTogetherDoNotAskInStep)
    {
        stack_time least = NO_DEADLINE;
        stack_time most = At(0);
        stack_time first;

        for (uint64_t seed = 1; seed <= 200; seed++)
        {
            routers.start_soliciting(seed, At(0));
            routers.poll(At(0), sender);
            first = routers.next_deadline();
            routers.start_soliciting(seed, At(0));
            routers.poll(At(0), sender);
            CHECK_EQUAL(first, routers.next_deadline());
            least = minstd::min(least, routers.next_deadline());
            most = minstd::max(most, routers.next_deadline());
        }

        CHECK_TRUE((least >= At(3600)) && (least < At(3650)));
        CHECK_TRUE((most > At(4350)) && (most <= At(4400)));
    }
} // namespace
